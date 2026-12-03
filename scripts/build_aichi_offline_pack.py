#!/usr/bin/env python3
"""
Country Itizu — Aichi Offline Pack Builder, DEM 36-Azimuth Horizon Precomputer,
Ed25519 Manifest Signer & Supply-Chain Verifier.

Security design:
- Ed25519 private signing key is ALWAYS generated & stored OUTSIDE the git repository
  (mode 0600); only the 32-byte raw public key hex is pinned in the APK / BuildConfig.
- Archive entries are strictly validated against path traversal (Zip-Slip), absolute
  paths, symlinks, and uncompressed size bombs before extraction.
- ODbL 1.0 attribution (`© OpenStreetMap contributors`) and build-recipe metadata are
  embedded into `pack_manifest.json` so redistributed OSM-derived offline packs comply
  with ODbL 1.0 Produced Work & Share-Alike obligations.

Usage:
  python3 scripts/build_aichi_offline_pack.py --self-test
  python3 scripts/build_aichi_offline_pack.py keygen --out-dir /mnt/offline_vault/itizu_keys
  python3 scripts/build_aichi_offline_pack.py build \
      --input-dir ./aichi_staging --out-zip ./aichi_pack_v1.zip \
      --seed-file /mnt/offline_vault/itizu_keys/itizu_pack_ed25519.seed \
      --pack-version 2026.12.01
  python3 scripts/build_aichi_offline_pack.py verify \
      --zip ./aichi_pack_v1.zip --pubkey-hex <64-hex-chars>
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import math
import os
import struct
import sys
import tempfile
import zipfile
from pathlib import Path, PurePosixPath
from typing import Iterable

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)

MAX_PACK_TOTAL_UNCOMPRESSED_BYTES = 1024 * 1024 * 1024  # 1 GiB hard ceiling
MAX_PACK_ENTRY_COUNT = 64
MANIFEST_NAME = "pack_manifest.json"
SIGNATURE_NAME = "pack_manifest.sig"
HORIZON_BIN_COUNT = 36  # 10-degree azimuth steps [0..350]
HORIZON_MAGIC = b"ITZH0001"


def compute_dem_horizon_36(
    dem_grid: list[list[float]],
    origin_lat: float,
    origin_lon: float,
    cell_step_deg: float,
    observer_lat: float,
    observer_lon: float,
    observer_height_m: float = 1.6,
    max_radius_m: float = 12000.0,
    radial_steps: int = 24,
) -> list[float]:
    """
    Ray-marches a 2D DEM elevation grid (`dem_grid[row][col]`, row 0 = origin_lat north-up
    or south-up with positive step) along 36 azimuths (0..350 deg, 0=North, 90=East)
    to precompute physical terrain horizon elevation angles (degrees) for offline NLOS
    Sky-Masking (Idea #1).
    """
    rows = len(dem_grid)
    if (
        rows == 0
        or radial_steps <= 0
        or not all(
            math.isfinite(v)
            for v in (
                origin_lat,
                origin_lon,
                cell_step_deg,
                observer_lat,
                observer_lon,
                observer_height_m,
                max_radius_m,
            )
        )
        or cell_step_deg <= 0.0
        or max_radius_m <= 0.0
    ):
        return [0.0] * HORIZON_BIN_COUNT
    if any(len(row) == 0 for row in dem_grid):
        return [0.0] * HORIZON_BIN_COUNT

    def sample_elev(lat: float, lon: float) -> float:
        r = int(round((lat - origin_lat) / cell_step_deg))
        r = max(0, min(rows - 1, r))
        row = dem_grid[r]
        c = int(round((lon - origin_lon) / cell_step_deg))
        c = max(0, min(len(row) - 1, c))
        val = float(row[c])
        return val if math.isfinite(val) else 0.0

    obs_elev = sample_elev(observer_lat, observer_lon) + observer_height_m
    earth_r = 6371008.8
    cos_lat = max(0.1, math.cos(math.radians(observer_lat)))

    horizons: list[float] = []
    for az_idx in range(HORIZON_BIN_COUNT):
        az_rad = math.radians(az_idx * 10.0)
        max_angle_deg = 0.0
        for step in range(1, radial_steps + 1):
            dist_m = max_radius_m * (step / radial_steps)
            d_north_m = dist_m * math.cos(az_rad)
            d_east_m = dist_m * math.sin(az_rad)
            lat_p = observer_lat + math.degrees(d_north_m / earth_r)
            lon_p = observer_lon + math.degrees(d_east_m / (earth_r * cos_lat))
            terrain_elev = sample_elev(lat_p, lon_p)
            # Include Earth curvature drop (~ d^2 / (2R))
            curvature_drop_m = (dist_m * dist_m) / (2.0 * earth_r)
            dh = (terrain_elev - curvature_drop_m) - obs_elev
            angle_deg = math.degrees(math.atan2(dh, dist_m))
            if math.isfinite(angle_deg) and angle_deg > max_angle_deg:
                max_angle_deg = angle_deg
        horizons.append(round(max(0.0, min(75.0, max_angle_deg)), 2))
    return horizons


def encode_horizon_table(entries: list[tuple[int, int, list[float]]]) -> bytes:
    """
    Encodes `(lat_e4, lon_e4, horizon_36_deg)` entries into a compact deterministic binary
    table (`aichi_horizon_v1.bin`) readable by Kotlin without JSON overhead.
    Each horizon angle is quantized to 0.5-degree uint8 steps (0..150 -> 0.0..75.0 deg).
    """
    out = bytearray()
    out.extend(HORIZON_MAGIC)
    out.extend(struct.pack(">I", len(entries)))
    for lat_e4, lon_e4, angles in entries:
        if len(angles) != HORIZON_BIN_COUNT:
            raise ValueError("Each horizon entry must have 36 angles")
        out.extend(struct.pack(">ii", lat_e4, lon_e4))
        for deg in angles:
            if isinstance(deg, bool) or not isinstance(deg, (int, float)) or not math.isfinite(deg):
                raise ValueError(f"Non-finite horizon angle: {deg!r}")
            q = max(0, min(150, int(round(deg * 2.0))))
            out.append(q)
    return bytes(out)


def decode_horizon_table(blob: bytes) -> list[tuple[int, int, list[float]]]:
    if len(blob) < 12 or blob[:8] != HORIZON_MAGIC:
        raise ValueError("Invalid horizon table header")
    (count,) = struct.unpack(">I", blob[8:12])
    expected_len = 12 + count * (8 + HORIZON_BIN_COUNT)
    if len(blob) != expected_len:
        raise ValueError(f"Truncated horizon table: got {len(blob)}, expected {expected_len}")
    result = []
    pos = 12
    for _ in range(count):
        lat_e4, lon_e4 = struct.unpack(">ii", blob[pos : pos + 8])
        pos += 8
        angles: list[float] = []
        for i in range(HORIZON_BIN_COUNT):
            raw_q = blob[pos + i]
            if raw_q > 150:
                raise ValueError(f"Quantized horizon angle out of bounds [0..150]: {raw_q}")
            angles.append(raw_q / 2.0)
        pos += HORIZON_BIN_COUNT
        result.append((lat_e4, lon_e4, angles))
    return result


def validate_safe_relpath(name: str) -> str:
    if not name or name.startswith("/") or "\\" in name:
        raise ValueError(f"Unsafe archive path: {name!r}")
    parts = PurePosixPath(name).parts
    if any(p in ("..", ".", "") for p in parts):
        raise ValueError(f"Path traversal detected in archive entry: {name!r}")
    return "/".join(parts)


def canonical_manifest_bytes(manifest: dict) -> bytes:
    return json.dumps(manifest, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )


def _atomic_write_bytes(path: Path, data: bytes) -> None:
    if path.is_symlink():
        raise ValueError(f"Refusing to overwrite symlink: {path}")
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        if path.is_symlink():
            raise ValueError(f"Refusing to overwrite symlink: {path}")
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _walk_pack_input_files(input_dir: Path) -> list[Path]:
    if input_dir.is_symlink() or not input_dir.is_dir():
        raise ValueError(f"Input directory missing or symlinked: {input_dir}")
    collected: list[Path] = []
    for root, dirs, fnames in os.walk(input_dir, followlinks=False):
        root_p = Path(root)
        for d in sorted(dirs):
            dp = root_p / d
            if dp.is_symlink():
                raise ValueError(f"Refusing to pack symlinked directory: {dp}")
        dirs[:] = sorted(dirs)
        for fn in sorted(fnames):
            fp = root_p / fn
            if fp.is_symlink():
                raise ValueError(f"Refusing to pack symlink: {fp}")
            if fp.is_file():
                collected.append(fp)
    return sorted(collected)


def keygen_ed25519(out_dir: Path) -> tuple[Path, Path, str]:
    out_dir.mkdir(parents=True, exist_ok=True)
    priv = Ed25519PrivateKey.generate()
    seed = priv.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
    pub = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)

    seed_path = out_dir / "itizu_pack_ed25519.seed"
    pub_path = out_dir / "itizu_pack_ed25519.pub.json"
    # Create seed file atomically with 0600 permissions (no world-readable window or overwrite).
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(seed_path, flags, 0o600)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(seed)
            f.flush()
            os.fsync(f.fileno())
    except BaseException:
        try:
            seed_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    os.chmod(seed_path, 0o600)
    pub_hex = pub.hex()
    pub_payload = (
        json.dumps(
            {
                "algorithm": "Ed25519",
                "publicKeyHex": pub_hex,
                "usage": "Pin into DAYTOOL Country Itizu pack verifier; NEVER commit .seed",
            },
            indent=2,
        )
        + "\n"
    )
    _atomic_write_bytes(pub_path, pub_payload.encode("utf-8"))
    return seed_path, pub_path, pub_hex


def build_signed_pack(
    input_dir: Path,
    out_zip: Path,
    seed_bytes: bytes,
    pack_version: str,
    osm_snapshot_date: str = "2026-12-01",
) -> dict:
    if len(seed_bytes) != 32:
        raise ValueError("Ed25519 seed must be 32 bytes")
    if out_zip.is_symlink():
        raise ValueError(f"Refusing to overwrite symlinked output ZIP: {out_zip}")
    priv = Ed25519PrivateKey.from_private_bytes(seed_bytes)
    pub_hex = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()

    files_meta: list[dict] = []
    file_entries: list[tuple[str, bytes]] = []
    total_size = 0

    for path in _walk_pack_input_files(input_dir):
        rel = validate_safe_relpath(path.relative_to(input_dir).as_posix())
        if rel in (MANIFEST_NAME, SIGNATURE_NAME):
            continue
        payload = path.read_bytes()
        total_size += len(payload)
        if total_size > MAX_PACK_TOTAL_UNCOMPRESSED_BYTES:
            raise ValueError("Pack exceeds 1 GiB uncompressed budget")
        sha = hashlib.sha256(payload).hexdigest()
        files_meta.append({"path": rel, "sizeBytes": len(payload), "sha256": sha})
        file_entries.append((rel, payload))

    if not file_entries:
        raise ValueError("Input directory contains no packable files")
    if len(file_entries) + 2 > MAX_PACK_ENTRY_COUNT:
        raise ValueError(f"Too many archive entries ({len(file_entries)})")

    manifest = {
        "schemaVersion": 1,
        "packId": "aichi_offline_pack",
        "packVersion": pack_version,
        "osmSnapshotDate": osm_snapshot_date,
        "license": {
            "mapData": "ODbL-1.0",
            "attribution": "© OpenStreetMap contributors",
            "tileFormat": "PMTiles v3 (CC0 spec / BSD-3-Clause ref)",
            "routingProfiles": "MIT / GPL-3.0-compatible",
            "shareAlikeNotice": (
                "Derived OSM vector tiles and bicycle routing graphs are distributed under ODbL 1.0 "
                "with public build recipes in scripts/build_aichi_offline_pack.py."
            ),
        },
        "signingPublicKeyHex": pub_hex,
        "totalUncompressedBytes": total_size,
        "files": files_meta,
    }
    manifest_bytes = canonical_manifest_bytes(manifest)
    sig_bytes = priv.sign(manifest_bytes)

    out_zip.parent.mkdir(parents=True, exist_ok=True)
    fixed_dt = (2026, 12, 1, 0, 0, 0)
    fd, tmp_zip_name = tempfile.mkstemp(prefix=f".{out_zip.name}.", suffix=".tmp", dir=str(out_zip.parent))
    os.close(fd)
    try:
        with zipfile.ZipFile(tmp_zip_name, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
            for rel, payload in [
                (MANIFEST_NAME, manifest_bytes),
                (SIGNATURE_NAME, sig_bytes),
                *file_entries,
            ]:
                zi = zipfile.ZipInfo(filename=rel, date_time=fixed_dt)
                zi.compress_type = zipfile.ZIP_DEFLATED
                zi.external_attr = 0o644 << 16
                zf.writestr(zi, payload)
        if out_zip.is_symlink():
            raise ValueError(f"Refusing to overwrite symlinked output ZIP: {out_zip}")
        os.replace(tmp_zip_name, out_zip)
    except Exception:
        try:
            os.unlink(tmp_zip_name)
        except OSError:
            pass
        raise
    return manifest


def _read_zip_entry_bounded(
    zf: zipfile.ZipFile,
    info: zipfile.ZipInfo,
    max_bytes: int,
) -> bytes:
    """Reads a ZIP entry streaming in chunks so spoofed ZIP header sizes cannot trigger zip bombs."""
    chunks: list[bytes] = []
    read_total = 0
    with zf.open(info, "r") as stream:
        while True:
            chunk = stream.read(65536)
            if not chunk:
                break
            read_total += len(chunk)
            if read_total > max_bytes:
                raise ValueError(
                    f"Archive entry {info.filename!r} exceeded decompressed size budget ({max_bytes} bytes)"
                )
            chunks.append(chunk)
    return b"".join(chunks)


def verify_signed_pack(zip_path: Path, expected_pubkey_hex: str) -> dict:
    norm_pub_hex = expected_pubkey_hex.strip().lower()
    if len(norm_pub_hex) != 64 or any(c not in "0123456789abcdef" for c in norm_pub_hex):
        raise ValueError("Expected Ed25519 public key hex to be exactly 64 hex characters")
    pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(norm_pub_hex))
    with zipfile.ZipFile(zip_path, "r") as zf:
        infos = zf.infolist()
        if len(infos) > MAX_PACK_ENTRY_COUNT:
            raise ValueError(f"Excessive archive entry count: {len(infos)}")

        by_name: dict[str, zipfile.ZipInfo] = {}
        total_uncompressed = 0
        for info in infos:
            # Reject Unix symlinks (mode 0120000)
            mode = (info.external_attr >> 16) & 0o170000
            if mode == 0o120000:
                raise ValueError(f"Symlink entry forbidden: {info.filename}")
            safe_name = validate_safe_relpath(info.filename)
            if safe_name in by_name:
                raise ValueError(f"Duplicate archive entry: {safe_name}")
            if info.file_size < 0:
                raise ValueError(f"Negative entry size in archive: {safe_name}")
            total_uncompressed += info.file_size
            if total_uncompressed > MAX_PACK_TOTAL_UNCOMPRESSED_BYTES:
                raise ValueError("Archive uncompressed size exceeds safety limit")
            by_name[safe_name] = info

        if MANIFEST_NAME not in by_name or SIGNATURE_NAME not in by_name:
            raise ValueError("Pack missing manifest or Ed25519 signature")

        remaining_budget = MAX_PACK_TOTAL_UNCOMPRESSED_BYTES
        manifest_bytes = _read_zip_entry_bounded(
            zf, by_name[MANIFEST_NAME], min(remaining_budget, 4 * 1024 * 1024)
        )
        remaining_budget -= len(manifest_bytes)
        sig_bytes = _read_zip_entry_bounded(zf, by_name[SIGNATURE_NAME], 128)
        remaining_budget -= len(sig_bytes)
        if len(sig_bytes) != 64:
            raise ValueError("Invalid Ed25519 signature length")

        # Fail-Close Ed25519 verification before parsing untrusted payload files
        pub.verify(sig_bytes, manifest_bytes)
        manifest = json.loads(manifest_bytes.decode("utf-8"))
        if not isinstance(manifest, dict):
            raise ValueError("Manifest JSON root must be an object")
        manifest_pub_hex = manifest.get("signingPublicKeyHex")
        if not isinstance(manifest_pub_hex, str) or not hmac.compare_digest(
            manifest_pub_hex.lower(), norm_pub_hex
        ):
            raise ValueError("Manifest signingPublicKeyHex does not match pinned verifier key")

        listed_files = manifest.get("files")
        if not isinstance(listed_files, list) or len(listed_files) == 0:
            raise ValueError("Manifest 'files' must be a non-empty list")
        expected_paths = {MANIFEST_NAME, SIGNATURE_NAME}
        actual_payload_bytes = 0
        for item in listed_files:
            if not isinstance(item, dict):
                raise ValueError("Manifest file entry must be an object")
            rel = validate_safe_relpath(str(item.get("path", "")))
            if rel in expected_paths:
                raise ValueError(f"Duplicate or reserved manifest file entry: {rel}")
            expected_size = item.get("sizeBytes")
            expected_sha = item.get("sha256")
            if isinstance(expected_size, bool) or not isinstance(expected_size, int) or expected_size < 0:
                raise ValueError(f"Invalid sizeBytes for {rel}")
            if not isinstance(expected_sha, str) or len(expected_sha) != 64:
                raise ValueError(f"Invalid sha256 for {rel}")
            expected_paths.add(rel)
            if rel not in by_name:
                raise ValueError(f"Manifest file missing in archive: {rel}")
            payload = _read_zip_entry_bounded(
                zf, by_name[rel], min(remaining_budget, expected_size)
            )
            remaining_budget -= len(payload)
            if len(payload) != expected_size:
                raise ValueError(f"Size mismatch for {rel}")
            actual_sha = hashlib.sha256(payload).hexdigest()
            if not hmac.compare_digest(actual_sha, expected_sha.lower()):
                raise ValueError(f"SHA-256 mismatch for {rel}")
            actual_payload_bytes += len(payload)

        declared_total = manifest.get("totalUncompressedBytes")
        if isinstance(declared_total, bool) or declared_total != actual_payload_bytes:
            raise ValueError(
                f"Manifest totalUncompressedBytes ({declared_total!r}) != actual ({actual_payload_bytes})"
            )

        extra_entries = set(by_name.keys()) - expected_paths
        if extra_entries:
            raise ValueError(f"Unsigned extra archive entries detected: {sorted(extra_entries)}")

        return manifest


ALLOWED_BIKE_HIGHWAYS = {
    "cycleway",
    "tertiary",
    "tertiary_link",
    "unclassified",
    "residential",
    "secondary",
    "secondary_link",
    "primary",
    "primary_link",
    "trunk",
    "trunk_link",
    "track",
    "service",
    "living_street",
    "road",
}
FORBIDDEN_BIKE_HIGHWAYS = {"motorway", "motorway_link", "steps", "proposed", "construction"}
AICHI_BBOX = (34.55, 136.65, 35.43, 137.85)  # min_lat, min_lon, max_lat, max_lon


def extract_osm_bicycle_graph_from_geojson(
    geojson_path: Path,
    out_graph_path: Path,
    max_nodes: int = 250_000,
) -> dict:
    """Convert `osmium export` GeoJSON / GeoJSON-Seq (RFC 8142) to `aichi_graph_v1.json`.

    Strictly filters out motorways, motorroads, steps, ferries, private ways, and bicycle=no.
    """
    if isinstance(max_nodes, bool) or max_nodes <= 0:
        raise ValueError(f"max_nodes must be a positive integer, got {max_nodes!r}")
    node_key_to_id: dict[tuple[int, int], int] = {}
    nodes: list[dict] = []
    edges: list[dict] = []
    min_lat, min_lon, max_lat, max_lon = AICHI_BBOX

    def get_or_add_node(lon: float, lat: float, elev: float = 0.0) -> int:
        key = (round(lat * 100_000), round(lon * 100_000))
        existing = node_key_to_id.get(key)
        if existing is not None:
            return existing
        nid = len(nodes) + 1
        node_key_to_id[key] = nid
        nodes.append({"id": nid, "lat": round(lat, 6), "lon": round(lon, 6), "elev": round(elev, 1)})
        return nid

    def process_feature(feat: dict) -> None:
        if not isinstance(feat, dict):
            return
        geom = feat.get("geometry") or {}
        if not isinstance(geom, dict) or geom.get("type") != "LineString":
            return
        coords = geom.get("coordinates") or []
        if not isinstance(coords, list) or len(coords) < 2:
            return
        props = feat.get("properties") or {}
        if not isinstance(props, dict):
            return
        highway = str(props.get("highway", "")).lower().strip()
        if not highway or highway in FORBIDDEN_BIKE_HIGHWAYS or highway not in ALLOWED_BIKE_HIGHWAYS:
            return
        if str(props.get("bicycle", "")).lower() in {"no", "dismount", "private"}:
            return
        if str(props.get("access", "")).lower() in {"no", "private"}:
            return
        if str(props.get("motorroad", "")).lower() == "yes":
            return
        if str(props.get("route", "")).lower() == "ferry":
            return
        surface = str(props.get("surface", "paved")).lower().strip() or "paved"
        elev_val = 0.0
        try:
            if "ele" in props:
                tokens = str(props["ele"]).split()
                if tokens:
                    cand_elev = float(tokens[0])
                    if math.isfinite(cand_elev):
                        elev_val = cand_elev
        except ValueError:
            elev_val = 0.0

        # Simplify long polylines by retaining endpoints and every ~100m vertex
        kept_pts: list[tuple[float, float]] = []
        last_idx = len(coords) - 1
        for idx, pt in enumerate(coords):
            if not isinstance(pt, (list, tuple)) or len(pt) < 2:
                continue
            try:
                lon, lat = float(pt[0]), float(pt[1])
            except (TypeError, ValueError):
                continue
            if not (math.isfinite(lon) and math.isfinite(lat)):
                continue
            if not (min_lat <= lat <= max_lat and min_lon <= lon <= max_lon):
                continue
            if not kept_pts:
                kept_pts.append((lon, lat))
            else:
                plon, plat = kept_pts[-1]
                if abs(lat - plat) + abs(lon - plon) >= 0.0008 or idx == last_idx:
                    kept_pts.append((lon, lat))
        if len(kept_pts) < 2 or len(nodes) >= max_nodes:
            return
        prev_id = get_or_add_node(kept_pts[0][0], kept_pts[0][1], elev_val)
        for lon, lat in kept_pts[1:]:
            if len(nodes) >= max_nodes:
                break
            cur_id = get_or_add_node(lon, lat, elev_val)
            if cur_id != prev_id:
                edges.append(
                    {
                        "from": prev_id,
                        "to": cur_id,
                        "highway": highway,
                        "surface": surface,
                        "bicycleAllowed": True,
                        "motorroad": False,
                        "isFerry": False,
                    }
                )
                prev_id = cur_id

    with geojson_path.open("r", encoding="utf-8") as fh:
        head = fh.read(512)
        stripped = head.lstrip()
        fh.seek(0)
        if stripped.startswith("{") and '"FeatureCollection"' in stripped[:200]:
            doc = json.load(fh)
            if not isinstance(doc, dict) or not isinstance(doc.get("features"), list):
                raise ValueError("GeoJSON FeatureCollection must be a JSON object with a 'features' list")
            for feat in doc["features"]:
                if isinstance(feat, dict):
                    process_feature(feat)
        else:
            for line in fh:
                clean = line.lstrip("\x1e").strip()
                if not clean:
                    continue
                feat = json.loads(clean)
                if isinstance(feat, dict):
                    process_feature(feat)

    graph = {"schemaVersion": 1, "region": "Aichi", "nodes": nodes, "edges": edges}
    graph_bytes = json.dumps(
        graph, ensure_ascii=False, separators=(",", ":"), allow_nan=False
    ).encode("utf-8")
    _atomic_write_bytes(out_graph_path, graph_bytes)
    return graph


def build_horizon_table_from_spots_json(spots_json: Path, out_bin: Path) -> int:
    """Compile verified 120-spot Aichi 36-azimuth horizon profiles into binary `ITZH0001`."""
    if spots_json.is_symlink() or not spots_json.is_file():
        raise ValueError(f"Spots JSON missing or symlinked: {spots_json}")
    data = json.loads(spots_json.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("spots"), list):
        raise ValueError("Spots JSON root must be an object with a 'spots' list")
    entries: list[tuple[int, int, list[float]]] = []
    for idx, s in enumerate(data["spots"]):
        if not isinstance(s, dict):
            raise ValueError(f"Spot #{idx} must be an object")
        lat = s.get("lat")
        lon = s.get("lon")
        if (
            isinstance(lat, bool)
            or isinstance(lon, bool)
            or not isinstance(lat, (int, float))
            or not isinstance(lon, (int, float))
            or not math.isfinite(lat)
            or not math.isfinite(lon)
            or not (-90.0 <= float(lat) <= 90.0)
            or not (-180.0 <= float(lon) <= 180.0)
        ):
            raise ValueError(f"Spot {s.get('id', idx)} has invalid coordinates: ({lat!r}, {lon!r})")
        lat_e4 = round(float(lat) * 10_000)
        lon_e4 = round(float(lon) * 10_000)
        raw_profile = s.get("horizonProfileDeg", [10.0] * 36)
        if not isinstance(raw_profile, list) or len(raw_profile) != 36:
            raise ValueError(f"Spot {s.get('id', idx)} must have 36 horizon bins")
        profile: list[float] = []
        for v in raw_profile:
            if isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(v):
                raise ValueError(f"Spot {s.get('id', idx)} has non-finite horizon angle: {v!r}")
            profile.append(float(v))
        entries.append((lat_e4, lon_e4, profile))
    blob = encode_horizon_table(entries)
    _atomic_write_bytes(out_bin, blob)
    return len(entries)


def run_self_test() -> None:
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        key_dir = root / "keys"
        staging = root / "staging"
        staging.mkdir()

        # 1. Synthetic mountain ridge to the north of an Okumikawa valley spot
        dem = [[300.0 for _ in range(11)] for _ in range(11)]
        for c in range(11):
            dem[9][c] = 1150.0  # Ridge north of observer
            dem[10][c] = 1200.0
        horizons = compute_dem_horizon_36(
            dem_grid=dem,
            origin_lat=35.00,
            origin_lon=137.50,
            cell_step_deg=0.01,
            observer_lat=35.05,
            observer_lon=137.55,
        )
        if not (horizons[0] > 8.0):
            raise RuntimeError(f"Expected elevated north ridge horizon, got {horizons[0]}")
        if not (horizons[18] < 1.0):
            raise RuntimeError(f"Expected flat south horizon, got {horizons[18]}")

        table_blob = encode_horizon_table([(350500, 1375500, horizons)])
        decoded = decode_horizon_table(table_blob)
        if not (len(decoded) == 1 and decoded[0][0] == 350500):
            raise RuntimeError("Decoded horizon table mismatch")
        (staging / "aichi_horizon_v1.bin").write_bytes(table_blob)

        # 1b. OSM GeoJSON -> Aichi bicycle graph extraction test (motorway excluded, tertiary kept)
        sample_geojson = root / "sample_aichi.geojsonseq"
        sample_geojson.write_text(
            "\n".join(
                [
                    json.dumps(
                        {
                            "type": "Feature",
                            "geometry": {"type": "LineString", "coordinates": [[137.550, 35.090], [137.560, 35.092]]},
                            "properties": {"highway": "motorway", "surface": "asphalt"},
                        }
                    ),
                    json.dumps(
                        {
                            "type": "Feature",
                            "geometry": {"type": "LineString", "coordinates": [[137.550, 35.090], [137.558, 35.091]]},
                            "properties": {"highway": "tertiary", "surface": "asphalt"},
                        }
                    ),
                    json.dumps(
                        {
                            "type": "Feature",
                            "geometry": {"type": "LineString", "coordinates": [[137.558, 35.091], [137.565, 35.095]]},
                            "properties": {"highway": "track", "surface": "gravel"},
                        }
                    ),
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        graph = extract_osm_bicycle_graph_from_geojson(sample_geojson, staging / "aichi_graph_v1.json")
        if len(graph["edges"]) != 2:
            raise RuntimeError(f"Motorway must be filtered; expected 2 edges, got {len(graph['edges'])}")
        if not all(e["highway"] != "motorway" for e in graph["edges"]):
            raise RuntimeError("Motorway edge leaked into bicycle graph")

        # 2. Ed25519 keygen, build, verify
        seed_path, _, pub_hex = keygen_ed25519(key_dir)
        out_zip = root / "aichi_pack_test.zip"
        build_signed_pack(staging, out_zip, seed_path.read_bytes(), "2026.12.01-selftest")
        verified = verify_signed_pack(out_zip, pub_hex)
        if verified["packVersion"] != "2026.12.01-selftest":
            raise RuntimeError("Verified packVersion mismatch")

        # 3. Negative test: tampered payload file MUST fail
        tampered_zip = root / "tampered.zip"
        with zipfile.ZipFile(out_zip, "r") as src, zipfile.ZipFile(tampered_zip, "w") as dst:
            for item in src.infolist():
                body = src.read(item.filename)
                if item.filename == "aichi_graph_v1.json":
                    body = b'{"nodes":[{"evil":true}],"edges":[]}\n'
                dst.writestr(item, body)
        try:
            verify_signed_pack(tampered_zip, pub_hex)
            raise RuntimeError("Tampered pack should have been rejected")
        except ValueError:
            pass

        # 4. Negative test: Zip-Slip traversal entry MUST fail
        slip_zip = root / "slip.zip"
        with zipfile.ZipFile(out_zip, "r") as src, zipfile.ZipFile(slip_zip, "w") as dst:
            for item in src.infolist():
                dst.writestr(item, src.read(item.filename))
            dst.writestr("../evil.txt", b"pwn")
        try:
            verify_signed_pack(slip_zip, pub_hex)
            raise RuntimeError("Zip-Slip pack should have been rejected")
        except ValueError:
            pass

        print("ITIZU_OFFLINE_PACK_SELF_TEST_OK")


def main(argv: Iterable[str] | None = None) -> int:
    from cryptography.exceptions import InvalidSignature

    parser = argparse.ArgumentParser(description="Country Itizu Aichi Offline Pack tool.")
    parser.add_argument("--self-test", action="store_true", help="Run built-in crypto & DEM tests.")
    sub = parser.add_subparsers(dest="cmd")

    p_kg = sub.add_parser("keygen")
    p_kg.add_argument("--out-dir", required=True)

    p_gr = sub.add_parser("build-graph-from-geojson")
    p_gr.add_argument("--geojson", required=True)
    p_gr.add_argument("--out-graph", required=True)
    p_gr.add_argument("--max-nodes", type=int, default=250_000)

    p_hz = sub.add_parser("build-horizon-from-spots")
    p_hz.add_argument("--spots", required=True)
    p_hz.add_argument("--out-bin", required=True)

    p_bd = sub.add_parser("build")
    p_bd.add_argument("--input-dir", required=True)
    p_bd.add_argument("--out-zip", required=True)
    p_bd.add_argument("--seed-file", required=True)
    p_bd.add_argument("--pack-version", required=True)

    p_vf = sub.add_parser("verify")
    p_vf.add_argument("--zip", required=True)
    p_vf.add_argument("--pubkey-hex", required=True)

    args = parser.parse_args(list(argv) if argv is not None else None)
    try:
        if args.self_test:
            run_self_test()
            return 0
        if args.cmd == "keygen":
            seed_path, pub_path, pub_hex = keygen_ed25519(Path(args.out_dir))
            print(f"Generated Ed25519 keypair:\n  seed (0600, keep offline): {seed_path}\n  pub: {pub_path}\n  pubkey_hex: {pub_hex}")
            return 0
        if args.cmd == "build-graph-from-geojson":
            g = extract_osm_bicycle_graph_from_geojson(Path(args.geojson), Path(args.out_graph), max_nodes=args.max_nodes)
            print(f"Extracted Aichi bicycle graph: {len(g['nodes'])} nodes, {len(g['edges'])} edges -> {args.out_graph}")
            return 0
        if args.cmd == "build-horizon-from-spots":
            n = build_horizon_table_from_spots_json(Path(args.spots), Path(args.out_bin))
            print(f"Compiled ITZH0001 horizon table: {n} entries -> {args.out_bin}")
            return 0
        if args.cmd == "build":
            seed_path = Path(args.seed_file)
            if seed_path.is_symlink() or not seed_path.is_file():
                raise ValueError(f"Seed file missing or symlinked: {seed_path}")
            seed_bytes = seed_path.read_bytes()
            if len(seed_bytes) != 32:
                raise ValueError(f"Ed25519 seed file must be exactly 32 bytes, got {len(seed_bytes)}")
            m = build_signed_pack(
                Path(args.input_dir),
                Path(args.out_zip),
                seed_bytes,
                args.pack_version,
            )
            print(f"Built signed pack {args.out_zip} ({len(m['files'])} files, {m['totalUncompressedBytes']} bytes)")
            return 0
        if args.cmd == "verify":
            m = verify_signed_pack(Path(args.zip), args.pubkey_hex)
            print(f"VERIFIED pack {m['packId']} v{m['packVersion']} ({len(m['files'])} files)")
            return 0
    except (ValueError, OSError, zipfile.BadZipFile, json.JSONDecodeError, InvalidSignature) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    parser.print_help()
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
