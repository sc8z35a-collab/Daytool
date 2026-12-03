#!/usr/bin/env python3
"""
Country Itizu — Aichi Rural Spot DB Validator & Compile-Time SHA-256 Pin Generator.

Mirrors DAYTOOL's Secua Z2 / TEPPEKI L15 manifest-pinning pattern
(`scripts/package_plugin.py` -> `plugin_manifest_pin.dart`) so any runtime
tampering with `app/assets/itizu/aichi_spots_v1.json` is detected Fail-Close.

Usage:
  python3 scripts/country_itizu_spot_pin.py          # validate & regenerate Dart pin
  python3 scripts/country_itizu_spot_pin.py --verify # CI gate: validate & verify pin matches
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SPOT_DB_PATH = REPO_ROOT / "app" / "assets" / "itizu" / "aichi_spots_v1.json"
PIN_DART_PATH = (
    REPO_ROOT
    / "app"
    / "lib"
    / "features"
    / "country_itizu"
    / "data"
    / "itizu_spot_pin.dart"
)

# Strict Aichi Prefecture geographic envelope (WGS84)
AICHI_LAT_MIN = 34.55
AICHI_LAT_MAX = 35.45
AICHI_LON_MIN = 136.65
AICHI_LON_MAX = 137.86

# Dense urban Nagoya 16-ward core exclusion bounding box (approximate DID urban center)
NAGOYA_CORE_LAT_MIN = 35.06
NAGOYA_CORE_LAT_MAX = 35.25
NAGOYA_CORE_LON_MIN = 136.82
NAGOYA_CORE_LON_MAX = 137.04

# Ferry-required Mikawa Bay islands (Shinojima, Himakajima, Sakushima) exclusion boxes
ISLAND_EXCLUSION_BOXES = [
    ("篠島・日間賀島", 34.65, 34.72, 136.98, 137.05),
    ("佐久島", 34.70, 34.75, 137.02, 137.07),
]

ALLOWED_AREA_GROUPS = {
    "okumikawa",
    "toyota_mountain",
    "okazaki_nukata",
    "nishio_gamagori",
    "atsumi_toyohashi",
    "chita_south",
    "owari_rural",
}

ALLOWED_SURFACES = {"paved", "mixed"}

MIN_SPOT_COUNT = 100
MAX_SPOT_COUNT = 250
MIN_INTER_SPOT_DISTANCE_M = 400.0


def _is_finite_number(val: object) -> bool:
    return isinstance(val, (int, float)) and not isinstance(val, bool) and math.isfinite(val)


def haversine_m(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    r = 6371008.8
    phi1 = math.radians(lat1)
    phi2 = math.radians(lat2)
    dphi = math.radians(lat2 - lat1)
    dl = math.radians(lon2 - lon1)
    a = math.sin(dphi / 2.0) ** 2 + math.cos(phi1) * math.cos(phi2) * math.sin(dl / 2.0) ** 2
    a = max(0.0, min(1.0, a))
    return 2.0 * r * math.atan2(math.sqrt(a), math.sqrt(1.0 - a))


def validate_spot_db(raw_bytes: bytes) -> tuple[dict, str]:
    sha256_hex = hashlib.sha256(raw_bytes).hexdigest()
    data = json.loads(raw_bytes.decode("utf-8"))
    if not isinstance(data, dict):
        raise ValueError("Spot DB JSON root must be an object")

    schema_ver = data.get("schemaVersion")
    if isinstance(schema_ver, bool) or schema_ver != 1:
        raise ValueError(f"Unexpected schemaVersion: {schema_ver}")
    if data.get("prefecture") != "Aichi":
        raise ValueError(f"Expected prefecture 'Aichi', got: {data.get('prefecture')}")

    spots = data.get("spots")
    if not isinstance(spots, list):
        raise ValueError("'spots' must be a list")
    if not (MIN_SPOT_COUNT <= len(spots) <= MAX_SPOT_COUNT):
        raise ValueError(
            f"Spot count {len(spots)} outside expected [{MIN_SPOT_COUNT}, {MAX_SPOT_COUNT}]"
        )

    seen_ids: set[str] = set()
    coords: list[tuple[str, float, float]] = []

    for idx, spot in enumerate(spots):
        if not isinstance(spot, dict):
            raise ValueError(f"Spot #{idx} must be an object")

        sid = spot.get("id")
        if not isinstance(sid, str) or not sid.startswith("aichi_"):
            raise ValueError(f"Spot #{idx} has invalid id: {sid!r}")
        if sid in seen_ids:
            raise ValueError(f"Duplicate spot id: {sid}")
        seen_ids.add(sid)

        for field in ("name", "municipality", "areaGroup", "surfaceHint", "note"):
            val = spot.get(field)
            if not isinstance(val, str) or not val.strip():
                raise ValueError(f"Spot {sid} missing non-empty string field '{field}'")

        if spot["areaGroup"] not in ALLOWED_AREA_GROUPS:
            raise ValueError(f"Spot {sid} has unknown areaGroup: {spot['areaGroup']}")
        if spot["surfaceHint"] not in ALLOWED_SURFACES:
            raise ValueError(f"Spot {sid} has unknown surfaceHint: {spot['surfaceHint']}")

        lat = spot.get("lat")
        lon = spot.get("lon")
        elev = spot.get("elevationM")
        if not _is_finite_number(lat) or not _is_finite_number(lon):
            raise ValueError(f"Spot {sid} has non-numeric coordinates")
        if not _is_finite_number(elev) or not (-5 <= elev <= 1450):
            raise ValueError(f"Spot {sid} has implausible elevationM: {elev}")

        if not (AICHI_LAT_MIN <= lat <= AICHI_LAT_MAX and AICHI_LON_MIN <= lon <= AICHI_LON_MAX):
            raise ValueError(f"Spot {sid} ({lat}, {lon}) outside Aichi bounds")

        if (
            NAGOYA_CORE_LAT_MIN <= lat <= NAGOYA_CORE_LAT_MAX
            and NAGOYA_CORE_LON_MIN <= lon <= NAGOYA_CORE_LON_MAX
        ):
            raise ValueError(f"Spot {sid} ({lat}, {lon}) falls inside urban Nagoya core")

        for isl_name, la0, la1, lo0, lo1 in ISLAND_EXCLUSION_BOXES:
            if la0 <= lat <= la1 and lo0 <= lon <= lo1:
                raise ValueError(f"Spot {sid} falls inside excluded ferry island box ({isl_name})")

        for flag in ("isNonDid", "publicRoadSnapped", "expresswayExcluded"):
            if spot.get(flag) is not True:
                raise ValueError(f"Spot {sid} must have {flag} == true")
        if spot.get("ferryRequired") is not False:
            raise ValueError(f"Spot {sid} must have ferryRequired == false")

        horizon = spot.get("horizonProfileDeg")
        if not isinstance(horizon, list) or len(horizon) != 36:
            raise ValueError(f"Spot {sid} must have 36-bin horizonProfileDeg (10-deg steps)")
        for h in horizon:
            if not _is_finite_number(h) or not (0.0 <= h <= 75.0):
                raise ValueError(f"Spot {sid} has out-of-range horizon angle: {h}")

        coords.append((sid, float(lat), float(lon)))

    # Ensure spots are spatially distinct (> MIN_INTER_SPOT_DISTANCE_M) so 300m rings never collide.
    for i in range(len(coords)):
        sid_a, la_a, lo_a = coords[i]
        for j in range(i + 1, len(coords)):
            sid_b, la_b, lo_b = coords[j]
            d = haversine_m(la_a, lo_a, la_b, lo_b)
            if d < MIN_INTER_SPOT_DISTANCE_M:
                raise ValueError(
                    f"Spots {sid_a} and {sid_b} are only {d:.1f}m apart (< {MIN_INTER_SPOT_DISTANCE_M}m)"
                )

    return data, sha256_hex


import os
import re
import tempfile

DATASET_VERSION_RE = re.compile(r"^[0-9A-Za-z._-]{1,64}$")


def _atomic_write_text(path: Path, text: str) -> None:
    if path.is_symlink():
        raise ValueError(f"Refusing to overwrite symlink: {path}")
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(text.encode("utf-8"))
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def render_pin_dart(sha256_hex: str, spot_count: int, dataset_version: str) -> str:
    if not re.fullmatch(r"[0-9a-f]{64}", sha256_hex):
        raise ValueError(f"Invalid sha256_hex: {sha256_hex!r}")
    if isinstance(spot_count, bool) or not isinstance(spot_count, int) or spot_count < 0:
        raise ValueError(f"Invalid spot_count: {spot_count!r}")
    if not isinstance(dataset_version, str) or not DATASET_VERSION_RE.fullmatch(dataset_version):
        raise ValueError(f"Invalid datasetVersion for Dart string pin: {dataset_version!r}")
    return (
        "// GENERATED BY scripts/country_itizu_spot_pin.py — DO NOT EDIT MANUALLY.\n"
        "// Secua Z2 / TEPPEKI L15: build-time SHA-256 root pin for assets/itizu/aichi_spots_v1.json.\n"
        f"const String kExpectedItizuSpotDbSha256 = '{sha256_hex}';\n"
        f"const int kExpectedItizuSpotCount = {spot_count};\n"
        f"const String kExpectedItizuSpotDatasetVersion = '{dataset_version}';\n"
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate Country Itizu Aichi spot DB and pin.")
    parser.add_argument(
        "--verify",
        action="store_true",
        help="Verify that the committed Dart pin matches assets/itizu/aichi_spots_v1.json.",
    )
    args = parser.parse_args()

    if SPOT_DB_PATH.is_symlink() or not SPOT_DB_PATH.is_file():
        print(f"ERROR: Spot DB missing or symlinked at {SPOT_DB_PATH}", file=sys.stderr)
        return 1

    try:
        raw_bytes = SPOT_DB_PATH.read_bytes()
        data, sha256_hex = validate_spot_db(raw_bytes)
        spot_count = len(data["spots"])
        raw_version = data.get("datasetVersion", "1.0.0")
        if not isinstance(raw_version, str):
            raise ValueError(f"datasetVersion must be a string, got {type(raw_version).__name__}")
        expected_dart = render_pin_dart(sha256_hex, spot_count, raw_version)
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, OSError) as exc:
        print(f"ERROR: Invalid Spot DB: {exc}", file=sys.stderr)
        return 1

    if args.verify:
        if PIN_DART_PATH.is_symlink() or not PIN_DART_PATH.is_file():
            print(f"ERROR: Pin file missing or symlinked at {PIN_DART_PATH}", file=sys.stderr)
            return 1
        try:
            actual_dart = PIN_DART_PATH.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError) as exc:
            print(f"ERROR: Unable to read pin file {PIN_DART_PATH}: {exc}", file=sys.stderr)
            return 1
        if actual_dart != expected_dart:
            print(
                "ERROR: itizu_spot_pin.dart is out of date! Run `python3 scripts/country_itizu_spot_pin.py`.",
                file=sys.stderr,
            )
            return 1
        print(
            f"ITIZU_SPOT_DB_VERIFIED: {spot_count} rural Aichi spots, sha256={sha256_hex[:16]}..."
        )
        return 0

    try:
        _atomic_write_text(PIN_DART_PATH, expected_dart)
    except (ValueError, OSError) as exc:
        print(f"ERROR: Unable to write pin file {PIN_DART_PATH}: {exc}", file=sys.stderr)
        return 1
    print(
        f"Wrote {PIN_DART_PATH.relative_to(REPO_ROOT)} ({spot_count} spots, sha256={sha256_hex})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
