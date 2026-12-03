#!/usr/bin/env python3
"""Deterministic packager and integrity verifier for DAYTOOL Cash Drive APP.

Reads declarative `cash_drive_entries/<entry_id>/entry.yaml` entries (skipping
directories prefixed with `_` such as `_template`), validates schema, license
compatibility (GNU GPL v3.0 boundary), forbidden binaries (.so/.dex/.jar/.apk),
path safety, and size limits, then emits:

  1. Deterministic per-entry `.cdpak` archives under `app/assets/cash_drive/entries/`
     (one archive per entry keeps Secua Z2 L3 APK ZIP scanning O(entry_count)).
  2. Deterministic `app/assets/cash_drive/manifest.json` with per-entry & per-file
     SHA-256 digests (0 entries emits an empty verified manifest).
  3. Build-time SHA-256 root pin in
     `app/lib/features/cash_drive/cash_drive_manifest_pin.dart`.

Usage:
  python3 scripts/package_cash_drive.py           # Generate artifacts + pin
  python3 scripts/package_cash_drive.py --verify  # CI verification (no writes)
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import zipfile
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
ENTRIES_SRC_DIR = REPO_ROOT / "cash_drive_entries"
OUT_ASSETS_DIR = REPO_ROOT / "app" / "assets" / "cash_drive"
OUT_ENTRIES_DIR = OUT_ASSETS_DIR / "entries"
OUT_MANIFEST_PATH = OUT_ASSETS_DIR / "manifest.json"
OUT_PIN_DART_PATH = (
    REPO_ROOT / "app" / "lib" / "features" / "cash_drive" / "cash_drive_manifest_pin.dart"
)

SCHEMA_VERSION = 1
FIXED_ZIP_TIME = (2026, 1, 1, 0, 0, 0)

ENTRY_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,31}$")
ALLOWED_CATEGORIES = {"homemade_game", "shelved_app", "prototype"}
ALLOWED_RUNTIMES = {"web_sandbox", "flutter_module"}
ALLOWED_STATUSES = {"alpha", "incomplete", "frozen", "known_broken", "experimental"}
ALLOWED_ORIENTATIONS = {"adaptive", "portrait", "landscape"}
ALLOWED_TARGET_FPS = {30, 60, 120}
# GPL-3.0 compatible licenses allowed inside the GPL-3.0 DAYTOOL APK (Q6:A).
ALLOWED_LICENSES = {
    "GPL-3.0-or-later",
    "GPL-3.0-only",
    "MIT",
    "BSD-3-Clause",
    "BSD-2-Clause",
    "Apache-2.0",
    "ISC",
    "CC0-1.0",
    "Unlicense",
    "Zlib",
}
# Per-entry native binaries & dynamic DEX/APK payloads are strictly banned (Q18:A / L3).
FORBIDDEN_EXTENSIONS = {
    ".so",
    ".dex",
    ".odex",
    ".vdex",
    ".art",
    ".jar",
    ".apk",
    ".aab",
    ".exe",
    ".dll",
    ".dylib",
}
MAX_ENTRY_FILES = 4096
MAX_SINGLE_FILE_BYTES = 128 * 1024 * 1024  # 128 MiB
MAX_ENTRY_TOTAL_BYTES = 512 * 1024 * 1024  # 512 MiB


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def parse_simple_yaml(text: str) -> dict[str, Any]:
    """Minimal dependency-free YAML subset parser for entry.yaml.

    Supports flat keys, 2-level nested mappings (`post_mortem`, `capabilities`),
    string/int/bool scalars, and string lists (`- item`). Avoids requiring PyYAML
    in minimal CI containers while remaining deterministic.
    """
    try:
        import yaml  # type: ignore

        loaded = yaml.safe_load(text)
        if not isinstance(loaded, dict):
            raise ValueError("entry.yaml root must be a mapping")
        return loaded
    except ModuleNotFoundError:
        pass

    root: dict[str, Any] = {}
    stack: list[tuple[int, Any]] = [(-1, root)]
    lines = text.splitlines()
    idx = 0
    while idx < len(lines):
        raw = lines[idx]
        idx += 1
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        leading = raw[: len(raw) - len(raw.lstrip())]
        if "\t" in leading:
            raise ValueError(f"Tab indentation is not allowed in YAML: {raw!r}")
        indent = len(raw) - len(raw.lstrip(" "))
        while len(stack) > 1 and indent <= stack[-1][0]:
            stack.pop()
        container = stack[-1][1]

        if stripped.startswith("- "):
            if not isinstance(container, list):
                raise ValueError(f"Unexpected list item: {raw}")
            container.append(_parse_scalar(stripped[2:].strip()))
            continue

        if ":" not in stripped:
            raise ValueError(f"Invalid YAML line: {raw}")
        key, rest = stripped.split(":", 1)
        key = key.strip()
        val_str = _strip_inline_comment(rest.strip())
        if not isinstance(container, dict):
            raise ValueError(f"Expected mapping for key {key}")
        if val_str == "":
            # Peek next non-empty line to distinguish nested dict vs list
            next_is_list = False
            for peek in lines[idx:]:
                ps = peek.strip()
                if not ps or ps.startswith("#"):
                    continue
                next_is_list = ps.startswith("- ")
                break
            child: Any = [] if next_is_list else {}
            container[key] = child
            stack.append((indent, child))
        else:
            container[key] = _parse_scalar(val_str)
    return root


def _strip_inline_comment(val: str) -> str:
    if not val:
        return ""
    if val[0] in ("'", '"'):
        q = val[0]
        i = 1
        while i < len(val):
            if q == '"' and val[i] == "\\":
                i += 2
                continue
            if val[i] == q:
                return val[: i + 1]
            i += 1
        return val
    hash_pos = val.find(" #")
    if hash_pos != -1:
        return val[:hash_pos].strip()
    return val


def _parse_scalar(val: str) -> Any:
    val = _strip_inline_comment(val)
    if val in ("true", "True"):
        return True
    if val in ("false", "False"):
        return False
    if val in ("null", "~", ""):
        return ""
    if val[0] in ('"', "'"):
        if len(val) < 2 or val[-1] != val[0]:
            raise ValueError(f"Unterminated quoted YAML scalar: {val!r}")
        inner = val[1:-1]
        if val[0] == '"':
            return inner.replace('\\"', '"').replace("\\\\", "\\")
        return inner
    if val == "[]":
        return []
    if re.fullmatch(r"-?[0-9]+", val):
        return int(val)
    return val


def _require_strict_int(raw: Any, label: str) -> int:
    if isinstance(raw, bool) or not isinstance(raw, int):
        raise ValueError(f"{label} must be an integer, got {raw!r}")
    return raw


def _atomic_write_bytes(path: Path, data: bytes) -> None:
    import tempfile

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


def validate_entry_spec(spec: dict[str, Any], folder_name: str) -> dict[str, Any]:
    entry_id = str(spec.get("id", "")).strip()
    if not ENTRY_ID_RE.fullmatch(entry_id):
        raise ValueError(f"Invalid entry id '{entry_id}' (must match {ENTRY_ID_RE.pattern})")
    if entry_id != folder_name:
        raise ValueError(f"Entry id '{entry_id}' must match directory name '{folder_name}'")

    title = str(spec.get("title", "")).strip()
    if not title or len(title) > 80:
        raise ValueError(f"[{entry_id}] title must be 1..80 chars")

    version = str(spec.get("version", "0.1.0")).strip()
    if not version or len(version) > 32 or not re.fullmatch(r"[0-9A-Za-z._+-]+", version):
        raise ValueError(f"[{entry_id}] invalid version '{version}'")
    category = str(spec.get("category", "")).strip()
    if category not in ALLOWED_CATEGORIES:
        raise ValueError(f"[{entry_id}] invalid category '{category}'")

    runtime = str(spec.get("runtime", "")).strip()
    if runtime not in ALLOWED_RUNTIMES:
        raise ValueError(f"[{entry_id}] invalid runtime '{runtime}'")

    status = str(spec.get("status", "")).strip()
    if status not in ALLOWED_STATUSES:
        raise ValueError(f"[{entry_id}] invalid status '{status}'")

    lic = str(spec.get("license", "")).strip()
    if lic not in ALLOWED_LICENSES:
        raise ValueError(
            f"[{entry_id}] license '{lic}' is not in GPL-3.0 compatible allowlist"
        )

    entrypoint = str(spec.get("entrypoint", "")).strip()
    ep_parts = entrypoint.split("/")
    if (
        not entrypoint
        or entrypoint.startswith("/")
        or entrypoint.endswith("/")
        or "\\" in entrypoint
        or any(p in ("", ".", "..") for p in ep_parts)
    ):
        raise ValueError(f"[{entry_id}] invalid entrypoint '{entrypoint}'")

    pm = spec.get("post_mortem") or {}
    if not isinstance(pm, dict):
        raise ValueError(f"[{entry_id}] post_mortem must be a mapping")
    known_issues = pm.get("known_issues") or []
    if not isinstance(known_issues, list):
        raise ValueError(f"[{entry_id}] post_mortem.known_issues must be a list")

    caps = spec.get("capabilities") or {}
    if not isinstance(caps, dict):
        raise ValueError(f"[{entry_id}] capabilities must be a mapping")
    wasm = caps.get("wasm", False)
    failure_capsule = caps.get("failure_capsule", False)
    if not isinstance(wasm, bool) or not isinstance(failure_capsule, bool):
        raise ValueError(f"[{entry_id}] capabilities.wasm and failure_capsule must be booleans")
    target_fps = _require_strict_int(caps.get("target_fps", 60), f"[{entry_id}] target_fps")
    if target_fps not in ALLOWED_TARGET_FPS:
        raise ValueError(f"[{entry_id}] target_fps must be one of {sorted(ALLOWED_TARGET_FPS)}")
    orientation = str(caps.get("orientation", "adaptive")).strip()
    if orientation not in ALLOWED_ORIENTATIONS:
        raise ValueError(f"[{entry_id}] invalid orientation '{orientation}'")
    max_memory_mb = _require_strict_int(caps.get("max_memory_mb", 256), f"[{entry_id}] max_memory_mb")
    max_save_mb = _require_strict_int(caps.get("max_save_mb", 16), f"[{entry_id}] max_save_mb")
    if not (16 <= max_memory_mb <= 2048):
        raise ValueError(f"[{entry_id}] max_memory_mb out of range (16..2048)")
    if not (1 <= max_save_mb <= 128):
        raise ValueError(f"[{entry_id}] max_save_mb out of range (1..128)")
    shelved_year = _require_strict_int(pm.get("shelved_year", 2026), f"[{entry_id}] shelved_year")

    return {
        "id": entry_id,
        "title": title,
        "version": version,
        "category": category,
        "runtime": runtime,
        "status": status,
        "license": lic,
        "thirdPartyNotices": str(spec.get("third_party_notices", "")).strip(),
        "entrypoint": entrypoint,
        "postMortem": {
            "summary": str(pm.get("summary", "")).strip(),
            "knownIssues": [str(x).strip() for x in known_issues if str(x).strip()],
            "shelvedYear": shelved_year,
        },
        "capabilities": {
            "wasm": wasm,
            "failureCapsule": failure_capsule,
            "targetFps": target_fps,
            "orientation": orientation,
            "maxMemoryMb": max_memory_mb,
            "maxSaveMb": max_save_mb,
        },
    }


def build_cdpak_bytes(entry_dir: Path, entry_meta: dict[str, Any]) -> tuple[bytes, dict[str, Any]]:
    """Packages `payload/` inside `entry_dir` into a deterministic .cdpak ZIP."""
    payload_dir = entry_dir / "payload"
    entry_id = entry_meta["id"]
    files_index: list[dict[str, Any]] = []
    total_bytes = 0

    import io

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, mode="w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        if payload_dir.is_symlink():
            raise ValueError(f"[{entry_id}] payload directory must not be a symlink")
        if payload_dir.is_dir():
            rel_paths: list[Path] = []
            for root, dirs, files in os.walk(payload_dir, followlinks=False):
                for d in dirs:
                    dpath = Path(root) / d
                    if dpath.is_symlink():
                        raise ValueError(f"[{entry_id}] symlinked directories are forbidden: {dpath}")
                dirs[:] = sorted(d for d in dirs if d != "__pycache__")
                files.sort()
                for fname in files:
                    if fname.endswith(".pyc"):
                        continue
                    full = Path(root) / fname
                    if full.is_symlink():
                        raise ValueError(f"[{entry_id}] symlinks are forbidden: {full}")
                    rel = full.relative_to(payload_dir)
                    rel_paths.append(rel)
            if len(rel_paths) > MAX_ENTRY_FILES:
                raise ValueError(f"[{entry_id}] file count exceeds {MAX_ENTRY_FILES}")

            for rel in sorted(rel_paths, key=lambda p: p.as_posix()):
                posix = rel.as_posix()
                if posix == "__cdpak_index.json":
                    raise ValueError(f"[{entry_id}] reserved payload filename forbidden: {posix}")
                if ".." in rel.parts or posix.startswith("/"):
                    raise ValueError(f"[{entry_id}] unsafe relative path: {posix}")
                ext = rel.suffix.lower()
                if ext in FORBIDDEN_EXTENSIONS:
                    raise ValueError(
                        f"[{entry_id}] forbidden binary extension '{ext}' in {posix} (Q18:A / L3)"
                    )
                if ext == ".wasm" and not entry_meta["capabilities"]["wasm"]:
                    raise ValueError(
                        f"[{entry_id}] .wasm file '{posix}' requires capabilities.wasm: true"
                    )
                data = (payload_dir / rel).read_bytes()
                if len(data) > MAX_SINGLE_FILE_BYTES:
                    raise ValueError(f"[{entry_id}] file exceeds single-file cap: {posix}")
                total_bytes += len(data)
                if total_bytes > MAX_ENTRY_TOTAL_BYTES:
                    raise ValueError(f"[{entry_id}] total payload exceeds cap")

                zi = zipfile.ZipInfo(filename=posix, date_time=FIXED_ZIP_TIME)
                zi.compress_type = zipfile.ZIP_DEFLATED
                zi.external_attr = 0o644 << 16
                zf.writestr(zi, data)
                files_index.append(
                    {
                        "path": posix,
                        "sizeBytes": len(data),
                        "sha256": sha256_bytes(data),
                    }
                )

        if entry_meta["runtime"] == "web_sandbox":
            ep = entry_meta["entrypoint"]
            if not any(f["path"] == ep for f in files_index):
                raise ValueError(f"[{entry_id}] web_sandbox entrypoint '{ep}' missing in payload/")

        index_bytes = (
            json.dumps(
                {"entryId": entry_id, "schemaVersion": SCHEMA_VERSION, "files": files_index},
                ensure_ascii=False,
                indent=2,
                sort_keys=True,
            ).encode("utf-8")
            + b"\n"
        )
        zi_idx = zipfile.ZipInfo(filename="__cdpak_index.json", date_time=FIXED_ZIP_TIME)
        zi_idx.compress_type = zipfile.ZIP_DEFLATED
        zi_idx.external_attr = 0o644 << 16
        zf.writestr(zi_idx, index_bytes)

    raw_pak = buf.getvalue()
    pak_info = {
        "assetPath": f"assets/cash_drive/entries/{entry_id}.cdpak",
        "sizeBytes": len(raw_pak),
        "uncompressedBytes": total_bytes,
        "fileCount": len(files_index),
        "sha256": sha256_bytes(raw_pak),
    }
    return raw_pak, pak_info


def render_pin_dart(manifest_sha256: str, entry_count: int) -> str:
    return (
        "// GENERATED BY scripts/package_cash_drive.py — DO NOT EDIT MANUALLY.\n"
        "// Secua Z2 / TEPPEKI L15 parity: build-time SHA-256 root pin for\n"
        "// assets/cash_drive/manifest.json.\n"
        f"const String kExpectedCashDriveManifestSha256 = '{manifest_sha256}';\n"
        f"const int kExpectedCashDriveEntryCount = {entry_count};\n"
    )


def build_all(src_dir: Path) -> tuple[bytes, str, dict[str, bytes]]:
    entries_manifest: list[dict[str, Any]] = []
    pak_map: dict[str, bytes] = {}

    if src_dir.is_symlink():
        raise ValueError(f"Refusing symlinked Cash Drive source directory: {src_dir}")
    if src_dir.is_dir():
        for child in sorted(src_dir.iterdir(), key=lambda p: p.name):
            if child.name.startswith("_") or child.name.startswith("."):
                continue
            if child.is_symlink():
                raise ValueError(f"Refusing symlinked Cash Drive entry: {child}")
            if not child.is_dir():
                continue
            yaml_path = child / "entry.yaml"
            if yaml_path.is_symlink() or not yaml_path.is_file():
                raise ValueError(f"Missing or symlinked entry.yaml in {child}")
            spec = parse_simple_yaml(yaml_path.read_text(encoding="utf-8"))
            meta = validate_entry_spec(spec, child.name)
            pak_bytes, pak_info = build_cdpak_bytes(child, meta)
            meta["package"] = pak_info
            entries_manifest.append(meta)
            pak_map[f"{meta['id']}.cdpak"] = pak_bytes

    manifest_obj = {
        "schemaVersion": SCHEMA_VERSION,
        "entryCount": len(entries_manifest),
        "entries": entries_manifest,
    }
    manifest_bytes = (
        json.dumps(manifest_obj, ensure_ascii=False, indent=2, sort_keys=False).encode("utf-8")
        + b"\n"
    )
    manifest_sha = sha256_bytes(manifest_bytes)
    pin_dart = render_pin_dart(manifest_sha, len(entries_manifest))
    return manifest_bytes, pin_dart, pak_map


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="DAYTOOL Cash Drive deterministic packager")
    parser.add_argument(
        "--verify",
        action="store_true",
        help="Verify committed assets/cash_drive and Dart root pin match source deterministically",
    )
    parser.add_argument(
        "--src-dir",
        type=Path,
        default=ENTRIES_SRC_DIR,
        help="Source entries directory (default: cash_drive_entries/)",
    )
    args = parser.parse_args(argv)

    manifest_bytes, pin_dart, pak_map = build_all(args.src_dir)
    manifest_sha = sha256_bytes(manifest_bytes)

    if args.verify:
        errors: list[str] = []
        if OUT_MANIFEST_PATH.is_symlink() or not OUT_MANIFEST_PATH.is_file():
            errors.append(f"Missing or symlinked {OUT_MANIFEST_PATH}")
        elif OUT_MANIFEST_PATH.read_bytes() != manifest_bytes:
            errors.append(f"Stale manifest.json (expected SHA-256 {manifest_sha})")

        if OUT_PIN_DART_PATH.is_symlink() or not OUT_PIN_DART_PATH.is_file():
            errors.append(f"Missing or symlinked {OUT_PIN_DART_PATH}")
        elif OUT_PIN_DART_PATH.read_text(encoding="utf-8") != pin_dart:
            errors.append(f"Stale Dart root pin: {OUT_PIN_DART_PATH}")

        expected_paks = set(pak_map.keys())
        if OUT_ENTRIES_DIR.is_symlink():
            errors.append(f"Symlinked Cash Drive entries directory: {OUT_ENTRIES_DIR}")
            existing_paks = set()
        elif OUT_ENTRIES_DIR.is_dir():
            existing_entries = [p for p in OUT_ENTRIES_DIR.iterdir()]
            stray = [p.name for p in existing_entries if not p.name.endswith(".cdpak")]
            if stray:
                errors.append(f"Unexpected non-.cdpak files in {OUT_ENTRIES_DIR}: {sorted(stray)}")
            existing_paks = {p.name for p in existing_entries if p.name.endswith(".cdpak")}
        else:
            existing_paks = set()
        if existing_paks != expected_paks:
            errors.append(
                f"Unexpected .cdpak set: found={sorted(existing_paks)} expected={sorted(expected_paks)}"
            )
        for name, expected_bytes in sorted(pak_map.items()):
            p = OUT_ENTRIES_DIR / name
            if p.is_symlink() or not p.is_file() or p.read_bytes() != expected_bytes:
                errors.append(f"Stale, symlinked, or corrupted .cdpak: {p}")

        if errors:
            for err in errors:
                print(f"[ERROR] {err}", file=sys.stderr)
            return 1
        print(
            f"[OK] Cash Drive manifest verified (entries={len(pak_map)}, sha256={manifest_sha})"
        )
        return 0

    OUT_ASSETS_DIR.mkdir(parents=True, exist_ok=True)
    OUT_ENTRIES_DIR.mkdir(parents=True, exist_ok=True)
    # Remove stale .cdpak files no longer in source
    for old in OUT_ENTRIES_DIR.glob("*.cdpak"):
        if old.name not in pak_map:
            old.unlink()
    for name, data in sorted(pak_map.items()):
        _atomic_write_bytes(OUT_ENTRIES_DIR / name, data)

    _atomic_write_bytes(OUT_MANIFEST_PATH, manifest_bytes)
    _atomic_write_bytes(OUT_PIN_DART_PATH, pin_dart.encode("utf-8"))
    print(
        f"[OK] Generated Cash Drive assets (entries={len(pak_map)}, sha256={manifest_sha})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
