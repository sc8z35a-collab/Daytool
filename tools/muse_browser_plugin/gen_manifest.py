#!/usr/bin/env python3
"""Deterministic generator and verifier for MUSE Browser plugin payload MANIFEST.sha256."""

from __future__ import annotations

import argparse
import hashlib
import os
import stat
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
PAYLOAD_DIR = REPO_ROOT / "cash_drive_entries" / "muse_browser_plugin" / "payload"
MANIFEST_PATH = PAYLOAD_DIR / "MANIFEST.sha256"


def compute_manifest_text(payload_dir: Path) -> str:
    if payload_dir.is_symlink():
        raise ValueError(f"Refusing symlinked payload root: {payload_dir}")
    if not payload_dir.is_dir():
        raise ValueError(f"Missing payload directory: {payload_dir}")
    entries: list[str] = []
    for root, dirs, files in os.walk(payload_dir, followlinks=False):
        root_path = Path(root)
        for d in dirs:
            if (root_path / d).is_symlink():
                raise ValueError(f"Refusing symlinked directory in payload: {root_path / d}")
        dirs[:] = sorted(d for d in dirs if d != "__pycache__")
        for fname in sorted(files):
            if fname == "MANIFEST.sha256" or fname.endswith(".pyc"):
                continue
            full = root_path / fname
            if full.is_symlink():
                raise ValueError(f"Refusing symlinked file in payload: {full}")
            if not stat.S_ISREG(full.lstat().st_mode):
                raise ValueError(f"Refusing non-regular file in payload: {full}")
            rel = full.relative_to(payload_dir).as_posix()
            if (
                rel.startswith("*")
                or "\\" in rel
                or any(ord(c) < 0x20 or ord(c) == 0x7F for c in rel)
            ):
                raise ValueError(f"Unsafe filename for MANIFEST.sha256: {rel!r}")
            digest = hashlib.sha256(full.read_bytes()).hexdigest()
            entries.append(f"{digest}  {rel}")
    if not entries:
        raise ValueError(f"No payload files found under {payload_dir}")
    entries.sort(key=lambda line: line.split("  ", 1)[1])
    return "\n".join(entries) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generate or verify payload/MANIFEST.sha256")
    parser.add_argument("--verify", action="store_true", help="Fail if committed MANIFEST.sha256 drifts")
    args = parser.parse_args(argv)

    expected = compute_manifest_text(PAYLOAD_DIR)
    if args.verify:
        if not MANIFEST_PATH.is_file() or MANIFEST_PATH.is_symlink():
            print(f"[ERROR] Missing {MANIFEST_PATH}", file=sys.stderr)
            return 1
        actual = MANIFEST_PATH.read_text(encoding="utf-8")
        if actual != expected:
            print(f"[ERROR] Stale {MANIFEST_PATH}; run python3 tools/muse_browser_plugin/gen_manifest.py", file=sys.stderr)
            return 1
        print(f"[OK] MUSE Browser plugin MANIFEST.sha256 verified ({len(expected.splitlines())} files)")
        return 0

    if MANIFEST_PATH.is_symlink():
        print(f"[ERROR] Refusing symlinked manifest path: {MANIFEST_PATH}", file=sys.stderr)
        return 1
    fd, tmp_name = tempfile.mkstemp(prefix=f".{MANIFEST_PATH.name}.", suffix=".tmp", dir=str(MANIFEST_PATH.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(expected)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp_name, 0o644)
        os.replace(tmp_name, MANIFEST_PATH)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise
    print(f"[OK] Wrote {MANIFEST_PATH} ({len(expected.splitlines())} files)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
