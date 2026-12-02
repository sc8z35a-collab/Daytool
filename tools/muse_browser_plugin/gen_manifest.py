#!/usr/bin/env python3
"""Deterministic generator and verifier for MUSE Browser plugin payload MANIFEST.sha256."""

from __future__ import annotations

import argparse
import hashlib
import os
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
PAYLOAD_DIR = REPO_ROOT / "cash_drive_entries" / "muse_browser_plugin" / "payload"
MANIFEST_PATH = PAYLOAD_DIR / "MANIFEST.sha256"


def compute_manifest_text(payload_dir: Path) -> str:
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
            rel = full.relative_to(payload_dir).as_posix()
            digest = hashlib.sha256(full.read_bytes()).hexdigest()
            entries.append(f"{digest}  {rel}")
    entries.sort(key=lambda line: line.split("  ", 1)[1])
    return "\n".join(entries) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generate or verify payload/MANIFEST.sha256")
    parser.add_argument("--verify", action="store_true", help="Fail if committed MANIFEST.sha256 drifts")
    args = parser.parse_args(argv)

    expected = compute_manifest_text(PAYLOAD_DIR)
    if args.verify:
        if not MANIFEST_PATH.is_file():
            print(f"[ERROR] Missing {MANIFEST_PATH}", file=sys.stderr)
            return 1
        actual = MANIFEST_PATH.read_text(encoding="utf-8")
        if actual != expected:
            print(f"[ERROR] Stale {MANIFEST_PATH}; run python3 tools/muse_browser_plugin/gen_manifest.py", file=sys.stderr)
            return 1
        print(f"[OK] MUSE Browser plugin MANIFEST.sha256 verified ({len(expected.splitlines())} files)")
        return 0

    tmp_path = MANIFEST_PATH.with_name(f".{MANIFEST_PATH.name}.{os.getpid()}.tmp")
    try:
        tmp_path.write_text(expected, encoding="utf-8")
        os.replace(tmp_path, MANIFEST_PATH)
    finally:
        tmp_path.unlink(missing_ok=True)
    print(f"[OK] Wrote {MANIFEST_PATH} ({len(expected.splitlines())} files)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
