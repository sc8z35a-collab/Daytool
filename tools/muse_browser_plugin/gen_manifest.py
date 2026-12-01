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
        dirs[:] = sorted(d for d in dirs if d != "__pycache__")
        for fname in sorted(files):
            if fname == "MANIFEST.sha256" or fname.endswith(".pyc"):
                continue
            full = Path(root) / fname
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

    MANIFEST_PATH.write_text(expected, encoding="utf-8")
    print(f"[OK] Wrote {MANIFEST_PATH} ({len(expected.splitlines())} files)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
