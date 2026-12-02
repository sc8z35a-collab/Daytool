#!/usr/bin/env python3
"""Refreshes the offline snapshot of Google's Key Attestation revocation list (PQ4 ②).

Bucket PASS 2026 is fully offline, so the strict gate compares the serial numbers of the
hardware attestation chain against a snapshot bundled in the APK. Run this at build time
(CI does it before the release build) to embed the latest list:

    python3 scripts/update_attestation_snapshot.py            # download and write
    python3 scripts/update_attestation_snapshot.py --check    # only validate the file

Source: https://android.googleapis.com/attestation/status (public, no key needed).
"""
import argparse
import datetime
import json
import os
import pathlib
import sys
import urllib.request

URL = "https://android.googleapis.com/attestation/status"
OUT = pathlib.Path(__file__).resolve().parent.parent / "app/android/app/src/main/assets/pass/attestation_revoked_serials.txt"
MAX_RESPONSE_BYTES = 16 * 1024 * 1024  # 16 MiB safety cap
HEX_CHARS = frozenset("0123456789abcdef")


def write(entries: dict) -> int:
    if not isinstance(entries, dict):
        raise ValueError("attestation status 'entries' must be a JSON object")
    serial_set: set[str] = set()
    for k, v in entries.items():
        if not (isinstance(v, dict) and v.get("status") in ("REVOKED", "SUSPENDED")):
            continue
        if not isinstance(k, str):
            raise ValueError(f"non-string serial key: {k!r}")
        norm = k.strip().lower().lstrip("0") or "0"
        if not norm or any(c not in HEX_CHARS for c in norm):
            raise ValueError(f"malformed hex serial in upstream status: {k!r}")
        serial_set.add(norm)
    if not serial_set:
        raise ValueError("refusing to write empty attestation revocation snapshot")
    serials = sorted(serial_set)
    OUT.parent.mkdir(parents=True, exist_ok=True)
    today = datetime.date.today().isoformat()
    lines = [
        "# Bucket PASS 2026: Google Key Attestation revoked / suspended certificate serials",
        f"# snapshot {today} from {URL} ({len(serials)} entries); lowercase hex, no leading zeros",
        *serials,
    ]
    payload = "\n".join(lines) + "\n"
    tmp_path = OUT.with_name(f".{OUT.name}.{os.getpid()}.tmp")
    try:
        tmp_path.write_text(payload, encoding="utf-8")
        os.replace(tmp_path, OUT)
    finally:
        tmp_path.unlink(missing_ok=True)
    return len(serials)


def check() -> int:
    if not OUT.is_file():
        print(f"missing {OUT}", file=sys.stderr)
        return 1
    rows = [l for l in OUT.read_text(encoding="utf-8").splitlines() if l and not l.startswith("#")]
    bad = [r for r in rows if any(c not in HEX_CHARS for c in r)]
    if not rows or bad:
        print(f"invalid snapshot ({len(rows)} rows, {len(bad)} malformed)", file=sys.stderr)
        return 1
    print(f"ok: {len(rows)} revoked serials")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--from-file", help="use a downloaded status JSON instead of the network")
    a = ap.parse_args()
    if a.check:
        return check()
    if a.from_file:
        raw = pathlib.Path(a.from_file).read_bytes()
        if len(raw) > MAX_RESPONSE_BYTES:
            print(f"status file exceeds {MAX_RESPONSE_BYTES} byte safety cap", file=sys.stderr)
            return 1
        data = json.loads(raw.decode("utf-8"))
    else:
        with urllib.request.urlopen(URL, timeout=60) as r:
            raw = r.read(MAX_RESPONSE_BYTES + 1)
            if len(raw) > MAX_RESPONSE_BYTES:
                print(f"upstream response exceeds {MAX_RESPONSE_BYTES} byte safety cap", file=sys.stderr)
                return 1
            data = json.loads(raw.decode("utf-8"))
    if not isinstance(data, dict):
        print("invalid attestation status JSON: root must be an object", file=sys.stderr)
        return 1
    entries = data.get("entries")
    if not isinstance(entries, dict):
        print("invalid attestation status JSON: missing object 'entries'", file=sys.stderr)
        return 1
    n = write(entries)
    print(f"wrote {n} serials to {OUT}")
    return check()


if __name__ == "__main__":
    sys.exit(main())
