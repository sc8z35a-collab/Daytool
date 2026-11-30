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
import pathlib
import sys
import urllib.request

URL = "https://android.googleapis.com/attestation/status"
OUT = pathlib.Path(__file__).resolve().parent.parent / "app/android/app/src/main/assets/pass/attestation_revoked_serials.txt"


def write(entries: dict) -> int:
    serials = sorted(
        k.strip().lower().lstrip("0") or "0"
        for k, v in entries.items()
        if isinstance(v, dict) and v.get("status") in ("REVOKED", "SUSPENDED")
    )
    OUT.parent.mkdir(parents=True, exist_ok=True)
    today = datetime.date.today().isoformat()
    lines = [
        "# Bucket PASS 2026: Google Key Attestation revoked / suspended certificate serials",
        f"# snapshot {today} from {URL} ({len(serials)} entries); lowercase hex, no leading zeros",
        *serials,
    ]
    OUT.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return len(serials)


def check() -> int:
    if not OUT.is_file():
        print(f"missing {OUT}", file=sys.stderr)
        return 1
    rows = [l for l in OUT.read_text(encoding="utf-8").splitlines() if l and not l.startswith("#")]
    bad = [r for r in rows if any(c not in "0123456789abcdef" for c in r)]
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
        data = json.loads(pathlib.Path(a.from_file).read_text(encoding="utf-8"))
    else:
        with urllib.request.urlopen(URL, timeout=60) as r:
            data = json.loads(r.read().decode("utf-8"))
    n = write(data.get("entries", {}))
    print(f"wrote {n} serials to {OUT}")
    return check()


if __name__ == "__main__":
    sys.exit(main())
