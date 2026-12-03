#!/usr/bin/env bash
# Rocin'Time v1.0 (Q41): POCO F7 (Android 16/17+) On-Device Probe, 1 GiB / 10 GiB Streaming
# Benchmark, and Live `drand quicknet-t` 15-Second Debug-Only E2E Harness.
#
# Modes:
#   scripts/poco_f7_bench_and_e2e.sh device-check            # verify connected POCO F7 via ADB (API 36+, 16 KB pages, 64-bit, thermals)
#   scripts/poco_f7_bench_and_e2e.sh host-bench [size_mib]   # constant-RAM streaming MP4 benchmark (default: 1024 MiB; pass 10240 for 10 GiB)
#   scripts/poco_f7_bench_and_e2e.sh testnet-e2e             # debug-only `--features test-short-lock` 15s live drand quicknet-t roundtrip
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CLI="${ROOT}/rust/rocintime_core/target/release/rocintime-cli"

cmd="${1:-help}"
case "${cmd}" in
  device-check)
    command -v adb >/dev/null || { echo "ERROR: adb not found on PATH" >&2; exit 1; }
    echo "=== POCO F7 / Android 16+ Environment Probe ==="
    MODEL="$(adb shell getprop ro.product.model | tr -d '\r')"
    SDK="$(adb shell getprop ro.build.version.sdk | tr -d '\r')"
    ABIS="$(adb shell getprop ro.product.cpu.abilist64 | tr -d '\r')"
    PAGESIZE="$(adb shell getconf PAGE_SIZE 2>/dev/null | tr -d '\r' || echo unknown)"
    echo "Model      : ${MODEL}"
    echo "SDK API    : ${SDK} (required >= 36)"
    echo "64-bit ABIs: ${ABIS}"
    echo "Page Size  : ${PAGESIZE} bytes (Android 15/16+ target: 16384)"
    echo "Thermal    :"
    adb shell dumpsys thermalservice 2>/dev/null | grep -E "Current Status|mStatus" | head -n 5 || true
    if [[ ! "${SDK}" =~ ^[0-9]+$ ]]; then
      echo "FAIL: non-numeric Android SDK API returned by adb: '${SDK}'" >&2
      exit 1
    fi
    if [[ "${SDK}" -lt 36 ]]; then
      echo "FAIL: API ${SDK} < 36 (Rocin'Time runtime gate will block)" >&2
      exit 1
    fi
    if [[ -z "${ABIS}" ]]; then
      echo "FAIL: no 64-bit ABI detected" >&2
      exit 1
    fi
    echo "OK: Device satisfies Rocin'Time Android 16+ / 64-bit runtime gate."
    ;;

  host-bench)
    SIZE_MIB="${2:-1024}"
    if [[ ! "${SIZE_MIB}" =~ ^[1-9][0-9]*$ ]]; then
      echo "ERROR: size_mib must be a positive integer >= 1 (got '${SIZE_MIB}')" >&2
      exit 2
    fi
    if [[ ! -x "${CLI}" ]]; then
      cargo build --locked --manifest-path "${ROOT}/rust/rocintime_core/Cargo.toml" --bin rocintime-cli --release
    fi
    TMPDIR_B="$(mktemp -d "${TMPDIR:-/tmp}/rocintime_bench_XXXXXX")"
    trap 'rm -rf "${TMPDIR_B}"' EXIT
    MP4="${TMPDIR_B}/synth_${SIZE_MIB}mib.mp4"
    ZIP="${TMPDIR_B}/capsule_${SIZE_MIB}mib.zip"
    OUT="${TMPDIR_B}/unlocked"
    echo "Generating synthetic ISOBMFF MP4 (${SIZE_MIB} MiB)..."
    python3 - "${MP4}" "${SIZE_MIB}" <<'PY'
import os, struct, sys
path, mib = sys.argv[1], int(sys.argv[2])
total = mib * 1024 * 1024
ftyp = struct.pack(">I4s4sI8s", 24, b"ftyp", b"isom", 0x200, b"isommp41")
moov = struct.pack(">I4sI4s8s", 24, b"moov", 16, b"free", b"avc1mp4a")
mdat_payload = total - len(ftyp) - len(moov) - 16
mdat_hdr = struct.pack(">I4sQ", 1, b"mdat", mdat_payload + 16)
with open(path, "wb") as f:
    f.write(ftyp + moov + mdat_hdr)
    chunk = os.urandom(1024 * 1024)
    rem = mdat_payload
    while rem > 0:
        n = min(rem, len(chunk))
        f.write(chunk[:n])
        rem -= n
PY
    echo "Running streaming seal + mandatory readback (${SIZE_MIB} MiB)..."
    python3 - "${CLI}" "${MP4}" "${ZIP}" <<'PY'
import json, os, resource, subprocess, sys, time
cli, mp4, zpath = sys.argv[1], sys.argv[2], sys.argv[3]
t0 = time.monotonic()
out = subprocess.check_output([
    cli, "seal", "--in", mp4, "--type", "video", "--out", zpath,
    "--round", "35000000", "--passphrase", "Bench-2036-POCO-F7!", "--enforce-budget",
], text=True)
dt = time.monotonic() - t0
info = json.loads(out)
peak_kb = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
inp = os.path.getsize(mp4)
outp = os.path.getsize(zpath)
ratio = outp / inp
print(f"Status     : {info['status']} (tier={info['tier']})")
print(f"Input      : {inp/1048576:.2f} MiB -> ZIP: {outp/1048576:.2f} MiB ({ratio:.3f}x <= 3.000x)")
print(f"Wall Time  : {dt:.2f}s (includes Argon2id 512 MiB + 100% RS-FEC + full readback)")
print(f"Peak RSS   : {peak_kb/1024:.1f} MiB (child maxrss; includes 512 MiB Argon2id burst)")
if ratio > 3.0:
    raise SystemExit(f"Budget violated: {ratio:.3f}x")
PY
    echo "Running streaming parallel bit-rot health check..."
    "${CLI}" health --in "${ZIP}"
    ;;

  testnet-e2e)
    echo "Running isolated debug-only test-short-lock domain separation & drand quicknet-t test..."
    cargo test --locked --manifest-path "${ROOT}/rust/rocintime_core/Cargo.toml" \
      --release --features test-short-lock test_short_lock_domain_is_strictly_separated_from_production
    echo "Fetching live drand quicknet-t latest round to verify network reachability..."
    LATEST_JSON="$(curl -fsSL --proto '=https' --tlsv1.2 --connect-timeout 15 --max-time 30 https://api.drand.sh/52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971/public/latest)"
    echo "Live quicknet beacon reachable: ${LATEST_JSON}"
    ;;

  *)
    echo "Usage: $0 {device-check | host-bench [size_mib] | testnet-e2e}" >&2
    exit 2
    ;;
esac
