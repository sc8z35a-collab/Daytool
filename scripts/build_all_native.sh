#!/usr/bin/env bash
# Builds and 16 KB ELF-verifies ALL native Android libraries and WASI assets across DAYTOOL:
#   1. Bucket PASS 2026 + Cash Drive snapshot codec (libpass_core.so, 3 ABIs)
#   2. Rocin'Time v1.0 (librocintime_core.so, 64-bit ABIs + wasm32-wasip2 decryptor.wasm)
#   3. DAYTOOL Radio (libradio_core.so + libonnxruntime.so 1.32.0, 64-bit ABIs)
#
# Usage:
#   scripts/build_all_native.sh                     # build all native .so + decryptor.wasm
#   scripts/build_all_native.sh --with-studio-packs # also fetch/verify Standard 16-bit + Ultra 24-bit .rdpk into APK assets
#   scripts/build_all_native.sh --verify-only       # verify existing .so & decryptor.wasm
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VERIFY_ONLY=0
WITH_STUDIO_PACKS=0
LOCAL_PACK_DIR=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --verify-only)
      VERIFY_ONLY=1
      shift
      ;;
    --with-studio-packs)
      WITH_STUDIO_PACKS=1
      shift
      ;;
    --local-pack-dir)
      if [[ $# -lt 2 || -z "${2}" ]]; then
        echo "Usage: $0 [--verify-only] [--with-studio-packs] [--local-pack-dir DIR]" >&2
        exit 2
      fi
      LOCAL_PACK_DIR="$2"
      if [[ ! -d "${LOCAL_PACK_DIR}" ]]; then
        echo "::error::--local-pack-dir is not a directory: ${LOCAL_PACK_DIR}" >&2
        exit 2
      fi
      WITH_STUDIO_PACKS=1
      shift 2
      ;;
    *)
      echo "Usage: $0 [--verify-only] [--with-studio-packs] [--local-pack-dir DIR]" >&2
      exit 2
      ;;
  esac
done

if [[ "${VERIFY_ONLY}" -eq 1 ]]; then
  "${ROOT}/scripts/build_pass_core.sh" --verify-only
  "${ROOT}/scripts/build_rocintime_core.sh" --verify-only
  if [[ ! -s "${ROOT}/app/android/app/src/main/assets/rocintime/decryptor.wasm" ]]; then
    echo "::error::missing or empty decryptor.wasm" >&2
    exit 1
  fi
  "${ROOT}/scripts/build_radio_core.sh" --verify-only
  "${ROOT}/scripts/build_sim_core.sh" --verify-only
  echo "ALL_DAYTOOL_NATIVE_ARTIFACTS_VERIFIED"
  exit 0
fi

echo "=== [1/4] Building Bucket PASS 2026 + Cash Drive native core (libpass_core.so) ==="
if rustup toolchain list 2>/dev/null | grep -q '^1\.100\.0-'; then
  RUSTUP_TOOLCHAIN=1.100.0 "${ROOT}/scripts/build_pass_core.sh"
else
  "${ROOT}/scripts/build_pass_core.sh"
fi

echo "=== [2/4] Building Rocin'Time v1.0 native core (librocintime_core.so + decryptor.wasm) ==="
"${ROOT}/scripts/build_rocintime_core.sh"
"${ROOT}/scripts/build_rocintime_core.sh" --wasm
mkdir -p "${ROOT}/app/android/app/src/main/assets/rocintime"
WASM_SRC="${ROOT}/rust/rocintime_core/target/wasm32-wasip2/release/rocintime_wasm.wasm"
WASM_DST="${ROOT}/app/android/app/src/main/assets/rocintime/decryptor.wasm"
if [[ ! -s "${WASM_SRC}" ]]; then
  echo "::error::missing or empty built WASM: ${WASM_SRC}" >&2
  exit 1
fi
WASM_TMP="$(mktemp "${WASM_DST}.tmp.XXXXXX")"
trap 'rm -f "${WASM_TMP}"' EXIT
cp -f "${WASM_SRC}" "${WASM_TMP}"
mv -f "${WASM_TMP}" "${WASM_DST}"
trap - EXIT

echo "=== [3/4] Building DAYTOOL Radio native core (libradio_core.so + libonnxruntime.so 1.32.0) ==="
"${ROOT}/scripts/build_radio_core.sh"

echo "=== [4/4] Building SimBench v1.0 native core (libsim_codec.so + libsim_core.so) ==="
"${ROOT}/scripts/build_sim_core.sh"

if [[ "${WITH_STUDIO_PACKS}" -eq 1 ]]; then
  echo "=== [Optional] Fetching & SHA-256 verifying 40-instrument Studio Packs (Standard 16-bit + Ultra 24-bit) ==="
  if [[ -n "${LOCAL_PACK_DIR}" ]]; then
    "${ROOT}/scripts/fetch_radio_studio_packs.sh" --local-dir "${LOCAL_PACK_DIR}"
  else
    "${ROOT}/scripts/fetch_radio_studio_packs.sh"
  fi
fi

echo "ALL_DAYTOOL_NATIVE_ARTIFACTS_READY"
