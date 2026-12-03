#!/usr/bin/env bash
# Rocin'Time v1.0: builds rust/rocintime_core into:
#   1) app/android/app/src/main/jniLibs/<abi>/librocintime_core.so (64-bit arm64-v8a & x86_64,
#      verified 16 KB ELF LOAD alignment for Android 16/17+)
#   2) Optional (--wasm): rust/rocintime_core/target/wasm32-wasip2/release/rocintime_wasm.wasm
#      (2036 standalone WASI Component decryptor + SHA-512 checksum)
#
# Usage:
#   scripts/build_rocintime_core.sh                 # build Android .so + 16 KB ELF verify
#   scripts/build_rocintime_core.sh --verify-only   # verify existing .so files in jniLibs
#   scripts/build_rocintime_core.sh --wasm          # build 2036 wasm32-wasip2 decryptor only
#   ROCINTIME_ABIS="arm64-v8a" scripts/build_rocintime_core.sh
#
# Requirements (Android build): rustup targets (aarch64-linux-android, x86_64-linux-android),
# cargo-ndk, Android NDK (ANDROID_NDK_HOME / ANDROID_NDK_LATEST_HOME / $ANDROID_HOME/ndk/*).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CRATE="${ROOT}/rust/rocintime_core"
OUT="${ROOT}/app/android/app/src/main/jniLibs"
# Rocin'Time targets Android 16+ 64-bit devices (POCO F7+ / arm64-v8a + x86_64 emulator).
ABIS="${ROCINTIME_ABIS:-arm64-v8a x86_64}"
# NDK platform level 35/36 for 16 KB ELF page alignment & modern bionic.
MIN_API="${ROCINTIME_MIN_API:-35}"
if [[ ! "${MIN_API}" =~ ^[0-9]+$ ]]; then
  echo "::error::ROCINTIME_MIN_API must be numeric (got '${MIN_API}')" >&2
  exit 2
fi
if [[ $# -gt 1 ]]; then
  echo "Usage: $0 [--verify-only | --wasm]" >&2
  exit 2
fi
MODE="${1:-build}"
case "${MODE}" in
  build|--verify-only|--wasm) ;;
  *)
    echo "Usage: $0 [--verify-only | --wasm]" >&2
    exit 2
    ;;
esac

sha512_file() {
  if command -v sha512sum >/dev/null 2>&1; then
    sha512sum "$1" | awk '{print $1}'
  else
    shasum -a 512 "$1" | awk '{print $1}'
  fi
}

if [[ "${MODE}" == "--wasm" ]]; then
  echo "Building 2036 standalone WASI decryptor (wasm32-wasip2, release)..."
  (cd "${CRATE}" && cargo build --locked --target wasm32-wasip2 --no-default-features --bin rocintime_wasm --release)
  WASM="${CRATE}/target/wasm32-wasip2/release/rocintime_wasm.wasm"
  if [[ ! -s "${WASM}" ]]; then
    echo "::error::missing or empty ${WASM}" >&2
    exit 1
  fi
  SIZE="$(stat -c %s "${WASM}" 2>/dev/null || stat -f %z "${WASM}")"
  SHA512="$(sha512_file "${WASM}")"
  echo "ok wasm32-wasip2: ${SIZE} bytes, sha512=${SHA512}"
  exit 0
fi

find_ndk() {
  if [[ -n "${ANDROID_NDK_HOME:-}" && -d "${ANDROID_NDK_HOME}" ]]; then echo "${ANDROID_NDK_HOME}"; return; fi
  if [[ -n "${ANDROID_NDK_LATEST_HOME:-}" && -d "${ANDROID_NDK_LATEST_HOME}" ]]; then echo "${ANDROID_NDK_LATEST_HOME}"; return; fi
  local sdk="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}"
  if [[ -n "${sdk}" && -d "${sdk}/ndk" ]]; then
    local -a dirs=()
    local d
    shopt -s nullglob
    for d in "${sdk}"/ndk/*; do
      [[ -d "${d}" ]] && dirs+=("${d}")
    done
    shopt -u nullglob
    if (( ${#dirs[@]} > 0 )); then
      printf '%s\n' "${dirs[@]}" | sort -V | tail -n 1
      return
    fi
  fi
  echo ""
}

find_objdump() {
  local p
  shopt -s nullglob
  for p in "${NDK}"/toolchains/llvm/prebuilt/*/bin/llvm-objdump; do
    if [[ -x "${p}" ]]; then
      shopt -u nullglob
      echo "${p}"
      return
    fi
  done
  shopt -u nullglob
  echo ""
}

NDK="$(find_ndk)"
if [[ -z "${NDK}" ]]; then
  echo "::error::Android NDK not found (set ANDROID_NDK_HOME)" >&2
  exit 1
fi
export ANDROID_NDK_HOME="${NDK}"
OBJDUMP="$(find_objdump)"
if [[ -z "${OBJDUMP}" ]]; then
  echo "::error::llvm-objdump not found in ${NDK}" >&2
  exit 1
fi

if [[ "${MODE}" != "--verify-only" ]]; then
  # Guard: release Android .so MUST NEVER enable short-lock debug features.
  targets=()
  for abi in ${ABIS}; do targets+=(-t "${abi}"); done
  if (( ${#targets[@]} == 0 )); then
    echo "::error::ROCINTIME_ABIS resolved to empty ABI list" >&2
    exit 2
  fi
  (cd "${CRATE}" && cargo ndk "${targets[@]}" --platform "${MIN_API}" -o "${OUT}" build --release --locked --features android-jni)
fi

status=0
for abi in ${ABIS}; do
  so="${OUT}/${abi}/librocintime_core.so"
  if [[ ! -f "${so}" ]]; then
    echo "::error::missing ${so}" >&2
    status=1
    continue
  fi
  # Every "LOAD off ... align 2**N" line must have N >= 14 (16 KB pages on Android 15/16/17+), and >= 1 LOAD segment must exist.
  bad="$("${OBJDUMP}" -p "${so}" | awk '
    /LOAD/ { n++; a=$NF; sub(/2\*\*/, "", a); if (a !~ /^[0-9]+$/ || a+0 < 14) print $0 }
    END { if (n == 0) print "NO_LOAD_SEGMENTS" }
  ')"
  if [[ -n "${bad}" ]]; then
    echo "::error::${abi}: LOAD segment missing or not 16 KB aligned:" >&2
    echo "${bad}" >&2
    status=1
  else
    aligns="$("${OBJDUMP}" -p "${so}" | awk '/LOAD/ {print $NF}' | sort -u | tr '\n' ' ')"
    size="$(stat -c %s "${so}" 2>/dev/null || stat -f %z "${so}")"
    echo "ok ${abi}: ${size} bytes, LOAD align ${aligns}"
  fi
done
exit "${status}"
