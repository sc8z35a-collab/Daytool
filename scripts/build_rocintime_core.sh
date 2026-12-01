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
MODE="${1:-build}"

if [[ "${MODE}" == "--wasm" ]]; then
  echo "Building 2036 standalone WASI decryptor (wasm32-wasip2, release)..."
  (cd "${CRATE}" && cargo build --target wasm32-wasip2 --no-default-features --bin rocintime_wasm --release)
  WASM="${CRATE}/target/wasm32-wasip2/release/rocintime_wasm.wasm"
  if [[ ! -f "${WASM}" ]]; then
    echo "::error::missing ${WASM}" >&2
    exit 1
  fi
  SIZE="$(stat -c %s "${WASM}" 2>/dev/null || stat -f %z "${WASM}")"
  SHA512="$(sha512sum "${WASM}" | awk '{print $1}')"
  echo "ok wasm32-wasip2: ${SIZE} bytes, sha512=${SHA512}"
  exit 0
fi

find_ndk() {
  if [[ -n "${ANDROID_NDK_HOME:-}" && -d "${ANDROID_NDK_HOME}" ]]; then echo "${ANDROID_NDK_HOME}"; return; fi
  if [[ -n "${ANDROID_NDK_LATEST_HOME:-}" && -d "${ANDROID_NDK_LATEST_HOME}" ]]; then echo "${ANDROID_NDK_LATEST_HOME}"; return; fi
  local sdk="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}"
  if [[ -n "${sdk}" && -d "${sdk}/ndk" ]]; then
    ls -d "${sdk}"/ndk/* 2>/dev/null | sort -V | tail -1
    return
  fi
  echo ""
}

NDK="$(find_ndk)"
if [[ -z "${NDK}" ]]; then
  echo "::error::Android NDK not found (set ANDROID_NDK_HOME)" >&2
  exit 1
fi
export ANDROID_NDK_HOME="${NDK}"
OBJDUMP="$(ls -d "${NDK}"/toolchains/llvm/prebuilt/*/bin/llvm-objdump 2>/dev/null | head -1)"
if [[ -z "${OBJDUMP}" ]]; then
  echo "::error::llvm-objdump not found in ${NDK}" >&2
  exit 1
fi

if [[ "${MODE}" != "--verify-only" ]]; then
  # Guard: release Android .so MUST NEVER enable `test-short-lock`.
  targets=()
  for abi in ${ABIS}; do targets+=(-t "${abi}"); done
  (cd "${CRATE}" && cargo ndk "${targets[@]}" --platform "${MIN_API}" -o "${OUT}" build --release --features android-jni)
fi

status=0
for abi in ${ABIS}; do
  so="${OUT}/${abi}/librocintime_core.so"
  if [[ ! -f "${so}" ]]; then
    echo "::error::missing ${so}" >&2
    status=1
    continue
  fi
  # Every "LOAD off ... align 2**N" line must have N >= 14 (16 KB pages on Android 15/16/17+).
  bad="$("${OBJDUMP}" -p "${so}" | awk '/LOAD/ { a=$NF; sub(/2\*\*/, "", a); if (a+0 < 14) print $0 }')"
  if [[ -n "${bad}" ]]; then
    echo "::error::${abi}: LOAD segment not 16 KB aligned:" >&2
    echo "${bad}" >&2
    status=1
  else
    aligns="$("${OBJDUMP}" -p "${so}" | awk '/LOAD/ {print $NF}' | sort -u | tr '\n' ' ')"
    size="$(stat -c %s "${so}" 2>/dev/null || stat -f %z "${so}")"
    echo "ok ${abi}: ${size} bytes, LOAD align ${aligns}"
  fi
done
exit "${status}"
