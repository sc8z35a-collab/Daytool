#!/usr/bin/env bash
# Builds cpp/radio_core into:
#   app/android/app/src/main/jniLibs/<abi>/libradio_core.so
#   (64-bit arm64-v8a & x86_64, Android 16/17+ API 36, verified 16 KB ELF LOAD alignment)
#
# Usage:
#   scripts/build_radio_core.sh                 # cross-build Android .so + 16 KB ELF verify
#   scripts/build_radio_core.sh --verify-only   # verify existing .so files in jniLibs
#   RADIO_ABIS="arm64-v8a" scripts/build_radio_core.sh
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SRC="${ROOT}/cpp/radio_core"
OUT="${ROOT}/app/android/app/src/main/jniLibs"
BUILD_ROOT="${ROOT}/cpp/radio_core/build_android"
ABIS="${RADIO_ABIS:-arm64-v8a x86_64}"
MIN_API="${RADIO_MIN_API:-35}"
MODE="${1:-build}"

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
  echo "::error::Android NDK not found (set ANDROID_NDK_HOME or install via sdkmanager)" >&2
  exit 1
fi
TOOLCHAIN="${NDK}/build/cmake/android.toolchain.cmake"
if [[ ! -f "${TOOLCHAIN}" ]]; then
  echo "::error::CMake Android toolchain missing: ${TOOLCHAIN}" >&2
  exit 1
fi
OBJDUMP="$(ls -d "${NDK}"/toolchains/llvm/prebuilt/*/bin/llvm-objdump 2>/dev/null | head -1)"
if [[ -z "${OBJDUMP}" ]]; then
  echo "::error::llvm-objdump not found in ${NDK}" >&2
  exit 1
fi

GEN_ARGS=()
if command -v ninja >/dev/null 2>&1; then
  GEN_ARGS=(-G Ninja)
fi

ORT_ARGS=()
ORT_DIR=""
if [[ "${RADIO_DISABLE_ONNXRUNTIME:-0}" != "1" ]]; then
  if [[ -n "${RADIO_ONNXRUNTIME_DIR:-}" && -f "${RADIO_ONNXRUNTIME_DIR}/include/onnxruntime_c_api.h" ]]; then
    ORT_DIR="${RADIO_ONNXRUNTIME_DIR}"
  else
    ORT_DIR="$("${ROOT}/scripts/fetch_onnxruntime.sh" --print-dir)"
  fi
  ORT_ARGS=("-DRADIO_ONNXRUNTIME_DIR=${ORT_DIR}")
fi

if [[ "${MODE}" != "--verify-only" ]]; then
  for abi in ${ABIS}; do
    echo "Building libradio_core.so for ${abi} (API ${MIN_API}, Release, 16 KB pages, ORT=${ORT_DIR:-disabled})..."
    bdir="${BUILD_ROOT}/${abi}"
    cmake -S "${SRC}" -B "${bdir}" \
      "${GEN_ARGS[@]}" \
      -DCMAKE_TOOLCHAIN_FILE="${TOOLCHAIN}" \
      -DANDROID_ABI="${abi}" \
      -DANDROID_PLATFORM="android-${MIN_API}" \
      -DANDROID_STL=c++_shared \
      -DCMAKE_BUILD_TYPE=Release \
      -DRADIO_BUILD_TESTS=OFF \
      -DRADIO_FETCH_FLAC=ON \
      "${ORT_ARGS[@]}"
    cmake --build "${bdir}" --target radio_core --parallel
    mkdir -p "${OUT}/${abi}"
    cp -f "${bdir}/libradio_core.so" "${OUT}/${abi}/libradio_core.so"
    if [[ -n "${ORT_DIR}" && -f "${ORT_DIR}/lib/android/${abi}/libonnxruntime.so" ]]; then
      cp -f "${ORT_DIR}/lib/android/${abi}/libonnxruntime.so" "${OUT}/${abi}/libonnxruntime.so"
    fi
  done
fi

verify_elf_16k() {
  local abi="$1" so="$2" label="$3"
  if [[ ! -f "${so}" ]]; then
    echo "::error::missing ${so}" >&2
    return 1
  fi
  local bad
  bad="$("${OBJDUMP}" -p "${so}" | awk '/LOAD/ { a=$NF; sub(/2\*\*/, "", a); if (a+0 < 14) print $0 }')"
  if [[ -n "${bad}" ]]; then
    echo "::error::${abi} (${label}): LOAD segment not 16 KB aligned:" >&2
    echo "${bad}" >&2
    return 1
  fi
  local aligns size
  aligns="$("${OBJDUMP}" -p "${so}" | awk '/LOAD/ {print $NF}' | sort -u | tr '\n' ' ')"
  size="$(stat -c %s "${so}" 2>/dev/null || stat -f %z "${so}")"
  echo "ok ${abi} (${label}): ${size} bytes, LOAD align ${aligns}"
}

status=0
for abi in ${ABIS}; do
  verify_elf_16k "${abi}" "${OUT}/${abi}/libradio_core.so" "libradio_core.so" || status=1
  if [[ "${RADIO_DISABLE_ONNXRUNTIME:-0}" != "1" ]]; then
    verify_elf_16k "${abi}" "${OUT}/${abi}/libonnxruntime.so" "libonnxruntime.so" || status=1
  fi
done
exit "${status}"
