#!/usr/bin/env bash
# SimBench v1.0 native build & verification script (Q6:B, Q23:B):
#   - Rust core:  rust/sim_codec  -> app/android/app/src/main/jniLibs/<abi>/libsim_codec.so
#   - C++20 core: cpp/sim_core    -> app/android/app/src/main/jniLibs/<abi>/libsim_core.so
#   - Enforces Android 16+ 16 KB ELF LOAD alignment on every produced .so
#
# Usage:
#   scripts/build_sim_core.sh --host-test   # run Rust fmt/clippy/test/deny + C++20 Clang ASan/UBSan 30-preset stability tests
#   scripts/build_sim_core.sh               # cross-build 64-bit Android .so + 16 KB ELF check (requires Android NDK)
#   scripts/build_sim_core.sh --verify-only # verify existing .so files in jniLibs
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RUST_CRATE="${ROOT}/rust/sim_codec"
CPP_DIR="${ROOT}/cpp/sim_core"
OUT="${ROOT}/app/android/app/src/main/jniLibs"
ABIS="${SIM_CORE_ABIS:-arm64-v8a x86_64}"
MIN_API="${SIM_CORE_MIN_API:-31}"
if [[ ! "${MIN_API}" =~ ^[0-9]+$ ]]; then
  echo "::error::SIM_CORE_MIN_API must be numeric (got '${MIN_API}')" >&2
  exit 2
fi

MODE="build"
case "${1:-}" in
  --host-test) MODE="host-test" ;;
  --verify-only) MODE="verify-only" ;;
  "") MODE="build" ;;
  *)
    echo "Usage: $0 [--host-test | --verify-only]" >&2
    exit 2
    ;;
esac

if [[ "${MODE}" == "host-test" ]]; then
  echo "=== [SimBench Host Test 1/2] Rust sim_codec (fmt, clippy, test, cargo-deny) ==="
  (
    cd "${RUST_CRATE}"
    cargo fmt --check
    cargo clippy --all-targets --locked -- -D warnings
    cargo test --locked
    cargo deny check advisories bans licenses sources
  )

  echo "=== [SimBench Host Test 2/2] C++20 sim_core (Clang ASan+UBSan + 30 presets x 600 frames) ==="
  HOST_BUILD_DIR="$(mktemp -d)"
  trap 'rm -rf "${HOST_BUILD_DIR}"' EXIT
  CC_BIN="${CC:-clang}"
  CXX_BIN="${CXX:-clang++}"
  cmake -S "${CPP_DIR}" -B "${HOST_BUILD_DIR}" \
    -G Ninja \
    -DCMAKE_BUILD_TYPE=RelWithDebInfo \
    -DCMAKE_C_COMPILER="${CC_BIN}" \
    -DCMAKE_CXX_COMPILER="${CXX_BIN}" \
    -DSIM_ENABLE_SANITIZERS=ON \
    -DSIM_BUILD_TESTS=ON \
    -DSIM_USE_BOX2D_V3=OFF
  cmake --build "${HOST_BUILD_DIR}"
  ctest --test-dir "${HOST_BUILD_DIR}" --output-on-failure
  echo "SIMBENCH_HOST_TESTS_PASSED"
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

find_ndk_bin() {
  local tool="$1" p
  shopt -s nullglob
  for p in "${NDK}"/toolchains/llvm/prebuilt/*/bin/"${tool}"; do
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
OBJDUMP="$(find_ndk_bin llvm-objdump)"
if [[ -z "${OBJDUMP}" ]]; then
  echo "::error::llvm-objdump not found in ${NDK}" >&2
  exit 1
fi

if [[ "${MODE}" == "build" ]]; then
  echo "=== Building libsim_codec.so (Rust, feature android-jni) ==="
  targets=()
  for abi in ${ABIS}; do targets+=(-t "${abi}"); done
  (
    cd "${RUST_CRATE}"
    RUSTFLAGS="-C link-arg=-Wl,-z,max-page-size=16384 -C link-arg=-Wl,-z,common-page-size=16384" \
      cargo ndk "${targets[@]}" --platform "${MIN_API}" -o "${OUT}" build --release --locked --features android-jni
  )

  echo "=== Building libsim_core.so (C++20 + Vulkan 1.3 + Oboe 1.11.2) ==="
  STRIP_BIN="$(find_ndk_bin llvm-strip)"
  for abi in ${ABIS}; do
    BUILD_DIR="${CPP_DIR}/build-android-${abi}"
    cmake -S "${CPP_DIR}" -B "${BUILD_DIR}" \
      -G Ninja \
      -DCMAKE_BUILD_TYPE=Release \
      -DCMAKE_TOOLCHAIN_FILE="${NDK}/build/cmake/android.toolchain.cmake" \
      -DANDROID_ABI="${abi}" \
      -DANDROID_PLATFORM="android-${MIN_API}" \
      -DSIM_BUILD_TESTS=OFF \
      -DSIM_USE_BOX2D_V3=ON
    cmake --build "${BUILD_DIR}"
    mkdir -p "${OUT}/${abi}"
    DST_SO="${OUT}/${abi}/libsim_core.so"
    TMP_SO="$(mktemp "${DST_SO}.tmp.XXXXXX")"
    if ! cp -f "${BUILD_DIR}/libsim_core.so" "${TMP_SO}"; then
      rm -f "${TMP_SO}"
      exit 1
    fi
    if [[ -n "${STRIP_BIN}" ]]; then
      if ! "${STRIP_BIN}" --strip-unneeded "${TMP_SO}"; then
        rm -f "${TMP_SO}"
        exit 1
      fi
    fi
    mv -f "${TMP_SO}" "${DST_SO}"
  done
fi

status=0
for abi in ${ABIS}; do
  for lib in libsim_codec.so libsim_core.so; do
    so="${OUT}/${abi}/${lib}"
    if [[ ! -f "${so}" ]]; then
      echo "::error::missing ${so}" >&2
      status=1
      continue
    fi
    bad="$("${OBJDUMP}" -p "${so}" | awk '
      /LOAD/ { n++; a=$NF; sub(/2\*\*/, "", a); if (a !~ /^[0-9]+$/ || a+0 < 14) print $0 }
      END { if (n == 0) print "NO_LOAD_SEGMENTS" }
    ')"
    if [[ -n "${bad}" ]]; then
      echo "::error::${abi}/${lib}: LOAD segment missing or not 16 KB aligned:" >&2
      echo "${bad}" >&2
      status=1
    else
      aligns="$("${OBJDUMP}" -p "${so}" | awk '/LOAD/ {print $NF}' | sort -u | tr '\n' ' ')"
      size="$(stat -c %s "${so}" 2>/dev/null || stat -f %z "${so}")"
      echo "ok ${abi}/${lib}: ${size} bytes, LOAD align ${aligns}"
    fi
  done
done
exit "${status}"
