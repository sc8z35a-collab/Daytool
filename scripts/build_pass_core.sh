#!/usr/bin/env bash
# Bucket PASS 2026: builds rust/pass_core into app/android/app/src/main/jniLibs/<abi>/libpass_core.so
# and checks that every LOAD segment is aligned to at least 16 KB (Android 15+ 16 KB pages).
#
#   scripts/build_pass_core.sh                 # build (release) + verify
#   scripts/build_pass_core.sh --verify-only   # verify the .so files already in jniLibs
#   PASS_CORE_ABIS="arm64-v8a" scripts/build_pass_core.sh   # subset of ABIs
#   PASS_CORE_DICT_DIR=/path/to/dicts scripts/build_pass_core.sh
#       replaces rust/pass_core/dict/{ja_romaji,weak_passwords}.txt before building
#
# Needs: rustup targets (aarch64-linux-android armv7-linux-androideabi x86_64-linux-android),
# cargo-ndk, and an NDK (ANDROID_NDK_HOME, ANDROID_NDK_LATEST_HOME or $ANDROID_HOME/ndk/<ver>).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CRATE="${ROOT}/rust/pass_core"
OUT="${ROOT}/app/android/app/src/main/jniLibs"
ABIS="${PASS_CORE_ABIS:-arm64-v8a armeabi-v7a x86_64}"
MIN_API="${PASS_CORE_MIN_API:-24}"
if [[ ! "${MIN_API}" =~ ^[0-9]+$ ]]; then
  echo "::error::PASS_CORE_MIN_API must be numeric (got '${MIN_API}')" >&2
  exit 2
fi
VERIFY_ONLY=false
if [[ $# -gt 1 ]]; then
  echo "Usage: $0 [--verify-only]" >&2
  exit 2
elif [[ $# -eq 1 ]]; then
  if [[ "$1" == "--verify-only" ]]; then
    VERIFY_ONLY=true
  else
    echo "Usage: $0 [--verify-only]" >&2
    exit 2
  fi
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

if [[ "${VERIFY_ONLY}" == "false" ]]; then
  if [[ -n "${PASS_CORE_DICT_DIR:-}" ]]; then
    if [[ -L "${PASS_CORE_DICT_DIR}" || ! -d "${PASS_CORE_DICT_DIR}" ]]; then
      echo "::error::PASS_CORE_DICT_DIR is missing or symlinked: ${PASS_CORE_DICT_DIR}" >&2
      exit 1
    fi
    for f in ja_romaji.txt weak_passwords.txt; do
      src_dict="${PASS_CORE_DICT_DIR}/${f}"
      dst_dict="${CRATE}/dict/${f}"
      if [[ -L "${src_dict}" ]]; then
        echo "::error::Refusing symlinked dictionary file: ${src_dict}" >&2
        exit 1
      fi
      if [[ -f "${src_dict}" ]]; then
        tmp_dict="$(mktemp "${dst_dict}.tmp.XXXXXX")"
        cp -f "${src_dict}" "${tmp_dict}"
        mv -f "${tmp_dict}" "${dst_dict}"
        echo "dictionary replaced: ${f}"
      fi
    done
  fi
  targets=()
  for abi in ${ABIS}; do targets+=(-t "${abi}"); done
  (cd "${CRATE}" && cargo ndk "${targets[@]}" --platform "${MIN_API}" -o "${OUT}" build --release --locked)
fi

status=0
for abi in ${ABIS}; do
  so="${OUT}/${abi}/libpass_core.so"
  if [[ ! -f "${so}" ]]; then
    echo "::error::missing ${so}" >&2
    status=1
    continue
  fi
  # Every "LOAD off ... align 2**N" line must have N >= 14 (16 KB), and >= 1 LOAD segment must exist.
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
