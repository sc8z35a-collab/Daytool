#!/usr/bin/env bash
# Fetches and SHA-256 verifies official Microsoft ONNX Runtime 1.32.0 binaries
# from Maven Central (Google Maven Central mirror primary + repo1.maven.org fallback).
#
# Uses Maven Central artifacts rather than github.com/microsoft/onnxruntime release URLs
# so CI and local builds remain resilient to GitHub repository outages.
#
# Output layout:
#   ${OUT_DIR}/include/*.h
#   ${OUT_DIR}/lib/linux-x64/libonnxruntime.so
#   ${OUT_DIR}/lib/android/arm64-v8a/libonnxruntime.so
#   ${OUT_DIR}/lib/android/x86_64/libonnxruntime.so
#
# Prints the resolved SDK directory path on stdout when invoked with `--print-dir`.
set -euo pipefail

ORT_VERSION="1.32.0"
AAR_SHA256="8e8dbb412ed4939675a157702f0c1e3621b436a645af7f7244536ac20bfad628"
JAR_SHA256="5f14563a52ac9dd5166c18b18ce837fd7589d4834e76e4e552c7b053d4b0538c"

CACHE_ROOT="${RADIO_ORT_CACHE:-${HOME}/.cache/daytool_radio_sdk}"
OUT_DIR="${CACHE_ROOT}/ort-${ORT_VERSION}"
MARKER="${OUT_DIR}/.verified-${ORT_VERSION}"

PRINT_ONLY=0
if [[ "${1:-}" == "--print-dir" ]]; then
  PRINT_ONLY=1
fi

log() {
  if [[ "${PRINT_ONLY}" -eq 1 ]]; then
    echo "$@" >&2
  else
    echo "$@"
  fi
}

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}

download_verified() {
  local rel_path="$1"
  local dest="$2"
  local expected_sha="$3"

  if [[ -f "${dest}" ]]; then
    local existing_sha
    existing_sha="$(sha256_file "${dest}")"
    if [[ "${existing_sha}" == "${expected_sha}" ]]; then
      return 0
    fi
    rm -f "${dest}"
  fi

  local urls=(
    "https://maven-central.storage-download.googleapis.com/maven2/${rel_path}"
    "https://repo1.maven.org/maven2/${rel_path}"
  )
  local tmp="${dest}.tmp.$$"
  local ok=0
  for u in "${urls[@]}"; do
    log "Fetching ${u} ..."
    if curl -fsSL --retry 3 --retry-delay 2 -o "${tmp}" "${u}"; then
      ok=1
      break
    fi
    rm -f "${tmp}"
  done
  if [[ "${ok}" -ne 1 ]]; then
    echo "::error::Failed to download ${rel_path} from Maven Central mirrors" >&2
    exit 1
  fi

  local actual_sha
  actual_sha="$(sha256_file "${tmp}")"
  if [[ "${actual_sha}" != "${expected_sha}" ]]; then
    rm -f "${tmp}"
    echo "::error::SHA-256 mismatch for ${rel_path}: expected ${expected_sha}, got ${actual_sha}" >&2
    exit 1
  fi
  mv -f "${tmp}" "${dest}"
}

if [[ -f "${MARKER}" ]] \
  && [[ -f "${OUT_DIR}/include/onnxruntime_c_api.h" ]] \
  && [[ -f "${OUT_DIR}/lib/linux-x64/libonnxruntime.so" ]] \
  && [[ -L "${OUT_DIR}/lib/linux-x64/libonnxruntime.so.1" ]] \
  && [[ -f "${OUT_DIR}/lib/android/arm64-v8a/libonnxruntime.so" ]] \
  && [[ -f "${OUT_DIR}/lib/android/x86_64/libonnxruntime.so" ]]; then
  if [[ "${PRINT_ONLY}" -eq 1 ]]; then
    echo "${OUT_DIR}"
  else
    echo "ONNX Runtime ${ORT_VERSION} SDK ready at ${OUT_DIR}"
  fi
  exit 0
fi

mkdir -p "${CACHE_ROOT}"
AAR="${CACHE_ROOT}/onnxruntime-android-${ORT_VERSION}.aar"
JAR="${CACHE_ROOT}/onnxruntime-${ORT_VERSION}.jar"

download_verified \
  "com/microsoft/onnxruntime/onnxruntime-android/${ORT_VERSION}/onnxruntime-android-${ORT_VERSION}.aar" \
  "${AAR}" \
  "${AAR_SHA256}"

download_verified \
  "com/microsoft/onnxruntime/onnxruntime/${ORT_VERSION}/onnxruntime-${ORT_VERSION}.jar" \
  "${JAR}" \
  "${JAR_SHA256}"

log "Extracting verified ONNX Runtime ${ORT_VERSION} headers & native libraries..."
python3 - "${AAR}" "${JAR}" "${OUT_DIR}" <<'PY'
import pathlib, sys, zipfile

aar = pathlib.Path(sys.argv[1])
jar = pathlib.Path(sys.argv[2])
out = pathlib.Path(sys.argv[3])

for sub in ["include", "lib/linux-x64", "lib/android/arm64-v8a", "lib/android/x86_64"]:
    (out / sub).mkdir(parents=True, exist_ok=True)

with zipfile.ZipFile(aar) as z:
    for name in z.namelist():
        if name.startswith("headers/") and name.endswith(".h"):
            (out / "include" / pathlib.Path(name).name).write_bytes(z.read(name))
        elif name == "jni/arm64-v8a/libonnxruntime.so":
            (out / "lib/android/arm64-v8a/libonnxruntime.so").write_bytes(z.read(name))
        elif name == "jni/x86_64/libonnxruntime.so":
            (out / "lib/android/x86_64/libonnxruntime.so").write_bytes(z.read(name))

with zipfile.ZipFile(jar) as z:
    (out / "lib/linux-x64/libonnxruntime.so").write_bytes(
        z.read("ai/onnxruntime/native/linux-x64/libonnxruntime.so")
    )
PY

ln -sf libonnxruntime.so "${OUT_DIR}/lib/linux-x64/libonnxruntime.so.1"
printf 'ort=%s\naar_sha256=%s\njar_sha256=%s\n' "${ORT_VERSION}" "${AAR_SHA256}" "${JAR_SHA256}" > "${MARKER}"

if [[ "${PRINT_ONLY}" -eq 1 ]]; then
  echo "${OUT_DIR}"
else
  echo "ONNX Runtime ${ORT_VERSION} SDK verified and ready at ${OUT_DIR}"
fi
