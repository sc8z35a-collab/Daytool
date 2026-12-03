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
if [[ $# -eq 1 && "$1" == "--print-dir" ]]; then
  PRINT_ONLY=1
elif [[ $# -ne 0 ]]; then
  echo "Usage: $0 [--print-dir]" >&2
  exit 2
fi

ACTIVE_TMP_PATHS=()
cleanup_tmp() {
  local f
  for f in "${ACTIVE_TMP_PATHS[@]:-}"; do
    if [[ -n "${f}" ]]; then
      rm -rf "${f}"
    fi
  done
}
trap cleanup_tmp EXIT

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
  local tmp
  tmp="$(mktemp "${dest}.tmp.XXXXXX")"
  ACTIVE_TMP_PATHS+=("${tmp}")
  local ok=0
  for u in "${urls[@]}"; do
    log "Fetching ${u} ..."
    if curl -fsSL --proto '=https' --tlsv1.2 --connect-timeout 30 --max-time 300 --retry 3 --retry-delay 2 -o "${tmp}" -- "${u}"; then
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
STAGE_DIR="$(mktemp -d "${CACHE_ROOT}/.ort-${ORT_VERSION}.stage.XXXXXX")"
ACTIVE_TMP_PATHS+=("${STAGE_DIR}")
python3 -B - "${AAR}" "${JAR}" "${STAGE_DIR}" <<'PY'
import pathlib, sys, zipfile

aar = pathlib.Path(sys.argv[1])
jar = pathlib.Path(sys.argv[2])
out = pathlib.Path(sys.argv[3])

for sub in ["include", "lib/linux-x64", "lib/android/arm64-v8a", "lib/android/x86_64"]:
    (out / sub).mkdir(parents=True, exist_ok=True)

extracted_headers = 0
got_arm64 = False
got_x86_64 = False
with zipfile.ZipFile(aar) as z:
    for info in z.infolist():
        name = info.filename
        mode = (info.external_attr >> 16) & 0o170000
        if mode == 0o120000:
            raise SystemExit(f"Refusing symlink entry in AAR: {name}")
        if name.startswith("headers/") and name.endswith(".h"):
            parts = pathlib.PurePosixPath(name).parts
            if "\\" in name or any(p in ("..", ".", "") for p in parts):
                raise SystemExit(f"Unsafe header path in AAR: {name}")
            header_name = parts[-1]
            (out / "include" / header_name).write_bytes(z.read(info))
            extracted_headers += 1
        elif name == "jni/arm64-v8a/libonnxruntime.so":
            (out / "lib/android/arm64-v8a/libonnxruntime.so").write_bytes(z.read(info))
            got_arm64 = True
        elif name == "jni/x86_64/libonnxruntime.so":
            (out / "lib/android/x86_64/libonnxruntime.so").write_bytes(z.read(info))
            got_x86_64 = True

if extracted_headers == 0 or not (out / "include" / "onnxruntime_c_api.h").is_file():
    raise SystemExit("AAR missing required onnxruntime_c_api.h header")
if not (got_arm64 and got_x86_64):
    raise SystemExit("AAR missing required Android arm64-v8a or x86_64 libonnxruntime.so")

with zipfile.ZipFile(jar) as z:
    jar_target = "ai/onnxruntime/native/linux-x64/libonnxruntime.so"
    info = z.getinfo(jar_target)
    mode = (info.external_attr >> 16) & 0o170000
    if mode == 0o120000:
        raise SystemExit(f"Refusing symlink entry in JAR: {jar_target}")
    (out / "lib/linux-x64/libonnxruntime.so").write_bytes(z.read(info))
PY

ln -sf libonnxruntime.so "${STAGE_DIR}/lib/linux-x64/libonnxruntime.so.1"
printf 'ort=%s\naar_sha256=%s\njar_sha256=%s\n' "${ORT_VERSION}" "${AAR_SHA256}" "${JAR_SHA256}" > "${STAGE_DIR}/.verified-${ORT_VERSION}"
rm -rf "${OUT_DIR}"
mv "${STAGE_DIR}" "${OUT_DIR}"

if [[ "${PRINT_ONLY}" -eq 1 ]]; then
  echo "${OUT_DIR}"
else
  echo "ONNX Runtime ${ORT_VERSION} SDK verified and ready at ${OUT_DIR}"
fi
