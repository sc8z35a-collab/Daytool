#!/usr/bin/env bash
# Reproducible, idempotent full-DAYTOOL development environment setup.
#
# Covers all 7 DAYTOOL tools + Cloudflare Workers backend + Flutter/Android builds:
# - Native C++20/FLAC/LibFuzzer/audio + Country Itizu OSM tools (cmake, ninja, flac, clang,
#   libclang-rt-18-dev, ffmpeg, sox, libsndfile1, osmium-tool, unzip, xz-utils)
# - Python audio/ONNX/crypto toolchain (numpy, scipy, soundfile, onnx, onnxruntime==1.32.0, cryptography)
# - Pinned SHA-256 verified ONNX Runtime 1.32.0 C API SDK (Linux x64 + Android arm64-v8a/x86_64)
# - Pinned SHA-256 verified Wasmtime v51.0.0 CLI (Rocin'Time 2036 3-way WASI gate)
# - Pinned SHA-256 verified go-pmtiles v1.31.2 CLI (Country Itizu Aichi PMTiles extraction)
# - Pinned Rust 1.100.0 + stable Android/WASI targets + cargo-ndk 4.1.2 + cargo-deny (PASS + Rocin'Time + Cash Drive)
# - Cloudflare Workers backend dependencies (backend/node_modules via npm ci)
# - Flutter Dart dependencies (app/ via flutter pub get)
#
# Safe to run repeatedly (exits 0 idempotently).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WASMTIME_VERSION="51.0.0"
WASMTIME_SHA256="a18020674fac4107f329bc9ed720ea9c88e4b30a61e8a527787bcce051123d32"
WASMTIME_DIR="${HOME}/.local/wasmtime-v${WASMTIME_VERSION}"

PMTILES_VERSION="1.31.2"
PMTILES_SHA256="3ed7dbf4ec2e6dfe5e25b6f70d1ffc932729f93c86db353bf514dd71010a312f"
PMTILES_DIR="${HOME}/.local/go-pmtiles-v${PMTILES_VERSION}"

RUST_PINNED="1.100.0"
CARGO_NDK_VERSION="4.1.2"

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}

# 1. System packages (apt)
if command -v apt-get >/dev/null 2>&1; then
  MISSING_PKGS=()
  for pkg in cmake ninja-build flac libflac-dev clang libclang-rt-18-dev ffmpeg sox libsndfile1 osmium-tool unzip xz-utils; do
    if ! dpkg -s "${pkg}" >/dev/null 2>&1; then
      MISSING_PKGS+=("${pkg}")
    fi
  done
  if (( ${#MISSING_PKGS[@]} > 0 )); then
    echo "Installing apt packages: ${MISSING_PKGS[*]}"
    if [[ "$(id -u)" -eq 0 ]]; then
      apt-get update -qq
      DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends "${MISSING_PKGS[@]}"
    elif command -v sudo >/dev/null 2>&1; then
      sudo apt-get update -qq
      DEBIAN_FRONTEND=noninteractive sudo apt-get install -y -qq --no-install-recommends "${MISSING_PKGS[@]}"
    fi
  fi
fi

# 2. Python audio / ONNX 1.32.0 / cryptography (Radio + Rocin'Time + Country Itizu)
if command -v python3 >/dev/null 2>&1; then
  if ! python3 -c "import sys, numpy, scipy, soundfile, onnx, onnxruntime, cryptography; sys.exit(0 if onnxruntime.__version__ == '1.32.0' else 1)" >/dev/null 2>&1; then
    echo "Installing Python audio, ONNX 1.32.0 & cryptography packages..."
    python3 -m pip install --quiet --no-input \
      "numpy>=2.0" "scipy>=1.14" "soundfile>=0.12" "onnx>=1.17" "onnxruntime==1.32.0" "cryptography>=42.0"
  fi
fi

# 3. Pinned SHA-256 verified ONNX Runtime 1.32.0 C API SDK (Linux x64 + Android 64-bit)
ORT_DIR="$("${ROOT}/scripts/fetch_onnxruntime.sh" --print-dir)"

# 4. Pinned SHA-256 verified Wasmtime v51.0.0 CLI (Rocin'Time 2036 WASI gate)
mkdir -p "${HOME}/.local/bin" "${HOME}/.cache/daytool_radio_sdk"
SETUP_TMP_FILES=()
cleanup_setup_tmps() {
  local p
  for p in "${SETUP_TMP_FILES[@]:-}"; do
    [[ -n "${p}" ]] && rm -rf "${p}"
  done
}
trap cleanup_setup_tmps EXIT

if [[ ! -x "${WASMTIME_DIR}/wasmtime" ]]; then
  echo "Installing pinned Wasmtime v${WASMTIME_VERSION}..."
  WT_CACHE="${HOME}/.cache/daytool_radio_sdk/wasmtime-v${WASMTIME_VERSION}-x86_64-linux.tar.xz"
  if [[ ! -f "${WT_CACHE}" ]] || [[ "$(sha256_file "${WT_CACHE}")" != "${WASMTIME_SHA256}" ]]; then
    WT_TMP="$(mktemp "${WT_CACHE}.tmp.XXXXXX")"
    SETUP_TMP_FILES+=("${WT_TMP}")
    curl -fsSL --proto '=https' --tlsv1.2 --connect-timeout 30 --max-time 300 --retry 3 --retry-delay 2 -o "${WT_TMP}" -- \
      "https://github.com/bytecodealliance/wasmtime/releases/download/v${WASMTIME_VERSION}/wasmtime-v${WASMTIME_VERSION}-x86_64-linux.tar.xz"
    ACTUAL_WT="$(sha256_file "${WT_TMP}")"
    if [[ "${ACTUAL_WT}" != "${WASMTIME_SHA256}" ]]; then
      rm -f "${WT_TMP}"
      echo "::error::Wasmtime SHA-256 mismatch: expected ${WASMTIME_SHA256}, got ${ACTUAL_WT}" >&2
      exit 1
    fi
    mv -f "${WT_TMP}" "${WT_CACHE}"
  fi
  WT_STAGE="$(mktemp -d "${WASMTIME_DIR}.stage.XXXXXX")"
  SETUP_TMP_FILES+=("${WT_STAGE}")
  tar --no-same-owner --no-same-permissions -xJf "${WT_CACHE}" --strip-components=1 -C "${WT_STAGE}"
  chmod +x "${WT_STAGE}/wasmtime"
  test -x "${WT_STAGE}/wasmtime"
  rm -rf "${WASMTIME_DIR}"
  mv "${WT_STAGE}" "${WASMTIME_DIR}"
fi
ln -sfn "${WASMTIME_DIR}/wasmtime" "${HOME}/.local/bin/wasmtime"

# 5. Pinned SHA-256 verified go-pmtiles v1.31.2 CLI (Country Itizu offline Aichi map extractor)
if [[ ! -x "${PMTILES_DIR}/pmtiles" ]]; then
  echo "Installing pinned go-pmtiles v${PMTILES_VERSION}..."
  PM_CACHE="${HOME}/.cache/daytool_radio_sdk/go-pmtiles_${PMTILES_VERSION}_Linux_x86_64.tar.gz"
  if [[ ! -f "${PM_CACHE}" ]] || [[ "$(sha256_file "${PM_CACHE}")" != "${PMTILES_SHA256}" ]]; then
    PM_TMP="$(mktemp "${PM_CACHE}.tmp.XXXXXX")"
    SETUP_TMP_FILES+=("${PM_TMP}")
    curl -fsSL --proto '=https' --tlsv1.2 --connect-timeout 30 --max-time 300 --retry 3 --retry-delay 2 -o "${PM_TMP}" -- \
      "https://github.com/protomaps/go-pmtiles/releases/download/v${PMTILES_VERSION}/go-pmtiles_${PMTILES_VERSION}_Linux_x86_64.tar.gz"
    ACTUAL_PM="$(sha256_file "${PM_TMP}")"
    if [[ "${ACTUAL_PM}" != "${PMTILES_SHA256}" ]]; then
      rm -f "${PM_TMP}"
      echo "::error::go-pmtiles SHA-256 mismatch: expected ${PMTILES_SHA256}, got ${ACTUAL_PM}" >&2
      exit 1
    fi
    mv -f "${PM_TMP}" "${PM_CACHE}"
  fi
  PM_STAGE="$(mktemp -d "${PMTILES_DIR}.stage.XXXXXX")"
  SETUP_TMP_FILES+=("${PM_STAGE}")
  tar --no-same-owner --no-same-permissions -xzf "${PM_CACHE}" -C "${PM_STAGE}"
  chmod +x "${PM_STAGE}/pmtiles"
  test -x "${PM_STAGE}/pmtiles"
  rm -rf "${PMTILES_DIR}"
  mv "${PM_STAGE}" "${PMTILES_DIR}"
fi
ln -sfn "${PMTILES_DIR}/pmtiles" "${HOME}/.local/bin/pmtiles"

# 6. Rust toolchains (pinned 1.100.0 + stable Android/WASI targets) + cargo-ndk + cargo-deny
if command -v rustup >/dev/null 2>&1; then
  if ! rustup toolchain list | grep -q "^${RUST_PINNED}-"; then
    echo "Installing pinned Rust ${RUST_PINNED} with Android & WASI targets..."
    rustup toolchain install "${RUST_PINNED}" --profile minimal -c clippy,rustfmt \
      -t aarch64-linux-android -t armv7-linux-androideabi -t x86_64-linux-android -t wasm32-wasip2
  else
    INSTALLED_PINNED="$(rustup target list --toolchain "${RUST_PINNED}" --installed)"
    for tgt in aarch64-linux-android armv7-linux-androideabi x86_64-linux-android wasm32-wasip2; do
      grep -qxF "${tgt}" <<< "${INSTALLED_PINNED}" || rustup target add --toolchain "${RUST_PINNED}" "${tgt}"
    done
  fi
  if rustup toolchain list | grep -q "^stable-"; then
    INSTALLED_STABLE="$(rustup target list --toolchain stable --installed)"
    for tgt in aarch64-linux-android armv7-linux-androideabi x86_64-linux-android wasm32-wasip2; do
      grep -qxF "${tgt}" <<< "${INSTALLED_STABLE}" || rustup target add --toolchain stable "${tgt}"
    done
    rustup component list --toolchain stable --installed | grep -q '^clippy' || rustup component add --toolchain stable clippy
    rustup component list --toolchain stable --installed | grep -q '^rustfmt' || rustup component add --toolchain stable rustfmt
  fi
  if ! command -v cargo-ndk >/dev/null 2>&1 || [[ "$(cargo ndk --version | awk '{print $2}')" != "${CARGO_NDK_VERSION}" ]]; then
    echo "Installing cargo-ndk ${CARGO_NDK_VERSION} (--locked)..."
    cargo "+${RUST_PINNED}" install cargo-ndk --version "${CARGO_NDK_VERSION}" --locked
  fi
  if ! command -v cargo-deny >/dev/null 2>&1; then
    echo "Installing cargo-deny (--locked)..."
    cargo "+${RUST_PINNED}" install cargo-deny --locked
  fi
fi

# 7. Cloudflare Workers backend dependencies (idempotent)
if command -v npm >/dev/null 2>&1 && [[ -f "${ROOT}/backend/package-lock.json" ]]; then
  if [[ ! -d "${ROOT}/backend/node_modules" ]] || [[ "${ROOT}/backend/package-lock.json" -nt "${ROOT}/backend/node_modules/.package-lock.json" ]]; then
    echo "Installing backend npm dependencies..."
    (cd "${ROOT}/backend" && npm ci --no-fund)
  fi
fi

# 8. Flutter Dart dependencies (idempotent)
if command -v flutter >/dev/null 2>&1 && [[ -f "${ROOT}/app/pubspec.yaml" ]]; then
  if [[ ! -f "${ROOT}/app/.dart_tool/package_config.json" ]] || [[ "${ROOT}/app/pubspec.lock" -nt "${ROOT}/app/.dart_tool/package_config.json" ]]; then
    echo "Fetching Flutter pub dependencies..."
    (cd "${ROOT}/app" && flutter pub get)
  fi
fi

# 9. Persist PATH and RADIO_ONNXRUNTIME_DIR idempotently in ~/.bashrc without altering existing guards
touch "${HOME}/.bashrc"
grep -qxF 'export PATH="${HOME}/.local/bin:${PATH}"' "${HOME}/.bashrc" || \
  echo 'export PATH="${HOME}/.local/bin:${PATH}"' >> "${HOME}/.bashrc"
ORT_EXPORT_LINE="export RADIO_ONNXRUNTIME_DIR=$(printf '%q' "${ORT_DIR}")"
grep -qxF "${ORT_EXPORT_LINE}" "${HOME}/.bashrc" || \
  printf '%s\n' "${ORT_EXPORT_LINE}" >> "${HOME}/.bashrc"

echo "DAYTOOL full dev environment ready (ORT=${ORT_DIR}, wasmtime=$("${HOME}/.local/bin/wasmtime" --version), pmtiles=$("${HOME}/.local/bin/pmtiles" version | awk '{print $2}' | tr -d ','), rust=${RUST_PINNED}, cargo-ndk=$(cargo ndk --version 2>/dev/null || echo n/a))"
