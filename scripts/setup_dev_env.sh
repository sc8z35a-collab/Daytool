#!/usr/bin/env bash
# Reproducible, idempotent development environment setup for DAYTOOL & DAYTOOL Radio.
#
# Installs:
# - Native C++20 build, FLAC verification, audio resampling, and Clang-18 LibFuzzer tools
# - Python audio/ONNX toolchain (numpy, scipy, soundfile, onnx, onnxruntime==1.32.0)
# - Pinned SHA-256 verified ONNX Runtime 1.32.0 SDK (Linux x64 + Android arm64-v8a/x86_64)
# - Pinned SHA-256 verified Wasmtime v51.0.0 CLI (for Rocin'Time 3-way WASI gate)
#
# Safe to run repeatedly (exits 0 idempotently).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WASMTIME_VERSION="51.0.0"
WASMTIME_SHA256="a18020674fac4107f329bc9ed720ea9c88e4b30a61e8a527787bcce051123d32"
WASMTIME_DIR="${HOME}/.local/wasmtime-v${WASMTIME_VERSION}"

# 1. System packages (apt)
if command -v apt-get >/dev/null 2>&1; then
  MISSING_PKGS=()
  for pkg in cmake ninja-build flac libflac-dev libclang-rt-18-dev ffmpeg sox libsndfile1 unzip xz-utils; do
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

# 2. Python audio / ONNX quantization toolchain
if command -v python3 >/dev/null 2>&1; then
  if ! python3 -c "import numpy, scipy, soundfile, onnx, onnxruntime; assert onnxruntime.__version__ == '1.32.0'" >/dev/null 2>&1; then
    echo "Installing Python audio & ONNX 1.32.0 packages..."
    python3 -m pip install --quiet --no-input \
      "numpy>=2.0" "scipy>=1.14" "soundfile>=0.12" "onnx>=1.17" "onnxruntime==1.32.0"
  fi
fi

# 3. Pinned SHA-256 verified ONNX Runtime 1.32.0 C API SDK (Linux x64 + Android 64-bit)
ORT_DIR="$("${ROOT}/scripts/fetch_onnxruntime.sh" --print-dir)"

# 4. Pinned SHA-256 verified Wasmtime v51.0.0 CLI (immune to GitHub API rate limits)
mkdir -p "${HOME}/.local/bin"
if [[ ! -x "${WASMTIME_DIR}/wasmtime" ]]; then
  echo "Installing pinned Wasmtime v${WASMTIME_VERSION}..."
  WT_CACHE="${HOME}/.cache/daytool_radio_sdk/wasmtime-v${WASMTIME_VERSION}-x86_64-linux.tar.xz"
  mkdir -p "$(dirname "${WT_CACHE}")"
  if [[ ! -f "${WT_CACHE}" ]] || [[ "$(sha256sum "${WT_CACHE}" | awk '{print $1}')" != "${WASMTIME_SHA256}" ]]; then
    curl -fsSL --retry 3 --retry-delay 2 -o "${WT_CACHE}.tmp" \
      "https://github.com/bytecodealliance/wasmtime/releases/download/v${WASMTIME_VERSION}/wasmtime-v${WASMTIME_VERSION}-x86_64-linux.tar.xz"
    ACTUAL_WT="$(sha256sum "${WT_CACHE}.tmp" | awk '{print $1}')"
    if [[ "${ACTUAL_WT}" != "${WASMTIME_SHA256}" ]]; then
      rm -f "${WT_CACHE}.tmp"
      echo "::error::Wasmtime SHA-256 mismatch: expected ${WASMTIME_SHA256}, got ${ACTUAL_WT}" >&2
      exit 1
    fi
    mv -f "${WT_CACHE}.tmp" "${WT_CACHE}"
  fi
  rm -rf "${WASMTIME_DIR}" && mkdir -p "${WASMTIME_DIR}"
  tar -xJf "${WT_CACHE}" --strip-components=1 -C "${WASMTIME_DIR}"
fi
ln -sfn "${WASMTIME_DIR}/wasmtime" "${HOME}/.local/bin/wasmtime"

# 5. Persist PATH and RADIO_ONNXRUNTIME_DIR idempotently in ~/.bashrc for non-interactive shells
if [[ -f "${HOME}/.bashrc" ]]; then
  sed -i '/case \$- in/,/esac/d' "${HOME}/.bashrc" 2>/dev/null || true
fi
touch "${HOME}/.bashrc"
grep -qxF 'export PATH="${HOME}/.local/bin:${PATH}"' "${HOME}/.bashrc" || \
  echo 'export PATH="${HOME}/.local/bin:${PATH}"' >> "${HOME}/.bashrc"
grep -qxF "export RADIO_ONNXRUNTIME_DIR=\"${ORT_DIR}\"" "${HOME}/.bashrc" || \
  echo "export RADIO_ONNXRUNTIME_DIR=\"${ORT_DIR}\"" >> "${HOME}/.bashrc"

echo "DAYTOOL dev environment ready (ORT=${ORT_DIR}, wasmtime=$("${HOME}/.local/bin/wasmtime" --version))"
