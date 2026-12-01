#!/usr/bin/env bash
# Fetches and strictly SHA-256 verifies DAYTOOL Radio 40-instrument studio packs
# (Standard 16-bit 132 MB + Ultra 24-bit 463 MB) from GitHub Releases (`radio-packs-v1`)
# into `app/android/app/src/main/assets/radio/` for full offline APK builds (well under 4 GB).
#
# Play Store AAB builds MUST pass `--clean` before `flutter build appbundle` so the AAB
# base module stays within Google Play's 200 MB limit (shipping Starter 3.25 MB + UIDT download).
#
# Usage:
#   scripts/fetch_radio_studio_packs.sh                        # fetch standard + ultra (SHA-256 verified)
#   scripts/fetch_radio_studio_packs.sh --tiers "standard ultra"
#   scripts/fetch_radio_studio_packs.sh --local-dir /tmp/radio_release_packs  # use local prebuilt dir (still SHA-256 verified)
#   scripts/fetch_radio_studio_packs.sh --clean                # remove non-git Standard/Ultra .rdpk from APK assets
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MANIFEST="${ROOT}/app/assets/radio/pack_manifest.json"
ASSETS_DIR="${ROOT}/app/android/app/src/main/assets/radio"
CACHE_DIR="${RADIO_PACK_CACHE:-${HOME}/.cache/daytool_radio_packs}"
TIERS="standard ultra"
LOCAL_DIR=""
CLEAN=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --tiers)
      TIERS="${2:-}"
      shift 2
      ;;
    --local-dir)
      LOCAL_DIR="${2:-}"
      shift 2
      ;;
    --clean)
      CLEAN=1
      shift
      ;;
    *)
      echo "Usage: $0 [--tiers \"standard ultra\"] [--local-dir DIR] [--clean]" >&2
      exit 2
      ;;
  esac
done

if [[ "${CLEAN}" -eq 1 ]]; then
  rm -f "${ASSETS_DIR}"/daytool_radio_standard_*.rdpk "${ASSETS_DIR}"/daytool_radio_ultra_*.rdpk
  echo "Cleaned non-git Standard/Ultra .rdpk packs from ${ASSETS_DIR}"
  exit 0
fi

if [[ ! -f "${MANIFEST}" ]]; then
  echo "::error::Missing Radio pack manifest: ${MANIFEST}" >&2
  exit 1
fi

mkdir -p "${CACHE_DIR}" "${ASSETS_DIR}"

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}

python3 - "${MANIFEST}" "${TIERS}" <<'PY' | while IFS=$'\t' read -r tier fname expected_sha expected_bytes url; do
import json, sys
manifest = json.loads(open(sys.argv[1], encoding="utf-8").read())
want = set(sys.argv[2].split())
found = set()
for p in manifest.get("packs", []):
    t = p.get("tier", "")
    if t in want:
        found.add(t)
        print(f"{t}\t{p['file']}\t{p['sha256']}\t{p['total_bytes']}\t{p['url']}")
missing = want - found
if missing:
    raise SystemExit(f"Missing tiers in manifest: {sorted(missing)}")
PY
  dest="${ASSETS_DIR}/${fname}"
  cached="${CACHE_DIR}/${fname}"

  if [[ -f "${dest}" ]] && [[ "$(sha256_file "${dest}")" == "${expected_sha}" ]]; then
    echo "ok ${tier}: ${fname} already verified in assets (${expected_bytes} bytes)"
    continue
  fi

  if [[ -n "${LOCAL_DIR}" && -f "${LOCAL_DIR}/${fname}" ]]; then
    local_sha="$(sha256_file "${LOCAL_DIR}/${fname}")"
    if [[ "${local_sha}" == "${expected_sha}" ]]; then
      cp -f "${LOCAL_DIR}/${fname}" "${cached}"
    else
      echo "warning: local ${LOCAL_DIR}/${fname} sha256 mismatch (${local_sha} != ${expected_sha}), falling back to download" >&2
    fi
  fi

  if [[ ! -f "${cached}" ]] || [[ "$(sha256_file "${cached}")" != "${expected_sha}" ]]; then
    echo "Downloading ${tier} pack (${fname}, $(( expected_bytes / 1048576 )) MiB) from ${url} ..."
    tmp="${cached}.tmp.$$"
    curl -fsSL --retry 3 --retry-delay 3 -o "${tmp}" "${url}"
    actual_sha="$(sha256_file "${tmp}")"
    if [[ "${actual_sha}" != "${expected_sha}" ]]; then
      rm -f "${tmp}"
      echo "::error::SHA-256 mismatch for ${fname}: expected ${expected_sha}, got ${actual_sha}" >&2
      exit 1
    fi
    mv -f "${tmp}" "${cached}"
  fi

  cp -f "${cached}" "${dest}.tmp.$$"
  mv -f "${dest}.tmp.$$" "${dest}"
  echo "verified ${tier}: ${dest} (${expected_bytes} bytes, sha256=${expected_sha:0:16}...)"
done
