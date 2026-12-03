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
      if [[ $# -lt 2 ]]; then
        echo "ERROR: --tiers requires an argument" >&2
        exit 2
      fi
      TIERS="$2"
      shift 2
      ;;
    --local-dir)
      if [[ $# -lt 2 ]]; then
        echo "ERROR: --local-dir requires an argument" >&2
        exit 2
      fi
      LOCAL_DIR="$2"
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
ACTIVE_TMP_FILES=()
cleanup_tmp() {
  local f
  for f in "${ACTIVE_TMP_FILES[@]:-}"; do
    if [[ -n "${f}" ]]; then
      rm -f "${f}"
    fi
  done
}
trap cleanup_tmp EXIT

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}

file_size_bytes() {
  stat -c %s "$1" 2>/dev/null || stat -f %z "$1"
}

MANIFEST_ROWS="$(python3 -B - "${MANIFEST}" "${TIERS}" <<'PY'
import json, re, sys
with open(sys.argv[1], encoding="utf-8") as fh:
    manifest = json.load(fh)
if not isinstance(manifest, dict):
    raise SystemExit("Manifest root must be a JSON object")
want = set(sys.argv[2].split())
if not want:
    raise SystemExit("No pack tiers specified")
found = set()
for p in manifest.get("packs", []):
    if not isinstance(p, dict):
        continue
    t = p.get("tier", "")
    if t in want:
        fname = p.get("file", "")
        sha = p.get("sha256", "")
        total_bytes = p.get("total_bytes")
        url = p.get("url", "")
        if not isinstance(fname, str) or not fname or "/" in fname or "\\" in fname or fname in (".", "..") or ".." in fname or any(ord(c) < 32 for c in fname):
            raise SystemExit(f"Unsafe manifest filename: {fname!r}")
        if not isinstance(sha, str) or not re.fullmatch(r"[0-9a-f]{64}", sha):
            raise SystemExit(f"Invalid manifest sha256 for {fname}: {sha!r}")
        if isinstance(total_bytes, bool) or not isinstance(total_bytes, int) or total_bytes < 0:
            raise SystemExit(f"Invalid manifest total_bytes for {fname}: {total_bytes!r}")
        if not isinstance(url, str) or not url.startswith("https://") or any(c in url for c in ("\t", "\n", "\r")):
            raise SystemExit(f"Unsafe manifest url for {fname}: {url!r}")
        found.add(t)
        print(f"{t}\t{fname}\t{sha}\t{total_bytes}\t{url}")
missing = want - found
if missing:
    raise SystemExit(f"Missing tiers in manifest: {sorted(missing)}")
PY
)"

while IFS=$'\t' read -r tier fname expected_sha expected_bytes url; do
  [[ -n "${tier}" ]] || continue
  dest="${ASSETS_DIR}/${fname}"
  cached="${CACHE_DIR}/${fname}"

  if [[ -f "${dest}" && ! -L "${dest}" ]] && [[ "$(file_size_bytes "${dest}")" == "${expected_bytes}" ]] && [[ "$(sha256_file "${dest}")" == "${expected_sha}" ]]; then
    echo "ok ${tier}: ${fname} already verified in assets (${expected_bytes} bytes)"
    continue
  fi

  if [[ -n "${LOCAL_DIR}" && -f "${LOCAL_DIR}/${fname}" && ! -L "${LOCAL_DIR}/${fname}" ]]; then
    local_sha="$(sha256_file "${LOCAL_DIR}/${fname}")"
    local_bytes="$(file_size_bytes "${LOCAL_DIR}/${fname}")"
    if [[ "${local_sha}" == "${expected_sha}" && "${local_bytes}" == "${expected_bytes}" ]]; then
      local_tmp="$(mktemp "${cached}.tmp.XXXXXX")"
      ACTIVE_TMP_FILES+=("${local_tmp}")
      cp -f "${LOCAL_DIR}/${fname}" "${local_tmp}"
      mv -f "${local_tmp}" "${cached}"
    else
      echo "warning: local ${LOCAL_DIR}/${fname} mismatch (sha=${local_sha}, bytes=${local_bytes}), falling back to download" >&2
    fi
  fi

  if [[ ! -f "${cached}" || -L "${cached}" ]] || [[ "$(file_size_bytes "${cached}")" != "${expected_bytes}" ]] || [[ "$(sha256_file "${cached}")" != "${expected_sha}" ]]; then
    echo "Downloading ${tier} pack (${fname}, $(( expected_bytes / 1048576 )) MiB) from ${url} ..."
    tmp="$(mktemp "${cached}.tmp.XXXXXX")"
    ACTIVE_TMP_FILES+=("${tmp}")
    curl -fsSL --proto '=https' --tlsv1.2 --connect-timeout 30 --retry 3 --retry-delay 3 -o "${tmp}" -- "${url}"
    actual_bytes="$(file_size_bytes "${tmp}")"
    actual_sha="$(sha256_file "${tmp}")"
    if [[ "${actual_bytes}" != "${expected_bytes}" || "${actual_sha}" != "${expected_sha}" ]]; then
      rm -f "${tmp}"
      echo "::error::Integrity mismatch for ${fname}: expected (${expected_bytes}B, ${expected_sha}), got (${actual_bytes}B, ${actual_sha})" >&2
      exit 1
    fi
    mv -f "${tmp}" "${cached}"
  fi

  if [[ -L "${dest}" ]]; then
    echo "::error::Refusing to overwrite symlinked asset: ${dest}" >&2
    exit 1
  fi
  dest_tmp="$(mktemp "${dest}.tmp.XXXXXX")"
  ACTIVE_TMP_FILES+=("${dest_tmp}")
  cp -f "${cached}" "${dest_tmp}"
  mv -f "${dest_tmp}" "${dest}"
  echo "verified ${tier}: ${dest} (${expected_bytes} bytes, sha256=${expected_sha:0:16}...)"
done <<< "${MANIFEST_ROWS}"
