#!/usr/bin/env bash
# Country Itizu (Q16:A): Air-Gapped / Offline Ed25519 Key Ceremony & Aichi Offline Pack Builder.
#
# Security guarantees:
# - Refuses to write the 32-byte Ed25519 private seed inside any git working tree.
# - Sets `umask 077` so generated seed material is owner-only (`0600`).
# - Builds, signs, and immediately verifies `aichi_offline_pack_<ver>.zip` (Fail-Close).
#
# Usage:
#   scripts/itizu_pack_ceremony.sh keygen       /secure/offline/dir
#   scripts/itizu_pack_ceremony.sh build-pack   /secure/offline/dir/itizu_pack_ed25519.seed <out_zip> [osm_pbf_or_geojson] [pmtiles_path]
#   scripts/itizu_pack_ceremony.sh verify-pack  <zip_path> <pubkey_hex>
set -euo pipefail
umask 077

ROOT="$(python3 -c 'import os, sys; print(os.path.realpath(sys.argv[1]))' "$(dirname "${BASH_SOURCE[0]}")/..")"
PACK_TOOL="${ROOT}/scripts/build_aichi_offline_pack.py"
SPOTS_JSON="${ROOT}/app/assets/itizu/aichi_spots_v1.json"

cmd="${1:-help}"
case "${cmd}" in
  keygen)
    OUT_DIR="${2:-}"
    if [[ -z "${OUT_DIR}" ]]; then
      echo "Usage: $0 keygen <offline_dir_outside_repo>" >&2
      exit 2
    fi
    ABS_OUT="$(python3 -c 'import os, sys; print(os.path.realpath(sys.argv[1]))' "${OUT_DIR}")"
    if [[ "${ABS_OUT}" == "${ROOT}" || "${ABS_OUT}" == "${ROOT}/"* ]]; then
      echo "ERROR (Q16:A): Refusing to write Ed25519 private seed inside git repository (${ROOT})." >&2
      exit 1
    fi
    mkdir -p "${ABS_OUT}"
    ABS_OUT="$(python3 -c 'import os, sys; print(os.path.realpath(sys.argv[1]))' "${ABS_OUT}")"
    if [[ "${ABS_OUT}" == "${ROOT}" || "${ABS_OUT}" == "${ROOT}/"* ]]; then
      echo "ERROR (Q16:A): Refusing to write Ed25519 private seed inside git repository (${ROOT})." >&2
      exit 1
    fi
    if [[ -e "${ABS_OUT}/itizu_pack_ed25519.seed" || -L "${ABS_OUT}/itizu_pack_ed25519.seed" ]]; then
      echo "ERROR: ${ABS_OUT}/itizu_pack_ed25519.seed already exists; refusing to overwrite." >&2
      exit 1
    fi
    python3 "${PACK_TOOL}" keygen --out-dir "${ABS_OUT}"
    PUB_HEX="$(python3 -c 'import json, sys
with open(sys.argv[1], encoding="utf-8") as fh:
    print(json.load(fh)["publicKeyHex"])' "${ABS_OUT}/itizu_pack_ed25519.pub.json")"
    echo ""
    echo "=== GitHub Repository Variable / Release Build Pinning (Safe to publish) ==="
    echo "export ITIZU_PACK_ED25519_PUBKEY_HEX=${PUB_HEX}"
    ;;

  build-pack)
    SEED_FILE="${2:-}"
    OUT_ZIP="${3:-}"
    OSM_INPUT="${4:-}"
    PMTILES_INPUT="${5:-}"
    if [[ -z "${SEED_FILE}" || ! -f "${SEED_FILE}" || -L "${SEED_FILE}" || -z "${OUT_ZIP}" ]]; then
      echo "Usage: $0 build-pack <seed_file> <out_zip> [osm_pbf_or_geojson] [pmtiles_path]" >&2
      exit 2
    fi
    if [[ -n "${OSM_INPUT}" && ( ! -f "${OSM_INPUT}" || -L "${OSM_INPUT}" ) ]]; then
      echo "ERROR: OSM input missing or symlinked: ${OSM_INPUT}" >&2
      exit 1
    fi
    if [[ -n "${PMTILES_INPUT}" && ( ! -f "${PMTILES_INPUT}" || -L "${PMTILES_INPUT}" ) ]]; then
      echo "ERROR: PMTiles input missing or symlinked: ${PMTILES_INPUT}" >&2
      exit 1
    fi
    python3 "${ROOT}/scripts/country_itizu_spot_pin.py" --verify
    TMPDIR_P="$(mktemp -d "${TMPDIR:-/tmp}/itizu_pack_build_XXXXXX")"
    trap 'rm -rf "${TMPDIR_P}"' EXIT
    STAGING="${TMPDIR_P}/staging"
    mkdir -p "${STAGING}"

    # 1. Compile verified 120-spot Aichi 36-azimuth DEM horizon table (ITZH0001)
    python3 "${PACK_TOOL}" build-horizon-from-spots \
      --spots "${SPOTS_JSON}" \
      --out-bin "${STAGING}/aichi_horizon_v1.bin"

    # 2. Extract real Aichi bicycle graph from OSM PBF (via osmium) or GeoJSON, or emit stub if omitted
    if [[ -n "${OSM_INPUT}" ]]; then
      if [[ "${OSM_INPUT}" == *.osm.pbf ]]; then
        command -v osmium >/dev/null || { echo "ERROR: osmium-tool is required for .osm.pbf input" >&2; exit 1; }
        echo "Clipping ${OSM_INPUT} to Aichi BBOX (136.65,34.55,137.85,35.43)..."
        osmium extract -b 136.65,34.55,137.85,35.43 "${OSM_INPUT}" -o "${TMPDIR_P}/aichi.osm.pbf" --overwrite
        osmium tags-filter "${TMPDIR_P}/aichi.osm.pbf" w/highway -o "${TMPDIR_P}/aichi_roads.osm.pbf" --overwrite
        osmium export "${TMPDIR_P}/aichi_roads.osm.pbf" -f geojsonseq -o "${TMPDIR_P}/aichi_roads.geojsonseq" --overwrite
        python3 "${PACK_TOOL}" build-graph-from-geojson \
          --geojson "${TMPDIR_P}/aichi_roads.geojsonseq" \
          --out-graph "${STAGING}/aichi_graph_v1.json"
      else
        python3 "${PACK_TOOL}" build-graph-from-geojson \
          --geojson "${OSM_INPUT}" \
          --out-graph "${STAGING}/aichi_graph_v1.json"
      fi
    else
      printf '{"schemaVersion":1,"region":"Aichi","nodes":[],"edges":[]}\n' > "${STAGING}/aichi_graph_v1.json"
    fi

    # 3. Optional PMTiles vector map archive (canonical name matches ItizuChannelHandler.kt)
    if [[ -n "${PMTILES_INPUT}" ]]; then
      cp "${PMTILES_INPUT}" "${STAGING}/aichi_vector.pmtiles"
    fi

    PACK_VER="$(date -u +%Y.%m.%d)"
    python3 "${PACK_TOOL}" build \
      --input-dir "${STAGING}" \
      --out-zip "${OUT_ZIP}" \
      --seed-file "${SEED_FILE}" \
      --pack-version "${PACK_VER}"

    PUB_HEX="$(python3 - "${SEED_FILE}" <<'PY'
import sys
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization
seed = Path(sys.argv[1]).read_bytes()
if len(seed) != 32:
    raise SystemExit(f"Ed25519 seed must be 32 bytes, got {len(seed)}")
priv = Ed25519PrivateKey.from_private_bytes(seed)
pub = priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
print(pub.hex())
PY
)"
    python3 "${PACK_TOOL}" verify --zip "${OUT_ZIP}" --pubkey-hex "${PUB_HEX}"
    ;;

  extract-pmtiles)
    OUT_PMTILES="${2:-}"
    MAX_ZOOM="${3:-14}"
    if [[ -z "${OUT_PMTILES}" ]]; then
      echo "Usage: $0 extract-pmtiles <out_aichi_vector.pmtiles> [maxzoom=14]" >&2
      exit 2
    fi
    if [[ -L "${OUT_PMTILES}" ]]; then
      echo "ERROR: Refusing to overwrite symlinked output path: ${OUT_PMTILES}" >&2
      exit 1
    fi
    if ! [[ "${MAX_ZOOM}" =~ ^[0-9]+$ ]] || (( MAX_ZOOM < 0 || MAX_ZOOM > 20 )); then
      echo "ERROR: maxzoom must be an integer in [0, 20], got '${MAX_ZOOM}'" >&2
      exit 2
    fi
    command -v pmtiles >/dev/null || { echo "ERROR: go-pmtiles ('pmtiles' CLI) is required on PATH" >&2; exit 1; }
    LATEST_KEY="$(curl -fsSL --proto '=https' --tlsv1.2 --connect-timeout 30 --max-time 60 "https://build-metadata.protomaps.dev/builds.json" | python3 -c '
import json, re, sys
builds = json.load(sys.stdin)
if not isinstance(builds, list) or not builds or not isinstance(builds[-1], dict):
    raise SystemExit("Invalid Protomaps builds.json payload")
key = builds[-1].get("key", "")
if not isinstance(key, str) or not re.fullmatch(r"[A-Za-z0-9._/-]+", key) or key.startswith("/") or ".." in key.split("/"):
    raise SystemExit(f"Unsafe Protomaps build key: {key!r}")
print(key)
')"
    SRC_URL="https://build.protomaps.com/${LATEST_KEY}"
    echo "Extracting Aichi BBOX (136.65,34.55,137.85,35.43, z0..${MAX_ZOOM}) from ${SRC_URL}..."
    mkdir -p "$(dirname "${OUT_PMTILES}")"
    TMP_PMTILES="$(mktemp "${OUT_PMTILES}.tmp.XXXXXX")"
    trap 'rm -f "${TMP_PMTILES}"' EXIT
    pmtiles extract "${SRC_URL}" "${TMP_PMTILES}" \
      --bbox=136.65,34.55,137.85,35.43 \
      --maxzoom="${MAX_ZOOM}"
    mv -f "${TMP_PMTILES}" "${OUT_PMTILES}"
    trap - EXIT
    ls -lh "${OUT_PMTILES}"
    ;;

  verify-pack)
    ZIP_PATH="${2:-}"
    PUB_HEX="${3:-}"
    if [[ -z "${ZIP_PATH}" || ! -f "${ZIP_PATH}" || -z "${PUB_HEX}" ]]; then
      echo "Usage: $0 verify-pack <zip_path> <pubkey_hex>" >&2
      exit 2
    fi
    python3 "${PACK_TOOL}" verify --zip "${ZIP_PATH}" --pubkey-hex "${PUB_HEX}"
    ;;

  *)
    echo "Usage: $0 {keygen <offline_dir> | extract-pmtiles <out.pmtiles> [maxzoom] | build-pack <seed> <out_zip> [osm_pbf|geojson] [pmtiles] | verify-pack <zip> <pubkey_hex>}" >&2
    exit 2
    ;;
esac
