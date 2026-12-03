#!/usr/bin/env bash
# Rocin'Time v1.0 (Q37 / Q39 / Idea 12): Offline Air-Gapped Dual PQC Key Ceremony & WASM Signing.
#
# Security guarantees:
# - Refuses to write the 80-byte private seed inside any git working tree.
# - Sets `umask 077` so generated seed material is owner-only (`0600`).
# - Signs `rocintime_wasm.wasm` with BOTH ML-DSA-65 (FIPS 204) and SLH-DSA-SHA2-128s (FIPS 205),
#   verifies the signature immediately, and prints the exact `ROCINTIME_RELEASE_*_PK_HEX`
#   environment exports for reproducible release builds.
#
# Usage:
#   scripts/rocintime_pqc_ceremony.sh keygen  /secure/offline/dir
#   scripts/rocintime_pqc_ceremony.sh sign    /secure/offline/dir/rocintime_release.pqc.seed [wasm_path] [out_sig_json]
#   scripts/rocintime_pqc_ceremony.sh verify  /secure/offline/dir/rocintime_release_pub.json [wasm_path] [sig_json]
set -euo pipefail
umask 077

ROOT="$(python3 -c 'import os, sys; print(os.path.realpath(sys.argv[1]))' "$(dirname "${BASH_SOURCE[0]}")/..")"
CLI="${ROOT}/rust/rocintime_core/target/release/rocintime-cli"
DEFAULT_WASM="${ROOT}/rust/rocintime_core/target/wasm32-wasip2/release/rocintime_wasm.wasm"

ensure_cli() {
  if [[ ! -x "${CLI}" ]]; then
    echo "Building rocintime-cli (release)..."
    cargo build --locked --manifest-path "${ROOT}/rust/rocintime_core/Cargo.toml" --bin rocintime-cli --release
  fi
}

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
      echo "ERROR (Q37): Refusing to write offline PQC seed inside git repository (${ROOT})." >&2
      exit 1
    fi
    mkdir -p "${ABS_OUT}"
    ABS_OUT="$(python3 -c 'import os, sys; print(os.path.realpath(sys.argv[1]))' "${ABS_OUT}")"
    if [[ "${ABS_OUT}" == "${ROOT}" || "${ABS_OUT}" == "${ROOT}/"* ]]; then
      echo "ERROR (Q37): Refusing to write offline PQC seed inside git repository (${ROOT})." >&2
      exit 1
    fi
    ensure_cli
    SEED="${ABS_OUT}/rocintime_release.pqc.seed"
    PUB="${ABS_OUT}/rocintime_release_pub.json"
    if [[ -e "${SEED}" || -L "${SEED}" || -e "${PUB}" || -L "${PUB}" ]]; then
      echo "ERROR: ${SEED} or ${PUB} already exists; refusing to overwrite existing root key material." >&2
      exit 1
    fi
    "${CLI}" keygen-pqc --out-seed "${SEED}" --out-pub "${PUB}"
    echo ""
    echo "=== Release Build Public Key Pinning (Safe to configure in CI/Release env) ==="
    python3 - "${PUB}" <<'PY'
import json, re, sys
with open(sys.argv[1], encoding="utf-8") as fh:
    d = json.load(fh)
for k in ("ROCINTIME_RELEASE_MLDSA65_PK_HEX", "ROCINTIME_RELEASE_SLH_DSA_PK_HEX"):
    val = d.get(k, "")
    if not isinstance(val, str) or not re.fullmatch(r"[0-9a-fA-F]+", val):
        raise SystemExit(f"Invalid hex public key for {k}")
    print(f"export {k}={val}")
PY
    ;;
  sign)
    SEED="${2:-}"
    WASM="${3:-${DEFAULT_WASM}}"
    OUT_SIG="${4:-${WASM}.pqc.sig.json}"
    if [[ -z "${SEED}" || ! -f "${SEED}" || -L "${SEED}" ]]; then
      echo "Usage: $0 sign <seed_file> [wasm_path] [out_sig_json]" >&2
      exit 2
    fi
    if [[ -L "${OUT_SIG}" ]]; then
      echo "ERROR: Refusing to overwrite symlinked signature output: ${OUT_SIG}" >&2
      exit 1
    fi
    if [[ ! -f "${WASM}" ]]; then
      "${ROOT}/scripts/build_rocintime_core.sh" --wasm
    fi
    ensure_cli
    "${CLI}" sign-wasm --seed "${SEED}" --wasm "${WASM}" --out-sig "${OUT_SIG}"
    ;;
  verify)
    PUB="${2:-}"
    WASM="${3:-${DEFAULT_WASM}}"
    SIG="${4:-${WASM}.pqc.sig.json}"
    if [[ -z "${PUB}" || ! -f "${PUB}" || ! -f "${WASM}" || ! -f "${SIG}" ]]; then
      echo "Usage: $0 verify <pub_json> [wasm_path] [sig_json]" >&2
      exit 2
    fi
    ensure_cli
    "${CLI}" verify-wasm --pub "${PUB}" --wasm "${WASM}" --sig "${SIG}"
    ;;
  *)
    echo "Usage: $0 {keygen <offline_dir> | sign <seed> [wasm] [out_sig] | verify <pub_json> [wasm] [sig]}" >&2
    exit 2
    ;;
esac
