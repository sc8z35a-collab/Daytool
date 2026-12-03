#!/usr/bin/env bash
# Country Itizu: POCO F7 (HyperOS 3+ / Android 16-17+) ADB Probe & Host Gate Verification Script.
#
# Modes:
#   scripts/country_itizu_poco_f7_check.sh host-check    # verify spot DB, pack crypto/OSM/DEM self-test, APK 16KB ELF alignment
#   scripts/country_itizu_poco_f7_check.sh device-check  # inspect connected POCO F7 via ADB (API, 16KB pages, barometer, GNSS, thermal)
#   scripts/country_itizu_poco_f7_check.sh force-stop    # simulate abrupt task kill (`am force-stop`) for anti-reset check
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PKG="io.github.sc8z35a.daytool"

cmd="${1:-help}"
case "${cmd}" in
  host-check)
    echo "=== 1. Country Itizu 120-Spot Catalog & SHA-256 Pin ==="
    python3 "${ROOT}/scripts/country_itizu_spot_pin.py" --verify
    echo "=== 2. Country Itizu Offline Pack / DEM / OSM / Ed25519 Self-Test ==="
    python3 "${ROOT}/scripts/build_aichi_offline_pack.py" --self-test
    APK_CANDIDATE=""
    for p in \
      "${ROOT}/app/build/app/outputs/flutter-apk/app-release.apk" \
      "${ROOT}/app/build/app/outputs/flutter-apk/app-debug.apk"; do
      if [[ -f "${p}" ]]; then
        APK_CANDIDATE="${p}"
        break
      fi
    done
    if [[ -n "${APK_CANDIDATE}" ]]; then
      echo "=== 3. 16 KB ELF Page Alignment Check (${APK_CANDIDATE}) ==="
      command -v unzip >/dev/null || { echo "FAIL: unzip not found on PATH" >&2; exit 1; }
      command -v readelf >/dev/null || { echo "FAIL: readelf not found on PATH" >&2; exit 1; }
      TMP_SO="$(mktemp -d "${TMPDIR:-/tmp}/itizu_so_check_XXXXXX")"
      trap 'rm -rf "${TMP_SO}"' EXIT
      if ! unzip -q -o "${APK_CANDIDATE}" 'lib/arm64-v8a/*.so' -d "${TMP_SO}"; then
        echo "FAIL: unable to extract lib/arm64-v8a/*.so from ${APK_CANDIDATE}" >&2
        exit 1
      fi
      FAILED=0
      CHECKED=0
      shopt -s nullglob
      for so in "${TMP_SO}"/lib/arm64-v8a/*.so; do
        [[ -f "${so}" ]] || continue
        CHECKED=$((CHECKED + 1))
        bad="$(readelf -lW "${so}" | awk '
          /LOAD/ {
            seen++
            raw = $NF
            val = 0
            if (raw ~ /^0[xX][0-9a-fA-F]+$/) {
              h = tolower(substr(raw, 3))
              for (i = 1; i <= length(h); i++) {
                val = val * 16 + index("0123456789abcdef", substr(h, i, 1)) - 1
              }
            } else if (raw ~ /^[0-9]+$/) {
              val = raw + 0
            }
            if (val < 16384 || (val % 16384) != 0) print raw
          }
          END { if (seen == 0) print "NO_LOAD_SEGMENTS" }
        ')"
        if [[ -n "${bad}" ]]; then
          echo "FAIL 16KB align: $(basename "${so}") has LOAD align: ${bad}" >&2
          FAILED=1
        else
          echo "OK 16KB align: $(basename "${so}")"
        fi
      done
      shopt -u nullglob
      if [[ "${CHECKED}" -eq 0 ]]; then
        echo "FAIL: no lib/arm64-v8a/*.so libraries found in ${APK_CANDIDATE}" >&2
        exit 1
      fi
      [[ "${FAILED}" -eq 0 ]] || exit 1
    else
      echo "INFO: No built APK found yet; skipped APK 16 KB .so scan."
    fi
    echo "COUNTRY_ITIZU_HOST_CHECK_OK"
    ;;

  device-check)
    command -v adb >/dev/null || { echo "ERROR: adb not found on PATH" >&2; exit 1; }
    echo "=== Country Itizu POCO F7 / HyperOS 3+ Hardware Probe ==="
    echo "Model     : $(adb shell getprop ro.product.model | tr -d '\r')"
    echo "SDK API   : $(adb shell getprop ro.build.version.sdk | tr -d '\r')"
    echo "64-bit ABI: $(adb shell getprop ro.product.cpu.abilist64 | tr -d '\r')"
    echo "Page Size : $(adb shell getconf PAGE_SIZE 2>/dev/null | tr -d '\r' || echo unknown)"
    echo "Barometer : $(adb shell dumpsys sensorservice | grep -i -E 'pressure|barometer' | head -n 3 || echo 'None (DEM+GNSS fallback expected on POCO F7)')"
    echo "Thermal   :"
    adb shell dumpsys thermalservice 2>/dev/null | grep -E "Current Status|mStatus" | head -n 5 || true
    echo "GNSS Caps :"
    adb shell dumpsys location 2>/dev/null | grep -i -E 'gnss|hardware|measurements|provider gps' | head -n 10 || true
    ;;

  force-stop)
    command -v adb >/dev/null || { echo "ERROR: adb not found on PATH" >&2; exit 1; }
    echo "Executing force-stop on ${PKG}..."
    adb shell am force-stop "${PKG}"
    echo "Done. Re-open DAYTOOL -> Country Itizu and confirm the locked Aichi destination persists."
    ;;

  *)
    echo "Usage: $0 {host-check | device-check | force-stop}" >&2
    exit 2
    ;;
esac
