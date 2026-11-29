#!/usr/bin/env bash
# android-play-forge — verify a built APK / AAB before distribution.
#
#   bash verify_16kb_and_signing.sh <app-release.apk|app-release.aab> [--allow-debug-cert]
#
# Checks (exit 1 on any failure):
#   1. Every 64-bit native library (arm64-v8a / x86_64 — the only ABIs that run on 16 KB page
#      devices) has all ELF PT_LOAD segments aligned to >= 16 KB (0x4000). 32-bit libraries are
#      listed for information only (16 KB pages exist only on 64-bit devices).
#   2. APK only: every *uncompressed* 64-bit .so starts on a 16 KB boundary inside the zip.
#   3. Signature: apksigner verify (APK, v2/v3) or jarsigner (AAB); prints certificate SHA-1/SHA-256.
#      A certificate whose subject is "CN=Android Debug" fails unless --allow-debug-cert is given.
#   4. Writes <file>.sha256 next to the artifact and prints the checksum.
# Output is Markdown so CI can append it to the job summary.
set -euo pipefail

ARTIFACT="${1:-}"
ALLOW_DEBUG="false"
[[ "${2:-}" == "--allow-debug-cert" ]] && ALLOW_DEBUG="true"
if [[ -z "${ARTIFACT}" || ! -f "${ARTIFACT}" ]]; then
  echo "usage: $0 <app.apk|app.aab> [--allow-debug-cert]" >&2
  exit 2
fi
PYTHON="$(command -v python3 || command -v python || true)"
if [[ -z "${PYTHON}" ]]; then
  echo "python3 is required" >&2
  exit 2
fi

FAILED=0
NAME="$(basename "${ARTIFACT}")"
echo "### ${NAME}"
echo ""

# ---- 1 & 2: 16 KB checks --------------------------------------------------------------------------
if ! "${PYTHON}" - "${ARTIFACT}" <<'PY'
import struct, sys, zipfile

path = sys.argv[1]
is_apk = path.lower().endswith(".apk")
PAGE = 0x4000
bad, rows = [], []

def elf_is_64(data):
    return len(data) > 4 and data[:4] == b"\x7fELF" and data[4] == 2

def min_load_align(data):
    if len(data) < 64 or data[:4] != b"\x7fELF":
        return None
    is64 = data[4] == 2
    e = "<" if data[5] == 1 else ">"
    if is64:
        phoff = struct.unpack_from(e + "Q", data, 0x20)[0]
        phentsize, phnum = struct.unpack_from(e + "HH", data, 0x36)
    else:
        phoff = struct.unpack_from(e + "I", data, 0x1C)[0]
        phentsize, phnum = struct.unpack_from(e + "HH", data, 0x2A)
    aligns = []
    for i in range(phnum):
        off = phoff + i * phentsize
        if off + phentsize > len(data):
            break
        if struct.unpack_from(e + "I", data, off)[0] == 1:  # PT_LOAD
            aligns.append(struct.unpack_from(e + ("Q" if is64 else "I"), data, off + (0x30 if is64 else 0x1C))[0])
    return min(aligns) if aligns else None

with zipfile.ZipFile(path) as zf, open(path, "rb") as raw:
    libs = [i for i in zf.infolist() if i.filename.endswith(".so") and "/lib/" in "/" + i.filename]
    checked = 0
    for info in libs:
        data = zf.read(info)
        align = min_load_align(data)
        if not elf_is_64(data):
            rows.append((info.filename, "-" if align is None else hex(align), "n/a (32-bit)", "-"))
            continue
        checked += 1
        elf_ok = align is not None and align >= PAGE
        zip_note = "-"
        zip_ok = True
        if is_apk and info.compress_type == zipfile.ZIP_STORED:
            raw.seek(info.header_offset)
            header = raw.read(30)
            name_len, extra_len = struct.unpack("<HH", header[26:30])
            data_offset = info.header_offset + 30 + name_len + extra_len
            zip_ok = data_offset % PAGE == 0
            zip_note = "ok" if zip_ok else f"offset {data_offset} % 16384 = {data_offset % PAGE}"
        elif is_apk:
            zip_note = "compressed (useLegacyPackaging)"
        if not (elf_ok and zip_ok):
            bad.append(info.filename)
        rows.append((info.filename, "-" if align is None else hex(align), "✅" if elf_ok else "❌", zip_note))

print(f"- Native libraries: {len(libs)} ({checked} x 64-bit checked)")
if libs:
    print("")
    print("| .so | min PT_LOAD p_align | ELF 16 KB (64-bit) | zip alignment (APK) |")
    print("| :-- | :-- | :-: | :-- |")
    for r in rows:
        print(f"| `{r[0]}` | {r[1]} | {r[2]} | {r[3]} |")
print("")
if bad:
    print(f"- ❌ 16 KB: {len(bad)} library(ies) not 16 KB ready")
    sys.exit(1)
print("- ✅ 16 KB page size: OK (64-bit libraries)" if checked else "- ✅ 16 KB page size: no 64-bit native libraries")
PY
then
  FAILED=1
fi

# ---- 3: signature -----------------------------------------------------------------------------------
find_apksigner() {
  if command -v apksigner >/dev/null 2>&1; then command -v apksigner; return; fi
  for base in "${ANDROID_HOME:-}" "${ANDROID_SDK_ROOT:-}" "${HOME}/Android/Sdk" /opt/android-sdk /usr/local/lib/android/sdk; do
    [[ -n "${base}" && -d "${base}/build-tools" ]] || continue
    local candidate
    candidate="$(ls -1d "${base}"/build-tools/*/apksigner 2>/dev/null | sort -V | tail -1 || true)"
    if [[ -n "${candidate}" ]]; then echo "${candidate}"; return; fi
  done
}

CERT_TEXT=""
if [[ "${ARTIFACT,,}" == *.apk ]]; then
  APKSIGNER="$(find_apksigner || true)"
  if [[ -n "${APKSIGNER}" ]]; then
    if CERT_TEXT="$("${APKSIGNER}" verify --verbose --print-certs "${ARTIFACT}" 2>&1)"; then
      echo "- ✅ apksigner verify: OK ($(printf '%s\n' "${CERT_TEXT}" | grep -E '^Verified using v[0-9]+ scheme.*: true' | sed -E 's/Verified using (v[0-9.]+) scheme.*/\1/' | paste -sd, -))"
    else
      echo "- ❌ apksigner verify failed"
      printf '%s\n' "${CERT_TEXT}" | sed 's/^/    /' | head -20
      FAILED=1
    fi
  else
    echo "- ⚠️ apksigner not found (install Android SDK build-tools); falling back to keytool (v1 signatures only)"
    CERT_TEXT="$(keytool -printcert -jarfile "${ARTIFACT}" 2>&1 || true)"
  fi
else
  if command -v jarsigner >/dev/null 2>&1; then
    if jarsigner -verify "${ARTIFACT}" >/dev/null 2>&1; then
      echo "- ✅ jarsigner verify: OK"
    else
      echo "- ❌ jarsigner verify failed (AAB must be signed with the upload key)"
      FAILED=1
    fi
  fi
  CERT_TEXT="$(keytool -printcert -jarfile "${ARTIFACT}" 2>&1 || true)"
fi

SHA256_CERT="$(printf '%s\n' "${CERT_TEXT}" | grep -iE 'SHA-?256' | head -1 | sed -E 's/.*SHA-?256[^:]*:[[:space:]]*//' || true)"
SHA1_CERT="$(printf '%s\n' "${CERT_TEXT}" | grep -iE 'SHA-?1( |:)' | head -1 | sed -E 's/.*SHA-?1[^:]*:[[:space:]]*//' || true)"
SUBJECT="$(printf '%s\n' "${CERT_TEXT}" | grep -iE 'DN:|Owner:' | head -1 | sed -E 's/.*(DN|Owner):[[:space:]]*//' || true)"
[[ -n "${SUBJECT}" ]] && echo "- Signer: \`${SUBJECT}\`"
[[ -n "${SHA1_CERT}" ]] && echo "- Certificate SHA-1: \`${SHA1_CERT}\`"
[[ -n "${SHA256_CERT}" ]] && echo "- Certificate SHA-256: \`${SHA256_CERT}\`"
if [[ -z "${SHA256_CERT}" && -z "${SHA1_CERT}" ]]; then
  echo "- ❌ no signing certificate found"
  FAILED=1
fi
if [[ "${SUBJECT}" == *"CN=Android Debug"* && "${ALLOW_DEBUG}" != "true" ]]; then
  echo "- ❌ signed with the Android DEBUG certificate (never distribute this build)"
  FAILED=1
fi

# ---- 4: checksum -------------------------------------------------------------------------------------
SUM="$(sha256sum "${ARTIFACT}" | awk '{print $1}')"
printf '%s  %s\n' "${SUM}" "${NAME}" > "${ARTIFACT}.sha256"
echo "- SHA-256 (file): \`${SUM}\`"
echo ""

if [[ "${FAILED}" -ne 0 ]]; then
  echo "**Result: ❌ FAILED**"
  exit 1
fi
echo "**Result: ✅ PASSED**"
