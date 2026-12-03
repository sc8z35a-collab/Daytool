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

ARTIFACT=""
ALLOW_DEBUG="false"
while [[ $# -gt 0 ]]; do
  case "$1" in
    --allow-debug-cert)
      ALLOW_DEBUG="true"
      shift
      ;;
    --)
      shift
      if [[ $# -gt 0 && -z "${ARTIFACT}" ]]; then
        ARTIFACT="$1"
        shift
      fi
      if [[ $# -gt 0 ]]; then
        echo "unexpected extra arguments: $*" >&2
        echo "usage: $0 <app.apk|app.aab> [--allow-debug-cert]" >&2
        exit 2
      fi
      ;;
    -*)
      echo "unknown option: $1" >&2
      echo "usage: $0 <app.apk|app.aab> [--allow-debug-cert]" >&2
      exit 2
      ;;
    *)
      if [[ -n "${ARTIFACT}" ]]; then
        echo "unexpected extra argument: $1" >&2
        echo "usage: $0 <app.apk|app.aab> [--allow-debug-cert]" >&2
        exit 2
      fi
      ARTIFACT="$1"
      shift
      ;;
  esac
done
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
if ! "${PYTHON}" -B - "${ARTIFACT}" <<'PY'
import struct, sys, zipfile

path = sys.argv[1]
is_apk = path.lower().endswith(".apk")
PAGE = 0x4000
ABI64 = ("arm64-v8a", "x86_64")
bad, rows = [], []

def elf_is_64(data):
    return len(data) >= 64 and data[:4] == b"\x7fELF" and data[4] == 2 and data[5] in (1, 2)

def is_64bit_abi_path(filename):
    parts = [p for p in filename.replace("\\", "/").split("/") if p]
    for i, seg in enumerate(parts):
        if seg == "lib" and i + 1 < len(parts) and parts[i + 1] in ABI64:
            return True
    return False

def min_load_align(data):
    if len(data) < 52 or data[:4] != b"\x7fELF":
        return None
    ei_class, ei_data = data[4], data[5]
    if ei_class not in (1, 2) or ei_data not in (1, 2):
        return None
    is64 = ei_class == 2
    if is64 and len(data) < 64:
        return None
    e = "<" if ei_data == 1 else ">"
    min_phent = 56 if is64 else 32
    if is64:
        phoff = struct.unpack_from(e + "Q", data, 0x20)[0]
        phentsize, phnum = struct.unpack_from(e + "HH", data, 0x36)
    else:
        phoff = struct.unpack_from(e + "I", data, 0x1C)[0]
        phentsize, phnum = struct.unpack_from(e + "HH", data, 0x2A)
    if phentsize < min_phent or phnum == 0 or phoff >= len(data):
        return None
    if phoff + phnum * phentsize > len(data):
        return None
    aligns = []
    for i in range(phnum):
        off = phoff + i * phentsize
        if struct.unpack_from(e + "I", data, off)[0] == 1:  # PT_LOAD
            p_align = struct.unpack_from(e + ("Q" if is64 else "I"), data, off + (0x30 if is64 else 0x1C))[0]
            if p_align == 0 or (p_align & (p_align - 1)) != 0:
                return None
            aligns.append(p_align)
    return min(aligns) if aligns else None

MAX_SO_BYTES = 256 * 1024 * 1024  # 256 MiB per .so zip-bomb guard

def read_bounded(zf_obj, info_obj):
    with zf_obj.open(info_obj, "r") as stream:
        data = stream.read(MAX_SO_BYTES + 1)
    if len(data) > MAX_SO_BYTES:
        raise ValueError(f"{info_obj.filename} exceeds {MAX_SO_BYTES} bytes")
    return data

try:
    zf = zipfile.ZipFile(path)
except (zipfile.BadZipFile, OSError) as exc:
    print(f"- ❌ invalid archive: {exc}")
    sys.exit(1)

with zf, open(path, "rb") as raw:
    libs = [i for i in zf.infolist() if i.filename.endswith(".so") and "/lib/" in "/" + i.filename]
    checked = 0
    for info in libs:
        try:
            data = read_bounded(zf, info)
        except (ValueError, zipfile.BadZipFile, OSError) as exc:
            checked += 1
            bad.append(info.filename)
            rows.append((info.filename, "-", f"❌ ({exc})", "-"))
            continue
        align = min_load_align(data)
        in_64_abi = is_64bit_abi_path(info.filename)
        if not elf_is_64(data):
            if in_64_abi:
                checked += 1
                bad.append(info.filename)
                rows.append((info.filename, "-" if align is None else hex(align), "❌ (invalid/non-64-bit ELF)", "-"))
            else:
                rows.append((info.filename, "-" if align is None else hex(align), "n/a (32-bit)", "-"))
            continue
        checked += 1
        elf_ok = align is not None and align >= PAGE and (align & (align - 1)) == 0
        zip_note = "-"
        zip_ok = True
        if is_apk and info.compress_type == zipfile.ZIP_STORED:
            raw.seek(info.header_offset)
            header = raw.read(30)
            if len(header) != 30 or header[:4] != b"PK\x03\x04":
                zip_ok = False
                zip_note = "invalid zip local file header"
            else:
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
  local base p candidate
  for base in "${ANDROID_HOME:-}" "${ANDROID_SDK_ROOT:-}" "${HOME}/Android/Sdk" /opt/android-sdk /usr/local/lib/android/sdk; do
    [[ -n "${base}" && -d "${base}/build-tools" ]] || continue
    local matches=()
    for p in "${base}"/build-tools/*/apksigner; do
      [[ -x "${p}" ]] && matches+=("${p}")
    done
    if [[ ${#matches[@]} -gt 0 ]]; then
      candidate="$(printf '%s\0' "${matches[@]}" | sort -zV | tr '\0' '\n' | tail -1)"
      if [[ -n "${candidate}" && -x "${candidate}" ]]; then
        printf '%s\n' "${candidate}"
        return
      fi
    fi
  done
}

CERT_TEXT=""
if [[ "${ARTIFACT,,}" == *.apk ]]; then
  APKSIGNER="$(find_apksigner || true)"
  if [[ -n "${APKSIGNER}" ]]; then
    if CERT_TEXT="$("${APKSIGNER}" verify --verbose --print-certs "${ARTIFACT}" 2>&1)"; then
      SCHEMES="$(printf '%s\n' "${CERT_TEXT}" | grep -E '^Verified using v[0-9]+ scheme.*: true' | sed -E 's/Verified using (v[0-9.]+) scheme.*/\1/' | paste -sd, - || true)"
      echo "- ✅ apksigner verify: OK (${SCHEMES:-verified})"
    else
      echo "- ❌ apksigner verify failed"
      printf '%s\n' "${CERT_TEXT}" | sed 's/^/    /' | head -20
      FAILED=1
    fi
  else
    echo "- ❌ apksigner not found (install Android SDK build-tools; cannot verify APK v2/v3 signatures)"
    FAILED=1
    if command -v keytool >/dev/null 2>&1; then
      CERT_TEXT="$(keytool -printcert -jarfile "${ARTIFACT}" 2>&1 || true)"
    fi
  fi
else
  if command -v jarsigner >/dev/null 2>&1; then
    if jarsigner -verify -strict "${ARTIFACT}" >/dev/null 2>&1; then
      echo "- ✅ jarsigner verify -strict: OK"
    else
      echo "- ❌ jarsigner verify -strict failed (AAB must be validly signed with the upload key)"
      FAILED=1
    fi
  else
    echo "- ❌ jarsigner not found (install JDK; cannot verify AAB signature)"
    FAILED=1
  fi
  if command -v keytool >/dev/null 2>&1; then
    CERT_TEXT="$(keytool -printcert -jarfile "${ARTIFACT}" 2>&1 || true)"
  fi
fi

SHA256_CERT="$(printf '%s\n' "${CERT_TEXT}" | grep -iE 'SHA-?256' | head -1 | sed -E 's/.*SHA-?256[^:]*:[[:space:]]*//' || true)"
SHA1_CERT="$(printf '%s\n' "${CERT_TEXT}" | grep -iE 'SHA-?1( |:)' | head -1 | sed -E 's/.*SHA-?1[^:]*:[[:space:]]*//' || true)"
ALL_SUBJECTS="$(printf '%s\n' "${CERT_TEXT}" | grep -iE '(DN|Owner):' | sed -E 's/.*(DN|Owner):[[:space:]]*//' || true)"
SUBJECT="$(printf '%s\n' "${ALL_SUBJECTS}" | head -1 || true)"
[[ -n "${SUBJECT}" ]] && echo "- Signer: \`${SUBJECT}\`"
[[ -n "${SHA1_CERT}" ]] && echo "- Certificate SHA-1: \`${SHA1_CERT}\`"
[[ -n "${SHA256_CERT}" ]] && echo "- Certificate SHA-256: \`${SHA256_CERT}\`"
if [[ -z "${SHA256_CERT}" && -z "${SHA1_CERT}" ]]; then
  echo "- ❌ no signing certificate found"
  FAILED=1
fi
if printf '%s\n' "${ALL_SUBJECTS}" | grep -qiE 'CN[[:space:]]*=[[:space:]]*Android Debug' && [[ "${ALLOW_DEBUG}" != "true" ]]; then
  echo "- ❌ signed with the Android DEBUG certificate (never distribute this build)"
  FAILED=1
fi

# ---- 4: checksum -------------------------------------------------------------------------------------
compute_sha256() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print $1}'
  else
    "${PYTHON}" -B -c 'import hashlib, sys; h = hashlib.sha256();
with open(sys.argv[1], "rb") as f:
    for chunk in iter(lambda: f.read(65536), b""):
        h.update(chunk)
print(h.hexdigest())' "$1"
  fi
}

SUM="$(compute_sha256 "${ARTIFACT}")"
SHA_OUT="${ARTIFACT}.sha256"
if [[ -L "${SHA_OUT}" || -L "$(dirname "${SHA_OUT}")" ]]; then
  echo "- ❌ refusing to overwrite symlink checksum file: ${SHA_OUT}"
  FAILED=1
else
  TMP_SHA="$(mktemp "$(dirname "${SHA_OUT}")/.sha256.XXXXXX")"
  trap 'rc=$?; rm -f "${TMP_SHA:-}"; exit "${rc}"' EXIT
  printf '%s  %s\n' "${SUM}" "${NAME}" > "${TMP_SHA}"
  mv -f "${TMP_SHA}" "${SHA_OUT}"
  TMP_SHA=""
  trap - EXIT
fi
echo "- SHA-256 (file): \`${SUM}\`"
echo ""

if [[ "${FAILED}" -ne 0 ]]; then
  echo "**Result: ❌ FAILED**"
  exit 1
fi
echo "**Result: ✅ PASSED**"
