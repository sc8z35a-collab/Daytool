#!/usr/bin/env python3
"""800FIX Project — Agent D Cycle 2 Regression Tests ([D-038]).

Lives in tools/ (NOT inside plugins/android-play-forge/) so packaged plugin ZIPs
stay unpolluted. Verifies fail-closed 16 KB ELF alignment and script hardening in
audit_android_security.py and verify_16kb_and_signing.sh.
"""
from __future__ import annotations

import os
import struct
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "plugins" / "android-play-forge" / "skills" / "android-play-forge" / "scripts"
VERIFY_SCRIPT = SCRIPTS_DIR / "verify_16kb_and_signing.sh"

sys.path.insert(0, str(SCRIPTS_DIR))
import audit_android_security as audit_mod  # noqa: E402


def _build_elf64(aligns: list[int], *, declared_phnum: int | None = None, truncate_bytes: int = 0) -> bytes:
    """Build a 64-bit little-endian ELF with PT_LOAD segments for each p_align."""
    phoff = 64
    phentsize = 56
    phnum = len(aligns) if declared_phnum is None else declared_phnum
    ehdr = bytearray(64)
    ehdr[0:4] = b"\x7fELF"
    ehdr[4] = 2  # ELFCLASS64
    ehdr[5] = 1  # ELFDATA2LSB
    struct.pack_into("<Q", ehdr, 0x20, phoff)
    struct.pack_into("<HH", ehdr, 0x36, phentsize, phnum)
    body = bytearray(ehdr)
    for align in aligns:
        phdr = bytearray(56)
        struct.pack_into("<I", phdr, 0x00, 1)  # PT_LOAD
        struct.pack_into("<Q", phdr, 0x30, align)
        body.extend(phdr)
    if truncate_bytes > 0:
        return bytes(body[:-truncate_bytes])
    return bytes(body)


def _build_elf32(p_align: int) -> bytes:
    phoff = 52
    phentsize = 32
    phnum = 1
    ehdr = bytearray(52)
    ehdr[0:4] = b"\x7fELF"
    ehdr[4] = 1  # ELFCLASS32
    ehdr[5] = 1  # ELFDATA2LSB
    struct.pack_into("<I", ehdr, 0x1C, phoff)
    struct.pack_into("<HH", ehdr, 0x2A, phentsize, phnum)
    phdr = bytearray(32)
    struct.pack_into("<I", phdr, 0x00, 1)  # PT_LOAD
    struct.pack_into("<I", phdr, 0x1C, p_align)
    return bytes(ehdr + phdr)


def _create_minimal_app(root: Path) -> Path:
    app_dir = root / "app"
    (app_dir / "src" / "main").mkdir(parents=True, exist_ok=True)
    (app_dir / "build.gradle.kts").write_text(
        'plugins { id("com.android.application") }\n'
        "android { defaultConfig { targetSdk = 37 } }\n",
        encoding="utf-8",
    )
    (app_dir / "src" / "main" / "AndroidManifest.xml").write_text(
        '<?xml version="1.0" encoding="utf-8"?>\n'
        '<manifest xmlns:android="http://schemas.android.com/apk/res/android">\n'
        '  <application android:allowBackup="false" />\n'
        "</manifest>\n",
        encoding="utf-8",
    )
    return app_dir


class Fix800Cycle2Plugin16kbTests(unittest.TestCase):
    def test_elf_min_load_align_rejects_truncated_phnum0_and_non_power_of_two(self) -> None:
        # Valid 16 KB and 64 KB aligned 64-bit ELF
        self.assertEqual(audit_mod.elf_min_load_align(_build_elf64([0x4000, 0x10000])), 0x4000)
        self.assertEqual(audit_mod.elf_min_load_align(_build_elf64([0x10000])), 0x10000)

        # phnum == 0 must fail closed (None)
        self.assertIsNone(audit_mod.elf_min_load_align(_build_elf64([], declared_phnum=0)))

        # Segment 0 valid (0x4000) but segment 1 truncated beyond EOF must fail closed
        truncated = _build_elf64([0x4000, 0x1000], truncate_bytes=16)
        self.assertIsNone(audit_mod.elf_min_load_align(truncated))

        # p_align == 0 and non-power-of-two p_align == 0x4001 must fail closed
        self.assertIsNone(audit_mod.elf_min_load_align(_build_elf64([0])))
        self.assertIsNone(audit_mod.elf_min_load_align(_build_elf64([0x4001])))
        self.assertIsNone(audit_mod.elf_min_load_align(_build_elf64([0x4000, 0x6000])))

    def test_audit_module_fails_closed_on_corrupt_non64_and_unaligned_so(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            app_dir = _create_minimal_app(root)
            arm64 = app_dir / "src" / "main" / "jniLibs" / "arm64-v8a"
            arm64.mkdir(parents=True)

            # Case 1: corrupt / non-ELF .so inside arm64-v8a must trigger FAIL
            so_path = arm64 / "libbad.so"
            so_path.write_bytes(b"NOT_AN_ELF_AT_ALL")
            rep1 = audit_mod.run_audit(root, audit_mod.DEFAULT_EXCLUDES)
            checks1 = {c.id: c for c in rep1.checks}
            self.assertIn("sixteen_kb.prebuilt_so[app]", checks1)
            self.assertEqual(checks1["sixteen_kb.prebuilt_so[app]"].status, "FAIL")
            self.assertIn("invalid/non-64-bit ELF", checks1["sixteen_kb.prebuilt_so[app]"].detail)

            # Case 2: 32-bit ELF misplaced in arm64-v8a must trigger FAIL
            so_path.write_bytes(_build_elf32(0x4000))
            rep2 = audit_mod.run_audit(root, audit_mod.DEFAULT_EXCLUDES)
            checks2 = {c.id: c for c in rep2.checks}
            self.assertIn("sixteen_kb.prebuilt_so[app]", checks2)
            self.assertEqual(checks2["sixteen_kb.prebuilt_so[app]"].status, "FAIL")

            # Case 3: 64-bit ELF with non-power-of-two p_align=0x4001 must trigger FAIL
            so_path.write_bytes(_build_elf64([0x4001]))
            rep3 = audit_mod.run_audit(root, audit_mod.DEFAULT_EXCLUDES)
            checks3 = {c.id: c for c in rep3.checks}
            self.assertIn("sixteen_kb.prebuilt_so[app]", checks3)
            self.assertEqual(checks3["sixteen_kb.prebuilt_so[app]"].status, "FAIL")
            self.assertIn("corrupt/unaligned PT_LOAD", checks3["sixteen_kb.prebuilt_so[app]"].detail)

            # Case 4: valid 16 KB 64-bit ELF in arm64-v8a + 32-bit ELF in armeabi-v7a has no FAIL
            so_path.write_bytes(_build_elf64([0x4000]))
            arm32 = app_dir / "src" / "main" / "jniLibs" / "armeabi-v7a"
            arm32.mkdir(parents=True)
            (arm32 / "libok32.so").write_bytes(_build_elf32(0x1000))
            rep4 = audit_mod.run_audit(root, audit_mod.DEFAULT_EXCLUDES)
            checks4 = {c.id: c for c in rep4.checks}
            self.assertNotIn("sixteen_kb.prebuilt_so[app]", checks4)

    def test_verify_16kb_script_syntax_non_pow2_truncated_and_symlink_dir(self) -> None:
        syntax = subprocess.run(["bash", "-n", str(VERIFY_SCRIPT)], capture_output=True, text=True, timeout=15)
        self.assertEqual(syntax.returncode, 0, syntax.stderr)

        with tempfile.TemporaryDirectory() as td:
            # Non-power-of-two p_align=0x4001 in APK must fail 16 KB check
            apk_non_pow2 = Path(td) / "non_pow2.apk"
            with zipfile.ZipFile(apk_non_pow2, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                zf.writestr("lib/arm64-v8a/libweird.so", _build_elf64([0x4001]))
            proc1 = subprocess.run(
                ["bash", str(VERIFY_SCRIPT), "--allow-debug-cert", str(apk_non_pow2)],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(proc1.returncode, 1)
            self.assertIn("16 KB: 1 library(ies) not 16 KB ready", proc1.stdout)

            # Truncated PT_LOAD table in AAB must fail 16 KB check
            aab_trunc = Path(td) / "trunc.aab"
            with zipfile.ZipFile(aab_trunc, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                zf.writestr("base/lib/arm64-v8a/libtrunc.so", _build_elf64([0x4000, 0x1000], truncate_bytes=16))
            proc2 = subprocess.run(
                ["bash", str(VERIFY_SCRIPT), "--allow-debug-cert", str(aab_trunc)],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(proc2.returncode, 1)
            self.assertIn("16 KB: 1 library(ies) not 16 KB ready", proc2.stdout)

            # Symlinked parent directory for artifact must refuse checksum write
            real_dir = Path(td) / "real_out"
            real_dir.mkdir()
            sym_dir = Path(td) / "sym_out"
            os.symlink(real_dir, sym_dir)
            apk_real = real_dir / "valid.apk"
            with zipfile.ZipFile(apk_real, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                zf.writestr("lib/arm64-v8a/libok.so", _build_elf64([0x4000]))
            apk_via_sym = sym_dir / "valid.apk"
            proc3 = subprocess.run(
                ["bash", str(VERIFY_SCRIPT), "--allow-debug-cert", str(apk_via_sym)],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(proc3.returncode, 1)
            self.assertIn("refusing to overwrite symlink checksum file", proc3.stdout)
            self.assertFalse((real_dir / "valid.apk.sha256").exists())


if __name__ == "__main__":
    unittest.main()
