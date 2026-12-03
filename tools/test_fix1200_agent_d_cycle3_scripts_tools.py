#!/usr/bin/env python3
"""1200 FIX Agent D Cycle 3 regression tests ([D-233]..[D-300]).

Covers scripts/*.py, scripts/*.sh, tools/rdpk_builder/**,
tools/radio_composer_model/**, and .github/workflows/*.yml.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
import wave
import zipfile
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]


def _load_module(name: str, rel_path: str):
    path = REPO_ROOT / rel_path
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


class TestBuildAichiOfflinePackCycle3(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = _load_module(
            "fix1200_c3_aichi", "scripts/build_aichi_offline_pack.py"
        )

    def test_symlink_dir_and_output_refused(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            outside = td_p / "outside"
            outside.mkdir()
            (outside / "secret.txt").write_text("secret", encoding="utf-8")

            src = td_p / "src"
            src.mkdir()
            os.symlink(outside, src / "link_dir")
            with self.assertRaises(ValueError):
                self.mod._walk_pack_input_files(src)

            target = td_p / "real.bin"
            target.write_bytes(b"orig")
            sym_out = td_p / "out.bin"
            os.symlink(target, sym_out)
            with self.assertRaises(ValueError):
                self.mod._atomic_write_bytes(sym_out, b"new")
            self.assertEqual(target.read_bytes(), b"orig")

    def test_verify_rejects_bad_pubkey_and_total_bytes_tamper(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            seed_path, _, pub_hex = self.mod.keygen_ed25519(td_p / "keys")
            in_dir = td_p / "in"
            in_dir.mkdir()
            (in_dir / "aichi_spots_v1.json").write_bytes(
                (REPO_ROOT / "app/assets/itizu/aichi_spots_v1.json").read_bytes()
            )
            pack = td_p / "pack.zip"
            self.mod.build_signed_pack(in_dir, pack, seed_path.read_bytes(), "test-v1")
            # Non-hex or wrong-length pubkey rejected
            with self.assertRaises(ValueError):
                self.mod.verify_signed_pack(pack, "zzzz")
            # Re-sign a manifest with mismatched totalUncompressedBytes -> ValueError
            priv = self.mod.Ed25519PrivateKey.from_private_bytes(seed_path.read_bytes())
            tampered = td_p / "tampered.zip"
            with zipfile.ZipFile(pack, "r") as zin, zipfile.ZipFile(
                tampered, "w", compression=zipfile.ZIP_STORED
            ) as zout:
                new_manifest_bytes = None
                entries = []
                for info in zin.infolist():
                    data = zin.read(info.filename)
                    if info.filename == self.mod.MANIFEST_NAME:
                        doc = json.loads(data.decode("utf-8"))
                        doc["totalUncompressedBytes"] += 1
                        new_manifest_bytes = self.mod.canonical_manifest_bytes(doc)
                        data = new_manifest_bytes
                    entries.append((info, data))
                assert new_manifest_bytes is not None
                new_sig = priv.sign(new_manifest_bytes)
                for info, data in entries:
                    if info.filename == self.mod.SIGNATURE_NAME:
                        data = new_sig
                    zout.writestr(info, data)
            with self.assertRaises(ValueError):
                self.mod.verify_signed_pack(tampered, pub_hex)

    def test_bad_geojson_and_nan_coords_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            bad_spots = td_p / "bad_spots.json"
            bad_spots.write_text(
                json.dumps({"spots": [{"id": "s1", "lat": float("nan"), "lon": 137.0}]}),
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                self.mod.build_horizon_table_from_spots_json(bad_spots, td_p / "out.bin")


class TestCountryItizuSpotPinCycle3(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = _load_module("fix1200_c3_spot_pin", "scripts/country_itizu_spot_pin.py")

    def test_render_pin_dart_rejects_injection_and_bad_sha(self) -> None:
        with self.assertRaises(ValueError):
            self.mod.render_pin_dart("1.0'; evil(); //", "a" * 64, 10)
        with self.assertRaises(ValueError):
            self.mod.render_pin_dart("1.0.0", "not-hex", 10)
        with self.assertRaises(ValueError):
            self.mod.render_pin_dart("1.0.0", "a" * 64, 0)

    def test_atomic_write_refuses_symlink(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            real = td_p / "real.dart"
            real.write_text("safe", encoding="utf-8")
            link = td_p / "link.dart"
            os.symlink(real, link)
            with self.assertRaises(ValueError):
                self.mod._atomic_write_text(link, "overwrite")


class TestPackageCashDriveCycle3(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = _load_module("fix1200_c3_cd", "scripts/package_cash_drive.py")

    def test_simple_yaml_rejects_tabs_and_single_char_quote(self) -> None:
        with self.assertRaises(ValueError):
            self.mod.parse_simple_yaml("key:\n\t- item\n")
        with self.assertRaises(ValueError):
            self.mod.parse_simple_yaml('title: "\n')
        with self.assertRaises(ValueError):
            self.mod.parse_simple_yaml("title: '\n")

    def test_atomic_write_refuses_symlink(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            real = td_p / "real.json"
            real.write_bytes(b"{}")
            link = td_p / "link.json"
            os.symlink(real, link)
            with self.assertRaises(ValueError):
                self.mod._atomic_write_bytes(link, b"[]")


class TestPackagePluginCycle3(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = _load_module("fix1200_c3_pkg_plugin", "scripts/package_plugin.py")

    def test_safe_extract_blocks_traversal_drive_and_zip_bomb(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            bad_zip = td_p / "bad_drive.zip"
            with zipfile.ZipFile(bad_zip, "w") as zf:
                zf.writestr("C:evil.txt", "boom")
            with zipfile.ZipFile(bad_zip, "r") as zf:
                with self.assertRaises(ValueError):
                    self.mod._safe_extract_zip(zf, td_p / "out1")

            dot_zip = td_p / "dot.zip"
            with zipfile.ZipFile(dot_zip, "w") as zf:
                zf.writestr("./nested.txt", "x")
            with zipfile.ZipFile(dot_zip, "r") as zf:
                with self.assertRaises(ValueError):
                    self.mod._safe_extract_zip(zf, td_p / "out2")

            big_zip = td_p / "big.zip"
            with zipfile.ZipFile(big_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                zf.writestr("big.txt", b"A" * 2048)
            with mock.patch.object(self.mod, "MAX_EXTRACT_BYTES", 512):
                with zipfile.ZipFile(big_zip, "r") as zf:
                    with self.assertRaises(ValueError):
                        self.mod._safe_extract_zip(zf, td_p / "out3")

    def test_atomic_write_refuses_symlink(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            real = td_p / "real.zip"
            real.write_bytes(b"ok")
            link = td_p / "link.zip"
            os.symlink(real, link)
            with self.assertRaises(ValueError):
                self.mod._atomic_write_bytes(link, b"bad")


class TestRefDecryptorCycle3(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = _load_module("fix1200_c3_ref_dec", "scripts/ref_decryptor.py")

    def test_kat_passes_even_under_python_O_and_rejects_bad_vector(self) -> None:
        proc = subprocess.run(
            [
                sys.executable,
                "-B",
                "-O",
                str(REPO_ROOT / "scripts/ref_decryptor.py"),
                "kat",
                "--kat",
                str(REPO_ROOT / "docs/rocintime/KAT_VECTORS.json"),
            ],
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        with tempfile.TemporaryDirectory() as td:
            bad_kat = Path(td) / "bad_kat.json"
            orig = json.loads(
                (REPO_ROOT / "docs/rocintime/KAT_VECTORS.json").read_text(encoding="utf-8")
            )
            orig["drand_quicknet_round_1000_ibe"]["expected_w_hex"] = "00" * 32
            bad_kat.write_text(json.dumps(orig), encoding="utf-8")
            with self.assertRaises(ValueError):
                self.mod.verify_kat_file(str(bad_kat))

    def test_decrypt_rejects_symlink_out_dir_and_bad_group_lengths(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            dummy = td_p / "cap.rtime"
            dummy.write_bytes(b"RTIM")
            real_dir = td_p / "real_out"
            real_dir.mkdir()
            link_dir = td_p / "link_out"
            os.symlink(real_dir, link_dir)
            with self.assertRaises(ValueError):
                self.mod.decrypt_capsule_file(
                    str(dummy), "00" * 48, str(link_dir), b"pw", None, "00" * 96
                )
            with self.assertRaises(ValueError):
                self.mod.decrypt_capsule_file(
                    str(dummy), "00" * 47, str(real_dir), b"pw", None, "00" * 96
                )
            with self.assertRaises(ValueError):
                self.mod.decrypt_capsule_file(
                    str(dummy), "00" * 48, str(real_dir), b"pw", None, "00" * 95
                )


class TestAttestationSnapshotCycle3(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = _load_module(
            "fix1200_c3_att_snap", "scripts/update_attestation_snapshot.py"
        )

    def test_write_and_check_reject_symlinks_and_unsorted(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            real = td_p / "real.json"
            real.write_text("{}", encoding="utf-8")
            link = td_p / "link.json"
            os.symlink(real, link)
            with mock.patch.object(self.mod, "OUT", link):
                with self.assertRaises(ValueError):
                    self.mod.write({"aaa": {"status": "REVOKED"}})
                self.assertNotEqual(self.mod.check(), 0)

            unsorted = td_p / "unsorted.json"
            unsorted.write_text(
                json.dumps(
                    {
                        "schema": 1,
                        "source": self.mod.URL,
                        "fetched_at": "2026-12-02",
                        "revoked_serials": ["bbbb", "aaaa"],
                    }
                ),
                encoding="utf-8",
            )
            with mock.patch.object(self.mod, "OUT", unsorted):
                self.assertNotEqual(self.mod.check(), 0)


class TestShellScriptsCycle3(unittest.TestCase):
    def test_all_shell_scripts_syntax_and_invariants(self) -> None:
        scripts = sorted((REPO_ROOT / "scripts").glob("*.sh"))
        self.assertGreaterEqual(len(scripts), 13)
        for sh in scripts:
            proc = subprocess.run(["bash", "-n", str(sh)], capture_output=True, text=True)
            self.assertEqual(proc.returncode, 0, f"bash -n failed on {sh}: {proc.stderr}")

        # build_rocintime_core.sh must NEVER mention test-short-lock
        roc = (REPO_ROOT / "scripts/build_rocintime_core.sh").read_text(encoding="utf-8")
        self.assertNotIn("test-short-lock", roc)

        # Native build scripts + poco check must fail closed on 0 LOAD segments
        for name in (
            "build_mangan_core.sh",
            "build_pass_core.sh",
            "build_radio_core.sh",
            "build_rocintime_core.sh",
            "build_sim_core.sh",
            "country_itizu_poco_f7_check.sh",
        ):
            txt = (REPO_ROOT / "scripts" / name).read_text(encoding="utf-8")
            self.assertIn("NO_LOAD_SEGMENTS", txt, f"{name} missing 0-LOAD fail-closed check")

        # fetch_radio_studio_packs.sh must not pipe into `while` subshell
        frsp = (REPO_ROOT / "scripts/fetch_radio_studio_packs.sh").read_text(encoding="utf-8")
        self.assertNotRegex(frsp, r"\|\s*while\s+IFS=")

        # rocintime_pqc_ceremony.sh must build with --locked
        pqc = (REPO_ROOT / "scripts/rocintime_pqc_ceremony.sh").read_text(encoding="utf-8")
        self.assertIn("--locked", pqc)

        # No optimizable Python `assert` in poco_f7_bench_and_e2e.sh or setup_dev_env.sh
        for name in ("poco_f7_bench_and_e2e.sh", "setup_dev_env.sh"):
            txt = (REPO_ROOT / "scripts" / name).read_text(encoding="utf-8")
            self.assertNotRegex(txt, r"(?m)^\s*assert\s+", f"{name} still uses Python assert")

        # EXIT trap must not override exit 0 when ACTIVE_TMP_* is empty (cache hit / --clean)
        with tempfile.TemporaryDirectory() as td:
            ort_root = Path(td) / "ort-1.32.0"
            (ort_root / "include").mkdir(parents=True)
            (ort_root / "lib/linux-x64").mkdir(parents=True)
            (ort_root / "lib/android/arm64-v8a").mkdir(parents=True)
            (ort_root / "lib/android/x86_64").mkdir(parents=True)
            for rel in (
                ".verified-1.32.0",
                "include/onnxruntime_c_api.h",
                "lib/linux-x64/libonnxruntime.so",
                "lib/android/arm64-v8a/libonnxruntime.so",
                "lib/android/x86_64/libonnxruntime.so",
            ):
                (ort_root / rel).write_bytes(b"")
            os.symlink("libonnxruntime.so", ort_root / "lib/linux-x64/libonnxruntime.so.1")
            env_ort = {**os.environ, "RADIO_ORT_CACHE": td}
            res = subprocess.run(
                [str(REPO_ROOT / "scripts/fetch_onnxruntime.sh"), "--print-dir"],
                env=env_ort,
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertEqual(res.stdout.strip(), str(ort_root))


class TestToolsRdpkAndComposerCycle3(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.rdpk = _load_module("fix1200_c3_rdpk", "tools/rdpk_builder/rdpk_builder.py")
        cls.studio = _load_module(
            "fix1200_c3_studio", "tools/rdpk_builder/build_studio_packs.py"
        )
        cls.trainer = _load_module(
            "fix1200_c3_trainer", "tools/radio_composer_model/train_export_onnx.py"
        )

    def test_rdpk_builder_validation_and_symlink_refusal(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            real = td_p / "real.rdpk"
            real.write_bytes(b"ok")
            link = td_p / "link.rdpk"
            os.symlink(real, link)
            with self.assertRaises(ValueError):
                self.rdpk.build_rdpk_pack(link, 0, self.rdpk.FMT_PCM16_STEREO, [])

            # Invalid region ranges rejected (lo_key > hi_key)
            bad_inst = [
                {
                    "instrument_id": 0,
                    "name": "bad",
                    "regions": [
                        {
                            "lokey": 80,
                            "hikey": 60,
                            "pitch_keycenter": 60,
                            "lovel": 1,
                            "hivel": 127,
                            "rr_index": 0,
                            "rr_count": 1,
                            "pcm_frames": [(0.0, 0.0)] * 64,
                        }
                    ],
                }
            ]
            with self.assertRaises(ValueError):
                self.rdpk.build_rdpk_pack(
                    td_p / "bad_range.rdpk", 0, self.rdpk.FMT_PCM16_STEREO, bad_inst
                )

            # Excessively large WAV frame count rejected
            wav_path = td_p / "tiny.wav"
            with wave.open(str(wav_path), "wb") as wf:
                wf.setnchannels(2)
                wf.setsampwidth(2)
                wf.setframerate(48000)
                wf.writeframes(b"\x00\x00\x00\x00" * 16)
            with mock.patch.object(self.rdpk, "MAX_WAV_FRAMES", 4):
                with self.assertRaises(ValueError):
                    self.rdpk.read_wav_stereo_float(wav_path)

    def test_studio_packs_validation_sfz_isolation_and_portability(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            # Path traversal in checkout_selected_files blocked
            with self.assertRaises(ValueError):
                self.studio.checkout_selected_files(td_p, ["../escape.wav"])

            # SFZ preprocess isolates per-include #define and breaks cycles
            fake_files = {
                "main.sfz": '#define $VAL 60\n#include "inc.sfz"\n<region> key=$VAL\n',
                "inc.sfz": '#define $VAL 99\n#include "main.sfz"\n<region> key=$VAL\n',
            }
            with mock.patch.object(
                self.studio,
                "git_read_text",
                side_effect=lambda _repo, rel: fake_files[rel],
            ):
                out = self.studio.preprocess_sfz(td_p, "main.sfz")
            self.assertIn("key=99", out)
            self.assertIn("key=60", out)

            # Invalid bits rejected in build_pack_tier
            with self.assertRaises(ValueError):
                self.studio.build_pack_tier(
                    "bad",
                    td_p / "out.rdpk",
                    32,
                    2,
                    1,
                    1.0,
                    0,
                    {},
                    td_p,
                )

        # No hardcoded /home/antigravity path in build_studio_packs.py
        src_text = (REPO_ROOT / "tools/rdpk_builder/build_studio_packs.py").read_text(encoding="utf-8")
        self.assertNotIn("/home/antigravity", src_text)

    def test_composer_trainer_validation(self) -> None:
        with self.assertRaises(ValueError):
            self.trainer.build_training_corpus(0, 42)
        x_tr, y_tr, _, _ = self.trainer.build_training_corpus(16, 42)
        with self.assertRaises(ValueError):
            self.trainer.train_mlp(x_tr, y_tr, hidden_dim=0, epochs=1, batch_size=8, lr=0.01, seed=42)
        with self.assertRaises(ValueError):
            self.trainer.train_mlp(x_tr, y_tr, hidden_dim=8, epochs=1, batch_size=8, lr=0.0, seed=42)


class TestWorkflowsCycle3(unittest.TestCase):
    def test_workflows_invariants_and_no_inline_inputs_in_run(self) -> None:
        wf_dir = REPO_ROOT / ".github/workflows"
        files = sorted(wf_dir.glob("*.yml"))
        self.assertGreaterEqual(len(files), 6)

        sha_pin = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@[0-9a-f]{40}$")
        for wf in files:
            text = wf.read_text(encoding="utf-8")
            # Check all external uses: are SHA-40 pinned
            for m in re.finditer(r"(?m)^\s*-?\s*uses:\s*([^\s#]+)", text):
                uses_val = m.group(1).strip().strip("'\"")
                if not uses_val.startswith("./"):
                    self.assertRegex(uses_val, sha_pin, f"Unpinned uses in {wf.name}: {uses_val}")
            # Ensure no script-injectable inputs expressions appear inside shell run: lines
            in_run_block = False
            run_indent = 0
            for idx, line in enumerate(text.splitlines(), 1):
                stripped = line.lstrip()
                indent = len(line) - len(stripped)
                if re.match(r"^-?\s*run:\s*\|", stripped):
                    in_run_block = True
                    run_indent = indent
                    continue
                if in_run_block:
                    if stripped and indent <= run_indent:
                        in_run_block = False
                    else:
                        self.assertNotIn(
                            "${{ inputs.", line, f"Inline inputs in run: at {wf.name}:{idx}"
                        )
                        self.assertNotIn(
                            "${{ github.event.inputs.",
                            line,
                            f"Inline event.inputs in run: at {wf.name}:{idx}",
                        )
                elif re.match(r"^-?\s*run:\s*\S", stripped):
                    self.assertNotIn("${{ inputs.", line, f"Inline inputs at {wf.name}:{idx}")
                    self.assertNotIn(
                        "${{ github.event.inputs.", line, f"Inline event.inputs at {wf.name}:{idx}"
                    )

        # Android static CI invariants preserved
        ci = (wf_dir / "ci.yml").read_text(encoding="utf-8")
        self.assertIn("python3 scripts/package_cash_drive.py --verify", ci)
        self.assertIn("cargo deny", ci)
        self.assertIn("npm audit --audit-level=high", ci)
        self.assertIn("loads == 0", ci)

        rel = (wf_dir / "build_android_release.yml").read_text(encoding="utf-8")
        self.assertIn("GOOGLE_PLAY_APP_SIGNING_SHA256", rel)
        self.assertIn("exit 1", rel)
        self.assertNotIn("commit_subject<<EOF", rel)
        self.assertIn("umask 077", rel)
        self.assertIn("loads == 0", rel)


if __name__ == "__main__":
    unittest.main()
