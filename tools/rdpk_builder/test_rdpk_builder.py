#!/usr/bin/env python3
"""Unit test for tools/rdpk_builder/rdpk_builder.py."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import rdpk_builder as rb


class RdpkBuilderTest(unittest.TestCase):
    def test_build_16bit_and_24bit_16kb_aligned(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            for bits in (16, 24):
                out_rdpk = td_p / f"station0_{bits}b.rdpk"
                out_manifest = td_p / f"station0_{bits}b.json"
                subprocess.check_call(
                    [
                        sys.executable,
                        str(Path(__file__).resolve().parent / "rdpk_builder.py"),
                        "--synthetic",
                        "--bits",
                        str(bits),
                        "--station-id",
                        "0",
                        "--out",
                        str(out_rdpk),
                        "--manifest-out",
                        str(out_manifest),
                    ],
                    stdout=subprocess.DEVNULL,
                )
                self.assertTrue(out_rdpk.is_file())
                meta = json.loads(out_manifest.read_text(encoding="utf-8"))
                self.assertEqual(meta["hot_head_offset"] % rb.PAGE_ALIGN, 0)
                self.assertEqual(meta["body_offset"] % rb.PAGE_ALIGN, 0)
                self.assertEqual(meta["total_bytes"], out_rdpk.stat().st_size)
                raw = out_rdpk.read_bytes()
                self.assertEqual(raw[:8], rb.RDPK_MAGIC)
                hdr = rb.HEADER_STRUCT.unpack_from(raw, 0)
                self.assertEqual(hdr[1], rb.RDPK_VERSION)
                self.assertEqual(hdr[3], 48000)
                self.assertEqual(hdr[5], 4)  # 4 instruments

    def test_wav_dir_import(self) -> None:
        import math
        import struct
        import wave

        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            wav_dir = td_p / "wavs"
            wav_dir.mkdir()
            wav_path = wav_dir / "0_60.wav"
            with wave.open(str(wav_path), "wb") as wf:
                wf.setnchannels(2)
                wf.setsampwidth(2)
                wf.setframerate(48000)
                frames = bytearray()
                for n in range(12000):
                    s = int(round(math.sin(2.0 * math.pi * 440.0 * n / 48000.0) * 16000.0))
                    frames += struct.pack("<hh", s, s)
                wf.writeframes(bytes(frames))

            out_rdpk = td_p / "imported.rdpk"
            subprocess.check_call(
                [
                    sys.executable,
                    str(Path(__file__).resolve().parent / "rdpk_builder.py"),
                    "--wav-dir",
                    str(wav_dir),
                    "--bits",
                    "24",
                    "--out",
                    str(out_rdpk),
                ],
                stdout=subprocess.DEVNULL,
            )
            self.assertTrue(out_rdpk.is_file())
            raw = out_rdpk.read_bytes()
            hdr = rb.HEADER_STRUCT.unpack_from(raw, 0)
            self.assertEqual(hdr[4], rb.FMT_PCM24_STEREO)
            self.assertEqual(hdr[5], 1)
            self.assertEqual(hdr[10] % rb.PAGE_ALIGN, 0)
            self.assertEqual(hdr[12] % rb.PAGE_ALIGN, 0)


if __name__ == "__main__":
    unittest.main()
