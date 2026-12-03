#!/usr/bin/env python3
"""Unit & quality verification tests for DAYTOOL Radio INT8 ONNX composer models."""

from __future__ import annotations

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import numpy as np
import onnx
import onnxruntime as ort

REPO_ROOT = Path(__file__).resolve().parents[2]
TRAINER = REPO_ROOT / "tools" / "radio_composer_model" / "train_export_onnx.py"


class RadioOnnxComposerTest(unittest.TestCase):
    def test_train_quantize_and_infer_both_tiers(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            out_dir = Path(td)
            subprocess.check_call(
                [
                    sys.executable,
                    "-B",
                    str(TRAINER),
                    "--out-dir",
                    str(out_dir),
                    "--samples",
                    "2500",
                    "--epochs",
                    "10",
                ],
                timeout=180,
            )
            for fname in ("radio_standard_int8.onnx", "radio_ultra_int8.onnx"):
                p = out_dir / fname
                self.assertTrue(p.is_file(), f"missing {p}")
                model = onnx.load(str(p))
                onnx.checker.check_model(model)
                ops = {n.op_type for n in model.graph.node}
                self.assertIn("MatMulInteger", ops, f"{fname} must contain INT8 MatMulInteger ops")

                sess = ort.InferenceSession(str(p), providers=["CPUExecutionProvider"])
                out_names = [o.name for o in sess.get_outputs()]
                self.assertEqual(out_names, ["pitch_logits", "duration_logits", "velocity_logits"])

                feat = np.array([[0.4, 0.5, 0.7, 0.25, 0.0, 0.25, 0.0, 0.65]], dtype=np.float32)
                pitch, dur, vel = sess.run(out_names, {"features": feat})
                self.assertEqual(pitch.shape, (1, 12))
                self.assertEqual(dur.shape, (1, 4))
                self.assertEqual(vel.shape, (1, 4))
                self.assertTrue(np.all(np.isfinite(pitch)))
                self.assertTrue(np.all(np.isfinite(dur)))
                self.assertTrue(np.all(np.isfinite(vel)))


if __name__ == "__main__":
    unittest.main()
