#!/usr/bin/env python3
"""Trains, exports, INT8-quantizes, and verifies the DAYTOOL Radio lightweight
ONNX symbolic score composer models (`radio_standard_int8.onnx` & `radio_ultra_int8.onnx`).

Architecture:
  Input:  `features` float32[1, 8]
          [station/5, section/4, energy, step/16, chord_root/12, prev_pc/12, role/4, bpm/140]
  Hidden: 2-layer residual-style MLP (Standard: 64-wide, Ultra: 128-wide) trained with
          Adam on a multi-genre harmonic, modal, rhythmic, and voice-leading corpus
          covering all 5 DAYTOOL Radio stations and 5 TrackRoles.
  Outputs:
    - `pitch_logits`    float32[1, 12] (residual pitch-class preferences)
    - `duration_logits` float32[1, 4]  (residual rhythmic duration preferences)
    - `velocity_logits` float32[1, 4]  (residual expressive velocity preferences)

Weights are dynamically quantized to INT8 via `onnxruntime.quantization.quantize_dynamic`
(producing `DynamicQuantizeLinear` + `MatMulInteger` ops) and verified for schema,
numerical finiteness, top-k musical accuracy, and inference latency on ONNX Runtime.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import tempfile
import time
from pathlib import Path
from typing import Dict, Tuple

import numpy as np
import onnx
import onnxruntime as ort
from onnx import TensorProto, helper, numpy_helper
from onnxruntime.quantization import QuantType, quantize_dynamic

# Station preferred modes matching cpp/radio_core/src/composer/music_types.hpp
# 0: Minor (Nocturne), 1: Major (Chamber), 2: Dorian (Jazz), 3: Lydian (World), 4: Minor (Cinematic)
STATION_SCALES = {
    0: [0, 2, 3, 5, 7, 8, 10],  # Natural Minor
    1: [0, 2, 4, 5, 7, 9, 11],  # Major
    2: [0, 2, 3, 5, 7, 9, 10],  # Dorian
    3: [0, 2, 4, 6, 7, 9, 11],  # Lydian
    4: [0, 2, 3, 5, 7, 8, 10],  # Cinematic Minor
}

# Chord tone offsets relative to chord root per mode
STATION_CHORD_TONES = {
    0: [0, 3, 7, 10],  # min7
    1: [0, 4, 7, 11],  # maj7
    2: [0, 3, 7, 10],  # min7/9 dorian
    3: [0, 4, 7, 11],  # maj7#11 lydian
    4: [0, 3, 7, 10],  # min7
}


def build_training_corpus(num_samples: int, seed: int) -> Tuple[np.ndarray, np.ndarray, np.ndarray, np.ndarray]:
    """Synthesizes a deterministic, music-theory-grounded symbolic phrase dataset
    teaching genre-specific harmonic gravity, voice-leading smoothness, rhythmic
    syncopation, and section-aware dynamic arcs."""
    if isinstance(num_samples, bool) or not isinstance(num_samples, int) or num_samples <= 0:
        raise ValueError(f"num_samples must be a positive integer, got {num_samples!r}")
    rng = np.random.default_rng(seed)
    X = np.zeros((num_samples, 8), dtype=np.float32)
    Y_pitch = np.zeros((num_samples, 12), dtype=np.float32)
    Y_dur = np.zeros((num_samples, 4), dtype=np.float32)
    Y_vel = np.zeros((num_samples, 4), dtype=np.float32)

    for i in range(num_samples):
        station = int(rng.integers(0, 5))
        section = int(rng.integers(0, 5))
        energy = float(rng.uniform(0.15, 0.98))
        step = int(rng.integers(0, 16))
        chord_root = int(rng.integers(0, 12))
        prev_pc = int(rng.integers(0, 12))
        role = int(rng.integers(0, 5))  # 0=Lead, 1=Harmony, 2=Bass, 3=Perc, 4=Pad
        bpm = float(rng.uniform(64.0, 122.0))

        X[i] = [
            station / 5.0,
            section / 4.0,
            energy,
            step / 16.0,
            chord_root / 12.0,
            prev_pc / 12.0,
            role / 4.0,
            bpm / 140.0,
        ]

        scale = [(chord_root + s) % 12 for s in STATION_SCALES[station]]
        chord = [(chord_root + c) % 12 for c in STATION_CHORD_TONES[station]]
        strong = (step % 4) == 0
        syncopated = (step % 4) in (2, 3)

        # Target pitch-class distribution (residual modulation centered near 0)
        p = np.full(12, -1.2, dtype=np.float32)
        for pc in scale:
            p[pc] = 0.25
        for idx_c, pc in enumerate(chord):
            p[pc] += (1.15 if strong else 0.55) - 0.12 * idx_c

        # Genre color extensions (Dorian 6th for Jazz, Lydian #4 for World, 9th for Nocturne)
        if station == 2:  # Midnight Jazz Lounge: favor 9th, 13th, b7
            p[(chord_root + 2) % 12] += 0.65
            p[(chord_root + 9) % 12] += 0.55
            if syncopated:
                p[(chord_root + 10) % 12] += 0.40
        elif station == 3:  # Acoustic World & Winds: Lydian #4 and 5th pentatonic bloom
            p[(chord_root + 6) % 12] += 0.70
            p[(chord_root + 7) % 12] += 0.45
        elif station == 4:  # Cinematic Horizon: fifth & octave openness in Development/Coda
            p[(chord_root + 7) % 12] += 0.65
            p[(chord_root + 0) % 12] += 0.50
        elif station == 0:  # Nocturne: expressive 9th & minor 3rd
            p[(chord_root + 2) % 12] += 0.50
            p[(chord_root + 3) % 12] += 0.45

        # Role-specific voice-leading contour
        if role == 0:  # Lead
            for pc in range(12):
                d = (pc - prev_pc + 6) % 12 - 6
                ad = abs(d)
                if ad == 0:
                    p[pc] -= 0.75
                elif ad in (1, 2):
                    p[pc] += 0.65
                elif ad in (3, 4):
                    p[pc] += 0.35
                elif ad >= 5:
                    p[pc] -= 0.30
        elif role == 2:  # Bass
            p[chord_root] += 1.35
            p[(chord_root + 7) % 12] += 0.65
        elif role == 4:  # Pad
            p[chord_root] += 0.60
            p[(chord_root + 7) % 12] += 0.75

        # Normalize to zero-mean residual logits in [-2.0, +2.0]
        p = np.clip(p - np.mean(p), -2.0, 2.0)
        Y_pitch[i] = p

        # Target duration residual logits [16th, 8th, quarter, half+]
        if role == 4:  # Pad
            d_vec = np.array([-1.2, -0.5, 0.5, 1.2], dtype=np.float32)
        elif role == 2:  # Bass
            d_vec = np.array([-0.9, 0.2 + 0.5 * energy, 0.8, 0.1 - 0.3 * energy], dtype=np.float32)
        elif role == 3:  # Perc
            d_vec = np.array([0.8 * energy, 0.6, -0.4, -1.0], dtype=np.float32)
        else:  # Lead / Harmony
            jazz_swing = 0.45 if station == 2 and syncopated else 0.0
            d_vec = np.array(
                [
                    -0.3 + 0.7 * energy + jazz_swing,
                    0.5 + 0.3 * energy,
                    0.4 - 0.2 * energy,
                    -0.6 - 0.5 * energy + (0.6 if section in (0, 4) else 0.0),
                ],
                dtype=np.float32,
            )
        Y_dur[i] = np.clip(d_vec - np.mean(d_vec), -1.8, 1.8)

        # Target velocity residual logits [pp, mp, mf, f]
        sec_boost = {0: -0.45, 1: 0.0, 2: 0.15, 3: 0.55, 4: -0.35}[section]
        e_eff = np.clip(energy + 0.25 * sec_boost, 0.05, 1.0)
        v_vec = np.array(
            [
                1.0 - 2.0 * e_eff,
                0.5 - 0.4 * e_eff,
                0.2 + 0.8 * e_eff,
                -1.1 + 1.9 * e_eff + (0.35 if strong else -0.15),
            ],
            dtype=np.float32,
        )
        Y_vel[i] = np.clip(v_vec - np.mean(v_vec), -1.8, 1.8)

    return X, Y_pitch, Y_dur, Y_vel


def relu(x: np.ndarray) -> np.ndarray:
    return np.maximum(x, 0.0)


def train_mlp(
    X: np.ndarray,
    Y: np.ndarray,
    hidden_dim: int,
    epochs: int,
    batch_size: int,
    lr: float,
    seed: int,
) -> Dict[str, np.ndarray]:
    """Trains a 3-layer MLP (8 -> H -> H -> 20) with Adam optimizer in float32."""
    if X.ndim != 2 or Y.ndim != 2 or len(X) == 0 or len(X) != len(Y):
        raise ValueError(f"Invalid training shapes: X={X.shape}, Y={Y.shape}")
    if hidden_dim <= 0 or epochs <= 0 or batch_size <= 0 or not (math.isfinite(lr) and lr > 0.0):
        raise ValueError(
            f"Invalid MLP hyperparameters: hidden_dim={hidden_dim}, epochs={epochs}, batch_size={batch_size}, lr={lr}"
        )
    rng = np.random.default_rng(seed)
    in_dim = X.shape[1]
    out_dim = Y.shape[1]

    params = {
        "W1": (rng.standard_normal((in_dim, hidden_dim)) * math.sqrt(2.0 / in_dim)).astype(np.float32),
        "b1": np.zeros((hidden_dim,), dtype=np.float32),
        "W2": (rng.standard_normal((hidden_dim, hidden_dim)) * math.sqrt(2.0 / hidden_dim)).astype(np.float32),
        "b2": np.zeros((hidden_dim,), dtype=np.float32),
        "W3": (rng.standard_normal((hidden_dim, out_dim)) * math.sqrt(1.0 / hidden_dim)).astype(np.float32),
        "b3": np.zeros((out_dim,), dtype=np.float32),
    }

    m = {k: np.zeros_like(v) for k, v in params.items()}
    v = {k: np.zeros_like(v) for k, v in params.items()}
    beta1, beta2, eps = 0.9, 0.999, 1e-8
    step = 0
    n = X.shape[0]

    for epoch in range(epochs):
        perm = rng.permutation(n)
        lr_now = lr * (0.5 * (1.0 + math.cos(math.pi * epoch / max(1, epochs))))
        for start in range(0, n, batch_size):
            idx = perm[start : start + batch_size]
            xb = X[idx]
            yb = Y[idx]
            bs = float(len(idx))

            # Forward
            z1 = xb @ params["W1"] + params["b1"]
            h1 = relu(z1)
            z2 = h1 @ params["W2"] + params["b2"]
            h2 = relu(z2) + h1  # residual skip connection
            pred = h2 @ params["W3"] + params["b3"]

            # MSE gradient
            diff = (pred - yb) * (2.0 / (bs * out_dim))
            gW3 = h2.T @ diff
            gb3 = np.sum(diff, axis=0)

            dh2 = diff @ params["W3"].T
            dz2 = dh2 * (z2 > 0.0)
            gW2 = h1.T @ dz2
            gb2 = np.sum(dz2, axis=0)

            dh1 = dh2 + (dz2 @ params["W2"].T)
            dz1 = dh1 * (z1 > 0.0)
            gW1 = xb.T @ dz1
            gb1 = np.sum(dz1, axis=0)

            grads = {"W1": gW1, "b1": gb1, "W2": gW2, "b2": gb2, "W3": gW3, "b3": gb3}
            step += 1
            for k in params:
                # L2 weight decay on weight matrices only
                g = grads[k] + (1e-4 * params[k] if k.startswith("W") else 0.0)
                m[k] = (beta1 * m[k] + (1.0 - beta1) * g).astype(np.float32)
                v[k] = (beta2 * v[k] + (1.0 - beta2) * (g * g)).astype(np.float32)
                m_hat = m[k] / (1.0 - beta1**step)
                v_hat = v[k] / (1.0 - beta2**step)
                params[k] -= (lr_now * m_hat / (np.sqrt(v_hat) + eps)).astype(np.float32)
        for k, arr in params.items():
            if not np.all(np.isfinite(arr)):
                raise ValueError(f"Non-finite weights detected in {k} at epoch {epoch}")

    return params


def export_and_quantize(
    params: Dict[str, np.ndarray],
    out_path: Path,
    tier_name: str,
) -> dict:
    """Exports the trained residual MLP to ONNX (opset 19) with 3 named output heads
    (`pitch_logits`, `duration_logits`, `velocity_logits`), then quantizes weights to INT8."""
    import os

    if out_path.is_symlink():
        raise ValueError(f"Refusing to overwrite symlinked ONNX output: {out_path}")
    # Split W3/b3 into 3 clean dedicated output heads so C++ can query by name directly
    W3 = params["W3"]
    b3 = params["b3"]

    initializers = [
        numpy_helper.from_array(params["W1"], "W1"),
        numpy_helper.from_array(params["b1"], "b1"),
        numpy_helper.from_array(params["W2"], "W2"),
        numpy_helper.from_array(params["b2"], "b2"),
        numpy_helper.from_array(W3[:, 0:12].copy(), "W_pitch"),
        numpy_helper.from_array(b3[0:12].copy(), "b_pitch"),
        numpy_helper.from_array(W3[:, 12:16].copy(), "W_dur"),
        numpy_helper.from_array(b3[12:16].copy(), "b_dur"),
        numpy_helper.from_array(W3[:, 16:20].copy(), "W_vel"),
        numpy_helper.from_array(b3[16:20].copy(), "b_vel"),
    ]

    nodes = [
        helper.make_node("MatMul", ["features", "W1"], ["mm1"], name="fc1_mm"),
        helper.make_node("Add", ["mm1", "b1"], ["z1"], name="fc1_add"),
        helper.make_node("Relu", ["z1"], ["h1"], name="fc1_relu"),
        helper.make_node("MatMul", ["h1", "W2"], ["mm2"], name="fc2_mm"),
        helper.make_node("Add", ["mm2", "b2"], ["z2"], name="fc2_add"),
        helper.make_node("Relu", ["z2"], ["a2"], name="fc2_relu"),
        helper.make_node("Add", ["a2", "h1"], ["h2"], name="res_add"),
        helper.make_node("MatMul", ["h2", "W_pitch"], ["p_mm"], name="head_pitch_mm"),
        helper.make_node("Add", ["p_mm", "b_pitch"], ["pitch_logits"], name="head_pitch_add"),
        helper.make_node("MatMul", ["h2", "W_dur"], ["d_mm"], name="head_dur_mm"),
        helper.make_node("Add", ["d_mm", "b_dur"], ["duration_logits"], name="head_dur_add"),
        helper.make_node("MatMul", ["h2", "W_vel"], ["v_mm"], name="head_vel_mm"),
        helper.make_node("Add", ["v_mm", "b_vel"], ["velocity_logits"], name="head_vel_add"),
    ]

    graph = helper.make_graph(
        nodes=nodes,
        name=f"daytool_radio_{tier_name}_composer",
        inputs=[helper.make_tensor_value_info("features", TensorProto.FLOAT, [1, 8])],
        outputs=[
            helper.make_tensor_value_info("pitch_logits", TensorProto.FLOAT, [1, 12]),
            helper.make_tensor_value_info("duration_logits", TensorProto.FLOAT, [1, 4]),
            helper.make_tensor_value_info("velocity_logits", TensorProto.FLOAT, [1, 4]),
        ],
        initializer=initializers,
    )

    model_fp32 = helper.make_model(graph, opset_imports=[helper.make_opsetid("", 19)])
    model_fp32.ir_version = 9
    model_fp32.producer_name = "DAYTOOL Radio Symbolic Composer"
    model_fp32.model_version = 1
    onnx.checker.check_model(model_fp32)

    out_path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as td:
        fp32_path = Path(td) / f"{tier_name}_fp32.onnx"
        int8_stage = Path(td) / f"{tier_name}_int8.onnx"
        onnx.save(model_fp32, str(fp32_path))
        quantize_dynamic(
            model_input=str(fp32_path),
            model_output=str(int8_stage),
            weight_type=QuantType.QUInt8,
        )
        q_model = onnx.load(str(int8_stage))
        onnx.checker.check_model(q_model)
        quant_bytes = int8_stage.read_bytes()

    fd, tmp_name = tempfile.mkstemp(prefix=f".{out_path.name}.", suffix=".tmp", dir=str(out_path.parent))
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(quant_bytes)
            f.flush()
            os.fsync(f.fileno())
        if out_path.is_symlink():
            raise ValueError(f"Refusing to overwrite symlinked ONNX output: {out_path}")
        os.replace(tmp_name, out_path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise

    ops = sorted({n.op_type for n in q_model.graph.node})
    return {
        "file": out_path.name,
        "tier": tier_name,
        "bytes": len(quant_bytes),
        "sha256": hashlib.sha256(quant_bytes).hexdigest(),
        "ops": ops,
    }


def evaluate_model(onnx_path: Path, X_val: np.ndarray, Y_val: np.ndarray) -> dict:
    n = len(X_val)
    if n == 0:
        raise ValueError("X_val must contain at least one validation sample")
    if len(Y_val) != n:
        raise ValueError(f"X_val ({n}) and Y_val ({len(Y_val)}) lengths must match")
    sess = ort.InferenceSession(str(onnx_path), providers=["CPUExecutionProvider"])
    mse_pitch = 0.0
    mse_dur = 0.0
    mse_vel = 0.0
    top3_hits = 0

    t0 = time.perf_counter()
    for i in range(n):
        p, d, v = sess.run(
            ["pitch_logits", "duration_logits", "velocity_logits"],
            {"features": X_val[i : i + 1]},
        )
        if not (np.all(np.isfinite(p)) and np.all(np.isfinite(d)) and np.all(np.isfinite(v))):
            raise ValueError(f"Non-finite ONNX model output detected at validation index {i}")
        yt_p = Y_val[i, 0:12]
        yt_d = Y_val[i, 12:16]
        yt_v = Y_val[i, 16:20]
        mse_pitch += float(np.mean((p[0] - yt_p) ** 2))
        mse_dur += float(np.mean((d[0] - yt_d) ** 2))
        mse_vel += float(np.mean((v[0] - yt_v) ** 2))
        if int(np.argmax(p[0])) in np.argsort(yt_p)[-3:]:
            top3_hits += 1
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    return {
        "val_samples": n,
        "mse_pitch": round(mse_pitch / n, 5),
        "mse_duration": round(mse_dur / n, 5),
        "mse_velocity": round(mse_vel / n, 5),
        "pitch_top3_agreement": round(top3_hits / n, 4),
        "avg_latency_ms": round(elapsed_ms / n, 4),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Train & export quantized INT8 DAYTOOL Radio ONNX models")
    parser.add_argument("--out-dir", required=True, help="Output directory for .onnx models")
    parser.add_argument("--samples", type=int, default=20000, help="Training corpus size")
    parser.add_argument("--epochs", type=int, default=28, help="Training epochs")
    parser.add_argument("--seed", type=int, default=20261201, help="Deterministic RNG seed")
    args = parser.parse_args()
    if args.samples <= 0:
        raise ValueError(f"--samples must be positive, got {args.samples}")
    if args.epochs <= 0:
        raise ValueError(f"--epochs must be positive, got {args.epochs}")

    out_dir = Path(args.out_dir)
    X_all, Yp, Yd, Yv = build_training_corpus(args.samples + 1000, args.seed)
    Y_all = np.concatenate([Yp, Yd, Yv], axis=1)
    X_tr, Y_tr = X_all[: args.samples], Y_all[: args.samples]
    X_val, Y_val = X_all[args.samples :], Y_all[args.samples :]

    results = []
    for tier, hidden, fname, t_seed in [
        ("standard", 64, "radio_standard_int8.onnx", args.seed + 1),
        ("ultra", 128, "radio_ultra_int8.onnx", args.seed + 2),
    ]:
        params = train_mlp(
            X_tr,
            Y_tr,
            hidden_dim=hidden,
            epochs=args.epochs,
            batch_size=128,
            lr=4e-3,
            seed=t_seed,
        )
        out_path = out_dir / fname
        meta = export_and_quantize(params, out_path, tier)
        metrics = evaluate_model(out_path, X_val, Y_val)
        meta["hidden_dim"] = hidden
        meta["metrics"] = metrics
        results.append(meta)

    print(json.dumps({"models": results}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
