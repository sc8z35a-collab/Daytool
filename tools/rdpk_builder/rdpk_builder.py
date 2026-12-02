#!/usr/bin/env python3
"""Offline DAYTOOL Radio .rdpk v1 pack builder (Q26:A).

Builds 16 KB page-aligned binary instrument packs (.rdpk) with:
- Pinned Hot-Head PCM blob (initial attack frames for Anon RAM)
- Clean mmap-friendly Body PCM blob (16 KB aligned, PROT_READ / MAP_SHARED)
- 16-bit Stereo (Standard tier) or 24-bit Stereo (Ultra tier) 48 kHz PCM
- SHA-256 integrity manifest JSON for Android 16+ UIDT pack verification

Supports both:
1. Importing 48 kHz PCM WAV directories (`--wav-dir`)
2. Generating calibrated multi-instrument acoustic test/starter packs (`--synthetic`)
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import struct
import wave
from pathlib import Path
from typing import List, Tuple

RDPK_MAGIC = b"RDPK0001"
RDPK_VERSION = 1
PAGE_ALIGN = 16384
SAMPLE_RATE_HZ = 48000

FMT_PCM16_STEREO = 1
FMT_PCM24_STEREO = 2

# Matches cpp/radio_core/src/rdpk/rdpk_format.hpp (144 / 52 / 76 bytes packed)
HEADER_STRUCT = struct.Struct("<8sIIIHHIIQQQQQQQ32s24s")
INST_STRUCT = struct.Struct("<HBBBBBBIIf32s")
REGION_STRUCT = struct.Struct("<HBBBBBBBBBBhHIIIIQQfffffff")

assert HEADER_STRUCT.size == 144
assert INST_STRUCT.size == 52
assert REGION_STRUCT.size == 76


def align_up(value: int, align: int = PAGE_ALIGN) -> int:
    if align <= 0:
        raise ValueError(f"align must be positive, got {align}")
    if value < 0:
        raise ValueError(f"value must be non-negative, got {value}")
    rem = value % align
    return value if rem == 0 else value + (align - rem)


def encode_utf8_fixed_name(name: str, max_bytes: int = 31, total_bytes: int = 32) -> bytes:
    """Truncates a UTF-8 string on a valid codepoint boundary so C strings never split multi-byte chars."""
    encoded = bytearray()
    for ch in name:
        ch_bytes = ch.encode("utf-8")
        if len(encoded) + len(ch_bytes) > max_bytes:
            break
        encoded.extend(ch_bytes)
    return bytes(encoded).ljust(total_bytes, b"\x00")


def _finite_float(val: object, field: str) -> float:
    f = float(val)  # type: ignore[arg-type]
    if not math.isfinite(f):
        raise ValueError(f"Non-finite float for {field}: {val!r}")
    return f


def encode_stereo_pcm(frames_lr: List[Tuple[float, float]], sample_format: int) -> bytes:
    out = bytearray()
    if sample_format == FMT_PCM16_STEREO:
        for l_val, r_val in frames_lr:
            lf = l_val if math.isfinite(l_val) else 0.0
            rf = r_val if math.isfinite(r_val) else 0.0
            l16 = max(-32767, min(32767, int(round(lf * 32767.0))))
            r16 = max(-32767, min(32767, int(round(rf * 32767.0))))
            out += struct.pack("<hh", l16, r16)
    elif sample_format == FMT_PCM24_STEREO:
        for l_val, r_val in frames_lr:
            lf = l_val if math.isfinite(l_val) else 0.0
            rf = r_val if math.isfinite(r_val) else 0.0
            l24 = max(-8388607, min(8388607, int(round(lf * 8388607.0))))
            r24 = max(-8388607, min(8388607, int(round(rf * 8388607.0))))
            out += struct.pack("<i", l24)[:3]
            out += struct.pack("<i", r24)[:3]
    else:
        raise ValueError(f"Unsupported sample_format: {sample_format}")
    return bytes(out)


def read_wav_stereo_float(path: Path) -> List[Tuple[float, float]]:
    with wave.open(str(path), "rb") as wf:
        if wf.getframerate() != SAMPLE_RATE_HZ:
            raise ValueError(f"{path}: expected {SAMPLE_RATE_HZ} Hz, got {wf.getframerate()} Hz")
        nch = wf.getnchannels()
        sw = wf.getsampwidth()
        nframes = wf.getnframes()
        if nch <= 0:
            raise ValueError(f"{path}: invalid channel count {nch}")
        if nframes <= 0:
            raise ValueError(f"{path}: empty WAV file (0 frames)")
        raw = wf.readframes(nframes)

    frames: List[Tuple[float, float]] = []
    stride = nch * sw
    if len(raw) < nframes * stride:
        raise ValueError(
            f"{path}: truncated WAV data (got {len(raw)} bytes, expected {nframes * stride})"
        )
    for i in range(nframes):
        off = i * stride
        if sw == 2:
            s0 = struct.unpack_from("<h", raw, off)[0] / 32768.0
            s1 = (struct.unpack_from("<h", raw, off + 2)[0] / 32768.0) if nch >= 2 else s0
        elif sw == 3:
            b0 = raw[off : off + 3]
            v0 = int.from_bytes(b0, "little", signed=True)
            s0 = v0 / 8388608.0
            if nch >= 2:
                b1 = raw[off + 3 : off + 6]
                s1 = int.from_bytes(b1, "little", signed=True) / 8388608.0
            else:
                s1 = s0
        else:
            raise ValueError(f"{path}: unsupported sample width {sw}")
        frames.append((max(-1.0, min(1.0, s0)), max(-1.0, min(1.0, s1))))
    return frames


def synthesize_calibration_wave(root_midi: int, total_frames: int, harmonics: int = 8) -> List[Tuple[float, float]]:
    base_hz = 440.0 * (2.0 ** ((root_midi - 69) / 12.0))
    frames: List[Tuple[float, float]] = []
    for n in range(total_frames):
        t = n / SAMPLE_RATE_HZ
        l_acc = 0.0
        r_acc = 0.0
        norm = 0.0
        for h in range(1, harmonics + 1):
            hf = base_hz * h
            if hf >= 20000.0:
                break
            amp = 1.0 / (h ** 1.25)
            env = math.exp(-t * 0.22 * h)
            l_acc += amp * env * math.sin(2.0 * math.pi * hf * t)
            r_acc += amp * env * math.sin(2.0 * math.pi * hf * 1.0004 * t + 0.2 * h)
            norm += amp
        fade = min(1.0, n / 48.0)
        scale = (0.8 / norm) * fade if norm > 0 else 0.0
        frames.append((l_acc * scale, r_acc * scale))
    return frames


def build_rdpk_pack(
    output_path: Path,
    station_id: int,
    sample_format: int,
    instruments_spec: List[dict],
    hot_head_ms: int = 120,
) -> dict:
    if not instruments_spec:
        raise ValueError("instruments_spec must not be empty")
    if hot_head_ms < 0:
        raise ValueError(f"hot_head_ms must be non-negative, got {hot_head_ms}")
    hot_head_frames_target = int((SAMPLE_RATE_HZ * hot_head_ms) / 1000)
    inst_entries: List[bytes] = []
    reg_entries: List[bytes] = []
    hot_blob = bytearray()
    body_blob = bytearray()
    seen_inst_ids: set[int] = set()

    region_cursor = 0
    for inst in instruments_spec:
        inst_id = int(inst["instrument_id"])
        if inst_id in seen_inst_ids:
            raise ValueError(f"Duplicate instrument_id in pack spec: {inst_id}")
        seen_inst_ids.add(inst_id)
        regions = inst["regions"]
        if not regions:
            raise ValueError(f"Instrument {inst_id} has no regions")
        first_region = region_cursor
        for reg in regions:
            pcm_frames: List[Tuple[float, float]] = reg["pcm_frames"]
            total_frames = len(pcm_frames)
            if total_frames == 0:
                raise ValueError(f"Instrument {inst_id} has an empty PCM region")
            hh_frames = min(total_frames, hot_head_frames_target)
            hh_bytes = encode_stereo_pcm(pcm_frames[:hh_frames], sample_format)
            body_bytes = encode_stereo_pcm(pcm_frames[hh_frames:], sample_format)

            hh_offset = len(hot_blob)
            body_offset = len(body_blob)
            hot_blob += hh_bytes
            body_blob += body_bytes

            loop_mode = int(reg.get("loop_mode", 1))
            default_loop_start = max(0, min(total_frames - 2, hh_frames + 64))
            loop_start = int(reg.get("loop_start_frame", default_loop_start))
            loop_end = int(reg.get("loop_end_frame", max(loop_start + 16, total_frames - 32)))
            if loop_mode != 0 and (loop_start < 0 or loop_start >= loop_end or loop_end > total_frames):
                loop_mode = 0
                loop_start = 0
                loop_end = 0

            reg_entries.append(
                REGION_STRUCT.pack(
                    inst_id,
                    int(reg.get("lokey", 0)),
                    int(reg.get("hikey", 127)),
                    int(reg.get("pitch_keycenter", 60)),
                    int(reg.get("lovel", 0)),
                    int(reg.get("hivel", 127)),
                    int(reg.get("rr_index", 0)),
                    int(reg.get("rr_count", 1)),
                    int(reg.get("articulation", 0)),
                    loop_mode,
                    0,  # reserved0
                    int(reg.get("tune_cents", 0)),
                    0,  # reserved1
                    total_frames,
                    hh_frames,
                    loop_start,
                    loop_end,
                    hh_offset,
                    body_offset,
                    _finite_float(reg.get("attack_sec", 0.006), "attack_sec"),
                    _finite_float(reg.get("hold_sec", 0.01), "hold_sec"),
                    _finite_float(reg.get("decay_sec", 0.9), "decay_sec"),
                    _finite_float(reg.get("sustain_level", 0.65), "sustain_level"),
                    _finite_float(reg.get("release_sec", 0.45), "release_sec"),
                    _finite_float(reg.get("filter_cutoff_hz", 11000.0), "filter_cutoff_hz"),
                    _finite_float(reg.get("region_gain_linear", 1.0), "region_gain_linear"),
                )
            )
            region_cursor += 1

        name_bytes = encode_utf8_fixed_name(str(inst.get("name", f"Instrument {inst_id}")))
        inst_entries.append(
            INST_STRUCT.pack(
                inst_id,
                int(inst.get("category", 0)),
                int(inst.get("gm_program", 0)),
                int(inst.get("min_note", 21)),
                int(inst.get("max_note", 108)),
                int(inst.get("default_pan", 64)),
                int(inst.get("default_reverb_send", 52)),
                first_region,
                len(regions),
                _finite_float(inst.get("gain_db", 0.0), "gain_db"),
                name_bytes,
            )
        )

    inst_table = b"".join(inst_entries)
    reg_table = b"".join(reg_entries)

    inst_offset = HEADER_STRUCT.size
    reg_offset = inst_offset + len(inst_table)
    hot_offset = align_up(reg_offset + len(reg_table), PAGE_ALIGN)
    body_offset = align_up(hot_offset + len(hot_blob), PAGE_ALIGN)
    total_size = body_offset + len(body_blob)

    digest = hashlib.sha256()
    digest.update(inst_table)
    digest.update(reg_table)
    digest.update(hot_blob)
    digest.update(body_blob)
    content_sha256 = digest.digest()

    header = HEADER_STRUCT.pack(
        RDPK_MAGIC,
        RDPK_VERSION,
        0,  # flags
        SAMPLE_RATE_HZ,
        sample_format,
        len(inst_entries),
        len(reg_entries),
        station_id,
        inst_offset,
        reg_offset,
        hot_offset,
        len(hot_blob),
        body_offset,
        len(body_blob),
        total_size,
        content_sha256,
        b"\x00" * 24,
    )

    output_path.parent.mkdir(parents=True, exist_ok=True)
    file_hasher = hashlib.sha256()
    tmp_path = output_path.with_name(f".{output_path.name}.{os.getpid()}.tmp")
    pad1 = b"\x00" * (hot_offset - (HEADER_STRUCT.size + len(inst_table) + len(reg_table)))
    pad2 = b"\x00" * (body_offset - (hot_offset + len(hot_blob)))
    try:
        with tmp_path.open("wb") as f:
            for chunk in (header, inst_table, reg_table, pad1, hot_blob, pad2, body_blob):
                f.write(chunk)
                file_hasher.update(chunk)
        os.replace(tmp_path, output_path)
    finally:
        tmp_path.unlink(missing_ok=True)

    file_sha256 = file_hasher.hexdigest()
    return {
        "file": output_path.name,
        "station_id": station_id,
        "format": "pcm24" if sample_format == FMT_PCM24_STEREO else "pcm16",
        "instruments": len(inst_entries),
        "regions": len(reg_entries),
        "hot_head_offset": hot_offset,
        "hot_head_bytes": len(hot_blob),
        "body_offset": body_offset,
        "body_bytes": len(body_blob),
        "total_bytes": total_size,
        "sha256": file_sha256,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Build 16 KB aligned DAYTOOL Radio .rdpk packs")
    parser.add_argument("--out", required=True, help="Output .rdpk path")
    parser.add_argument("--manifest-out", default="", help="Optional manifest JSON output path")
    parser.add_argument("--station-id", type=int, default=0)
    parser.add_argument("--bits", type=int, choices=[16, 24], default=16)
    parser.add_argument("--synthetic", action="store_true", help="Build calibrated synthetic test pack")
    parser.add_argument("--wav-dir", default="", help="Directory containing <id>_<rootMidi>.wav files")
    args = parser.parse_args()

    fmt = FMT_PCM24_STEREO if args.bits == 24 else FMT_PCM16_STEREO
    specs: List[dict] = []

    if args.wav_dir:
        wav_root = Path(args.wav_dir)
        by_inst: dict[int, List[dict]] = {}
        for wav_file in sorted(wav_root.glob("*.wav")):
            parts = wav_file.stem.split("_")
            inst_id = int(parts[0])
            root_midi = int(parts[1]) if len(parts) > 1 else 60
            pcm = read_wav_stereo_float(wav_file)
            by_inst.setdefault(inst_id, []).append(
                {
                    "lokey": 0,
                    "hikey": 127,
                    "pitch_keycenter": root_midi,
                    "pcm_frames": pcm,
                }
            )
        for inst_id, regs in sorted(by_inst.items()):
            specs.append({"instrument_id": inst_id, "name": f"Imported Inst {inst_id}", "regions": regs})
    elif args.synthetic:
        for inst_id, name, root in [
            (0, "Concert Grand Piano", 60),
            (6, "Solo Violin", 67),
            (10, "Solo Cello", 48),
            (25, "Acoustic Upright Bass", 40),
        ]:
            pcm = synthesize_calibration_wave(root, total_frames=16384)
            specs.append(
                {
                    "instrument_id": inst_id,
                    "name": name,
                    "regions": [
                        {
                            "lokey": 0,
                            "hikey": 127,
                            "pitch_keycenter": root,
                            "pcm_frames": pcm,
                        }
                    ],
                }
            )
    else:
        raise SystemExit("Specify either --synthetic or --wav-dir")

    meta = build_rdpk_pack(Path(args.out), args.station_id, fmt, specs)
    if args.manifest_out:
        manifest_path = Path(args.manifest_out)
        manifest_path.parent.mkdir(parents=True, exist_ok=True)
        tmp_manifest = manifest_path.with_name(f".{manifest_path.name}.{os.getpid()}.tmp")
        try:
            tmp_manifest.write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
            os.replace(tmp_manifest, manifest_path)
        finally:
            tmp_manifest.unlink(missing_ok=True)
    print(json.dumps(meta, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
