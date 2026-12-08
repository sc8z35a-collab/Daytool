#!/usr/bin/env python3
"""Deterministic offline asset & build pipeline for Cash Drive APP: ハールーン・コール (harun_call).

Generates all runtime assets strictly compliant with Cash Drive's hardened web_sandbox
(`connect-src 'none'`, `X-Content-Type-Options: nosniff`, zero external JS dependencies,
GNU GPL v3.0 compatible boundary):

  1. 3D Orthographic Voxel Sculptures (10 hierarchical characters + Baghdad Golden Palace
     diorama) with culled-face meshing, 4-corner Voxel Ambient Occlusion, per-voxel PBR
     material packing, socket bounds (verified non-overlapping for Phonetic Drift hybrid
     fusion), and exact voxel cell pools for physical collapse/reconstruction:
       - payload/gen/voxels_pack.png  (Lossless Alpha=255 RGB Byte-Pack w/ CRC32 — Idea #4)
       - payload/gen/voxels_pack.mjs  (ES Module Base64 parity + metadata catalog)

  2. Voxel-styled Japanese Bitmap/SDF-Edge Font Atlas (zero runtime .woff2):
       - payload/gen/font_atlas.png
       - payload/gen/font_metrics.mjs

  3. GPL-3.0-compatible Japanese Voices (55 clips, drop-in overrideable via
     `cash_drive_entries/harun_call/src_assets/voices/<id>.ogg|.wav`), 4 seamless-loop
     Hijaz-Maqam x Chiptune BGMs, and 24 crisp SFX:
       - payload/gen/audio_core.png   (Lossless RGB Byte-Pack w/ CRC32 — Idea #4)
       - payload/gen/audio_core.mjs   (Core SFX + shared voices)
       - payload/gen/audio_stage1.mjs (Stage 1 BGM + stage voices)
       - payload/gen/audio_stage2.mjs (Stage 2 BGM + stage voices)
       - payload/gen/audio_stage3.mjs (Stage 3 BGM + stage voices)
       - payload/gen/audio_endless.mjs (Endless BGM + extra voices)

Usage:
  python3 tools/harun_call_builder.py           # Generate all payload/gen/* artifacts
  python3 tools/harun_call_builder.py --check   # Verify committed gen/* matches deterministically
"""

from __future__ import annotations

import argparse
import base64
import contextlib
import hashlib
import io
import json
import math
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import wave
import zlib
from pathlib import Path
from typing import Any

from PIL import Image, ImageDraw, ImageFilter, ImageFont

_CLIP_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")

REPO_ROOT = Path(__file__).resolve().parent.parent
ENTRY_DIR = REPO_ROOT / "cash_drive_entries" / "harun_call"
VOICES_OVERRIDE_DIR = ENTRY_DIR / "src_assets" / "voices"
GEN_DIR = ENTRY_DIR / "payload" / "gen"

# ---------------------------------------------------------------------------
# 1. Lossless Alpha=255 RGB PNG Byte-Pack (Novel Idea #4)
# ---------------------------------------------------------------------------
PACK_MAGIC = b"HBP1"


def encode_png_rgb_bytepack(raw_bytes: bytes) -> bytes:
    """Packs arbitrary bytes losslessly into an RGBA PNG with Alpha=255 fixed.

    Header (12 bytes): MAGIC('HBP1', 4B) | byte_len(u32_le) | crc32(u32_le)
    Alpha=255 avoids any Canvas premultiplied-alpha rounding loss during getImageData().
    """
    if len(raw_bytes) > 0xFFFFFFFF:
        raise ValueError(f"HBP1 payload too large for u32 length: {len(raw_bytes)}")
    crc = zlib.crc32(raw_bytes) & 0xFFFFFFFF
    framed = PACK_MAGIC + struct.pack("<II", len(raw_bytes), crc) + raw_bytes
    num_pixels = (len(framed) + 2) // 3
    width = 256
    height = max(1, (num_pixels + width - 1) // width)
    padded_len = width * height * 3
    padded = framed + b"\x00" * (padded_len - len(framed))

    # Expand RGB -> RGBA with A=255 deterministically
    rgba = bytearray(width * height * 4)
    rgba[0::4] = padded[0::3]
    rgba[1::4] = padded[1::3]
    rgba[2::4] = padded[2::3]
    rgba[3::4] = b"\xff" * (width * height)

    buf = io.BytesIO()
    with Image.frombytes("RGBA", (width, height), bytes(rgba)) as img:
        img.save(buf, format="PNG", compress_level=9, optimize=False)
    return buf.getvalue()


def decode_png_rgb_bytepack(png_bytes: bytes) -> bytes:
    """Self-test decoder matching the WebView Canvas extraction algorithm."""
    with Image.open(io.BytesIO(png_bytes)) as src_img:
        with src_img.convert("RGBA") as img:
            rgba = img.tobytes()
    if any(b != 255 for b in rgba[3::4]):
        raise ValueError("Non-opaque alpha detected in lossless HBP1 PNG byte-pack")
    rgb = bytearray((len(rgba) // 4) * 3)
    rgb[0::3] = rgba[0::4]
    rgb[1::3] = rgba[1::4]
    rgb[2::3] = rgba[2::4]
    if len(rgb) < 12:
        raise ValueError("Truncated HBP1 PNG byte-pack header")
    if bytes(rgb[:4]) != PACK_MAGIC:
        raise ValueError("Invalid HBP1 PNG byte-pack magic")
    byte_len, expected_crc = struct.unpack("<II", bytes(rgb[4:12]))
    if 12 + byte_len > len(rgb):
        raise ValueError(
            f"Truncated HBP1 PNG byte-pack payload: declared {byte_len} bytes, available {len(rgb) - 12}"
        )
    payload = bytes(rgb[12 : 12 + byte_len])
    actual_crc = zlib.crc32(payload) & 0xFFFFFFFF
    if actual_crc != expected_crc:
        raise ValueError(f"HBP1 CRC32 mismatch: {actual_crc:#x} != {expected_crc:#x}")
    return payload


# ---------------------------------------------------------------------------
# 2. 3D Orthographic Voxel Sculptor & Culled-Face Mesher with Voxel AO
# ---------------------------------------------------------------------------
# Voxel tuple: (r, g, b, metallic, roughness, emissive, translucency, part_id)
# Standardized non-overlapping socket height bands (guarantees Novel Idea #2
# Phonetic Drift hybrid part swaps have ZERO inter-part voxel clipping):
#   part 0 = body      : y in [0, 11],  x in [-6, 6]
#   part 1 = head      : y in [12, 19], x in [-6, 6]
#   part 2 = accessory : y in [20, 27], x in [-7, 7]
#   part 3 = prop      : x in [7, 13],  y in [2, 18]
#   part 4 = jaw/mouth : y in [12, 14], z >= 4 (animated 120Hz lip-sync)

PART_BODY = 0
PART_HEAD = 1
PART_ACCESSORY = 2
PART_PROP = 3
PART_JAW = 4

# 6 face directions: (+X, -X, +Y, -Y, +Z, -Z)
FACES = [
    # (dx, dy, dz, corners[4], tangent1, tangent2)
    (
        1,
        0,
        0,
        ((1, 0, 1), (1, 0, 0), (1, 1, 0), (1, 1, 1)),
        (0, 1, 0),
        (0, 0, 1),
    ),  # 0: +X
    (
        -1,
        0,
        0,
        ((0, 0, 0), (0, 0, 1), (0, 1, 1), (0, 1, 0)),
        (0, 1, 0),
        (0, 0, 1),
    ),  # 1: -X
    (
        0,
        1,
        0,
        ((0, 1, 1), (1, 1, 1), (1, 1, 0), (0, 1, 0)),
        (1, 0, 0),
        (0, 0, 1),
    ),  # 2: +Y
    (
        0,
        -1,
        0,
        ((0, 0, 0), (1, 0, 0), (1, 0, 1), (0, 0, 1)),
        (1, 0, 0),
        (0, 0, 1),
    ),  # 3: -Y
    (
        0,
        0,
        1,
        ((0, 0, 1), (1, 0, 1), (1, 1, 1), (0, 1, 1)),
        (1, 0, 0),
        (0, 1, 0),
    ),  # 4: +Z
    (
        0,
        0,
        -1,
        ((1, 0, 0), (0, 0, 0), (0, 1, 0), (1, 1, 0)),
        (1, 0, 0),
        (0, 1, 0),
    ),  # 5: -Z
]


def _clamp_u8(v: int) -> int:
    return max(0, min(255, int(v)))


class VoxelCanvas:
    def __init__(self) -> None:
        self.voxels: dict[tuple[int, int, int], tuple[int, int, int, int, int, int, int, int]] = {}

    def set(
        self,
        x: int,
        y: int,
        z: int,
        rgb: tuple[int, int, int],
        *,
        metal: int = 16,
        rough: int = 180,
        emissive: int = 0,
        trans: int = 0,
        part: int = PART_BODY,
    ) -> None:
        self.voxels[(int(x), int(y), int(z))] = (
            _clamp_u8(rgb[0]),
            _clamp_u8(rgb[1]),
            _clamp_u8(rgb[2]),
            _clamp_u8(metal),
            _clamp_u8(rough),
            _clamp_u8(emissive),
            _clamp_u8(trans),
            max(0, min(15, int(part))),
        )

    def box(
        self,
        x0: int,
        y0: int,
        z0: int,
        x1: int,
        y1: int,
        z1: int,
        rgb: tuple[int, int, int],
        **kw: Any,
    ) -> None:
        lx, hx = (x0, x1) if x0 <= x1 else (x1, x0)
        ly, hy = (y0, y1) if y0 <= y1 else (y1, y0)
        lz, hz = (z0, z1) if z0 <= z1 else (z1, z0)
        for x in range(lx, hx + 1):
            for y in range(ly, hy + 1):
                for z in range(lz, hz + 1):
                    self.set(x, y, z, rgb, **kw)

    def delete_box(self, x0: int, y0: int, z0: int, x1: int, y1: int, z1: int) -> None:
        lx, hx = (x0, x1) if x0 <= x1 else (x1, x0)
        ly, hy = (y0, y1) if y0 <= y1 else (y1, y0)
        lz, hz = (z0, z1) if z0 <= z1 else (z1, z0)
        for x in range(lx, hx + 1):
            for y in range(ly, hy + 1):
                for z in range(lz, hz + 1):
                    self.voxels.pop((x, y, z), None)


def _corner_ao(
    voxels: dict[tuple[int, int, int], Any],
    x: int,
    y: int,
    z: int,
    dx: int,
    dy: int,
    dz: int,
    corner: tuple[int, int, int],
) -> int:
    """Computes classic 4-level Voxel Ambient Occlusion (0=darkest .. 3=open)."""
    sx = (1 if corner[0] == 1 else -1) if dx == 0 else 0
    sy = (1 if corner[1] == 1 else -1) if dy == 0 else 0
    sz = (1 if corner[2] == 1 else -1) if dz == 0 else 0

    nx, ny, nz = x + dx, y + dy, z + dz
    if dx != 0:
        s1 = (nx, ny + sy, nz) in voxels
        s2 = (nx, ny, nz + sz) in voxels
        c = (nx, ny + sy, nz + sz) in voxels
    elif dy != 0:
        s1 = (nx + sx, ny, nz) in voxels
        s2 = (nx, ny, nz + sz) in voxels
        c = (nx + sx, ny, nz + sz) in voxels
    else:
        s1 = (nx + sx, ny, nz) in voxels
        s2 = (nx, ny + sy, nz) in voxels
        c = (nx + sx, ny + sy, nz) in voxels

    if s1 and s2:
        return 0
    return 3 - (int(s1) + int(s2) + int(c))


def mesh_voxels(
    canvas: VoxelCanvas,
    *,
    filter_part: int | None = None,
    scale_fixed: int = 16,
) -> tuple[bytes, int, list[int]]:
    """Culled-face meshes voxels into 16-byte GPU-aligned vertices (6 verts/quad, triangles).

    Vertex layout (16 bytes):
      int16 x, y, z  (scaled by scale_fixed)
      uint16 flags   ((partId & 0xF) << 8 | (normalIdx & 0x7) << 4 | (ao & 0x3))
      uint8 r, g, b, matFlags
      uint8 metallic, roughness, emissive, translucency
    """
    if scale_fixed <= 0:
        raise ValueError(f"scale_fixed must be positive, got {scale_fixed}")
    voxels = canvas.voxels
    verts = bytearray()
    vert_count = 0
    bbox: list[int] | None = None

    for (x, y, z), val in sorted(voxels.items()):
        r, g, b, metal, rough, emissive, trans, part = val
        if filter_part is not None and part != filter_part:
            continue
        if bbox is None:
            bbox = [x, y, z, x + 1, y + 1, z + 1]
        else:
            bbox[0] = min(bbox[0], x)
            bbox[1] = min(bbox[1], y)
            bbox[2] = min(bbox[2], z)
            bbox[3] = max(bbox[3], x + 1)
            bbox[4] = max(bbox[4], y + 1)
            bbox[5] = max(bbox[5], z + 1)

        mat_flags = 1 if trans > 100 else (2 if emissive > 80 else 0)

        for n_idx, (dx, dy, dz, corners, _, _) in enumerate(FACES):
            nb = voxels.get((x + dx, y + dy, z + dz))
            if nb is not None:
                # Emit internal boundary only when neighbor belongs to a different animated part
                # or has different translucency (keeps hybrid-swapped parts watertight!).
                nb_part = nb[7]
                nb_trans = nb[6]
                if nb_part == part and (nb_trans > 100) == (trans > 100):
                    continue

            aos = [_corner_ao(voxels, x, y, z, dx, dy, dz, c) for c in corners]
            # Flip diagonal to avoid AO interpolation anisotropy
            if aos[0] + aos[2] > aos[1] + aos[3]:
                tri_order = (0, 1, 2, 0, 2, 3)
            else:
                tri_order = (1, 2, 3, 1, 3, 0)

            for idx in tri_order:
                cx, cy, cz = corners[idx]
                vx = (x + cx) * scale_fixed
                vy = (y + cy) * scale_fixed
                vz = (z + cz) * scale_fixed
                if not (-32768 <= vx <= 32767 and -32768 <= vy <= 32767 and -32768 <= vz <= 32767):
                    raise ValueError(f"Voxel vertex coordinate exceeds int16 range: ({vx}, {vy}, {vz})")
                flags = ((part & 0xF) << 8) | ((n_idx & 0x7) << 4) | (aos[idx] & 0x3)
                verts.extend(
                    struct.pack(
                        "<hhhHBBBBBBBB",
                        vx,
                        vy,
                        vz,
                        flags,
                        r,
                        g,
                        b,
                        mat_flags,
                        metal,
                        rough,
                        emissive,
                        trans,
                    )
                )
                vert_count += 1

    if vert_count == 0 or bbox is None:
        bbox = [0, 0, 0, 0, 0, 0]
    return bytes(verts), vert_count, bbox


def extract_debris_cells(canvas: VoxelCanvas, max_cells: int = 220) -> list[list[int]]:
    """Extracts deterministic representative surface voxel cells for physical collapse (Q20:A)."""
    if max_cells <= 0:
        return []
    voxels = canvas.voxels
    surface: list[tuple[tuple[int, int, int], tuple[int, int, int, int, int, int, int, int]]] = []
    for pos, val in sorted(voxels.items()):
        x, y, z = pos
        exposed = any(
            (x + dx, y + dy, z + dz) not in voxels
            for dx, dy, dz in ((1, 0, 0), (-1, 0, 0), (0, 1, 0), (0, -1, 0), (0, 0, 1), (0, 0, -1))
        )
        if exposed:
            surface.append((pos, val))

    if len(surface) > max_cells:
        step = len(surface) / max_cells
        surface = [surface[int(i * step)] for i in range(max_cells)]

    return [
        [pos[0], pos[1], pos[2], val[0], val[1], val[2], val[5], val[7]]
        for pos, val in surface
    ]


# --- Character & Palace Sculptors ---
def _add_basic_eyes_and_jaw(
    c: VoxelCanvas,
    skin: tuple[int, int, int],
    eye_col: tuple[int, int, int] = (20, 22, 30),
    mouth_col: tuple[int, int, int] = (140, 52, 58),
    sleepy: bool = False,
) -> None:
    # Eyes at z=4
    if sleepy:
        c.box(-3, 16, 4, -1, 16, 4, eye_col, rough=90, part=PART_HEAD)
        c.box(1, 16, 4, 3, 16, 4, eye_col, rough=90, part=PART_HEAD)
    else:
        c.box(-3, 16, 4, -2, 17, 4, eye_col, rough=60, part=PART_HEAD)
        c.box(2, 16, 4, 3, 17, 4, eye_col, rough=60, part=PART_HEAD)
        c.set(-2, 17, 4, (245, 250, 255), emissive=120, rough=20, part=PART_HEAD)
        c.set(2, 17, 4, (245, 250, 255), emissive=120, rough=20, part=PART_HEAD)
    # Animated jaw / mouth (PART_JAW)
    c.box(-2, 13, 4, 2, 13, 4, mouth_col, rough=140, part=PART_JAW)
    c.box(-1, 12, 4, 1, 12, 4, skin, rough=190, part=PART_JAW)


def sculpt_player() -> VoxelCanvas:
    c = VoxelCanvas()
    # Body: royal teal traveler robe + golden sash
    c.box(-4, 0, -2, -1, 3, 2, (42, 48, 72), part=PART_BODY)
    c.box(1, 0, -2, 4, 3, 2, (42, 48, 72), part=PART_BODY)
    c.box(-5, 4, -3, 5, 11, 3, (30, 126, 148), rough=170, part=PART_BODY)
    c.box(-5, 6, -3, 5, 7, 3, (238, 192, 68), metal=210, rough=70, part=PART_BODY)
    c.box(-4, 4, -4, 4, 11, -4, (196, 62, 74), rough=200, part=PART_BODY)  # Flowing back cape
    # Head
    c.box(-4, 12, -3, 4, 19, 3, (242, 204, 172), rough=185, part=PART_HEAD)
    c.box(-4, 17, -4, 4, 19, 3, (34, 36, 48), rough=200, part=PART_HEAD)  # Hair
    _add_basic_eyes_and_jaw(c, (242, 204, 172))
    # Accessory: golden acoustic call-band headband
    c.box(-5, 20, -4, 5, 22, 4, (244, 196, 62), metal=230, rough=50, emissive=60, part=PART_ACCESSORY)
    c.box(-2, 22, 4, 2, 23, 4, (84, 232, 255), emissive=200, rough=30, part=PART_ACCESSORY)
    # Prop: acoustic call megaphone/scroll
    c.box(7, 6, -1, 10, 11, 2, (235, 194, 72), metal=220, rough=60, part=PART_PROP)
    c.box(10, 7, 0, 12, 10, 1, (90, 235, 255), emissive=190, part=PART_PROP)
    return c


def sculpt_harun() -> VoxelCanvas:
    c = VoxelCanvas()
    # Body: Abbasid Baghdad golden-trimmed lapis lazuli royal kaftan
    c.box(-4, 0, -2, 4, 2, 2, (166, 122, 46), metal=180, rough=90, part=PART_BODY)
    c.box(-5, 3, -3, 5, 11, 3, (24, 56, 142), rough=160, part=PART_BODY)  # Lapis robe
    c.box(-2, 3, 3, 2, 11, 4, (248, 204, 72), metal=240, rough=45, emissive=40, part=PART_BODY)  # Gold stole
    c.box(-6, 8, -3, -5, 11, 3, (248, 204, 72), metal=235, rough=50, part=PART_BODY)  # Epaulet L
    c.box(5, 8, -3, 6, 11, 3, (248, 204, 72), metal=235, rough=50, part=PART_BODY)  # Epaulet R
    c.box(-5, 2, -4, 5, 11, -4, (148, 26, 52), rough=195, part=PART_BODY)  # Crimson palace cape
    # Head + majestic beard
    c.box(-4, 12, -3, 4, 19, 3, (232, 186, 148), rough=180, part=PART_HEAD)
    c.box(-4, 12, 3, 4, 15, 4, (36, 30, 34), rough=210, part=PART_HEAD)  # Beard frame
    _add_basic_eyes_and_jaw(c, (36, 30, 34), mouth_col=(246, 232, 220))
    # Accessory: Grand sculpted silk & gold turban + glowing ruby & emerald plume
    c.box(-6, 20, -5, 6, 24, 5, (248, 244, 232), rough=175, part=PART_ACCESSORY)
    c.box(-6, 21, -5, 6, 22, 5, (246, 198, 56), metal=245, rough=40, emissive=55, part=PART_ACCESSORY)
    c.box(-4, 25, -3, 4, 26, 3, (248, 244, 232), rough=175, part=PART_ACCESSORY)
    c.box(-1, 22, 5, 1, 24, 6, (255, 42, 74), metal=120, rough=25, emissive=220, part=PART_ACCESSORY)  # Ruby
    c.box(0, 25, 5, 0, 27, 5, (46, 236, 156), emissive=180, part=PART_ACCESSORY)  # Emerald feather
    # Prop: House of Wisdom golden astrolabe scepter
    c.box(8, 2, 0, 9, 15, 1, (245, 196, 62), metal=245, rough=40, part=PART_PROP)
    c.box(7, 14, -1, 11, 18, 2, (255, 218, 86), metal=250, rough=30, emissive=130, part=PART_PROP)
    c.delete_box(8, 15, -1, 10, 17, 2)
    c.set(9, 16, 0, (110, 240, 255), emissive=240, part=PART_PROP)
    return c


def sculpt_netsusama() -> VoxelCanvas:
    c = VoxelCanvas()
    # Body: Tall rectangular white non-woven cloth frame + translucent glowing cryo blue gel core!
    c.box(-5, 0, -2, 5, 11, 2, (242, 248, 255), rough=210, part=PART_BODY)  # White cloth backing
    c.box(-4, 1, 0, 4, 10, 3, (64, 218, 255), metal=15, rough=35, emissive=125, trans=215, part=PART_BODY)  # Cryo gel
    # Cool moisture droplets on gel surface
    for dx, dy in ((-3, 3), (2, 5), (-2, 8), (3, 9)):
        c.set(dx, dy, 3, (190, 248, 255), emissive=210, rough=20, trans=180, part=PART_BODY)
    # Head: Upper part of cooling sheet with deadpan polite face ("こんにちは")
    c.box(-5, 12, -2, 5, 19, 2, (242, 248, 255), rough=210, part=PART_HEAD)
    c.box(-4, 12, 0, 4, 18, 3, (78, 224, 255), metal=15, rough=30, emissive=135, trans=215, part=PART_HEAD)
    # Deadpan dot eyes + polite straight mouth
    c.box(-3, 16, 4, -2, 17, 4, (14, 34, 62), rough=40, part=PART_HEAD)
    c.box(2, 16, 4, 3, 17, 4, (14, 34, 62), rough=40, part=PART_HEAD)
    c.box(-2, 13, 4, 2, 13, 4, (18, 52, 90), rough=50, part=PART_JAW)
    # Accessory: Floating crystal frost crown + peeled translucent film corner
    c.box(-5, 20, -2, 5, 21, 2, (220, 245, 255), rough=120, part=PART_ACCESSORY)
    for x in (-4, 0, 4):
        c.box(x, 22, 0, x, 26, 1, (130, 242, 255), emissive=230, rough=20, trans=200, part=PART_ACCESSORY)
    c.box(-3, 23, 0, 3, 24, 1, (196, 250, 255), emissive=190, trans=190, part=PART_ACCESSORY)
    # Prop: Mini chilled gel box / drugstore cooling pack
    c.box(7, 5, -1, 12, 13, 2, (238, 248, 255), rough=130, part=PART_PROP)
    c.box(8, 7, 2, 11, 11, 3, (46, 186, 255), emissive=165, trans=180, part=PART_PROP)
    return c


def sculpt_harun_sleepy() -> VoxelCanvas:
    c = VoxelCanvas()
    # Striped pajama body
    for y in range(0, 12):
        col = (196, 212, 244) if y % 2 == 0 else (92, 116, 176)
        c.box(-5, y, -3, 5, y, 3, col, rough=210, part=PART_BODY)
    c.box(-4, 12, -3, 4, 19, 3, (232, 186, 148), rough=185, part=PART_HEAD)
    c.box(-4, 12, 3, 4, 14, 4, (44, 38, 44), rough=215, part=PART_HEAD)
    _add_basic_eyes_and_jaw(c, (44, 38, 44), sleepy=True)
    # Tilted crooked night-turban + floating sleep bubble
    c.box(-6, 20, -4, 4, 23, 4, (236, 228, 216), rough=195, part=PART_ACCESSORY)
    c.box(-5, 24, -3, 2, 25, 3, (218, 180, 74), metal=180, rough=80, part=PART_ACCESSORY)
    c.box(3, 22, 2, 5, 24, 4, (196, 234, 255), emissive=140, trans=210, part=PART_ACCESSORY)
    # Prop: soft palace pillow
    c.box(7, 4, -2, 12, 12, 2, (242, 232, 248), rough=230, part=PART_PROP)
    return c


def sculpt_hokkairo() -> VoxelCanvas:
    c = VoxelCanvas()
    # Fiery disposable heat-pack body
    c.box(-5, 0, -2, 5, 11, 2, (248, 240, 232), rough=200, part=PART_BODY)
    c.box(-4, 1, 0, 4, 10, 3, (255, 76, 36), emissive=200, rough=90, part=PART_BODY)
    c.box(-2, 3, 3, 2, 8, 3, (255, 204, 58), emissive=245, rough=40, part=PART_BODY)
    c.box(-5, 12, -2, 5, 19, 2, (248, 240, 232), rough=200, part=PART_HEAD)
    c.box(-4, 12, 0, 4, 18, 3, (255, 92, 42), emissive=185, rough=95, part=PART_HEAD)
    _add_basic_eyes_and_jaw(c, (255, 92, 42), eye_col=(48, 12, 8), mouth_col=(255, 236, 132))
    # Accessory: rising flame/steam voxels
    for x, h in ((-3, 24), (0, 27), (3, 25)):
        c.box(x - 1, 20, -1, x + 1, h, 1, (255, 128, 36), emissive=235, part=PART_ACCESSORY)
    c.set(0, 27, 0, (255, 244, 168), emissive=255, part=PART_ACCESSORY)
    # Prop: red thermometer spike
    c.box(8, 3, 0, 10, 16, 2, (245, 245, 248), rough=60, part=PART_PROP)
    c.box(8, 3, 2, 10, 14, 2, (255, 38, 42), emissive=220, part=PART_PROP)
    return c


def sculpt_napolitan() -> VoxelCanvas:
    c = VoxelCanvas()
    # Golden banquet pedestal & plate
    c.box(-6, 0, -4, 6, 3, 4, (244, 196, 62), metal=235, rough=45, part=PART_BODY)
    c.box(-5, 4, -3, 5, 11, 3, (242, 102, 34), rough=120, part=PART_BODY)  # Tomato pasta mound
    # Green pepper & sausage accents
    for x, y, z in ((-3, 6, 3), (3, 8, 3), (-1, 10, 3), (2, 5, 3)):
        c.set(x, y, z, (54, 188, 72), rough=110, part=PART_BODY)
    for x, y, z in ((0, 7, 3), (-4, 9, 3), (4, 6, 3)):
        c.set(x, y, z, (198, 42, 46), rough=100, part=PART_BODY)
    # Head: cheeky pasta swirl face
    c.box(-4, 12, -3, 4, 19, 3, (248, 114, 38), rough=115, part=PART_HEAD)
    _add_basic_eyes_and_jaw(c, (248, 114, 38), mouth_col=(255, 232, 160))
    # Accessory: Parmesan cheese snow & parsley crown
    c.box(-4, 20, -3, 4, 22, 3, (255, 246, 206), rough=180, part=PART_ACCESSORY)
    c.box(-1, 23, -1, 1, 25, 1, (48, 202, 86), emissive=50, part=PART_ACCESSORY)
    # Prop: giant silver dinner fork
    c.box(8, 2, 0, 9, 13, 1, (214, 224, 236), metal=245, rough=35, part=PART_PROP)
    c.box(7, 13, 0, 11, 14, 1, (214, 224, 236), metal=245, rough=35, part=PART_PROP)
    for x in (7, 9, 11):
        c.box(x, 15, 0, x, 18, 1, (232, 240, 250), metal=250, rough=25, part=PART_PROP)
    return c


def sculpt_scribe_bot() -> VoxelCanvas:
    c = VoxelCanvas()
    # Brass House of Wisdom automaton
    c.box(-4, 0, -3, 4, 2, 3, (112, 92, 58), metal=220, rough=85, part=PART_BODY)
    c.box(-5, 3, -3, 5, 11, 3, (212, 168, 72), metal=235, rough=55, part=PART_BODY)
    c.box(-3, 5, 3, 3, 9, 4, (32, 42, 56), metal=140, rough=60, part=PART_BODY)  # Chest dial
    c.box(-2, 6, 4, 2, 8, 4, (74, 246, 202), emissive=220, part=PART_BODY)
    # Head: brass dome + glowing cyan mono-eye
    c.box(-4, 12, -3, 4, 19, 3, (224, 182, 86), metal=240, rough=50, part=PART_HEAD)
    c.box(-3, 15, 4, 3, 17, 4, (18, 26, 38), rough=40, part=PART_HEAD)
    c.box(-1, 15, 4, 1, 17, 4, (84, 255, 220), emissive=250, part=PART_HEAD)
    c.box(-2, 13, 4, 2, 13, 4, (74, 246, 202), emissive=180, part=PART_JAW)
    # Accessory: spinning astrolabe ring
    c.box(-5, 20, 0, 5, 26, 1, (245, 208, 86), metal=250, rough=35, emissive=80, part=PART_ACCESSORY)
    c.delete_box(-3, 21, 0, 3, 25, 1)
    c.set(0, 23, 0, (120, 250, 255), emissive=240, part=PART_ACCESSORY)
    # Prop: giant luminous quill pen
    c.box(8, 3, 0, 9, 17, 1, (248, 246, 255), emissive=110, rough=90, part=PART_PROP)
    c.box(10, 9, 0, 12, 16, 1, (140, 224, 255), emissive=150, part=PART_PROP)
    return c


def sculpt_fan_rasheed() -> VoxelCanvas:
    c = VoxelCanvas()
    # Palace-trimmed pedestal electric fan
    c.box(-5, 0, -4, 5, 2, 4, (236, 242, 248), metal=120, rough=80, part=PART_BODY)
    c.box(-2, 3, -2, 2, 11, 2, (206, 216, 228), metal=210, rough=55, part=PART_BODY)
    c.box(-3, 1, 4, 3, 2, 4, (58, 212, 255), emissive=190, part=PART_BODY)  # Speed buttons
    # Head: fan motor & turquoise blades
    c.box(-5, 12, -2, 5, 19, 2, (198, 214, 230), metal=200, rough=60, part=PART_HEAD)
    c.delete_box(-4, 13, 0, 4, 18, 2)
    c.box(-1, 14, 0, 1, 16, 3, (246, 198, 62), metal=240, rough=40, part=PART_HEAD)  # Gold hub
    c.box(-4, 15, 2, 4, 16, 2, (62, 228, 255), emissive=160, trans=160, part=PART_HEAD)
    c.box(-1, 12, 2, 1, 19, 2, (62, 228, 255), emissive=160, trans=160, part=PART_HEAD)
    c.box(-1, 13, 4, 1, 13, 4, (255, 232, 120), emissive=150, part=PART_JAW)
    # Accessory: wind ribbon crest
    c.box(-3, 20, -1, 3, 22, 1, (246, 198, 62), metal=230, part=PART_ACCESSORY)
    c.box(-6, 23, 0, 6, 24, 1, (146, 244, 255), emissive=200, trans=180, part=PART_ACCESSORY)
    # Prop: breeze gust vane
    c.box(7, 8, 0, 12, 12, 1, (160, 245, 255), emissive=180, trans=190, part=PART_PROP)
    return c


def sculpt_tsubo_seed() -> VoxelCanvas:
    c = VoxelCanvas()
    # Hinoki cypress wood acupressure master
    c.box(-4, 0, -3, 4, 11, 3, (206, 158, 102), rough=190, part=PART_BODY)
    c.box(-5, 5, -3, 5, 7, 3, (46, 106, 78), rough=185, part=PART_BODY)  # Obi sash
    c.box(-4, 12, -3, 4, 19, 3, (218, 172, 116), rough=180, part=PART_HEAD)
    _add_basic_eyes_and_jaw(c, (218, 172, 116), mouth_col=(118, 64, 42))
    # Accessory: martial headband + rounded wood acupressure knob
    c.box(-5, 20, -4, 5, 21, 4, (248, 246, 242), rough=200, part=PART_ACCESSORY)
    c.box(-2, 22, -2, 2, 26, 2, (232, 186, 126), rough=150, part=PART_ACCESSORY)
    # Prop: double-ended wood acupressure wand
    c.box(8, 3, 0, 9, 16, 1, (186, 132, 76), rough=165, part=PART_PROP)
    c.box(7, 15, -1, 10, 18, 2, (238, 194, 134), rough=130, part=PART_PROP)
    return c


def sculpt_carpet_delivery() -> VoxelCanvas:
    c = VoxelCanvas()
    # Flying Persian carpet with ornate geometric pattern + parcel box
    c.box(-6, 3, -4, 6, 4, 4, (164, 28, 56), rough=195, part=PART_BODY)
    c.box(-5, 4, -3, 5, 4, 3, (244, 196, 62), metal=180, rough=90, part=PART_BODY)
    c.box(-3, 4, -2, 3, 4, 2, (36, 76, 168), rough=175, part=PART_BODY)
    # Golden tassels
    for x in (-6, -2, 2, 6):
        c.box(x, 2, 4, x, 3, 4, (255, 216, 84), emissive=120, part=PART_BODY)
    # Head: Express parcel courier box with cheerful eyes
    c.box(-4, 12, -3, 4, 19, 3, (198, 152, 98), rough=210, part=PART_HEAD)
    c.box(-1, 12, 3, 1, 19, 3, (236, 206, 148), rough=180, part=PART_HEAD)  # Packing tape
    _add_basic_eyes_and_jaw(c, (198, 152, 98))
    # Accessory: Golden delivery ribbon bow
    c.box(-5, 20, -1, 5, 22, 1, (255, 208, 62), metal=220, emissive=90, part=PART_ACCESSORY)
    c.box(-2, 22, -2, 2, 24, 2, (255, 62, 86), emissive=150, part=PART_ACCESSORY)
    # Prop: glowing golden delivery tag
    c.box(7, 6, 0, 11, 12, 1, (255, 226, 98), metal=210, emissive=160, part=PART_PROP)
    return c


def sculpt_palace_diorama() -> VoxelCanvas:
    """Sculpts Baghdad's House of Wisdom 2.5D Voxel Stage (floor, arches, pillars, lanterns)."""
    c = VoxelCanvas()
    # Geometric mosaic stage floor: x in [-26..26], z in [-18..14], y in [-2..-1]
    for x in range(-26, 27):
        for z in range(-18, 15):
            # Octagonal Islamic star geometric pattern encoded in RGB + metallic
            ax = abs(x) % 8
            az = abs(z) % 8
            diamond = abs(ax - 4) + abs(az - 4)
            if diamond <= 2:
                col = (242, 194, 68)  # Gold inlay
                metal, rough, em = 230, 50, 28
            elif (ax == 0 or az == 0) and (x % 2 == 0 or z % 2 == 0):
                col = (24, 62, 134)  # Lapis border
                metal, rough, em = 40, 130, 0
            else:
                col = (34, 28, 48) if (x + z) % 2 == 0 else (46, 38, 64)  # Deep night stone
                metal, rough, em = 20, 175, 0
            c.set(x, -1, z, col, metal=metal, rough=rough, emissive=em, part=0)
            if abs(x) == 26 or z == 14 or z == -18:
                c.set(x, -2, z, (24, 20, 34), rough=210, part=0)

    # Rear palace wall + 3 grand horseshoe arches (z in [-18..-16], y in [0..26])
    for x in range(-26, 27):
        for y in range(0, 27):
            # Arch openings centered at x = -14, 0, +14
            in_arch = False
            for cx in (-14, 0, 14):
                dx = x - cx
                if abs(dx) <= 4 and y <= 14:
                    in_arch = True
                elif dx * dx + (y - 14) * (y - 14) <= 20 and y >= 14:
                    in_arch = True
            if in_arch:
                # Deep night skylight visible behind arch
                if y >= 18 and (x * 7 + y * 13) % 19 == 0:
                    c.set(x, y, -18, (255, 242, 190), emissive=220, part=1)
                continue
            is_trim = (y in (0, 1, 24, 25, 26)) or (abs(x) in (8, 9, 20, 21))
            if is_trim:
                col = (232, 184, 62)
                metal, rough, em = 225, 55, 18
            else:
                col = (52, 42, 74) if (x + y) % 3 != 0 else (66, 52, 92)
                metal, rough, em = 30, 180, 0
            c.set(x, y, -16, col, metal=metal, rough=rough, emissive=em, part=1)
            c.set(x, y, -17, (30, 24, 44), rough=200, part=1)

    # 4 Fluted Foreground/Midground Palace Pillars + Hanging Warm Lanterns
    for px, pz in ((-20, -10), (20, -10), (-22, 4), (22, 4)):
        c.box(px - 2, 0, pz - 2, px + 2, 1, pz + 2, (236, 188, 66), metal=220, rough=55, part=1)
        for y in range(2, 23):
            col = (238, 224, 194) if y % 4 != 0 else (238, 188, 62)
            m = 220 if y % 4 == 0 else 30
            c.box(px - 1, y, pz - 1, px + 1, y, pz + 1, col, metal=m, rough=140, part=1)
        c.box(px - 2, 23, pz - 2, px + 2, 25, pz + 2, (244, 196, 62), metal=240, rough=45, part=1)
        # Hanging lantern jutting inward toward center stage
        lx = px + (4 if px < 0 else -4)
        c.box(min(px, lx), 21, pz, max(px, lx), 21, pz, (210, 162, 54), metal=230, part=2)
        c.box(lx, 17, pz, lx, 20, pz, (255, 186, 62), metal=120, rough=30, emissive=255, part=2)

    # Central elevated summoning dais
    for x in range(-10, 11):
        for z in range(-6, 7):
            dist = x * x + z * z
            if dist <= 90:
                col = (248, 204, 72) if dist >= 64 else (32, 74, 158)
                em = 65 if dist >= 64 else 15
                c.set(x, 0, z, col, metal=210 if dist >= 64 else 50, rough=60, emissive=em, part=0)
    return c


CHARACTER_SCULPTORS = {
    "player": sculpt_player,
    "harun": sculpt_harun,
    "netsusama": sculpt_netsusama,
    "harun_sleepy": sculpt_harun_sleepy,
    "hokkairo": sculpt_hokkairo,
    "napolitan": sculpt_napolitan,
    "scribe_bot": sculpt_scribe_bot,
    "fan_rasheed": sculpt_fan_rasheed,
    "tsubo_seed": sculpt_tsubo_seed,
    "carpet_delivery": sculpt_carpet_delivery,
}


def build_voxel_assets() -> dict[str, bytes]:
    """Meshes all 10 characters (per-part for hybrid swapping) + palace diorama."""
    bin_chunks = bytearray()
    catalog: dict[str, Any] = {"vertexStrideBytes": 16, "scaleFixed": 16, "characters": {}, "palace": {}}

    # Palace mesh
    palace_canvas = sculpt_palace_diorama()
    p_bytes, p_verts, p_bbox = mesh_voxels(palace_canvas)
    p_offset = len(bin_chunks)
    bin_chunks.extend(p_bytes)
    catalog["palace"] = {
        "byteOffset": p_offset,
        "byteLength": len(p_bytes),
        "vertexCount": p_verts,
        "bbox": p_bbox,
    }

    # Characters (split cleanly by hierarchical partId 0..4 so Novel Idea #2 can swap any part!)
    for char_id, fn in CHARACTER_SCULPTORS.items():
        canvas = fn()
        parts_meta: dict[str, Any] = {}
        for part_id in range(5):
            v_bytes, v_count, bbox = mesh_voxels(canvas, filter_part=part_id)
            offset = len(bin_chunks)
            bin_chunks.extend(v_bytes)
            parts_meta[str(part_id)] = {
                "byteOffset": offset,
                "byteLength": len(v_bytes),
                "vertexCount": v_count,
                "bbox": bbox,
            }
        debris = extract_debris_cells(canvas, max_cells=220)
        catalog["characters"][char_id] = {
            "parts": parts_meta,
            "debris": debris,
        }

    raw_bin = bytes(bin_chunks)
    png_pack = encode_png_rgb_bytepack(raw_bin)
    # Self-verify PNG lossless round-trip at build time
    assert decode_png_rgb_bytepack(png_pack) == raw_bin, "voxels_pack.png roundtrip mismatch"

    b64_str = base64.b64encode(raw_bin).decode("ascii")
    crc32_val = zlib.crc32(raw_bin) & 0xFFFFFFFF
    mjs_text = (
        "// GENERATED BY tools/harun_call_builder.py — DO NOT EDIT MANUALLY.\n"
        f"export const VOXEL_BIN_CRC32 = {crc32_val};\n"
        f"export const VOXEL_BIN_BYTE_LENGTH = {len(raw_bin)};\n"
        f"export const VOXEL_CATALOG = {json.dumps(catalog, ensure_ascii=False, separators=(',', ':'))};\n"
        f'export const VOXEL_BIN_B64 = "{b64_str}";\n'
    ).encode("utf-8")

    return {
        "voxels_pack.png": png_pack,
        "voxels_pack.mjs": mjs_text,
    }


# ---------------------------------------------------------------------------
# 3. Voxel-Style Japanese Bitmap / SDF-Edge Font Atlas (Q34:A)
# ---------------------------------------------------------------------------
FONT_GLYPH_STRINGS = [
    # ASCII + digits + punctuation
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
    " !?.,:;+-*/=%()[]{}<>'\"~@#&_・ー〜「」『』！？。、…×°→⇔±",
    # All hiragana & katakana
    "ぁあぃいぅうぇえぉおかがきぎくぐけげこごさざしじすずせぜそぞただちぢっつづてでとど"
    "なにぬねのはばぱひびぴふぶぷへべぺほぼぽまみむめもゃやゅゆょよらりるれろわをん",
    "ァアィイゥウェエォオカガキギクグケゲコゴサザシジスズセゼソゾタダチヂッツヅテデトド"
    "ナニヌネノハバパヒビピフブプヘベペホボポマミムメモャヤュユョヨラリルレロワヲンヴ",
    # Curated kanji used across gameplay HUD, dialogue bubbles, stage titles, bestiary
    "呼貼失礼今大盛記録強風届効置配完了知恵館夕暮真夜中黄金熱狂氷結千夜一夜無限"
    "開始設定図鑑鑑賞再生遅延補正難易度気楽標準達人破壊照明切替過熱冷却倍率連続"
    "最高得点順位新発見変異体合体召喚寝起扇風機自動書記空飛便王宮殿判定優良不可"
    "一時停止続行終了保存復元削除音節押下上左右方向速度発熱注意警戒警告暴走解除"
    "完璧極上快調回復反撃突破達成称号記録室劇場視点回転拡大縮小戻次前選曲練習案内",
    "·–—↑↓丁並主乱事付代任何価侵備働先入全分列初到刻割力加化厚厳去叩史吹品基報増声姿威学宅家寧尾展布師帯常幾弾形徴応急戦手打抑拍拶挑挨振掛接揚散斜日早晶暗更期木未末本来根械檜歴残段毯決泡派涼済測漂濃烈燃片獲珍現理産用画界留登的皿盤目省眠研砕確種稼究管粉精約絨統羽者臨華装裏計評誕語誤読論譜象資質跡軽込通適部都酬量鍮鍵降隔離面韻響頭題顔食飾首麗麺＆（）＋",
]


def _find_jp_font() -> str:
    candidates = [
        "/usr/share/fonts/opentype/noto/NotoSansCJK-Bold.ttc",
        "/usr/share/fonts/opentype/noto/NotoSansCJK-Black.ttc",
        "/usr/share/fonts/opentype/ipafont-gothic/ipag.ttf",
        "/usr/share/fonts/opentype/unifont/unifont_jp.otf",
    ]
    for path in candidates:
        if Path(path).is_file():
            return path
    raise FileNotFoundError("No Japanese TrueType/OpenType font found for bitmap atlas generation")


def build_font_assets() -> dict[str, bytes]:
    """Generates a deterministic 1024x1024 voxel-quantized Japanese bitmap+outline+glow atlas."""
    seen: set[str] = set()
    glyphs: list[str] = []
    for chunk in FONT_GLYPH_STRINGS:
        for ch in chunk:
            if ch not in seen:
                seen.add(ch)
                glyphs.append(ch)

    atlas_size = 1024
    cell = 32  # 32x32 grid -> up to 1024 glyphs
    cols = atlas_size // cell
    if len(glyphs) > cols * cols:
        raise ValueError(f"Too many glyphs ({len(glyphs)}) for 1024x1024 atlas")

    font_path = _find_jp_font()
    font = ImageFont.truetype(font_path, 22)

    with contextlib.ExitStack() as stack:
        fill_layer = stack.enter_context(Image.new("L", (atlas_size, atlas_size), 0))
        fill_draw = ImageDraw.Draw(fill_layer)
        metrics: dict[str, list[int]] = {}

        for idx, ch in enumerate(glyphs):
            gx = (idx % cols) * cell
            gy = (idx // cols) * cell
            bbox = font.getbbox(ch)
            if bbox is None:
                adv = 12
            else:
                w = bbox[2] - bbox[0]
                h = bbox[3] - bbox[1]
                ox = gx + max(2, (cell - w) // 2) - bbox[0]
                oy = gy + max(2, (cell - h) // 2) - bbox[1]
                fill_draw.text((ox, oy), ch, fill=255, font=font)
                adv = min(cell - 2, max(10, w + 4))
            metrics[ch] = [gx, gy, adv]

        # Voxel-quantize glyph edges on a 2px block grid for crisp 2D voxel readability
        small = stack.enter_context(
            fill_layer.resize((atlas_size // 2, atlas_size // 2), Image.Resampling.BILINEAR)
        )
        quant_small = stack.enter_context(small.point(lambda p: 255 if p >= 112 else 0))
        quant = stack.enter_context(
            quant_small.resize((atlas_size, atlas_size), Image.Resampling.NEAREST)
        )
        outline = stack.enter_context(quant.filter(ImageFilter.MaxFilter(5)))
        glow = stack.enter_context(quant.filter(ImageFilter.GaussianBlur(radius=2.2)))

        # Pack RGBA: R=voxel fill, G=outline mask, B=glow SDF halo, A=max(outline, glow)
        r_b = quant.tobytes()
        g_b = outline.tobytes()
        b_b = glow.tobytes()
        a_b = bytes(max(g_b[i], b_b[i]) for i in range(len(r_b)))
        r_img = stack.enter_context(Image.frombytes("L", (atlas_size, atlas_size), r_b))
        g_img = stack.enter_context(Image.frombytes("L", (atlas_size, atlas_size), g_b))
        b_img = stack.enter_context(Image.frombytes("L", (atlas_size, atlas_size), b_b))
        a_img = stack.enter_context(Image.frombytes("L", (atlas_size, atlas_size), a_b))
        atlas_img = stack.enter_context(Image.merge("RGBA", (r_img, g_img, b_img, a_img)))

        buf = io.BytesIO()
        atlas_img.save(buf, format="PNG", compress_level=9, optimize=False)
        png_bytes = buf.getvalue()

    meta_obj = {"atlasSize": atlas_size, "cellSize": cell, "glyphs": metrics}
    mjs_text = (
        "// GENERATED BY tools/harun_call_builder.py — DO NOT EDIT MANUALLY.\n"
        f"export const FONT_METRICS = {json.dumps(meta_obj, ensure_ascii=False, separators=(',', ':'))};\n"
    ).encode("utf-8")

    return {
        "font_atlas.png": png_bytes,
        "font_metrics.mjs": mjs_text,
    }


# ---------------------------------------------------------------------------
# 4. GPL-3.0 Japanese Voice Synthesis + Hijaz Maqam BGM + Crisp SFX (Q7/Q30/Q39)
# ---------------------------------------------------------------------------
# 55 voice clips across all 10 characters + core callouts (split by pack for LRU loading!)
VOICE_SPECS: list[tuple[str, str, str, int, int, str]] = [
    # (clip_id, pack, japanese_text, speed_wpm, pitch, ffmpeg_af)
    # --- Core player calls & primary Harun / Netsusama dialogue (always resident) ---
    ("v_player_call_1", "core", "あっらーやな！", 170, 62, "asetrate=22050*1.06,aresample=24000,highpass=f=120"),
    ("v_player_call_2", "core", "あっらーやなっ！", 185, 68, "asetrate=22050*1.10,aresample=24000,highpass=f=130"),
    ("v_player_cool_1", "core", "はーるーよ！", 165, 66, "asetrate=22050*1.08,aresample=24000,highpass=f=140"),
    ("v_player_cool_2", "core", "ねつさましーと！", 175, 64, "asetrate=22050*1.05,aresample=24000"),
    ("v_player_tsukkomi_1", "core", "ちがう！", 190, 72, "asetrate=22050*1.12,aresample=24000"),
    ("v_player_tsukkomi_2", "core", "なんでやねん！", 185, 70, "asetrate=22050*1.10,aresample=24000"),
    ("v_player_fever", "core", "せんやいちや！", 175, 68, "asetrate=22050*1.08,aresample=24000,aecho=0.8:0.7:45:0.25"),
    ("v_harun_1", "core", "よんだ？", 155, 36, "asetrate=22050*0.86,aresample=24000,aecho=0.8:0.7:42:0.28"),
    ("v_harun_2", "core", "またよんだか！", 160, 38, "asetrate=22050*0.88,aresample=24000,aecho=0.8:0.7:42:0.28"),
    ("v_harun_3", "core", "ちえのやかたへようこそ！", 165, 35, "asetrate=22050*0.85,aresample=24000,aecho=0.8:0.7:50:0.30"),
    ("v_harun_4", "core", "おうごんのみやこだ！", 162, 37, "asetrate=22050*0.87,aresample=24000,aecho=0.8:0.7:48:0.28"),
    ("v_harun_5", "core", "あついぞ！", 168, 40, "asetrate=22050*0.90,aresample=24000,aecho=0.8:0.7:38:0.25"),
    ("v_netsusama_1", "core", "こんにちは", 155, 64, "asetrate=22050*1.12,aresample=24000,highpass=f=220,aecho=0.8:0.75:26:0.32"),
    ("v_netsusama_2", "core", "はりますよ", 158, 66, "asetrate=22050*1.14,aresample=24000,highpass=f=220,aecho=0.8:0.75:26:0.32"),
    ("v_netsusama_3", "core", "おでこ、しつれいします", 160, 62, "asetrate=22050*1.10,aresample=24000,highpass=f=200,aecho=0.8:0.75:28:0.30"),
    ("v_netsusama_4", "core", "きゅうそくれいきゃく", 165, 68, "asetrate=22050*1.15,aresample=24000,highpass=f=240,aecho=0.8:0.75:30:0.35"),
    ("v_netsusama_5", "core", "ひんやりです", 155, 65, "asetrate=22050*1.13,aresample=24000,highpass=f=220,aecho=0.8:0.75:24:0.30"),
    # --- Stage 1 voices ---
    ("v_harun_s1_1", "stage1", "バグダードへようこそ", 158, 36, "asetrate=22050*0.86,aresample=24000,aecho=0.8:0.7:45:0.28"),
    ("v_harun_s1_2", "stage1", "みごとなよびごえだ", 160, 38, "asetrate=22050*0.88,aresample=24000,aecho=0.8:0.7:45:0.28"),
    ("v_harun_s1_3", "stage1", "いいぞ、つづけろ！", 166, 40, "asetrate=22050*0.89,aresample=24000,aecho=0.8:0.7:40:0.25"),
    ("v_sleepy_1", "stage1", "ん？いまよんだ？", 128, 30, "asetrate=22050*0.80,aresample=24000,lowpass=f=2600"),
    ("v_sleepy_2", "stage1", "あとごふんだけ", 125, 28, "asetrate=22050*0.78,aresample=24000,lowpass=f=2400"),
    ("v_sleepy_3", "stage1", "ねむいのだ", 122, 29, "asetrate=22050*0.79,aresample=24000,lowpass=f=2500"),
    ("v_netsusama_s1_1", "stage1", "びねつをけんちしました", 162, 65, "asetrate=22050*1.12,aresample=24000,aecho=0.8:0.75:26:0.30"),
    ("v_netsusama_s1_2", "stage1", "じぇる、じゅうてん", 160, 66, "asetrate=22050*1.14,aresample=24000,aecho=0.8:0.75:28:0.32"),
    ("v_napolitan_1", "stage1", "おおもりです！", 172, 58, "asetrate=22050*1.04,aresample=24000"),
    ("v_napolitan_2", "stage1", "けちゃっぷまし！", 176, 60, "asetrate=22050*1.06,aresample=24000"),
    # --- Stage 2 voices ---
    ("v_harun_s2_1", "stage2", "まよなかのばざーるだ", 164, 37, "asetrate=22050*0.87,aresample=24000,aecho=0.8:0.7:45:0.28"),
    ("v_harun_s2_2", "stage2", "ねっきがすごいぞ！", 170, 41, "asetrate=22050*0.90,aresample=24000,aecho=0.8:0.7:42:0.26"),
    ("v_hokkairo_1", "stage2", "あったかいよ！", 172, 52, "asetrate=22050*0.98,aresample=24000,acompressor"),
    ("v_hokkairo_2", "stage2", "ぽかぽかです！", 170, 54, "asetrate=22050*1.00,aresample=24000,acompressor"),
    ("v_hokkairo_3", "stage2", "もえてきました！", 178, 56, "asetrate=22050*1.02,aresample=24000,acompressor"),
    ("v_scribe_1", "stage2", "きろくしました", 168, 50, "asetrate=22050*1.02,aresample=24000,flanger=delay=4:depth=3"),
    ("v_scribe_2", "stage2", "こんぼけいそくちゅう", 174, 52, "asetrate=22050*1.04,aresample=24000,flanger=delay=4:depth=3"),
    ("v_scribe_3", "stage2", "ちえのでーたこうしん", 172, 50, "asetrate=22050*1.02,aresample=24000,flanger=delay=4:depth=3"),
    ("v_tsubo_1", "stage2", "そこ、ききますか？", 150, 34, "asetrate=22050*0.84,aresample=24000"),
    ("v_tsubo_2", "stage2", "つぼをおします", 152, 36, "asetrate=22050*0.86,aresample=24000"),
    # --- Stage 3 voices ---
    ("v_harun_s3_1", "stage3", "せんやいちやのちょうてんだ！", 172, 38, "asetrate=22050*0.88,aresample=24000,aecho=0.8:0.7:50:0.32"),
    ("v_harun_s3_2", "stage3", "おうごんがかがやく！", 170, 40, "asetrate=22050*0.89,aresample=24000,aecho=0.8:0.7:48:0.30"),
    ("v_netsusama_s3_1", "stage3", "みやこをまるごとれいきゃく", 166, 66, "asetrate=22050*1.14,aresample=24000,aecho=0.8:0.75:32:0.35"),
    ("v_netsusama_s3_2", "stage3", "ひょうてんかこんにちは", 162, 68, "asetrate=22050*1.16,aresample=24000,aecho=0.8:0.75:30:0.34"),
    ("v_fan_1", "stage3", "きょうふうでおとどけします", 174, 58, "asetrate=22050*1.05,aresample=24000,tremolo=f=14:d=0.45"),
    ("v_fan_2", "stage3", "くびふりかいし！", 176, 60, "asetrate=22050*1.07,aresample=24000,tremolo=f=16:d=0.45"),
    ("v_fan_3", "stage3", "すずしいかぜです", 168, 56, "asetrate=22050*1.04,aresample=24000,tremolo=f=12:d=0.40"),
    ("v_carpet_1", "stage3", "おきはい、かんりょうです", 170, 62, "asetrate=22050*1.08,aresample=24000,aecho=0.8:0.65:35:0.25"),
    ("v_carpet_2", "stage3", "そらとぶびんです！", 176, 65, "asetrate=22050*1.10,aresample=24000,aecho=0.8:0.65:35:0.25"),
    ("v_carpet_3", "stage3", "さいはいたつはまかせて", 172, 63, "asetrate=22050*1.09,aresample=24000,aecho=0.8:0.65:35:0.25"),
    # --- Endless & extra celebration voices ---
    ("v_endless_1", "endless", "むげんこーる、かいし！", 174, 42, "asetrate=22050*0.92,aresample=24000,aecho=0.8:0.7:45:0.28"),
    ("v_endless_2", "endless", "まだまだよべるぞ！", 176, 40, "asetrate=22050*0.90,aresample=24000,aecho=0.8:0.7:45:0.28"),
    ("v_endless_3", "endless", "こーるあんどれすぽんす！", 178, 64, "asetrate=22050*1.08,aresample=24000,aecho=0.8:0.7:32:0.28"),
    ("v_endless_4", "endless", "かおすしょうかん！", 180, 60, "asetrate=22050*1.05,aresample=24000,flanger=delay=3:depth=2"),
    ("v_endless_5", "endless", "ひんやりごーるでん！", 172, 66, "asetrate=22050*1.12,aresample=24000,aecho=0.8:0.75:28:0.32"),
    ("v_endless_6", "endless", "よんだ？こんにちは！", 168, 52, "asetrate=22050*0.98,aresample=24000,aecho=0.8:0.7:38:0.30"),
    ("v_endless_7", "endless", "さいこうきろくこうしん！", 175, 48, "asetrate=22050*0.95,aresample=24000,aecho=0.8:0.7:45:0.30"),
    ("v_endless_8", "endless", "またあそぼう！", 162, 54, "asetrate=22050*1.00,aresample=24000,aecho=0.8:0.7:40:0.25"),
]


def _encode_wav_to_opus(wav_path: Path, ogg_path: Path, *, channels: int, bitrate: str, sr: int = 24000, af: str = "") -> bytes:
    cmd = ["ffmpeg", "-y", "-loglevel", "error", "-i", str(wav_path)]
    if af:
        cmd.extend(["-af", af])
    cmd.extend(
        [
            "-c:a",
            "libopus",
            "-b:a",
            bitrate,
            "-ac",
            str(channels),
            "-ar",
            str(sr),
            "-fflags",
            "+bitexact",
            "-flags:a",
            "+bitexact",
            "-map_metadata",
            "-1",
            str(ogg_path),
        ]
    )
    subprocess.run(cmd, check=True, timeout=60)
    return ogg_path.read_bytes()


def _sample_to_i16(sample: float) -> int:
    if not isinstance(sample, (int, float)) or not math.isfinite(sample):
        return 0
    return max(-32767, min(32767, int(sample * 32767.0)))


def _write_pcm_wav(path: Path, samples_l: list[float], samples_r: list[float] | None, sr: int) -> None:
    if sr <= 0:
        raise ValueError(f"Sample rate must be positive, got {sr}")
    if samples_r is not None and len(samples_l) != len(samples_r):
        raise ValueError(
            f"Stereo channel length mismatch: left={len(samples_l)} right={len(samples_r)}"
        )
    with wave.open(str(path), "wb") as wf:
        ch = 2 if samples_r is not None else 1
        wf.setnchannels(ch)
        wf.setsampwidth(2)
        wf.setframerate(sr)
        buf = bytearray()
        if samples_r is None:
            for s in samples_l:
                buf.extend(struct.pack("<h", _sample_to_i16(s)))
        else:
            for sl, sr_val in zip(samples_l, samples_r):
                buf.extend(struct.pack("<hh", _sample_to_i16(sl), _sample_to_i16(sr_val)))
        wf.writeframes(bytes(buf))


def _validate_clip_id(clip_id: str) -> str:
    if not isinstance(clip_id, str) or not _CLIP_ID_RE.fullmatch(clip_id):
        raise ValueError(f"Invalid clip_id: {clip_id!r}")
    return clip_id


def _synth_voice_clip(tmp_dir: Path, clip_id: str, text: str, speed: int, pitch: int, af: str) -> bytes:
    _validate_clip_id(clip_id)
    # Support drop-in replacement from src_assets/voices/<clip_id>.ogg|.wav
    if VOICES_OVERRIDE_DIR.is_symlink():
        raise ValueError(f"Refusing symlinked voice override directory: {VOICES_OVERRIDE_DIR}")
    override_root = VOICES_OVERRIDE_DIR.resolve()
    for ext in (".ogg", ".wav"):
        override = VOICES_OVERRIDE_DIR / f"{clip_id}{ext}"
        if override.is_symlink():
            raise ValueError(f"Refusing symlink voice override: {override}")
        if override.is_file():
            resolved = override.resolve()
            if override_root not in resolved.parents:
                raise ValueError(f"Voice override escapes root directory: {override}")
            if ext == ".ogg":
                return resolved.read_bytes()
            out_ogg = tmp_dir / f"{clip_id}.ogg"
            return _encode_wav_to_opus(resolved, out_ogg, channels=1, bitrate="36k", sr=24000)

    raw_wav = tmp_dir / f"{clip_id}.wav"
    out_ogg = tmp_dir / f"{clip_id}.ogg"
    subprocess.run(
        ["espeak-ng", "-v", "ja", "-s", str(speed), "-p", str(pitch), "-w", str(raw_wav), "--", text],
        check=True,
        timeout=60,
    )
    return _encode_wav_to_opus(raw_wav, out_ogg, channels=1, bitrate="32k", sr=24000, af=af)


def _midi_hz(midi: float) -> float:
    return 440.0 * (2.0 ** ((midi - 69.0) / 12.0))


def _synth_hijaz_bgm(tmp_dir: Path, name: str, bpm: int, bars: int, style: str) -> bytes:
    """Deterministic Python synthesis of seamless-loop Baghdad Hijaz Maqam x Chiptune BGM."""
    _validate_clip_id(name)
    if bpm <= 0 or bars <= 0:
        raise ValueError(f"Invalid BGM parameters: bpm={bpm}, bars={bars}")
    sr = 24000
    beats = bars * 4
    dur = beats * (60.0 / bpm)
    total_samples = int(round(dur * sr))
    step_dur = (60.0 / bpm) / 4.0  # 16th-note grid
    total_steps = bars * 16

    left = [0.0] * total_samples
    right = [0.0] * total_samples

    # D Hijaz Maqam scale: D4(62), Eb4(63), F#4(66), G4(67), A4(69), Bb4(70), C5(72), D5(74)
    hijaz = [62, 63, 66, 67, 69, 70, 72, 74, 75, 78]
    bass_prog = [38, 38, 39, 38, 45, 43, 39, 38]  # D2, D2, Eb2, D2, A2, G2, Eb2, D2

    if style == "palace":
        melody = [0, -1, 2, 3, 4, -1, 3, 2, 1, -1, 0, -1, 4, 3, 2, 1]
    elif style == "bazaar":
        melody = [0, 2, 4, 5, 7, 5, 4, 2, 3, 4, 6, 4, 2, 1, 0, 2]
    elif style == "climax":
        melody = [7, 5, 4, 7, 8, 7, 5, 4, 2, 4, 5, 7, 9, 7, 5, 2]
    else:
        melody = [0, 3, 4, 2, 7, 4, 3, 1, 0, 2, 4, 6, 7, 6, 4, 2]

    # Simple deterministic LCG for crisp darbuka noise burst
    rng = 0x12345678

    def next_noise() -> float:
        nonlocal rng
        rng = (rng * 1664525 + 1013904223) & 0xFFFFFFFF
        return (rng / 2147483648.0) - 1.0

    for step in range(total_steps):
        start_idx = int(round(step * step_dur * sr))
        bar = step // 16
        step_in_bar = step % 16
        cryo_half = (style == "climax") and (bar % 4 >= 2)

        # 1. Darbuka & kick/snare percussion
        if step_in_bar in (0, 6, 10) or (style in ("bazaar", "climax") and step_in_bar == 14):
            # Dumbek low thump
            plen = min(int(0.11 * sr), total_samples - start_idx)
            for i in range(plen):
                t = i / sr
                freq = 128.0 * math.exp(-t * 28.0) + 48.0
                env = math.exp(-t * 26.0) * 0.42
                v = math.sin(2.0 * math.pi * freq * t) * env
                left[start_idx + i] += v
                right[start_idx + i] += v
        if step_in_bar in (4, 12) or (step_in_bar in (2, 7, 15) and style != "palace"):
            # Tek crisp slap
            plen = min(int(0.055 * sr), total_samples - start_idx)
            amp = 0.24 if step_in_bar in (4, 12) else 0.11
            for i in range(plen):
                t = i / sr
                env = math.exp(-t * 65.0) * amp
                v = (next_noise() * 0.7 + math.sin(2.0 * math.pi * 1420.0 * t) * 0.3) * env
                left[start_idx + i] += v * 0.9
                right[start_idx + i] += v * 1.1

        # 2. Warm sub-bass on 8th notes
        if step_in_bar % 2 == 0:
            root = bass_prog[bar % len(bass_prog)]
            bfreq = _midi_hz(root + (12 if step_in_bar % 4 == 2 else 0))
            blen = min(int(step_dur * 1.8 * sr), total_samples - start_idx)
            for i in range(blen):
                t = i / sr
                env = math.exp(-t * 8.0) * 0.25
                phase = 2.0 * math.pi * bfreq * t
                v = (math.sin(phase) * 0.75 + math.sin(phase * 2.0) * 0.25) * env
                left[start_idx + i] += v
                right[start_idx + i] += v

        # 3. Hijaz Oud pluck / Cryo crystalline bell melody
        deg = melody[step_in_bar]
        if deg >= 0:
            transpose = 2 if (bar % 4 == 3) else 0
            note = hijaz[(deg + transpose) % len(hijaz)] + (12 if cryo_half else 0)
            freq = _midi_hz(note)
            mlen = min(int(step_dur * (2.6 if cryo_half else 2.2) * sr), total_samples - start_idx)
            pan = 0.35 if (step % 2 == 0) else 0.65
            for i in range(mlen):
                t = i / sr
                if cryo_half:
                    # Shimmering cooling crystal bell
                    env = math.exp(-t * 9.5) * 0.20
                    v = (
                        math.sin(2.0 * math.pi * freq * t) * 0.65
                        + math.sin(2.0 * math.pi * freq * 2.756 * t) * 0.25 * math.exp(-t * 14.0)
                        + math.sin(2.0 * math.pi * freq * 4.0 * t) * 0.10
                    ) * env
                else:
                    # Bright oud-chiptune harmonic pluck
                    env = math.exp(-t * 11.0) * 0.22
                    p1 = 2.0 * math.pi * freq * t
                    v = (
                        math.sin(p1) * 0.55
                        + math.sin(p1 * 2.0) * 0.28 * math.exp(-t * 6.0)
                        + math.sin(p1 * 3.0) * 0.17 * math.exp(-t * 12.0)
                    ) * env
                left[start_idx + i] += v * (1.0 - pan * 0.4)
                right[start_idx + i] += v * (0.6 + pan * 0.4)

    # Gentle soft limiter & seamless loop-edge 3ms fade
    fade = int(0.003 * sr)
    for i in range(total_samples):
        g = 1.0
        if i < fade:
            g = i / fade
        elif i >= total_samples - fade:
            g = (total_samples - 1 - i) / fade
        left[i] = math.tanh(left[i] * 1.15) * 0.88 * g
        right[i] = math.tanh(right[i] * 1.15) * 0.88 * g

    wav_p = tmp_dir / f"{name}.wav"
    ogg_p = tmp_dir / f"{name}.ogg"
    _write_pcm_wav(wav_p, left, right, sr)
    return _encode_wav_to_opus(wav_p, ogg_p, channels=2, bitrate="56k", sr=24000)


def _synth_sfx_clip(tmp_dir: Path, sfx_id: str) -> bytes:
    """Deterministic Python synthesis of 24 crisp rhythm & voxel SFX."""
    _validate_clip_id(sfx_id)
    sr = 24000
    rng = zlib.crc32(sfx_id.encode("ascii")) & 0xFFFFFFFF

    def noise() -> float:
        nonlocal rng
        rng = (rng * 1664525 + 1013904223) & 0xFFFFFFFF
        return (rng / 2147483648.0) - 1.0

    def render(dur: float, fn) -> list[float]:
        n = int(dur * sr)
        return [math.tanh(fn(i / sr, dur)) * 0.9 for i in range(n)]

    if sfx_id.startswith("sfx_pad_"):
        pad_freqs = (293.66, 369.99, 440.0, 587.33)  # D4, F#4, A4, D5
        suffix = sfx_id[len("sfx_pad_") :]
        if not suffix.isdigit() or not (0 <= int(suffix) < len(pad_freqs)):
            raise ValueError(f"Invalid pad sfx_id: {sfx_id!r}")
        base = pad_freqs[int(suffix)]
        samples = render(0.11, lambda t, d: (math.sin(2 * math.pi * base * t) * 0.7 + math.sin(2 * math.pi * base * 2 * t) * 0.3) * math.exp(-t * 34))
    elif sfx_id == "sfx_perfect":
        samples = render(0.24, lambda t, d: (math.sin(2 * math.pi * 880 * t) + 0.6 * math.sin(2 * math.pi * 1318.5 * t) + 0.4 * math.sin(2 * math.pi * 1760 * t)) * math.exp(-t * 16) * 0.55)
    elif sfx_id == "sfx_good":
        samples = render(0.16, lambda t, d: (math.sin(2 * math.pi * 587.3 * t) + 0.4 * math.sin(2 * math.pi * 880 * t)) * math.exp(-t * 22) * 0.55)
    elif sfx_id == "sfx_miss":
        samples = render(0.22, lambda t, d: (math.sin(2 * math.pi * (165 - 60 * t / d) * t) + 0.35 * noise()) * math.exp(-t * 12) * 0.6)
    elif sfx_id == "sfx_flick_down":
        samples = render(0.18, lambda t, d: math.sin(2 * math.pi * (1200 * math.exp(-t * 9) + 280) * t) * math.exp(-t * 14) * 0.7)
    elif sfx_id == "sfx_flick_up":
        samples = render(0.18, lambda t, d: math.sin(2 * math.pi * (340 + 980 * (t / d)) * t) * math.exp(-t * 14) * 0.7)
    elif sfx_id == "sfx_cryo_freeze":
        samples = render(0.45, lambda t, d: (math.sin(2 * math.pi * 2100 * t) * 0.35 + math.sin(2 * math.pi * 2840 * t) * 0.3 + noise() * 0.35 * math.exp(-t * 14)) * math.exp(-t * 6.5) * 0.8)
    elif sfx_id == "sfx_golden_gong":
        samples = render(0.60, lambda t, d: (math.sin(2 * math.pi * 196 * t) * 0.5 + math.sin(2 * math.pi * 293.7 * t) * 0.35 + math.sin(2 * math.pi * 466 * t) * 0.25) * math.exp(-t * 4.5) * 0.85)
    elif sfx_id == "sfx_shatter":
        samples = render(0.32, lambda t, d: (noise() * 0.75 + math.sin(2 * math.pi * (950 + 400 * math.sin(t * 90)) * t) * 0.35) * math.exp(-t * 14) * 0.8)
    elif sfx_id == "sfx_rebuild":
        samples = render(0.30, lambda t, d: math.sin(2 * math.pi * (240 + 1100 * (t / d) ** 2) * t) * (t / d) * math.exp(-(d - t) * 5) * 0.85)
    elif sfx_id == "sfx_fever":
        def fv(t, d):
            f = [587.3, 740.0, 880.0, 1174.7][min(3, int(t / d * 4))]
            return (math.sin(2 * math.pi * f * t) + 0.4 * math.sin(2 * math.pi * f * 1.5 * t)) * math.exp(-t * 4.5) * 0.65
        samples = render(0.48, fv)
    elif sfx_id == "sfx_overheat_warn":
        samples = render(0.28, lambda t, d: math.sin(2 * math.pi * (620 if int(t * 16) % 2 == 0 else 480) * t) * math.exp(-t * 6) * 0.55)
    elif sfx_id == "sfx_overheat_burst":
        samples = render(0.42, lambda t, d: (noise() * 0.8 + math.sin(2 * math.pi * 92 * t) * 0.5) * math.exp(-t * 7.5) * 0.85)
    elif sfx_id == "sfx_tick":
        samples = render(0.05, lambda t, d: math.sin(2 * math.pi * 1000 * t) * math.exp(-t * 85) * 0.8)
    elif sfx_id == "sfx_ui_tap":
        samples = render(0.07, lambda t, d: math.sin(2 * math.pi * 760 * t) * math.exp(-t * 55) * 0.65)
    elif sfx_id == "sfx_ui_back":
        samples = render(0.08, lambda t, d: math.sin(2 * math.pi * 440 * t) * math.exp(-t * 48) * 0.6)
    elif sfx_id == "sfx_unlock":
        def ul(t, d):
            f = [523.25, 659.25, 783.99, 1046.5][min(3, int(t / d * 4))]
            return math.sin(2 * math.pi * f * t) * math.exp(-t * 5.0) * 0.7
        samples = render(0.44, ul)
    elif sfx_id == "sfx_hybrid":
        samples = render(0.36, lambda t, d: (math.sin(2 * math.pi * (420 + 260 * math.sin(t * 28)) * t) + 0.4 * math.sin(2 * math.pi * 960 * t)) * math.exp(-t * 7.0) * 0.7)
    elif sfx_id == "sfx_tsukkomi_hit":
        samples = render(0.18, lambda t, d: (noise() * 0.65 + math.sin(2 * math.pi * 220 * math.exp(-t * 18) * t) * 0.8) * math.exp(-t * 18) * 0.9)
    elif sfx_id == "sfx_rank_s":
        def rs(t, d):
            f = [587.3, 880.0, 1174.7][min(2, int(t / d * 3))]
            return (math.sin(2 * math.pi * f * t) + 0.35 * math.sin(2 * math.pi * f * 2 * t)) * math.exp(-t * 3.8) * 0.7
        samples = render(0.55, rs)
    else:  # sfx_combo_milestone
        samples = render(0.28, lambda t, d: (math.sin(2 * math.pi * 1046.5 * t) + 0.5 * math.sin(2 * math.pi * 1568 * t)) * math.exp(-t * 12) * 0.6)

    wav_p = tmp_dir / f"{sfx_id}.wav"
    ogg_p = tmp_dir / f"{sfx_id}.ogg"
    _write_pcm_wav(wav_p, samples, None, sr)
    return _encode_wav_to_opus(wav_p, ogg_p, channels=1, bitrate="32k", sr=24000)


SFX_IDS = [
    "sfx_pad_0",
    "sfx_pad_1",
    "sfx_pad_2",
    "sfx_pad_3",
    "sfx_perfect",
    "sfx_good",
    "sfx_miss",
    "sfx_flick_down",
    "sfx_flick_up",
    "sfx_cryo_freeze",
    "sfx_golden_gong",
    "sfx_shatter",
    "sfx_rebuild",
    "sfx_fever",
    "sfx_overheat_warn",
    "sfx_overheat_burst",
    "sfx_tick",
    "sfx_ui_tap",
    "sfx_ui_back",
    "sfx_unlock",
    "sfx_hybrid",
    "sfx_tsukkomi_hit",
    "sfx_rank_s",
    "sfx_combo_milestone",
]


def _pack_audio_bundle_bin(clips: dict[str, bytes]) -> tuple[bytes, dict[str, list[int]]]:
    blob = bytearray()
    index: dict[str, list[int]] = {}
    for cid in sorted(clips.keys()):
        data = clips[cid]
        index[cid] = [len(blob), len(data)]
        blob.extend(data)
    return bytes(blob), index


def build_audio_assets() -> dict[str, bytes]:
    """Builds core + 4 stage-scoped audio ES module packs + core PNG-RGB byte-pack."""
    out: dict[str, bytes] = {}
    packs: dict[str, dict[str, bytes]] = {
        "core": {},
        "stage1": {},
        "stage2": {},
        "stage3": {},
        "endless": {},
    }

    with tempfile.TemporaryDirectory(prefix="harun_audio_") as td:
        tmp_dir = Path(td)
        # 1. 24 SFX into core
        for sfx_id in SFX_IDS:
            packs["core"][sfx_id] = _synth_sfx_clip(tmp_dir, sfx_id)

        # 2. 55 Japanese Voice Clips into their assigned packs
        for clip_id, pack, jp_text, speed, pitch, af in VOICE_SPECS:
            packs[pack][clip_id] = _synth_voice_clip(tmp_dir, clip_id, jp_text, speed, pitch, af)

        # 3. 4 Original Hijaz Maqam x Chiptune looping BGMs
        packs["stage1"]["bgm_stage1"] = _synth_hijaz_bgm(tmp_dir, "bgm_stage1", 112, 8, "palace")
        packs["stage2"]["bgm_stage2"] = _synth_hijaz_bgm(tmp_dir, "bgm_stage2", 132, 8, "bazaar")
        packs["stage3"]["bgm_stage3"] = _synth_hijaz_bgm(tmp_dir, "bgm_stage3", 148, 8, "climax")
        packs["endless"]["bgm_endless"] = _synth_hijaz_bgm(tmp_dir, "bgm_endless", 128, 8, "endless")

    for pack_name, clips in packs.items():
        raw_blob, index = _pack_audio_bundle_bin(clips)
        crc = zlib.crc32(raw_blob) & 0xFFFFFFFF
        b64 = base64.b64encode(raw_blob).decode("ascii")
        has_png = pack_name == "core"
        if has_png:
            png_bytes = encode_png_rgb_bytepack(raw_blob)
            assert decode_png_rgb_bytepack(png_bytes) == raw_blob, "audio_core.png roundtrip mismatch"
            out["audio_core.png"] = png_bytes

        mjs = (
            "// GENERATED BY tools/harun_call_builder.py — DO NOT EDIT MANUALLY.\n"
            f'export const AUDIO_PACK_NAME = "{pack_name}";\n'
            f"export const AUDIO_PACK_CRC32 = {crc};\n"
            f"export const AUDIO_PACK_BYTE_LENGTH = {len(raw_blob)};\n"
            f'export const AUDIO_PACK_PNG = {json.dumps("gen/audio_core.png" if has_png else None)};\n'
            f"export const AUDIO_PACK_INDEX = {json.dumps(index, ensure_ascii=False, separators=(',', ':'))};\n"
            f'export const AUDIO_PACK_B64 = "{b64}";\n'
        ).encode("utf-8")
        out[f"audio_{pack_name}.mjs"] = mjs

    return out


# ---------------------------------------------------------------------------
# 5. CLI Entrypoint & Determinism Verification
# ---------------------------------------------------------------------------
def build_all() -> dict[str, bytes]:
    generated: dict[str, bytes] = {}
    generated.update(build_voxel_assets())
    generated.update(build_font_assets())
    generated.update(build_audio_assets())
    return generated


def _write_bytes_atomic(target: Path, data: bytes) -> None:
    if target.is_symlink():
        raise ValueError(f"Refusing to overwrite symlink: {target}")
    parent = target.parent
    if parent.is_symlink():
        raise ValueError(f"Refusing symlink output directory: {parent}")
    parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=parent, prefix=f".{target.name}.", suffix=".tmp")
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp_path, 0o644)
        os.replace(tmp_path, target)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Deterministic asset builder for harun_call")
    parser.add_argument(
        "--check",
        action="store_true",
        help="Verify committed payload/gen/* files match deterministic build output",
    )
    args = parser.parse_args(argv)

    for tool in ("ffmpeg", "espeak-ng"):
        if shutil.which(tool) is None:
            print(f"[ERROR] Missing required build tool: {tool}", file=sys.stderr)
            return 2

    artifacts = build_all()

    if args.check:
        errors: list[str] = []
        if GEN_DIR.is_symlink():
            errors.append(f"Refusing symlink generated directory: {GEN_DIR}")
            existing: set[str] = set()
        elif GEN_DIR.is_dir():
            existing = set()
            for p in GEN_DIR.iterdir():
                if p.is_symlink():
                    errors.append(f"Refusing symlink in generated directory: {p}")
                elif p.is_file():
                    existing.add(p.name)
                else:
                    errors.append(f"Unexpected non-file entry in generated directory: {p}")
        else:
            existing = set()
        expected = set(artifacts.keys())
        if existing != expected:
            errors.append(f"Unexpected gen files: found={sorted(existing)} expected={sorted(expected)}")
        for name, data in sorted(artifacts.items()):
            path = GEN_DIR / name
            if path.is_symlink() or not path.is_file() or path.read_bytes() != data:
                errors.append(f"Stale or mismatched generated asset: {path}")
        if errors:
            for e in errors:
                print(f"[ERROR] {e}", file=sys.stderr)
            return 1
        total_kb = sum(len(b) for b in artifacts.values()) / 1024.0
        print(f"[OK] harun_call assets verified deterministically ({len(artifacts)} files, {total_kb:.1f} KiB)")
        return 0

    if GEN_DIR.is_symlink():
        print(f"[ERROR] Refusing symlink generated directory: {GEN_DIR}", file=sys.stderr)
        return 1
    GEN_DIR.mkdir(parents=True, exist_ok=True)
    for old in GEN_DIR.iterdir():
        if old.is_symlink():
            print(f"[ERROR] Refusing symlink in generated directory: {old}", file=sys.stderr)
            return 1
        if old.is_file() and old.name not in artifacts:
            old.unlink()
    for name, data in sorted(artifacts.items()):
        _write_bytes_atomic(GEN_DIR / name, data)

    total_kb = sum(len(b) for b in artifacts.values()) / 1024.0
    digest = hashlib.sha256(
        b"".join(artifacts[k] for k in sorted(artifacts.keys()))
    ).hexdigest()[:16]
    print(f"[OK] Generated {len(artifacts)} harun_call assets ({total_kb:.1f} KiB, digest={digest})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
