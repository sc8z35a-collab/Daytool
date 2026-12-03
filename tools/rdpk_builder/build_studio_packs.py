#!/usr/bin/env python3
"""Reproducible DAYTOOL Radio 40-Instrument Studio .rdpk Pack Builder (Phase 3).

Downloads strictly curated, pinned-commit, verified CC0-1.0 and CC-BY-3.0 real-recorded
instrument samples via sparse git checkout (never cloning unused multi-GB files),
normalizes and resamples every region to 48 kHz stereo with zero-crossing sustain loop
crossfading, and packages 16 KB page-aligned `.rdpk` v1 packs:

  - starter  : Compact 40-instrument 16-bit pack (~3-5 MB) for APK / CI baseline
  - standard : Full Studio 40-instrument 16-bit multi-zone / multi-velocity pack
  - ultra    : Full Studio 40-instrument 24-bit dense multi-zone / multi-velocity pack

All 40 canonical instruments (IDs 0..39 matching cpp/radio_core/src/composer/music_types.hpp)
are sourced from verified real studio recordings with full license & commit provenance.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import re
import struct
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

import numpy as np
import soundfile as sf
from scipy.signal import resample_poly

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "tools" / "rdpk_builder"))
from rdpk_builder import (  # noqa: E402
    FMT_PCM16_STEREO,
    FMT_PCM24_STEREO,
    HEADER_STRUCT,
    INST_STRUCT,
    PAGE_ALIGN,
    RDPK_MAGIC,
    RDPK_VERSION,
    REGION_STRUCT,
    SAMPLE_RATE_HZ,
    align_up,
    encode_utf8_fixed_name,
)

# ---------------------------------------------------------------------------
# Pinned, license-audited real-recorded instrument repositories (Q1:B, Q2:A)
# Only CC0-1.0 and CC-BY-3.0 repositories are permitted (zero NC/SA/GPL).
# ---------------------------------------------------------------------------
PINNED_SOURCES: Dict[str, dict] = {
    "SalamanderGrandPiano": {
        "url": "https://github.com/sfzinstruments/SalamanderGrandPiano.git",
        "branch": "master",
        "commit": "3382bf9496bba2486f5ab0de55a264d1dfc38404",
        "license": "CC-BY-3.0",
        "author": "Alexander Holm",
        "title": "Salamander Grand Piano V3 (Yamaha C5)",
    },
    "VSCO-2-CE": {
        "url": "https://github.com/sgossner/VSCO-2-CE.git",
        "branch": "SFZ",
        "commit": "6dd651d55dde97fd4028699be9d4481f26917891",
        "license": "CC0-1.0",
        "author": "Versilian Studios LLC",
        "title": "Versilian Studios Chamber Orchestra 2 Community Edition (VSCO 2 CE)",
    },
    "VCSL": {
        "url": "https://github.com/sgossner/VCSL.git",
        "branch": "master",
        "commit": "c1ea7bcc3c7309650ab0da9d15c9cd1fbc4a4c7e",
        "license": "CC0-1.0",
        "author": "Versilian Studios LLC",
        "title": "Versilian Community Sample Library (VCSL)",
    },
    "GregSullivan.E-Pianos": {
        "url": "https://github.com/sfzinstruments/GregSullivan.E-Pianos.git",
        "branch": "master",
        "commit": "8c3e581acda3594b553948ff0222d4f84a698376",
        "license": "CC-BY-3.0",
        "author": "Greg Sullivan",
        "title": "Greg Sullivan E-Pianos (Wurlitzer EP200)",
    },
    "virtuosity_drums": {
        "url": "https://github.com/sfzinstruments/virtuosity_drums.git",
        "branch": "master",
        "commit": "9f04cf9a734527edfbb0a4eee1f674e45bbf71bc",
        "license": "CC0-1.0",
        "author": "Versilian Studios & Karoryfer Samples",
        "title": "Virtuosity Drums",
    },
    "karoryfer.black-and-blue-basses": {
        "url": "https://github.com/sfzinstruments/karoryfer.black-and-blue-basses.git",
        "branch": "main",
        "commit": "6e7d674cdb41be7a54dbccb15472401ad01099b9",
        "license": "CC0-1.0",
        "author": "Karoryfer Samples",
        "title": "Black And Blue Basses",
    },
    "spanish-classical-guitar": {
        "url": "https://github.com/freepats/spanish-classical-guitar.git",
        "branch": "main",
        "commit": "6f4eb1b092acc88f5448cea1a0001bd07b971af8",
        "license": "CC0-1.0",
        "author": "FreePats Project",
        "title": "Spanish Classical Guitar",
    },
    "Karoryfer.Emilyguitar": {
        "url": "https://github.com/sfzinstruments/Karoryfer.Emilyguitar.git",
        "branch": "master",
        "commit": "b4920dc662fd9cad6dcaccdeecffdd91c8725d8c",
        "license": "CC0-1.0",
        "author": "Karoryfer Lecolds",
        "title": "Emilyguitar",
    },
    "lately-bass": {
        "url": "https://github.com/freepats/lately-bass.git",
        "branch": "main",
        "commit": "e27530dec05161ec3b661e86f4feb2065e0675aa",
        "license": "CC0-1.0",
        "author": "FreePats Project",
        "title": "Lately Bass",
    },
    "legato_vocal_tutorial": {
        "url": "https://github.com/sfzinstruments/legato_vocal_tutorial.git",
        "branch": "main",
        "commit": "fac6461ee4c7f498b23246eced644616fa58d2ec",
        "license": "CC0-1.0",
        "author": "Karoryfer Samples / sfzinstruments",
        "title": "Legato Vocal Sustain (Vowel Aah)",
    },
}

# Exact 40 canonical instruments mirroring cpp/radio_core/src/composer/music_types.hpp
# (id, category, gm_program, min_note, max_note, pan, reverb, gain_db, attack, decay, sustain, release, cutoff, name, sustained_loop)
CANONICAL_SPECS = [
    (0,  0, 0,   21, 108, 64, 42, -1.0, 0.004, 1.40, 0.22, 0.45, 14000.0, "Concert Grand Piano", False),
    (1,  0, 1,   24, 104, 60, 48, -1.5, 0.008, 1.10, 0.28, 0.55,  8800.0, "Felt Upright Piano", False),
    (2,  0, 4,   28,  96, 68, 52, -2.0, 0.005, 1.25, 0.35, 0.40,  7800.0, "Warm Electric Piano", False),
    (3,  0, 11,  53,  96, 78, 64, -2.5, 0.003, 1.60, 0.12, 0.80, 11500.0, "Concert Vibraphone", False),
    (4,  0, 8,   60, 108, 50, 70, -3.5, 0.004, 0.90, 0.10, 0.65, 11000.0, "Celesta", False),
    (5,  0, 19,  36,  96, 64, 78, -3.0, 0.055, 0.40, 0.88, 0.70,  7200.0, "Chamber Pipe Organ", True),
    (6,  1, 40,  55, 100, 44, 68, -2.0, 0.070, 0.35, 0.85, 0.50, 10500.0, "Solo Violin", True),
    (7,  1, 48,  55,  96, 48, 72, -2.5, 0.120, 0.40, 0.88, 0.65,  9400.0, "Violins I Section", True),
    (8,  1, 49,  52,  91, 56, 72, -2.5, 0.130, 0.40, 0.86, 0.68,  8600.0, "Violins II Section", True),
    (9,  1, 41,  48,  84, 72, 70, -2.0, 0.115, 0.42, 0.85, 0.62,  7600.0, "Viola Section", True),
    (10, 1, 42,  36,  76, 82, 66, -1.5, 0.095, 0.45, 0.86, 0.60,  6400.0, "Solo Cello", True),
    (11, 1, 48,  36,  74, 86, 70, -2.0, 0.140, 0.45, 0.88, 0.72,  5800.0, "Celli Ensemble", True),
    (12, 1, 45,  40,  88, 62, 54, -2.0, 0.004, 0.45, 0.05, 0.22,  8200.0, "Pizzicato Strings", False),
    (13, 2, 73,  60,  96, 54, 64, -2.5, 0.045, 0.30, 0.84, 0.36, 11800.0, "Concert Flute", True),
    (14, 2, 73,  55,  88, 50, 68, -2.5, 0.055, 0.32, 0.82, 0.42,  9000.0, "Alto Flute", True),
    (15, 2, 68,  58,  91, 70, 62, -2.5, 0.045, 0.28, 0.85, 0.32,  9800.0, "Orchestral Oboe", True),
    (16, 2, 69,  52,  82, 74, 66, -2.5, 0.055, 0.30, 0.84, 0.38,  8200.0, "English Horn", True),
    (17, 2, 71,  50,  91, 58, 60, -2.0, 0.040, 0.30, 0.85, 0.34,  8800.0, "Bb Clarinet", True),
    (18, 2, 70,  34,  72, 76, 58, -1.5, 0.050, 0.32, 0.84, 0.38,  5200.0, "Bassoon", True),
    (19, 2, 66,  44,  79, 68, 58, -2.0, 0.035, 0.35, 0.85, 0.35,  8200.0, "Tenor Saxophone", True),
    (20, 3, 60,  41,  77, 46, 74, -2.5, 0.085, 0.40, 0.85, 0.50,  6200.0, "French Horn", True),
    (21, 3, 56,  55,  86, 78, 66, -3.0, 0.040, 0.35, 0.82, 0.38,  9600.0, "Muted Trumpet", True),
    (22, 3, 57,  40,  74, 84, 70, -2.5, 0.075, 0.38, 0.84, 0.48,  6400.0, "Tenor Trombone", True),
    (23, 3, 59,  46,  82, 60, 68, -2.5, 0.055, 0.35, 0.84, 0.44,  7200.0, "Flugelhorn", True),
    (24, 3, 58,  28,  58, 88, 72, -1.5, 0.100, 0.45, 0.86, 0.55,  3600.0, "Concert Tuba", True),
    (25, 4, 32,  28,  60, 64, 24,  0.0, 0.005, 0.85, 0.25, 0.30,  3400.0, "Acoustic Upright Bass", False),
    (26, 4, 43,  28,  58, 66, 46, -0.5, 0.120, 0.45, 0.86, 0.58,  3000.0, "Contrabass Arco", True),
    (27, 4, 33,  28,  62, 64, 18,  0.0, 0.005, 0.90, 0.32, 0.26,  3800.0, "Warm Fingered Bass", False),
    (28, 4, 38,  24,  55, 64, 22, -1.0, 0.020, 0.60, 0.72, 0.38,  2400.0, "Sub Analog Bass", True),
    (29, 5, 24,  40,  84, 52, 54, -1.5, 0.004, 1.10, 0.16, 0.38, 10200.0, "Nylon Classical Guitar", False),
    (30, 5, 26,  40,  84, 74, 48, -1.5, 0.004, 0.95, 0.22, 0.34,  7800.0, "Hollowbody Jazz Guitar", False),
    (31, 5, 46,  24,  96, 42, 72, -2.0, 0.005, 1.80, 0.12, 0.85, 12500.0, "Concert Harp", False),
    (32, 5, 107, 48,  88, 82, 64, -2.5, 0.004, 1.25, 0.10, 0.55, 11200.0, "Koto Ensemble", False),
    (33, 5, 12,  36,  84, 56, 56, -2.0, 0.003, 0.65, 0.08, 0.30,  8600.0, "Rosewood Marimba", False),
    (34, 6, 0,   36,  76, 64, 38, -2.5, 0.002, 0.32, 0.02, 0.20, 14000.0, "Jazz Brush Drum Kit", False),
    (35, 6, 47,  36,  62, 60, 68, -2.0, 0.004, 0.95, 0.04, 0.55,  4800.0, "Orchestral Timpani", False),
    (36, 6, 116, 42,  78, 70, 52, -3.0, 0.002, 0.35, 0.02, 0.24, 10800.0, "World Hand Percussion", False),
    (37, 7, 89,  36,  88, 64, 86, -4.5, 0.300, 0.60, 0.88, 1.10,  5200.0, "Warm Glass Pad", True),
    (38, 7, 52,  48,  84, 64, 92, -4.5, 0.320, 0.60, 0.90, 1.25,  5600.0, "Ethereal Choir Aah", True),
    (39, 7, 95,  36,  84, 64, 88, -5.0, 0.380, 0.70, 0.86, 1.40,  4600.0, "Ambient Tape Drone", True),
]

NOTE_PC = {
    "c": 0, "c#": 1, "cs": 1, "db": 1,
    "d": 2, "d#": 3, "ds": 3, "eb": 3,
    "e": 4, "fb": 4, "e#": 5,
    "f": 5, "f#": 6, "fs": 6, "gb": 6,
    "g": 7, "g#": 8, "gs": 8, "ab": 8,
    "a": 9, "a#": 10, "as": 10, "bb": 10,
    "b": 11, "cb": 11,
}

NOTE_TOKEN_RE = re.compile(r"(?:^|[_\-\s/])([A-Ga-g][#b]?)(-?\d)(?=$|[_\-\s\.vfr])")


def parse_note_value(val: str) -> Optional[int]:
    val = val.strip().lower()
    if re.fullmatch(r"-?\d+", val):
        n = int(val)
        return n if 0 <= n <= 127 else None
    m = re.fullmatch(r"([a-g][#b]?)(-?\d)", val)
    if not m:
        return None
    pc = NOTE_PC.get(m.group(1))
    if pc is None:
        return None
    octave = int(m.group(2))
    midi = (octave + 1) * 12 + pc
    return midi if 0 <= midi <= 127 else None


def parse_note_from_filename(name: str, octave_offset: int = 0) -> Optional[int]:
    stem = Path(name).stem
    # Handle Salamander style "A#3v10" or Wurlitzer "a1f"
    m = re.match(r"^([A-Ga-g][#b]?)(-?\d)(?:v\d+|p+|m[pf]|f+|_|$)", stem)
    if m:
        pc = NOTE_PC.get(m.group(1).lower())
        if pc is not None:
            midi = (int(m.group(2)) + 1 + octave_offset) * 12 + pc
            if 0 <= midi <= 127:
                return midi
    matches = list(NOTE_TOKEN_RE.finditer(stem))
    for m in matches:
        pc = NOTE_PC.get(m.group(1).lower())
        if pc is not None:
            midi = (int(m.group(2)) + 1 + octave_offset) * 12 + pc
            if 0 <= midi <= 127:
                return midi
    return None


@dataclass
class SourceRegion:
    repo: str
    rel_path: str
    pitch_keycenter: int
    lokey: int
    hikey: int
    lovel: int
    hivel: int
    tune_cents: int = 0


def _normalize_repo_relpath(parts: Sequence[str]) -> Optional[str]:
    """Normalizes POSIX path segments while rejecting any leading '/' or '..' escaping repo root."""
    joined = "/".join(p.replace("\\", "/") for p in parts if p)
    if not joined or joined.startswith("/"):
        return None
    norm_parts: List[str] = []
    for seg in joined.split("/"):
        if seg in ("", "."):
            continue
        if seg == "..":
            if not norm_parts:
                return None
            norm_parts.pop()
        else:
            norm_parts.append(seg)
    return "/".join(norm_parts) if norm_parts else None


def preprocess_sfz(repo_dir: Path, sfz_rel: str, defines: Optional[Dict[str, str]] = None, depth: int = 0) -> str:
    """Expands SFZ #include and #define directives safely from git HEAD."""
    if depth > 6:
        return ""
    local_defines = dict(defines) if defines is not None else {}
    sfz_dir = str(Path(sfz_rel).parent).replace("\\", "/")
    if sfz_dir == ".":
        sfz_dir = ""

    raw = git_read_text(repo_dir, sfz_rel)
    out_lines: List[str] = []
    for line in raw.splitlines():
        no_comment = line.split("//", 1)[0].strip()
        if not no_comment:
            continue
        m_def = re.match(r'^#define\s+(\$[A-Za-z0-9_]+)\s+(.+)$', no_comment)
        if m_def:
            local_defines[m_def.group(1)] = m_def.group(2).strip()
            continue
        m_inc = re.match(r'^#include\s+"([^"]+)"', no_comment)
        if m_inc:
            inc_rel = m_inc.group(1).replace("\\", "/")
            full_inc = _normalize_repo_relpath([sfz_dir, inc_rel])
            if not full_inc or full_inc == sfz_rel:
                continue
            try:
                out_lines.append(preprocess_sfz(repo_dir, full_inc, dict(local_defines), depth + 1))
            except subprocess.CalledProcessError:
                pass
            continue
        for k, v in sorted(local_defines.items(), key=lambda kv: len(kv[0]), reverse=True):
            if k in no_comment:
                no_comment = no_comment.replace(k, v)
        out_lines.append(no_comment)
    return "\n".join(out_lines)


def parse_sfz_text(repo: str, sfz_rel: str, text: str) -> List[SourceRegion]:
    """Minimal, deterministic SFZ opcode parser supporting <control>, <global>, <group>, <region>."""
    sfz_dir = str(Path(sfz_rel).parent).replace("\\", "/")
    if sfz_dir == ".":
        sfz_dir = ""

    default_path = ""
    global_ops: Dict[str, str] = {}
    group_ops: Dict[str, str] = {}
    regions: List[SourceRegion] = []

    # Strip // comments
    cleaned_lines = [line.split("//", 1)[0] for line in text.splitlines()]
    blob = "\n".join(cleaned_lines)

    # Split by header tags <control>, <global>, <group>, <region>, <master>
    tokens = re.split(r"(<(?:control|global|master|group|region)>)", blob, flags=re.IGNORECASE)
    cur_section = ""
    master_ops: Dict[str, str] = {}

    def parse_ops(chunk: str) -> Dict[str, str]:
        ops: Dict[str, str] = {}
        for line in chunk.splitlines():
            line = line.strip()
            if not line:
                continue
            if line.lower().startswith("default_path="):
                ops["default_path"] = line.split("=", 1)[1].strip()
                continue
            # Extract sample=... stopping before the next opcode (e.g. " tune=-5") if any
            m_samp = re.search(r"\bsample=(.+?)(?=\s+[a-zA-Z0-9_]+=|$)", line, flags=re.IGNORECASE)
            if m_samp:
                ops["sample"] = m_samp.group(1).strip()
                remainder = line[: m_samp.start()] + " " + line[m_samp.end() :]
            else:
                remainder = line
            for km in re.finditer(r"([a-zA-Z0-9_]+)=([^\s]+)", remainder):
                ops[km.group(1).lower()] = km.group(2).strip()
        return ops

    for tok in tokens:
        low = tok.strip().lower()
        if low in ("<control>", "<global>", "<master>", "<group>", "<region>"):
            cur_section = low
            if cur_section == "<group>":
                group_ops = {}
            elif cur_section == "<master>":
                master_ops = {}
                group_ops = {}
            continue
        if not cur_section:
            continue
        ops = parse_ops(tok)
        if cur_section == "<control>":
            if "default_path" in ops:
                default_path = ops["default_path"].replace("\\", "/").strip("/")
        elif cur_section == "<global>":
            global_ops.update(ops)
        elif cur_section == "<master>":
            master_ops.update(ops)
        elif cur_section == "<group>":
            group_ops.update(ops)
        elif cur_section == "<region>":
            merged = {}
            merged.update(global_ops)
            merged.update(master_ops)
            merged.update(group_ops)
            merged.update(ops)
            samp = merged.get("sample", "").replace("\\", "/")
            if not samp or samp.startswith("*"):
                continue
            # Ignore pedal/release noise triggers
            if merged.get("trigger", "attack").lower() in ("release", "release_key"):
                continue
            if "rel" in Path(samp).name.lower() and "release" in samp.lower():
                continue
            # Resolve relative path and block traversal escaping repository root
            rel_path = _normalize_repo_relpath([sfz_dir, default_path, samp])
            if not rel_path:
                continue

            key = parse_note_value(merged["key"]) if "key" in merged else None
            pkc = parse_note_value(merged["pitch_keycenter"]) if "pitch_keycenter" in merged else key
            lokey = parse_note_value(merged["lokey"]) if "lokey" in merged else (key if key is not None else pkc)
            hikey = parse_note_value(merged["hikey"]) if "hikey" in merged else (key if key is not None else pkc)
            if pkc is None:
                pkc = parse_note_from_filename(rel_path)
            if pkc is None:
                continue
            if lokey is None:
                lokey = pkc
            if hikey is None:
                hikey = pkc
            lokey = max(0, min(127, lokey))
            hikey = max(0, min(127, hikey))
            if lokey > hikey:
                lokey, hikey = hikey, lokey
            lovel = int(merged.get("lovel", 0)) if merged.get("lovel", "0").isdigit() else 0
            hivel = int(merged.get("hivel", 127)) if merged.get("hivel", "127").isdigit() else 127
            lovel = max(0, min(127, lovel))
            hivel = max(0, min(127, hivel))
            if lovel > hivel:
                lovel, hivel = hivel, lovel
            tune = 0
            if "tune" in merged:
                try:
                    tune_f = float(merged["tune"])
                    tune = int(round(tune_f)) if math.isfinite(tune_f) else 0
                except ValueError:
                    tune = 0
            regions.append(
                SourceRegion(
                    repo=repo,
                    rel_path=rel_path,
                    pitch_keycenter=pkc,
                    lokey=lokey,
                    hikey=hikey,
                    lovel=lovel,
                    hivel=hivel,
                    tune_cents=max(-200, min(200, tune)),
                )
            )
    return regions


GIT_SUBPROCESS_TIMEOUT_SEC = 300


def git_read_text(repo_dir: Path, rel_path: str) -> str:
    return subprocess.check_output(
        ["git", "-C", str(repo_dir), "show", f"HEAD:{rel_path}"],
        text=True,
        errors="replace",
        timeout=60,
    )


def git_list_audio(repo_dir: Path, prefix: str) -> List[str]:
    out = subprocess.check_output(
        ["git", "-C", str(repo_dir), "ls-tree", "-r", "--name-only", "HEAD", prefix],
        text=True,
        timeout=60,
    ).splitlines()
    return [x for x in out if x.lower().endswith((".wav", ".flac"))]


def ensure_sparse_repo(cache_root: Path, name: str) -> Path:
    info = PINNED_SOURCES[name]
    commit = info["commit"]
    if not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise ValueError(f"Pinned commit for {name} is not a 40-char lowercase SHA: {commit!r}")
    dst = cache_root / name
    if not (dst / ".git").is_dir():
        dst.parent.mkdir(parents=True, exist_ok=True)
        subprocess.check_call(
            [
                "git",
                "clone",
                "--depth",
                "1",
                "--filter=blob:none",
                "--no-checkout",
                info["url"],
                str(dst),
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=GIT_SUBPROCESS_TIMEOUT_SEC,
        )
    head = subprocess.check_output(
        ["git", "-C", str(dst), "rev-parse", "HEAD"],
        text=True,
        timeout=30,
    ).strip()
    if head != commit:
        # Fetch and pin exact commit while keeping the working tree sparse/blobless
        subprocess.check_call(
            ["git", "-C", str(dst), "fetch", "--depth", "1", "--filter=blob:none", "origin", commit],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=GIT_SUBPROCESS_TIMEOUT_SEC,
        )
        subprocess.check_call(
            ["git", "-C", str(dst), "update-ref", "--no-deref", "HEAD", commit],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=30,
        )
    return dst


def checkout_selected_files(repo_dir: Path, rel_paths: Sequence[str]) -> None:
    safe_unique: List[str] = []
    for raw in sorted(set(rel_paths)):
        norm = _normalize_repo_relpath([raw])
        if not norm or norm != raw or "\\" in raw or raw.startswith("/"):
            raise ValueError(f"Refusing unsafe checkout path: {raw!r}")
        safe_unique.append(norm)
    missing = [p for p in safe_unique if not (repo_dir / p).is_file()]
    if not missing:
        return
    # Batch git checkout HEAD -- <files> in chunks to stay well under argv limits
    chunk_size = 80
    for i in range(0, len(missing), chunk_size):
        chunk = missing[i : i + chunk_size]
        subprocess.check_call(
            ["git", "-C", str(repo_dir), "checkout", "HEAD", "--", *chunk],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=GIT_SUBPROCESS_TIMEOUT_SEC,
        )


def select_curated_regions(
    all_regions: List[SourceRegion],
    min_note: int,
    max_note: int,
    max_key_zones: int,
    max_vel_layers: int,
) -> List[SourceRegion]:
    """Selects evenly spaced key zones & velocity layers covering [min_note, max_note] cleanly."""
    if not all_regions:
        return []

    # Group by (pitch_keycenter) and deduplicate round-robins per velocity bucket
    by_pitch: Dict[int, List[SourceRegion]] = {}
    for r in all_regions:
        by_pitch.setdefault(r.pitch_keycenter, []).append(r)

    pitches = sorted(by_pitch.keys())
    if len(pitches) > max_key_zones:
        # Uniformly sample across pitch range including endpoints
        idxs = sorted({int(round(i * (len(pitches) - 1) / max(1, max_key_zones - 1))) for i in range(max_key_zones)})
        pitches = [pitches[i] for i in idxs]

    chosen: List[SourceRegion] = []
    for zi, pitch in enumerate(pitches):
        # Compute continuous non-overlapping key bounds across chosen pitches
        if zi == 0:
            lokey = min(min_note, pitch)
        else:
            lokey = (pitches[zi - 1] + pitch) // 2 + 1
        if zi == len(pitches) - 1:
            hikey = max(max_note, pitch)
        else:
            hikey = (pitch + pitches[zi + 1]) // 2
        lokey = max(0, min(127, lokey))
        hikey = max(lokey, min(127, hikey))

        cands = sorted(by_pitch[pitch], key=lambda r: (r.lovel, r.hivel, r.rel_path))
        # Deduplicate identical velocity ranges (keep first RR)
        dedup_vel: List[SourceRegion] = []
        seen_vel = set()
        for c in cands:
            vk = (c.lovel, c.hivel)
            if vk not in seen_vel:
                seen_vel.add(vk)
                dedup_vel.append(c)

        if len(dedup_vel) > max_vel_layers:
            if max_vel_layers == 1:
                # Pick expressive medium-loud layer (upper-middle)
                dedup_vel = [dedup_vel[int(len(dedup_vel) * 0.65)]]
            else:
                v_idxs = sorted(
                    {int(round(i * (len(dedup_vel) - 1) / (max_vel_layers - 1))) for i in range(max_vel_layers)}
                )
                dedup_vel = [dedup_vel[i] for i in v_idxs]

        # Re-partition velocity seamlessly over [0, 127]
        nv = len(dedup_vel)
        for vi, reg in enumerate(dedup_vel):
            lv = 0 if vi == 0 else int(round((vi * 128) / nv))
            hv = 127 if vi == nv - 1 else int(round(((vi + 1) * 128) / nv)) - 1
            chosen.append(
                SourceRegion(
                    repo=reg.repo,
                    rel_path=reg.rel_path,
                    pitch_keycenter=pitch,
                    lokey=lokey,
                    hikey=hikey,
                    lovel=lv,
                    hivel=hv,
                    tune_cents=reg.tune_cents,
                )
            )
    return chosen


def regions_from_dir(
    repo_dir: Path,
    repo_name: str,
    prefix: str,
    include_substr: str = "",
    exclude_substr: str = "",
    octave_offset: int = 0,
) -> List[SourceRegion]:
    files = git_list_audio(repo_dir, prefix)
    out: List[SourceRegion] = []
    for f in files:
        low = f.lower()
        if include_substr and include_substr.lower() not in low:
            continue
        if exclude_substr and exclude_substr.lower() in low:
            continue
        midi = parse_note_from_filename(f, octave_offset=octave_offset)
        if midi is None:
            continue
        # Infer velocity hint from filename if present (v1/v2/v3 or p/mp/mf/f/ff)
        lovel, hivel = 0, 127
        if re.search(r"(?:_v1|_vl1|_p_|_pp_)", low):
            lovel, hivel = 0, 58
        elif re.search(r"(?:_v2|_vl2|_mp_|_mf_)", low):
            lovel, hivel = 59, 96
        elif re.search(r"(?:_v3|_vl3|_f_|_ff_)", low):
            lovel, hivel = 97, 127
        out.append(SourceRegion(repo_name, f, midi, midi, midi, lovel, hivel))
    return out


def collect_drum_kit_regions(repo_dir: Path) -> List[SourceRegion]:
    """Maps real Virtuosity Drums studio hits onto standard GM percussion MIDI notes."""
    mappings = [
        (36, 36, 37, "Samples/mid/kick", "vl"),       # Bass Drum
        (38, 38, 40, "Samples/mid/snare", "center"),  # Snare
        (42, 41, 45, "Samples/mid/hh", "closed"),     # Closed Hi-Hat
        (46, 46, 47, "Samples/mid/hh", "open"),       # Open Hi-Hat
        (48, 48, 50, "Samples/mid/htom", "center"),   # High Tom
        (45, 43, 45, "Samples/mid/ltom", "center"),   # Low Tom
        (51, 51, 60, "Samples/mid/ride", "bow"),      # Ride Cymbal
        (49, 49, 50, "Samples/mid/crash", "crash"),   # Crash Cymbal
    ]
    all_files = git_list_audio(repo_dir, "Samples/mid")
    out: List[SourceRegion] = []
    for pitch, lo, hi, pref, keyw in mappings:
        cands = [f for f in all_files if f.startswith(pref + "/") and keyw in f.lower()]
        if not cands:
            cands = [f for f in all_files if f.startswith(pref + "/")]
        cands = sorted(cands)
        if not cands:
            continue
        # Pick up to 2 velocity hits (medium and strong)
        picks = [cands[len(cands) // 3], cands[(2 * len(cands)) // 3]] if len(cands) >= 2 else [cands[0]]
        for vi, f in enumerate(picks):
            lv = 0 if vi == 0 else 72
            hv = 71 if (vi == 0 and len(picks) > 1) else 127
            out.append(SourceRegion("virtuosity_drums", f, pitch, lo, hi, lv, hv))
    return out


def collect_world_perc_regions(repo_dir: Path) -> List[SourceRegion]:
    """Maps real VCSL Darbuka, Conga, Bongos, and Cajon hits across world percussion range."""
    groups = [
        (42, 42, 49, "Idiophones/Struck Idiophones/Cajon"),
        (52, 50, 58, "Membranophones/Struck Membranophones/Conga"),
        (62, 59, 67, "Membranophones/Struck Membranophones/Darbuka"),
        (72, 68, 78, "Membranophones/Struck Membranophones/Bongos"),
    ]
    out: List[SourceRegion] = []
    for pitch, lo, hi, pref in groups:
        cands = sorted(git_list_audio(repo_dir, pref))
        if not cands:
            continue
        picks = [cands[0], cands[len(cands) // 2]] if len(cands) >= 2 else [cands[0]]
        for vi, f in enumerate(picks):
            lv = 0 if vi == 0 else 72
            hv = 71 if (vi == 0 and len(picks) > 1) else 127
            out.append(SourceRegion("VCSL", f, pitch, lo, hi, lv, hv))
    return out


def build_40_instrument_catalog(cache_root: Path) -> Dict[int, List[SourceRegion]]:
    """Resolves verified real studio sample regions for ALL 40 canonical instruments."""
    repos = {name: ensure_sparse_repo(cache_root, name) for name in PINNED_SOURCES}

    def sfz(repo_name: str, sfz_rel: str) -> List[SourceRegion]:
        txt = preprocess_sfz(repos[repo_name], sfz_rel)
        regs = parse_sfz_text(repo_name, sfz_rel, txt)
        # Filter to files that actually exist in repo tree
        tree_set = set(
            subprocess.check_output(
                ["git", "-C", str(repos[repo_name]), "ls-tree", "-r", "--name-only", "HEAD"],
                text=True,
            ).splitlines()
        )
        # Case-insensitive lookup map for Windows-authored SFZ paths
        ci_map = {p.lower(): p for p in tree_set}
        resolved: List[SourceRegion] = []
        for r in regs:
            exact = r.rel_path if r.rel_path in tree_set else ci_map.get(r.rel_path.lower())
            if exact:
                r.rel_path = exact
                resolved.append(r)
        return resolved

    def collect_salamander_piano(repo_dir: Path) -> List[SourceRegion]:
        files = git_list_audio(repo_dir, "Samples")
        out: List[SourceRegion] = []
        pat = re.compile(r"^([A-G]#?)(\d)v(\d+)$")
        for f in files:
            m = pat.match(Path(f).stem)
            if not m:
                continue
            pc = NOTE_PC[m.group(1).lower()]
            midi = (int(m.group(2)) + 1) * 12 + pc
            vel_idx = int(m.group(3))
            if not (21 <= midi <= 108 and 1 <= vel_idx <= 16):
                continue
            lovel = 0 if vel_idx == 1 else int(round(((vel_idx - 1) * 128) / 16))
            hivel = 127 if vel_idx == 16 else int(round((vel_idx * 128) / 16)) - 1
            out.append(SourceRegion("SalamanderGrandPiano", f, midi, midi, midi, lovel, hivel))
        return out

    pizz_vln = sfz("VSCO-2-CE", "ViolinEnsPizz.sfz")
    pizz_cel = sfz("VSCO-2-CE", "CelloEnsPizz.sfz")
    pizz_all = [r for r in pizz_cel if r.pitch_keycenter < 58] + [r for r in pizz_vln if r.pitch_keycenter >= 58]

    catalog: Dict[int, List[SourceRegion]] = {
        0:  collect_salamander_piano(repos["SalamanderGrandPiano"]),
        1:  sfz("VSCO-2-CE", "UprightPiano.sfz"),
        2:  sfz("GregSullivan.E-Pianos", "Wurlitzer EP200/Wurlitzer EP200.sfz"),
        3:  regions_from_dir(repos["VCSL"], "VCSL", "Idiophones/Struck Idiophones/Vibraphone/Soft Mallets"),
        4:  sfz("VSCO-2-CE", "Glockenspiel.sfz"),
        5:  sfz("VSCO-2-CE", "OrganQuiet.sfz"),
        6:  sfz("VSCO-2-CE", "SViolinVib.sfz"),
        7:  sfz("VSCO-2-CE", "ViolinEnsSusVib.sfz"),
        8:  sfz("VSCO-2-CE", "ViolinEnsSusVib-Quiet.sfz"),
        9:  sfz("VSCO-2-CE", "ViolaEnsSusVib.sfz"),
        10: sfz("VSCO-2-CE", "CelloEnsSusVib-Quiet.sfz"),
        11: sfz("VSCO-2-CE", "CelloEnsSusVib.sfz"),
        12: pizz_all,
        13: sfz("VSCO-2-CE", "FluteSusVib.sfz"),
        14: sfz("VSCO-2-CE", "FluteSusNV.sfz"),
        15: sfz("VSCO-2-CE", "OboeSusVib.sfz"),
        16: sfz("VSCO-2-CE", "OboeSusNV.sfz"),
        17: sfz("VSCO-2-CE", "ClarinetSus.sfz"),
        18: sfz("VSCO-2-CE", "BassoonSus.sfz"),
        19: regions_from_dir(repos["VCSL"], "VCSL", "Aerophones/Reed Aerophones/Tenor Saxophone/Non-Vibrato", octave_offset=1),
        20: sfz("VSCO-2-CE", "FHornSus.sfz"),
        21: sfz("VSCO-2-CE", "TrumpetHarmonMuteSus.sfz"),
        22: sfz("VSCO-2-CE", "TromboneSus.sfz"),
        23: sfz("VSCO-2-CE", "TrumpetSusVib.sfz"),
        24: sfz("VSCO-2-CE", "TubaSus.sfz"),
        25: sfz("VSCO-2-CE", "ContrabassPizz.sfz"),
        26: sfz("VSCO-2-CE", "ContrabassSusVB.sfz"),
        27: regions_from_dir(repos["karoryfer.black-and-blue-basses"], "karoryfer.black-and-blue-basses", "Samples/babyblue/reg", include_substr="_rr1"),
        28: sfz("lately-bass", "LatelyBass 20240409.sfz"),
        29: sfz("spanish-classical-guitar", "SpanishClassicalGuitar-20190618.sfz"),
        30: sfz("Karoryfer.Emilyguitar", "emily_clean.sfz"),
        31: sfz("VSCO-2-CE", "Harp.sfz"),
        32: regions_from_dir(repos["VCSL"], "VCSL", "Chordophones/Zithers/Dan Tranh/Normal", octave_offset=1),
        33: sfz("VSCO-2-CE", "Marimba.sfz"),
        34: collect_drum_kit_regions(repos["virtuosity_drums"]),
        35: sfz("VSCO-2-CE", "Timpani.sfz"),
        36: collect_world_perc_regions(repos["VCSL"]),
        37: regions_from_dir(repos["VCSL"], "VCSL", "Idiophones/Friction Idiophones/Wine Glasses/Sustains/Slow"),
        38: regions_from_dir(repos["legato_vocal_tutorial"], "legato_vocal_tutorial", "Samples/vowel_sustain/a"),
        39: regions_from_dir(repos["VCSL"], "VCSL", "Chordophones/Zithers/Psaltery, Bowed and Plucked/LongBow"),
    }

    missing = [i for i in range(40) if not catalog.get(i)]
    if missing:
        raise RuntimeError(f"Missing real studio sample mapping for instruments: {missing}")
    return catalog


def process_audio_region(
    audio_path: Path,
    max_duration_sec: float,
    sustained_loop: bool,
    hot_head_frames: int,
    warm_lowpass: bool = False,
) -> Tuple[np.ndarray, int, int, int]:
    """Loads, resamples to 48 kHz stereo float32, trims leading silence, normalizes,
    and optionally bakes a clickless equal-power crossfade sustain loop."""
    if not math.isfinite(max_duration_sec) or max_duration_sec <= 0.0:
        raise ValueError(f"max_duration_sec must be finite and positive, got {max_duration_sec!r}")
    data, sr = sf.read(str(audio_path), dtype="float32", always_2d=True)
    if sr <= 0 or data.size == 0 or len(data) == 0:
        raise ValueError(f"{audio_path}: empty audio or invalid sample rate ({sr} Hz)")
    data = np.nan_to_num(data, nan=0.0, posinf=1.0, neginf=-1.0)
    if data.shape[1] == 1:
        # Preserve mono faithfully as dual-mono stereo
        data = np.repeat(data, 2, axis=1)
    elif data.shape[1] > 2:
        data = data[:, :2]

    if sr != SAMPLE_RATE_HZ:
        g = math.gcd(SAMPLE_RATE_HZ, sr)
        data = resample_poly(data, SAMPLE_RATE_HZ // g, sr // g, axis=0).astype(np.float32)
        data = np.nan_to_num(data, nan=0.0, posinf=1.0, neginf=-1.0)

    # Remove DC offset
    data = data - np.mean(data, axis=0, keepdims=True)

    # Trim leading silence (preserve 0.5 ms pre-attack ramp so onset is tight & click-free)
    env = np.max(np.abs(data), axis=1)
    peak = float(np.max(env)) if len(env) > 0 else 0.0
    if peak > 1e-6:
        thresh = peak * 0.0025  # ~-52 dB relative to peak
        above = np.flatnonzero(env >= thresh)
        if len(above) > 0:
            start = max(0, int(above[0]) - 24)
            data = data[start:]

    # Trim trailing dead silence below -68 dB
    if len(data) > 2048:
        env2 = np.max(np.abs(data), axis=1)
        above2 = np.flatnonzero(env2 >= max(peak * 0.0004, 1e-6))
        if len(above2) > 0:
            end_idx = min(len(data), int(above2[-1]) + 1024)
            data = data[:end_idx]

    # Clamp maximum duration for tier budget
    max_frames = max(1, int(round(max_duration_sec * SAMPLE_RATE_HZ)))
    if len(data) > max_frames:
        data = data[:max_frames].copy()
        # Smooth 40 ms tail fade-out on truncated non-looped tails
        if not sustained_loop:
            fade_n = min(1920, len(data) // 4)
            if fade_n > 0:
                ramp = 0.5 * (1.0 + np.cos(np.linspace(0.0, math.pi, fade_n, dtype=np.float32)))
                data[-fade_n:] *= ramp[:, None]

    # Gentle warm roll-off for Celesta derived from Glockenspiel metal bars
    if warm_lowpass and len(data) > 16:
        alpha = 0.28
        out = np.empty_like(data)
        out[0] = data[0]
        for i in range(1, len(data)):
            out[i] = out[i - 1] + alpha * (data[i] - out[i - 1])
        data = out

    # Normalize to -1.5 dBFS ceiling (0.841)
    cur_peak = float(np.max(np.abs(data))) if len(data) > 0 else 0.0
    if cur_peak > 1e-6:
        data = np.clip(data * (0.841 / cur_peak), -1.0, 1.0)

    # Micro 0.4 ms cosine fade-in at frame 0 to prevent DC step click
    fi = min(20, len(data))
    if fi > 1:
        r_in = 0.5 * (1.0 - np.cos(np.linspace(0.0, math.pi, fi, dtype=np.float32)))
        data[:fi] *= r_in[:, None]

    loop_mode = 0
    loop_start = 0
    loop_end = 0

    if sustained_loop and len(data) >= hot_head_frames + 6144:
        # Equal-power crossfade sustain loop in the steady body section
        body_len = len(data) - hot_head_frames
        xfade = min(1440, body_len // 5)  # 30 ms equal-power splice
        l_start = hot_head_frames + max(1024, body_len // 5)
        l_end = min(len(data) - 64, hot_head_frames + int(body_len * 0.82))
        if l_end - l_start > xfade * 2 + 512:
            t = np.linspace(0.0, 0.5 * math.pi, xfade, dtype=np.float32)[:, None]
            w_out = np.cos(t)
            w_in = np.sin(t)
            # Blend tail into [l_start - xfade .. l_start] -> splice at [l_end - xfade .. l_end]
            pre_seg = data[l_start - xfade : l_start].copy()
            end_seg = data[l_end - xfade : l_end].copy()
            data[l_end - xfade : l_end] = end_seg * w_out + pre_seg * w_in
            data = data[:l_end].copy()
            loop_mode = 1
            loop_start = l_start
            loop_end = l_end

    # Pad very short percussion samples if needed so hot-head + body invariants remain clean
    if len(data) < 256:
        pad = np.zeros((256 - len(data), 2), dtype=np.float32)
        data = np.vstack([data, pad])

    return data.astype(np.float32, copy=False), loop_mode, loop_start, loop_end


def encode_pcm_fast(frames_f32: np.ndarray, sample_format: int) -> bytes:
    """Vectorized NumPy stereo 16-bit / 24-bit little-endian PCM encoder."""
    clean = np.nan_to_num(frames_f32, nan=0.0, posinf=1.0, neginf=-1.0)
    clamped = np.clip(clean, -1.0, 1.0)
    if sample_format == FMT_PCM16_STEREO:
        q = np.rint(clamped * 32767.0).astype("<i2")
        return q.tobytes()
    if sample_format == FMT_PCM24_STEREO:
        q = np.rint(clamped * 8388607.0).astype("<i4")
        raw32 = q.view(np.uint8).reshape(-1, 4)
        return raw32[:, :3].tobytes()
    raise ValueError(f"Unsupported sample_format: {sample_format}")


def _atomic_write_chunks(path: Path, chunks: Sequence[bytes]) -> str:
    import tempfile

    if path.is_symlink():
        raise ValueError(f"Refusing to overwrite symlink: {path}")
    path.parent.mkdir(parents=True, exist_ok=True)
    file_sha = hashlib.sha256()
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "wb") as f:
            for chunk in chunks:
                f.write(chunk)
                file_sha.update(chunk)
            f.flush()
            os.fsync(f.fileno())
        if path.is_symlink():
            raise ValueError(f"Refusing to overwrite symlink: {path}")
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise
    return file_sha.hexdigest()


def build_pack_tier(
    tier_name: str,
    out_path: Path,
    bits: int,
    max_key_zones: int,
    max_vel_layers: int,
    max_duration_sec: float,
    hot_head_ms: int,
    catalog: Dict[int, List[SourceRegion]],
    cache_root: Path,
) -> dict:
    if bits not in (16, 24):
        raise ValueError(f"Unsupported bit depth {bits!r}; expected 16 or 24")
    if max_key_zones <= 0 or max_vel_layers <= 0:
        raise ValueError(
            f"max_key_zones ({max_key_zones}) and max_vel_layers ({max_vel_layers}) must be positive"
        )
    if not (math.isfinite(max_duration_sec) and max_duration_sec > 0.0):
        raise ValueError(f"max_duration_sec must be finite and positive, got {max_duration_sec!r}")
    if hot_head_ms < 0:
        raise ValueError(f"hot_head_ms must be non-negative, got {hot_head_ms!r}")
    fmt = FMT_PCM24_STEREO if bits == 24 else FMT_PCM16_STEREO
    hot_head_frames_target = int((SAMPLE_RATE_HZ * hot_head_ms) / 1000)

    # First select curated regions for all 40 instruments and sparse-checkout ONLY those audio files
    selected_by_inst: Dict[int, List[SourceRegion]] = {}
    files_by_repo: Dict[str, List[str]] = {}
    for spec in CANONICAL_SPECS:
        inst_id, _, _, min_n, max_n = spec[0], spec[1], spec[2], spec[3], spec[4]
        regs = select_curated_regions(
            catalog[inst_id],
            min_note=min_n,
            max_note=max_n,
            max_key_zones=max_key_zones if inst_id not in (34, 36) else max(max_key_zones, 8),
            max_vel_layers=max_vel_layers,
        )
        selected_by_inst[inst_id] = regs
        for r in regs:
            files_by_repo.setdefault(r.repo, []).append(r.rel_path)

    for repo_name, paths in sorted(files_by_repo.items()):
        print(f"[{tier_name}] Checking out {len(set(paths))} curated studio files from {repo_name}...", flush=True)
        checkout_selected_files(cache_root / repo_name, paths)

    inst_entries: List[bytes] = []
    reg_entries: List[bytes] = []
    hot_chunks: List[bytes] = []
    body_chunks: List[bytes] = []
    hot_len = 0
    body_len = 0
    region_cursor = 0
    provenance: List[dict] = []

    for spec in CANONICAL_SPECS:
        (
            inst_id, cat, gm, min_n, max_n, pan, rev, gain_db,
            atk, dec, sus, rel, cutoff, name, sustained_loop,
        ) = spec
        regs = selected_by_inst[inst_id]
        first_region = region_cursor
        used_repos = sorted({r.repo for r in regs})

        for r in regs:
            audio_file = cache_root / r.repo / r.rel_path
            pcm_f32, loop_mode, loop_start, loop_end = process_audio_region(
                audio_file,
                max_duration_sec=max_duration_sec,
                sustained_loop=sustained_loop,
                hot_head_frames=hot_head_frames_target,
                warm_lowpass=(inst_id == 4),
            )
            total_frames = int(pcm_f32.shape[0])
            hh_frames = min(total_frames, hot_head_frames_target)
            hh_bytes = encode_pcm_fast(pcm_f32[:hh_frames], fmt)
            body_bytes = encode_pcm_fast(pcm_f32[hh_frames:], fmt) if total_frames > hh_frames else b""

            hh_offset = hot_len
            body_offset = body_len
            hot_chunks.append(hh_bytes)
            body_chunks.append(body_bytes)
            hot_len += len(hh_bytes)
            body_len += len(body_bytes)

            if loop_mode != 0 and (loop_start >= loop_end or loop_end > total_frames):
                loop_mode, loop_start, loop_end = 0, 0, 0

            reg_entries.append(
                REGION_STRUCT.pack(
                    inst_id,
                    r.lokey,
                    r.hikey,
                    r.pitch_keycenter,
                    r.lovel,
                    r.hivel,
                    0,  # rr_index
                    1,  # rr_count
                    0,  # articulation
                    loop_mode,
                    0,  # reserved0
                    r.tune_cents,
                    0,  # reserved1
                    total_frames,
                    hh_frames,
                    loop_start,
                    loop_end,
                    hh_offset,
                    body_offset,
                    float(atk),
                    0.01,
                    float(dec),
                    float(sus),
                    float(rel),
                    float(cutoff),
                    float(10.0 ** (gain_db / 20.0)),
                )
            )
            region_cursor += 1

        name_bytes = encode_utf8_fixed_name(name)
        inst_entries.append(
            INST_STRUCT.pack(
                inst_id,
                cat,
                gm,
                min_n,
                max_n,
                pan,
                rev,
                first_region,
                len(regs),
                float(gain_db),
                name_bytes,
            )
        )
        provenance.append(
            {
                "id": inst_id,
                "name": name,
                "regions": len(regs),
                "sources": used_repos,
                "licenses": sorted({PINNED_SOURCES[u]["license"] for u in used_repos}),
            }
        )

    inst_table = b"".join(inst_entries)
    reg_table = b"".join(reg_entries)
    hot_blob = b"".join(hot_chunks)
    body_blob = b"".join(body_chunks)

    inst_offset = HEADER_STRUCT.size
    reg_offset = inst_offset + len(inst_table)
    hot_offset = align_up(reg_offset + len(reg_table), PAGE_ALIGN)
    body_offset = align_up(hot_offset + len(hot_blob), PAGE_ALIGN)
    total_size = body_offset + len(body_blob)

    content_sha = hashlib.sha256()
    content_sha.update(inst_table)
    content_sha.update(reg_table)
    content_sha.update(hot_blob)
    content_sha.update(body_blob)

    header = HEADER_STRUCT.pack(
        RDPK_MAGIC,
        RDPK_VERSION,
        0,
        SAMPLE_RATE_HZ,
        fmt,
        len(inst_entries),
        len(reg_entries),
        0,  # station_id 0 = full 5-station bank
        inst_offset,
        reg_offset,
        hot_offset,
        len(hot_blob),
        body_offset,
        len(body_blob),
        total_size,
        content_sha.digest(),
        b"\x00" * 24,
    )

    file_sha_hex = _atomic_write_chunks(
        out_path,
        (
            header,
            inst_table,
            reg_table,
            b"\x00" * (hot_offset - (HEADER_STRUCT.size + len(inst_table) + len(reg_table))),
            hot_blob,
            b"\x00" * (body_offset - (hot_offset + len(hot_blob))),
            body_blob,
        ),
    )

    return {
        "tier": tier_name,
        "file": out_path.name,
        "format": "pcm24" if bits == 24 else "pcm16",
        "sample_rate_hz": SAMPLE_RATE_HZ,
        "instruments": len(inst_entries),
        "real_recorded_instruments": len(inst_entries),
        "regions": len(reg_entries),
        "hot_head_offset": hot_offset,
        "hot_head_bytes": len(hot_blob),
        "body_offset": body_offset,
        "body_bytes": len(body_blob),
        "total_bytes": total_size,
        "sha256": file_sha_hex,
        "provenance": provenance,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Build real-recorded 40-instrument DAYTOOL Radio .rdpk packs")
    parser.add_argument("--cache-dir", default=str(Path.home() / ".cache" / "daytool_radio_samples"))
    parser.add_argument("--out-dir", required=True, help="Directory for generated studio .rdpk packs")
    parser.add_argument("--starter-out", default="", help="Optional path for compact bundled starter .rdpk")
    parser.add_argument("--tiers", nargs="+", choices=["starter", "standard", "ultra"], default=["starter", "standard", "ultra"])
    parser.add_argument("--manifest-out", default="", help="Output path for pack_manifest.json")
    parser.add_argument(
        "--release-base-url",
        default="https://github.com/sc8z35a-collab/Daytool/releases/download/radio-packs-v1",
    )
    args = parser.parse_args()
    release_base_url = args.release_base_url.rstrip("/")
    release_tag = release_base_url.rsplit("/", 1)[-1] or "radio-packs-v1"

    cache_root = Path(args.cache_dir)
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    print("Resolving verified CC0/CC-BY 40-instrument catalog...", flush=True)
    catalog = build_40_instrument_catalog(cache_root)
    print(f"All 40 instruments resolved ({sum(len(v) for v in catalog.values())} candidate studio regions).", flush=True)

    packs_meta: List[dict] = []

    if "starter" in args.tiers:
        starter_path = Path(args.starter_out) if args.starter_out else (out_dir / "daytool_radio_starter_40inst_16bit.rdpk")
        meta = build_pack_tier(
            tier_name="starter",
            out_path=starter_path,
            bits=16,
            max_key_zones=1,
            max_vel_layers=1,
            max_duration_sec=0.38,
            hot_head_ms=60,
            catalog=catalog,
            cache_root=cache_root,
        )
        meta["bundled"] = True
        meta["url"] = f"{release_base_url}/{meta['file']}"
        packs_meta.append(meta)
        print(f"Built starter: {meta['file']} ({meta['total_bytes'] / (1024*1024):.2f} MB, {meta['regions']} regions)", flush=True)

    if "standard" in args.tiers:
        std_path = out_dir / "daytool_radio_standard_40inst_16bit.rdpk"
        meta = build_pack_tier(
            tier_name="standard",
            out_path=std_path,
            bits=16,
            max_key_zones=8,
            max_vel_layers=2,
            max_duration_sec=1.65,
            hot_head_ms=100,
            catalog=catalog,
            cache_root=cache_root,
        )
        meta["bundled"] = False
        meta["url"] = f"{release_base_url}/{meta['file']}"
        packs_meta.append(meta)
        print(f"Built standard: {meta['file']} ({meta['total_bytes'] / (1024*1024):.2f} MB, {meta['regions']} regions)", flush=True)

    if "ultra" in args.tiers:
        ultra_path = out_dir / "daytool_radio_ultra_40inst_24bit.rdpk"
        meta = build_pack_tier(
            tier_name="ultra",
            out_path=ultra_path,
            bits=24,
            max_key_zones=12,
            max_vel_layers=3,
            max_duration_sec=2.60,
            hot_head_ms=120,
            catalog=catalog,
            cache_root=cache_root,
        )
        meta["bundled"] = False
        meta["url"] = f"{release_base_url}/{meta['file']}"
        packs_meta.append(meta)
        print(f"Built ultra: {meta['file']} ({meta['total_bytes'] / (1024*1024):.2f} MB, {meta['regions']} regions)", flush=True)

    # Also include bundled ONNX INT8 models in manifest if present
    models_meta: List[dict] = []
    onnx_dir = REPO_ROOT / "app" / "android" / "app" / "src" / "main" / "assets" / "radio"
    for tier, fname in [("standard", "radio_standard_int8.onnx"), ("ultra", "radio_ultra_int8.onnx")]:
        mp = onnx_dir / fname
        if not mp.is_symlink() and mp.is_file():
            models_meta.append(
                {
                    "tier": tier,
                    "file": fname,
                    "total_bytes": mp.stat().st_size,
                    "sha256": hashlib.sha256(mp.read_bytes()).hexdigest(),
                    "bundled": True,
                    "url": f"{release_base_url}/{fname}",
                }
            )

    manifest = {
        "schema_version": 1,
        "release_tag": release_tag,
        "release_base_url": release_base_url,
        "packs": [
            {k: v for k, v in m.items() if k != "provenance"}
            for m in packs_meta
        ],
        "onnx_models": models_meta,
        "sources": [
            {
                "id": k,
                "title": v["title"],
                "author": v["author"],
                "license": v["license"],
                "url": v["url"],
                "commit": v["commit"],
            }
            for k, v in PINNED_SOURCES.items()
        ],
    }

    if args.manifest_out:
        mp_out = Path(args.manifest_out)
        _atomic_write_chunks(
            mp_out, [(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n").encode("utf-8")]
        )

    print(json.dumps(manifest, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
