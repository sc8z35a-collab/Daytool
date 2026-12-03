#!/usr/bin/env python3
"""Build the android-play-forge distribution assets bundled into the DAYTOOL app.

Single source of truth: plugins/android-play-forge/
Outputs (app/assets/plugins/):
  android-play-forge-universal.zip     all three AIs (plugin layout + .agents/skills copy)
  android-play-forge-antigravity.zip   Google Antigravity (.agents/skills + GEMINI.md + agents/ + hooks/)
  android-play-forge-claude-code.zip   Claude Code plugin (no CLAUDE.md / GEMINI.md / AGENTS.md at root)
  android-play-forge-codex.zip         OpenAI Codex (.agents/skills + AGENTS.md + agents/openai.yaml)
  manifest.json                        sizes, SHA-256, file counts, descriptions (read by the app)
  MANUAL_JA.md                         offline manual shown inside the app

The ZIPs are reproducible: sorted entries, fixed timestamps, fixed permissions, LF sources.

Usage:
  python3 scripts/package_plugin.py            # build + validate every packaged layout
  python3 scripts/package_plugin.py --verify   # CI: fail if committed assets differ from the source
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import subprocess
import sys
import tempfile
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Optional

REPO = Path(__file__).resolve().parent.parent
SRC = REPO / "plugins" / "android-play-forge"
OUT = REPO / "app" / "assets" / "plugins"
PIN_FILE = REPO / "app" / "lib" / "features" / "ai_plugin" / "plugin_manifest_pin.dart"
TOP = "android-play-forge"
SKILL_REL = "skills/android-play-forge"
FIXED_DATE = (2026, 11, 30, 0, 0, 0)  # reproducible timestamp (bump with each plugin release)
VERIFIED_AT = "2026-11-30"
EXCLUDE_PARTS = {"__pycache__", ".DS_Store", "node_modules", ".wrangler", "dist", ".gradle", "build"}
DOC_FILES = ["docs/MANUAL_JA.md", "docs/MANUAL_EN.md", "docs/PROMPT_TEMPLATES_JA.md"]


@dataclass(frozen=True)
class Variant:
    id: str
    file_name: str
    title: str
    target: str
    description: str
    install_hint: str
    start_here: str
    recommended: bool
    layout: str  # validate_plugin_integrity --layout
    select: Callable[[str], bool]
    add_agents_skills_copy: bool


def source_files() -> list[str]:
    import os

    files = []
    for root, dirs, fnames in os.walk(SRC, followlinks=False):
        root_p = Path(root)
        rel_root = root_p.relative_to(SRC)
        if set(rel_root.parts) & EXCLUDE_PARTS:
            dirs[:] = []
            continue
        for d in list(dirs):
            dp = root_p / d
            if dp.is_symlink():
                raise ValueError(f"Symlinked directory forbidden in plugin source: {dp}")
        dirs[:] = sorted(d for d in dirs if d not in EXCLUDE_PARTS)
        for fname in sorted(fnames):
            if fname in EXCLUDE_PARTS or fname.endswith((".pyc", ".pyo")):
                continue
            p = root_p / fname
            if p.is_symlink():
                raise ValueError(f"Symlinked file forbidden in plugin source: {p}")
            if p.is_file():
                files.append(p.relative_to(SRC).as_posix())
    return sorted(files, key=lambda s: Path(s).parts)


def _common(path: str) -> bool:
    return path in ("README.md", "LICENSE") or path in DOC_FILES


VARIANTS = [
    Variant(
        id="universal",
        file_name="android-play-forge-universal.zip",
        title="統合版（Universal）",
        target="Claude Code / OpenAI Codex / Google Antigravity",
        description="3 つの AI すべてで使えるオールインワン。迷ったらこれ。Claude Code のプラグイン構成と .agents/skills の両方を同梱。",
        install_hint="ZIP をそのまま AI のチャットに添付するか、START_HERE_JA.md の手順で各 AI にインストール",
        start_here="docs/start-here/universal.md",
        recommended=True,
        layout="plugin",
        select=lambda p: not p.startswith("docs/start-here/"),
        add_agents_skills_copy=True,
    ),
    Variant(
        id="antigravity",
        file_name="android-play-forge-antigravity.zip",
        title="Google Antigravity 版",
        target="Google Antigravity",
        description=".agents/skills/android-play-forge と GEMINI.md・agents/・hooks/ を同梱。スキルフォルダへコピーして使う。",
        install_hint=".agents/skills/android-play-forge を <ワークスペース>/.agents/skills/ または ~/.gemini/config/skills/ へコピー（agents/ と hooks/ も同梱）",
        start_here="docs/start-here/antigravity.md",
        recommended=False,
        layout="antigravity",
        select=lambda p: _common(p) or p in ("GEMINI.md", "AGENTS.md") or p.startswith(("agents/", "hooks/")),
        add_agents_skills_copy=True,
    ),
    Variant(
        id="claude-code",
        file_name="android-play-forge-claude-code.zip",
        title="Claude Code 版",
        target="Claude Code",
        description="Claude Code プラグイン（スキル・サブエージェント 3 体・編集/Bash 安全フック）。strict 検証合格構成。",
        install_hint="claude plugin marketplace add <展開先> → claude plugin install android-play-forge@android-play-forge",
        start_here="docs/start-here/claude-code.md",
        recommended=False,
        layout="claude-code",
        select=lambda p: _common(p) or p.startswith((".claude-plugin/", "skills/", "agents/", "hooks/")),
        add_agents_skills_copy=False,
    ),
    Variant(
        id="codex",
        file_name="android-play-forge-codex.zip",
        title="OpenAI Codex 版",
        target="OpenAI Codex",
        description=".agents/skills/android-play-forge（agents/openai.yaml で自動呼び出し有効）と AGENTS.md の構成。",
        install_hint=".agents/skills/android-play-forge を ~/.agents/skills/ または <リポジトリ>/.agents/skills/ へコピー。呼び出しは $android-play-forge",
        start_here="docs/start-here/codex.md",
        recommended=False,
        layout="skills-only",
        select=lambda p: _common(p) or p == "AGENTS.md",
        add_agents_skills_copy=True,
    ),
]


def plugin_version() -> str:
    raw = json.loads((SRC / ".claude-plugin" / "plugin.json").read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError("plugin.json root must be a JSON object")
    ver = raw.get("version")
    if not isinstance(ver, str) or not ver.strip():
        raise ValueError(f"plugin.json missing valid string version: {ver!r}")
    return ver.strip()


def read_source(rel: str) -> bytes:
    data = (SRC / rel).read_bytes()
    if b"\x00" not in data[:8000]:
        data = data.replace(b"\r\n", b"\n")  # LF everywhere → identical bytes on every OS
    return data


def entries_for(variant: Variant, files: list[str]) -> dict[str, bytes]:
    entries: dict[str, bytes] = {}
    for rel in files:
        if variant.select(rel):
            content = read_source(rel)
            if variant.id == "antigravity" and (rel == "hooks/hooks.json" or rel.startswith("agents/")):
                content = content.replace(
                    b"skills/android-play-forge/",
                    b".agents/skills/android-play-forge/",
                )
            entries[f"{TOP}/{rel}"] = content
        if variant.add_agents_skills_copy and rel.startswith(SKILL_REL + "/"):
            entries[f"{TOP}/.agents/{rel}"] = read_source(rel)
    entries[f"{TOP}/START_HERE_JA.md"] = read_source(variant.start_here)
    return dict(sorted(entries.items()))


def mode_for(name: str) -> int:
    return 0o755 if name.endswith((".sh", ".py")) else 0o644


def build_zip(entries: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for name, data in entries.items():
            info = zipfile.ZipInfo(name, date_time=FIXED_DATE)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.create_system = 3  # Unix → keep permission bits
            info.external_attr = (0o100000 | mode_for(name)) << 16
            zf.writestr(info, data, compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)
    return buf.getvalue()


def zip_signature(data: bytes) -> list[tuple[str, str, int, tuple]]:
    with zipfile.ZipFile(io.BytesIO(data)) as zf:
        return [(i.filename, hashlib.sha256(zf.read(i)).hexdigest(), i.external_attr, i.date_time) for i in zf.infolist()]


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def source_digest(files: list[str]) -> str:
    h = hashlib.sha256()
    for rel in files:
        h.update(rel.encode())
        h.update(b"\0")
        h.update(sha256(read_source(rel)).encode())
        h.update(b"\n")
    return h.hexdigest()


def build_manifest(version: str, files: list[str], zips: dict[str, bytes], manual: bytes) -> dict:
    packages = []
    for v in VARIANTS:
        data = zips[v.id]
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            count = len(zf.infolist())
        packages.append({
            "id": v.id,
            "fileName": v.file_name,
            "title": v.title,
            "target": v.target,
            "description": v.description,
            "installHint": v.install_hint,
            "recommended": v.recommended,
            "sizeBytes": len(data),
            "sha256": sha256(data),
            "fileCount": count,
        })
    return {
        "schema": 1,
        "plugin": "android-play-forge",
        "version": version,
        "verifiedAt": VERIFIED_AT,
        "license": "MIT",
        "source": "plugins/android-play-forge",
        "sourceSha256": source_digest(files),
        "packages": packages,
        "manual": {"fileName": "MANUAL_JA.md", "sizeBytes": len(manual), "sha256": sha256(manual)},
    }


def manifest_bytes(manifest: dict) -> bytes:
    return (json.dumps(manifest, ensure_ascii=False, indent=2) + "\n").encode("utf-8")


MAX_EXTRACT_BYTES = 128 * 1024 * 1024  # 128 MiB safety cap for plugin ZIP validation


def _safe_extract_zip(zf: zipfile.ZipFile, dest: Path) -> None:
    from pathlib import PurePosixPath

    dest_resolved = dest.resolve()
    dest_resolved.mkdir(parents=True, exist_ok=True)
    total_extracted = 0
    for info in zf.infolist():
        mode = (info.external_attr >> 16) & 0o170000
        if mode == 0o120000:
            raise ValueError(f"Refusing to extract symlink from ZIP: {info.filename}")
        fname = info.filename
        if not fname or fname.startswith("/") or "\\" in fname or ":" in fname or "\x00" in fname:
            raise ValueError(f"Unsafe ZIP entry path: {fname!r}")
        raw_segments = fname.rstrip("/").split("/")
        if any(seg in ("", ".", "..") for seg in raw_segments):
            raise ValueError(f"Zip-Slip traversal or non-canonical segment detected: {fname!r}")
        parts = PurePosixPath(fname).parts
        if not parts or any(part in ("..", ".", "", "/") for part in parts):
            raise ValueError(f"Zip-Slip traversal detected: {fname!r}")
        target = (dest_resolved / PurePosixPath(*parts)).resolve()
        if target != dest_resolved and dest_resolved not in target.parents:
            raise ValueError(f"Zip-Slip escape detected: {fname!r}")
        if info.is_dir():
            target.mkdir(parents=True, exist_ok=True)
        else:
            target.parent.mkdir(parents=True, exist_ok=True)
            chunks: list[bytes] = []
            with zf.open(info, "r") as stream:
                while True:
                    chunk = stream.read(65536)
                    if not chunk:
                        break
                    total_extracted += len(chunk)
                    if total_extracted > MAX_EXTRACT_BYTES:
                        raise ValueError(f"ZIP extraction exceeded safety cap ({MAX_EXTRACT_BYTES} bytes)")
                    chunks.append(chunk)
            target.write_bytes(b"".join(chunks))


def _atomic_write_bytes(path: Path, data: bytes) -> None:
    import os

    if path.is_symlink():
        raise ValueError(f"Refusing to overwrite symlink: {path}")
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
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


def validate_layouts(zips: dict[str, bytes]) -> list[str]:
    errors = []
    with tempfile.TemporaryDirectory(prefix="apf-validate-") as tmp:
        for v in VARIANTS:
            dest = Path(tmp) / v.id
            with zipfile.ZipFile(io.BytesIO(zips[v.id])) as zf:
                _safe_extract_zip(zf, dest)
            root = dest / TOP
            script = next(root.glob("**/skills/android-play-forge/scripts/validate_plugin_integrity.py"))
            cmd = [sys.executable, "-B", str(script), "--root", str(root), "--layout", v.layout]
            try:
                proc = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
            except subprocess.TimeoutExpired:
                errors.append(f"{v.id}: packaged layout validation timed out after 60s")
                continue
            last = (proc.stdout.strip().splitlines() or ["(no output)"])[-1]
            print(f"  [{v.id}] {last}")
            if proc.returncode != 0:
                errors.append(f"{v.id}: packaged layout failed validation\n{proc.stdout}{proc.stderr}")
    return errors


def generate() -> tuple[dict[str, bytes], dict, bytes]:
    files = source_files()
    zips = {v.id: build_zip(entries_for(v, files)) for v in VARIANTS}
    manual = read_source("docs/MANUAL_JA.md")
    manifest = build_manifest(plugin_version(), files, zips, manual)
    return zips, manifest, manual


def manifest_pin_dart(manifest_sha256: str) -> str:
    return (
        "// GENERATED BY scripts/package_plugin.py — DO NOT EDIT MANUALLY.\n"
        "// Secua Z2 / TEPPEKI L15: build-time SHA-256 root pin for assets/plugins/manifest.json.\n"
        f"const String kExpectedPluginManifestSha256 = '{manifest_sha256}';\n"
    )


def cmd_build(skip_validate: bool) -> int:
    zips, manifest, manual = generate()
    if not skip_validate:
        print("validating packaged layouts:")
        errors = validate_layouts(zips)
        if errors:
            print("\n".join(errors), file=sys.stderr)
            return 1
    OUT.mkdir(parents=True, exist_ok=True)
    for v in VARIANTS:
        _atomic_write_bytes(OUT / v.file_name, zips[v.id])
    raw_manifest = manifest_bytes(manifest)
    _atomic_write_bytes(OUT / "manifest.json", raw_manifest)
    _atomic_write_bytes(OUT / "MANUAL_JA.md", manual)
    manifest_digest = sha256(raw_manifest)
    _atomic_write_bytes(PIN_FILE, manifest_pin_dart(manifest_digest).encode("utf-8"))
    for p in manifest["packages"]:
        print(f"  {p['fileName']}: {p['sizeBytes']:,} bytes, {p['fileCount']} files, sha256 {p['sha256'][:16]}…")
    print(f"  manifest.json pin: {manifest_digest[:16]}… → {PIN_FILE.relative_to(REPO)}")
    print(f"android-play-forge {manifest['version']} → {OUT.relative_to(REPO)}")
    return 0


def cmd_verify(skip_validate: bool) -> int:
    zips, manifest, manual = generate()
    problems: list[str] = []
    committed_manifest_path = OUT / "manifest.json"
    if committed_manifest_path.is_symlink() or not committed_manifest_path.is_file():
        print("manifest.json is missing or symlinked — run: python3 scripts/package_plugin.py", file=sys.stderr)
        return 1
    committed_manifest_bytes = committed_manifest_path.read_bytes()
    try:
        committed_manifest = json.loads(committed_manifest_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        print(f"manifest.json is corrupt: {exc}", file=sys.stderr)
        return 1
    if not isinstance(committed_manifest, dict):
        print("manifest.json root must be a JSON object", file=sys.stderr)
        return 1

    # Compare ZIPs by content. Compressed bytes may legitimately differ between zlib builds,
    # so the expected manifest adopts the committed hash/size when the contents are identical.
    for pkg in manifest["packages"]:
        committed = OUT / pkg["fileName"]
        if committed.is_symlink() or not committed.is_file():
            problems.append(f"missing or symlinked {pkg['fileName']}")
            continue
        data = committed.read_bytes()
        rebuilt = zips[pkg["id"]]
        if data != rebuilt:
            try:
                same_contents = zip_signature(data) == zip_signature(rebuilt)
            except (zipfile.BadZipFile, OSError, ValueError):
                problems.append(f"{pkg['fileName']} is not a valid ZIP archive")
                continue
            if not same_contents:
                problems.append(f"{pkg['fileName']} content differs from plugins/android-play-forge")
                continue
        pkg["sizeBytes"], pkg["sha256"] = len(data), sha256(data)
        if data != rebuilt:
            print(f"  note: {pkg['fileName']} byte stream differs (zlib build) but contents are identical")

    if manifest_bytes(manifest) != manifest_bytes(committed_manifest):
        problems.append("manifest.json is stale")
    expected_pin_source = manifest_pin_dart(sha256(committed_manifest_bytes))
    if PIN_FILE.is_symlink() or not PIN_FILE.is_file() or PIN_FILE.read_text(encoding="utf-8") != expected_pin_source:
        problems.append(f"{PIN_FILE.relative_to(REPO)} does not match committed manifest.json SHA-256")
    manual_path = OUT / "MANUAL_JA.md"
    if manual_path.is_symlink() or not manual_path.is_file() or manual_path.read_bytes() != manual:
        problems.append("MANUAL_JA.md differs from plugins/android-play-forge/docs/MANUAL_JA.md")
    committed_pkgs = committed_manifest.get("packages", [])
    if not isinstance(committed_pkgs, list):
        problems.append("manifest.json packages field must be a list")
    else:
        for pkg in committed_pkgs:
            fname = pkg.get("fileName", "") if isinstance(pkg, dict) else ""
            if not isinstance(fname, str) or not fname or "/" in fname or "\\" in fname or fname in (".", ".."):
                problems.append(f"invalid package fileName in manifest.json: {fname!r}")
                continue
            f = OUT / fname
            if f.is_symlink() or not f.is_file():
                problems.append(f"missing or symlinked package referenced by manifest.json: {fname}")
            elif sha256(f.read_bytes()) != pkg.get("sha256"):
                problems.append(f"{fname} does not match its manifest SHA-256 (tampered or stale)")

    if not skip_validate and not problems:
        print("validating packaged layouts:")
        problems += validate_layouts(zips)

    if problems:
        print("✗ android-play-forge assets are out of date:\n  - " + "\n  - ".join(problems), file=sys.stderr)
        print("Fix: python3 scripts/package_plugin.py  (then commit app/assets/plugins/)", file=sys.stderr)
        return 1
    print(f"✓ app/assets/plugins matches plugins/android-play-forge {manifest['version']} (source {manifest['sourceSha256'][:16]}…)")
    return 0


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--verify", action="store_true", help="check committed assets instead of writing them")
    parser.add_argument("--skip-validate", action="store_true", help="do not run validate_plugin_integrity on each packaged layout")
    args = parser.parse_args(argv)
    return cmd_verify(args.skip_validate) if args.verify else cmd_build(args.skip_validate)


if __name__ == "__main__":
    sys.exit(main())
