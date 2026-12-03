#!/usr/bin/env python3
"""android-play-forge static security & release-readiness audit.

Audits an Android project (native Gradle, Flutter, or any project containing an Android app
module) and writes PASS / WARN / FAIL / INFO checks mapped to OWASP MASVS v2.1 categories:

  SDK level (Play target API deadline) · pre-release dependencies · R8 / shrinking · strict
  release signing · debuggable · backup rules · cleartext / user CAs / hard-coded pins ·
  exported components · sensitive permissions · WebView · weak crypto · hard-coded secrets ·
  committed keystores · copyleft licences · 16 KB native libraries · Android 17 hints ·
  presence of the android-play-forge commercial building blocks.

Usage:
  python3 audit_android_security.py --project <DIR> [--output report.md] [--json report.json] [--strict]

--strict exits 1 when at least one FAIL exists (CI gate). The audit is static: it never runs
the build and cannot see runtime behaviour, so it complements (not replaces) tests and a lab review.
"""
from __future__ import annotations

import argparse
import datetime as _dt
import fnmatch
import json
import os
import re
import struct
import sys
import tempfile
import xml.etree.ElementTree as ET
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Iterable, Optional

sys.path.insert(0, str(Path(__file__).resolve().parent))
import guard_security_edit as guard  # noqa: E402

TOOL_VERSION = "2.2.0"
ANDROID_NS = "{http://schemas.android.com/apk/res/android}"
PLAY_REQUIRED_TARGET_SDK = 36   # new apps & updates since 2026-08-31 (extension until 2026-11-01)
RECOMMENDED_TARGET_SDK = 37     # Android 17
RECOMMENDED_MIN_SDK = 24
FLUTTER_DEFAULT_TARGET_SDK = 36  # Flutter 3.50.1 FlutterExtension.targetSdkVersion
FLUTTER_DEFAULT_MIN_SDK = 24
DEFAULT_EXCLUDES = ["**/templates/**", ".android-play-forge/**", "plugins/android-play-forge/**", "**/node_modules/**"]
CODE_SUFFIXES = {".kt", ".java", ".dart", ".ts", ".tsx", ".js", ".mjs", ".cs", ".gd", ".cpp", ".cc", ".c", ".rs", ".swift"}
PRERELEASE_VERSION_RE = re.compile(r"[\"'=:\s](\d+(?:\.\d+){1,3}-(?:alpha|beta|rc|dev|preview|eap|M)\d*[\w.-]*)[\"']?", re.IGNORECASE)
XML_UNSAFE_DTD_RE = re.compile(r"<!\s*(?:DOCTYPE|ENTITY)\b", re.IGNORECASE)
NSC_NAME_RE = re.compile(r"^[a-z0-9_]+$")
SENSITIVE_PERMISSIONS = {
    "android.permission.READ_SMS", "android.permission.RECEIVE_SMS", "android.permission.SEND_SMS",
    "android.permission.READ_CALL_LOG", "android.permission.WRITE_CALL_LOG", "android.permission.PROCESS_OUTGOING_CALLS",
    "android.permission.MANAGE_EXTERNAL_STORAGE", "android.permission.QUERY_ALL_PACKAGES",
    "android.permission.REQUEST_INSTALL_PACKAGES", "android.permission.ACCESS_BACKGROUND_LOCATION",
    "android.permission.SYSTEM_ALERT_WINDOW", "android.permission.BIND_ACCESSIBILITY_SERVICE",
    "android.permission.USE_FULL_SCREEN_INTENT", "android.permission.SCHEDULE_EXACT_ALARM",
}
COPYLEFT_RE = re.compile(r"\b(AGPL|GPL|SSPL|Server Side Public License|GNU (?:Affero )?General Public License)\b", re.IGNORECASE)


@dataclass
class Check:
    id: str
    status: str  # PASS | WARN | FAIL | INFO
    title: str
    detail: str = ""
    location: str = ""
    masvs: str = ""
    remediation: str = ""


@dataclass
class Report:
    project: str
    generated_at: str
    tool_version: str = TOOL_VERSION
    modules: list[str] = field(default_factory=list)
    checks: list[Check] = field(default_factory=list)

    def add(self, *args, **kwargs) -> None:
        self.checks.append(Check(*args, **kwargs))

    def summary(self) -> dict[str, int]:
        out = {"PASS": 0, "WARN": 0, "FAIL": 0, "INFO": 0}
        for c in self.checks:
            out[c.status] = out.get(c.status, 0) + 1
        return out


# --------------------------------------------------------------------------------------------- helpers

def read(path: Path) -> str:
    try:
        if path.is_symlink():
            return ""
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def rel(root: Path, path: Path) -> str:
    try:
        return str(path.relative_to(root))
    except ValueError:
        return str(path)


def line_of(text: str, index: int) -> int:
    return text.count("\n", 0, index) + 1


def _strip_hash_comments(text: str) -> str:
    out_lines: list[str] = []
    for line in text.splitlines():
        in_str: Optional[str] = None
        cut = len(line)
        for idx, ch in enumerate(line):
            if in_str is not None:
                if ch == in_str:
                    in_str = None
                continue
            if ch in ('"', "'"):
                in_str = ch
            elif ch == "#":
                cut = idx
                break
        out_lines.append(line[:cut])
    return "\n".join(out_lines)


def _write_text_atomic(target: Path, content: str) -> None:
    if target.is_symlink():
        raise ValueError(f"Refusing to overwrite symlink: {target}")
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=target.parent, prefix=f".{target.name}.", suffix=".tmp")
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, target)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def excluded(relpath: str, patterns: list[str]) -> bool:
    p = relpath.replace("\\", "/")
    for pat in patterns:
        if fnmatch.fnmatch(p, pat) or fnmatch.fnmatch(p + "/", pat):
            return True
        if pat.startswith("**/"):
            short = pat[3:]
            if fnmatch.fnmatch(p, short) or fnmatch.fnmatch(p + "/", short):
                return True
    return False


def walk(root: Path, patterns: list[str]) -> Iterable[Path]:
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        reldir = rel(root, Path(dirpath))
        prefix = "" if reldir in (".", "") else reldir + "/"
        dirnames[:] = [
            d for d in dirnames
            if d not in guard.SKIP_DIRS and not Path(dirpath, d).is_symlink() and not excluded(prefix + d, patterns)
        ]
        for fn in filenames:
            p = Path(dirpath, fn)
            if not p.is_symlink() and not excluded(rel(root, p), patterns):
                yield p


def find_app_modules(root: Path, patterns: list[str]) -> list[Path]:
    modules = []
    for p in walk(root, patterns):
        if p.name in ("build.gradle", "build.gradle.kts"):
            cleaned = guard._strip_c_comments(read(p))
            for line in cleaned.splitlines():
                # `apply false` only puts the plugin on the classpath (root build file), it is not an app module.
                if re.search(r"com\.android\.application|libs\.plugins\.android\.application", line) and "apply false" not in line:
                    modules.append(p.parent)
                    break
    return sorted(set(modules))


def gradle_root_of(module: Path, root: Path) -> Path:
    cur = module
    while True:
        if (cur / "settings.gradle.kts").is_file() or (cur / "settings.gradle").is_file():
            return cur
        if cur == root or cur.parent == cur:
            return module.parent
        cur = cur.parent


def load_catalog(gradle_root: Path) -> dict[str, str]:
    cat = gradle_root / "gradle" / "libs.versions.toml"
    if not cat.is_file():
        return {}
    try:
        import tomllib

        data = tomllib.loads(read(cat))
        versions = data.get("versions") if isinstance(data, dict) else {}
        return {k: str(v) for k, v in versions.items()} if isinstance(versions, dict) else {}
    except Exception:  # noqa: BLE001
        return {}


def _lookup_catalog_version(catalog: dict[str, str], accessor: str) -> Optional[str]:
    if accessor in catalog:
        return catalog[accessor]
    kebab = accessor.replace(".", "-")
    if kebab in catalog:
        return catalog[kebab]
    snake = accessor.replace(".", "_")
    if snake in catalog:
        return catalog[snake]
    camel = "".join(part if i == 0 else part[:1].upper() + part[1:] for i, part in enumerate(accessor.split(".")))
    return catalog.get(camel)


def resolve_sdk(text: str, names: list[str], catalog: dict[str, str], flutter_default: Optional[int]) -> tuple[Optional[int], str]:
    cleaned = guard._strip_c_comments(text)
    for name in names:
        m = re.search(rf"\b{name}(?:Version)?\s*(?:=|\(|\s)\s*(\d+)\b", cleaned)
        if m:
            return int(m.group(1)), "literal"
        m = re.search(rf"\b{name}(?:Version)?\s*=\s*libs\.versions\.([A-Za-z0-9_.]+)\.get\(\)", cleaned)
        if m:
            raw_ver = _lookup_catalog_version(catalog, m.group(1))
            if raw_ver is not None:
                try:
                    return int(float(raw_ver)), f"catalog:{m.group(1)}"
                except ValueError:
                    pass
        if re.search(rf"\b{name}(?:Version)?\s*=\s*flutter\.\w+", cleaned) and flutter_default is not None:
            return flutter_default, "flutter-default"
    return None, "unknown"


def elf_min_load_align(data: bytes) -> Optional[int]:
    if len(data) < 52 or data[:4] != b"\x7fELF":
        return None
    ei_class = data[4]
    ei_data = data[5]
    if ei_class not in (1, 2) or ei_data not in (1, 2):
        return None
    is64 = ei_class == 2
    if is64 and len(data) < 64:
        return None
    endian = "<" if ei_data == 1 else ">"
    min_phent = 56 if is64 else 32
    if is64:
        phoff = struct.unpack_from(endian + "Q", data, 0x20)[0]
        phentsize, phnum = struct.unpack_from(endian + "HH", data, 0x36)
    else:
        phoff = struct.unpack_from(endian + "I", data, 0x1C)[0]
        phentsize, phnum = struct.unpack_from(endian + "HH", data, 0x2A)
    if phentsize < min_phent or phnum == 0 or phoff >= len(data):
        return None
    if phoff + phnum * phentsize > len(data):
        return None
    aligns = []
    for i in range(phnum):
        off = phoff + i * phentsize
        p_type = struct.unpack_from(endian + "I", data, off)[0]
        if p_type != 1:  # PT_LOAD
            continue
        p_align = struct.unpack_from(endian + ("Q" if is64 else "I"), data, off + (0x30 if is64 else 0x1C))[0]
        if p_align == 0 or (p_align & (p_align - 1)) != 0:
            return None
        aligns.append(p_align)
    return min(aligns) if aligns else None


# --------------------------------------------------------------------------------------------- checks

def audit_module(report: Report, root: Path, module: Path, patterns: list[str]) -> None:
    build_file = module / "build.gradle.kts" if (module / "build.gradle.kts").is_file() else module / "build.gradle"
    build = read(build_file)
    loc_build = rel(root, build_file)
    groot = gradle_root_of(module, root)
    catalog = load_catalog(groot)
    is_flutter = (module.parent.parent / "pubspec.yaml").is_file() or "dev.flutter.flutter-gradle-plugin" in build
    tag = rel(root, module)

    # SDK levels -------------------------------------------------------------------------------
    target, src = resolve_sdk(build, ["targetSdk"], catalog, FLUTTER_DEFAULT_TARGET_SDK if is_flutter else None)
    if target is None:
        report.add(f"code.target_sdk[{tag}]", "WARN", "targetSdk を特定できない", "ビルドファイルから targetSdk を読み取れませんでした", loc_build, "MASVS-CODE-1", "targetSdk を明示してください")
    elif target < PLAY_REQUIRED_TARGET_SDK:
        report.add(f"code.target_sdk[{tag}]", "FAIL", f"targetSdk {target} は Google Play の現行要件（API {PLAY_REQUIRED_TARGET_SDK}）未満", "2026-08-31 以降（延長は 2026-11-01 まで）、新規アプリと更新は API 36 以上が必須", loc_build, "MASVS-CODE-1", f"targetSdk を {RECOMMENDED_TARGET_SDK}（最低 {PLAY_REQUIRED_TARGET_SDK}）へ上げ、挙動変更を検証する")
    elif target < RECOMMENDED_TARGET_SDK:
        report.add(f"code.target_sdk[{tag}]", "WARN", f"targetSdk {target}（要件は満たすが Android 17 / API {RECOMMENDED_TARGET_SDK} を推奨）", f"取得元: {src}", loc_build, "MASVS-CODE-1", "次の年次更新で 37 へ")
    else:
        report.add(f"code.target_sdk[{tag}]", "PASS", f"targetSdk {target}", f"取得元: {src}", loc_build, "MASVS-CODE-1")

    min_sdk, src = resolve_sdk(build, ["minSdk"], catalog, FLUTTER_DEFAULT_MIN_SDK if is_flutter else None)
    if min_sdk is not None:
        status = "PASS" if min_sdk >= RECOMMENDED_MIN_SDK else "WARN"
        report.add(f"code.min_sdk[{tag}]", status, f"minSdk {min_sdk}", "Compose 1.13 は minSdk 24 が必要", loc_build, "MASVS-CODE-1", "" if status == "PASS" else "minSdk 24 以上を推奨")

    compile_sdk, src = resolve_sdk(build, ["compileSdk"], catalog, None)
    if compile_sdk is not None:
        report.add(f"code.compile_sdk[{tag}]", "INFO", f"compileSdk {compile_sdk}", f"取得元: {src}", loc_build, "MASVS-CODE-1")

    # Pre-release dependencies --------------------------------------------------------------------
    sources = [build_file] + [p for p in (groot / "settings.gradle.kts", groot / "settings.gradle", groot / "build.gradle.kts", groot / "build.gradle", groot / "gradle" / "libs.versions.toml") if p.is_file()]
    pre = []
    for p in sources:
        raw_t = read(p)
        t = _strip_hash_comments(raw_t) if p.suffix == ".toml" else guard._strip_c_comments(raw_t)
        for m in PRERELEASE_VERSION_RE.finditer(t):
            pre.append(f"{rel(root, p)}:{line_of(t, m.start())} {m.group(1)}")
    if pre:
        report.add(f"code.prerelease_deps[{tag}]", "FAIL", "プレリリース版の依存・プラグインを検出", "; ".join(pre[:10]), loc_build, "MASVS-CODE-3", "安定版に置き換える（check_latest_versions.py で確認）")
    else:
        report.add(f"code.prerelease_deps[{tag}]", "PASS", "プレリリース版の依存なし", "", loc_build, "MASVS-CODE-3")

    # Release hardening ---------------------------------------------------------------------------
    rb = guard._release_block(build)
    release_text = rb[1] if rb else ""
    if re.search(r"isMinifyEnabled\s*=\s*true|minifyEnabled\s+true", release_text):
        report.add(f"resilience.r8[{tag}]", "PASS", "release で R8（minify）有効", "", loc_build, "MASVS-RESILIENCE-3")
    else:
        report.add(f"resilience.r8[{tag}]", "FAIL", "release で R8（minify）が有効になっていない", "", loc_build, "MASVS-RESILIENCE-3", "isMinifyEnabled = true と proguard-android-optimize.txt を設定")
    if not re.search(r"isShrinkResources\s*=\s*true|shrinkResources\s+true", release_text):
        report.add(f"resilience.shrink[{tag}]", "WARN", "release で shrinkResources が無効", "", loc_build, "MASVS-RESILIENCE-3", "isShrinkResources = true")
    for f in guard.scan_android_config(build, loc_build):
        report.add(f"resilience.{f.rule}[{tag}]", "FAIL" if f.severity == "block" else "WARN", f.message, "", f"{f.path}:{f.line}", "MASVS-RESILIENCE-1")
    cleaned_build = guard._strip_c_comments(build)
    if re.search(r"GradleException|throw\s+GradleException|error\(", cleaned_build) and re.search(r"release", cleaned_build, re.IGNORECASE) and re.search(r"signing", cleaned_build, re.IGNORECASE):
        report.add(f"resilience.strict_signing[{tag}]", "PASS", "署名情報が無いリリースビルドを失敗させる仕組みあり", "", loc_build, "MASVS-RESILIENCE-1")
    else:
        report.add(f"resilience.strict_signing[{tag}]", "WARN", "リリース署名の厳格化（署名情報不足でビルド失敗）が見当たらない", "", loc_build, "MASVS-RESILIENCE-1", "templates/android-build-config/app/build.gradle.kts の方式を採用")
    if re.search(r"useLegacyPackaging\s*=\s*true", cleaned_build):
        report.add(f"sixteen_kb.legacy_packaging[{tag}]", "WARN", "useLegacyPackaging = true（.so が圧縮され 16 KB 整列されない）", "", loc_build, "MASVS-CODE-1", "useLegacyPackaging = false")

    # Manifest ------------------------------------------------------------------------------------
    manifest_path = module / "src" / "main" / "AndroidManifest.xml"
    if not manifest_path.is_file():
        report.add(f"platform.manifest[{tag}]", "WARN", "src/main/AndroidManifest.xml が見つからない", "", tag)
        return
    mtext = read(manifest_path)
    loc_manifest = rel(root, manifest_path)
    if XML_UNSAFE_DTD_RE.search(mtext):
        report.add(f"platform.manifest[{tag}]", "FAIL", "AndroidManifest.xml に不正な DOCTYPE/ENTITY 宣言が含まれている", "", loc_manifest, "MASVS-CODE-1")
        return
    try:
        mroot = ET.fromstring(mtext)
    except ET.ParseError as exc:
        report.add(f"platform.manifest[{tag}]", "FAIL", "AndroidManifest.xml を解析できない", str(exc), loc_manifest)
        return
    app = mroot.find("application")
    a = (lambda el, k: el.get(ANDROID_NS + k)) if app is not None else (lambda el, k: None)

    for f in guard.scan_android_config(mtext, loc_manifest):
        report.add(f"platform.{f.rule}[{tag}]", "FAIL", f.message, "", f"{f.path}:{f.line}", "MASVS-NETWORK-1" if "cleartext" in f.rule else "MASVS-RESILIENCE-2")

    if app is not None:
        allow_backup = a(app, "allowBackup")
        has_rules = a(app, "dataExtractionRules") is not None
        if allow_backup == "false":
            report.add(f"storage.allow_backup[{tag}]", "PASS", 'android:allowBackup="false"', "", loc_manifest, "MASVS-STORAGE-2")
        elif has_rules:
            report.add(f"storage.allow_backup[{tag}]", "WARN", "バックアップ有効（dataExtractionRules で除外設定あり）", "除外漏れがないか確認", loc_manifest, "MASVS-STORAGE-2")
        else:
            report.add(f"storage.allow_backup[{tag}]", "WARN", "allowBackup が未指定または true（既定はバックアップ有効）", "", loc_manifest, "MASVS-STORAGE-2", 'android:allowBackup="false" か dataExtractionRules で秘密を除外')

        cleartext_attr = a(app, "usesCleartextTraffic")
        if cleartext_attr == "false":
            report.add(f"network.cleartext_attr[{tag}]", "INFO", 'usesCleartextTraffic="false"（Android 17 で属性は廃止予定。NSC で管理するのが推奨）', "", loc_manifest, "MASVS-NETWORK-1")

        nsc_ref = a(app, "networkSecurityConfig")
        if nsc_ref and nsc_ref.startswith("@xml/"):
            nsc_name = nsc_ref.split("/", 1)[1]
            if not NSC_NAME_RE.match(nsc_name):
                report.add(f"network.nsc[{tag}]", "FAIL", f"不正な networkSecurityConfig リソース名: {nsc_ref}", "", loc_manifest, "MASVS-NETWORK-1")
            else:
                nsc_path = module / "src" / "main" / "res" / "xml" / f"{nsc_name}.xml"
                loc_nsc = rel(root, nsc_path)
                if not nsc_path.is_file() or nsc_path.is_symlink():
                    report.add(f"network.nsc[{tag}]", "FAIL", f"参照されている Network Security Config ファイルが見つからない: {nsc_ref}", "", loc_nsc, "MASVS-NETWORK-1", "res/xml に network_security_config.xml を作成する")
                else:
                    ntext = read(nsc_path)
                    nfind = guard.scan_android_config(ntext, loc_nsc)
                    for f in nfind:
                        report.add(f"network.{f.rule}[{tag}]", "FAIL" if f.severity == "block" else "WARN", f.message, "", f"{f.path}:{f.line}", "MASVS-NETWORK-2" if "pin" in f.rule else "MASVS-NETWORK-1")
                    xml_clean = guard._strip_xml_comments(ntext)
                    base = re.sub(r"<debug-overrides\b[^>]*>[\s\S]*?</debug-overrides>", "", xml_clean)
                    if re.search(r'<certificates\b[^>]*\bsrc\s*=\s*["\']@raw/', base):
                        report.add(f"network.custom_trust_anchor[{tag}]", "WARN", "独自のトラストアンカーを使用（Android 17 ではこの接続に CT 検証が行われない）", "", loc_nsc, "MASVS-NETWORK-2", "独自 CA が不要ならシステム CA のみにする")
                    if not nfind:
                        report.add(f"network.nsc[{tag}]", "PASS", "Network Security Config: 平文禁止・ユーザー CA 不信頼・ピン無し", "", loc_nsc, "MASVS-NETWORK-1")
        else:
            status = "PASS" if (target or 0) >= 28 else "WARN"
            report.add(f"network.nsc[{tag}]", status, "Network Security Config 未設定（targetSdk 28+ の既定値は平文禁止・システム CA のみ）", "", loc_manifest, "MASVS-NETWORK-1", "明示的な network_security_config.xml を推奨")

        if a(app, "appCategory") == "game":
            report.add(f"platform.app_category[{tag}]", "INFO", 'android:appCategory="game"（Android 17 の大画面向き制限から除外）', "", loc_manifest, "MASVS-PLATFORM-1")

        exported_issues = []
        for comp in list(app):
            kind = comp.tag
            if kind not in ("activity", "activity-alias", "service", "receiver", "provider"):
                continue
            name = a(comp, "name") or "?"
            exported = a(comp, "exported")
            if kind == "provider":
                # Provider requires either android:permission OR both readPermission and writePermission.
                protected = bool(a(comp, "permission")) or (bool(a(comp, "readPermission")) and bool(a(comp, "writePermission")))
            else:
                protected = bool(a(comp, "permission"))
            launcher = any(
                cat.get(ANDROID_NS + "name") == "android.intent.category.LAUNCHER"
                for f in comp.findall("intent-filter") for cat in f.findall("category")
            )
            if exported == "true" and not protected and not launcher:
                exported_issues.append((kind, name))
        for kind, name in exported_issues:
            status = "FAIL" if kind == "provider" else "WARN"
            report.add(f"platform.exported[{tag}:{name}]", status, f"exported=\"true\" の {kind} {name}（権限なし）", "外部アプリから呼び出せる", loc_manifest, "MASVS-PLATFORM-1", "exported=false にするか、signature 権限で保護")
        if not exported_issues:
            report.add(f"platform.exported[{tag}]", "PASS", "不要に公開されたコンポーネントなし（ランチャー以外）", "", loc_manifest, "MASVS-PLATFORM-1")

    perms = {p.get(ANDROID_NS + "name") for p in mroot.findall("uses-permission")}
    sens = sorted(p for p in perms if p in SENSITIVE_PERMISSIONS)
    if sens:
        report.add(f"platform.sensitive_permissions[{tag}]", "WARN", "Play の申告・審査が必要になりうる権限", ", ".join(sens), loc_manifest, "MASVS-PRIVACY-1", "本当に必要か確認し、Play Console で申告")

    # Prebuilt native libraries (16 KB) --------------------------------------------------------------
    bad_so = []
    for p in walk(module, patterns):
        if p.suffix == ".so":
            try:
                data = p.read_bytes()
            except OSError:
                continue
            parts_norm = p.as_posix().split("/")
            in_64_abi = any(
                parts_norm[i] in ("arm64-v8a", "x86_64")
                for i in range(len(parts_norm) - 1)
            )
            if len(data) < 64 or data[:4] != b"\x7fELF" or data[4] != 2:
                if in_64_abi:
                    bad_so.append(f"{rel(root, p)} (invalid/non-64-bit ELF)")
                continue  # 32-bit ELF: 16 KB pages exist only on 64-bit devices
            align = elf_min_load_align(data)
            if align is None:
                bad_so.append(f"{rel(root, p)} (corrupt/unaligned PT_LOAD)")
            elif align < 0x4000 or (align & (align - 1)) != 0:
                bad_so.append(f"{rel(root, p)} (p_align=0x{align:x})")
    if bad_so:
        report.add(f"sixteen_kb.prebuilt_so[{tag}]", "FAIL", "16 KB 境界に整列していない同梱 .so", "; ".join(bad_so[:10]), tag, "MASVS-CODE-1", "NDK r28+ で再ビルド、または 16 KB 対応版へ更新")


def audit_code(report: Report, root: Path, patterns: list[str]) -> None:
    rules = [
        ("platform.webview_js_interface", "WARN", r"addJavascriptInterface\s*\(", "addJavascriptInterface を使用（WebMessageListener でオリジンを限定するのが安全）", "MASVS-PLATFORM-2"),
        ("platform.webview_mixed_content", "FAIL", r"MIXED_CONTENT_ALWAYS_ALLOW", "WebView で混在コンテンツを常に許可", "MASVS-NETWORK-1"),
        ("platform.webview_file_access", "WARN", r"(?:allowFileAccess\s*=\s*true|setAllowFileAccess\(\s*true\s*\)|setAllowUniversalAccessFromFileURLs\(\s*true\s*\))", "WebView のファイルアクセスを許可", "MASVS-PLATFORM-2"),
        ("platform.webview_debugging", "WARN", r"setWebContentsDebuggingEnabled\(\s*true\s*\)", "WebView デバッグを無条件で有効化（BuildConfig.DEBUG に限定する）", "MASVS-RESILIENCE-2"),
        ("crypto.ecb", "FAIL", r"Cipher\.getInstance\(\s*\"(?:AES|DES|DESede)(?:/ECB/[^\"]*)?\"\s*\)", "ECB モード（または既定の ECB）の暗号を使用", "MASVS-CRYPTO-1"),
        ("crypto.weak_hash", "WARN", r"MessageDigest\.getInstance\(\s*\"(?:MD5|SHA-?1)\"\s*\)", "MD5 / SHA-1 を使用（セキュリティ用途なら SHA-256 以上）", "MASVS-CRYPTO-1"),
        ("crypto.insecure_random", "WARN", r"\bjava\.util\.Random\(|\bnew Random\(", "java.util.Random を使用（鍵・トークンには SecureRandom）", "MASVS-CRYPTO-1"),
        ("network.code_pinning", "WARN", r"CertificatePinner|\bsha256/[A-Za-z0-9+/=]{43,44}|TLS_CERT_PINS|tlsCertPins", "コード内の証明書ピン留め（Cloudflare 等の自動更新で通信断の恐れ。葉証明書のピンは特に危険）", "MASVS-NETWORK-2"),
        ("android17.content_capture", "WARN", r"setContentCaptureEnabled\(\s*false\s*\)", "Android 17 では setContentCaptureEnabled(false) が効かない（機密画面は FLAG_SECURE）", "MASVS-PLATFORM-3"),
        ("android17.bal_mode", "WARN", r"MODE_BACKGROUND_ACTIVITY_START_ALLOWED\b", "Android 17 で非推奨の BAL モード（ALLOW_IF_VISIBLE へ）", "MASVS-PLATFORM-1"),
        ("android17.native_dcl", "INFO", r"System\.load\(", "System.load を使用（Android 17: 読み込むファイルは読み取り専用である必要）", "MASVS-CODE-4"),
        ("android17.localhost_cleartext", "WARN", r"http://(?:localhost|127\.0\.0\.1)(?::\d+)?", "localhost への平文 HTTP 参照（Android 17 では暗黙的に平文許可・CT 免除となるため本番コードに残さない）", "MASVS-NETWORK-1"),
    ]
    hits: dict[str, list[str]] = {}
    flag_secure = 0
    uses_ml_npu = False
    declares_npu = False
    for p in walk(root, patterns):
        relp = rel(root, p)
        if p.name == "AndroidManifest.xml":
            if "android.hardware.npu" in guard._strip_xml_comments(read(p)):
                declares_npu = True
        if p.suffix in {".kts", ".gradle", ".toml"}:
            t = read(p)
            if re.search(r"com\.google\.ai\.edge\.litert|org\.tensorflow:tensorflow-lite|litert", t, re.IGNORECASE):
                uses_ml_npu = True
        if p.suffix not in CODE_SUFFIXES:
            continue
        raw_text = read(p)
        text = guard._strip_c_comments(raw_text) if p.suffix != ".gd" else _strip_hash_comments(raw_text)
        flag_secure += text.count("FLAG_SECURE")
        if re.search(r"\bANeuralNetworks|CompiledModel|LiteRt", text):
            uses_ml_npu = True
        is_test_file = bool(re.search(r"(?:^|/)(?:test|androidTest|tests)/", relp.replace("\\", "/")))
        for rid, _status, pattern, _title, _m in rules:
            if rid == "android17.localhost_cleartext" and is_test_file:
                continue
            for m in re.finditer(pattern, text):
                hits.setdefault(rid, []).append(f"{relp}:{line_of(text, m.start())}")
    for rid, status, _pattern, title, masvs in rules:
        if rid in hits:
            places = list(dict.fromkeys(hits[rid]))  # de-duplicate, keep order
            report.add(rid, status, title, f"{len(places)} 箇所", ", ".join(places[:8]), masvs)
    if uses_ml_npu and not declares_npu:
        report.add(
            "android17.npu_feature",
            "WARN",
            "オンデバイス AI（LiteRT / NNAPI）を検出したが Android 17 NPU 宣言が見当たらない",
            "Android 17+ で NPU を利用するには manifest 宣言が必要",
            "",
            "MASVS-PLATFORM-1",
            '<uses-feature android:name="android.hardware.npu" android:required="false" /> を AndroidManifest.xml に追加',
        )
    report.add("platform.flag_secure", "INFO", f"FLAG_SECURE の参照 {flag_secure} 箇所", "機密画面（認証・決済・秘密情報・有料試験）に限定されているか目視確認", "", "MASVS-PLATFORM-3")


def audit_placeholders(report: Report, root: Path, patterns: list[str]) -> None:
    placeholder_re = re.compile(r"(?<!\$)\{\{[A-Z][A-Z0-9_]{2,40}\}\}")
    target_suffixes = CODE_SUFFIXES | {".kts", ".gradle", ".xml", ".json", ".jsonc", ".toml", ".yaml", ".yml"}
    hits: list[str] = []
    for p in walk(root, patterns):
        if p.suffix not in target_suffixes:
            continue
        relp = rel(root, p).replace("\\", "/")
        if relp.startswith(("docs/", ".github/")) and p.suffix in {".md", ".yml", ".yaml"}:
            continue
        text = read(p)
        for m in placeholder_re.finditer(text):
            hits.append(f"{relp}:{line_of(text, m.start())} {m.group(0)}")
    if hits:
        report.add(
            "code.unresolved_placeholders",
            "FAIL",
            "未置換のテンプレートプレースホルダー（{{...}}）が残存",
            "; ".join(hits[:10]),
            hits[0].split(" ", 1)[0],
            "MASVS-CODE-1",
            "すべての {{...}} をプロジェクトの実値に置換してからビルドする",
        )
    else:
        report.add("code.unresolved_placeholders", "PASS", "未置換の {{...}} プレースホルダーなし", "", "", "MASVS-CODE-1")


def audit_secrets(report: Report, root: Path, patterns: list[str]) -> None:
    findings = []
    for p in walk(root, patterns):
        if guard.is_text_candidate(p):
            findings.extend(guard.scan_secrets(read(p), rel(root, p)))
        if p.suffix in (".jks", ".keystore", ".p12") or p.name == "release_keystore_base64.txt":
            findings.append(guard.Finding("keystore-in-tree", "block", "署名鍵ファイルがリポジトリ内にある", rel(root, p), 1))
    for f in findings:
        report.add(f"secrets.{f.rule}:{f.path}:{f.line}", "FAIL" if f.severity == "block" else "WARN", f.message, "", f"{f.path}:{f.line}", "MASVS-STORAGE-1")
    if not findings:
        report.add("secrets.none", "PASS", "ハードコードされた秘密情報・署名鍵ファイルなし", "", "", "MASVS-STORAGE-1")


def audit_licenses(report: Report, root: Path, patterns: list[str]) -> None:
    own = next((root / n for n in ("LICENSE", "LICENSE.md", "LICENSE.txt", "COPYING") if (root / n).is_file()), None)
    if own is None:
        report.add("license.project", "WARN", "プロジェクトに LICENSE が無い", "他人の作品なら権利者の許諾が必要", "", "MASVS-CODE-3", "ライセンスと権利関係を確認")
    else:
        m = COPYLEFT_RE.search(read(own)[:4000])
        if m:
            report.add("license.project", "WARN", f"プロジェクト自体がコピーレフト（{m.group(1)}）", "Play 配布は可能だが完全なソース公開が前提。クローズド商用化には権利者の許諾が必要", rel(root, own), "MASVS-CODE-3")
        else:
            report.add("license.project", "PASS", "プロジェクトのライセンスはコピーレフトではない", "", rel(root, own), "MASVS-CODE-3")

    hits = []
    for p in walk(root, patterns):
        name = p.name
        if name in ("build.gradle", "build.gradle.kts", "libs.versions.toml", "pubspec.yaml", "pubspec.lock", "Podfile", "requirements.txt", "Cargo.toml", "go.mod"):
            text = read(p)
            for m in re.finditer(r"[\w.\-:/]*gpl[\w.\-]*", text, re.IGNORECASE):
                token = m.group(0)
                if re.search(r"lgpl", token, re.IGNORECASE):
                    continue
                hits.append(f"{rel(root, p)}:{line_of(text, m.start())} {token}")
        elif name == "package-lock.json":
            try:
                lock = json.loads(read(p))
            except json.JSONDecodeError:
                continue
            if not isinstance(lock, dict):
                continue
            packages = lock.get("packages")
            if not isinstance(packages, dict):
                continue
            for key, meta in packages.items():
                lic = str(meta.get("license") or "") if isinstance(meta, dict) else ""
                if COPYLEFT_RE.search(lic) and "LGPL" not in lic.upper():
                    hits.append(f"{rel(root, p)} {key or '(root)'} {lic}")
    if hits:
        report.add("license.dependencies", "WARN", "コピーレフト（GPL/AGPL/SSPL）の可能性がある依存", "; ".join(sorted(set(hits))[:12]), "", "MASVS-CODE-3", "クローズド商用なら置き換えるか、ソース公開の義務を受け入れる")
    else:
        report.add("license.dependencies", "PASS", "名前・lockfile からコピーレフト依存は検出されず", "確定判定は SBOM＋ライセンスデータベースで行う", "", "MASVS-CODE-3")


def audit_building_blocks(report: Report, root: Path, patterns: list[str]) -> None:
    """Distinguishes truly wired building blocks (called from app/router code) from copied-but-unused templates."""
    blocks = {
        "feature.google_auth": (
            r"GetSignInWithGoogleOption|GoogleIdTokenCredential|google_sign_in|verifyGoogleIdToken",
            r"handleGoogleSignIn|GetSignInWithGoogleOption|GoogleSignIn\.|signInWithGoogle",
            "Google アカウント認証",
        ),
        "feature.cloudflare_worker": (
            r"wrangler\.(?:jsonc|toml)",
            r"routeRequest|export default",
            "Cloudflare Workers バックエンド",
        ),
        "feature.play_integrity": (
            r"PlayIntegrityStandardClient|IntegrityManagerFactory|decodeIntegrityToken",
            r"PlayIntegrityStandardClient\(|requestToken\(|decodeIntegrityToken\(",
            "Play Integrity",
        ),
        "feature.remote_control": (
            r"KillSwitchAndCryptoShredder|AppConfigDecision|/v1/app-config|killedVersionCodes",
            r"KillSwitchAndCryptoShredder\(|handleAppConfig\(|loadAppConfig\(",
            "Kill Switch / 最小バージョン / Feature Flags",
        ),
        "feature.account_deletion": (
            r"/account/delete|handleDeleteAccount|DELETE /v1/account|deleteAccountData",
            r"handleDeleteAccountInApp\(|handleDeleteAccountWeb\(|deleteAccount",
            "アカウント削除（アプリ内＋Web）",
        ),
        "feature.forced_update": (
            r"ForcedUpdateManager|AppUpdateManager|in_app_update",
            r"ForcedUpdateManager\(|\.apply\(|startImmediateUpdate|startUpdateFlowForResult",
            "強制アップデート",
        ),
    }
    def_files: dict[str, set[str]] = {k: set() for k in blocks}
    call_files: dict[str, set[str]] = {k: set() for k in blocks}
    template_basenames = {
        "RaspSecurityGuard.kt", "StrongBoxCryptoStore.kt", "KillSwitchAndCryptoShredder.kt",
        "PlayIntegrityStandardClient.kt", "SecureHttpClientFactory.kt", "TamperEvidentAuditQueue.kt",
        "PlayBillingManagerV9.kt", "ForcedUpdateManager.kt", "NativeAssetShellActivity.kt",
    }
    for p in walk(root, patterns):
        if p.suffix not in CODE_SUFFIXES | {".kts", ".gradle", ".toml", ".yaml", ".json", ".jsonc", ".xml"} and p.name not in ("wrangler.jsonc", "wrangler.toml"):
            continue
        relp = rel(root, p)
        text = p.name + "\n" + read(p)
        is_template_only_def = p.name in template_basenames
        for k, (def_pat, call_pat, _label) in blocks.items():
            if re.search(def_pat, text):
                def_files[k].add(relp)
            if re.search(call_pat, text) and not is_template_only_def:
                call_files[k].add(relp)

    for k, (_dp, _cp, label) in blocks.items():
        wired = sorted(call_files[k])
        defined = sorted(def_files[k])
        if wired:
            report.add(k, "PASS", f"{label}: 呼び出し結線を確認", f"参照元 {len(wired)} ファイル", wired[0], "")
        elif defined:
            report.add(
                k,
                "WARN",
                f"{label}: テンプレート定義はあるが呼び出し結線が見当たらない",
                f"定義のみ: {', '.join(defined[:3])}",
                defined[0],
                "",
                "Activity / ViewModel / Application または Worker ルーターから実際に呼び出すよう結線する",
            )
        else:
            report.add(k, "WARN", f"{label}: 見当たらない", "android-play-forge の商用基盤として推奨", "", "", "templates/ から組み込む（不要なら decisions.md に理由を記録）")


def detect_game_engine(root: Path) -> Optional[str]:
    if (root / "ProjectSettings" / "ProjectVersion.txt").is_file() and (root / "Assets").is_dir():
        return "Unity"
    if (root / "project.godot").is_file():
        return "Godot"
    return None


def run_audit(project: Path, excludes: list[str]) -> Report:
    root = project.resolve()
    report = Report(project=str(root), generated_at=_dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds"))
    modules = find_app_modules(root, excludes)
    report.modules = [rel(root, m) for m in modules]
    if not modules:
        engine = detect_game_engine(root)
        if engine:
            report.add(
                "project.engine_detected",
                "INFO",
                f"{engine} プロジェクトを検出（Android Gradle エクスポート前）",
                "エクスポート後の Android Gradle プロジェクト（または Godot Android Build Template）に対して再監査すること",
                str(root),
            )
            report.add(
                "project.android_module",
                "WARN",
                f"{engine} の Android エクスポートモジュールがまだ存在しない",
                "Phase 2 で Android Build Template / Gradle Export を生成した後に --strict で再実行する",
                str(root),
            )
        else:
            report.add("project.android_module", "FAIL", "Android アプリモジュール（com.android.application）が見つからない", "Phase 2 の変換前、またはパス違い", str(root))
    for m in modules:
        audit_module(report, root, m, excludes)
    audit_code(report, root, excludes)
    audit_placeholders(report, root, excludes)
    audit_secrets(report, root, excludes)
    audit_licenses(report, root, excludes)
    audit_building_blocks(report, root, excludes)
    return report


ICON = {"PASS": "✅", "WARN": "⚠️", "FAIL": "❌", "INFO": "ℹ️"}
ORDER = {"FAIL": 0, "WARN": 1, "INFO": 2, "PASS": 3}


def to_markdown(report: Report) -> str:
    s = report.summary()
    lines = [
        "# android-play-forge セキュリティ・リリース準備監査",
        "",
        f"- 対象: `{report.project}`",
        f"- アプリモジュール: {', '.join(f'`{m}`' for m in report.modules) or '（なし）'}",
        f"- 生成: {report.generated_at}（audit {report.tool_version}）",
        f"- 結果: ❌ FAIL {s['FAIL']} / ⚠️ WARN {s['WARN']} / ✅ PASS {s['PASS']} / ℹ️ INFO {s['INFO']}",
        "",
        "> 静的監査です。実行時の挙動・サーバー設定・組織的統制は対象外（テスト・実機確認・第三者評価と組み合わせる）。",
        "",
        "| 結果 | ID | 内容 | 詳細 | 場所 | MASVS | 対処 |",
        "| :-: | :-- | :-- | :-- | :-- | :-- | :-- |",
    ]
    for c in sorted(report.checks, key=lambda c: (ORDER.get(c.status, 9), c.id)):
        cells = [ICON.get(c.status, c.status), f"`{c.id}`", c.title, c.detail, f"`{c.location}`" if c.location else "", c.masvs, c.remediation]
        lines.append("| " + " | ".join(x.replace("|", "\\|").replace("\n", " ") for x in cells) + " |")
    return "\n".join(lines) + "\n"


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--project", type=Path, required=True)
    parser.add_argument("--output", type=Path, help="Markdown report path")
    parser.add_argument("--json", type=Path, help="JSON report path")
    parser.add_argument("--exclude", action="append", default=[], help="extra glob(s) to skip (relative to the project)")
    parser.add_argument("--strict", action="store_true", help="exit 1 when any FAIL exists")
    args = parser.parse_args(argv)

    if not args.project.is_dir():
        print(f"audit: project directory not found: {args.project}", file=sys.stderr)
        return 2

    report = run_audit(args.project, DEFAULT_EXCLUDES + args.exclude)
    md = to_markdown(report)
    if args.output:
        _write_text_atomic(args.output, md)
    if args.json:
        _write_text_atomic(args.json, json.dumps({**asdict(report), "summary": report.summary()}, ensure_ascii=False, indent=2))
    if not args.output:
        print(md)
    s = report.summary()
    print(f"audit: FAIL={s['FAIL']} WARN={s['WARN']} PASS={s['PASS']} INFO={s['INFO']}", file=sys.stderr)
    return 1 if (args.strict and s["FAIL"] > 0) else 0


if __name__ == "__main__":
    sys.exit(main())
