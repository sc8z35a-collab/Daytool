#!/usr/bin/env python3
"""Self-check for the android-play-forge plugin (source tree or an extracted package).

Validates the cross-AI layout:
  * .claude-plugin/plugin.json + marketplace.json (JSON, names, semver, version agreement, source)
  * SKILL.md frontmatter (name/description rules shared by Claude Code, Codex and Antigravity)
  * agents/openai.yaml (Codex: interface.*, policy.allow_implicit_invocation)
  * hooks/hooks.json (JSON, every ${CLAUDE_PLUGIN_ROOT} path exists)
  * agents/*.md frontmatter (name matches file name, description present)
  * every relative Markdown link resolves; SKILL.md mentions only files that exist
  * no CLAUDE.md at the plugin root; scripts compile; no secrets (guard_security_edit.py)
Optionally runs `claude plugin validate --strict` when the Claude Code CLI is installed.

Usage:
  python3 validate_plugin_integrity.py [--root <plugin root>] [--layout plugin|skills-only] [--claude-cli]
Exit 1 when an error is found (warnings do not fail).
"""
from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
import urllib.parse
from pathlib import Path
from typing import Optional

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR))
import guard_security_edit as guard  # noqa: E402

SEMVER = re.compile(r"^\d+\.\d+\.\d+$")
SKILL_NAME = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
LINK_RE = re.compile(r"(?<!!)\[[^\]]*\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)")
FENCE_RE = re.compile(r"```[\s\S]*?```")
SKILL_DIR_NAME = "android-play-forge"


class Result:
    def __init__(self) -> None:
        self.errors: list[str] = []
        self.warnings: list[str] = []
        self.passed: list[str] = []

    def error(self, msg: str) -> None:
        self.errors.append(msg)

    def warn(self, msg: str) -> None:
        self.warnings.append(msg)

    def ok(self, msg: str) -> None:
        self.passed.append(msg)


def _unquote(value: str) -> str:
    s = value.strip()
    if len(s) >= 2 and s[0] == s[-1] and s[0] in ('"', "'"):
        return s[1:-1]
    return s


def _is_within_root(root: Path, candidate: Path) -> bool:
    try:
        resolved_root = root.resolve()
        resolved_cand = candidate.resolve()
        return resolved_cand == resolved_root or resolved_root in resolved_cand.parents
    except OSError:
        return False


def parse_frontmatter(text: str) -> Optional[dict[str, str]]:
    normalized = text.replace("\r\n", "\n")
    if not normalized.startswith("---\n"):
        return None
    lines = normalized.split("\n")
    end_idx: Optional[int] = None
    for idx in range(1, len(lines)):
        if lines[idx].strip() == "---":
            end_idx = idx
            break
    if end_idx is None:
        return None
    data: dict[str, str] = {}
    for line in lines[1:end_idx]:
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if ":" not in line:
            return None
        key, value = line.split(":", 1)
        data[key.strip()] = _unquote(value)
    return data


def parse_simple_yaml(text: str) -> dict[str, dict[str, str]]:
    """Two-level `section:\\n  key: value` YAML (enough for agents/openai.yaml)."""
    out: dict[str, dict[str, str]] = {}
    section: Optional[str] = None
    for raw in text.replace("\r\n", "\n").splitlines():
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        if not raw.startswith(" "):
            section = raw.split(":", 1)[0].strip()
            out[section] = {}
        elif section is not None and ":" in raw:
            key, value = raw.strip().split(":", 1)
            out[section][key.strip()] = _unquote(value)
    return out


def find_skill_dir(root: Path) -> Optional[Path]:
    for candidate in (root / "skills" / SKILL_DIR_NAME, root / ".agents" / "skills" / SKILL_DIR_NAME):
        if (candidate / "SKILL.md").is_file():
            return candidate
    return None


def check_manifests(root: Path, r: Result) -> Optional[str]:
    plugin_path = root / ".claude-plugin" / "plugin.json"
    market_path = root / ".claude-plugin" / "marketplace.json"
    if not plugin_path.is_file():
        r.warn(".claude-plugin/plugin.json がない（skills-only パッケージなら問題なし）")
        return None
    try:
        plugin = json.loads(plugin_path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError) as exc:
        r.error(f"plugin.json が不正な JSON: {exc}")
        return None
    if not isinstance(plugin, dict):
        r.error("plugin.json のルートは JSON オブジェクトである必要がある")
        return None
    version = plugin.get("version", "") if isinstance(plugin.get("version"), str) else ""
    if plugin.get("name") != SKILL_DIR_NAME:
        r.error(f"plugin.json name が {SKILL_DIR_NAME} ではない: {plugin.get('name')}")
    if not SEMVER.match(version):
        r.error(f"plugin.json version が semver ではない: {version}")
    if not isinstance(plugin.get("description"), str) or not plugin.get("description"):
        r.error("plugin.json description が空")
    if plugin.get("license") != "MIT":
        r.warn("plugin.json license が MIT ではない")
    r.ok(f"plugin.json OK (version {version})")

    if market_path.is_file():
        try:
            market = json.loads(market_path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError) as exc:
            r.error(f"marketplace.json が不正な JSON: {exc}")
            return version
        if not isinstance(market, dict):
            r.error("marketplace.json のルートは JSON オブジェクトである必要がある")
            return version
        raw_plugins = market.get("plugins")
        entries = [p for p in raw_plugins if isinstance(p, dict) and p.get("name") == SKILL_DIR_NAME] if isinstance(raw_plugins, list) else []
        if not entries:
            r.error("marketplace.json に android-play-forge のエントリがない")
        else:
            entry = entries[0]
            if entry.get("version") and entry["version"] != version:
                r.error(f"marketplace.json の version {entry['version']} が plugin.json {version} と不一致")
            if entry.get("source") not in ("./", "."):
                r.warn(f"marketplace.json の source が './' ではない: {entry.get('source')}")
        meta = market.get("metadata")
        meta_version = meta.get("version") if isinstance(meta, dict) else None
        if meta_version and meta_version != version:
            r.error(f"marketplace.json metadata.version {meta_version} が plugin.json {version} と不一致")
        r.ok("marketplace.json OK")
    return version


def check_skill(skill_dir: Path, r: Result) -> None:
    text = (skill_dir / "SKILL.md").read_text(encoding="utf-8")
    fm = parse_frontmatter(text)
    if fm is None:
        r.error("SKILL.md の frontmatter を解析できない")
        return
    name, desc = fm.get("name", ""), fm.get("description", "")
    if name != skill_dir.name:
        r.error(f"SKILL.md name '{name}' がフォルダ名 '{skill_dir.name}' と不一致")
    if not SKILL_NAME.match(name) or len(name) > 64:
        r.error("SKILL.md name は小文字英数字とハイフン、64 文字以内")
    if any(word in name for word in ("anthropic", "claude")):
        r.error("SKILL.md name に予約語（anthropic / claude）を含めない")
    if not desc or len(desc) > 1024:
        r.error(f"SKILL.md description は 1〜1024 文字（現在 {len(desc)}）")
    if re.search(r"<[^>]+>", desc):
        r.error("SKILL.md description に XML/HTML タグを含めない")
    extra = set(fm) - {"name", "description", "license", "metadata", "allowed-tools", "compatibility"}
    if extra:
        r.warn(f"SKILL.md frontmatter の未知のキー: {sorted(extra)}")
    lines = text.count("\n") + 1
    if lines > 500:
        r.warn(f"SKILL.md が長い（{lines} 行）: 詳細は references へ")
    r.ok(f"SKILL.md frontmatter OK（description {len(desc)} 文字）")

    body = FENCE_RE.sub("", text)
    mentioned = set(re.findall(r"`((?:references|scripts|templates)/[A-Za-z0-9_./-]+)`", body))
    for item in sorted(mentioned):
        target = skill_dir / item.rstrip("/")
        if not _is_within_root(skill_dir, target) or not target.exists():
            r.error(f"SKILL.md が存在しないファイルを参照: {item}")
    refs = sorted(p.name for p in (skill_dir / "references").glob("*.md"))
    if len(refs) != 9:
        r.error(f"references は 9 本必要（現在 {len(refs)}）")
    for ref in refs:
        if f"references/{ref}" not in text:
            r.warn(f"SKILL.md が references/{ref} に言及していない")
    r.ok(f"SKILL.md の参照パス {len(mentioned)} 件を確認")

    yaml_path = skill_dir / "agents" / "openai.yaml"
    if not yaml_path.is_file():
        r.error("agents/openai.yaml がない（Codex 用）")
    else:
        y = parse_simple_yaml(yaml_path.read_text(encoding="utf-8"))
        if not y.get("interface", {}).get("display_name"):
            r.error("openai.yaml interface.display_name がない")
        if not y.get("interface", {}).get("short_description"):
            r.error("openai.yaml interface.short_description がない")
        if y.get("policy", {}).get("allow_implicit_invocation") != "true":
            r.error("openai.yaml policy.allow_implicit_invocation が true ではない")
        unknown = set(y) - {"interface", "policy", "dependencies"}
        if unknown:
            r.warn(f"openai.yaml の未知のセクション: {sorted(unknown)}")
        r.ok("agents/openai.yaml OK")


def check_hooks(root: Path, r: Result) -> None:
    hooks_path = root / "hooks" / "hooks.json"
    if not hooks_path.is_file():
        r.warn("hooks/hooks.json がない（Claude Code 以外のパッケージなら問題なし）")
        return
    try:
        hooks = json.loads(hooks_path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError) as exc:
        r.error(f"hooks.json が不正な JSON: {exc}")
        return
    if not isinstance(hooks, dict):
        r.error("hooks.json のルートは JSON オブジェクトである必要がある")
        return
    hook_map = hooks.get("hooks")
    if hook_map is not None and not isinstance(hook_map, dict):
        r.error("hooks.json の hooks フィールドはオブジェクトである必要がある")
        return
    count = 0
    for event, groups in (hook_map or {}).items():
        if not isinstance(groups, list):
            r.error(f"hooks.json ({event}) のグループ一覧が配列ではない")
            continue
        for group in groups:
            if not isinstance(group, dict):
                continue
            sub_hooks = group.get("hooks")
            if not isinstance(sub_hooks, list):
                continue
            for hook in sub_hooks:
                if not isinstance(hook, dict):
                    continue
                cmd = hook.get("command", "")
                if not isinstance(cmd, str):
                    continue
                count += 1
                for path in re.findall(r"\$\{CLAUDE_PLUGIN_ROOT\}/([^\"'\s]+)", cmd):
                    target = root / path
                    if not _is_within_root(root, target) or target.is_symlink() or not target.is_file():
                        r.error(f"hooks.json ({event}) がプラグイン外のパスまたは存在しないファイルを参照: {path}")
    r.ok(f"hooks.json OK（{count} 個のフック）")


def check_agents(root: Path, r: Result) -> None:
    agents_dir = root / "agents"
    files = sorted(p for p in agents_dir.glob("*.md")) if agents_dir.is_dir() else []
    for p in files:
        fm = parse_frontmatter(p.read_text(encoding="utf-8"))
        if fm is None:
            r.error(f"{p.relative_to(root)} の frontmatter を解析できない")
            continue
        if fm.get("name") != p.stem:
            r.error(f"{p.relative_to(root)} name '{fm.get('name')}' がファイル名と不一致")
        if not fm.get("description"):
            r.error(f"{p.relative_to(root)} description がない")
    if files:
        r.ok(f"サブエージェント {len(files)} 体 OK")


def check_links(root: Path, r: Result) -> None:
    broken = 0
    for md in root.rglob("*.md"):
        if any(part in guard.SKIP_DIRS for part in md.parts) or md.is_symlink():
            continue
        try:
            raw = md.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            broken += 1
            r.error(f"Markdown 読み込みエラー: {md.relative_to(root)}: {exc}")
            continue
        text = FENCE_RE.sub("", raw)
        for target in LINK_RE.findall(text):
            if re.match(r"^(?:https?:|mailto:|#)", target) or target.startswith("<"):
                continue
            raw_path = urllib.parse.unquote(target.split("#", 1)[0].split("?", 1)[0])
            if not raw_path:
                continue
            resolved_target = md.parent / raw_path
            if not _is_within_root(root, resolved_target) or not resolved_target.exists():
                broken += 1
                r.error(f"リンク切れまたはプラグイン外参照: {md.relative_to(root)} → {target}")
    if not broken:
        r.ok("Markdown の相対リンクはすべて有効")


def check_layout_rules(root: Path, layout: str, r: Result) -> None:
    if (root / "CLAUDE.md").exists():
        r.error("プラグインのルートに CLAUDE.md を置かない")
    if layout == "claude-code":
        for name in ("GEMINI.md", "AGENTS.md"):
            if (root / name).exists():
                r.error(f"Claude Code パッケージのルートに {name} を置かない")
    for py in root.rglob("*.py"):
        if any(part in guard.SKIP_DIRS for part in py.parts) or py.is_symlink():
            continue
        try:
            # Pure in-memory syntax check: avoids creating __pycache__/*.pyc inside plugin trees.
            compile(py.read_text(encoding="utf-8"), str(py), "exec")
        except (SyntaxError, ValueError, OSError, UnicodeDecodeError) as exc:
            r.error(f"Python の構文エラー: {py.relative_to(root)}: {exc}")
    for sh in root.rglob("*.sh"):
        if any(part in guard.SKIP_DIRS for part in sh.parts) or sh.is_symlink():
            continue
        try:
            first_line = sh.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            r.error(f"シェルスクリプト読み込みエラー: {sh.relative_to(root)}: {exc}")
            continue
        if not first_line.startswith("#!"):
            r.error(f"シェルスクリプトに shebang がない: {sh.relative_to(root)}")
    findings = [f for f in guard.scan_tree(root) if f.severity == "block"]
    for f in findings:
        r.error(f"秘密情報の疑い: {f.render()}")
    if not findings:
        r.ok("秘密情報・署名鍵ファイルなし")


def check_versions(root: Path, version: Optional[str], r: Result) -> None:
    if not version:
        return
    for doc in (root / "docs" / "MANUAL_JA.md", root / "README.md"):
        if doc.is_file() and version not in doc.read_text(encoding="utf-8"):
            r.warn(f"{doc.relative_to(root)} にバージョン {version} の記載がない")


def run_claude_cli(root: Path, r: Result) -> None:
    claude = shutil.which("claude")
    if not claude:
        r.warn("claude CLI が見つからないため `claude plugin validate --strict` は未実行")
        return
    try:
        proc = subprocess.run([claude, "plugin", "validate", "--strict", str(root)], capture_output=True, text=True, timeout=120)
    except (subprocess.TimeoutExpired, OSError) as exc:
        r.error(f"claude plugin validate --strict 実行失敗: {exc}")
        return
    if proc.returncode == 0:
        r.ok("claude plugin validate --strict: 合格")
    else:
        r.error("claude plugin validate --strict 不合格:\n" + (proc.stdout + proc.stderr).strip())


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--root", type=Path, default=SCRIPT_DIR.parent.parent.parent, help="plugin root (default: this source tree)")
    parser.add_argument("--layout", choices=("plugin", "claude-code", "antigravity", "skills-only"), default="plugin")
    parser.add_argument("--claude-cli", action="store_true", help="also run `claude plugin validate --strict`")
    args = parser.parse_args(argv)

    root = args.root.resolve()
    r = Result()
    skill_dir = find_skill_dir(root)
    if skill_dir is None:
        print(f"ERROR: {root} に skills/{SKILL_DIR_NAME}/SKILL.md も .agents/skills/{SKILL_DIR_NAME}/SKILL.md もない")
        return 1
    version = check_manifests(root, r) if args.layout in ("plugin", "claude-code") else None
    check_skill(skill_dir, r)
    if args.layout in ("plugin", "claude-code", "antigravity"):
        check_hooks(root, r)
        check_agents(root, r)
    check_links(root, r)
    check_layout_rules(root, args.layout, r)
    check_versions(root, version, r)
    if args.claude_cli and args.layout in ("plugin", "claude-code"):
        run_claude_cli(root, r)

    for msg in r.passed:
        print(f"✅ {msg}")
    for msg in r.warnings:
        print(f"⚠️  {msg}")
    for msg in r.errors:
        print(f"❌ {msg}")
    print(f"validate_plugin_integrity: {len(r.errors)} error(s), {len(r.warnings)} warning(s) — {root}")
    return 1 if r.errors else 0


if __name__ == "__main__":
    sys.exit(main())
