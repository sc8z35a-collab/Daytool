#!/usr/bin/env python3
"""android-play-forge safety guard.

Detects (and in hook mode blocks) changes that must never reach a commercial Android build:
  * hard-coded secrets (private keys, cloud/API tokens, literal signing passwords)
  * cleartext traffic enabled in the manifest or the network security config
  * user-installed CAs trusted in release network security config
  * android:debuggable / isDebuggable in release
  * release builds signed with the debug key
Warns about hard-coded certificate pins (they break when Cloudflare & co. rotate certificates).

Modes:
  --hook pre    Claude Code PreToolUse  (stdin JSON). Exit 2 + stderr blocks the edit.
  --hook post   Claude Code PostToolUse (stdin JSON). Exit 2 + stderr feeds findings back.
  --scan DIR    Scan a project tree (CI / other AIs). Exit 1 when a blocking finding exists.
  --file PATH   Scan one file.

Fails open on internal errors in hook mode (never wedges the editor). A line containing
"android-play-forge: allow-secret" is ignored (use only for documented test fixtures).
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Optional

ALLOW_MARKER = "android-play-forge: allow-secret"
MAX_BYTES = 2 * 1024 * 1024
SKIP_DIRS = {
    ".git", ".gradle", ".idea", "build", "node_modules", ".dart_tool", "Pods", ".wrangler",
    "dist", ".venv", "venv", "__pycache__", ".pub-cache", ".cxx", ".externalNativeBuild",
}
TEXT_SUFFIXES = {
    ".kt", ".kts", ".java", ".gradle", ".xml", ".json", ".jsonc", ".yaml", ".yml", ".toml", ".properties",
    ".dart", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".py", ".sh", ".env", ".cfg", ".ini", ".txt",
    ".md", ".swift", ".m", ".c", ".cc", ".cpp", ".h", ".hpp", ".rs", ".go", ".rb", ".php", ".cs",
    ".gd", ".tscn", ".tres", ".vars", ".example", ".html", ".css", ".plist",
}
SECRET_FILE_NAMES = {"key.properties", ".dev.vars", "google-services.json", "service-account.json"}


@dataclass
class Finding:
    rule: str
    severity: str  # "block" | "warn"
    message: str
    path: str
    line: int

    def render(self) -> str:
        return f"[{self.severity.upper()}] {self.rule}: {self.message} ({self.path}:{self.line})"


SECRET_RULES: list[tuple[str, str, re.Pattern[str]]] = [
    ("private-key", "block", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----\s*(?:\\n|\r?\n)?\s*[A-Za-z0-9+/=]{40,}")),
    ("aws-access-key", "block", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("google-api-key", "block", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("github-token", "block", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})\b")),
    ("slack-token", "block", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b")),
    ("stripe-live-key", "block", re.compile(r"\b(?:sk|rk)_live_[A-Za-z0-9]{20,}\b")),
    ("openai-key", "block", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{40,}\b")),
    ("anthropic-key", "block", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{30,}\b")),
    ("service-account-json", "block", re.compile(r'"type"\s*:\s*"service_account"[\s\S]{0,4000}"private_key"\s*:\s*"-----BEGIN')),
    ("literal-signing-password", "block", re.compile(r"\b(?:storePassword|keyPassword)\s*(?:=|:|\s)\s*[\"'](?![\"'])(?!\$)(?!\{\{)[^\"'\n]{4,}[\"']")),
    ("literal-jwt-secret", "block", re.compile(r"\b(?:JWT_SECRET(?:_CURRENT|_PREVIOUS)?|JWT_KEYS_JSON)\s*[=:]\s*[\"'][^\"'\n{}$]{16,}[\"']")),
    ("literal-backend-secret", "block", re.compile(r"\b(?:ACCOUNT_ID_PEPPER|RTDN_WEBHOOK_SECRET|ADMIN_TOKEN|KEYSTORE_ARTIFACT_PASSPHRASE)\s*[=:]\s*[\"'](?![\"'])(?!\$)(?!\{\{)[^\"'\n]{16,}[\"']")),
]

PLACEHOLDER_HINTS = ("example", "placeholder", "changeme", "your-", "your_", "dummy", "test-", "xxxx", "{{", "with-at-least-", "-chars-min")


def _line_of(text: str, index: int) -> int:
    return text.count("\n", 0, index) + 1


def _looks_like_placeholder(snippet: str) -> bool:
    low = snippet.lower()
    return any(h in low for h in PLACEHOLDER_HINTS)


def scan_secrets(text: str, path: str) -> list[Finding]:
    findings: list[Finding] = []
    lines = text.splitlines()
    for rule, severity, pattern in SECRET_RULES:
        for m in pattern.finditer(text):
            line_no = _line_of(text, m.start())
            line = lines[line_no - 1] if 0 < line_no <= len(lines) else ""
            if ALLOW_MARKER in line:
                continue
            if rule in ("literal-signing-password", "literal-jwt-secret", "literal-backend-secret") and _looks_like_placeholder(m.group(0)):
                continue
            if rule == "google-api-key" and path.replace("\\", "/").endswith("google-services.json"):
                # Firebase config keys are public identifiers: restrict them in Cloud Console instead.
                findings.append(Finding(rule, "warn", "google-services.json の API キーは公開前提です。Cloud Console で Android アプリ制限・API 制限を必ず設定してください", path, line_no))
                continue
            findings.append(Finding(rule, severity, "秘密情報をコード・設定に直書きしないでください（GitHub Secrets / Cloudflare Secrets / Secret Manager を使う）", path, line_no))
    if os.path.basename(path) == "key.properties":
        for m in re.finditer(r"^\s*(?:storePassword|keyPassword)\s*=\s*(\S+)", text, re.MULTILINE):
            if not _looks_like_placeholder(m.group(1)):
                findings.append(Finding("key-properties-password", "block", "key.properties に実パスワードを書かないでください（CI では GitHub Secrets、ローカルでは本人が手入力。Git には絶対に入れない）", path, _line_of(text, m.start())))
    return findings


def _is_debug_source(path: str) -> bool:
    p = path.replace("\\", "/")
    return bool(re.search(r"(?:^|/)src/(?:debug|androidTest|test)/", p))


def _strip_xml_comments(text: str) -> str:
    return re.sub(r"<!--[\s\S]*?-->", lambda mm: "\n" * mm.group(0).count("\n"), text)


def _strip_c_comments(text: str) -> str:
    """Replace // and /* ... */ comments with spaces/newlines while preserving line numbers and strings."""
    out: list[str] = []
    i, n = 0, len(text)
    in_str: Optional[str] = None
    while i < n:
        ch = text[i]
        if in_str is not None:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if ch == in_str:
                in_str = None
            i += 1
            continue
        if ch in ('"', "'"):
            in_str = ch
            out.append(ch)
            i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            while i < n and text[i] != "\n":
                out.append(" ")
                i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            out.append("  ")
            i += 2
            while i < n:
                if text[i] == "*" and i + 1 < n and text[i + 1] == "/":
                    out.append("  ")
                    i += 2
                    break
                out.append("\n" if text[i] == "\n" else " ")
                i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _balanced_block(text: str, start_brace: int) -> str:
    """Return balanced `{ ... }` slice ignoring braces inside comments and string literals."""
    depth, i, n = 0, start_brace, len(text)
    in_str: Optional[str] = None
    while i < n:
        ch = text[i]
        if in_str is not None:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == in_str:
                in_str = None
            i += 1
            continue
        if ch in ('"', "'"):
            in_str = ch
            i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            nl = text.find("\n", i + 2)
            i = n if nl < 0 else nl + 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            end_c = text.find("*/", i + 2)
            i = n if end_c < 0 else end_c + 2
            continue
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return text[start_brace: i + 1]
        i += 1
    return text[start_brace:]


def _release_block(text: str) -> Optional[tuple[int, str]]:
    """Extracts the `release { ... }` block inside `buildTypes { ... }`, avoiding `signingConfigs { release {`."""
    cleaned = _strip_c_comments(text)
    search_offset = 0
    scope = cleaned
    bt = re.search(r"\bbuildTypes\s*\{", cleaned)
    if bt:
        bt_body = _balanced_block(cleaned, bt.end() - 1)
        search_offset = bt.end() - 1
        scope = bt_body

    m = re.search(r"\b(?:getByName\(\s*[\"']release[\"']\s*\)|named\(\s*[\"']release[\"']\s*\)|release)\s*\{", scope)
    if not m:
        return None
    block = _balanced_block(scope, m.end() - 1)
    abs_start = search_offset + m.start()
    return abs_start, scope[m.start(): m.end() - 1] + block


def scan_android_config(text: str, path: str) -> list[Finding]:
    findings: list[Finding] = []
    name = os.path.basename(path)
    debug_src = _is_debug_source(path)

    if name == "AndroidManifest.xml" and not debug_src:
        xml_body = _strip_xml_comments(text)
        for m in re.finditer(r'android:usesCleartextTraffic\s*=\s*["\']true["\']', xml_body, re.IGNORECASE):
            findings.append(Finding("cleartext-manifest", "block", "平文 HTTP を許可しないでください（Network Security Config で cleartextTrafficPermitted=false）", path, _line_of(xml_body, m.start())))
        for m in re.finditer(r'android:debuggable\s*=\s*["\']true["\']', xml_body, re.IGNORECASE):
            findings.append(Finding("debuggable-manifest", "block", "本番マニフェストに android:debuggable=\"true\" は禁止です", path, _line_of(xml_body, m.start())))

    if name.endswith(".xml") and "network-security-config" in text and not debug_src:
        xml_body = _strip_xml_comments(text)
        body = re.sub(r"<debug-overrides\b[^>]*>[\s\S]*?</debug-overrides>", lambda mm: "\n" * mm.group(0).count("\n"), xml_body)
        for m in re.finditer(r'cleartextTrafficPermitted\s*=\s*["\']true["\']', body, re.IGNORECASE):
            findings.append(Finding("cleartext-nsc", "block", "cleartextTrafficPermitted=\"true\" は禁止です（必要ならデバッグ専用の src/debug に置く）", path, _line_of(body, m.start())))
        for m in re.finditer(r'<certificates\b[^>]*\bsrc\s*=\s*["\']user["\']', body, re.IGNORECASE):
            findings.append(Finding("user-ca-trusted", "block", "リリースでユーザー追加 CA を信頼しないでください（MITM の入口になる）", path, _line_of(body, m.start())))
        for m in re.finditer(r"<pin-set\b", body, re.IGNORECASE):
            findings.append(Finding("hardcoded-pin", "warn", "ハードコードの証明書ピンは Cloudflare 等の自動証明書更新で通信断を招きます（CT＋ECH＋デバイス署名で守る）", path, _line_of(body, m.start())))

    if name in ("build.gradle", "build.gradle.kts"):
        block = _release_block(text)
        if block:
            offset, rel = block
            for m in re.finditer(
                r'signingConfig\s*(?:=\s*)?signingConfigs(?:\.(?:getByName|named|findByName)\(\s*["\']debug["\']\s*\)|\[\s*["\']debug["\']\s*\]|\.debug\b)',
                rel,
            ):
                findings.append(Finding("debug-signing-release", "block", "release をデバッグ鍵で署名しないでください（署名情報がなければビルドを失敗させる）", path, _line_of(text, offset + m.start())))
            for m in re.finditer(r"\b(?:isDebuggable\s*=\s*true|debuggable\s+true)\b", rel):
                findings.append(Finding("debuggable-release", "block", "release で debuggable を有効にしないでください", path, _line_of(text, offset + m.start())))

    pin_match = re.search(r"CertificatePinner\.Builder\(\)\s*\.\s*add\(|\bsha256/[A-Za-z0-9+/=]{43,44}", text)
    if pin_match:
        findings.append(Finding("hardcoded-pin", "warn", "ハードコードの証明書ピンは証明書の自動更新で通信断を招きます", path, _line_of(text, pin_match.start())))
    return findings


def scan_bash_command(command: str) -> list[Finding]:
    findings = [f for f in scan_secrets(command, "<bash>") if f.severity == "block"]
    # Block writing keystores into the repository tree (allow clean /tmp or $RUNNER_TEMP without .. traversal).
    for m in re.finditer(
        r"(?:-keystore\s+|[>]{1,2}\s*|tee\s+(?:-a\s+)?)['\"]?([^\s'\"|;&]+\.(?:jks|keystore|p12)\b|[^\s'\"|;&]*release_keystore_base64\.txt\b)",
        command,
    ):
        target = m.group(1)
        is_allowed_tmp = (
            (target.startswith("/tmp/") or target.startswith("$RUNNER_TEMP/") or target.startswith("${RUNNER_TEMP}/"))
            and ".." not in target.split("/")
        )
        if not is_allowed_tmp:
            findings.append(Finding("bash-keystore-write", "block", f"リポジトリ内へ署名鍵ファイルを書き込むコマンドをブロックしました: {target}", "<bash>", 1))
    # Block injecting cleartext/debuggable/user-CA flags directly via shell redirection/sed into release configs.
    if re.search(
        r'usesCleartextTraffic\s*=\s*["\']true["\']|cleartextTrafficPermitted\s*=\s*["\']true["\']|android:debuggable\s*=\s*["\']true["\']|<certificates\b[^>]*\bsrc\s*=\s*["\']user["\']',
        command,
        re.IGNORECASE,
    ):
        findings.append(Finding("bash-insecure-android-config", "block", "シェル経由で平文 HTTP や debuggable=true を書き込まないでください", "<bash>", 1))
    return findings


def scan_text(text: str, path: str) -> list[Finding]:
    return scan_secrets(text, path) + scan_android_config(text, path)


def is_text_candidate(path: Path) -> bool:
    return path.suffix.lower() in TEXT_SUFFIXES or path.name in SECRET_FILE_NAMES or path.name in ("AndroidManifest.xml", "Dockerfile")


def scan_file(path: Path, display: Optional[str] = None) -> list[Finding]:
    try:
        if path.is_symlink() or not path.is_file():
            return []
        if path.stat().st_size > MAX_BYTES:
            return []
        data = path.read_bytes()
    except OSError:
        return []
    if b"\x00" in data[:4096]:
        return []
    return scan_text(data.decode("utf-8", "replace"), display or str(path))


def iter_files(root: Path) -> Iterable[Path]:
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not Path(dirpath, d).is_symlink()]
        for fn in filenames:
            p = Path(dirpath, fn)
            if not p.is_symlink() and is_text_candidate(p):
                yield p


def scan_tree(root: Path) -> list[Finding]:
    findings: list[Finding] = []
    for p in iter_files(root):
        findings.extend(scan_file(p, str(p.relative_to(root))))
    # Committed signing material is always blocking.
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not Path(dirpath, d).is_symlink()]
        for fn in filenames:
            if fn.endswith((".jks", ".keystore", ".p12")) or fn == "release_keystore_base64.txt":
                rel = str(Path(dirpath, fn).relative_to(root))
                findings.append(Finding("keystore-in-tree", "block", "署名鍵ファイルをリポジトリに置かないでください", rel, 1))
    return findings


def _hook_content(payload: object) -> tuple[str, str, str]:
    if not isinstance(payload, dict):
        return "", "", ""
    raw_input = payload.get("tool_input")
    tool_input = raw_input if isinstance(raw_input, dict) else {}
    tool = str(payload.get("tool_name") or "")
    if tool == "Bash":
        return tool, "<bash>", str(tool_input.get("command") or "")
    path = str(tool_input.get("file_path") or tool_input.get("path") or "")
    if tool == "Write":
        return tool, path, str(tool_input.get("content") or "")
    if tool == "Edit":
        return tool, path, str(tool_input.get("new_string") or "")
    if tool == "MultiEdit":
        raw_edits = tool_input.get("edits")
        edits = [e for e in raw_edits if isinstance(e, dict)] if isinstance(raw_edits, list) else []
        return tool, path, "\n".join(str(e.get("new_string") or "") for e in edits)
    return tool, path, ""


def run_hook(mode: str) -> int:
    try:
        payload = json.load(sys.stdin)
    except (json.JSONDecodeError, ValueError):
        return 0  # fail open
    try:
        tool, path, content = _hook_content(payload)
        if tool == "Bash":
            if mode != "pre" or not content:
                return 0
            findings = scan_bash_command(content)
        else:
            if not path:
                return 0
            if mode == "pre":
                # Scan only what is being written; block on blocking findings.
                findings = [f for f in scan_text(content, path) if f.severity == "block"]
                fname = Path(path).name
                if fname.endswith((".jks", ".keystore", ".p12")) or fname == "release_keystore_base64.txt":
                    findings.append(Finding("keystore-in-tree", "block", "署名鍵ファイルを書き込まないでください", path, 1))
            else:
                p = Path(path)
                findings = scan_file(p, path) if p.is_file() else []
        if not findings:
            return 0
        header = "android-play-forge guard: " + ("この変更をブロックしました。" if mode == "pre" else "編集後のファイルに問題があります。")
        print(header + "\n" + "\n".join(f.render() for f in findings), file=sys.stderr)
        return 2
    except Exception as exc:  # noqa: BLE001 — never wedge the editor
        print(f"android-play-forge guard internal error (ignored): {exc}", file=sys.stderr)
        return 0


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--hook", choices=("pre", "post"))
    group.add_argument("--scan", type=Path, metavar="DIR")
    group.add_argument("--file", type=Path)
    parser.add_argument("--json", action="store_true", help="machine-readable output for --scan/--file")
    args = parser.parse_args(argv)

    if args.hook:
        return run_hook(args.hook)
    if args.scan is not None:
        if not args.scan.is_dir():
            print(f"android-play-forge guard: directory not found: {args.scan}", file=sys.stderr)
            return 2
        findings = scan_tree(args.scan)
    else:
        if not args.file.is_file():
            print(f"android-play-forge guard: file not found: {args.file}", file=sys.stderr)
            return 2
        findings = scan_file(args.file)
    if args.json:
        print(json.dumps([f.__dict__ for f in findings], ensure_ascii=False, indent=2))
    else:
        for f in findings:
            print(f.render())
        blocking = sum(f.severity == "block" for f in findings)
        print(f"android-play-forge guard: {len(findings)} finding(s), {blocking} blocking")
    return 1 if any(f.severity == "block" for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
