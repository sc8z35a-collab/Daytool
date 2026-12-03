#!/usr/bin/env python3
"""Generate a compliance evidence matrix (OWASP MASVS v2.1 / Google Play MASA / ISO/IEC 27001:2022 /
SOC 2 TSC) from the android-play-forge static audit.

Usage:
  python3 generate_compliance_evidence.py --project <DIR> --output evidence.md [--audit-json audit.json]

The matrix separates (a) controls verified automatically from code, (b) controls that failed,
and (c) controls that need human evidence (organisational, runtime, lab testing). It is a
submission aid — it does not certify anything and must not be presented as a certificate.
"""
from __future__ import annotations

import argparse
import datetime as _dt
import json
import os
import sys
import tempfile
from pathlib import Path
from typing import Optional

sys.path.insert(0, str(Path(__file__).resolve().parent))
import audit_android_security as audit  # noqa: E402

# control id → (title, MASVS, ISO 27001:2022 Annex A, SOC 2 TSC, audit id prefixes)
CONTROLS: list[tuple[str, str, str, str, str, tuple[str, ...]]] = [
    ("C-01", "最新プラットフォーム水準（targetSdk・16 KB・プレリリース排除）", "MASVS-CODE-1/3", "A.8.8, A.8.9", "CC7.1", ("code.target_sdk", "code.prerelease_deps", "sixteen_kb.")),
    ("C-02", "R8 による縮小・難読化", "MASVS-RESILIENCE-3", "A.8.28", "CC8.1", ("resilience.r8", "resilience.shrink")),
    ("C-03", "リリース署名の厳格化（デバッグ鍵禁止・debuggable 禁止）", "MASVS-RESILIENCE-1/2", "A.8.32", "CC8.1", ("resilience.strict_signing", "resilience.debug-signing-release", "resilience.debuggable-release", "platform.debuggable-manifest")),
    ("C-04", "バックアップ・端末移行からの秘密除外", "MASVS-STORAGE-2", "A.8.12", "C1.1", ("storage.allow_backup",)),
    ("C-05", "通信の保護（平文禁止・ユーザー CA 不信頼・ピン無し）", "MASVS-NETWORK-1/2", "A.8.20, A.8.21", "CC6.7", ("network.",)),
    ("C-06", "公開コンポーネントの最小化", "MASVS-PLATFORM-1", "A.8.9", "CC6.1", ("platform.exported",)),
    ("C-07", "WebView の安全な利用", "MASVS-PLATFORM-2", "A.8.26", "CC6.6", ("platform.webview",)),
    ("C-08", "機密画面の保護（FLAG_SECURE の範囲）", "MASVS-PLATFORM-3", "A.8.12", "C1.1", ("platform.flag_secure", "android17.content_capture")),
    ("C-09", "暗号の適切な利用", "MASVS-CRYPTO-1/2", "A.8.24", "CC6.1", ("crypto.",)),
    ("C-10", "秘密情報の非埋め込み・署名鍵の非コミット", "MASVS-STORAGE-1", "A.5.17, A.8.12", "CC6.1", ("secrets.",)),
    ("C-11", "OSS ライセンス遵守（コピーレフト管理）", "MASVS-CODE-3", "A.5.32", "CC2.3", ("license.",)),
    ("C-12", "強固な認証（Google 認証・短寿命トークン・ローテーション）", "MASVS-AUTH-1/2", "A.8.5", "CC6.1, CC6.2", ("feature.google_auth",)),
    ("C-13", "改ざん検知・端末完全性（Play Integrity）", "MASVS-RESILIENCE-1/4", "A.8.7", "CC6.8", ("feature.play_integrity",)),
    ("C-14", "侵害時の封じ込め（Kill Switch・最小版・強制更新）", "MASVS-CODE-2", "A.5.26, A.8.8", "CC7.4", ("feature.remote_control", "feature.forced_update")),
    ("C-15", "データ削除の権利（アプリ内＋Web）", "MASVS-PRIVACY-3", "A.5.34", "P4.2", ("feature.account_deletion",)),
    ("C-16", "サーバー基盤（ゲートウェイ・監査ログ）", "MASVS-AUTH / NETWORK", "A.8.15, A.8.16", "CC7.2", ("feature.cloudflare_worker",)),
]

# Controls whose audit rules only report problems: no finding means "no risky pattern found".
NEGATIVE_CHECK_CONTROLS = {"C-07", "C-09"}
SEVERITY_ORDER = {"FAIL": 0, "WARN": 1, "INFO": 2, "PASS": 3}

HUMAN_CONTROLS = [
    ("H-01", "実行時の動的テスト（MASTG の動的テスト、侵入テスト、改ざん耐性の実機確認）", "MASVS 全般", "A.8.29", "CC7.1"),
    ("H-02", "サーバー側設定の確認（WAF・レート制限・Secrets・最小権限のサービスアカウント）", "MASVS-NETWORK / AUTH", "A.8.9, A.5.15", "CC6.1, CC6.6"),
    ("H-03", "インシデント対応手順の整備と年 1 回以上の訓練記録", "—", "A.5.24〜A.5.28", "CC7.3〜CC7.5"),
    ("H-04", "バックアップと復旧訓練の記録", "—", "A.8.13, A.5.30", "A1.2, A1.3"),
    ("H-05", "アクセス権の定期レビュー（Play Console・Cloudflare・GCP・GitHub）", "—", "A.5.18", "CC6.2, CC6.3"),
    ("H-06", "委託先管理（Cloudflare・Google・SDK 提供者）", "—", "A.5.19〜A.5.22", "CC9.2"),
    ("H-07", "方針・リスクアセスメント・教育・人的統制", "—", "A.5.1, A.6.3, 6.1（本文）", "CC1.x, CC3.x"),
    ("H-08", "Data safety 申告と実際のデータ収集の一致確認", "MASVS-PRIVACY-1/2", "A.5.34", "P1.1"),
]


def _md_cell(value: str) -> str:
    return value.replace("|", "\\|").replace("\r", " ").replace("\n", " ")


def _write_text_atomic(path: Path, text: str) -> None:
    if path.is_symlink():
        raise ValueError(f"Refusing to overwrite symlink output path: {path}")
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, path)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def evaluate(checks: list[dict], prefixes: tuple[str, ...]) -> tuple[str, list[dict]]:
    related = [
        c for c in checks
        if isinstance(c, dict) and isinstance(c.get("id"), str) and any(c["id"].startswith(p) for p in prefixes)
    ]
    related.sort(key=lambda c: (SEVERITY_ORDER.get(str(c.get("status", "")), 99), str(c.get("id", ""))))
    if not related:
        return "📝", related
    statuses = {c.get("status") for c in related}
    if "FAIL" in statuses:
        return "❌", related
    if "WARN" in statuses:
        return "⚠️", related
    if "PASS" in statuses:
        return "✅", related
    return "📝", related


def build(project: Path, audit_json: Optional[Path]) -> str:
    if audit_json is not None:
        if not audit_json.is_file():
            raise FileNotFoundError(f"--audit-json file does not exist: {audit_json}")
        data = json.loads(audit_json.read_text(encoding="utf-8"))
        if not isinstance(data, dict) or not isinstance(data.get("checks"), list):
            raise ValueError(f"Malformed audit JSON (expected object with 'checks' list): {audit_json}")
    else:
        if not project.is_dir():
            raise FileNotFoundError(f"--project directory does not exist: {project}")
        rep = audit.run_audit(project, audit.DEFAULT_EXCLUDES)
        data = {**audit.asdict(rep), "summary": rep.summary()}
    checks = [c for c in data["checks"] if isinstance(c, dict)]
    summary = data.get("summary")
    if not isinstance(summary, dict):
        summary = {k: sum(1 for c in checks if c.get("status") == k) for k in ("FAIL", "WARN", "PASS", "INFO")}
    now = _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds")

    lines = [
        "# 適合証跡マトリクス（MASVS v2.1 / Google Play MASA / ISO/IEC 27001:2022 / SOC 2）",
        "",
        f"- 対象: `{_md_cell(str(data.get('project', project)))}` / 生成: {now} / 監査: {_md_cell(str(data.get('generated_at', '')))}",
        f"- 監査結果: FAIL {summary.get('FAIL', 0)} / WARN {summary.get('WARN', 0)} / PASS {summary.get('PASS', 0)} / INFO {summary.get('INFO', 0)}",
        "",
        "> これは第三者認証ではありません。審査機関・監査人・App Defense Alliance 認定ラボへ提出する技術的証跡の整理です。",
        "> ✅ 自動確認済み / ⚠️ 要確認 / ❌ 要対応 / 📝 自動では確認できない（人の証跡が必要）",
        "",
        "## 1. 技術的統制（コードから自動確認）",
        "",
        "| ID | 統制 | MASVS | ISO 27001 附属書 A | SOC 2 | 判定 | 根拠（監査 ID → 場所） |",
        "| :-- | :-- | :-- | :-- | :-- | :-: | :-- |",
    ]
    for cid, title, masvs, iso, soc, prefixes in CONTROLS:
        mark, related = evaluate(checks, prefixes)
        if not related and cid in NEGATIVE_CHECK_CONTROLS:
            mark, evidence = "✅", "危険なパターンの検出なし（静的解析）"
        else:
            shown = [
                f"{_md_cell(str(c.get('status', '')))} `{_md_cell(str(c.get('id', '')))}`"
                + (f" → `{_md_cell(str(c['location']))}`" if c.get("location") else "")
                for c in related[:4]
            ]
            if len(related) > 4:
                shown.append(f"… (+{len(related) - 4})")
            evidence = "<br>".join(shown) or "該当する監査項目なし"
        lines.append(f"| {cid} | {title} | {masvs} | {iso} | {soc} | {mark} | {evidence} |")

    lines += [
        "",
        "## 2. 人が証跡を用意する統制",
        "",
        "| ID | 統制 | MASVS | ISO 27001 | SOC 2 | 証跡の例 |",
        "| :-- | :-- | :-- | :-- | :-- | :-- |",
    ]
    examples = {
        "H-01": "MASTG 動的テストの記録、ラボ評価報告書",
        "H-02": "ダッシュボードのスクリーンショット、設定のエクスポート",
        "H-03": "INCIDENT_RESPONSE_PLAYBOOK.md、訓練の議事録",
        "H-04": "復旧テストの記録（日時・所要時間）",
        "H-05": "棚卸し記録（四半期）",
        "H-06": "契約・SLA・評価記録",
        "H-07": "方針文書、教育記録",
        "H-08": "SDK ごとのデータ収集一覧と Data safety の対応表",
    }
    for hid, title, masvs, iso, soc in HUMAN_CONTROLS:
        lines.append(f"| {hid} | {title} | {masvs} | {iso} | {soc} | {examples[hid]} |")

    fails = [c for c in checks if c.get("status") == "FAIL"]
    lines += ["", "## 3. 要対応（FAIL）", ""]
    if fails:
        for c in fails:
            rem = _md_cell(str(c.get("remediation") or c.get("detail") or ""))
            lines.append(f"- `{_md_cell(str(c.get('id', '')))}` {_md_cell(str(c.get('title', '')))} — {rem}")
    else:
        lines.append("- なし")
    lines += [
        "",
        "## 4. 提出時の注意",
        "",
        "- Google Play の「独立したセキュリティ審査」表示には、App Defense Alliance の認定ラボでの評価（MASA）が必要。",
        "- ISO/IEC 27001 認証・SOC 2 報告書は、認証機関・監査法人の審査が必要（Type II は一定期間の運用証跡）。",
        "- 📝 の項目を空欄のまま提出しない。",
    ]
    return "\n".join(lines) + "\n"


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--project", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--audit-json", type=Path, help="reuse an existing audit_android_security.py --json report")
    args = parser.parse_args(argv)
    try:
        md = build(args.project.resolve(), args.audit_json)
        _write_text_atomic(args.output, md)
    except (FileNotFoundError, ValueError, json.JSONDecodeError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(f"evidence written: {args.output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
