# はじめに読んでください（Claude Code 版）

このフォルダは Claude Code のプラグインです（`claude plugin validate --strict` に合格する構成）。

## ずっと使う

```bash
claude plugin marketplace add <このフォルダのパス>
claude plugin install android-play-forge@android-play-forge
```

## 今回だけ使う

```bash
claude --plugin-dir <このフォルダのパス>
```

変換したいプロジェクトのフォルダで Claude Code を開き、「このプロジェクトをアプリ化して」または `/android-play-forge` と入力します。

- サブエージェント: `android-architect` / `enterprise-sec-auditor` / `cloud-infra-builder`
- 安全チェック: ファイル編集（`Write`/`Edit`/`MultiEdit`）とシェル実行（`Bash`）のたびに `hooks/hooks.json` が秘密情報・リポジトリ内への keystore 生成・平文通信・デバッグ署名などを検査します（Python 3 が必要）。
- ZIP をそのままチャットに添付する場合はフックが自動起動しないため、Phase 3 で `guard_security_edit.py --scan` と `verify_forge_contracts.py` を一括実行してください。

詳しい説明は `docs/MANUAL_JA.md` を読んでください。
