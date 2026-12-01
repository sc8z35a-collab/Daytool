# はじめに読んでください（Google Antigravity 版）

## インストール

`.agents/skills/android-play-forge/` フォルダを、次のどちらかへコピーします。

- そのワークスペースだけ: `<ワークスペース>/.agents/skills/android-play-forge/`（旧 `.agent/skills/` も互換）
- すべてのワークスペース: `~/.gemini/config/skills/android-play-forge/`（旧 `~/.gemini/antigravity/skills/`）

このパッケージにはサブエージェント定義（`agents/`）と安全チェックフック定義（`hooks/hooks.json`）も同梱されています。エージェントの「Customizations」メニューでスキルが有効になっているか確認します。

## 使い方

「このプロジェクトをアンドロイドアプリにして」「Google Play 公開用にして」と頼みます。`GEMINI.md` に AI 向けの規約があります。対象ワークスペースに元からある `GEMINI.md` は上書きしないでください。

- **ZIP をチャットに添付してすぐ試す場合**: フックは自動発火しないため、Phase 3 で `guard_security_edit.py --scan`・`audit_android_security.py --strict`・`verify_forge_contracts.py` を必ず一括実行させてください。

詳しい説明は `docs/MANUAL_JA.md` を読んでください。
