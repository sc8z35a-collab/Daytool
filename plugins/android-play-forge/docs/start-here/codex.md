# はじめに読んでください（OpenAI Codex 版）

## インストール

`.agents/skills/android-play-forge/` フォルダを、次のどちらかへコピーします。

- すべてのリポジトリで使う: `~/.agents/skills/android-play-forge/`
- 1 つのリポジトリだけ: `<リポジトリ>/.agents/skills/android-play-forge/`

Codex を再起動すると読み込まれます（`/skills` で確認できます）。

## 使い方

- 自然に頼む: 「このプロジェクトを Google Play 公開用のアプリにして」（`agents/openai.yaml` で自動呼び出しが有効）
- 明示的に呼ぶ: `$android-play-forge`
- 検査の徹底: Codex には編集時自動フックがないため、Phase 3 で必ず `guard_security_edit.py --scan`・`audit_android_security.py --strict`・`verify_forge_contracts.py` を一括実行させてください。

対象リポジトリに元からある `AGENTS.md` は上書きしないでください（この ZIP の `AGENTS.md` は参考用です）。

詳しい説明は `docs/MANUAL_JA.md` を読んでください。
