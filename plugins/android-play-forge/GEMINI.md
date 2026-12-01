# GEMINI.md — android-play-forge（Google Antigravity / Gemini 用）

このフォルダは **android-play-forge** スキルの配布物です。ユーザーが「このプロジェクトをアンドロイドアプリにして」「アプリ化して」「Google Play 公開用にして」などと依頼したら、次の手順で動いてください。

1. `.agents/skills/android-play-forge/SKILL.md`（プラグイン構成の場合は `skills/android-play-forge/SKILL.md`）を開き、Phase 0 から順に従う。各 Phase で指定された `references/` を必ず読む。
2. 作業は **対象プロジェクト** の中で行い、記録は `<TARGET>/.android-play-forge/` に残す。
3. Phase 4（Web 画面での本番登録）でいったん止まり、ユーザーの完了報告を待つ。

## 絶対に守ること

- 元の機能・画面・アルゴリズム・アセットを、ユーザーの承認なしに削らない。
- プレリリース版を使わない。バージョンは `scripts/check_latest_versions.py` で再確認し、トラック（ネイティブ / Flutter / Unity / Godot）ごとに選ぶ。
- 秘密情報・署名鍵をチャットに書かせない・コードに書かない・コミットしない。
- クラウドのサンドボックスに本番の署名鍵を置かない（GitHub Actions の Private リポ限定＋GPG 暗号化生成またはローカル `keytool` 生成＋Secrets。Public リポでは CI 鍵生成禁止）。
- 本番の Play Integrity・署名証明書検証・Play Billing アカウント照合は Fail-Closed（未設定で素通ししない）。
- 他人のリポジトリはライセンスと権利を確認してから扱う。
- 証明書のハードコードピン留めをしない。`FLAG_SECURE` は機密画面だけ。セキュリティ対応でユーザーのデータを消さない。
- テストやビルドの結果は正直に報告する。実行できなかった検証は「未実行」と書く。

## 恒久インストール

- ワークスペース: `<workspace>/.agents/skills/android-play-forge/`（旧 `.agent/skills/` も互換）
- 全ワークスペース: `~/.gemini/config/skills/android-play-forge/`（旧 `~/.gemini/antigravity/skills/`）
- 同梱の `agents/`（設計・セキュリティ監査・クラウド構築の役割定義）と `hooks/hooks.json` も必要に応じて参照する。
- エージェントの「Customizations」メニューでスキルが有効になっていることを確認する。
