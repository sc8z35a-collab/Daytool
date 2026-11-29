# はじめに読んでください（統合版 / Universal）

このフォルダには、3 つの AI で使える android-play-forge 一式が入っています。

| 使う AI | 使うもの | 導入先 |
| :-- | :-- | :-- |
| Claude Code | このフォルダ全体（`.claude-plugin/`・`skills/`・`agents/`・`hooks/`） | `claude plugin marketplace add <このフォルダ>` → `claude plugin install android-play-forge@android-play-forge` |
| OpenAI Codex | `.agents/skills/android-play-forge/` | `~/.agents/skills/` または `<プロジェクト>/.agents/skills/` にコピー |
| Google Antigravity | `.agents/skills/android-play-forge/` | `<ワークスペース>/.agents/skills/` または `~/.gemini/config/skills/` にコピー |

## 設定なしで今すぐ使う

1. この ZIP を AI のチャットに添付します。
2. 「この ZIP を展開して START_HERE_JA.md と SKILL.md に従い、<対象プロジェクト> を android-play-forge でアプリ化して」と送ります。

AI 向けの指示: スキル本体は `skills/android-play-forge/SKILL.md`（`.agents/skills/android-play-forge/SKILL.md` も同じ内容）です。Phase 0 から順に従ってください。

詳しい説明は `docs/MANUAL_JA.md` を読んでください。
