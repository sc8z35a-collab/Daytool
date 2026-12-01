# AGENTS.md — android-play-forge

This folder distributes the **android-play-forge** agent skill (OpenAI Codex, Google Antigravity and any agent that reads `AGENTS.md`).

## When to use

Use the skill when the user asks to turn a project or GitHub repository into an Android / Google Play app, e.g. 「このプロジェクトをアンドロイドアプリにして」「アプリ化して」「Google Play 公開用にして」「Android 商用アプリにして」, "convert this project into an Android app", "publish this to Google Play".

## How to run

1. Open the skill: `.agents/skills/android-play-forge/SKILL.md` (Codex / Antigravity layout) or `skills/android-play-forge/SKILL.md` (plugin layout). Follow it phase by phase; read each reference file the phase names.
2. Work inside the **target project**, keep state in `<TARGET>/.android-play-forge/`, and run the scripts from the skill folder.
3. Stop at Phase 4 and wait for the user to finish the Web-console steps.

## Non-negotiable rules

- Never drop an original feature, screen, algorithm or asset without the user's recorded approval.
- Never ship pre-release dependencies; re-verify versions with `scripts/check_latest_versions.py`; choose the toolchain per track (native / Flutter / Unity / Godot).
- Never ask for, print or commit secrets or keystores. Users enter secrets directly in GitHub / Cloudflare / Google Cloud.
- Never keep the release (upload) key in a cloud sandbox, and never generate a keystore on a Public repository: sign in GitHub Actions (Private repo GPG-encrypted first-time generation or local `keytool` + Secrets) unless running on the user's own machine.
- Keep Play Integrity, signing certificate verification, and Play Billing account verification fail-closed in production builds.
- Check licences and ownership before converting someone else's repository.
- No hard-coded certificate pins. `FLAG_SECURE` only on sensitive screens. Never delete user-created data in security responses.
- Report test/build results truthfully; say "not run" when a check could not run. Run `scripts/guard_security_edit.py --scan` and `scripts/verify_forge_contracts.py` in Phase 3 since Codex does not execute Claude Code hooks automatically.

## Installing permanently

- Codex: copy `.agents/skills/android-play-forge/` to `~/.agents/skills/` (all repos) or to `<repo>/.agents/skills/` (one repo). Explicit call: `$android-play-forge`.
- Antigravity: copy it to `<workspace>/.agents/skills/` or `~/.gemini/config/skills/`.
- Do **not** overwrite the target project's own `AGENTS.md`; append a one-line pointer instead if wanted.
