# android-play-forge 2.2.0

Turn any project or GitHub repository into a commercial Google Play Android app **without losing any original feature**, then guide the owner through Web-console-only setup and deliver signed APK / AAB builds. Works with **Claude Code**, **OpenAI Codex** and **Google Antigravity** from a single source.

任意のプロジェクト／GitHub リポジトリを、元の機能・体験・アセットを落とさずに Google Play 商用 Android アプリへ変換する AI エージェント用プラグインです（日本語の説明書: `docs/MANUAL_JA.md`）。

## What it does

| Phase | Output |
| :-- | :-- |
| 0. Intake | target, environment, rights check, `.android-play-forge/state.json` |
| 1. Analysis | 7-domain classification, **Zero Feature Loss** inventory, licence gate |
| 2A. Toolchain | per-track versions re-verified from primary sources (no pre-releases) |
| 2B. Conversion | domain-specific port + fail-closed Google sign-in & Play Integrity + Cloudflare Worker gateway (Paid commercial baseline) + Play Billing v2 + RTDN + 6-layer security + long-term ops |
| 3. Gates | static audit (call-site wiring + placeholder check), secret scan, cross-language contract tests, unit tests, 16 KB, SBOM/OSV, compliance evidence |
| 4. Web setup guide | Google Cloud / Cloudflare / Play Console / GitHub steps, no commands |
| 5. Delivery | signed AAB + APK, checksums, mapping, evidence, runbooks, Japanese commercial law templates |

## Layout

```text
.claude-plugin/plugin.json, marketplace.json   Claude Code plugin + single-plugin marketplace
skills/android-play-forge/SKILL.md             orchestrator (shared by all three AIs)
skills/android-play-forge/agents/openai.yaml   Codex metadata (implicit invocation enabled)
skills/android-play-forge/references/01..09    verified stack, domains, auth/cloud, security, commerce, compliance, setup, release, operations
skills/android-play-forge/templates/           Worker (TypeScript), Kotlin security, Gradle config, CI, compliance docs (incl. Japanese SCT/PSA), workspace
skills/android-play-forge/scripts/             version check, audit, contract tests, guard, 16 KB/signing, compliance evidence, self-validation
agents/                                        subagents (architect / security auditor / cloud builder; bundled in Claude Code & Antigravity)
hooks/hooks.json                               Pre/PostToolUse safety guard (Write/Edit/MultiEdit/Bash)
AGENTS.md, GEMINI.md                           entry rules for Codex / Antigravity
docs/                                          manuals (JA/EN), prompt templates, per-AI quick starts
```

## Install

| AI | Permanent install | Explicit call |
| :-- | :-- | :-- |
| Claude Code | `claude plugin marketplace add <path-or-git-url>` → `claude plugin install android-play-forge@android-play-forge` (or `claude --plugin-dir <path>` for one session) | `/android-play-forge` |
| OpenAI Codex | copy `skills/android-play-forge/` to `~/.agents/skills/` (user) or `<repo>/.agents/skills/` (project) | `$android-play-forge` |
| Google Antigravity | copy `skills/android-play-forge/` to `<workspace>/.agents/skills/` or `~/.gemini/config/skills/` (Antigravity ZIP also ships `agents/` and `hooks/`) | ask in natural language |

Ready-made ZIPs (universal / Antigravity / Claude Code / Codex) are built by `scripts/package_plugin.py` in the DAYTOOL repository and can be saved or shared from the DAYTOOL Android app.

## Verified while building 2.2.0 (2026-11-30)

- Worker template: TypeScript 5.9 `tsc --noEmit` (0 errors) and 25 Vitest tests passing (atomic `JWT_KEYS_JSON`, refresh DPoP binding, fail-closed Play Integrity, Play Billing `productsv2` verify-before-acknowledge/consume, account delete + re-registration purchase recovery, RTDN webhook + Play API re-query, sharded audit chains, daily Cron pruning).
- Cross-language contracts (`scripts/verify_forge_contracts.py`): Kotlin ⇄ Worker ⇄ CI ⇄ Hooks ⇄ Setup Guide contracts verified.
- CI template: all GitHub Actions pinned to exact 40-char commit SHAs verified on 2026-11-30; Public-repo keystore generation blocked; GPG AES-256 encryption with dedicated passphrase; Gitleaks v8.30.1 scan added.
- Note on local verification limits: full Android Gradle compilation on real Android SDK / real-device Play Integrity & Billing E2E tests and `claude plugin validate` / `actionlint` must be run in an environment with Android SDK / those CLIs installed.

## Honest limits

- AI cannot issue certificates (MASA, ISO/IEC 27001, SOC 2). The plugin produces controls, reports and evidence that can be submitted to the real assessors.
- Google Play Console registration requires an adult (18+) account holder. Android Developer Verification rolls out globally from January 2027 (all install sources by March 2027).
- Commercial traffic requires Cloudflare Workers Paid (\$5/mo+) rather than Free tier limits.
- Versions are a dated snapshot: re-verify at Phase 2A.

## License

MIT (see `LICENSE`). Apps you generate are yours — no copyleft obligations come from this plugin.
