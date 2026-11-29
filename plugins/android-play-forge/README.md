# android-play-forge 2.1.0

Turn any project or GitHub repository into a commercial Google Play Android app **without losing any original feature**, then guide the owner through Web-console-only setup and deliver signed APK / AAB builds. Works with **Claude Code**, **OpenAI Codex** and **Google Antigravity** from a single source.

任意のプロジェクト／GitHub リポジトリを、元の機能・体験・アセットを落とさずに Google Play 商用 Android アプリへ変換する AI エージェント用プラグインです（日本語の説明書: `docs/MANUAL_JA.md`）。

## What it does

| Phase | Output |
| :-- | :-- |
| 0. Intake | target, environment, rights check, `.android-play-forge/state.json` |
| 1. Analysis | 7-domain classification, **Zero Feature Loss** inventory, licence gate |
| 2A. Toolchain | per-track versions re-verified from primary sources (no pre-releases) |
| 2B. Conversion | domain-specific port + Google sign-in + Cloudflare Worker gateway + 6-layer security + billing + long-term ops |
| 3. Gates | static audit, secret scan, tests, 16 KB, SBOM/OSV, compliance evidence |
| 4. Web setup guide | Google Cloud / Cloudflare / Play Console / GitHub steps, no commands |
| 5. Delivery | signed AAB + APK, checksums, mapping, evidence, runbooks |

## Layout

```text
.claude-plugin/plugin.json, marketplace.json   Claude Code plugin + single-plugin marketplace
skills/android-play-forge/SKILL.md             orchestrator (shared by all three AIs)
skills/android-play-forge/agents/openai.yaml   Codex metadata (implicit invocation enabled)
skills/android-play-forge/references/01..09    verified stack, domains, auth/cloud, security, commerce, compliance, setup, release, operations
skills/android-play-forge/templates/           Worker (TypeScript), Kotlin security, Gradle config, CI, compliance docs, workspace
skills/android-play-forge/scripts/             version check, audit, guard, 16 KB/signing, compliance evidence, self-validation
agents/                                        Claude Code subagents (architect / security auditor / cloud builder)
hooks/hooks.json                               Claude Code Pre/PostToolUse safety guard
AGENTS.md, GEMINI.md                           entry rules for Codex / Antigravity
docs/                                          manuals (JA/EN), prompt templates, per-AI quick starts
```

## Install

| AI | Permanent install | Explicit call |
| :-- | :-- | :-- |
| Claude Code | `claude plugin marketplace add <path-or-git-url>` → `claude plugin install android-play-forge@android-play-forge` (or `claude --plugin-dir <path>` for one session) | `/android-play-forge` |
| OpenAI Codex | copy `skills/android-play-forge/` to `~/.agents/skills/` (user) or `<repo>/.agents/skills/` (project) | `$android-play-forge` |
| Google Antigravity | copy `skills/android-play-forge/` to `<workspace>/.agents/skills/` or `~/.gemini/config/skills/` | ask in natural language |

Ready-made ZIPs (universal / Antigravity / Claude Code / Codex) are built by `scripts/package_plugin.py` in the DAYTOOL repository and can be saved or shared from the DAYTOOL Android app.

## Verified while building 2.1.0 (2026-11-29)

- Version table checked against Google Maven, Maven Central, Gradle, the Android SDK repository, Flutter releases and npm (`scripts/check_latest_versions.py`).
- Worker template: TypeScript 5.9 typecheck, 19 Vitest tests, `wrangler deploy --dry-run`, local D1 migration.
- Kotlin templates + Gradle config: `assembleDebug` with Gradle 9.9.3 / AGP 9.5.3 / KGP 2.4.21 / compileSdk 37.2; SBOM (CycloneDX, release runtime classpath) has 0 known OSV vulnerabilities.
- Workflows: `actionlint` clean. Scripts: run against the DAYTOOL repository and the compiled template project.

## Honest limits

- AI cannot issue certificates (MASA, ISO/IEC 27001, SOC 2). The plugin produces controls, reports and evidence that can be submitted to the real assessors.
- Google Play Console registration requires an adult (18+) account holder. Developer verification rules apply to app distribution on certified Android devices.
- Versions are a dated snapshot: re-verify at Phase 2A.

## License

MIT (see `LICENSE`). Apps you generate are yours — no copyleft obligations come from this plugin.
