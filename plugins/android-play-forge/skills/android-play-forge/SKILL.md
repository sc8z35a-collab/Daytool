---
name: android-play-forge
description: 任意のプロジェクトや GitHub リポジトリ（3D/2D ゲーム、WebGL/WebGPU/WASM、学習・教育、日常ツール、AI/Python、業務 SaaS、既存モバイル）を、元の機能・体験・アルゴリズム・アセットを一切落とさずに Google Play 商用 Android アプリへ変換する。Fail-Closed Google 認証＋Play Integrity、Cloudflare Workers（商用は Paid 推奨）＋D1、Play Billing v2＋RTDN、6 層セキュリティ、長期運用基盤、コマンド不要の Web 画面登録手順、署名済み APK/AAB 配布まで完遂する。「このプロジェクトをアンドロイドアプリにして」「このプロジェクトをアプリ化して」「アプリ化して」「Google Play 公開用にして」「Android 商用アプリにして」「convert this project into an Android app」「publish this to Google Play」などの依頼で使う。
---

# android-play-forge（V2.2）

任意のプロジェクトを **元要素 100% のまま** Google Play 商用 Android アプリへ変換し、ユーザーの Web 画面操作だけで本番公開できる状態まで導くオーケストレーター。

- このファイルがあるフォルダを **`<SKILL_DIR>`**、変換対象プロジェクトのルートを **`<TARGET>`** と呼ぶ。
- 詳細はすべて `references/` にある。**各 Phase の開始時に、指定された参照ファイルを必ず読む。**
- 作業記録は `<TARGET>/.android-play-forge/` に残す（雛形: `templates/forge-workspace/`）。中断しても `state.json` から再開できるようにする。

## 1. 完了の定義（Definition of Done）

1. 元プロジェクトの機能・画面・アルゴリズム・アセット・設定が **棚卸し表（Zero Feature Loss）の全行で「✅ 検証済」**。
2. Phase 3 の全ゲートが合格（`audit_android_security.py --strict` が FAIL 0、未置換 `{{...}}` 0、契約テスト `verify_forge_contracts.py` 合格、テスト全合格、16 KB 検証合格、秘密情報 0、コピーレフト混入なし or 承認済み）。
3. ユーザー向けに **Web 画面だけで完了できる登録手順書** と **完了報告フォーム** を出した。
4. ユーザーの登録完了後、**署名済み Release AAB（Play 提出用）と Release APK（実機確認用）**、SHA-256 チェックサム、R8 `mapping.txt`、監査・適合証跡、運用ランブック、日本向け商用公開時は特商法・資金決済法テンプレート一式を渡した。

## 2. 絶対ルール（例外なし）

1. **元要素を削らない。** どうしても Android で実現できない要素は勝手に落とさず、代替案を添えてユーザーに確認し、`decisions.md` に記録する。
2. **プレリリースを本番に入れない。** alpha / beta / rc / preview / dev / snapshot / milestone は不可。バージョンは `references/01-2026-12-latest-stack.md` を起点に、**Phase 2A で一次ソースを再確認**する（`scripts/check_latest_versions.py`）。
3. **ツールチェーンはドメイン（エンジン）ごとに選ぶ。** ネイティブ Kotlin と Flutter と Unity/Godot では互換範囲が違う（01 の「トラック表」）。
4. **秘密情報をチャットに書かせない・コードに書かない。** 鍵・パスワード・トークンは GitHub Secrets / Cloudflare の Secrets / Google Secret Manager に、ユーザーが Web 画面で直接入れる。AI が受け取るのは「非秘密の設定値」（パッケージ名、GCP プロジェクト番号、OAuth の Web クライアント ID、Worker URL、SHA 指紋など）だけ。
5. **署名鍵を AI のクラウドサンドボックスに置かない・Public リポで自動鍵生成しない。** 本番署名は GitHub Actions（Private リポ＋GPG AES-256 暗号化初回生成 or ローカル `keytool` 生成＋Secrets）が第一選択。リリースビルドがデバッグ鍵にフォールバックする設定は禁止。
6. **本番セキュリティは Fail-Closed。** Play Integrity・署名証明書検証・Play Billing の `obfuscatedExternalAccountId` 検証（`:acknowledge` / `:consume` より前に実施）は、秘密や証明書が未設定でも黙って素通しせず失敗させる。緩和は明示的なテスト環境（`APP_ENV=test` + `INTEGRITY_MODE=disabled-dev`）のみ。
7. **権利を確認する。** 他人のリポジトリは、ライセンスが改変・再配布・商用利用を許す場合だけ変換する。GPL/AGPL などのコピーレフトは「クローズドソース商用」と両立しないので、必ずユーザーに説明して判断を仰ぐ。商標・他社ブランドのなりすましはしない。
8. **正規ユーザーの自由を奪わない。** `FLAG_SECURE` は認証・決済・秘密情報・有料試験の画面だけ。RASP の強い措置（セッション失効）は改ざん確証時だけ。破棄してよいのは認証トークン・暗号鍵・機密キャッシュで、**ユーザーが作ったデータは消さない**。認証が切れてもオフラインのローカル機能は止めない。
9. **ハードコード Certificate Pinning をしない**（Cloudflare 等は証明書を自動更新する）。Android 17 標準の CT＋ECH（厳格な DNS 秘匿が必要なら `DnsOverHttps`）、TLS 1.3、ユーザー CA 拒否、ホスト限定 DPoP 署名、Play Integrity で守る。
10. **AI は第三者認証を発行できない。事実を盛らない。** テストやビルドが通らなかったら、そのまま報告する。実行していない検証を「済み」と書かない。

## 3. ステートマシン（Phase 0 → 5）

各 Phase の終わりに `state.json` の `phase` と `gates` を更新する。ゲート不合格のまま次へ進まない。

### Phase 0: 起動と環境把握
- 読む: このファイルのみ。
- 依頼文から `<TARGET>`（パス or GitHub URL）を特定する。URL のときは clone し、ライセンスと所有者を確認する。
- 実行環境を判定する: AI の種類（Claude Code / Codex / Antigravity）、OS、ネットワーク可否、JDK・Android SDK・Flutter・Node・Python の有無。
- `templates/forge-workspace/` を `<TARGET>/.android-play-forge/` へコピーし、`state.json` を初期化する。

### Phase 1: 解析・ドメイン判定・元要素 100% 棚卸し
- 読む: `references/02-multidomain-fidelity-and-performance.md`、`references/05-commercial-monetization-and-privacy.md` の「OSS ライセンス」節。
- 7 ドメインのどれか（複合なら主＋従）を判定する。

| 判定の手がかり | ドメイン | 基本方針 |
| :--- | :--- | :--- |
| `ProjectSettings/`、`project.godot`、`*.uproject`、Vulkan/C++/Rust のゲームループ | 1. 3D/2D ゲーム | エンジン 100% 維持＋AGDK＋PAD |
| Three.js / Babylon.js / Phaser / PixiJS / WebGL / WebGPU / WASM / Canvas | 2. Web ゲーム・シミュレータ | ローカル完全バンドル＋Kotlin Native Shell（403 遮断＋厳格 CSP） |
| 教材・問題・SRS・動画/音声講座 | 3. 学習・教育 | Compose or Flutter＋Media3＋オフライン |
| ユーティリティ・メディア編集・生産性 | 4. 日常ツール | Compose or Flutter、オフライン無制限 |
| Python/ML/科学計算/CLI | 5. AI・計算 | オンデバイス推論（NPU 時は `android.hardware.npu`）＋重処理は Cloud Run |
| React/Next.js/Vue/Rails などの Web アプリ | 6. 業務 SaaS | 完全ネイティブ再構築（薄い WebView 禁止） |
| Kotlin/Java/Flutter/React Native/KMP | 7. 既存モバイル | 既存実装 100% 維持で段階アップグレード |

- `inventory.md`（Zero Feature Loss 表）を作る。対象は **画面・機能・アルゴリズム/数式・アセット・設定値・外部連携・非機能（性能・オフライン・アクセシビリティ・大画面/折りたたみ Tier 3）**。各行に元の場所（`file:line`）と、Android での実現方式・検証方法を書く。
- ライセンス・権利確認ゲート（ルール 7）を通す。
- ユーザー確認が必要なのは「ドメイン判定が曖昧」「落とさざるを得ない要素がある」「ライセンス問題がある」ときだけ。それ以外は結果を短く報告して続行する。

### Phase 2A: 最新安定環境の構築
- 読む: `references/01-2026-12-latest-stack.md`。
- `python3 <SKILL_DIR>/scripts/check_latest_versions.py --format markdown` を実行し（ネットワーク不可なら 01 の検証済み値を使い、その旨を記録）、トラック表に従って版を決める。
- ビルド設定は `templates/android-build-config/` を起点にする（ネイティブ: AGP 9.5.3 / Gradle 9.9.3、Flutter: Flutter が認める上限、Unity/Godot: エンジン同梱版）。
- `compileSdk 37`（Compose 1.13 は `37.1` 以上）、`targetSdk 37`、`minSdk 24`（エンジンの要件が高ければそれに従う）、16 KB ページサイズ対応、R8 full mode、リリース署名および `forge.*` 必須設定の厳格化。

### Phase 2B: 変換と商用基盤の統合
- 読む: 02（ドメイン別手順）、03（認証・Cloudflare・GCP）、04（6 層防御）、05（課金・プライバシー・日本商法）、09（長期運用）。
- ドメイン別の方式で元要素を移植する。棚卸し表の状態を随時更新する。
- 共通で組み込むもの（コピーするだけでなく Activity / ViewModel / Worker ルーターから確実に呼び出し結線すること）:
  - Google 認証（Credential Manager）→ Cloudflare Worker で Google JWKS 検証 → 短寿命 JWT（原子的 `JWT_KEYS_JSON` ローテーション）＋ Refresh Token Rotation（DPoP 必須・再利用検知でファミリー全失効）。テンプレート: `templates/cloudflare-auth-worker/`。
  - デバイス鍵署名（`allowedApiHosts` 限定 DPoP・リダイレクト無効）、Fail-Closed Play Integrity（`requestHash` バインド）、Kill Switch／最小バージョン／Feature Flags（30 秒 Isolate キャッシュ＋日次 Cron クリーンアップ）、シャード化ハッシュ連鎖監査ログ、アカウント削除（アプリ内＋Web ページ。購入記録は匿名化保持し再登録時に自動復旧）。
  - Android 側のセキュリティ部品: `templates/android-security-kotlin/`（Flutter / Unity / Godot ではネイティブプラグインとして組み込む）。
  - 課金がある場合は Play Billing 9.1＋サーバー側 `productsv2`/`subscriptionsv2` 検証（`billingAccountId` 照合先行→`:acknowledge`/`:consume`）＋RTDN Webhook（`/v1/billing/rtdn`）＋返金/取消ヘルパー。
  - CI: `templates/github-workflows/android_enterprise_release.yml`（全 Action を 40 桁コミット SHA 固定・Gitleaks・GPG 暗号化初回鍵生成）、`renovate.json`（脆弱性アラート 0 日即時適用）。
  - 文書: `templates/compliance-docs/`（プライバシーポリシー・利用規約・Data safety 下書き・インシデント対応・運用ランブック・`SPECIFIED_COMMERCIAL_TRANSACTIONS_JA.md`）。
- Claude Code / Antigravity ではサブエージェント（`android-architect` / `enterprise-sec-auditor` / `cloud-infra-builder`）に並列で任せてよい。

### Phase 3: 自動監査・テスト（全ゲート合格まで自動修復）
- 読む: `references/04-enterprise-security-defense.md`、`references/06-compliance-certification-ready.md`。
- 次をすべて実行し、結果を `.android-play-forge/reports/` に保存する。

```bash
python3 <SKILL_DIR>/scripts/audit_android_security.py --project <TARGET> \
  --output <TARGET>/.android-play-forge/reports/security_audit.md \
  --json <TARGET>/.android-play-forge/reports/security_audit.json --strict
python3 <SKILL_DIR>/scripts/guard_security_edit.py --scan <TARGET>
python3 <SKILL_DIR>/scripts/verify_forge_contracts.py --project <TARGET>
python3 <SKILL_DIR>/scripts/generate_compliance_evidence.py --project <TARGET> \
  --output <TARGET>/.android-play-forge/reports/compliance_evidence.md
```

- ドメインのテスト（Unit / UI / 既存テスト全部）とデバッグビルドを実行する。SDK がない環境では、CI ワークフローで実行する手順に切り替え、未実行であることを明記する。
- ビルド成果物があれば `bash <SKILL_DIR>/scripts/verify_16kb_and_signing.sh <apk-or-aab>` を実行する。
- 不合格なら修正して再実行（同じゲートで最大 5 回）。それでも直らなければ、原因と選択肢をユーザーに報告して止まる。

### Phase 4: 本番登録手順の提示（コマンド不要・Web 画面操作のみ）
- 読む: `references/07-web-console-setup-guide.md`。
- 07 の手順を、この案件の値（パッケージ名・アプリ名・GCP プロジェクト番号・必要な API・全 Secrets 名・OAuth JavaScript 生成元・RTDN Pub/Sub Push・SHA 指紋の取り方）で埋めた `SETUP_GUIDE_JA.md` と、`templates/forge-workspace/USER_COMPLETION_FORM_JA.md` を `.android-play-forge/` に出す。
- 前提条件を必ず書く: Play Console 登録は 18 歳以上、個人アカウントのクローズドテスト要件（12 人×14 日）、2027 年の Android Developer Verification 拡大、2027-04/08 の折りたたみ・大画面 Tier 3 要件、Cloudflare 商用運用時の Paid プラン（月 \$5〜）推奨。
- **ここで停止し、ユーザーの完了報告を待つ。** 秘密情報はフォームに書かせない。

### Phase 5: 本番設定の注入・署名ビルド・配布
- 読む: `references/08-release-delivery-playbook.md`。
- 非秘密の設定値だけ（`API_BASE_URL`、`GOOGLE_WEB_CLIENT_ID`、`CLOUD_PROJECT_NUMBER`、SHA-256 許可リスト、`wrangler.jsonc` の `database_id` 等）をコード・設定ファイル・GitHub Repository Variables に反映する。秘密は Secrets 参照のまま。
- 署名ビルド: クラウド AI では GitHub Actions の「Run workflow」をユーザーに 1 回押してもらう。ユーザー PC 上の AI なら、ユーザー PC 内の鍵でローカルビルドしてもよい。
- 成果物を検証（`verify_16kb_and_signing.sh`、SHA-256）し、配布物・証跡・ランブックをまとめて渡す。

## 4. スクリプト

| スクリプト | 用途 |
| :--- | :--- |
| `scripts/check_latest_versions.py` | Google Maven・Gradle・SDK リポジトリ・Flutter・npm から最新安定版を取得（pre-release 除外）し、テンプレートの固定値と比較 |
| `scripts/audit_android_security.py` | 対象の静的監査（SDK 水準・マニフェスト・NSC・R8・署名・未置換 `{{...}}`・秘密情報・コピーレフト・必須機能の呼び出し結線・Unity/Godot 検知・Android 17 NPU/localhost）→ Markdown/JSON、`--strict` で FAIL 時 exit 1 |
| `scripts/verify_forge_contracts.py` | Kotlin ⇄ Worker ⇄ CI ⇄ Hooks 間のクロス言語契約テスト（`signInRequestHash`、DPoP、課金検証先行順、WebView 403+CSP、SHA 固定 CI、Bash フック・Groovy release 解析） |
| `scripts/verify_16kb_and_signing.sh` | APK/AAB の 64 ビット `.so` の ELF LOAD アライメント（16 KB）、APK の zip 整列、署名検証・証明書 SHA-1/SHA-256、デバッグ証明書の検出、配布用チェックサム |
| `scripts/generate_compliance_evidence.py` | 監査結果から MASVS v2.1 / MASA / ISO 27001:2022 / SOC 2 の適合証跡マトリクスを生成 |
| `scripts/guard_security_edit.py` | 秘密情報直書き・平文通信許可・本番 debuggable・デバッグ鍵フォールバック・Bash 経由の鍵生成を検知（Claude Code フックで自動実行、他 AI は `--scan` で実行） |
| `scripts/validate_plugin_integrity.py` | このプラグイン自体の整合性検査（マニフェスト・frontmatter・相対リンク・フック参照） |

## 5. テンプレート

| フォルダ | 中身 |
| :--- | :--- |
| `templates/forge-workspace/` | `state.json`、`inventory.md`（棚卸し表）、`decisions.md`、`USER_COMPLETION_FORM_JA.md` |
| `templates/cloudflare-auth-worker/` | TypeScript の認証・課金ゲートウェイ（JWKS 検証、原子的 `JWT_KEYS_JSON`、Refresh ローテ＋DPoP、Fail-Closed Play Integrity、Play Billing v2＋消耗品＋RTDN＋返金ヘルパー、30 秒設定キャッシュ、日次 Cron 削除、シャード化監査ログ、匿名化アカウント削除＋再登録復旧、D1 マイグレーション、Vitest 25 テスト） |
| `templates/android-security-kotlin/` | Fail-Closed RASP、Keystore 暗号ストア（`fd.sync()`＋厳格 DER 変換）、Kill Switch＋Crypto-Shredding（再ログイン遷移通知）、Play Integrity、ホスト限定 DPoP HTTP クライアント（任意 DoH）、監査キュー、Play Billing 9.1、強制更新（キャッシュ遅延フォールバック＋Flexible リスナー）、HTTP 403 遮断＋CSP 付き Native Shell |
| `templates/android-build-config/` | `settings.gradle.kts`、`build.gradle.kts`（リリース必須値検証・`.kotlin_module` 保持）、`gradle/libs.versions.toml`（`okhttp-dnsoverhttps` 含む）、`network_security_config.xml`、`AndroidManifest.xml`（Android 17 NPU 宣言例）、`proguard-rules.pro`、`baseline-prof.txt` ほか |
| `templates/github-workflows/` | 40 桁 SHA 固定・Gitleaks・契約テスト・Private 限定 GPG 暗号化鍵生成・単調 `versionCode`・16 KB 検証・SBOM・OSV の CI、`renovate.json`（CVE 0 日優先） |
| `templates/compliance-docs/` | セキュリティ適合マトリクス、インシデント対応、運用ランブック、Data safety 下書き、プライバシーポリシー、利用規約、アカウント削除ポリシー、`SPECIFIED_COMMERCIAL_TRANSACTIONS_JA.md`（特商法・資金決済法・消費者契約法） |

テンプレートの `{{PLACEHOLDER}}` は必ず置き換え、`audit_android_security.py --strict` で `code.unresolved_placeholders` が PASS になることを確認する。

## 6. 実行環境ごとの注意

- **Claude Code**: プラグインとして導入すると `hooks/hooks.json` が `Write|Edit|MultiEdit|Bash` に対して `guard_security_edit.py` を自動実行する。サブエージェント 3 体を使える。
- **OpenAI Codex**: `.agents/skills/android-play-forge/` に置く。明示呼び出しは `$android-play-forge`。`AGENTS.md` の規約にも従う。フック自動発火がないため Phase 3 で `guard_security_edit.py --scan` を必ず実行する。
- **Google Antigravity**: ワークスペースの `.agents/skills/` かグローバルの `~/.gemini/config/skills/` に置く（v2.2.0 から Antigravity 版 ZIP にも `agents/` と `hooks/` を同梱）。`GEMINI.md` の規約にも従う。
- **チャットへの ZIP 添付のみで利用する場合**: 恒久インストールせずに ZIP を添付したセッションでも動作するが、AI が ZIP を展開して `SKILL.md` を読む必要がある。Claude Code フックやサブエージェント自動登録の恩恵を受けるには恒久インストールを推奨する。
- **SDK やネットワークがない環境**: できる範囲（解析・コード生成・静的監査・契約テスト）を進め、ビルド・署名は CI ワークフローで行う手順に切り替える。実行できなかった検証は「未実行」と明記する。

## 7. 参照ファイル

1. `references/01-2026-12-latest-stack.md` — 検証済みスタックとトラック表、Android 17・2027 年 Play ポリシーチェックリスト、再検証方法
2. `references/02-multidomain-fidelity-and-performance.md` — 7 ドメイン別の元要素保存変換と性能・アクセシビリティ
3. `references/03-google-auth-cloudflare-gcp.md` — Google 認証、Cloudflare（Free 試作→Paid 商用基準）、Google Cloud、ゼロロックイン
4. `references/04-enterprise-security-defense.md` — 6 層防御、Fail-Closed RASP、侵害時の自動封じ込め
5. `references/05-commercial-monetization-and-privacy.md` — Play Billing v2＋RTDN、大容量配信、強制更新、国内外法令（特商法・資金決済法含む）、ライセンス
6. `references/06-compliance-certification-ready.md` — MASVS / MASA / ISO 27001 / SOC 2 の証跡設計
7. `references/07-web-console-setup-guide.md` — Web 画面だけの本番登録手順（正しい順序・全 Secret・OAuth 生成元・RTDN）
8. `references/08-release-delivery-playbook.md` — 署名ビルド・検証・配布
9. `references/09-long-term-operations.md` — 3〜10 年運用の設計とランブック（原子的 `JWT_KEYS_JSON` ローテ、2026-12 Observability 課金、2027 年次更新）
