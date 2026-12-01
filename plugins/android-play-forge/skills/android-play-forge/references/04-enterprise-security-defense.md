# 04. 6 層多層防御・内部侵入防御（RASP）・侵害時の自動封じ込め

## 1. 6 層の全体像

| 層 | 名前 | 主な統制 | 実装 |
| :-: | :-- | :-- | :-- |
| L1 | エッジ | WAF 無料マネージドルール、Bot Fight Mode、Turnstile、WAF レート制限、CT 監視 | Cloudflare ダッシュボード（07） |
| L2 | API ゲートウェイ | Google JWKS 検証、原子的 `JWT_KEYS_JSON`、Refresh ローテ＋DPoP 必須、Fail-Closed Play Integrity、入力スキーマ検証、ユーザー単位レート制限 | `templates/cloudflare-auth-worker/` |
| L3 | クライアント（RASP） | Fail-Closed 3 段階リスク判定（空証明書許可禁止・マルチ署名全一致）、機密画面の `FLAG_SECURE`、WebView 403 サブリソース遮断＋厳格 CSP | `RaspSecurityGuard.kt`、`NativeAssetShellActivity.kt` |
| L4 | データ | Android Keystore 固定 3 鍵（StrongBox 優先）、AES-256-GCM、`fd.sync()` 原子的保存、SQLCipher、`allowBackup=false` | `StrongBoxCryptoStore.kt` |
| L5 | 通信 | TLS 1.3、Android 17 の CT・ECH 既定（厳格秘匿時は `DnsOverHttps`）、ユーザー CA 拒否、平文禁止、`allowedApiHosts` 限定 Bearer+DPoP・リダイレクト無効 | `SecureHttpClientFactory.kt`、`network_security_config.xml` |
| L6 | 運用・供給網 | シャード化ハッシュ連鎖監査ログ、Kill Switch、インシデント対応、40 桁 SHA 固定 CI、Private 限定 GPG 暗号化鍵生成、SBOM、OSV、Gitleaks、Renovate CVE 0 日優先 | `TamperEvidentAuditQueue.kt`、`audit_log.ts`、CI ワークフロー |

## 2. 通信の守り方（ハードコード Pinning を使わない理由）

- Cloudflare Universal SSL などは証明書が自動更新・切替される。アプリに SPKI を焼き込むと、更新の日に **全ユーザーが通信不能** になる。
- 代わりに:
  1. **Android 17 の CT 既定有効**（targetSdk 37）。なお **custom trust anchors を使う接続では CT 検証が行われない** ので、独自 CA・ピンは原則使わない。
  2. **ECH ＋ 任意の `DnsOverHttps`**: OkHttp 5.5+ の `AndroidDns()` は OS の Private DNS が OFF の場合 DNS 問い合わせ自体が平文で飛ぶため、厳格な SNI/DNS 秘匿が必要なら `okhttp-dnsoverhttps` の `DnsOverHttps` を `SecureHttpClientFactory.create(..., dnsOverHttps = ...)` に注入する。
  3. `network_security_config.xml` で `cleartextTrafficPermitted="false"`、`<certificates src="system"/>` のみ（ユーザー CA を信頼しない）。本番ビルドで `localhost` 通信を残さない（Android 17 は暗黙的 localhost 例外を持つ）。
  4. **ホスト限定リクエスト署名（DPoP）＋リダイレクト無効**: `Authorization: Bearer` と `DPoP-Proof` は `allowedApiHosts` の HTTPS 通信だけに付与し、リダイレクト先へのヘッダー漏えいを防ぐ。Refresh / Logout でも DPoP を必須化する。
  5. **Play Integrity の Fail-Closed requestHash バインド**: 改ざんアプリ・不正端末からの重要操作を拒否。
- 独自 CA を持つ企業のみ、**バックアップピンを含む動的 SPKI Pinning**（期限付き・リモートで無効化可能）を任意で許可。既定は OFF。**葉証明書（leaf）のハッシュを焼き込む方式は禁止**（証明書の更新日に必ず壊れる）。
- **Flutter（Track F）の注意**: `dart:io` の `HttpClient`（`package:http` の既定実装）は Dart 独自の TLS 実装を使うため、Android の Network Security Config の信頼設定・Android 17 の CT 既定有効・ECH の恩恵を受けない。Android 標準の TLS スタックで通信したい API には、Dart チーム公式の `package:ok_http`（OkHttp）か `package:cronet_http`（Cronet）を使う。少なくとも平文禁止・ユーザー CA 拒否・ピン無しの方針はアプリ側でも守る。

## 3. 端末鍵と暗号化（L4）

- 鍵は Android Keystore で生成し、**取り出し不可**。StrongBox は `PackageManager.FEATURE_STRONGBOX_KEYSTORE` を確認し、使えなければ TEE にフォールバック。
- StrongBox は署名が遅い端末がある → **リクエスト署名鍵は TEE**、StrongBox は「データ暗号鍵のラップ」など回数の少ない用途に使う。
- Android 17 には **アプリ単位の Keystore 上限（50,000 鍵）** がある → 鍵は用途ごとに固定 3 本（`forge.device.sign`, `forge.token.wrap`, `forge.data.wrap`）に固定し、ユーザーごと・リクエストごとに作らない。
- ローカル DB は SQLCipher（パスフレーズは Keystore の AES 鍵で暗号化して保存）。小さな秘密は AES-256-GCM（12 byte IV をランダム生成、IV と暗号文を一緒に `fd.sync()` 付きで原子的保存）。
- バックアップ: `android:allowBackup="false"`、または `dataExtractionRules` で秘密ファイルを除外。

## 4. リスクベース 3 段階 RASP（L3）

| 段階 | 判定の例 | 措置 |
| :-- | :-- | :-- |
| **Low** | 開発者オプション ON、USB デバッグ、エミュレータの可能性 | 監査ログに記録のみ。機能制限なし |
| **Medium** | root の痕跡、フックフレームワーク（Frida/Xposed）の痕跡、Play Integrity の `MEETS_DEVICE_INTEGRITY` なし | 課金・ランキング・報酬・機密 API だけサーバー側で拒否/追加検証。ローカル機能は使える |
| **High** | 署名証明書の不一致または本番での空許可リスト（Fail-Closed）、Play Integrity で `UNRECOGNIZED_VERSION`、デバッガのアタッチを本番で確認 | セッション失効（サーバー）、**認証トークン・暗号鍵・機密キャッシュの Crypto-Shredding**、再ログイン画面遷移通知（`onReauthRequired`）、サーバーへ通報 |

- **誤検知でユーザーを困らせない。** 単一の弱いシグナルで High にしない。High は「改ざん確証（または本番設定不備の Fail-Closed）」か「複数シグナル＋サーバーの判定一致」だけ。
- 署名証明書の許可リストには **Play アプリ署名鍵** と **アップロード鍵** の両方の SHA-256 を入れる。マルチ署名 APK でも **全署名者（`all` / `every`）** が許可リストに含まれることを要求する。
- `UNRECOGNIZED_VERSION` は、Play にアップロードしていない確認用 APK でも返る。High として扱うのは `INTEGRITY_MODE=play` の本番環境に限り、確認用ビルドは `sideload-test` で Medium 扱いにする。
- **ユーザーが作ったデータ（セーブ・ノート・作品）は消さない。** 破棄するのは「サーバーにアクセスするための資格情報」と「機密キャッシュ」のみ。破棄後は `reauth_required` フラグを立てて新規サインインへ誘導し、未登録鍵で 401 ループに陥るのを防ぐ。
- アクセシビリティサービス利用者を「攻撃」と判定しない（Play の `appAccessRiskVerdict` は参考情報として使う）。

## 5. `FLAG_SECURE` の範囲

- **付ける**: ログイン/認証、決済、パスワード・秘密鍵・個人情報の表示、有料試験・DRM 教材。
- **付けない**: ゲーム本編、学習ノート、ツールの作業画面、作品の閲覧（スクショ・画面録画・共有を妨げない）。
- Android 17 では `setContentCaptureEnabled(false)` で Content Capture を止められない → 機密画面は `FLAG_SECURE`。

## 6. 侵害時の自動封じ込め（内部侵入時の対処）

```text
検知 ─▶ 判定 ─▶ 封じ込め ─▶ 根絶 ─▶ 復旧 ─▶ 振り返り
```

| 手段 | 何を止めるか | 発動 |
| :-- | :-- | :-- |
| Refresh Token ファミリー失効 | 盗まれたセッション | 再利用検知で自動 |
| ユーザー/端末単位の Kill | 侵害されたアカウント・端末 | 管理 API（`POST /v1/admin/contain`） |
| アプリ版単位の Kill＋強制更新 | 脆弱な版 | `/v1/app-config` の `minVersion`（Play キャッシュ遅延時もフォールバック遮断） |
| Feature Flag OFF | 問題のある機能だけ | 管理 API（`PUT /v1/admin/app-config`） |
| サーキットブレーカー | Google 認証系の上流障害連鎖 | 自動（Refresh / Logout は分離して継続） |
| JWT 署名鍵の緊急ローテーション | 鍵漏えい | 単一 Secret `JWT_KEYS_JSON` を 1 回更新して即時切替 |

- 15 分以内の初動（検知→封じ込め）を目標に、`templates/compliance-docs/INCIDENT_RESPONSE_PLAYBOOK.md` を案件用に埋める。
- 監査ログは **日次＋アクターシャード単位の SHA-256 ハッシュ連鎖**（`chain_key = YYYY-MM-DD:s<0..15>`）で改ざん検知とバースト並列性能を両立し、PII（メール・IP・トークン）はマスクして保存する。

## 7. 供給網（サプライチェーン）とビルド

- 依存はバージョン固定（Gradle Version Catalog、`package-lock.json`）、**Renovate**（通常更新は 14 日待機＋プレリリース無視、**`vulnerabilityAlerts` は 0 日待機で即時 PR**）。
- CI で **CycloneDX SBOM**、**OSV-Scanner**（既知脆弱性）、**guard_security_edit + Gitleaks v8.30.1**（秘密情報）、**verify_forge_contracts.py**（クロス言語契約テスト）、OSS ライセンス検査、16 KB 検証、SHA-256 チェックサムを毎回実行。
- GitHub Actions は `permissions: contents: read`、**全サードパーティ Action を 40 桁コミット SHA で固定**。初回鍵生成は Private リポ限定＋専用パスフレーズによる **GPG AES-256 暗号化 Artifact** のみ許可。
- R8 full mode（AGP 8 以降は既定）、`isMinifyEnabled = true`、`isShrinkResources = true`、`/META-INF/*.kotlin_module` は除外せず保持、`mapping.txt` は Play Console にアップロードし公開リポジトリには置かない。

## 8. Android 17 で影響する項目

- CT・ECH 既定有効、暗黙的 localhost 例外、`usesCleartextTraffic` 廃止予定、Safer Native DCL、`static final` 書換え不可、アプリ単位の Keystore 上限（50,000 鍵）、`android.hardware.npu` 宣言、`MemoryLimiter:AnonSwap`・`ProfilingManager`、プロファイル間ループバック遮断。詳細は 01 のチェックリスト。
