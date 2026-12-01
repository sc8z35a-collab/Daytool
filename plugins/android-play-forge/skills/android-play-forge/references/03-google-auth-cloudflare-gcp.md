# 03. Google 認証＋Cloudflare（Free 試作 → Paid 商用基準）＋Google Cloud（ゼロロックイン）

## 1. 認証フロー全体

```text
[Android] Credential Manager (Sign in with Google, nonce 付き)
    └─ Google ID Token ──▶ [Workers] POST /v1/auth/google
                              ├─ Google JWKS (RS256) で署名検証: iss / aud / exp / iat / nonce / email_verified
                              ├─ Fail-Closed Play Integrity 検証: requestHash = SHA-256("signin|" + nonce + "|" + deviceId + "|" + canonicalJwk)
                              ├─ デバイス公開鍵 (ES256 JWK) を登録 + billingAccountId = HMAC-SHA256(ACCOUNT_ID_PEPPER, google_sub)
                              ├─ 匿名化済み購入記録があれば account_hash で自動再紐付け
                              └─ 返却: access JWT (15 分, kid 付き) + refresh token (30 日, DPoP 付きローテーション) + billingAccountId
[Android] 以降の API 呼び出し（allowedApiHosts のみ・リダイレクト無効）:
    Authorization: Bearer <access JWT>
    DPoP-Proof: <端末 Keystore 鍵で署名した JWS (htm, htu, iat, jti, ath)>
[Android] Refresh / Logout 呼び出し:
    DPoP-Proof: <ath なしの端末鍵 JWS>（Google 障害ブレーカー非依存）
```

- **初回は Google 認証必須**（計画の既定）。以降は端末内セッションでオフライン動作を継続し、Refresh Token が切れてもローカル機能は止めない（同期だけ再認証を促す）。ユーザーが「ログイン不要」と指示した場合は任意化する。
- ログイン必須にした場合、Play Console の「アプリのアクセス権」に審査用の手順（テスト用アカウントの用意など）を必ず記載する。
- Google Play 開発者サービスがない端末（GMS 非搭載）では Sign in with Google が使えない。対象市場に応じて代替（パスキー単独など）を検討する。

## 2. Android 側（Credential Manager 1.6.0）

```kotlin
val nonceBytes = ByteArray(32).also { SecureRandom().nextBytes(it) }
val nonce = Base64.encodeToString(nonceBytes, Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING)
val option = GetSignInWithGoogleOption.Builder(serverClientId = BuildConfig.GOOGLE_WEB_CLIENT_ID)
    .setNonce(nonce)
    .build()
val request = GetCredentialRequest.Builder().addCredentialOption(option).build()
val result = CredentialManager.create(context).getCredential(activity, request)
val idToken = GoogleIdTokenCredential.createFrom(result.credential.data).idToken
```

- `serverClientId` は **Web アプリケーション種別の OAuth クライアント ID**（Android クライアント ID ではない）。
- Web OAuth クライアントには、`/account/delete` ページ（Google Identity Services）が動くよう **承認済みの JavaScript 生成元（`https://<WORKER_HOST>`）** を必ず登録する。
- Android OAuth クライアントは **パッケージ名＋SHA-1** で登録する。Play App Signing を使う場合は **アップロード鍵とアプリ署名鍵の両方の SHA-1** を登録する（どちらでインストールされても動くように）。
- Flutter は `google_sign_in` 7.x（内部で Credential Manager）を使い、ID トークンを Worker に送る（DAYTOOL が実例）。

## 3. Workers 側（`templates/cloudflare-auth-worker/`）

| 機能 | 実装ファイル | 要点 |
| :-- | :-- | :-- |
| Google ID Token 検証 | `src/auth/google_jwks.ts` | `https://www.googleapis.com/oauth2/v3/certs` を `Cache-Control` に従ってキャッシュ。`iss`/`aud`/`exp`/`iat`（±60 秒）/`nonce`/`email_verified` を検証 |
| アクセストークン | `src/auth/jwt.ts` | HS256、**単一 Secret `JWT_KEYS_JSON` による原子的マルチ鍵ローテーション**（先頭で署名、全要素の `kid` で検証）。1 回の Secret 更新でダウンタイムゼロ |
| Refresh Token | `src/auth/refresh.ts` + `src/routes/auth.ts` | 不透明トークン（256bit 乱数）を SHA-256 で保存。**`DPoP-Proof` 検証を必須化**し、使用済み再提示でファミリー全失効。Google 障害ブレーカーから切り離して継続運用 |
| デバイス鍵署名（DPoP 相当） | `src/auth/dpop.ts` | 端末 Keystore の ES256 公開鍵を登録。`jti` は D1 で再利用拒否（TTL 5 分、日次 Cron 一括削除）、`iat` は ±60 秒、`ath` = access token の SHA-256 |
| Play Integrity | `src/security/integrity.ts` | **本番 Fail-Closed**（`PLAY_SERVICE_ACCOUNT_JSON` 未設定・`ALLOWED_CERT_SHA256` 空・署名証明書空を拒否）。マルチ署名 APK は全証明書一致を要求 |
| レート制限 | `src/security/rate_limit.ts` | 認証前は CG-NAT 配慮の複合キー、認証後は **ユーザー ID＋端末 ID キー**（Cloudflare 公式推奨）。Rate Limiting バインディング（PoP 単位近似）または D1 固定窓 |
| Kill Switch / 最小版 / Feature Flags | `src/routes/config.ts` | `GET /v1/app-config` は **30 秒 Isolate キャッシュ**（管理 PUT 時に即時更新、二重 D1 読み込み廃止） |
| 監査ログ | `src/security/audit_log.ts` | **`YYYY-MM-DD:s<0..15>` のシャード化ハッシュ連鎖**（単一先端 500 競合を解消）、PII マスク |
| 課金検証・RTDN | `src/billing/play_billing.ts` + `src/routes/billing.ts` | `productsv2` / `subscriptionsv2`、アカウント照合先行→`:acknowledge`/`:consume`、`POST /v1/billing/rtdn`（共有シークレット＋Play API 再照会）、返金/取消ヘルパー |
| アカウント削除 | `src/routes/account.ts` | アプリ内削除＋Web ページ（厳格 CSP）。`purchases` は `user_id = NULL` に匿名化保持し、同一 Google アカウント再登録時に `account_hash` で自動復旧 |
| 日次メンテナンス | `src/index.ts` (`scheduled`) | Cron `0 3 * * *` で期限切れ `used_nonces` / `refresh_tokens` / `rate_counters` を 1 バッチで削除 |

## 4. Cloudflare プラン設計（Free 試作 → Paid 商用標準）

| プラン / サービス | 制限の目安（2026-11 時点） | 推奨用途 |
| :-- | :-- | :-- |
| **Workers Free** | 100,000 req/日、10ms CPU/req | 開発・個人検証・クローズドテストのみ |
| **D1 Free** | 読み取り 500 万行/日、**書き込み 100,000 行/日**（DELETE も書き込み消費） | 開発・クローズドテストのみ。DPoP リプレイ保存＋監査＋レート制限で商用時は超過しやすい |
| **Workers Paid（月 \$5〜）** | 1,000 万 req/月、30 秒 CPU、D1 250 億読み取り＋5,000 万書き込み/月含む | **商用公開の標準ベースライン**（課金・認証・監査を安定運用する最低ライン） |
| **Observability（ログ）** | **2026-12-01 より Workers Logs から Observability 課金へ移行** | `wrangler.jsonc` で `head_sampling_rate: 0.1` 等を設定しログ費用を抑制 |
| **R2** | エグレス無料 | 大容量アセット・教材・D1 バックアップの暗号化保管 |
| **WAF / Bot Fight Mode / Turnstile** | 無料マネージドルールあり | L1 防御、`/account/delete` のボット対策 |

> 料金・上限値は改定されることがあるため、**本番公開前に Cloudflare 公式の Pricing ページを再確認し**、`decisions.md` に記録する。上限の 70% で通知が出るよう監視を設定する（09 参照）。

## 5. Google Cloud（必要最小限）

| 項目 | 用途 |
| :-- | :-- |
| Google Auth Platform（OAuth 同意画面・クライアント） | Web クライアント（サーバー検証用）、Android クライアント（パッケージ名＋SHA-1） |
| Play Integrity API | Cloud プロジェクトを Play Console のアプリと連携して有効化 |
| サービスアカウント | Workers から Play Integrity の decode・Android Publisher（課金検証）を呼ぶ。鍵 JSON は Workers Secrets に入れ、Git に置かない。Play Console の「ユーザーと権限」で最小権限を付与 |
| Cloud Logging / Secret Manager（任意） | 企業監査ログの長期保管、秘密の一元管理 |
| Cloud Run / Cloud SQL / Cloud KMS（拡張時） | 重い処理、リレーショナル DB、鍵管理 |

Play Integrity の Standard リクエストには **1 日あたりの既定クォータ** がある。ユーザー数が増える前に Play Console で上限を確認し、必要なら増枠を申請する（09 の運用チェック）。

## 6. ゼロロックイン Adapter（無停止スケール）

```text
StorageAdapter   : D1 実装 ─▶ Postgres(Cloud SQL / Neon) 実装に差し替え
CacheAdapter     : KV 実装 ─▶ Redis / Memorystore
TelemetryAdapter : console + Logpush ─▶ Cloud Logging HTTP API
SecretsAdapter   : Workers Secrets ─▶ Secret Manager
ComputeAdapter   : Workers ─▶ Cloud Run（重い処理だけ切り出し）
```

- ハンドラはインターフェースにだけ依存させる（`src/adapters/*.ts`）。
- 移行は「二重書き込み → 読み取り切替 → 旧系停止」の 3 段階で無停止に行う。
- 有料化の目安: Workers Paid（Durable Objects・Queues・高い上限）、GCP は Cloud Run の最小インスタンス 0 から。
