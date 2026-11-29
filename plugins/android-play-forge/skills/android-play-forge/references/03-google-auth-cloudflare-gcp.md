# 03. Google 認証＋Cloudflare 無料版＋Google Cloud（ゼロロックイン）

## 1. 認証フロー全体

```text
[Android] Credential Manager (Sign in with Google, nonce 付き)
    └─ Google ID Token ──▶ [Workers] POST /v1/auth/google
                              ├─ Google JWKS (RS256) で署名検証: iss / aud / exp / iat / nonce / email_verified
                              ├─ (任意) Play Integrity トークン検証: requestHash = SHA-256(nonce || devicePublicKey)
                              ├─ デバイス公開鍵 (ES256 JWK) を登録
                              └─ 返却: access JWT (15 分, kid 付き) + refresh token (30 日, ローテーション)
[Android] 以降の API 呼び出し:
    Authorization: Bearer <access JWT>
    DPoP-Proof: <端末 Keystore 鍵で署名した JWS (htm, htu, iat, jti, ath)>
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
- Android OAuth クライアントは **パッケージ名＋SHA-1** で登録する。Play App Signing を使う場合は **アップロード鍵とアプリ署名鍵の両方の SHA-1** を登録する（どちらでインストールされても動くように）。
- Flutter は `google_sign_in` 7.x（内部で Credential Manager）を使い、ID トークンを Worker に送る（DAYTOOL が実例）。

## 3. Workers 側（`templates/cloudflare-auth-worker/`）

| 機能 | 実装ファイル | 要点 |
| :-- | :-- | :-- |
| Google ID Token 検証 | `src/auth/google_jwks.ts` | `https://www.googleapis.com/oauth2/v3/certs` を `Cache-Control` に従ってキャッシュ。`iss` は `accounts.google.com` か `https://accounts.google.com`、`aud` は許可した Web クライアント ID、`exp`/`iat` の時計ずれ許容 60 秒、`nonce` 照合 |
| アクセストークン | `src/auth/jwt.ts` | HS256、**`kid` 付き 2 鍵（current / previous）**。発行は current、検証は両方 → ゼロダウンタイムでローテーション |
| Refresh Token | `src/auth/refresh.ts` | 不透明トークン（256bit 乱数）を SHA-256 で保存。使うたびに新しいものへ交換し、**使用済みが再提示されたらファミリー全体を即時失効**（漏えい検知） |
| デバイス鍵署名（DPoP 相当） | `src/auth/dpop.ts` | 端末 Keystore の ES256 公開鍵を登録。各リクエストの JWS を検証し、`jti` は KV/D1 で再利用拒否（TTL 5 分）、`iat` は ±60 秒、`ath` = access token の SHA-256 |
| Play Integrity | `src/security/integrity.ts` | サービスアカウントで `decodeIntegrityToken` を呼ぶ。`requestHash`・`packageName`・証明書ダイジェスト・`appRecognitionVerdict = PLAY_RECOGNIZED`・`deviceRecognitionVerdict` に `MEETS_DEVICE_INTEGRITY`・`appLicensingVerdict`・`appAccessRiskVerdict` を判定 |
| レート制限 | `src/security/rate_limit.ts` | Workers Rate Limiting バインディングがあれば使い、なければ D1 のスライディングウィンドウ。WAF のレート制限ルールと併用 |
| Kill Switch / 最小版 / Feature Flags | `src/security/kill_switch.ts` | `GET /v1/app-config` で配信。ユーザー・端末・アプリ版単位の停止、サーキットブレーカー |
| 監査ログ | `src/security/audit_log.ts` | SHA-256 ハッシュ連鎖、PII マスク |
| 課金検証 | `src/billing/play_billing.ts` | Android Publisher API でレシート検証と acknowledge |
| アカウント削除 | `src/routes/account.ts` | アプリ内 API と Web ページ（Google でログイン＋Turnstile） |

**Workers 無料プランの制約に合わせる**: 1 リクエストあたりの CPU 時間は小さく保つ（JWKS と鍵のインポート結果をメモリキャッシュ、重い処理は Cloud Run へ）。

## 4. Cloudflare 無料版の使い方

| サービス | 用途 | 注意 |
| :-- | :-- | :-- |
| Workers | 認証ゲートウェイ・API | GitHub 連携（Workers Builds）で `backend/` を自動デプロイ |
| D1 | ユーザー・セッション・リフレッシュトークン・監査ログ・設定 | 書き込み回数に無料枠の上限あり。ログは要約してから保存 |
| KV | JWKS キャッシュ・Feature Flags の読み取りキャッシュ | 結果整合性。レート制限やリプレイ防止の厳密な用途には使わない |
| R2 | 大容量アセット・教材・バックアップ | **エグレス無料**。署名付き URL で期限付き配布 |
| WAF（無料マネージドルール）・Bot Fight Mode・Turnstile | L1 防御 | Turnstile は Web のアカウント削除ページなどに使う |
| Secrets（Variables and Secrets） | `JWT_SECRET_CURRENT` など | ダッシュボードの「暗号化」種別で登録。コード・リポジトリには置かない |

> 無料枠の数値（1 日のリクエスト数・CPU 時間・D1 の読み書き行数・R2 の保存量など）は改定されることがある。**採用前に Cloudflare の料金ページで最新値を確認し**、`decisions.md` に記録する。上限の 70% で通知が出るよう監視を設定する（09 参照）。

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
