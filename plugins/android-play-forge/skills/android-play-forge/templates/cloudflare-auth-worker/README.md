# cloudflare-auth-worker（android-play-forge テンプレート）

Cloudflare Workers（無料プランで開始可）＋ D1 の認証ゲートウェイ。`{{...}}` を置き換えてから使う。

## エンドポイント

| メソッド | パス | 認証 | 内容 |
| :-- | :-- | :-- | :-- |
| GET | `/v1/health` | なし | 死活確認 |
| POST | `/v1/auth/google` | なし（レート制限） | Google ID Token（nonce 付き）＋デバイス公開鍵＋（任意）Play Integrity → アクセス JWT＋Refresh Token |
| POST | `/v1/auth/refresh` | なし（レート制限） | Refresh Token ローテーション（再利用でファミリー全失効） |
| POST | `/v1/auth/logout` | なし | ファミリー失効 |
| GET | `/v1/app-config` | 任意 | 最小版・強制更新・Kill・Feature Flags（ヘッダー `x-app-version-code`） |
| GET | `/v1/me` | Bearer＋DPoP | 動作確認用 |
| POST | `/v1/billing/verify` | Bearer＋DPoP | Play 課金のサーバー検証と acknowledge |
| DELETE | `/v1/account` | Bearer＋DPoP | アプリ内アカウント削除 |
| GET | `/account/delete` | なし | Web のアカウント削除ページ（Google でログイン＋Turnstile） |
| POST | `/v1/account/delete-web` | ID Token＋Turnstile | Web からの削除 |
| PUT | `/v1/admin/app-config` | `ADMIN_TOKEN` | 運用者による設定変更 |
| POST | `/v1/admin/contain` | `ADMIN_TOKEN` | 端末の遮断・ユーザーの全セッション失効（侵害時の封じ込め） |

## 検証済み（android-play-forge 2.1.0 の作成時）

- `npm run typecheck`（TypeScript 5.9）: エラー 0
- `npm test`（Vitest 5、Node の WebCrypto）: 19 件合格（2 鍵ローテーション、Refresh 再利用検知、DPoP の再送・不一致、監査ログ改ざん検知、PII マスク、強制更新・段階配信、サーキットブレーカー、Play Integrity 判定、Android との requestHash 契約、サインイン〜削除の通し）
- `wrangler deploy --dry-run`: 設定とバインディング（D1・Rate Limit）を確認
- `wrangler d1 migrations apply DB --local`: マイグレーション適用を確認

## 構成

```text
src/
  index.ts                 ルーター・レート制限・サーキットブレーカー・エラーマッピング
  env.ts                   Env 型、HttpError、レスポンス（セキュリティヘッダー付き）
  util/encoding.ts         base64url / SHA-256 / 定数時間比較 / 正規化 JSON
  adapters/storage.ts      Storage ポート＋ D1 実装（Postgres 等へ差し替え可能）
  adapters/memory_storage.ts  テスト用のメモリ実装
  adapters/telemetry.ts    ログ出力ポート（PII マスク済み）
  auth/google_jwks.ts      Google ID Token の RS256 検証（JWKS キャッシュ、nonce）
  auth/jwt.ts              kid 付き 2 鍵 HS256 アクセストークン
  auth/refresh.ts          Refresh Token ローテーション＋再利用検知
  auth/dpop.ts             端末鍵（ES256）によるリクエスト署名の検証
  auth/middleware.ts       Bearer＋DPoP＋端末の遮断状態
  security/integrity.ts    Play Integrity の decode とリスク判定
  security/rate_limit.ts   Rate Limiting バインディング / D1 固定窓
  security/kill_switch.ts  強制更新・Kill・Feature Flags・サーキットブレーカー
  security/audit_log.ts    ハッシュ連鎖の監査ログと PII マスク
  google/service_account.ts  サービスアカウントの OAuth（WebCrypto で RS256）
  billing/play_billing.ts  課金のサーバー検証と acknowledge
  routes/*.ts              各エンドポイント
migrations/0001_init.sql   D1 スキーマ（順方向のみ）
```

## Android 側との約束事

- サインイン時の Play Integrity の `requestHash` = `base64url(SHA-256("signin|" + nonce + "|" + deviceId + "|" + 正規化 JSON(公開鍵 JWK)))`（`signInRequestHash()`）。
- DPoP-Proof: ヘッダー `{"typ":"dpop+jwt","alg":"ES256","kid":"<deviceId>"}`、ペイロード `{htm, htu, iat, jti, ath}`、署名は R‖S の 64 バイト（Android の DER 署名を変換する。`templates/android-security-kotlin/StrongBoxCryptoStore.kt` 参照）。
- 課金: `BillingFlowParams.setObfuscatedAccountId(SHA-256(userId) の hex)`。
