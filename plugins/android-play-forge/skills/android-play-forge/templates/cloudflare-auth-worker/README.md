# cloudflare-auth-worker（android-play-forge v2.2.0 テンプレート）

Cloudflare Workers ＋ D1 の認証・課金・運用ゲートウェイ。`{{...}}` を置き換えてから使う。
開発・クローズドテストは Free プランで開始できるが、**本番商用運用では Workers Paid（月 \$5〜）＋ D1 従量課金を標準前提**とする（Free 枠の 100,000 req/日・D1 書き込み 100,000 行/日・10ms CPU 上限および 2026-12-01 からの Observability 課金改定に注意）。

## エンドポイント

| メソッド | パス | 認証 | 内容 |
| :-- | :-- | :-- | :-- |
| GET | `/v1/health` | なし | 死活確認 |
| POST | `/v1/auth/google` | なし（レート制限・Fail-Closed Play Integrity） | Google ID Token（nonce 付き）＋デバイス公開鍵＋Play Integrity → アクセス JWT＋Refresh Token＋`billingAccountId` |
| POST | `/v1/auth/refresh` | DPoP-Proof（端末鍵）＋レート制限 | Refresh Token ローテーション（再利用でファミリー全失効、Google 障害ブレーカー非依存） |
| POST | `/v1/auth/logout` | DPoP-Proof（対象端末登録時） | ファミリー失効 |
| GET | `/v1/app-config` | 任意（30秒 Isolate キャッシュ） | 最小版・強制更新・Kill・Feature Flags（ヘッダー `x-app-version-code`） |
| GET | `/v1/me` | Bearer＋DPoP | `userId` / `deviceId` / `billingAccountId` 返却 |
| POST | `/v1/billing/verify` | Bearer＋DPoP＋ユーザー単位レート制限 | Play 課金（`productsv2` / `subscriptionsv2`）のサーバー検証→アカウント照合後に acknowledge / consume |
| GET | `/v1/billing/entitlements` | Bearer＋DPoP | 有効な購入権利と `billingAccountId` 一覧 |
| POST | `/v1/billing/rtdn` | `RTDN_WEBHOOK_SECRET`（定数時間比較） | Cloud Pub/Sub Push の RTDN 受信→Play API 再照会後に返金・取消・失効を反映 |
| DELETE | `/v1/account` | Bearer＋DPoP＋ユーザー単位レート制限 | アプリ内アカウント削除（購入記録は `user_id = NULL` に匿名化保持し再登録時に自動復旧） |
| GET | `/account/delete` | なし | Web のアカウント削除ページ（Google でログイン＋Turnstile＋厳格 CSP） |
| POST | `/v1/account/delete-web` | ID Token＋Turnstile | Web からの削除 |
| PUT | `/v1/admin/app-config` | `ADMIN_TOKEN` | 運用者による設定変更（Isolate キャッシュ即時更新） |
| POST | `/v1/admin/contain` | `ADMIN_TOKEN` | 端末の遮断・ユーザーの全セッション失効（侵害時の封じ込め） |
| CRON | `0 3 * * *` (`scheduled`) | Cloudflare Cron | 期限切れ `used_nonces` / `refresh_tokens` / `rate_counters` の一括削除 |

## セキュリティ・運用上の設計ポイント（v2.2.0）

- **Fail-Closed 原則**: `APP_ENV=test` かつ `INTEGRITY_MODE=disabled-dev` の場合を除き、`PLAY_SERVICE_ACCOUNT_JSON` 未設定や `ALLOWED_CERT_SHA256` 空での迂回を拒否する。
- **原子的な JWT 鍵ローテーション**: 単一 Secret `JWT_KEYS_JSON`（JSON 配列、先頭で署名・全要素で検証）を推奨。1 回の Secret 更新でダウンタイムゼロのローテーションが可能。
- **検証先行の課金処理**: `purchases.productsv2.getproductpurchasev2` / `subscriptionsv2.get` で `obfuscatedExternalAccountId` を fail-closed 照合してから `:acknowledge` または消耗品 `:consume` を呼ぶ。
- **シャード化ハッシュ連鎖監査ログ**: `chain_key = YYYY-MM-DD:s<0..15>` ごとに独立したハッシュ連鎖を構成し、バースト時の単一先端ロック競合を回避。
- **D1 書き込み節約**: `app_config` の 30 秒 Isolate キャッシュ、`/v1/app-config` の二重ロード廃止、`consumeOnce` 内のランダム DELETE 廃止（日次 Cron 一括削除へ移行）。

## Android 側との約束事

- サインイン時の Play Integrity `requestHash` = `base64url(SHA-256("signin|" + nonce + "|" + deviceId + "|" + 正規化 JSON(公開鍵 JWK)))`（`signInRequestHash()`）。
- DPoP-Proof: ヘッダー `{"typ":"dpop+jwt","alg":"ES256","kid":"<deviceId>"}`、ペイロード `{htm, htu, iat, jti, ath?}`、署名は R‖S の 64 バイト（`/v1/auth/refresh` と `/v1/auth/logout` は `ath` なしで送信）。
- 課金: `/v1/auth/google` または `/v1/me` で受け取った `billingAccountId`（64 文字 hex）を `BillingFlowParams.setObfuscatedAccountId(billingAccountId)` に設定して購入し、`POST /v1/billing/verify` に `{ kind, productId, purchaseToken, consumable }` を送る。
