# 本番登録 完了報告フォーム

`SETUP_GUIDE_JA.md` の手順が終わったら、**秘密ではない値だけ** を書いて AI に渡してください。

> ❌ 書かないもの: パスワード、`JWT_KEYS_JSON`、`ACCOUNT_ID_PEPPER`、`ADMIN_TOKEN`、`RTDN_WEBHOOK_SECRET`、`KEYSTORE_ARTIFACT_PASSPHRASE`、サービスアカウントの JSON、Turnstile のシークレットキー、`ANDROID_KEYSTORE_BASE64`、各種トークン。これらは各サービスの画面にだけ入力します。

## 1. アプリ

- パッケージ名（applicationId）: 
- アプリ名: 

## 2. Google Cloud

- プロジェクト ID: 
- プロジェクト番号（数値 / `CLOUD_PROJECT_NUMBER`）: 
- Web クライアント ID（`...apps.googleusercontent.com`）: 
- Web クライアントの「承認済み JavaScript 生成元」に `https://<WORKER_HOST>` を登録した: [ ]
- Android クライアントを作成した（アップロード鍵の SHA-1）: [ ]
- Android クライアントを作成した（アプリ署名鍵の SHA-1）: [ ]
- Play Integrity API（課金ありなら Google Play Android Developer API も）を有効にした: [ ]
- （課金あり時）Pub/Sub トピックと Push サブスクリプション（RTDN）を作成した: [ ]

## 3. Cloudflare

- プラン: Free（検証中） / Workers Paid（商用推奨）
- Worker の URL: 
- D1 の Database ID: 
- R2 バケット名（使う場合）: 
- Turnstile のサイトキー: 
- Secrets を登録した（`JWT_KEYS_JSON` / `ACCOUNT_ID_PEPPER` / `ADMIN_TOKEN` / `PLAY_SERVICE_ACCOUNT_JSON` / `RTDN_WEBHOOK_SECRET` / `TURNSTILE_SECRET_KEY`）: [ ]
- 非秘密 Var `ALLOWED_CERT_SHA256` と `APP_PACKAGE_NAME` を設定した: [ ]
- D1 マイグレーション適用・日次 Cron（`0 3 * * *`）確認済み: [ ]
- WAF マネージドルール / Bot Fight Mode / レート制限ルール: [ ]

## 4. 署名鍵と GitHub Actions（GitHub Actions の Summary に出た値）

- リポジトリ種別: Private / Public（初回鍵生成は Private 必須）
- アップロード鍵 SHA-1: 
- アップロード鍵 SHA-256: 
- アプリ署名鍵 SHA-1（Play Console → アプリの完全性）: 
- アプリ署名鍵 SHA-256: 
- GitHub Secret `ANDROID_KEYSTORE_PASSWORD`（16文字以上）・`KEYSTORE_ARTIFACT_PASSPHRASE`（別値16文字以上）・復号後の `ANDROID_KEYSTORE_BASE64` を登録した: [ ]
- 復号用ローカルファイルと鍵 Artifact を削除した: [ ]
- GitHub Repository Variables（`FORGE_API_BASE_URL` / `FORGE_GOOGLE_WEB_CLIENT_ID` / `FORGE_CLOUD_PROJECT_NUMBER` / `FORGE_REQUIRES_BACKEND`）を登録した: [ ]

## 5. Google Play Console

- アプリを作成した: [ ]
- アカウント種別: 個人 / 組織
- 内部テストに AAB をアップロードした: [ ]
- Play Integrity に Cloud プロジェクトをリンクした: [ ]
- アプリのコンテンツ（プライバシーポリシー / データセーフティ / アカウント削除 URL / レーティング / ターゲット / 広告 / アクセス権）を回答した: [ ]
- 商品 ID（課金がある場合）: 
- （課金あり時）Play Console に RTDN トピックを接続しテスト通知 204 を確認した: [ ]
- （日本向け課金あり時）特定商取引法に基づく表記の公開 URL: 

## 6. 困ったこと・画面が違ったところ

（自由記入）
