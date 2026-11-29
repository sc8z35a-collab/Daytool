# 本番登録 完了報告フォーム

`SETUP_GUIDE_JA.md` の手順が終わったら、**秘密ではない値だけ** を書いて AI に渡してください。

> ❌ 書かないもの: パスワード、`JWT_SECRET_*`、サービスアカウントの JSON、Turnstile のシークレットキー、`ANDROID_KEYSTORE_BASE64`、各種トークン。これらは各サービスの画面にだけ入力します。

## 1. アプリ

- パッケージ名（applicationId）: 
- アプリ名: 

## 2. Google Cloud

- プロジェクト ID: 
- Web クライアント ID（`...apps.googleusercontent.com`）: 
- Android クライアントを作成した（アップロード鍵の SHA-1）: [ ]
- Android クライアントを作成した（アプリ署名鍵の SHA-1）: [ ]
- Play Integrity API を有効にした: [ ]

## 3. Cloudflare

- Worker の URL: 
- D1 の Database ID: 
- R2 バケット名（使う場合）: 
- Turnstile のサイトキー: 
- Secrets を登録した（`JWT_SECRET_CURRENT` / `JWT_SECRET_PREVIOUS` / `PLAY_SERVICE_ACCOUNT_JSON` / `TURNSTILE_SECRET_KEY`）: [ ]
- WAF マネージドルール / Bot Fight Mode / レート制限ルール: [ ]

## 4. 署名鍵（GitHub Actions の Summary に出た値）

- アップロード鍵 SHA-1: 
- アップロード鍵 SHA-256: 
- アプリ署名鍵 SHA-1（Play Console → アプリの完全性）: 
- アプリ署名鍵 SHA-256: 
- GitHub Secret `ANDROID_KEYSTORE_BASE64` を登録した: [ ]

## 5. Google Play Console

- アプリを作成した: [ ]
- アカウント種別: 個人 / 組織
- 内部テストに AAB をアップロードした: [ ]
- Play Integrity に Cloud プロジェクトをリンクした: [ ]
- アプリのコンテンツ（プライバシーポリシー / データセーフティ / アカウント削除 URL / レーティング / ターゲット / 広告 / アクセス権）を回答した: [ ]
- 商品 ID（課金がある場合）: 

## 6. 困ったこと・画面が違ったところ

（自由記入）
