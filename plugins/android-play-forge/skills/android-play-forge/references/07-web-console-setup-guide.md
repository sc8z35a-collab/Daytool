# 07. 【コマンド一切不使用】Web ブラウザ操作だけの本番登録手順テンプレート

AI はこのテンプレートを案件の値で埋めて `<TARGET>/.android-play-forge/SETUP_GUIDE_JA.md` として出力する。`{{...}}` はすべて置き換える。**秘密情報（パスワード・鍵・トークン）は、ユーザーが各サービスの画面に直接入力する。チャットや完了報告フォームに書かせない。**

> 画面名・メニュー名はサービス側の改修で変わることがある。見つからないときは、各画面の検索欄に下記のキーワード（例:「Google Auth Platform」「App integrity」）を入力する。

---

## 0. はじめに（前提条件）

| 必要なもの | 説明 |
| :-- | :-- |
| Google アカウント | 2 段階認証を有効にしておく |
| **Google Play Console のデベロッパーアカウント** | **登録できるのは 18 歳以上**。18 歳未満の場合は保護者など成人のアカウントで登録する。登録料 US$25（1 回）、本人確認あり。個人／組織のどちらで登録するかで要件が変わる |
| GitHub アカウント | このアプリのリポジトリと、署名付きビルド（GitHub Actions）に使う |
| Cloudflare アカウント | 無料プランで開始できる。サービスによっては支払い方法の登録を求められる |
| 支払い方法 | Google Cloud の一部 API や、将来の有料化に備える場合 |

> **Android developer verification**: 2026-09-30 からブラジル・インドネシア・シンガポール・タイで、認定 Android 端末へのアプリ導入に「確認済みデベロッパー」であることが求められ始め、2027 年に全世界へ拡大予定。Play Console で登録したアプリは Play 側で自動的に登録される。学生・趣味の開発者向けには、最大 20 台まで共有できる **限定配布アカウント**（身分証・登録料不要）もある。最新の条件は https://developer.android.com/developer-verification で確認する。

---

## 1. GitHub（リポジトリと Secrets）

1. ブラウザで `https://github.com/{{GITHUB_OWNER}}/{{GITHUB_REPO}}` を開く。
2. **Settings → Secrets and variables → Actions → New repository secret** で次を登録する（値はここにだけ入力する）。

| Secret 名 | 中身 | いつ |
| :-- | :-- | :-- |
| `ANDROID_KEYSTORE_PASSWORD` | 署名鍵のパスワード（6 文字以上、推測されにくいもの） | 最初に |
| `ANDROID_KEYSTORE_BASE64` | 署名鍵ファイルの Base64（手順 1-4 で入手） | 初回ビルド後 |
| `ANDROID_KEY_ALIAS` | 鍵の別名（未設定なら `{{KEY_ALIAS_DEFAULT}}`） | 任意 |
| `{{EXTRA_SECRET_NAMES}}` | 案件固有（例: Worker の URL を秘密扱いにする場合） | 任意 |

3. **Actions** タブ → **{{WORKFLOW_NAME}}** → **Run workflow** → `generate_new_keystore` を **true** にして実行する（**初回だけ**）。
4. 完了した実行の **Summary** に表示される **SHA-1 / SHA-256** を控える。Artifacts の `{{KEYSTORE_ARTIFACT_NAME}}`（保持 1 日）をダウンロードし、中の `release_keystore_base64.txt` の内容を Secret `ANDROID_KEYSTORE_BASE64` に登録する。**このファイルは登録後すぐ削除する。**
5. 以降は `generate_new_keystore` を **false** のまま実行する。

> この鍵は Play App Signing の **アップロード鍵** になる。紛失しても Play Console から再設定できるが、なくさないよう安全な場所に控えを保管する。

---

## 2. Google Cloud Console（認証と API）

1. `https://console.cloud.google.com/` を開き、上部のプロジェクト選択 → **新しいプロジェクト** → 名前 `{{GCP_PROJECT_NAME}}` で作成。
2. 検索欄に **「Google Auth Platform」** と入力して開く。
   - **ブランディング**: アプリ名 `{{APP_NAME}}`、サポートメール、アプリのロゴ（任意）、プライバシーポリシー URL `{{PRIVACY_POLICY_URL}}`、利用規約 URL。
   - **対象（Audience）**: 「外部」を選び、公開ステータスを「本番環境」にする（テスト中はテストユーザーを追加）。
   - **データアクセス**: スコープは `openid`, `email`, `profile` のみ。
3. **クライアント → クライアントを作成**:
   - 種類「**ウェブ アプリケーション**」、名前 `{{APP_NAME}} server` → 作成。表示された **クライアント ID** を控える（= `GOOGLE_WEB_CLIENT_ID`、秘密ではない）。
   - 種類「**Android**」、パッケージ名 `{{APPLICATION_ID}}`、SHA-1 = 手順 1-4 の SHA-1（アップロード鍵）→ 作成。
   - Play Console の手順 4-6 で **アプリ署名鍵の SHA-1** が分かったら、同じ手順で Android クライアントをもう 1 つ追加する。
4. 検索欄に **「Play Integrity API」** → **有効にする**。
5. （課金・Integrity のサーバー検証を使う場合）**IAM と管理 → サービス アカウント → 作成**、名前 `{{APP_SLUG}}-play-server`。**キー → 鍵を追加 → JSON** をダウンロードし、手順 3-5 で Cloudflare の Secret に貼り付けたら **ダウンロードしたファイルは削除する**。

---

## 3. Cloudflare ダッシュボード（無料版）

1. `https://dash.cloudflare.com/` にログイン。
2. **Storage & Databases → D1 → Create** → 名前 `{{D1_DATABASE_NAME}}`。表示された **Database ID** を控える（秘密ではない）。
3. （大容量配信を使う場合）**R2 → Create bucket** → 名前 `{{R2_BUCKET_NAME}}`。
4. **Workers & Pages → Create → Import a repository** → GitHub を連携 → `{{GITHUB_REPO}}` を選択 → **Root directory** に `{{WORKER_ROOT_DIR}}` を指定 → Deploy。
   - デプロイ後の URL（例: `https://{{WORKER_NAME}}.<サブドメイン>.workers.dev`）を控える。
5. 作成した Worker → **Settings → Variables and Secrets → Add**。種類は **Secret**（暗号化）を選ぶ。

| 名前 | 値 | 種類 |
| :-- | :-- | :-- |
| `GOOGLE_CLIENT_IDS` | 手順 2-3 の Web クライアント ID（複数あればカンマ区切り） | Text でも可 |
| `JWT_SECRET_CURRENT` | 64 文字以上のランダムな文字列（パスワード生成機能で作る） | **Secret** |
| `JWT_SECRET_PREVIOUS` | 最初は `JWT_SECRET_CURRENT` と同じ値 | **Secret** |
| `JWT_KID_CURRENT` | `k1` | Text |
| `PLAY_SERVICE_ACCOUNT_JSON` | 手順 2-5 の JSON の中身 | **Secret** |
| `TURNSTILE_SECRET_KEY` | 手順 3-7 のシークレットキー | **Secret** |
| `APP_PACKAGE_NAME` | `{{APPLICATION_ID}}` | Text |
| `ALLOWED_CERT_SHA256` | アップロード鍵とアプリ署名鍵の SHA-256（カンマ区切り） | Text |

6. **Settings → Bindings** で D1（変数名 `DB`）、（使う場合）R2（`ASSETS_BUCKET`）、KV（`CACHE`）を接続する。
7. **Turnstile → Add widget** → ドメインに Worker のホスト名 → **サイトキー**（秘密ではない）と **シークレットキー**（Secret へ）を控える。
8. **Security**（独自ドメインを使う場合はそのゾーン）:
   - **WAF → Managed rules**: 無料のマネージドルールセットを有効にする。
   - **Bots → Bot Fight Mode**: ON。
   - **WAF → Rate limiting rules**: `/v1/auth/*` に「同一 IP から 10 秒に 20 回まで」などのルールを 1 つ作る（無料枠のルール数の範囲で）。
9. D1 のテーブル作成: Worker のリポジトリに含まれる `migrations/` は、GitHub 連携のデプロイ設定（ビルドコマンド）に `npx wrangler d1 migrations apply DB --remote` を追加して自動適用する（AI が設定済みの場合は不要）。

---

## 4. Google Play Console

1. `https://play.google.com/console/` → デベロッパーアカウントを作成（18 歳以上、登録料、本人確認、developer verification）。
2. **アプリを作成**: アプリ名 `{{APP_NAME}}`、既定の言語、アプリ／ゲーム、無料／有料（有料→無料は後から変更できるが、無料→有料はできない）。
3. **テストとリリース → テスト → 内部テスト** → **新しいリリースを作成** → GitHub Actions で作った **AAB** をアップロード。初回アップロード時に **Play アプリ署名** が有効になる（既定）。
4. **個人アカウント（2023-11-13 以降に作成）の場合**: **クローズドテスト** で **12 人以上のテスターが 14 日間連続でオプトイン** しないと本番公開を申請できない。テスター募集を早めに始める（この要件は個人アカウント向け。組織アカウントは対象外）。
5. **ポリシーとプログラム → アプリのコンテンツ**（すべて回答する）:
   - プライバシーポリシー URL: `{{PRIVACY_POLICY_URL}}`
   - アプリのアクセス権: ログインが必要なら、審査担当者が使える手順を記載
   - 広告の有無、コンテンツのレーティング（IARC アンケート）、ターゲットユーザー
   - **データ セーフティ**: `.android-play-forge/DATA_SAFETY_DRAFT.md` の内容を転記
   - **アカウントの削除**: URL `{{ACCOUNT_DELETION_URL}}`
6. **テストとリリース → アプリの完全性（App integrity）**:
   - **アプリ署名** タブの **アプリ署名鍵の証明書 SHA-1 / SHA-256** を控える（手順 2-3 の Android クライアント追加と、Worker の `ALLOWED_CERT_SHA256` に使う）。
   - **Play Integrity API** で手順 2 の Google Cloud プロジェクトをリンクする。
7. （課金がある場合）**収益化 → 商品 → アプリ内アイテム / 定期購入** で商品 ID `{{PRODUCT_IDS}}` を作成。**ユーザーと権限** で手順 2-5 のサービスアカウントのメールを招待し、「財務データの表示」「注文と定期購入の管理」だけを付与する。
8. **メインのストア掲載情報**: 説明文、アイコン（512×512）、フィーチャーグラフィック（1024×500）、スクリーンショット。

---

## 5. 完了報告（AI へ返す値）

`.android-play-forge/USER_COMPLETION_FORM_JA.md` に **秘密ではない値だけ** を書いて AI に渡す。

- パッケージ名、アプリ名
- Google の Web クライアント ID
- Worker の URL、Turnstile のサイトキー
- D1 の Database ID、R2 バケット名
- アップロード鍵とアプリ署名鍵の SHA-1 / SHA-256
- Play の商品 ID
- 終わった手順のチェック

**書かないもの**: パスワード、`JWT_SECRET_*`、サービスアカウント JSON、Turnstile のシークレットキー、`ANDROID_KEYSTORE_BASE64`。
