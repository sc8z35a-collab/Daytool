# 07. 【コマンド一切不使用】Web ブラウザ操作だけの本番登録手順テンプレート

AI はこのテンプレートを案件の値で埋めて `<TARGET>/.android-play-forge/SETUP_GUIDE_JA.md` として出力する。`{{...}}` はすべて置き換える。**秘密情報（パスワード・鍵・トークン）は、ユーザーが各サービスの画面に直接入力する。チャットや完了報告フォームに書かせない。**

> 画面名・メニュー名はサービス側の改修で変わることがある。見つからないときは、各画面の検索欄に下記のキーワード（例:「Google Auth Platform」「App integrity」）を入力する。

---

## 0. はじめに（前提条件）

| 必要なもの | 説明 |
| :-- | :-- |
| Google アカウント | 2 段階認証を有効にしておく |
| **Google Play Console のデベロッパーアカウント** | **登録できるのは 18 歳以上**。18 歳未満の場合は保護者など成人のアカウントで登録する。登録料 US$25（1 回）、本人確認あり。個人／組織のどちらで登録するかで要件が変わる |
| GitHub アカウント | このアプリのリポジトリと、署名付きビルド（GitHub Actions）に使う。初回署名鍵生成は **Private リポジトリ必須** |
| Cloudflare アカウント | 検証は無料プランで開始できるが、**商用本番運用は Workers Paid（US$5/月〜）を推奨基準** とする（D1 書き込み上限・Cron・Observability 余裕のため。Observability は 2026-12-01 から新料金体系が適用される） |
| 支払い方法 | Cloudflare Workers Paid、Google Cloud の一部 API、将来のスケールに備える場合 |

> **Android developer verification**: 2026-09-30 からブラジル・インドネシア・シンガポール・タイで認定 Android 端末への導入に「確認済みデベロッパー」要件が開始され、2027 年（2027-01/03 以降順次）に全世界へ拡大予定。Play Console で登録したアプリは Play 側で自動登録される。学生・趣味の開発者向けには最大 20 台まで共有できる **限定配布アカウント**（身分証・登録料不要）もある。最新条件は https://developer.android.com/developer-verification で確認する。

---

## 1. GitHub（リポジトリ・Secrets・Variables）

1. ブラウザで `https://github.com/{{GITHUB_OWNER}}/{{GITHUB_REPO}}` を開く。初回に署名鍵を CI で生成する場合は、**Settings → General → Danger Zone** でリポジトリが **Private** であることを確認する（Public リポジトリでは鍵生成ジョブが安全のため自動停止する）。
2. **Settings → Secrets and variables → Actions → Secrets → New repository secret** で次を登録する（値はここにだけ入力する）。

| Secret 名 | 中身 | いつ |
| :-- | :-- | :-- |
| `ANDROID_KEYSTORE_PASSWORD` | 署名鍵のパスワード（**16 文字以上**、大小英字・数字・記号混在のランダム文字列） | 最初に |
| `KEYSTORE_ARTIFACT_PASSPHRASE` | 初回鍵 Artifact の GPG AES-256 暗号化用パスフレーズ（**16 文字以上**、`ANDROID_KEYSTORE_PASSWORD` と**別の値**） | 初回生成時のみ（登録後に削除可） |
| `ANDROID_KEYSTORE_BASE64` | 署名鍵ファイルの Base64（手順 1-5 で復号して登録） | 初回ビルド後 |
| `ANDROID_KEY_ALIAS` | 鍵の別名（未設定なら `{{KEY_ALIAS_DEFAULT}}`） | 任意 |
| `{{EXTRA_SECRET_NAMES}}` | 案件固有の秘密値 | 任意 |

3. **Settings → Secrets and variables → Actions → Variables → New repository variable** で非秘密のビルド変数を登録する（手順 2・3 の完了後に最終値へ更新する）。

| Variable 名 | 中身（非秘密） |
| :-- | :-- |
| `FORGE_API_BASE_URL` | Worker の URL（例: `https://{{WORKER_NAME}}.<サブドメイン>.workers.dev`） |
| `FORGE_GOOGLE_WEB_CLIENT_ID` | 手順 2-3 の Google Web クライアント ID |
| `FORGE_CLOUD_PROJECT_NUMBER` | 手順 2-1 の GCP プロジェクト番号（数値） |
| `FORGE_REQUIRES_BACKEND` | バックエンド接続ありなら `true`、オフライン専用なら `false` |

4. **Actions** タブ → **{{WORKFLOW_NAME}}** → **Run workflow** → `generate_new_keystore` を **true** にして実行する（**初回だけ**・Private リポジトリ限定）。
5. 完了した実行の **Summary** に表示される **SHA-1 / SHA-256** を控える。Artifacts の `{{KEYSTORE_ARTIFACT_NAME}}`（保持 1 日）をダウンロードすると GPG 暗号化ファイル `release_keystore_base64.txt.gpg` が入っている。
   - 手元の PC で `KEYSTORE_ARTIFACT_PASSPHRASE` を使って復号する（GUI の Kleopatra / GPG Suite、または `gpg --decrypt release_keystore_base64.txt.gpg > release_keystore_base64.txt`）。
   - 復号した `release_keystore_base64.txt` の中身を GitHub Secret `ANDROID_KEYSTORE_BASE64` に登録する。
   - 登録が終わったら **復号前後のローカルファイル** と GitHub Actions 上の **鍵 Artifact** を削除する（`KEYSTORE_ARTIFACT_PASSPHRASE` も不要になれば削除可）。
6. 以降は `generate_new_keystore` を **false** のまま実行する。

> この鍵は Play App Signing の **アップロード鍵** になる。紛失しても Play Console から再設定できるが、暗号化した控えを安全なオフライン媒体（パスワードマネージャ等）に保管する。

---

## 2. Google Cloud Console（認証・API・RTDN）

1. `https://console.cloud.google.com/` を開き、上部のプロジェクト選択 → **新しいプロジェクト** → 名前 `{{GCP_PROJECT_NAME}}` で作成。
   - ダッシュボードに表示される **プロジェクト ID** と **数値のプロジェクト番号（`CLOUD_PROJECT_NUMBER`）** の両方を控える（`CLOUD_PROJECT_NUMBER` は Play Integrity Standard API に必須）。
2. 検索欄に **「Google Auth Platform」** と入力して開く。
   - **ブランディング**: アプリ名 `{{APP_NAME}}`、サポートメール、アプリのロゴ（任意）、プライバシーポリシー URL `{{PRIVACY_POLICY_URL}}`、利用規約 URL。
   - **対象（Audience）**: 「外部」を選び、公開ステータスを「本番環境」にする（テスト中はテストユーザーを追加）。
   - **データアクセス**: スコープは `openid`, `email`, `profile` のみ。
3. **クライアント → クライアントを作成**:
   - 種類「**ウェブ アプリケーション**」、名前 `{{APP_NAME}} server` → 作成。表示された **クライアント ID** を控える（= `GOOGLE_WEB_CLIENT_ID`、秘密ではない）。
     - **重要**: 手順 3-4 で Worker の URL が確定したら、このウェブクライアントの編集画面に戻り、**承認済み JavaScript 生成元（Authorized JavaScript origins）** に `https://<WORKER_HOST>` を追加する（Play 必須の Web アカウント削除画面 `/account/delete` の Google ログインに必要）。
   - 種類「**Android**」、パッケージ名 `{{APPLICATION_ID}}`、SHA-1 = 手順 1-5 の SHA-1（アップロード鍵）→ 作成。
   - Play Console の手順 4-6 で **アプリ署名鍵の SHA-1** が分かったら、同じ手順で Android クライアントをもう 1 つ追加する。
4. 検索欄に **「Play Integrity API」** → **有効にする**。課金がある場合は **「Google Play Android Developer API」** も有効にする。
5. （課金・Integrity のサーバー検証を使う場合）**IAM と管理 → サービス アカウント → 作成**、名前 `{{APP_SLUG}}-play-server`。**キー → 鍵を追加 → JSON** をダウンロードし、手順 3-3 で Cloudflare の Secret に貼り付けたら **ダウンロードしたファイルは削除する**。
6. （Google Play 課金を使う場合・RTDN 設定）検索欄に **「Pub/Sub」** → **トピックを作成** → ID `{{APP_SLUG}}-play-rtdn`。
   - トピックの **権限 → プリンシパルを追加** で `google-play-developer-notifications@system.gserviceaccount.com` にロール **「Pub/Sub パブリッシャー」** を付与する。
   - 手順 3-4 で Worker URL と `RTDN_WEBHOOK_SECRET` が確定したら、このトピックに **サブスクリプションを作成**（配信タイプ: **Push**、エンドポイント URL: `https://<WORKER_HOST>/v1/billing/rtdn?token=<RTDN_WEBHOOK_SECRET>`）する。

---

## 3. Cloudflare ダッシュボード（鶏と卵を避ける正しい順序）

> 商用本番運用は **Workers Paid（US$5/月〜）** を推奨。`wrangler.jsonc` には日次クリーンアップ用 Cron（`0 3 * * *`）と `observability`（`head_sampling_rate: 0.1`）が組み込まれている。

1. `https://dash.cloudflare.com/` にログイン。
2. **Storage & Databases → D1 → Create** → 名前 `{{D1_DATABASE_NAME}}`。表示された **Database ID** を控える（秘密ではない）。大容量配信を使う場合は **R2 → Create bucket** で `{{R2_BUCKET_NAME}}` も作成する。
3. **Workers & Pages → Create → Import a repository** → GitHub を連携 → `{{GITHUB_REPO}}` を選択 → **Root directory** に `{{WORKER_ROOT_DIR}}` を指定。
   - ビルドコマンド（Deploy command / Build command）に `npx wrangler d1 migrations apply DB --remote` を含める（初回テーブル作成と以降のマイグレーションを自動化）。
   - 初回デプロイ後、作成した Worker の **Settings → Bindings** で D1（変数名 `DB`）、（使う場合）R2（`ASSETS_BUCKET`）、（任意）Rate Limiting Binding（`RATE_LIMITER`）を接続する。
   - **Settings → Variables and Secrets → Add** で次を登録する（暗号化対象は必ず **Secret** を選ぶ）。

| 名前 | 値 | 種類 |
| :-- | :-- | :-- |
| `GOOGLE_CLIENT_IDS` | 手順 2-3 の Web クライアント ID（複数あればカンマ区切り） | Text でも可 |
| `JWT_KEYS_JSON` | `[{"kid":"k1","secret":"<64文字以上のランダム文字列>"}]`（単一 Secret で無停止ローテーション） | **Secret** |
| `ACCOUNT_ID_PEPPER` | 64 文字以上のランダム文字列（削除後の課金履歴再紐付け HMAC 用。紛失しないよう厳重保管） | **Secret** |
| `ADMIN_TOKEN` | 32 文字以上のランダム文字列（`/v1/admin/config` による強制更新・Kill Switch 変更用） | **Secret** |
| `PLAY_SERVICE_ACCOUNT_JSON` | 手順 2-5 の JSON の中身全文 | **Secret** |
| `RTDN_WEBHOOK_SECRET` | 32 文字以上のランダム文字列（課金ありの場合、手順 2-6 の Push URL と同じ値） | **Secret** |
| `TURNSTILE_SECRET_KEY` | 手順 3-5 で発行する Turnstile のシークレットキー | **Secret** |
| `APP_PACKAGE_NAME` | `{{APPLICATION_ID}}` | Text |
| `ALLOWED_CERT_SHA256` | アップロード鍵とアプリ署名鍵の SHA-256（カンマ区切り・**本番 `INTEGRITY_MODE=play` では空不可**） | Text |

4. 再デプロイを実行し、確定した **Worker の URL**（例: `https://{{WORKER_NAME}}.<サブドメイン>.workers.dev` または独自ドメイン）を控える。
5. **確定した Worker URL を使って以下 3 点を戻って設定する**:
   - **Google Cloud（手順 2-3）**: Web クライアントの **承認済み JavaScript 生成元** に `https://<WORKER_HOST>` を追加。
   - **Cloudflare Turnstile → Add widget**: ドメインに `<WORKER_HOST>` を登録 → **サイトキー**（非秘密）を控え、**シークレットキー** を Worker の Secret `TURNSTILE_SECRET_KEY` に登録。
   - **Google Cloud Pub/Sub（手順 2-6、課金あり時）**: Push サブスクリプションのエンドポイント URL に `https://<WORKER_HOST>/v1/billing/rtdn?token=<RTDN_WEBHOOK_SECRET>` を登録。
6. **Security**（独自ドメインを使う場合はそのゾーン）:
   - **WAF → Managed rules**: マネージドルールセットを有効化。
   - **Bots → Bot Fight Mode**: ON。
   - **WAF → Rate limiting rules**: `/v1/auth/*` に「同一 IP から 10 秒に 20 回まで」等のルールを作成（CG-NAT を考慮して極端に厳しくしない）。

---

## 4. Google Play Console

1. `https://play.google.com/console/` → デベロッパーアカウントを作成（18 歳以上、登録料、本人確認、2027 年拡大予定の Android developer verification）。
2. **アプリを作成**: アプリ名 `{{APP_NAME}}`、既定の言語、アプリ／ゲーム、無料／有料（有料→無料は後から変更できるが、無料→有料はできない）。
3. **テストとリリース → テスト → 内部テスト** → **新しいリリースを作成** → GitHub Actions で作った **AAB** をアップロード。初回アップロード時に **Play アプリ署名** が有効になる（既定）。
4. **個人アカウント（2023-11-13 以降に作成）の場合**: **クローズドテスト** で **12 人以上のテスターが 14 日間連続でオプトイン** しないと本番公開を申請できない。テスター募集を早めに始める（組織アカウントは対象外）。
5. **ポリシーとプログラム → アプリのコンテンツ**（すべて回答する）:
   - プライバシーポリシー URL: `{{PRIVACY_POLICY_URL}}`
   - アプリのアクセス権: ログインが必要なら、審査担当者が使える手順を記載
   - 広告の有無、コンテンツのレーティング（IARC アンケート）、ターゲットユーザー
   - **データ セーフティ**: `.android-play-forge/DATA_SAFETY_DRAFT.md` の内容を転記
   - **アカウントの削除**: URL `{{ACCOUNT_DELETION_URL}}`（通常は `https://<WORKER_HOST>/account/delete`）
6. **テストとリリース → アプリの完全性（App integrity）**:
   - **アプリ署名** タブの **アプリ署名鍵の証明書 SHA-1 / SHA-256** を控える（手順 2-3 の Android クライアント追加と、Worker の `ALLOWED_CERT_SHA256` に使う）。
   - **Play Integrity API** で手順 2 の Google Cloud プロジェクトをリンクする。
7. （課金がある場合）
   - **収益化 → 商品 → アプリ内アイテム / 定期購入** で商品 ID `{{PRODUCT_IDS}}` を作成。
   - **収益化の設定 → リアルタイム デベロッパー通知（RTDN）** で手順 2-6 のトピック名 `projects/{{GCP_PROJECT_ID}}/topics/{{APP_SLUG}}-play-rtdn` を入力し、「テスト通知を送信」で 204 応答を確認。
   - **ユーザーと権限** で手順 2-5 のサービスアカウントのメールを招待し、「財務データの表示」「注文と定期購入の管理」だけを付与する。
   - **日本向け課金・サブスク**: `SPECIFIED_COMMERCIAL_TRANSACTIONS_JA.md` を埋めた **特定商取引法に基づく表記** の公開 URL を用意し、アプリ内およびストアから参照できるようにする。
8. **メインのストア掲載情報**: 説明文、アイコン（512×512）、フィーチャーグラフィック（1024×500）、スクリーンショット（2027-04-30 以降の折りたたみ品質基準に備え、大画面／折りたたみ向けスクリーンショット 3 枚以上も準備）。

---

## 5. 完了報告（AI へ返す値）

`.android-play-forge/USER_COMPLETION_FORM_JA.md` に **秘密ではない値だけ** を書いて AI に渡す。

- パッケージ名、アプリ名
- GCP プロジェクト ID、**数値のプロジェクト番号（`CLOUD_PROJECT_NUMBER`）**、Google Web クライアント ID
- Worker の URL、Turnstile のサイトキー、D1 の Database ID、R2 バケット名
- アップロード鍵とアプリ署名鍵の SHA-1 / SHA-256
- Play の商品 ID、特商法表記 URL（日本向け課金時）
- 終わった手順のチェック

**書かないもの**: パスワード、`JWT_KEYS_JSON`、`ACCOUNT_ID_PEPPER`、`ADMIN_TOKEN`、`RTDN_WEBHOOK_SECRET`、`KEYSTORE_ARTIFACT_PASSPHRASE`、サービスアカウント JSON、Turnstile のシークレットキー、`ANDROID_KEYSTORE_BASE64`。
