# 08. 登録完了後の本番ビルド・検証・配布プロトコル

## 1. 受け取った値の注入（秘密は扱わない）

1. `USER_COMPLETION_FORM_JA.md` の値を検証する（パッケージ名が `applicationId` と一致、クライアント ID の形式 `*.apps.googleusercontent.com`、URL が `https://`、SHA-256 が 64 桁の 16 進）。
2. 非秘密の値だけを反映する:
   - Android: `gradle.properties` か `BuildConfig` フィールド（`GOOGLE_WEB_CLIENT_ID`、`API_BASE_URL`、`TURNSTILE_SITE_KEY`）。Flutter は `--dart-define` / `--dart-define-from-file`（DAYTOOL の方式）。
   - Worker: `wrangler.jsonc` の `database_id`、バケット名、`vars`。
   - RASP の許可証明書リスト（アップロード鍵とアプリ署名鍵の SHA-256）。
3. `grep -R "{{" <TARGET>` でプレースホルダーが残っていないことを確認する。

## 2. 署名付きビルドの経路

| 状況 | 経路 | 理由 |
| :-- | :-- | :-- |
| AI がクラウドのサンドボックスで動いている（Codex のクラウド、Web 版 Claude Code など） | **GitHub Actions**（`templates/github-workflows/android_enterprise_release.yml`）。ユーザーは Actions 画面で **Run workflow** を 1 回押すだけ | 署名鍵とパスワードを AI のセッションに持ち込まない |
| AI がユーザー自身の PC で動いている（Claude Code CLI、Antigravity、Codex CLI） | ユーザー PC 内の鍵でローカル署名ビルドしてもよい（鍵のパスは環境変数か `key.properties`、Git には入れない） | 鍵がユーザーの管理下から出ない |
| SDK・ネットワークがない | GitHub Actions へ誘導 | ビルド自体ができない |

- リリースビルドがデバッグ鍵にフォールバックしないこと（`templates/android-build-config/app/build.gradle.kts` は署名情報がなければ失敗する）。
- 初回だけ `generate_new_keystore = true` で鍵を生成し、以後は Secrets の鍵を使う（07 の手順 1）。

## 3. 成果物の検証（必須）

```bash
bash <SKILL_DIR>/scripts/verify_16kb_and_signing.sh app-release.apk
bash <SKILL_DIR>/scripts/verify_16kb_and_signing.sh app-release.aab
```

確認すること:
1. 64 ビット ABI（arm64-v8a / x86_64）の全 `.so` の ELF `PT_LOAD` セグメントのアライメントが 16 KB（0x4000）以上（32 ビットの `.so` は対象外として一覧表示のみ）。
2. APK 内の非圧縮の 64 ビット `.so` が 16 KB 境界に配置（zip 整列）。
3. 署名の検証（`apksigner verify --verbose --print-certs`、なければ `jarsigner -verify` / `keytool -printcert -jarfile`）。証明書 SHA-256 が **アップロード鍵** と一致。
4. `versionCode` が前回より大きい、`debuggable` でない、`targetSdk 37`。
5. SHA-256 チェックサム（`SHA256SUMS.txt`）を出力。

## 4. 配布物（ユーザーへ渡すもの）

| 成果物 | 用途 |
| :-- | :-- |
| `app-release.aab` | Play Console へアップロード（内部テスト → クローズド → 本番） |
| `app-release.apk` | 実機での動作確認（提供元不明アプリのインストールを許可して導入）。developer verification の対象地域では、確認済みデベロッパー登録が必要になる場合がある |
| `mapping.txt` | Play Console の「App bundle explorer → ダウンロード → 難読化解除ファイル」へアップロード（クラッシュの解読用）。公開リポジトリには置かない |
| ネイティブデバッグシンボル | NDK を使う場合。Play Console へアップロード |
| `SHA256SUMS.txt` | 改ざん確認 |
| `reports/`（監査・適合証跡・テスト結果） | 審査・監査の提出資料 |
| `OPERATIONS_RUNBOOK.md`・`INCIDENT_RESPONSE_PLAYBOOK.md` | 運用開始後の手順 |

## 5. Play への出し方

1. 内部テストに AAB をアップロード → 自分の端末で Play からインストールして確認（Play Integrity が `PLAY_RECOGNIZED` になるのはここから）。
2. クローズドテスト（個人アカウントは 12 人・14 日の要件）。
3. 本番は **段階的公開**（1% → 5% → 20% → 50% → 100%）。クラッシュ率・ANR 率・不正率を見て、問題があれば **公開を停止** し、`minVersion` と Feature Flag で影響を止める（09）。

## 6. 報告テンプレート（ユーザーへの最終報告）

- 何を作ったか（ドメイン・方式・主要な変更）
- 棚卸し表の結果（✅ の数 / 総数、⚠ の承認内容）
- ゲート結果（監査 PASS/WARN/FAIL 数、テスト件数、16 KB、署名）
- 実行できなかった検証（理由と、代わりに CI で行う手順）
- 成果物の場所と SHA-256
- 次にユーザーがやること（Play へのアップロード、テスター募集など）
