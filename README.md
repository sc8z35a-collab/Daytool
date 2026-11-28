# DAYTOOL

Android 特化の白基調ミニマリズム複合ツールアプリ（**GNU GPL v3.0**）と、Cloudflare Workers + D1 による超低コスト差分同期バックエンドのモノレポです。

## 特徴

### 共通基盤（DAYTOOL ハブ）
- **白基調ミニマリズム UI**: `#FFFFFF` / `#F7F7F7` / 黒アイコン・細線・Tabular Figures 数値表記、スマホ縦横レスポンシブ対応。
- **初回のみオンライン認証・以降完全オフライン無制限動作**:
  - Android Credential Manager（`google_sign_in ^7.2.0`）→ Cloudflare Workers での実 Google 公開鍵（JWKS / RS256）署名検証 → 独自 HS256 JWT + ローテーション Refresh Token を `flutter_secure_storage` へ保存。
  - 認証済みセッションがあれば、機内モード・オフライン・長期オフライン後の Refresh Token 失効時でも **ローカルでのツール実行・書き出し・ログ閲覧を一切ブロックしません**（失効時のみ同期ステータスに非侵襲な再認証案内を表示）。
- **最小コスト差分同期（Cloudflare D1 無料枠最適化）**:
  - すべての設定・書き出しログをローカル Drift (SQLite) へ即時保存し、オンライン復帰時のみ `POST /v1/sync` 1リクエスト・`D1.batch()` で差分同期（動画本体・サムネイルは一切アップロードしません）。
- **実測端末スペック＆`MediaCodecList`プローブ**:
  - Kotlin Platform Channel でメーカー・モデル・SoC・RAM・ABI・コーデック別 HW エンコーダ実測上限（最大解像度・FPS・ビットレート・CBR 対応可否）を実測表示。

### ツール 1 作目：「メディア連結ツール」
- **3 経路の大量ファイル取り込み（数千件対応・Binder 上限回避）**:
  1. **端末メディア一覧**（アプリ内 `MediaStore` ページングピッカー・アルバム別・長押し範囲選択）
  2. **ファイル選択**（SAF `ACTION_OPEN_DOCUMENT` 複数選択）
  3. **フォルダ一括取り込み**（SAF `ACTION_OPEN_DOCUMENT_TREE` ネイティブページング走査）
- **仮想スクロール＋メモリ上限付き非同期サムネイルキャッシュ**: `itemExtent` 固定の `ReorderableListView.builder` とネイティブ/Dart 2段 LRU キャッシュ。
- **`0.05s`（50ms 整数ティック）精密尺調整 & 累積タイムスタンプ同期**:
  - 画像表示時間・動画 IN/OUT トリミング・全画像/選択中への一括適用に対応。
  - 累積タイムスタンプ基準のフレーム境界割当と 48kHz 整数サンプル同期により、10,000 クリップ連結でも累積音ズレを数学的にゼロ化。
- **メモリ安全・無ノイズ 2 段階マイクロチャンク連結パイプライン**:
  - **Stage 1a**: 1 クリップ単位のマイクロチャンクで正規化し OOM を防止。中間ファイル（MKV / ProRes は MOV）の音声を非圧縮 `pcm_s16le`（48kHz ステレオ）で統一し、0.05s 連結時の AAC プライミング起因の音ズレ・プチノイズを根本解消。
  - **Stage 1b**: 50〜100 チャンクごとに `-f concat -c copy` で無劣化バッチ集約し、消費済みチャンクを即削除。
  - **Stage 2**: 最終結合時のみ映像 `-c:v copy`・音声のみコンテナ厳密対応コーデックへ一括エンコード。
    - MP4 / MOV (`H.264 / HEVC / AV1 / MPEG-4`) → `AAC`
    - WebM (`VP9`) → `Opus`
    - MKV (`AV1`) → `Opus`
    - MOV (`ProRes`) → `pcm_s16le`
- **Android HW `MediaCodec` 優先 + Full GPL FFmpeg 自動フォールバック**:
  - `*_mediacodec` 実行時は `-bitrate_mode`（`cbr` / `vbr`）を使用。HAL エラー時は Full GPL SW エンコーダ（`libx264` / `libx265` / `libvpx-vp9` / `libaom-av1` / `mpeg4` / `prores_ks`）へ自動切替。
  - EXIF Orientation / 動画 Rotation 自動補正、10bit HDR 動画混在時の BT.709 / `yuv420p` 色変換、HEIC/HEIF/AVIF/RAW 画像の Android `ImageDecoder` フォールバックを標準装備。
- **Foreground Service & 即時ギャラリー反映**:
  - 通知バーに進捗率・経過時間・キャンセル操作ボタンを表示（Android 15 `mediaProcessing` / `onTimeout` 対応）。
  - `MediaStore`（API 29+ `IS_PENDING` / API 24–28 `MediaScanner`）で `Movies/DAYTOOL/` へ保存し、一時ファイルを `finally` + 起動時スイープで確実に削除。

---

## ディレクトリ構成

```text
Daytool/
├── LICENSE          # GNU General Public License v3.0
├── NOTICE.md        # Third-party / FFmpegKit Full GPL notices
├── backend/         # Cloudflare Workers (TypeScript) + D1 + Vitest
└── app/             # Flutter Android App (io.github.sc8z35a.daytool) + Kotlin Channels
```

---

## セットアップ・テスト・ビルド手順

### 1. Cloudflare Workers Backend (`backend/`)

```bash
cd backend
npm install
cp .dev.vars.example .dev.vars
# .dev.vars に GOOGLE_CLIENT_IDS と JWT_SECRET を設定
# wrangler.jsonc の database_id に作成済み D1 ID を設定

# ローカル D1 マイグレーション適用
npm run db:migrate:local

# 型チェック & Miniflare 実 D1 結合テスト
npm run typecheck
npm test

# 本番デプロイ
npx wrangler secret put GOOGLE_CLIENT_IDS
npx wrangler secret put JWT_SECRET
npm run db:migrate:remote
npm run deploy
```

### 2. Flutter Android App (`app/`)

- **Application ID**: `io.github.sc8z35a.daytool`

```bash
cd app
flutter pub get
cp env.example.json env.json
# env.json に DAYTOOL_API_BASE_URL と GOOGLE_SERVER_CLIENT_ID を設定

# Drift コード生成（DB スキーマ変更時）
dart run build_runner build

# 静的解析 & ユニット/Widget テスト
flutter analyze
flutter test

# Debug / Release APK ビルド
flutter build apk --debug --dart-define-from-file=env.json
flutter build apk --release --dart-define-from-file=env.json
```

> **Note (CI / 共有 IP 環境での Maven Central 429 回避)**:
> `app/android/settings.gradle.kts` および `app/android/build.gradle.kts` では Google 公式の Maven Central ミラー (`https://maven-central.storage-download.googleapis.com/maven2`) を優先配置しています。

### 3. GitHub Actions からの本番署名付き APK / AAB ビルド

リポジトリの **Settings > Secrets and variables > Actions** に以下を設定すると、ブラウザ上の **Actions > Build Android Release (APK / AAB)** からコマンド操作なしで本番署名済み APK / AAB を生成・ダウンロードできます。

| GitHub Secret | 必須 | 用途 |
| :--- | :---: | :--- |
| `ANDROID_KEYSTORE_PASSWORD` | 必須 | PKCS12 キーストアのパスワード（6 文字以上、ストア・鍵共通） |
| `ANDROID_KEYSTORE_BASE64` | 2 回目以降必須 | PKCS12 キーストアファイルの Base64 文字列 |
| `ANDROID_KEY_ALIAS` | 任意 | キーストアエイリアス（未設定時は `daytool`） |
| `DAYTOOL_API_BASE_URL` | 任意 | Cloudflare Workers の URL（`--dart-define` で注入） |
| `GOOGLE_SERVER_CLIENT_ID` | 任意 | Google OAuth 2.0 Web クライアント ID（`--dart-define` で注入） |

- **初回のみ**: `ANDROID_KEYSTORE_PASSWORD` を登録後、`generate_new_keystore = true` でワークフローを実行します。Job Summary に `SHA-1` / `SHA-256` が表示され、Artifact `daytool-release-keystore-base64`（保持期限 1 日）に `release_keystore_base64.txt` が出力されるため、その中身を `ANDROID_KEYSTORE_BASE64` へ登録してください。
- **2 回目以降**: `generate_new_keystore = false`（デフォルト）のまま `build_format`（`apk` / `aab` / `both`）を選んで実行します。

---

## ライセンス

本プロジェクトは **GNU General Public License v3.0 (GPL-3.0)** のもとで公開されています。詳細は [LICENSE](./LICENSE) および [NOTICE.md](./NOTICE.md) を参照してください。