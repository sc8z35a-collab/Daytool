# DAYTOOL

Android 特化の白基調ミニマリズム複合ツールアプリ（**GNU GPL v3.0**）と、Cloudflare Workers + D1 による超低コスト差分同期バックエンドのモノレポです。

## 特徴

### 共通基盤（DAYTOOL ハブ）
- **白基調ミニマリズム UI**: `#FFFFFF` / `#F7F7F7` / 黒アイコン・細線・Tabular Figures 数値表記、スマホ縦横レスポンシブ対応。
- **初回のみオンライン認証・以降完全オフライン無制限動作**:
  - Android Credential Manager（`google_sign_in ^7.2.0`）→ Cloudflare Workers での実 Google 公開鍵（JWKS / RS256）署名検証 → 独自 HS256 JWT + ローテーション Refresh Token を `flutter_secure_storage` へ保存。
  - 認証済みセッションがあれば、機内モード・オフライン・長期オフライン後の Refresh Token 失効時でも **ローカルでのツール実行・書き出し・ログ閲覧を一切ブロックしません**（失効時のみ同期ステータスに非侵襲な再認証案内を表示）。
- **最小コスト差分同期（Cloudflare D1 無料枠最適化）**:
  - すべての設定・書き出しログをローカルの暗号化 Drift (SQLite3MultipleCiphers) へ即時保存し、オンライン復帰時のみ `POST /v1/sync` 1リクエスト・`D1.batch()` で差分同期（動画本体・サムネイルは一切アップロードしません）。
- **Secua Z2 / テッペキ 24 層セキュリティ基盤（6 ドメイン・64 実検査項目）**:
  - サプライチェーン検証・Rust 直接 syscall 改ざん検知・Google ルート検証付き Key Attestation・SQLite 全 DB 暗号化・2 段メディア処理プロセス隔離（`isolatedProcess` + `:media_worker`）・RFC 9449 DPoP・クロスアンカー改ざん不可監査ログを統合（Fail-Close・信頼ティア Tier-A〜D）。
  - 詳細仕様: [`docs/SECUA_Z2_TEPPEKI_24_JA.md`](docs/SECUA_Z2_TEPPEKI_24_JA.md)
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

### ツール 2 作目：「AI アプリ化プラグイン」（android-play-forge）
- 任意のプロジェクト／GitHub リポジトリを、元の機能を落とさずに Google Play 商用 Android アプリへ変換する AI エージェント用プラグイン **android-play-forge**（MIT License）を、アプリ内から配布します。
- **4 種類のパッケージ**: 統合版（推奨）/ Google Antigravity 版 / Claude Code 版 / OpenAI Codex 版。
- **ワンタップ保存**（`Download/DAYTOOL/`、API 29+ は `MediaStore.Downloads`・権限不要、API 24–28 は実行時に保存許可を確認）と **ワンタップ共有**（`FileProvider` の読み取り専用一時コピー → 共有シート）。
- **改ざんチェック**: 同梱 ZIP と説明書は、`manifest.json` の SHA-256・サイズと一致したときだけ保存・共有・表示します。
- **起動プロンプト生成**: 対象（GitHub URL / パス）と種類（ゲーム・学習・ツールなど）を選ぶと、選んだ AI 向けのプロンプトを作ってコピーできます。
- **オフライン説明書**: 機内モードでも完全説明書（`MANUAL_JA.md`）を閲覧できます。新しい外部パッケージは追加していません。

### ツール 3 作目：「Bucket PASS 2026」（PASS）
- **完全オフライン・ゼロ知識型の金庫**: パスワードとメディアを端末内だけで暗号化して保管します。PASS は通信せず、DAYTOOL のクラウド同期にも一切含まれません（ハブには本体同期の OFF トグルも追加）。
- **耐量子ハイブリッド多重暗号**: StrongBox（なければ TEE）のハードウェアペッパー＋Argon2id → ML-KEM-1024 + X25519 鍵ラップ → 内層 AES-256-GCM ＋外層 RFC 8439 ChaCha20-Poly1305。暗号処理は Rust ネイティブコア `libpass_core.so`（16 KB ページアライン）に集約。
- **4 段階パスワード判定**: 赤「危険」／オレンジ「ブロック対象」／青「OK」／緑「完全OK」をリアルタイム表示し、赤・オレンジは登録不可。入力は OS のキーボードを通らない独自キーパッド。
- **3 機能**: パスワード格納（100 文字以内・30 秒で消えるコピー・TXT/JSON のドライラン取り込み）、メディア格納（JPEG/PNG/MP4/MOV/txt/md、位置情報などの無劣化除去、中断後の再開、メモリ内再生と音声保護）、改ざん不可の刻印ログ（SHA-512 連鎖＋ECDSA P-256 / ML-DSA-65 二重署名＋Merkle 検証）。
- **即時ロック**: 画面を離れる・電源ボタン・通知・着信・10 分の無操作・戻る 2 回（1 秒以内）でロック。3 回の誤入力ごとに 20 → 40 → 80 → 160 分のロックアウト（時計の変更・再起動では短縮不可）。
- 仕様・運用手順・残存リスク: [`docs/BUCKET_PASS_2026_SPEC_JA.md`](docs/BUCKET_PASS_2026_SPEC_JA.md)

### ツール 4 作目：「Rocin'Time v1.0」（10 年固定タイムカプセル）
- **完全オフライン暗号カプセル＋2036 年自立復号**: `drand quicknet` BLS12-381 IBE + Argon2id (512 MiB) + 3 層 AEAD + 100% RS-FEC + 純 Rust ZIP64 (`rust/rocintime_core`) に加え、2036 年に単体復号可能な `wasm32-wasip2` WASI バイナリ (`decryptor.wasm`, ML-DSA-65 + SLH-DSA 二重 PQC 署名) および純 Python 参照復号器 (`scripts/ref_decryptor.py`) を備えます。
- 仕様書: [`docs/ROCINTIME_SPEC_V1_JA.md`](docs/ROCINTIME_SPEC_V1_JA.md)

### ツール 5 作目：「DAYTOOL Radio」（エフェメラル生成ラジオ）
- **巻き戻し不可ライブ生成＋24-bit FLAC エアチェック録音**: C++20 リアルタイム音響エンジン（`cpp/radio_core`, Oboe 1.11.2 + libFLAC 1.5.0 + ONNX Runtime 1.32.0 INT8 作曲モデル）を独立プロセス `:radio_engine` で動作させ、Standard（16-bit / 5–7%/時目安）と Ultra（24-bit / 10–16%/時目安 / RAM 上限 3.5 GB）の 2 ティアを提供。
- **40 楽器実録スタジオパック（CC0-1.0 / CC-BY-3.0）**: スターター（3.3 MB）をリポジトリ・Play AAB に同梱し、フルオフライン直接配布 APK には GitHub Releases（`radio-packs-v1`）から SHA-256 検証済みの Standard（132 MB / 16-bit）＋ Ultra（463 MB / 24-bit）を同梱可能（詳細帰属: [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md)）。

### ツール 6 作目：「Country Itizu」
- **白基調ミニマリズム＋1 地点固定ロック**: 未ロック時は中央に青色 `GO` ボタンのみ。`GO` 押下で滑らかモーションから愛知の田舎（非 DID 公道 120 地点）のランダム 1 箇所と自転車ルートへ固定展開（キャンセル／引き直し UI なし）。7 つの名称由来（`Country` / `Count` / `Aichi（Iti）` / `愛知の地図` / `I TIZU` / `aichi's` / `一途（ITIZU）`）は右上極小 `...` メニューから常時確認可能。
- **オフライン GNSS 300m 厳密判定＆天井最適化**: 純 AOSP `LocationManager` + `GeographicLib-Java 2.1`（WGS84 Karney 測地線）により機内モード単独で半径 300m・精度 50m 以内・3 エポック連続成立を判定。L1/L5・QZSS 重み付け、DEM 36 方位地平線 Sky-Masking による山壁 NLOS 棄却、適応 `setFullTracking(true)`、表示専用 GNSS+IMU EKF/HMM、POCO F7（気圧計非搭載）向け DEM 自動フォールバック、15 秒ストール Watchdog、`PowerManager` Thermal Headroom 保護を実装。
- **多層非リセット永続化（完全ローカル・D1 非同期）**: 暗号化 Drift DB（スキーマ v3・Cloudflare D1 非接続）と Android Keystore（StrongBox 優先 / TEE）封印独立 `.seal` ファイルの 2 重アンカー照合により、タスクキル・Force-Stop・再起動・片側 DB 削除に対して自動自己修復し、両側改ざん時は Fail-Close 停止。
- **暗号コミット抽選・Skyplot 指紋アート・ゼロ座標証明**: CSPRNG シーズン順列＋Merkle Root 証明、到達瞬間 Skyplot 指紋アート描画、緯度経度を含まない ECDSA 署名付きゼロ座標到達証明レシート、出発 500m プライバシーマスク付き GPX 1.1 出力に対応。
- **GPL v3 クリーンオフライン地図＆純 Kotlin ルーター**: `maplibre` + Ed25519 署名検証済み愛知オフラインパック（PMTiles + OSM 自転車道路グラフ + `ITZH0001` DEM 地平線テーブル）＋外部 Google Maps Intent ハンドオフ。
- 仕様書・POCO F7 実機検証ランブック: [`docs/COUNTRY_ITIZU_SPEC_V1_JA.md`](docs/COUNTRY_ITIZU_SPEC_V1_JA.md) / [`docs/country_itizu/POCO_F7_VERIFICATION_RUNBOOK.md`](docs/country_itizu/POCO_F7_VERIFICATION_RUNBOOK.md)

### ツール 7 作目：「Cash Drive APP v1.0」（隔離アーカイブ＆ランナー基盤）
- 自作ゲーム・お蔵入りアプリの隔離実行基盤（`:cash_drive` プロセス + `isolatedProcess` 検疫 + `CDSV1` 暗号スナップショット）。
- 仕様書: [`docs/CASH_DRIVE_SPEC_V1_JA.md`](docs/CASH_DRIVE_SPEC_V1_JA.md)

### ツール 8 作目：「SS Mangan（セキュリティー・シークレット・マンガン）」
- **全揮発・隔離プロセス匿名検索クライアント**: Android 16（API 36）以上・64-bit 端末（POCO F7 / HyperOS 3+ 想定）向けランタイムゲートと Secua Z2 連動で動作。メインプロセスの `WebView.disableWebView()` を維持したまま独立プロセス `:ss_mangan`（`setDataDirectorySuffix("ss_mangan")`＋`ProfileStore` 揮発プロファイル）で隔離実行し、バックグラウンド遷移・パニック消去・Secua Z2 L21 検知時に Cookie/Storage/キャッシュおよびプロセスを即時焼却します。
- **純フェイルクローズ匿名出口＆規約準拠ハイブリッド検索**: システム VPN（`TRANSPORT_VPN`）または外部 HTTP/SOCKS5 プロキシ（Orbot 等）が未構成の場合はすべての通信を遮断。無料インタラクティブ検索（Startpage / DuckDuckGo Lite / Brave Web）と、任意 BYOK（Brave Search API・自前 SearXNG JSON API）に対応し、ODoH（RFC 9230）/ DoH（RFC 8484）＋短命 Rust ループバック `CONNECT:443` プロキシ（`127.0.0.1:0`）で HTTPS-Only・トラッカー遮断（`adblock-rust`）・オフライン脅威ハッシュ照合を行います。
- **4 つのセキュリティ拡張**: ① **Airlock ゼロ JS 先読み**（Rust `ammonia 4.2.5` 無害化→必要時のみ WebView 昇格）、② **プライバシー漏洩予算＆自動焼却**（Canvas/WebGL/Audio 指紋試行や別ドメイン遷移で `ProfileStore` 自動ローテート）、③ **端末内ノイズ除去リランカー**（uBlacklist 互換ブロック／一次資料ブースト・URL 重複統合）、④ **無権限 `isolatedProcess` 事前検疫**（JSON/HTML/フィルタリストを `ParcelFileDescriptor` 越しに事前検証）。
- **入力・認証保護**: OS 生体認証 / 端末ロック（`BiometricPrompt`）・`FLAG_SECURE`・`IME_FLAG_NO_PERSONALIZED_LEARNING`＋`PassImeGuard`＋内蔵簡易キーパッド・30 秒自動消去クリップボード・ゼロ PII メモリ内診断（最大 256 件）・Android 17 向け `ACCESS_LOCAL_NETWORK` 非宣言を徹底。
- 仕様書・POCO F7 実機検証ランブック: [`docs/SS_MANGAN_SPEC_V1_JA.md`](docs/SS_MANGAN_SPEC_V1_JA.md) / [`docs/ss_mangan/POCO_F7_VERIFICATION_RUNBOOK.md`](docs/ss_mangan/POCO_F7_VERIFICATION_RUNBOOK.md)

### ツール 9 作目：「SimBench v1.0」（完全オフライン 2D 物理・流体・光学 GI サンドボックス）
- **4 段階画質／フレームレートティア切替**: **24 Hz 最高画質**（1.5× SSAA + 4× MSAA・6 段 Radiance Cascades・RGB 分光・65,536 粒子・8 サブステップ）→ **30 Hz 高画質** → **60 Hz FPS 優先** → **120 Hz FPS 最優先** を設定および HUD から即時切替。Android 16 ARR / `Surface.setFrameRate()` と `PowerManager` Thermal Headroom 自動縮退、作業 RAM 512 MiB ハード上限を強制します。
- **3 大拡張機能（全搭載）**: ① **案 A（Opto-Thermal Coupled Radiance）** レーザー集光＆2D GI 放射輝度から流体熱場へ熱エネルギーを注入し「光→集光→沸騰／融解→タービン駆動」を閉ループ化、② **案 B（Modal-Acoustic Physics Synth）** 録音サンプル 0 B・マイク権限ゼロの Oboe 1.11.2 リアルタイム物理共振音響（衝突嵐集約＋`-0.5 dBFS` リミッタ）、③ **案 C（Dual-Gear Preview-to-Cinema）** 60/120 Hz 編集シーンをワンタップで 24 Hz Cinema Ultra オフスクリーン書き出し（`mediaProcessing` FGS・PNG/CSV・作成時物理密度ロック対応）。
- **30 種の内蔵商用プリセット＆3 プロセス隔離**: 5 カテゴリ×6 種のプリセット、完全オフライン・新規危険権限ゼロ、入場時 `BiometricPrompt`＋Bucket PASS 即時ロック、無権限 `isolatedProcess`（`SimQuarantineService`）による外部 `.simbench.json` 検疫・任意 ML-DSA-65 署名検証、`SBWL1` 暗号 WAL、`VkPipelineCache` HMAC 封印を実装。
- 仕様書・POCO F7 実機検証ランブック: [`docs/SIMBENCH_SPEC_V1_JA.md`](docs/SIMBENCH_SPEC_V1_JA.md) / [`docs/simbench/POCO_F7_VERIFICATION_RUNBOOK.md`](docs/simbench/POCO_F7_VERIFICATION_RUNBOOK.md)

---

## ディレクトリ構成

```text
Daytool/
├── LICENSE                          # GNU General Public License v3.0（DAYTOOL 本体）
├── NOTICE.md                        # Third-party / FFmpegKit Full GPL / SS Mangan MPL-2.0 / OSS notices
├── THIRD_PARTY_NOTICES.md           # DAYTOOL Radio CC-BY-3.0 / CC0-1.0 音源帰属
├── backend/                         # Cloudflare Workers (TypeScript) + D1 + Vitest
├── app/                             # Flutter Android App (io.github.sc8z35a.daytool) + Kotlin Channels
│   ├── assets/plugins/              # android-play-forge ZIP 4 種 + manifest.json + MANUAL_JA.md
│   ├── assets/itizu/                # Country Itizu 愛知 120 地点カタログ + 自転車プロファイル
│   ├── assets/radio/                # DAYTOOL Radio pack_manifest.json（SHA-256・帰属メタ）
│   └── assets/cash_drive/           # Cash Drive 静的マニフェスト & .cdpak エントリ
├── expert_tool/                     # 別 APK「Expert Tool」(io.github.sc8z35a.experttool)・14専門ツール内蔵・セキュリティ機能ゼロ
├── plugins/android-play-forge/      # プラグインの単一ソース（MIT License）
├── rust/daytool_crypto_common/      # PASS / Rocin'Time / SimBench 共通暗号クレート
├── rust/pass_core/                  # Bucket PASS 2026 + Cash Drive .cdsave コア（libpass_core.so）
├── rust/mangan_core/                # SS Mangan 匿名検索・Airlock・ODoH・プロキシコア（libmangan_core.so）
├── rust/rocintime_core/             # Rocin'Time v1.0 コア（librocintime_core.so + decryptor.wasm）
├── rust/sim_codec/                  # SimBench v1.0 検疫・SBIR1・ML-DSA-65・SBWL1・PNG/APNG/CSV（libsim_codec.so）
├── cpp/radio_core/                  # DAYTOOL Radio C++20 エンジン（Oboe + libFLAC + ORT 1.32.0）
├── cpp/sim_core/                    # SimBench v1.0 C++20 物理・流体熱相変化・2D GI・モーダル音響（libsim_core.so）
├── tools/                           # Radio INT8 ONNX 学習・量子化 & 40 楽器 .rdpk ビルダー
├── scripts/setup_dev_env.sh         # 全ツール統合の冪等開発環境セットアップ（apt/Python/ORT/Wasmtime/pmtiles/Rust/npm/Flutter）
├── scripts/build_all_native.sh      # 全ネイティブ .so (16 KB) + decryptor.wasm + 任意フル音源パック一括ビルド
├── scripts/build_mangan_core.sh     # mangan_core を Android 64-bit 用にビルドし 16 KB アラインを検査
├── scripts/build_sim_core.sh        # SimBench (sim_codec + sim_core) ホスト ASan/UBSan テスト & Android 16 KB ビルド
├── scripts/fetch_radio_studio_packs.sh # GitHub Release radio-packs-v1 から SHA-256 検証取得 / --clean
├── scripts/package_plugin.py        # 決定的プラグイン ZIP 生成と --verify
├── scripts/package_cash_drive.py    # 決定的 Cash Drive マニフェスト生成と --verify
└── docs/                            # 各ツール仕様書・監査レポート・POCO F7 実機ランブック
```

---

## セットアップ・テスト・ビルド手順

### 0. 全ツール統合ワンコマンド環境セットアップ（推奨）

```bash
# apt (cmake/ninja/flac/clang-18/ffmpeg/sox/osmium-tool), Python (ONNX 1.32.0 / cryptography),
# SHA-256 検証済み ONNX Runtime 1.32.0 SDK / Wasmtime v51.0.0 / go-pmtiles v1.31.2,
# Rust 1.100.0 + Android/WASI ターゲット + cargo-ndk 4.1.2 + cargo-deny, backend npm, Flutter pub を冪等構築
bash scripts/setup_dev_env.sh

# 全ネイティブコア (PASS + Rocin'Time + WASI + Radio/ORT 1.32.0) を一括ビルド & 16 KB ELF 検証
bash scripts/build_all_native.sh

# オフライン完全版 APK 向けに 40 楽器スタジオ音源 Standard (132MB) + Ultra 24-bit (463MB) も同梱する場合:
bash scripts/build_all_native.sh --with-studio-packs
```

### 1. Cloudflare Workers Backend (`backend/`)

```bash
cd backend
npm ci --no-fund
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

# 全ネイティブコア一括ビルド（PASS / Rocin'Time / Radio + ORT 1.32.0）
../scripts/build_all_native.sh

# 静的解析 & ユニット/Widget テスト
flutter analyze
flutter test

# Debug / Release APK ビルド
flutter build apk --debug --dart-define-from-file=env.json
flutter build apk --release --dart-define-from-file=env.json
```

> **Note (CI / 共有 IP 環境での Maven Central 429 回避)**:
> `app/android/settings.gradle.kts` および `app/android/build.gradle.kts` では Google 公式の Maven Central ミラー (`https://maven-central.storage-download.googleapis.com/maven2`) を優先配置しています。

### 3. android-play-forge プラグインの更新

`plugins/android-play-forge/` を編集したら、同梱アセットを作り直してコミットします（CI の `--verify` が古いアセットを検出します）。

```bash
python3 plugins/android-play-forge/skills/android-play-forge/scripts/validate_plugin_integrity.py --claude-cli
python3 scripts/package_plugin.py
python3 scripts/package_plugin.py --verify
```

- ZIP は再現可能（同じソースからは同じバイト列）です。展開後の 4 構成それぞれに自己検査を実行します。
- プラグインの検証レポートと V2.1 の修正点: `docs/android-play-forge/PLAN_REVIEW_V2_JA.md`

### 4. GitHub Actions からの本番署名付き APK / AAB ビルド

リポジトリの **Settings > Secrets and variables > Actions** に以下を設定すると、ブラウザ上の **Actions > Build Android Release (APK / AAB)** からコマンド操作なしで本番署名済み APK / AAB を生成・ダウンロードできます。

| GitHub Secret | 必須 | 用途 |
| :--- | :---: | :--- |
| `ANDROID_KEYSTORE_PASSWORD` | 必須 | PKCS12 キーストアのパスワード（6 文字以上、ストア・鍵共通） |
| `ANDROID_KEYSTORE_BASE64` | 2 回目以降必須 | PKCS12 キーストアファイルの Base64 文字列 |
| `ANDROID_KEY_ALIAS` | 任意 | キーストアエイリアス（未設定時は `daytool`） |
| `DAYTOOL_API_BASE_URL` | 任意 | Cloudflare Workers の URL（`--dart-define` で注入） |
| `GOOGLE_SERVER_CLIENT_ID` | 任意 | Google OAuth 2.0 Web クライアント ID（`--dart-define` で注入） |
| `ITIZU_PACK_ED25519_SEED_BASE64`（Secret） | パック署名時 | Country Itizu 愛知オフラインパック署名用 Ed25519 秘密鍵（`Build Country Itizu Aichi Offline Pack` ワークフロー初回生成可） |
| `ITIZU_PACK_ED25519_PUBKEY_HEX`（Variable） | パック検証時 | APK/AAB へ埋め込む Country Itizu パック公開鍵ピン（64桁 HEX） |

- **初回のみ**: `ANDROID_KEYSTORE_PASSWORD` を登録後、`generate_new_keystore = true` でワークフローを実行します。Job Summary に `SHA-1` / `SHA-256` が表示され、Artifact `daytool-release-keystore-base64`（保持期限 1 日）に `release_keystore_base64.txt` が出力されるため、その中身を `ANDROID_KEYSTORE_BASE64` へ登録してください。
- **2 回目以降**: `generate_new_keystore = false`（デフォルト）のまま `build_format`（`apk` / `aab` / `both`）を選んで実行します。
- **Country Itizu 愛知オフラインパック生成**: **Actions > Build Country Itizu Aichi Offline Pack (OSM + DEM + Ed25519)** を実行すると、Geofabrik 中部 OSM PBF から愛知県自転車道路グラフ＋DEM 36 方位地平線テーブルを構築し、Ed25519 署名済み ZIP Artifact を生成できます。

### 5. 別 APK「Expert Tool」（`expert_tool/`）

- **Application ID**: `io.github.sc8z35a.experttool`（DAYTOOL 本体と別 APK として共存可能）
- ログイン・Secua Z2・改ざん検知・ロックダウン・`FLAG_SECURE`・クラウド同期などのセキュリティ機能を一切持たず、純粋に 14 種類の専門ツール（CIDR/サブネット、HTTP API デバッガ、DNS/TCP/NIC 診断、Hex/バイナリ解析、ハッシュ/JWT、JSON/CSV Diff、正規表現、関数電卓/統計/行列、48 kHz 信号発振器、電気回路/抵抗コード/単位変換、ライブセンサーオシロ、SoC/MediaCodec 解析、色空間/WCAG、Epoch/Cron/UUID）を提供するスタンドアロン Android アプリです。
- ローカルビルド: `cd expert_tool && flutter pub get && flutter build apk --release`
- GitHub Actions 配布: **Actions > Build Expert Tool Android APK**（[`.github/workflows/build_expert_tool_apk.yml`](.github/workflows/build_expert_tool_apk.yml)）から `ExpertTool-release.apk` を取得できます。詳細は [`expert_tool/README.md`](expert_tool/README.md) を参照してください。

---

## ライセンス

本プロジェクトは **GNU General Public License v3.0 (GPL-3.0)** のもとで公開されています。詳細は [LICENSE](./LICENSE) および [NOTICE.md](./NOTICE.md) を参照してください。

ただし `plugins/android-play-forge/` と、そこから生成してアプリに同梱する `app/assets/plugins/` の ZIP・説明書は、独立した著作物として **MIT License**（[plugins/android-play-forge/LICENSE](./plugins/android-play-forge/LICENSE)）で提供します。プラグインを使って作ったアプリに DAYTOOL の GPL の義務が及ぶことはありません（変換元プロジェクトや依存ライブラリのライセンスは、それぞれ守る必要があります）。