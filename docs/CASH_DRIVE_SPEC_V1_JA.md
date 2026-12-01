# Cash Drive APP v1.0 — アーキテクチャ・脅威モデル・実装仕様書（DAYTOOL）

本書は DAYTOOL（`io.github.sc8z35a.daytool`）内の第 6 ツール **「Cash Drive APP」**（自作ゲーム・お蔵入りアプリ・外部エージェント向けオフラインプラグインへの統合アクセス基盤）の確定仕様書です。

- **収容エントリ**: 1 件（第 1 号公式エントリ: `muse_browser_plugin` / **MUSE Browser plugin** — 詳細は `docs/cash_drive/MUSE_BROWSER_PLUGIN_SPEC_V1_JA.md` 参照）
- **経済要素**: なし（純粋ブランド名。実通貨・課金・広告・外部決済・仮想通貨・共通ポイント非搭載）
- **配布チャネル**: Google Play（Tier-A）＋公式直接配布 APK（Tier-B）両対応
- **ライセンス**: 本体 GNU GPL v3.0。収容する全エントリは `scripts/package_cash_drive.py` で許可ライセンス（GPL-3.0 互換）および禁止バイナリ不在を機械検証する
- **対象動作環境**: POCO F7（Snapdragon 8s Gen 4 / 12 GB LPDDR5X / 120 Hz AMOLED / HyperOS 3 最新以降）相当以上の Android 16（API 36）〜17（API 37）+。DAYTOOL 全体の `minSdk = 24` は維持し、`:cash_drive` 隔離ランナー起動は実行時 API 36+ かつ 64-bit 厳格ゲートを維持する一方、`muse_browser_plugin` のようなオフラインプラグイン出力型 `flutter_module` は検証済みマニフェスト通過時に API 24+ から利用可能とする

---

## 1. 信頼境界とプロセス配置

### 1.1 3 層プロセス構成

1. **メインプロセス (`io.github.sc8z35a.daytool`)**:
   - カタログ閲覧・検索/フィルタ・お蔵入りメモ・自動墓碑銘・壊れ方標本閲覧・`.cdsave` SAF 入出力・鍵導出・Secua Z2 24 層監査を担当。
   - `DaytoolApplication.onCreate()` 最早期に `WebView.disableWebView()`（API 28+）を呼び出し、メインプロセス内での Chromium/V8 読み込みと Secua Z2 L6（`parse_memory_anomalies` の匿名 `rwxp`/`memfd:` 判定）の誤検知をフレームワークレベルで阻止する。
2. **専用ランナープロセス (`io.github.sc8z35a.daytool:cash_drive`)**:
   - `CashDriveRunnerActivity`（`android:exported="false"`, `android:process=":cash_drive"`）上で、ハイブリッド実行基盤（オフライン隔離 WebView 枠＋Flutter/Canvas モジュール枠）を統一収容する。
   - `DaytoolApplication.onCreate()` 最早期に `WebView.setDataDirectorySuffix("cash_drive")`、`PassNativeBridge.nativeHardenProcess()`（`PR_SET_DUMPABLE=0`）、`ALLOW_CAPTURE_BY_NONE` を適用する。
   - 起動時はメイン側 `CashDriveBrokerService`（`exported="false"`）発行の 128-bit 使い捨て `session_nonce`（有効期限 15 秒）を検証し、入場前に必ず `PassVaultChannelHandler.forceLockNow("enter_cash_drive")` を実行する。
3. **ゼロ権限隔離プロセス群**:
   - **Chromium Isolated Renderer**: WebView コンテンツ（HTML5/Canvas/WebGL/オプトイン WASM）を OS の `isolatedProcess` レンダラで実行。
   - **`CashDriveQuarantineService` (`android:isolatedProcess="true"`, `exported="false"`)**: 外部ファイル入力（`.cdsave` スナップショットインポート時の展開・構造検証・圧縮比/サイズ上限検査）をネットワーク・ストレージ権限ゼロの使い捨てプロセスへ `ParcelFileDescriptor` のみで委譲する（案 2・Fail-Close）。

### 1.2 同一 UID 制約と 4 層多層防御

Android の `:cash_drive` はメインプロセスと同一 Linux UID で動作するため、OS の DAC ファイル権限自体は共有される。本設計では以下 4 層で被害半径を抑止する：
1. **作品個別 `.so` 全面禁止**＋ビルド時静的バンドル（`.cdpak`）＆SHA-256 ルートピン検証（`cash_drive_manifest_pin.dart`）
2. **Chromium `isolatedProcess` レンダラ隔離**＋`allowFileAccess=false` / `allowContentAccess=false` / `setBlockNetworkLoads(true)` / `addJavascriptInterface` 全面禁止 / `WebViewCompat.addWebMessageListener`（オリジン厳格許可リスト）
3. **Bucket PASS 2026 の起動前強制ロック＆独立耐量子暗号化**（同一 UID から読めても暗号文のみ）
4. **`MediaPathPolicy` 正規パス境界強制**＋作品別独立 HKDF 鍵階層＋`allowBackup="false"`（L14 / L23）

---

## 2. STRIDE 脅威モデル要約

| 脅威 | 対策（すべて Fail-Close） |
| :--- | :--- |
| **Spoofing** | 全 Cash Drive Activity/Service を `exported="false"` 固定、15 秒短寿命 128-bit `session_nonce` 検証。 |
| **Tampering** | `scripts/package_cash_drive.py --verify` による決定的 `.cdpak`＋`manifest.json` SHA-256 ルートピン検証。`.cdsave` は Argon2id + 二重 AEAD（AES-256-GCM＋ChaCha20-Poly1305）認証後にのみ反映。 |
| **Repudiation** | 起動・異常終了・自動隔離・データ消去・`.cdsave` 入出力をゼロ PII で Secua Z2 L22 監査連鎖へ記録。 |
| **Information Disclosure** | 完全オフライン（通信 0 バイト、D1 同期除外）、作品別仮想 HTTPS オリジン `https://<entry-id>.cashdrive.invalid/`、厳格 CSP、`FLAG_SECURE`（Android 17 Content Capture 遮断兼用）、`ALLOW_CAPTURE_BY_NONE`、入場前 PASS 強制ロック。 |
| **Denial of Service** | `:cash_drive` 隔離により SIGSEGV/OOM/Android 17 `REASON_MEMORY_LIMITER` がメインプロセス・書き出し FGS へ非波及。`onRenderProcessGone` 捕捉（無条件リロード禁止）、10 分窓内 3 回連続異常終了で `QUARANTINED` 自動隔離、ネイティブ緊急停止バー提供。 |
| **Elevation of Privilege** | `addJavascriptInterface` 全面禁止（CI 静的検査で担保）。`WebMessageListener` はメインフレーム＋単一作品仮想オリジンのみ許可、型付き JSON-RPC 5 命令・256 KiB 上限・レート制限を適用。 |

---

## 3. 採用した 4 つの拡張機能仕様

### 3.1 案 1：決定論的「壊れ方標本箱（Failure Capsule）」
- **プライバシー境界（`Q25:A`）**: `entry.yaml` で `failure_capsule: true` を明示宣言した作品のみ有効化。記録対象は「正規化タップ座標（`0..1`）・相対時刻（ms）・フレーム時間（ms）・決定論シード・終了理由」に限定し、IME/キー入力文字および画面ピクセルは一切取得しない（ゼロ PII）。
- **上限と暗号保存**: 1 標本あたり最大 64 KiB、作品あたり最新 5 件の LRU 上限を適用し、作品別暗号化ディレクトリ配下へ保存する。

### 3.2 案 2：`isolatedProcess` プレ検疫＋`ProfileStore` 使い捨てエフェメラル WebView
- **`.cdsave` プレ検疫（`Q26:A`）**: SAF で選択した `.cdsave` のヘッダ検証・KDF 上限検査・サイズ上限検査（64 MiB）およびストリーム全体の SHA-256 算出をゼロ権限 `CashDriveQuarantineService`（`isolatedProcess="true"`）へ `ParcelFileDescriptor` 渡しで委譲する。メインプロセス側で再読込したバイト列と隔離プロセス算出 SHA-256 を定数時間比較（TOCTOU 防止）し、バインド失敗・不一致時は Fail-Close でインポートを中止する。復号後の展開でも圧縮比制限（最大 10x、展開上限 64 MiB、エントリ数上限 256）を適用する。
- **エフェメラル WebView プロファイル（`Q26:A`）**: `androidx.webkit:webkit:1.18.0` の `WebViewFeature.MULTI_PROFILE` 対応時はセッションごとに一時プロファイル（`cd_ephemeral_<nonce>`）を割り当て、終了時に `ProfileStore.deleteProfile()` で物理削除する。非対応 WebView 版では `:cash_drive` 単一プロファイル＋起動前後フルワイプ（`WebStorage.deleteAllData` / `clearCache(true)` / `CookieManager.removeAllCookies`）へフォールバックする。

### 3.3 案 3：実測テレメトリ連動「自動墓碑銘（Auto-Epitaph & Vitality Ledger）」
- `entry.yaml` のお蔵入り理由（`post_mortem`）と、実測ランタイム統計（累計起動回数、平均生存時間、最終終了理由［正常 / `REASON_LOW_MEMORY` / Android 17 `REASON_MEMORY_LIMITER` / `MemoryLimiter:AnonSwap` / `REASON_CRASH_NATIVE` / `REASON_ANR` / `RENDERER_GONE`］、ピーク RSS、熱スロットル到達回数、自動隔離回数）を突合し、ゼロ PII の Tabular Figures で表示する。

### 3.4 案 4：逆方向性能スロットル「年代別ペース補正スイッチ（Retro Frame-Pacing Governor）」
- **制御方式（`Q27:A`）**: モード `AUTO` / `FPS_120` / `FPS_60` / `FPS_30` を作品単位で切り替え可能。
  1. ネイティブ表示側: `Surface.setFrameRate()` によるリフレッシュレートヒント送出（POCO F7 の 120 Hz AMOLED での倍速暴走抑止および発熱制御）。
  2. Web コンテナ側: `WebViewCompat.addDocumentStartJavaScript`（オリジン制限 `https://<entry-id>.cashdrive.invalid`）により、厳格 CSP（`script-src 'self'`、`unsafe-inline` 不使用）を緩めずに `requestAnimationFrame` の間隔ペーシング・シムを注入する（`AUTO` / `FPS_120` 時は無注入）。

---

## 4. データ・暗号・マニフェスト・ビルド契約

### 4.1 隔離ディレクトリと鍵階層（`Q5:A`, `Q17:A`, `Q28:A`）
- **配置**: `files/cash_drive/`（L14 `MediaPathPolicy` 境界内、L23 `allowBackup="false"` 対象外）、展開ステージング `cache/cash_drive_stage/`（LRU 上限 256 MiB・起動時スイープ）。
- **ローカル暗号鍵**: Android Keystore 専用ラップ鍵 `daytool_cash_drive_wrap_v1`（StrongBox 優先・なければ TEE）で 32B マスターシードを保護し、既存 `SecurityEngine.derivePersistentSubkey(seedHex, "cash_drive:v1:entry:<entry_id>:<salt>")` で作品別 256-bit 鍵を HKDF 導出（Bucket PASS 鍵階層とは完全独立）。作品データ消去時はファイル削除＋ソルト更新で暗号消去する。
- **`.cdsave` ポータブルスナップショット（`CDSV1`）**:
  - バイナリ構造: `MAGIC("CDSV1", 5B) || version(u8=1) || m_kib(u32_be) || t_cost(u32_be) || p_lanes(u32_be) || salt(32B) || entry_id_len(u16_be) || entry_id(UTF-8) || dual_aead_ciphertext(payload + 32B dual tags)`。
  - ヘッダ全体（`MAGIC..entry_id`）を AAD として、既存 `rust/pass_core` に追加した PASS 非接触ステートレス純関数（`cash_drive_snapshot` モジュール：`kdf::argon2id` + `daytool_crypto_common::dual::DualKey`［AES-256-GCM + ChaCha20-Poly1305］）で封印・検証する。新規 `.so` 増加ゼロ（16 KB ELF・L3 構成維持）。

### 4.2 宣言的ビルドパイプライン（`Q1:A`, `Q10:A`, `Q22:A`）
- ソース: `cash_drive_entries/<entry_id>/entry.yaml`＋資産ディレクトリ（0 件時は `_template/` のみ）。
- 生成物:
  - `app/assets/cash_drive/entries/<entry_id>.cdpak`（1 作品 = 1 決定的アーカイブで Secua Z2 L3 の APK ZIP エントリ走査を O(作品数) へ抑制）
  - `app/assets/cash_drive/manifest.json`（0 件時は `{"schemaVersion":1,"entryCount":0,"entries":[]}`）
  - `app/lib/features/cash_drive/cash_drive_manifest_pin.dart`（`manifest.json` の SHA-256 ルートピン）
- CI ゲート: `python3 scripts/package_cash_drive.py --verify` が再現性・ハッシュピン・ライセンス・禁止拡張子（`.so`/`.dex`/`.jar`/`.apk`）・サイズ上限を検証する。

---

## 5. Secua Z2 / テッペキ 24 層適合と既存マルチプロセス競合の解消

- **L3**: 作品個別 `.so` 禁止＋`.cdpak` 単一化で APK 構造検査性能を維持。
- **L6**: メインプロセス `WebView.disableWebView()` により V8/WASM JIT の匿名 `rwxp`/`memfd:` がメインプロセス `/proc/self/maps` へ混入する経路を断つ。
- **L13**: 2 段メディア隔離に加え、`:cash_drive` ランナー・`CashDriveBrokerService`・`CashDriveQuarantineService`（`isolatedProcess="true"`）の非公開実構成を `CashDriveIsolationVerifier` で実測。
- **L14 / L15 / L16 / L21 / L22 / L23 / L24**: `MediaPathPolicy` 境界、`cash_drive_manifest_pin.dart` ルートピン、`FLAG_SECURE`＋`ALLOW_CAPTURE_BY_NONE`＋`HIDE_OVERLAY_WINDOWS`＋`filterTouchesWhenObscured`、`onCriticalDetected` 時の `:cash_drive` 即時終了、ゼロ PII 監査連鎖、`allowBackup="false"`、および CI ネガティブテストを維持する。
- **`CrashRecorder` マルチプロセス競合解消**: `DaytoolApplication` のプロセス名判定と `CrashRecorder` の `processName` フィルタにより、`:cash_drive` の異常終了が本体 `last_crash.txt` と競合・誤表示される不具合を防ぎ、Cash Drive 専用の自動隔離カウンタおよび Android 17 `REASON_MEMORY_LIMITER` 集計へ正確にルーティングする。

---

## 6. 残存リスクと既知の限界

1. **同一 UID 制約**: `:cash_drive` はメインプロセスと同一 UID のため、ネイティブ層 RCE を完全に隔離するカーネル UID 境界ではない（作品 `.so` 禁止・Chromium `isolatedProcess`・PASS ロック＆暗号化で緩和）。
2. **Chromium / Android System WebView 依存**: Web コンテナのランタイム脆弱性修正は端末側の WebView 更新に依存する。
3. **HyperOS 3 / Android 17 cgroup 挙動**: `REASON_MEMORY_LIMITER` のしきい値および HyperOS 3 のバックグラウンド強制終了・Game Turbo の FPS 介入は実機（POCO F7）での計測検証が不可欠（`docs/cash_drive/POCO_F7_VERIFICATION_RUNBOOK.md` 参照）。
4. **Google Play 審査・ライセンス運用**: `MANAGE_EXTERNAL_STORAGE` 同居および将来の作品追加時は GPL v3.0 互換性・Play ポリシー審査に継続留意する必要がある。
