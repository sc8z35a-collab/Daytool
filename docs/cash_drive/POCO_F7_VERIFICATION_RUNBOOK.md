# Cash Drive APP v1.0 — POCO F7（HyperOS 3+ / Android 16–17+）実機検証ランブック

本書は **Cash Drive APP v1.0**（DAYTOOL 第 6 ツール・0 件空シェル＋発想 4 案統合基盤）を POCO F7（Snapdragon 8s Gen 4 / 12 GB LPDDR5X / 120 Hz AMOLED / Android 16–17+）実機で検証する手順です。

---

## 1. 端末前提・16 KB ページサイズ・WebView 構成確認

```bash
# OS API レベル（36 以上）・64-bit ABI・ページサイズ確認
adb shell getprop ro.build.version.sdk
adb shell getprop ro.product.cpu.abilist64
adb shell getconf PAGE_SIZE

# Android System WebView / Trichrome バージョン確認（ProfileStore / MULTI_PROFILE 対応確認）
adb shell dumpsys webviewupdate | head -n 30
```

期待値：
- `ro.build.version.sdk >= 36`
- `arm64-v8a` を含む
- `PAGE_SIZE = 16384`（または 4096 互換環境）
- Cash Drive 画面上部ゲートバナーが緑（`API 36+ / 64-bit / 隔離基盤 OK / 収容 0 件`）

---

## 2. ビルド整合・16 KB ELF / RELRO 検証（2027-02-01 Google Play 要件対応）

```bash
# 1. 宣言的マニフェスト＆SHA-256 ルートピン検証
python3 scripts/package_cash_drive.py --verify

# 2. Rust pass_core（.cdsave 汎用 Argon2id + 二重 AEAD 含む）テスト＆16 KB ビルド
(cd rust/pass_core && cargo fmt --check && cargo clippy --locked --release --all-targets -- -D warnings && cargo test --locked --release)
scripts/build_pass_core.sh

# 3. APK 16 KB zipalign 検証（リリース APK ビルド後）
zipalign -c -P 16 -v 4 app/build/app/outputs/flutter-apk/app-release.apk
```

Android 17 端末で厳格 16 KB モード検証を行う場合：
```bash
adb shell setprop bionic.linker.16kb.app_compat.enabled fatal
adb shell setprop pm.16kb.app_compat.disabled true
```

---

## 3. プロセス分離・Secua Z2 L6 非汚染・PASS 強制ロック検証

1. DAYTOOL を起動し、Bucket PASS 2026 を一時解錠した状態でハブへ戻る。
2. 「Cash Drive APP」を開く → **PASS が即座にロック済み状態へ遷移**することを確認。
3. Cash Drive 画面の「基盤セルフチェック」を実行し、以下を確認：
   - `mainProcessWebViewDisabled = true`（メインプロセスで `WebView.disableWebView()` 済）
   - `runnerProcessConfigured = true`（`CashDriveRunnerActivity` が `exported=false` かつ `:cash_drive`）
   - `quarantineIsolatedProcessConfigured = true`（`CashDriveQuarantineService` が `exported=false` かつ `isolatedProcess=true`）
   - `manifestPinVerified = true`
4. Secua Z2 24 層強制チェックを実行し、**L6（`rwxp`/`memfd:`）を含む全 24 層が `safe`** であることを確認。

プロセス・メモリ確認コマンド：
```bash
adb shell ps -A | grep io.github.sc8z35a.daytool
adb shell dumpsys meminfo io.github.sc8z35a.daytool
adb shell dumpsys meminfo io.github.sc8z35a.daytool:cash_drive
```

---

## 4. 障害封じ込め・Android 17 `REASON_MEMORY_LIMITER`・自動隔離検証

1. デバッグ用の空ハーネス検証（または将来作品起動中）に別端末シェルから `:cash_drive` のみ強制終了：
   ```bash
   adb shell am kill io.github.sc8z35a.daytool:cash_drive
   ```
2. **確認基準**：
   - メインプロセス `io.github.sc8z35a.daytool` およびバックグラウンド実行中の `ExportForegroundService` が一切停止しないこと。
   - 次回 Cash Drive 画面へ戻った際、DAYTOOL 本体の「前回の強制終了ログを検出しました」誤ポップアップが出ず、Cash Drive 側の `ApplicationExitInfo` 取り込み（自動墓碑銘・隔離カウンタ）へ正しく集計されること。
   - 10 分窓内で 3 回連続異常終了した作品が自動的に `QUARANTINED` となり、セーフモード解除操作まで通常起動がブロックされること。
3. Android 17 端末では、意図的な高メモリ負荷時に `ApplicationExitInfo` の `REASON_MEMORY_LIMITER`（API 37.2+）または `"MemoryLimiter:AnonSwap"` が「cgroup メモリ上限超過」として自動墓碑銘へ記録されることを確認。

---

## 5. 発想 4 案 実機チェックリスト

1. **案 1（壊れ方標本箱）**:
   - `failure_capsule: false`（既定）の作品では標本が一切記録されないこと。
   - 記録標本ファイル（`files/cash_drive/entries/<id>/capsules/`）が暗号化されており、64 KiB 超・6 件目以降は上限/LRU で丸められ、テキスト入力文字列を含まないこと。
2. **案 2（`isolatedProcess` プレ検疫＋`ProfileStore`）**:
   - `.cdsave` エクスポート（パスフレーズ設定）→ 別パスからインポートし、ゼロ権限 `CashDriveQuarantineService` 経由で検証・復元できること。
   - 1 バイト改ざんした `.cdsave` および圧縮比超過の細工ファイルを投入し、Fail-Close で拒否されること。
   - `MULTI_PROFILE` 対応 WebView でセッション終了後に一時プロファイルが残存しないこと。
3. **案 3（自動墓碑銘）**:
   - 横画面・システムフォント最大（200%）で 0 件空状態・詳細シート・墓碑銘カードがオーバーフローしないこと。
4. **案 4（年代別ペース補正スイッチ）**:
   - 30 Hz / 60 Hz / 120 Hz 切替時に `Surface.setFrameRate()` 呼び出しがエラーなく適用され、HyperOS Game Turbo 有効／無効の双方で実測フレーム間隔を確認：
     ```bash
     adb shell dumpsys SurfaceFlinger --latency
     ```
5. **Android 16/17 プラットフォーム準拠**:
   - 画面端からの戻るスワイプ（Predictive Back）1 回目で即離脱せず、一時停止／緊急停止ガードが表示されること。
   - 機内モード（オフライン）で Cash Drive の全操作が通信 0 バイトで完走すること。
   - `FLAG_SECURE` によりスクリーンショット撮影および画面録画が遮断されること。
