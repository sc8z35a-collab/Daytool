# Rocin'Time v1.0 — POCO F7（Android 16/17+）実機検証＆オフライン PQC リリース署名ランブック

## 1. 動作前提ゲート確認（ADB）
POCO F7（Android 16 API 36+ / 64-bit `arm64-v8a` / 16 KB ページ対応）を USB 接続し、以下を実行する：

```bash
scripts/poco_f7_bench_and_e2e.sh device-check
```

確認基準：
- `SDK API >= 36`
- `64-bit ABIs` に `arm64-v8a` を含む
- `Page Size = 16384`（または 4096 互換環境）
- アプリ内 `Rocin'Time` 画面上部の `Secua Z1` ゲートバナーが緑（`API 36 / 64-bit / Secua Z1 OK`）であること

---

## 2. 16 KB ELF ネイティブライブラリ＆WASM ビルド
```bash
# 1) 2036年単体 WASI 復号コアのビルド
scripts/build_rocintime_core.sh --wasm

# 2) Android 64-bit 16 KB ページ整合 .so ビルド＋llvm-objdump 検証
scripts/build_rocintime_core.sh
```

---

## 3. オフライン二重 PQC 署名儀式（Q37 / Q39 / 発想12）
秘密鍵（80 B シード）は **絶対に git リポジトリ内へ置かず**、オフライン端末または暗号化外部媒体上でのみ生成・署名する。

```bash
# 初回のみ: リポジトリ外ディレクトリに 0600 権限でシード生成 & 公開鍵ピン出力
scripts/rocintime_pqc_ceremony.sh keygen /mnt/offline_vault/rocintime_pqc

# WASM バイナリへ ML-DSA-65 (FIPS 204) + SLH-DSA-SHA2-128s (FIPS 205) 二重署名
scripts/rocintime_pqc_ceremony.sh sign \
  /mnt/offline_vault/rocintime_pqc/rocintime_release.pqc.seed

# 署名＋SHA-512 検証
scripts/rocintime_pqc_ceremony.sh verify \
  /mnt/offline_vault/rocintime_pqc/rocintime_release_pub.json
```

リリースビルド時は `keygen` が出力した `ROCINTIME_RELEASE_MLDSA65_PK_HEX` および `ROCINTIME_RELEASE_SLH_DSA_PK_HEX` を CI/ビルド環境変数へ設定する（秘密鍵は一切渡さない）。

---

## 4. 1 GiB / 10 GiB 動画定数 RAM ベンチマーク＆サーマル／中断耐性試験（Q41）
```bash
# ホスト基準計測（1 GiB / 10 GiB）
scripts/poco_f7_bench_and_e2e.sh host-bench 1024
scripts/poco_f7_bench_and_e2e.sh host-bench 10240
```

POCO F7 実機チェックリスト：
1. **1 GiB MP4 封印**:
   - 出力 ZIP64 サイズ `<= 3.0x`（目標 `~2.02x`）
   - 完了後リードバック検証 `Superblock 3/3`、`health_ratio = 1.0`
   - 4行リカバリーシートの3ブロック確認テスト完了後に画面・メモリから即座消去されること
   - 承認削除ボタン押下で Android 標準 `MediaStore.createDeleteRequest()` ダイアログが起動すること
2. **10 GiB MP4 封印（サーマル＆FGS試験）**:
   - 処理中に `RocinTimeForegroundService`（`mediaProcessing`）通知が継続表示され、ロック画面ではファイル名が秘匿（`DAYTOOL / 暗号処理中`）されること
   - `adb shell dumpsys meminfo io.github.sc8z35a.daytool` でピーク RSS が安定推移すること（Super-Stripe 単位の定数メモリ）
   - 発熱上昇時（`THERMAL_STATUS_MODERATE` 以上）に UI／通知へ熱状態が表示されること
   - 途中「中止」ボタンまたは `adb shell am force-stop` 実行後に `cache/rocintime_work/` の一時ファイルが次回起動時に自動掃除されること
3. **非復号スクラブ修復＆マルチコピー救出**:
   - 書き出した ZIP の先頭4 KiBと末尾4 KiB（ZIP EOCD + Superblock #0）を意図的に破壊したファイルを「検査・修復」へ投入 → カービング発動（`Superblock 2/3`）→ 非復号スクラブ修復で `3/3`・`100%` の新品 ZIP が再生成されること
4. **外部ツール解凍互換性**:
   - PC の標準 `unzip -t` / Python `zipfile` で書き出し ZIP64 の全エントリ CRC-32 が正常検証できること
5. **短縮ロック分離確認（デバッグ限定）**:
   - リリースビルドで `test-short-lock` feature が一切有効化されていないことを CI ログで確認すること
