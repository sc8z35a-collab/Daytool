# Country Itizu — POCO F7（HyperOS 3+ / Android 16–17+）実機検証ランブック

本ランブックは、CI で自動検証できない物理ハードウェア・OS 電力制御・RF 受信特性・16 KB ELF ページ境界を POCO F7 以上の実機で最終確認するための手順書です。

## 1. ビルド前チェック（ホスト PC / CI）

```bash
# 1. 愛知 120 地点カタログの検証（名古屋中心部・離島除外・400m 離隔・36 方位 DEM チェック・SHA-256 ピン一致）
python3 scripts/country_itizu_spot_pin.py --verify

# 2. オフラインパック生成・DEM 36 方位エンコード・Ed25519 署名/改ざん/Zip-Slip 負例テスト
python3 scripts/build_aichi_offline_pack.py --self-test

# 3. Flutter 静的解析・ユニット/Widget テスト・Drift 生成物整合
cd app
dart run build_runner build
git diff --exit-code -- lib/core/db/app_database.g.dart
flutter analyze
flutter test

# 4. Kotlin ユニットテスト（Karney 測地線・300m 3連エポック・DEM NLOS・EKF・Dual-Anchor・Merkle・Ed25519）
cd android
./gradlew :app:testDebugUnitTest --no-daemon
```

## 2. 16 KB ELF ページアライメント検証（Android 15/16/17 必須ゲート）

リリース APK / AAB をビルド後、同梱された全 `arm64-v8a` 共有ライブラリ（`libmaplibre-native-c.so` / `libpass_core.so` / `librocintime_core.so` / `libradio_core.so` / `libsqlcipher.so` 等）の `PT_LOAD` セグメント `Align` が `0x4000`（16384）以上であることを検証する。

```bash
# ワンコマンド検証（スポットDB + オフラインパック + ビルド済み APK の全 arm64-v8a .so 16 KB チェック）
scripts/country_itizu_poco_f7_check.sh host-check
```

合格基準: すべての `LOAD` 行の最終列 `Align` が `0x4000` 以上（`0x4000`, `0x10000` 等）であること。`0x1000` が 1 つでも残る場合は Android 16 以降の互換ダイアログおよび 2027-02-01 以降の Google Play 審査ブロック対象となるためリリース不可。

## 3. Ed25519 オフラインパック署名セレモニー（秘密鍵はオフライン端末保管）

```bash
# 初回のみリポジトリ外のオフラインディレクトリで鍵ペア生成（.seed は絶対に git へ追加しない）
scripts/itizu_pack_ceremony.sh keygen ~/secure_offline_keys

# 愛知県ベクター地図タイル (Protomaps v4, z0-14) を HTTP Range 抽出（go-pmtiles 使用）
scripts/itizu_pack_ceremony.sh extract-pmtiles ~/aichi_vector.pmtiles 14

# Geofabrik 中部 OSM PBF + 愛知 PMTiles から愛知県オフラインパックを生成・署名・検証
scripts/itizu_pack_ceremony.sh build-pack \
  ~/secure_offline_keys/itizu_pack_ed25519.seed \
  ~/aichi_offline_pack_v20261201.zip \
  /path/to/chubu-latest.osm.pbf \
  ~/aichi_vector.pmtiles

# APK ビルド時に公開鍵 HEX のみ --dart-define でピン留め（GitHub Actions の場合は Variable `ITIZU_PACK_ED25519_PUBKEY_HEX`）
PUB_HEX=$(jq -r .publicKeyHex ~/secure_offline_keys/itizu_pack_ed25519.pub.json)
cd app && flutter build apk --release \
  --dart-define=ITIZU_PACK_ED25519_PUBKEY_HEX="$PUB_HEX" \
  --dart-define-from-file=env.json
```

GitHub Actions 上で構築する場合は、ローカルのエアギャップ環境で生成した `.seed` を `base64 -w 0` して GitHub Secret `ITIZU_PACK_ED25519_SEED_BASE64` へ登録（公開リポジトリのため秘密鍵は Artifact 出力しません）したうえで **Actions → Build Country Itizu Aichi Offline Pack (OSM + DEM + Ed25519)** を実行し、出力された公開鍵 HEX を Repository Variable `ITIZU_PACK_ED25519_PUBKEY_HEX` に登録してください（動作確認のみの場合は `use_ephemeral_test_key=true` を利用できます）。

```bash
# POCO F7 実機接続時のハードウェア・センサー・サーマル・GNSS 一括プローブ
scripts/country_itizu_poco_f7_check.sh device-check
```

## 4. POCO F7 実機検証チェックリスト（HyperOS 3+ / Android 16–17+）

| # | 検証項目 | 操作手順 / ADB コマンド | 合格基準 |
| :-: | :--- | :--- | :--- |
| 1 | 気圧計非搭載フォールバック | Country Itizu → 右上 `...` →「端末診断」を開く | `気圧計: なし（DEM+GNSS 自動フォールバック）` が表示されクラッシュしない |
| 2 | パック未導入ロック（Q21:A） | パック未導入状態で Country Itizu 起動 | `GO` ボタンがロック表示され、SAF から署名済みパック導入後に押下可能になる |
| 3 | 7 つの名称意味一覧 | 右上 `...` →「名称『Country Itizu』の由来（7つの意味）」 | `Country`, `Count`, `Aichi（Iti）`, `愛知の地図`, `I TIZU`, `aichi's`, `一途（ITIZU）` がすべて表示される |
| 4 | タスクキル・Force-Stop 耐性 | `GO` で目的地を確定後、`adb shell am force-stop io.github.sc8z35a.daytool` を実行し再起動 | 同一目的地・同一ロック状態・同一ルートが即復元され、`GO` へ戻らない |
| 5 | 端末再起動＋`BOOT_COMPLETED` | ロック中に端末を再起動 | Android 16/17 でクラッシュせず、通常リマインダ通知（非 FGS）が表示され、アプリ起動で自動トラッキング再開 |
| 6 | 機内モード完全オフライン 300m 解除 | Wi-Fi/モバイル通信 OFF（機内モード＋GPS ON）で目的地の半径 300m 以内へ移動 | `accuracy <= 50m` かつ 3 エポック連続で自動ロック解除、到達記録・Skyplot 指紋アートが生成され、次回の青色 `GO` が再有効化 |
| 7 | L1/L5・QZSS・DEM Sky-Masking | 画面上部の極小 GNSS チップをタップ | 屋外開空下で `L5`・`QZSS` ロック数が 1 以上、山間部で低仰角 NLOS 棄却カウンタが動作 |
| 8 | モック位置情報拒否 | 開発者向けオプションでモック位置情報アプリを有効化し目的地座標を注入 | `MOCK_LOCATION` として全エポックが棄却され、300m 解除が絶対に成立しない |
| 9 | サーマル保護動作 | 長時間直射日光・充電下で画面点灯を維持（または `adb shell cmd thermalservice override-status 3`） | `ThermalStatus >= MODERATE` / `Headroom >= 0.95` で `setFullTracking` 停止・画面リフレッシュ縮退が作動 |
| 10 | ゼロ座標証明レシート・GPX トリム | 到達詳細 →「ゼロ座標証明レシート」および GPX 出力を検証 | 証明 JSON に緯度・経度キーが一切存在せず、GPX 先頭 500m が除外されている |
| 11 | HyperOS 3 省電力設定誘導 | 右上 `...` →「HyperOS 3 省電力・位置情報診断」 | バッテリー「制限なし」・自動起動画面へ遷移でき、FGS 通知が継続表示される |
