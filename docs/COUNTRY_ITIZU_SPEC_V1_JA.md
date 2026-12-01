# Country Itizu — 技術仕様書 v1.0（DAYTOOL 愛知田舎サイクリングツール）

## 1. 名称に込められた 7 つの意味（アプリ内右上 `...` から常時閲覧可能）

1. **Country（田舎）** — 愛知県の山間・農村・半島の田舎道を自転車で巡る。
2. **Count（カウントする）** — 半径 300m へ到達した地点を 1 つずつ積み上げ記録する。
3. **Aichi（Iti / 愛知）** — 舞台となる愛知県そのもの。
4. **愛知の地図（Aichi + Tizu）** — 愛知の田舎を 1 地点ずつ線で結び描き出す愛知の地図。
5. **I TIZU（私の地図）** — 自分だけの到達記録で完成させる私の地図。
6. **aichi's（愛知たち）** — 奥三河・豊田山間・額田・西尾/蒲郡・渥美半島・知多南部・尾張農村という多様な愛知たち。
7. **一途（ITIZU）** — 愛知だけをコースに選び続ける一途さと、確定した 1 地点へやり直しなしで向かう設計思想。

---

## 2. UI / UX ミニマリズム原則と状態遷移

- **アイドル状態（未ロック）**: 白基調キャンバス（`#FFFFFF`）中央に **青色 `GO` ボタン（`#1565C0`）のみ** を配置。補助機能（7 つの名称由来・到達記録・オフラインパック管理・自転車プロファイル・HyperOS 3 診断・プライバシー設定）はすべて右上極小 `...` メニューへ集約。
- **ロック状態（進行中）**: `GO` 押下時に 120Hz 対応の円形リビールモーション（`ReduceMotion` 時は即時切替）で固定マップへ展開。目的地 1 箇所・自転車ルート・半径 300m リング・極小 1 行 GNSS チップ（タップで RF/衛星インスペクタ展開）のみを表示し、**キャンセル・引き直し・スキップ UI は一切存在しない**。
- **パック未導入ゲート（Q21:A）**: Ed25519 署名検証済みの愛知オフラインパック（`aichi_offline_pack`）が未導入の間、`GO` ボタンはロック状態となり、誤ってオフライン未準備のまま出発することを防止する。

---

## 3. 多層非リセット永続化・改ざん検知アーキテクチャ（Q1:A / Q3:A / Q4:A / Q17:A）

- **完全ローカル完結（Q4:A）**: Country Itizu の 5 テーブル（Drift スキーマ v3: `itizu_lock_state`, `itizu_arrival_records`, `itizu_track_points`, `itizu_spot_progress`, `itizu_prefs`）は SQLite3MultipleCiphers で全暗号化され、Cloudflare D1 `SyncService` へは一切接続しない。
- **2 重独立アンカー（Dual-Anchor Reconciliation）**:
  1. **Anchor A（Encrypted Drift DB）**: `itizu_lock_state` 行 + 連鎖到達ログ `itizu_arrival_records`。
  2. **Anchor B（ハードウェア封印 `.seal` ファイル）**: `filesDir/itizu_anchor/state.seal` と `.bak`（原子的 temp+fsync+rename）。Android Keystore（StrongBox 優先 / TEE フォールバック）鍵による HMAC-SHA256 + ECDSA P-256 署名と単調増加 `stateSeq`・`BOOT_COUNT`・`elapsedRealtime` を付与。
- **起動時照合プロトコル**:
  - 片側消失または旧 `stateSeq` ロールバック検知時: 有効な高 `stateSeq` 側からもう片側を自動自己修復（`HEAL_DB_FROM_SEAL` / `HEAL_SEAL_FROM_DB`）し、イベントを記録。
  - 両側改ざん / 署名不一致 / 鍵喪失検知時: `TAMPER_HALT`（厳格 Fail-Close）へ遷移し、`GO`・解除・上書きをすべて停止。
- **OS レベル不可避事項の明示**: アプリのアンインストール、端末工場出荷時リセット、Android 設定の「ストレージを消去」は Android OS のセキュリティ境界上アプリ単体で阻止不能な不可避領域として仕様上明記する。

---

## 4. 暗号コミット＆リビール「一途」シーズン抽選（斬新案 #2 / Q13:A / Q23:A）

- 120 地点の愛知田舎スポットカタログ（`app/assets/itizu/aichi_spots_v1.json`）はビルド時生成の SHA-256 ピン（`app/lib/features/country_itizu/data/itizu_spot_pin.dart`）で起動時に検証（1 バイト改ざんで Fail-Close）。
- シーズン開始時に `SecureRandom`（CSPRNG）で 120 地点の重複なし順列（Fisher-Yates）と各地点 32 バイトソルトを生成し、SHA-256 Merkle Tree のルートハッシュ `seasonCommitRoot` を確定・両アンカーへ刻印する。
- 到達時は該当インデックスの Merkle Proof を生成して到達レコードへ永続化し、「後から目的地を差し替えていないこと」をオフライン単体検証可能とする。全 120 地点到達時は自動的に Season N+1 へロールオーバーする。

---

## 5. オフライン 300m 判定・GNSS 天井最適化スタック（Q2:A / Q9:A / Q20:A / Q25:A–Q37:A）

実装コア: `ItizuGeodesicAndUnlockEngine.kt`, `ItizuSensorFusionAndMapMatch.kt`, `ItizuGnssController.kt`

| 層 | 実装技術 | 目的・制約 |
| :--- | :--- | :--- |
| 測位 API | 純 AOSP `LocationManager` (`GPS_PROVIDER` + `GnssStatus` + `GnssMeasurements`) | GMS 非依存・機内モード完全動作 |
| 測地線距離 | WGS84 Karney 厳密測地線（`GeographicLib-Java 2.1`） | 300.0m 境界の楕円体厳密計算 |
| L1/L5・QZSS・NLOS | L5 帯（1164–1189 MHz）＋QZSS 加点、仰角 `< 12°` / 弱 C/N0 減衰、DEM 36 方位（10° 刻み）地平線仰角テーブル（`ITZH0001`）による山壁反射衛星 NLOS 棄却（斬新案 #1） | 渓谷・山間マルチパス誤差の抑制 |
| デューティサイクル制御 | 目標 1.5km 以内かつ温度正常時に `GnssMeasurementRequest.Builder().setFullTracking(true)` を適応投入、ADR Cycle-Slip 検知 | 消費電力と最終進入精度の両立 |
| フィルタリング | 5〜7 秒逆分散重み付きトリム平均（1.5σ 超外れ値棄却）＋速度補償、および **表示専用** 2D GNSS+IMU EKF・HMM マップマッチング | 300m 解除判定は **未スナップ生 GNSS のみ** に厳格限定 |
| 高度推定 | 気圧計（`Sensor.TYPE_PRESSURE`）＋DEM 相補フィルタ。実行時に `Sensor.TYPE_PRESSURE == null` を検知した場合は自動的に `DEM_GNSS` モードへフォールバック（POCO F7 は公式 FAQ で気圧計非搭載） | 端末差によるクラッシュ・誤差防止 |
| 反スプーフィング | `isMock()`、速度上限（95 km/h）・加速度上限（12 m/s²）・瞬間ワープ（350 m/s）、`elapsedRealtimeNanos` 単調性、C/N0 分散均一性、Secua Z2 フック | 位置偽装アプリ・時計巻き戻し耐性 |
| 解除条件 | WGS84 測地線距離 `<= 300.0m`、`weightedAccuracyM <= 50.0m`、非モック、**3 エポック連続成立** | 瞬間飛び値による誤解除防止 |
| 持続性・監視 | 3 段階適応測位レート（>5km / 1–5km / <1km）、15 秒ネイティブ GNSS ストール Watchdog（自動再購読）、`PowerManager` Thermal API + `getThermalHeadroom(0)` 熱保護、`location` FGS + 上限 5 秒コミット WakeLock、`BOOT_COMPLETED` 非 FGS リマインダ通知 | Android 16/17 + HyperOS 3 長時間走行安定性 |

---

## 6. オフライン地図・純 Kotlin 自転車ルーティング・サプライチェーン（Q5:A / Q16:A / Q19:A / Q22:A / Q38:A）

- **地図表示**: `maplibre ^0.4.0`（BSD-3-Clause）によるアプリ内オフライン表示 + 外部 Google Maps Intent（`google.navigation:q=lat,lon&mode=b`）の任意ハンドオフ（GPL v3 完全クリーン、Google Maps SDK 非同梱）。
- **自転車ルート計算**: 純 Kotlin A* ルーター（`ItizuOfflineRouterAndPack.kt`, `ITZG0001` バイナリグラフ対応、`paved` / `gravel` プロファイル、グラフ未同梱時は愛知回廊ウェイポイント経路へ安全縮退）。CI 認証トークン・追加 `.so` 不要。
- **オフラインパック検証**: `scripts/build_aichi_offline_pack.py` で Ed25519 署名（秘密鍵 `.seed` はリポジトリ外保管、公開鍵のみ `--dart-define=ITIZU_PACK_ED25519_PUBKEY_HEX=...` でピン留め）、Zip-Slip 経路トラバーサル拒否・ファイル別 SHA-256 検証・展開上限チェックを実施。ODbL 1.0 帰属表記（`© OpenStreetMap contributors`）を常時表示。

---

## 7. 到達記録・プライバシー保護エクスポート・斬新案 #3/#4（Q15:A / Q18:A）

- **記録項目**: 到達時刻（UTC + 単調経過時間）、300m 確定時距離・精度、平均/最高速度、実測走行距離、累積獲得標高、オフライン GNSS 単独解除フラグ、衛星数・L5/QZSS ロック数・NLOS 棄却数・平均 C/N0、Skyplot JSON、Merkle Proof、SHA-512 連鎖ハッシュ、Keystore ECDSA P-256 署名。
- **到達瞬間 Skyplot 指紋アート（斬新案 #3）**: `ItizuSkyplotArt`（モノクローム `CustomPainter`）により、到達瞬間の全衛星方位・仰角・L5 状態と DEM 36 方位地平線プロファイルを幾何学図形として描画。
- **ゼロ座標到達証明レシート（斬新案 #4）**: `country_itizu_zero_coord_proof_v1` JSON を SAF / `FileProvider` で出力。緯度・経度・出発地点・GPX 軌跡を一切含めず、到達年月（`YYYY-MM`）・スポット ID・`seasonCommitRoot`・Merkle Proof・SHA-512 連鎖・ECDSA 署名のみを公開可能。
- **GPX 1.1 エクスポート**: デフォルト記録 OFF。有効化後の出力時も既定で出発地点から 500m を自動トリミング（プライバシーマスク）する。
