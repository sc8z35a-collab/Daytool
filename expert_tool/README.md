# Expert Tool

**Expert Tool** は、DAYTOOL（汎用日常業務ツール）から完全に分離した、**専門的な工学・開発・ネットワーク・バイナリ・信号・ハードウェア解析機能**を 14 種類内蔵したスタンドアロン Android アプリ（APK）です。

- **Application ID**: `io.github.sc8z35a.experttool`（DAYTOOL 本体 `io.github.sc8z35a.daytool` と同一端末へ共存インストール可能）
- **セキュリティ機能ゼロ**: ログイン・アカウント認証・Secua Z2・改ざん検知・ロックダウン・`FLAG_SECURE`・生体認証・クラウド同期・トラッキングは一切搭載していません。起動直後から全機能を即座に利用できます。
- **平文ローカル HTTP 許可**: ローカル開発サーバ（`http://192.168.x.x:8080` 等）への API デバッグを妨げないため `usesCleartextTraffic="true"` を設定しています。

## 内蔵 14 専門ツール

### 1. ネットワーク・通信解析
1. **CIDR / サブネット計算機**: IPv4/IPv6 CIDR 解析、マスク・ワイルドカード・ホスト範囲・2進数ビットマップ、VLSM 等分割、IPv6 展開・圧縮・スコープ判定
2. **HTTP / REST API デバッガ**: GET/POST/PUT/PATCH/DELETE/HEAD 送信、カスタムヘッダ・JSON ボディ、応答時間 (ms)・ステータス・JSON 自動整形・cURL コマンド生成
3. **DNS / TCP ポート / NIC 診断**: A/AAAA DNS 解決、並列 TCP ポート到達性＆RTT 計測、端末 NIC（IPv4/IPv6/MTU/アクティブ回線・推定帯域）実測

### 2. バイナリ・データ構造・テキスト工学
4. **Hex / バイナリ & ビット演算ラボ**: UTF-8 / Hex / 任意ファイル（SAF 読込・最大 8 MiB）の 16進ダンプ、マジックバイト自動判別、任意オフセットの LE/BE 整数・IEEE 754 Float32/64 デコード、32-bit ビットトグル＆ALU 演算
5. **ハッシュ / エンコーダ / JWT**: CRC-32 / Adler-32 / MD5 / SHA-1 / SHA-256 / SHA-384 / SHA-512 / HMAC-SHA256 算出＆期待値照合、Base64 / Base64URL / Base32 / Hex / URL / HTML / Unicode 変換、JWT 構造デコーダ
6. **JSON / CSV 構造化 & Diff**: JSON 整形・Minify・JSONPath 抽出・JSON↔CSV 変換、LCS 行単位カラー差分 & Unified Diff 出力
7. **正規表現ラボ (Regex Workbench)**: リアルタイム一致ハイライト、キャプチャグループ表、`$1/$2` 置換プレビュー、フラグ切替、技術パターンプリセット

### 3. 科学計算・信号処理・電気/単位工学
8. **関数電卓 / 統計 / 行列ラボ**: 再帰下降数式パーサ（DEG/RAD 切替・履歴）、記述統計（平均/中央値/Q1-Q3/IQR/σ/s/RMS/歪度）、行列式・逆行列・行列積・転置・連立一次方程式 `Ax = b` ソルバ
9. **信号発振器 & 波形オシロ (48 kHz PCM)**: Android `AudioTrack` による 48 kHz 16-bit Stereo リアルタイム発振（正弦波・矩形波・三角波・ノコギリ波・ホワイト/ピンクノイズ・対数スイープ、dBFS ゲイン・ステレオパン・右 ch 180° 位相反転）＋波形描画
10. **電気回路 / 抵抗カラーコード / 工学単位**: オームの法則、LED 制限抵抗、RC フィルタ遮断周波数、直並列合成抵抗、dB 電力/電圧比、4帯/5帯カラーコード抵抗器デコーダ、SI/IEC 工学単位変換

### 4. ハードウェア・センサー実測（Android ネイティブ）
11. **ライブセンサー & 計測オシロ**: 加速度・ジャイロ・磁気コンパス（方位/ピッチ/ロール）・気圧高度・照度・近接のリアルタイム波形＋搭載全センサー一覧＋CSV コピー
12. **SoC / 端末 / MediaCodec 解析**: SoC・ABI・CPU コア別周波数・RAM・ストレージ・バッテリー電圧/温度/電流・ディスプレイ解像度/リフレッシュレート/HDR・全 `MediaCodecList`（HW/SW・ENC/DEC・上限解像度/FPS/ビットレート）＋JSON 出力

### 5. 視覚・時刻・開発ユーティリティ
13. **色空間 (OKLCH / Lab) & WCAG 解析**: RGB / HEX / HSL / HSV / CMYK / CIE XYZ / CIE Lab / OKLCH 相互変換、WCAG 2.1 AA/AAA コントラスト検証、配色ハーモニー
14. **Epoch / Cron / UUID・ULID**: Unix 秒/ミリ秒/マイクロ秒/ナノ秒 ↔ UTC/JST ISO-8601 相互変換、5 フィールド Cron 次回実行 10 件予測、UUID v4 / v7 / ULID / NanoID 一括生成

## APK ビルド手順

### ローカルビルド
```bash
cd expert_tool
flutter pub get
flutter analyze
flutter test
flutter build apk --release
# 出力: expert_tool/build/app/outputs/flutter-apk/app-release.apk
```

### GitHub Actions からの APK ダウンロード
リポジトリの **Actions → Build Expert Tool Android APK → Run workflow** を実行すると、`expert-tool-android-apk-release-<sha>` Artifact として `ExpertTool-release.apk` を取得できます。
