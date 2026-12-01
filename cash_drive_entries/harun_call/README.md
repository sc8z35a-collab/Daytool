# ハールーン・コール (`harun_call`) v1.0.0 — Cash Drive APP

DAYTOOL「Cash Drive APP」向け自作 2.5D ボクセル・コール＆レスポンス型リズムアクションゲーム。

## コアコンセプト
- **掛け合い**: 縦持ち下部 4 音節パッドで「あっ・らー・や・な」を刻み、**ハールーン・アッラシード（「呼んだ？」）** と **ハールーヨ・ネツサマシート（「こんにちは」）** および 7 体の派生・誤召喚キャラ＋音韻ドリフト変異体を呼び分ける。
- **戦略的二重ルール**: ハールーン召喚で上昇する「宮殿熱狂ゲージ」が **75〜99%** に達した瞬間に末尾を下フリック（↓）してネツサマシートを呼ぶと、宮殿が氷結ドラッグストア風タイルへ侵食し **急速冷却カウンター（×3.0 FEVER）** が発動する。

## 技術アーキテクチャ（ホスト無変更・ゼロ外部依存・GPL-3.0 準拠）
- **ランタイム**: `runtime: web_sandbox`（`:cash_drive` 隔離プロセス、`connect-src 'none'`、`X-Content-Type-Options: nosniff`、`domStorageEnabled=false` 完全準拠）。
- **2D ボクセル描画**: WebGL2 単一主力（正投影 3D ボクセル MRT G-Buffer＋`gl.invalidateFramebuffer()`＋64×64 GPU 熱伝導セルオートマトン PDE＋2D Radiance Cascades 4 段 GI＋選択的ブルーム＋ACES Filmic＆Display-P3＋固定長 4,096 粒インスタンシング破壊物理＋120Hz 階層リグ・口パク＋最前面独立 Layer-3 HUD＆ビルド時生成ボクセル日本語フォントアトラス）。
- **120Hz 品質制御**: `KHR_parallel_shader_compile` 非同期プリウォーム、`runtime.heartbeat` の `effectiveFps` とフレーム時間 p95 に連動した 4 段階品質スケーリング。
- **音響・データ整合**: `AudioContext.getOutputTimestamp()`/`outputLatency` 同期＋±250ms キャリブレーション、ステージ単位 LRU 音声デコード解放、可逆 PNG-RGB バイトパック（CRC32 検証＋ES Module フォールバック）、領域分割暗号化 KV（`*.bak` 自己修復）、≤64 KiB 決定論カオス再現リプレイ、360° ボクセル図鑑ビューア。

## ビルド・検証コマンド
```bash
# 1. ボクセル・フォント・音声アセットの決定的生成 & 検証
python3 tools/harun_call_builder.py
python3 tools/harun_call_builder.py --check

# 2. ヘッドレス 120Hz 決定論・セキュリティ・ソケット境界・KV 復旧テスト
node --test cash_drive_entries/harun_call/tests/harun_call.test.mjs

# 3. Cash Drive .cdpak パッケージ化 & SHA-256 ルートピン検証
python3 scripts/package_cash_drive.py
python3 scripts/package_cash_drive.py --verify
```
