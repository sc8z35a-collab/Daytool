# ハールーン・コール 音声差し替えガイド (`src_assets/voices/`)

本ディレクトリへ `<clip_id>.ogg` または `<clip_id>.wav` を配置した状態で以下を実行すると、
ゲームコードを一切変更せずに任意の GPL-3.0 互換ボイス（自前収録 CC0/GPL-3.0 や
Apache-2.0 準拠 Qwen3-TTS 生成音声等）へ差し替えることができます。

```bash
python3 tools/harun_call_builder.py
python3 scripts/package_cash_drive.py
python3 scripts/package_cash_drive.py --verify
```

## ライセンス厳守事項
- DAYTOOL 本体は GNU GPL v3.0 であり、`scripts/package_cash_drive.py` は GPL-3.0 互換素材のみ許可します。
- 再配布制限・機械学習禁止・公開中止要請条項を含む第三者音声ライブラリ（例：VOICEVOX / VOICEVOX Nemo 等）は同梱しないでください。
- ファイル未配置の `<clip_id>` はビルド時に GPL-3.0 互換の `espeak-ng` + キャラクター別 DSP で自動生成されます。
