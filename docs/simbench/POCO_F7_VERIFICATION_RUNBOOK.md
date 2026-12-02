# SimBench v1.0 — POCO F7（Android 16 / HyperOS 3+）実機検証ランブック

対象端末: **POCO F7**（Snapdragon 8s Gen 4 / Adreno 825 / 12 GB LPDDR5X / 2772×1280 120 Hz AMOLED / Android 16+ / HyperOS 3+）

---

## 1. 事前ビルド＆16 KB ELF / SPIR-V 検証

```bash
# 1. ホスト単体・ASan/UBSan・30 プリセット 600 フレーム回帰・Rust 検証
bash scripts/build_sim_core.sh --host-test

# 2. Android 64-bit .so クロスビルド + SPIR-V 検証 + 16 KB ELF アライン検査（NDK 必須）
bash scripts/build_sim_core.sh

# 3. APK ビルド＆実機導入
cd app && flutter build apk --release --dart-define-from-file=env.json
adb install -r build/app/outputs/flutter-apk/app-release.apk
```

---

## 2. 4 段階品質／フレームレートティア検証（24 / 30 / 60 / 120 Hz）

| 手順 | プリセット | モード | 合格基準 |
| :-: | :--- | :--- | :--- |
| T1 | `cpl_solar_steam_turbine` | **24 Hz Cinema Ultra** | `dumpsys SurfaceFlinger --latency` で 24 fps 安定（p95 <= 33 ms）、6 段 Radiance Cascades・RGB 分光・集光沸騰（案 A）が破綻なく動作、RSS <= 512 MiB。 |
| T2 | `fluid_dam_turbine` | **30 Hz Studio High** | 30 fps 安定（p95 <= 26 ms）、40,960 粒子＋水車回転＋屈折描画が正常。 |
| T3 | `mech_trebuchet_castle` | **60 Hz Balanced 60** | 60 fps 安定（p95 <= 13 ms）、ジョイント破壊とモーダル音響（案 B）が同期し XRun 0 件。 |
| T4 | `stem_double_pendulum` | **120 Hz Fluid 120** | 120 fps 安定（p95 <= 6.5 ms）、指操作静止 3 秒後に Android 16 ARR 省電力降下が確認できること。 |

---

## 3. 熱保護・メモリ上限・隔離・セキュリティ検証

1. **Thermal Headroom 縮退（`Q26:A`）**: 24 Hz 最高画質または 120 Hz を 10 分連続運転し、`THERMAL_STATUS_MODERATE` 到達時に自動縮退＋HUD 警告インジケータが発火し、クラッシュ・過熱強制終了が 0 件であること。
2. **プロセス隔離確認（`Q20:A`）**: `adb shell ps -A | grep daytool` でメインプロセス、`io.github.sc8z35a.daytool:sim_worker`、外部 JSON 取込時の `SimQuarantineService`（`isolatedProcess` 固有 UID `u0_i*`）が分離されていること。
3. **Adreno `VkPipelineCache` 改ざん耐性**: テストビルドで `files/simbench/vk_pipeline_cache.sealed` を 1 バイト改変後再起動し、HMAC 不一致によりキャッシュが破棄再生成されクラッシュしないこと。
4. **画面保護・認証・PASS 隔離（`Q21:A`）**: 入場時に `BiometricPrompt` が必須であり、`:sim_worker` 上で `adb shell screencap` が黒画（`FLAG_SECURE`）となり、起動前に Bucket PASS が強制ロックされること。
5. **モーダル音響安全性＆Radio フォーカス調停（`Q31:A`, 案 B）**: DAYTOOL Radio 再生中に SimBench を起動した際、オーディオフォーカスが正しく調停され、500 剛体崩落テストで音割れ・破裂音（> -0.5 dBFS）が 0 件であること。
6. **Dual-Gear 24 Hz シネマ昇格書き出し（`Q32:A`, 案 C）**: 120 Hz で編集したシーンから「24 Hz Cinema Ultra 昇格書き出し（PNG / CSV）」を実行し、`mediaProcessing` 通知表示→原子的 `Pictures/DAYTOOL/`・`Download/DAYTOOL/` 出力→途中キャンセル時の一時ファイル 0 バイト残留を確認。
7. **強制終了隔離（Android 17 `REASON_MEMORY_LIMITER` 含む）**: `adb shell kill -9 <sim_worker_pid>` 後、本体起動時にメイン `last_crash.txt` の誤ダイアログが出ず、SimBench 側 `files/simbench/runtime_crash/` およびゼロ PII 診断へ分類記録され、WAL から最新編集状態が自動復帰すること。
