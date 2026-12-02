# SimBench v1.0 — 2D 物理・流体・光学サンドボックス 技術仕様書・商用ベンチマーク設計書（DAYTOOL）

本書は DAYTOOL（`io.github.sc8z35a.daytool` / GNU GPL v3.0）内の第 9 ツール **「SimBench v1.0」**（完全オフライン統合 2D 物理・流体・熱相変化・2D GI 光学サンドボックス）の確定設計仕様書である。

- **中核コンセプト**: 剛体・機械ジョイント・破壊（Box2D v3.2 準拠）、GPU 流体・粒子・熱相変化（MLS-MPM / PBF）、2D リアルタイムグローバルイルミネーション＆幾何光学（Radiance Cascades ＋ スネルの法則分光屈折）を単一世界内で高密度連成し、**4 段階画質／フレームレートティア（24 Hz 最高画質 → 30 Hz 高画質 → 60 Hz FPS 優先 → 120 Hz FPS 最優先）** を設定で切り替え可能な完全オフライン商用級ラボ。
- **採用済み 3 大独自拡張（v1.0 全搭載）**:
  - **案 A（Opto-Thermal Coupled Radiance）**: レーザー集光および Radiance Cascades 放射輝度エネルギーを流体・熱グリッドの温度場へ物理注入し、「光→レンズ集光→熱→相変化（沸騰／融解）→流体圧→機械運動」の閉ループを実現。
  - **案 B（Modal-Acoustic Physics Synth）**: 録音サンプル 0 バイト・マイク権限ゼロで、剛体衝突インパルス・材質・質量から共振モード群をリアルタイム生成し、Oboe 1.11.2（`-0.5 dBFS` ハードリミッタ付き）で物理連動音響を合成。
  - **案 C（Dual-Gear Preview-to-Cinema Pipeline）**: 60/120 Hz で快適に編集・試運転したブループリントを、ワンタップで 24 Hz Cinema Ultra（6 段 Radiance Cascades・1.5× SSAA・65,536 粒子・MP4/WebM/APNG）へヘッドレス昇格書き出し（作成時物理密度ロック＋描画のみ昇格モードも選択可能）。
- **動作基準環境**: POCO F7（Snapdragon 8s Gen 4 / Adreno 825 / 12 GB LPDDR5X / 2772×1280 120 Hz AMOLED / 480 Hz タッチ / HyperOS 3+）相当以上の Android 16（API 36）〜17（API 37）+・64-bit（`arm64-v8a` / 16 KB ELF アライン）。DAYTOOL 本体の `minSdk = 24` を維持し、SimBench は実行時ゲートで制御する。
- **通信・権限・同期境界**: 完全オフライン（通信 0 バイト、Cloudflare D1 同期完全除外）、**新規危険権限の追加ゼロ**（`CAMERA`・`RECORD_AUDIO`・`QUERY_ALL_PACKAGES` 不使用）。

---

## 1. 商用・有料レベル ベンチマーク比較表（2026-12-01 一次調査基準）

| 比較対象（一次確認済） | 価格・提供形態 | 主要機能 | Android 市場での空白・課題 | SimBench v1.0 の到達目標 |
| :--- | :--- | :--- | :--- | :--- |
| **Algodoo** (v2.2.4) | PC 無料 / iPad USD \$7.99 | 2D 剛体・歯車・モータ・水・レンズ／レーザー光学・力ベクトル | **公式 Android 版が存在しない**。旧描画系で Vulkan 2D GI・120 Hz ARR 非対応。 | Android ネイティブ Vulkan 1.3 上で剛体＋流体＋光学＋2D GI を統合し、さらに光熱連成（案 A）で凌駕。 |
| **People Playground** | Steam USD \$9.99 | 2D 剛体・破壊・装置構築 | PC 専用。流体・光学 GI・計測 HUD・動画書き出し非搭載。 | 破壊ジョイント＋30 プリセット＋計測 HUD＋MP4 書き出しを単体完結。 |
| **Fluid Simulation / Magic Fluids / Water Physics / Sandbox** | Google Play（広告＋IAP） | 装飾流体または簡易粒子・化学反応 | 広告・課金壁・機能分断（流体専用 or 落下砂専用）で高精度力学・光学・暗号保護なし。 | 広告・IAP・通信ゼロ、3 領域連成＋Secua Z2 2 層隔離＋原子的 WAL 保存。 |
| **The Powder Toy** (v100.1) | 無料（GNU GPL） | 固定格子粒子・熱・気圧・電子回路 | 剛体機械ジョイントやモダン HDR/2D GI 光学を持たない。 | 剛体機械（Box2D 系）＋流体/熱相変化＋HDR 2D GI を 4 段階品質切替で提供。 |

---

## 2. 4 段階画質／フレームレートティア仕様（`Q24:B`・`Q26:A`・`Q28:A`）

| 指標 | **24 Hz：画質最優先 (`cinema_ultra_24`)** | **30 Hz：画質優先 (`studio_high_30`)** | **60 Hz：FPS 優先 (`balanced_60`)** | **120 Hz：FPS 最優先 (`fluid_120`)** |
| :--- | :--- | :--- | :--- | :--- |
| **目標 FPS / 予算** | 24 fps / 41.6 ms（目標 <= 33 ms） | 30 fps / 33.3 ms（目標 <= 26 ms） | 60 fps / 16.6 ms（目標 <= 13 ms） | 120 fps / 8.3 ms（目標 <= 6.5 ms） |
| **Android 16 ARR / `setFrameRate`** | 24 Hz 固定要求（120 Hz パネル 5:5 均等） | 30 Hz 固定要求（4:4 均等） | 60 Hz 要求（2:2 均等） | 120 Hz 要求（静止 3 秒後 ARR 省電力降下） |
| **内部描画スケール / AA** | **1.5× SSAA**（上限 2560×1440 クランプ）＋4× MSAA | **1.0× ネイティブ**＋4× MSAA | **0.85×**＋解析エッジ AA | **0.75×**＋解析エッジ AA |
| **剛体・機械（Box2D v3.2 準拠）** | 最大 **2,048 剛体**・8 サブステップ／フレーム・全 CCD | 最大 **1,536 剛体**・6 サブステップ・CCD | 最大 **1,024 剛体**・4 サブステップ | 最大 **512 剛体**・2 サブステップ |
| **流体・粒子・熱（MLS-MPM / PBF）** | 最大 **65,536 粒子**・グリッド **384×256**・5 反復・屈折＋コースティクス | 最大 **40,960 粒子**・グリッド **320×216**・4 反復・屈折 | 最大 **16,384 粒子**・グリッド **224×144**・3 反復 | 最大 **8,192 粒子**・グリッド **160×104**・2 反復 |
| **2D GI（Radiance Cascades）＆光学** | **6 段 RC**（1.0×・2 バウンス・ボリューム散乱）＋**RGB 3 波長分光レーザー（8 反射）** | **5 段 RC**（0.75×・1 バウンス）＋スネル屈折（6 反射） | **4 段 RC**（0.5×・直接＋ソフト影）＋レーザー（4 反射） | RC OFF（軽量 SDF 影＋発光）＋レーザー（2 反射） |
| **ポストエフェクト** | FP16 HDR・多段 Karis ブルーム・ACES Filmic・任意モーションブラー | FP16 HDR・4 段ブルーム・ACES Filmic | FP16 HDR・2 段ブルーム | sRGB 直接出力・軽量発光加算 |
| **モーダル音響（案 B / Oboe）** | 最大 16 ボイス・8 モード／ボイス・流体泡合成 | 最大 12 ボイス・6 モード／ボイス | 最大 8 ボイス・4 モード／ボイス | 最大 6 ボイス・4 モード／ボイス |

- **`Q24:B` 軌道差異ガード**: 全ブループリントへ `authoredTier` と PRNG シードを保存。別ティアで再生する場合は非侵襲バッジで軌道差を明示し、「作成時物理密度ロック（`lockAuthoredPhysics`）」で軌道一致モードも選択できる。
- **`Q26:A` Thermal Headroom 自動縮退**:
  - `THERMAL_STATUS_NONE / LIGHT`: 選択ティアそのまま
  - `THERMAL_STATUS_MODERATE`: 内部スケール 0.85× 制限・24/30 Hz は GI カスケード 1 段縮退・120 Hz は 60 Hz へ降下
  - `THERMAL_STATUS_SEVERE` 以上: 30 Hz 軽量プロファイル（粒子上限 50%・GI OFF）へ強制縮退し HUD へ警告表示
- **`Q28:A` 作業 RAM 512 MiB ハード上限**:
  - 粒子 SSBO（8.4 MB）＋流体/熱/光学グリッド（12.6 MB）＋FP16 HDR/MSAA/RC テクスチャ（最大 147.5 MB）＋剛体/WAL（24 MB）＋Vulkan/ドライバ/Oboe（120 MB）≒ 最悪計 312.5 MB。カスタムアロケータで **448 MiB ソフト警告／512 MiB ハード拒否（Fail-Close）** を強制する。

---

## 3. 3 プロセス隔離構成と STRIDE 脅威モデル

```text
[DAYTOOL Main Process (io.github.sc8z35a.daytool)]
  ├── Flutter Shell (SimBenchShellScreen / SimBenchController)
  ├── SimBenchChannelHandler (BiometricPrompt 認証・PASS 即時ロック・設定/30 プリセット管理)
  ├── SimBenchVaultStore (StrongBox/TEE Keystore + HKDF + AES-256-GCM + SBWL1 暗号 WAL + PipelineCache HMAC)
  └── SimBenchBrokerService (exported=false, 15 秒使い捨てノンス, ゼロ PII 診断 256 件, Secua Z2 L21 キルスイッチ)
          │
          ├── (外部 .simbench.json 取込: ParcelFileDescriptor パイプ)
          ▼
[SimQuarantineService (android:isolatedProcess="true", exported=false, 権限ゼロ)]
  └── rust/sim_codec 検疫: <=2 MiB・NUL 拒否・深さ <=24・NaN/Inf 拒否・ML-DSA-65 検証・SHA-256 TOCTOU 照合
          │
          └── (単発ノンス付き Intent + 検疫済み SBIR1 / プリセット ID)
          ▼
[:sim_worker 独立プロセス (SimBenchActivity, exported=false, excludeFromRecents=true, WebView 無効)]
  ├── FLAG_SECURE・HIDE_OVERLAY_WINDOWS・filterTouchesWhenObscured・ALLOW_CAPTURE_BY_NONE・PR_SET_DUMPABLE=0
  ├── libsim_core.so (16 KB ELF): Box2D v3.2 / Vulkan 1.3 Compute (MLS-MPM + Radiance Cascades) / Oboe 1.11.2
  ├── libsim_codec.so (16 KB ELF): DualKey AEAD / ML-DSA-65 / SBIR1 / SBWL1 WAL / PNG・APNG・CSV
  └── SimExportForegroundService (mediaProcessing FGS): Dual-Gear 24 Hz オフスクリーン書き出し・原子的保存
```

| STRIDE | 脅威シナリオ | 強制対策（Fail-Close） |
| :--- | :--- | :--- |
| **Spoofing** | 他アプリからの Activity/Service 起動・セッション乗っ取り | 全 Component `exported="false"`、15 秒使い捨て 128-bit `session_nonce` 検証、入場時 `BiometricPrompt` 必須。 |
| **Tampering** | 外部シーン改ざん・TOCTOU・`VkPipelineCache` 汚染による Adreno 攻撃 | `isolatedProcess` 検疫＋定数時間 SHA-256 照合、任意 `ML-DSA-65` 署名検証、`VkPipelineCache` の Keystore HMAC 検証（不一致時は破棄再生成）、APK 固定 SPIR-V のみ実行（ユーザー任意シェーダー全面禁止）。 |
| **Repudiation** | 起動・強制終了・改ざん拒否・書き出し証跡の否認 | ゼロ PII イベントを Secua Z2 L22 監査連鎖へ追記。`:sim_worker` 異常終了は `CrashRecorder` の `SIM_WORKER` バケットへ隔離分類（`REASON_MEMORY_LIMITER` 識別）。 |
| **Information Disclosure** | 未公開シーン・編集データの画面録画・メモリダンプ・バックアップ流出 | `FLAG_SECURE`・`PR_SET_DUMPABLE=0`・`allowBackup="false"`・暗号化 SQLite3MC/Vault・入場前 Bucket PASS 強制ロック・通信 0 バイト。 |
| **Denial of Service** | 悪性 JSON（深層ネスト・100 万粒子・NaN 爆発）・GPU ハング・衝突嵐爆音 | `isolatedProcess` で 2 MiB / 深さ 24 / 有限値 / 上限クォータを強制（未署名外部シーンは安全枠 50%）。512 MiB ハード上限、`VK_ERROR_DEVICE_LOST` 自動再構築、案 A 集光加熱クランプ、案 B 衝突集約＋`-0.5 dBFS` ハードリミッタ。 |
| **Elevation of Privilege** | C/C++・Adreno ドライバ脆弱性からの本体権限横展開 | `:sim_worker` 独立プロセス隔離＋`WebView.disableWebView()` 維持＋PASS 事前ロック＋新規危険権限ゼロ。 |

---

## 4. バイナリ IR (`SBIR1`) と暗号化 WAL (`SBWL1`) フォーマット契約

### 4.1 `SBIR1`（SimBench Binary Intermediate Representation v1）
- リトルエンディアン固定長ヘッダ（48 バイト）：
  - `magic[5] = "SBIR1"` | `version: u8 = 1` | `authored_tier: u8`（0=24Hz, 1=30Hz, 2=60Hz, 3=120Hz）| `flags: u8`（bit0=opto_thermal, bit1=modal_audio, bit2=lock_authored_physics, bit3=signed_verified）
  - `seed: u64` | `gravity_x: f32` | `gravity_y: f32` | `world_width: f32` | `world_height: f32`
  - `body_count: u32` | `joint_count: u32` | `emitter_count: u32` | `light_count: u32`
- 本体レコード（全 float は `is_finite()` かつ座標範囲 `[-1000.0, 1000.0]` に厳格検証）：
  - RigidBody（64 B/件）、Joint（56 B/件）、FluidEmitter（48 B/件）、OpticalLight（48 B/件）
- 末尾トレーラ（4 バイト）：`crc32_ieee: u32`（ヘッダ＋全レコード対象）。

### 4.2 `SBWL1`（コマンド単位原子的暗号化 WAL）
- `daytool_crypto_common::dual::DualKey`（内層 AES-256-GCM＋外層 ChaCha20-Poly1305）により、編集コマンド 1 件ごとに AAD=`"SBWL1" || project_id || seq_u64 || prev_hash[32]` を結合して追記。クラッシュ復帰時は末尾不完全レコードを切り捨て、直前チェックポイントまで 100% 原子的復元する。

---

## 5. 内蔵商用プリセット 30 種一覧（5 カテゴリ × 6 種）

1. **機械・歯車・破壊 (`mechanics`)**: `mech_planetary_gears`（遊星歯車機構）, `mech_trebuchet_castle`（投石機と城壁破壊）, `mech_newtons_cradle`（ニュートンのゆりかご）, `mech_suspension_bridge`（懸垂橋の荷重破断）, `mech_piston_engine`（ピストン内燃機関）, `mech_rube_goldberg`（連鎖ピタゴラ装置）
2. **流体・水力・相変化 (`fluid`)**: `fluid_dam_turbine`（ダム決壊と水車）, `fluid_density_layers`（油・水・水銀の密度層）, `fluid_lava_geyser`（溶岩冷却と蒸気間欠泉）, `fluid_hydraulic_press`（パスカルの油圧プレス）, `fluid_tsunami_breakwater`（津波防波堤試験）, `fluid_viscosity_drop`（高粘性液 vs 水の落下）
3. **2D 光学・GI・レーザー (`optics`)**: `opt_prism_dispersion`（プリズム白色光分光）, `opt_convex_lens_focus`（凸レンズ焦点と結像）, `opt_fiber_waveguide`（光ファイバー全反射）, `opt_mirror_maze_gi`（鏡面迷路と 2D GI）, `opt_underwater_caustics`（水中レンズ屈折と集光）, `opt_neon_volumetric_cave`（ネオン洞窟ボリューム光）
4. **連成マルチフィジックス (`coupled`)**: `cpl_solar_steam_turbine`（案 A：集光炉＋蒸気タービン）, `cpl_melting_ice_lens`（案 A：氷レンズの自己融解）, `cpl_steam_locomotive`（蒸気ボイラーとピストン）, `cpl_fluid_jet_rocket`（流体ジェット推進）, `cpl_glass_tank_shatter`（破壊ガラス水槽と光屈折）, `cpl_volcano_chain`（火山噴火と落石・溶岩連鎖）
5. **定量計測・STEM (`stem`)**: `stem_friction_slope`（斜面摩擦とエネルギー保存）, `stem_double_pendulum`（単振り子 vs 二重振り子カオス）, `stem_drag_trajectory`（空気抗力と放物運動）, `stem_coupled_springs`（連成ばね共振）, `stem_momentum_elastic`（運動量保存と反発係数）, `stem_thermal_conduction`（材質別熱伝導比較バー）

---

## 6. 残存リスクと実機検証前提

1. **同一 UID 制約**: `:sim_worker` は本体と同一 UID のため、ネイティブ層 RCE のカーネル UID 隔離は OS 上不可（`isolatedProcess` 検疫・固定 SPIR-V・PASS 事前ロック・ASan/UBSan・ファジングで多層緩和）。
2. **Adreno GPU ドライバ固有挙動**: Vulkan 1.3 コンピュートバリア・`VkPipelineCache` 互換・HyperOS 3 Game Turbo によるリフレッシュレート介入は、物理 POCO F7 実機での検証が不可欠（`docs/simbench/POCO_F7_VERIFICATION_RUNBOOK.md` 参照）。
3. **ビルド検証と実機検証の境界**: ホスト ASan/UBSan・30 プリセット 600 フレーム回帰・libFuzzer・`rust/sim_codec`・Android 64-bit `.so`（`arm64-v8a`/`x86_64`）16 KB ELF アライン・GLSL 450→SPIR-V `spirv-val`・Flutter/Kotlin 単体試験まではローカル／CI で自動化でき、実測 FPS・ARR・Thermal Headroom・Adreno 825 Vulkan 1.3 コンピュート挙動および Oboe 実機音声出力は物理 POCO F7 実機で `docs/simbench/POCO_F7_VERIFICATION_RUNBOOK.md` に従い最終検証する。
