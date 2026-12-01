# Secua Z2 と テッペキ 24 層（DAYTOOL セキュリティ仕様）

- **Secua Z2**: DAYTOOL のセキュリティ基盤全体の名称です（旧 Secua Z1 / テッペキ 16層からの抜本刷新・拡張版）。
- **テッペキ（TEPPEKI-24）**: 6 ドメイン × 各 4 層 = **24 層・64 実検査項目**で構成される多層防御アーキテクチャです。
- **参照基準**: OWASP MASVS v2.1 (L2 + R + P) および NIST SSDF を参考に設計しています。
- **Fail-Close 原則**: 監査チャネルの未登録・例外発生・未設定または不明な信頼ティア・改ざん検出時は安全側へ倒しません（`critical` / `Tier-D` / 拒否）。

---

## 1. 信頼ティア（Trust Tiers: Tier-A〜D）

| ティア | ID | 条件 | 挙動 |
| :-- | :-- | :-- | :-- |
| **Tier-A (Play 正規)** | `tier_a` | Google Play 配信 + 署名ピン一致 + ランタイム正常 | 全機能利用可（サーバ側 Play Integrity / HW 証明検証と連携） |
| **Tier-B (公式直接配布)** | `tier_b` | 公式署名ピン一致の直接配布 APK + ランタイム正常 | 全機能利用可（Play Integrity 非依存で DPoP・HW 証明・ローカル暗号を利用） |
| **Tier-C (オフライン/検証モード)** | `tier_c` | 開発ビルド・オフライン・または一部 `warning` あり | 警告時はクラウド同期を遮断しつつ、ローカル編集機能は維持 |
| **Tier-D (縮退/遮断)** | `tier_d` | `critical` 検知・チャネル遮断・不明ティア | セッション隔離消去・`FLAG_SECURE`・PASS 即時ロック・アプリロックダウン |

---

## 2. 6 ドメイン × 24 層（64 実検査項目）

### D1: サプライチェーン・配布完全性（L1–L4）
| 層 | 名称 | 主な検査・制御内容 |
| :-- | :-- | :-- |
| **L1** | ビルド来歴・サプライチェーン | GitHub Actions 全 40 文字 SHA ピン留め、Rust `cargo deny`・Backend `npm audit --audit-level=high`、Google Key Attestation 失効リスト資産検証、AAB リリース時の `GOOGLE_PLAY_APP_SIGNING_SHA256` 必須化 |
| **L2** | 署名ピン・配布元検証 | APK 署名証明書 SHA-256 ピン照合（Play 鍵 + 直接配布鍵）、パッケージ名・`FLAG_DEBUGGABLE`・配布チャネル検証 |
| **L3** | 全バイナリ・.so 完全性 | 全 `classes*.dex` およびネイティブ `.so` 存在・インジェクタ資産混入検査、Rust ネイティブ側での APK ZIP 内 `.so`・`manifest.json` フィンガープリント算出 |
| **L4** | 解析耐性・非ダンプ化 | `DaytoolApplication` 起動最早期の `prctl(PR_SET_DUMPABLE, 0)`、R8 縮小実測、Dart 難読化フラグ検証 |

### D2: ランタイム改ざん・OS・HW 証明（L5–L8）
| 層 | 名称 | 主な検査・制御内容 |
| :-- | :-- | :-- |
| **L5** | 直接 Syscall デバッガ遮断 | `Debug.isDebuggerConnected()`、Rust 側 Linux 直接 syscall (`openat`/`read`/`close`) による `/proc/self/status` の `TracerPid` 検査、USB / ワイヤレスデバッグ状態確認 |
| **L6** | メモリ・フック注入検知 | `/proc/self/maps` の匿名 `rwxp` / `memfd:` / Frida・LSPosed・LSPlant・Dobby・SandHook・Pine マーカー走査、Frida TCP 27042/27043 ローカルプローブ、スタック/クラスローダ・`LD_PRELOAD`・スレッド・FD 検査 |
| **L7** | 現代型 Root・OS 保護 | `su` / Magisk / KernelSU / APatch / SukiSU / Shamiko / TrickyStore 痕跡、`/proc/self/mountinfo` の overlay / bind マウント検査、`<queries>` 宣言済み Root 管理アプリ検査、SELinux・Verified Boot・OS ビルド・エミュレータ検査 |
| **L8** | ハードウェア鍵構成証明 | 毎回 32B 新鮮チャレンジで使い捨て EC 鍵を生成し、Google ハードウェア構成証明ルート証明書（4 ルート）までの暗号署名検証、失効シリアルスナップショット照合、Tag 709 `applicationId` 一致、`deviceLocked` / `verifiedBootState` 検証（チェーン検証に失敗した記録は `RootOfTrust` 判定に使用しない） |

### D3: HW 信頼起点・暗号・保存データ保護（L9–L12）
| 層 | 名称 | 主な検査・制御内容 |
| :-- | :-- | :-- |
| **L9** | ハードウェア信頼起点 | StrongBox HSM / TEE Keystore 保護レベル確認、端末バインド P-256 秘密鍵の存在・非抽出性確認 |
| **L10** | 保存データ暗号・封印 | 署名証明書結合 HMAC-SHA256 封印（v2・削除時改ざん検知・再封印前ロック）、Drift SQLite 全 DB 暗号化（`SQLite3MultipleCiphers`、既存平文 DB は `VACUUM INTO` → `PRAGMA rekey` → 原子的リネームで無損失移行）、`FileLocalPrefsStore` HMAC v2 封印 |
| **L11** | 耐量子ハイブリッド暗号基盤 | Rust 共通ネイティブコア `libpass_core.so`（ML-KEM-1024 + X25519 + ML-DSA-65 + AES-256-GCM + ChaCha20-Poly1305）読み込み確認、**2層整合性結合 KDF**（後述） |
| **L12** | 端末ロック・認証保護 | `KeyguardManager.isDeviceSecure` による端末ロック設定の確認 |

### D4: プロセス隔離・入出力・画面保護（L13–L16）
| 層 | 名称 | 主な検査・制御内容 |
| :-- | :-- | :-- |
| **L13** | メディア処理プロセス隔離 | **2段ハイブリッド隔離**: 1段目はゼロ権限 `android:isolatedProcess="true"`（`MediaIsolatedWorkerService`）へ `ParcelFileDescriptor` のみで IPC、2段目は HW `MediaCodec` 専用の `:media_worker`（`MediaHwWorkerService`）。起動時に `PackageManager` で `FLAG_ISOLATED_PROCESS` と `:media_worker` 構成を実測 |
| **L14** | ストレージ境界・入出力検証 | `MediaPathPolicy` による正規化パス境界強制（`cacheDir` / `filesDir` 外へのトラバーサル・シンボリックリンク脱出を拒否）、ステージング隔離確認 |
| **L15** | プラグイン資産ルート検証 | `scripts/package_plugin.py` がビルド時に `manifest.json` の SHA-256 ルートピン（`app/lib/features/ai_plugin/plugin_manifest_pin.dart`）を埋め込み、実行時に `manifest.json` 全体と各 ZIP / 説明書のハッシュ・サイズを検証 |
| **L16** | 画面・入力・漏えい保護 | タップジャッキング防御 (`filterTouchesWhenObscured`)、Android 12+ 重ね表示遮断 (`HIDE_OVERLAY_WINDOWS`)、音声再生キャプチャ禁止 (`allowAudioPlaybackCapture="false"`)、Android 14+ `Activity.ScreenCaptureCallback` (`DETECT_SCREEN_CAPTURE`) 実登録と PASS 即時ロック連動、機密クリップボード `EXTRA_IS_SENSITIVE` + 30 秒自動消去タイマー、ユーザー補助サービス監視 |

### D5: 認証・DPoP・通信・API 境界（L17–L20）
| 層 | 名称 | 主な検査・制御内容 |
| :-- | :-- | :-- |
| **L17** | DPoP・端末バインド | RFC 9449 `DPoP` 証明（`typ: dpop+jwt`, `alg: ES256`, `htm`/`htu`/`iat`/`jti`/`ath`）を Android Keystore 鍵で署名し、アクセストークン送信者拘束と端末鍵バインドを実施 |
| **L18** | サーバ証明・Play Integrity | サーバ発行の短命使い捨てチャレンジ (`POST /v1/auth/challenge`) に対する Key Attestation 証明書チェーン送信・サーバ検証、Google Play Integrity Standard API トークン検証（段階的強制） |
| **L19** | 通信暗号・ピン・リプレイ防御 | `network_security_config.xml` による平文 HTTP 遮断・ユーザー CA 拒否、TLS 証明書ピン設定確認、API 境界での `jti` リプレイ防止 |
| **L20** | バックエンド API 防御境界 | Cloudflare Workers + D1 の認証レート制限（Fail-Close）、`session_epoch` による即時セッション失効、HSTS・厳格 CSP・`no-store` ヘッダ |

### D6: 能動制御・改ざん不可監査・総合ゲート（L21–L24）
| 層 | 名称 | 主な検査・制御内容 |
| :-- | :-- | :-- |
| **L21** | ネイティブ強制ゲート・即時遮断 | `SecurityEngine.onCriticalDetected` による Kotlin ネイティブ同期遮断（PASS 即時ロック・`FLAG_SECURE` 強制）、PASS 厳格ゲート (`PassSecurityGate`) の Rust 直接 syscall 強制、フォアグラウンド限定ジッター付き Watchdog |
| **L22** | 改ざん不可監査・機密非出力 | **クロスアンカー監査ログ**（SHA-512 ハッシュ連鎖 + HMAC・PII ゼロ・PASS 刻印ログと相互アンカー）、`CrashRedactor` によるトークン/鍵/メール/パス自動マスキングと 14 日 TTL 自動パージ |
| **L23** | ゼロ知識・バックアップ除外 | `allowBackup="false"`・`backup_rules.xml`・`data_extraction_rules.xml`（クラウドバックアップと端末移行の双方で全ドメイン除外）、Bucket PASS 2026 の完全オフライン・ゼロネットワーク分離 |
| **L24** | 信頼ティア・総合検証ゲート | Tier-A〜D の総合評価、および全 24 層を網羅するネガティブテスト（回避・改ざん・設定劣化再現テスト）による CI 回帰防止 |

---

## 3. 採用した 3 つの拡張アーキテクチャ

1. **2層整合性結合 KDF（更新耐性あり）**:
   - **Tier-1（永続鍵用）**: 通常の署名付きアプリアップデートや OS OTA で変わらない不変事実（`signingPin + deviceLocked + bootState`）のみを HKDF-SHA256 `info` に結合し、ユーザーデータのロックアウトを防ぎながら再署名 APK やブートローダ改変からの鍵復号を遮断します。
   - **Tier-2（一時ランタイム MAC 用）**: 実行時の DEX / `.so` ハッシュ・`verifiedBootHash`・セッションノンスを結合し、メモリ内改変を検知します。
2. **2段ハイブリッド・メディア処理隔離**:
   - 非信頼メディアの解析・プリデコードを、ネットワーク/ストレージ権限を持たない `android:isolatedProcess="true"` プロセスへ `ParcelFileDescriptor` 経由で委譲し、HW `MediaCodec` が必要な処理のみ専用 `:media_worker` に分離します。
3. **クロスアンカー改ざん検知監査ログ（ゼロ PII）**:
   - Secua Z2 の重要イベント（`CRITICAL_LOCKDOWN`、`SCREEN_CAPTURE_DETECTED` 等）を SHA-512 ハッシュ連鎖 + HMAC でローカルに追記保存し、Bucket PASS 2026 の刻印ログと相互アンカーすることで、ログ改ざん・削除をオフライン環境でも事後検証可能にします。

---

## 4. 残存リスクと既知の限界（正直な開示）

- **クライアント側検知の原理的限界**: 端末のカーネル・ブートローダを完全に掌握した攻撃者（カスタムカーネル、Magisk/KernelSU の高度ステルスモジュール等）によるクライアント検知回避を 0% にすることは原理的に不可能です。そのため、クラウド同期に関する最終強制はサーバ側（DPoP + チャレンジ付き Key Attestation + Play Integrity + `session_epoch` 即時失効）に置いています。
- **直接配布 APK（Tier-B）における Play Integrity**: Google Play 外から直接インストールされた APK では Play Integrity API が利用できないため、DPoP + Key Attestation + 署名ピンによる防御が主体となります。
- **実機環境依存の検証事項**: Rust `libpass_core.so` の Android NDK クロスビルド（ARM64/ARMv7/x86_64）、実端末 StrongBox/TEE での Key Attestation チェーン取得、Google Play Integrity 実トークン発行、`isolatedProcess` 上での OEM 別 Binder / `MediaMetadataRetriever` 挙動は、CI リリースビルドおよび物理 Android 実機での結合確認が必要です。
