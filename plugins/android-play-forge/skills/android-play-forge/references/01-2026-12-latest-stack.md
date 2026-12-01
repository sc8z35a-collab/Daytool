# 01. 検証済み最新安定版スタック（2026-12 リリース基準）

> **検証日: 2026-11-30。** 下表は一次ソース（Google Maven / Maven Central / Gradle Plugin Portal / services.gradle.org / Android SDK リポジトリ XML / Flutter 公式リリース JSON / npm レジストリ / 各エンジン公式ドキュメント）を直接照会した **スナップショット** です。
> Phase 2A では必ず `python3 <SKILL_DIR>/scripts/check_latest_versions.py` で再照会し、より新しい **安定版** があれば採用、プレリリースは採用しないこと。ネットワークがない環境ではこの表の値を使い、`decisions.md` に「未再検証」と記録する。

## 1. トラック表（ドメイン・エンジン別ツールチェーン）

**全ドメインに同じ AGP/Gradle を当てはめない。** エンジンやフレームワークが検証している範囲を超えると、ビルド不能や実行時不具合の原因になる。

| トラック | 対象ドメイン | JDK | Gradle | AGP | Kotlin (KGP) | 根拠 |
| :-- | :-- | :-- | :-- | :-- | :-- | :-- |
| **N: ネイティブ** | 2（Native Shell）, 3, 4, 5, 6, 7（Kotlin/Java） | 21 | **9.9.3** | **9.5.3** | **2.4.21** | AGP 9.5.0 は 2026-10-28 安定版、9.5.3 は 2026-11-25 の最新パッチ。9.6 は alpha のため除外 |
| **F: Flutter** | 3, 4, 6, 7（Flutter） | 21 | **9.5.0** | **9.3.x**（9.3.1 推奨） | **2.4.20** | Flutter 3.50.1 のツールが認識する上限は AGP 9.4 / Gradle 9.5.0 / KGP 2.4.20、Kotlin 完全対応は AGP 9.3.1。DAYTOOL（Flutter 3.50.x + AGP 9.3.1 + Gradle 9.5.0 + KGP 2.4.20）が実績構成 |
| **U: Unity** | 1 | エディタ同梱 | **エディタ同梱**（6000.3.26f1+: 9.3.1） | **エディタ同梱**（6000.3.26f1+: 9.1.1） | 同梱 | Unity の互換表。Gradle/AGP を手動で上げるとエクスポートが壊れる |
| **G: Godot** | 1 | 17/21 | エクスポートテンプレート同梱 | 同梱 | 同梱 | Godot の Android ビルドテンプレートに従う |
| **R: Unreal** | 1 | エンジン要件 | エンジン同梱 | エンジン同梱 | - | 採用するエンジン版の公式 Android 要件に従う（本スナップショットでは未検証） |
| **RN / KMP** | 7 | 21 | 各フレームワークの推奨 | 同左 | 同左 | React Native / Compose Multiplatform のリリースノートの互換表に従う |

> Flutter アプリでもネイティブ側のライブラリ（OkHttp、Play Integrity、Billing など）は下表の版を使える。ただし AGP の `minAndroidGradlePluginVersion` を確認すること（例: AndroidX Core 1.19.1 は AGP 9.1.0 以上）。
>
> Flutter の `dart:io` 通信は Android の CT・ECH・NSC の信頼設定の対象外（04 の L5 参照）。Android 標準の TLS を使うなら `package:ok_http` / `package:cronet_http` を使う。

## 2. SDK 水準と Google Play の期限（2026〜2027 年）

| 項目 | 値・期限 | メモ |
| :-- | :-- | :-- |
| `compileSdk` | **37**（Compose 1.13 を使うなら **37.1 以上**、最新安定 **37.2**） | Compose UI 1.13.0 の AAR メタデータは `minCompileSdk=37`, `minCompileMinorSdk=1`。AGP 9 の DSL: `compileSdk { version = release(37) { minorApiLevel = 2 } }` |
| `targetSdk` | **37**（Android 17） | 2026-08-31 以降 API 36 必須、**2027 年 8 月** に API 37 必須予定のため先行採用 |
| `minSdk` | **24** | Compose UI 1.13.0 が minSdk 24。Core 1.19.1 / Media3 / Credentials / Billing / Integrity は 23。エンジン要件が高ければそちら（Unity 6000.3 は 25、6000.6 系は 26） |
| Build-Tools | 37.0.0 | AGP が既定で選ぶ版で可 |
| NDK | **r30（30.0.16248370、2026 LTS）** | ネイティブコードがある場合のみ。r31 は beta 1 が 2026-11-30 予定（安定版ではない） |
| Play Billing | **v8 以上必須**（v7 は 2026-11-01 で延長期限切れ） | 本スタックは 9.1.0（v9 は 2028-08-31 まで新規・更新可） |
| 16 KB ページ | Android 15+ 対象アプリは必須 | 64 ビット ABI（arm64-v8a / x86_64）の全 `.so` の ELF LOAD アライメント ≥ 16 KB、APK 内の非圧縮 `.so` は 16 KB 境界。`useLegacyPackaging = false` |
| **Developer Verification** | **2027-01（7 ストア開始）→ 2027-03（全経路）** | 2026-09-30 の 4 か国先行に続き、2027-01 より Google Play・Galaxy Store・Honor・Oppo・Xiaomi・Transsion・Vivo でグローバル展開、2027-03 に全インストール経路へ拡大 |
| **大画面・折りたたみ品質** | **2027-04（全アプリ＋ゲーム折りたたみ SS 3 枚＆一般アプリ Tier 3）→ 2027-08（ゲームも Tier 3 必須）** | `android:appCategory="game"` は Android 17 OS の向き強制のみ除外であり、**2027-04 の折りたたみスクリーンショット 3 枚以上および 2027-08 のゲーム Tier 3（Ready）要件は免除されない** |
| **Local Network Permission** | **2027-06 申告開始 → 2027-08-25 強制（API 37+）** | LAN 通信を行うアプリは `ACCESS_LOCAL_NETWORK` 実行時許可に加え Play Console での申告が必要 |

## 3. ライブラリ（2026-11-30 時点の最新安定版）

| 区分 | 座標 | 版 | 備考 |
| :-- | :-- | :-- | :-- |
| Compose | `androidx.compose:compose-bom` | **2026.11.01** | Compose 1.13.0 |
| Core | `androidx.core:core-ktx` | 1.19.1 | minCompileSdk 37 / AGP 9.1.0+ |
| Activity | `androidx.activity:activity-compose` | 1.13.0 | |
| Lifecycle | `androidx.lifecycle:lifecycle-runtime-ktx` | 2.11.1 | |
| Navigation | `androidx.navigation:navigation-compose` | 2.10.2 | |
| メディア | `androidx.media3:media3-*` | **1.11.1** | **1.12.0 は rc01（2026-11-25）までしか出ていない＝使用禁止** |
| WebView | `androidx.webkit:webkit` | 1.18.0 | `WebViewAssetLoader` |
| 通信 | `com.squareup.okhttp3:okhttp` / `okhttp-dnsoverhttps` | **5.5.1** | ECH は 5.5.0+ で有効。ただし `AndroidDns()` は OS Private DNS が OFF の場合 DNS 自体が平文のため、厳格な ECH 秘匿には `okhttp-dnsoverhttps`（`DnsOverHttps`）を併用 |
| 認証 | `androidx.credentials:credentials` / `credentials-play-services-auth` | 1.6.0 | |
| 認証 | `com.google.android.libraries.identity.googleid:googleid` | 1.2.1 | Sign in with Google |
| 完全性 | `com.google.android.play:integrity` | 1.6.0 | Standard request を使用 |
| 課金 | `com.android.billingclient:billing-ktx` | **9.1.0** | |
| 更新 | `com.google.android.play:app-update-ktx` | 2.1.0 | In-App Updates |
| 大容量 | `com.google.android.play:asset-delivery-ktx` | 2.3.0 | Play Asset Delivery |
| ゲーム | `androidx.games:games-activity` | 4.4.2 | AGDK（Swappy / Oboe / Thermal は AGDK のリリースに従う） |
| 起動最適化 | `androidx.profileinstaller:profileinstaller` | 1.4.1 | |
| 起動最適化 | `androidx.baselineprofile`（Gradle plugin） | 1.5.0 | |
| 計測 | `androidx.benchmark:benchmark-macro-junit4` | 1.5.0 | |
| バックグラウンド | `androidx.work:work-runtime-ktx` | 2.12.0 | |
| ウィジェット | `androidx.glance:glance-appwidget` | 1.2.0 | Android 17 の RemoteViews メモリ上限に注意 |
| 生体認証 | `androidx.biometric:biometric` | 1.1.0 | |
| 設定保存 | `androidx.datastore:datastore-preferences` | 1.3.0 | |
| 非同期 | `org.jetbrains.kotlinx:kotlinx-coroutines-android` | 1.11.0 | |
| JSON | `org.jetbrains.kotlinx:kotlinx-serialization-json` | 1.13.0 | |
| 暗号 DB | `net.zetetic:sqlcipher-android` | 4.20.0 | |
| SBOM | `org.cyclonedx.bom`（Gradle plugin） | 3.6.1 | |

> `androidx.security:security-crypto` は API 全体が非推奨。暗号化は Android Keystore（`templates/android-security-kotlin/StrongBoxCryptoStore.kt`）と SQLCipher で行う。

## 4. Flutter・バックエンド

| 項目 | 版 | 備考 |
| :-- | :-- | :-- |
| Flutter | **3.50.1**（2026-11-20、Dart 3.14.0） | 3.50.0 は 2026-11-11。3.51 は beta |
| Flutter の Android 既定値 | compileSdk 36 / targetSdk 36 / minSdk 24 / NDK 28.2.13676358 | `targetSdk` は 37 へ明示的に上げる |
| Wrangler | 4.169.1 | |
| TypeScript | テンプレートは **5.9 系**（最新は 7.0.2） | 7.x（ネイティブ実装）はツール互換を確認してから移行 |
| `@cloudflare/workers-types` | 5.2026xxxx 系 | |
| Vitest | 5.1.2 | |

## 5. 採用してはいけない「新しすぎる」版（2026-11-30 時点）

| 版 | 状態 |
| :-- | :-- |
| AGP 9.6.0-alpha07 | プレビュー |
| Kotlin 2.5.0-RC2 | RC |
| Media3 1.12.0-rc01 | RC（1.12.0 安定版は未公開） |
| Godot 4.8 RC 1 | RC（最新安定版は 4.7.2） |
| Flutter 3.51.0-0.2.pre | beta |
| NDK r31 | beta 予定 |
| AndroidX Core 1.20.0-alpha01 | alpha |

## 6. Android 17（targetSdk 37）チェックリスト

- [ ] **Certificate Transparency が既定で有効**。custom trust anchors を使う接続では CT 検証が行われないため、独自 CA・ピンは原則使わない。
- [ ] **ECH が既定で有効**（ライブラリとサーバーが対応している場合）。OkHttp 5.5+ で厳格な DNS 秘匿も要るなら `DnsOverHttps` を注入する。
- [ ] **暗黙的 localhost 例外に注意**: Android 17 は未指定時の `localhost`/`127.0.0.1` に平文・CT 免除を許すため、本番ビルドに localhost 通信を残さない。
- [ ] `usesCleartextTraffic` は廃止予定 → Network Security Config で平文禁止を明示。
- [ ] 大画面（sw ≥ 600dp）では `screenOrientation` / `resizeableActivity` / アスペクト比制限が無視される（Android 16 の一時オプトアウトは廃止）。ゲームは `android:appCategory="game"` で OS 強制から除外されるが、**2027-04 の折りたたみ SS 3 枚・2027-08 の Play Tier 3 品質要件は対象**。
- [ ] **オンデバイス NPU（Android 17+）**: LiteRT / NNAPI で NPU を使うアプリは `<uses-feature android:name="android.hardware.npu" android:required="false" />` を宣言する。
- [ ] **Safer Native DCL**: `System.load()` で読み込むネイティブファイルは読み取り専用にする（違反は `UnsatisfiedLinkError`）。動的コード読み込みは極力しない。
- [ ] バックグラウンドで音声を扱うなら Foreground Service が必要。
- [ ] 端末 RAM に応じたアプリのメモリ上限（`ApplicationExitInfo` の `MemoryLimiter:AnonSwap`、`ProfilingManager` の `TRIGGER_TYPE_ANOMALY`）→ 大きな処理はマイクロチャンク化し異常終了を監視。
- [ ] ローカルネットワークへのアクセスは `ACCESS_LOCAL_NETWORK`（NEARBY_DEVICES グループ）の実行時許可が必要（Play 申告は 2027-06 開始・2027-08-25 強制）。
- [ ] `static final` フィールドの書換え（リフレクション・JNI）は不可。古いライブラリやフック系 SDK に注意。
- [ ] `MessageQueue` の内部実装変更 → private フィールドをリフレクションで触るライブラリは要確認。
- [ ] `IntentSender` にも Background Activity Launch 制限 → `MODE_BACKGROUND_ACTIVITY_START_ALLOW_IF_VISIBLE` へ移行。
- [ ] RemoteViews（ウィジェット・カスタム通知）のメモリ上限（`6 * width * height` バイト）超過で例外。
- [ ] 通常の SMS OTP は受信から 3 時間アプリに見えない → SMS OTP に依存しない（本プラグインは Google 認証）。
- [ ] `setContentCaptureEnabled(false)` は無効化されない → 機密画面は `FLAG_SECURE`。
- [ ] **アプリ単位の Keystore 上限（API 37+ で 50,000 鍵）** → 鍵は固定 3 本（`StrongBoxCryptoStore`）とし動的に増殖させない。
- [ ] Android 17 新機能: Advanced Protection Mode、PQC ML-DSA Keystore・APK v3.2 署名（対応状況は Play の案内に従う）。

## 7. 再検証の方法

1. 自動: `python3 <SKILL_DIR>/scripts/check_latest_versions.py --format markdown`（`--fail-on-prerelease` で CI ゲート化）。
2. 手動（スクリプトが使えない場合）:
   - AGP / AndroidX / Play: `https://dl.google.com/dl/android/maven2/<group をスラッシュ区切り>/<artifact>/maven-metadata.xml`
   - Kotlin / OkHttp など: `https://repo1.maven.org/maven2/...`（429 のときは `https://maven-central.storage-download.googleapis.com/maven2/...`）
   - Gradle: `https://services.gradle.org/versions/current`
   - SDK・NDK: `https://dl.google.com/android/repository/repository2-3.xml`（`channel-0` が stable）
   - Flutter: `https://storage.googleapis.com/flutter_infra_release/releases/releases_linux.json`
   - Flutter の AGP/Gradle 上限: Flutter SDK の `packages/flutter_tools/lib/src/android/gradle_utils.dart`（`maxKnownAgpVersion` など）
   - Unity: エディタ版ごとの「Gradle version compatibility」ページ、Godot: `https://godotengine.org/download/`
3. 公開日が必要なら POM の `Last-Modified` ヘッダーを見る（`curl -sI .../<artifact>-<version>.pom`）。

## 8. Maven Central の 429 回避

共有 IP の CI では `repo1.maven.org` が HTTP 429 を返すことがある。`settings.gradle.kts` と `build.gradle.kts` の `repositories` で、`google()` の次に Google 公式ミラー `https://maven-central.storage-download.googleapis.com/maven2` を `mavenCentral()` より前に置く（`templates/android-build-config/settings.gradle.kts` 参照）。
