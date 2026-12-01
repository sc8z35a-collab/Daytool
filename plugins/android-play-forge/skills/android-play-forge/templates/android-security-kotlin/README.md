# android-security-kotlin（android-play-forge テンプレート）

パッケージ名 `com.example.forge.security` は案件の `applicationId` に合わせて置き換える。Flutter / Unity / Godot ではネイティブプラグイン（Flutter: `MethodChannel`、Unity: Android Library、Godot: Android plugin）として組み込む。

| ファイル | 役割 |
| :-- | :-- |
| `RaspSecurityGuard.kt` | 3 段階リスク判定（本番で `allowedSigningCertSha256` が空なら Fail-Closed で HIGH、マルチ署名 APK は全署名者一致を要求） |
| `StrongBoxCryptoStore.kt` | Keystore の鍵 3 本に固定（Android 17 上限 50,000 鍵対策）、境界検証付き DER → R‖S 変換、`fd.sync()` 付き `EncryptedTokenStore`、`hasDeviceSigningKey()` |
| `KillSwitchAndCryptoShredder.kt` | `/v1/app-config` の判定保存・オフライン適用、**資格情報と機密キャッシュだけ** を破棄し `reauth_required` / `onReauthRequired` で再ログインへ遷移 |
| `PlayIntegrityStandardClient.kt` | Standard request（事前準備・`requestHash` バインド・プロバイダ失効時の再準備）、Worker と同じ `signInOperation()` |
| `SecureHttpClientFactory.kt` | OkHttp 5.5.1、`allowedApiHosts` 限定で Bearer＋DPoP 付与・リダイレクト無効化、任意の `DnsOverHttps` 注入（`AndroidDns` の平文 DNS 注意点を明記）、`createDpopProof()` ヘルパー |
| `TamperEvidentAuditQueue.kt` | 端末内のハッシュ連鎖イベントキュー（PII マスク、上限付き、アンカーで検証継続） |
| `PlayBillingManagerV9.kt` | Billing 9.1（明示的 `subscriptionProductIds` / `consumableProductIds`、サーバー発行 `billingAccountId` 使用、INAPP＋SUBS 復元、`onPurchaseError` 通知） |
| `ForcedUpdateManager.kt` | Soft（FLEXIBLE＋`InstallStateUpdatedListener`）/ Forced（IMMEDIATE＋Play キャッシュ遅延時 `onForcedUpdateUnavailable` フォールバック） |
| `NativeAssetShellActivity.kt` | Web ゲーム・WASM 同梱シェル（`APP_HOST` 以外のサブリソースを HTTP 403 遮断、厳格 CSP、API 26 ガード付き Safe Browsing、`.wasm`/`.mjs`/`.glb`/`.ktx2`/`.wgsl` 等の MIME 定義、COOP/COEP） |

## 検証メモ（android-play-forge v2.2.0）

`../android-build-config/` のバージョンカタログ（Gradle 9.9.3 / AGP 9.5.3 / KGP 2.4.21 / compileSdk 37.2 / OkHttp 5.5.1 / Billing 9.1.0 / Integrity 1.6.0 / App Update 2.1.0 / WebKit 1.18.0）に合わせて設計済み。ターゲット案件へ組み込んだ後は必ず `./gradlew :app:assembleDebug` と `./gradlew :app:bundleRelease`、および実機での動作確認を実施すること。
