# android-security-kotlin（android-play-forge テンプレート）

パッケージ名 `com.example.forge.security` は案件の `applicationId` に合わせて置き換える。Flutter / Unity / Godot ではネイティブプラグイン（Flutter: `MethodChannel`、Unity: Android Library、Godot: Android plugin）として組み込む。

| ファイル | 役割 |
| :-- | :-- |
| `RaspSecurityGuard.kt` | 3 段階リスク判定（Low: 記録のみ / Medium: 機密 API だけサーバーで拒否 / High: 改ざん確証時のみ資格情報の破棄）。署名証明書はアップロード鍵とアプリ署名鍵の両方を許可 |
| `StrongBoxCryptoStore.kt` | Keystore の鍵 3 本に固定（端末署名 EC P-256 = TEE、トークン用 AES-GCM、ユーザーデータ用 AES-GCM = StrongBox 優先）、DER → R‖S 変換、`EncryptedTokenStore` |
| `KillSwitchAndCryptoShredder.kt` | `/v1/app-config` の判定の保存とオフライン適用、**資格情報と機密キャッシュだけ** を破棄（ユーザーデータは消さない） |
| `PlayIntegrityStandardClient.kt` | Standard request（事前準備・`requestHash` バインド・プロバイダ失効時の再準備）、Worker と同じ `signInOperation()` |
| `SecureHttpClientFactory.kt` | OkHttp 5.5.1、TLS 1.3/強い 1.2 のみ、`AndroidDns`（API 29+、ECH 用の HTTPS レコード）、DPoP-Proof 付与 |
| `TamperEvidentAuditQueue.kt` | 端末内のハッシュ連鎖イベントキュー（PII マスク、上限付き、アンカーで検証継続） |
| `PlayBillingManagerV9.kt` | Billing 9.1（`enableAutoServiceReconnection`、保留中購入、`obfuscatedAccountId` = SHA-256(userId)、権利付与はサーバー検証後のみ） |
| `ForcedUpdateManager.kt` | Soft（FLEXIBLE）/ Forced（IMMEDIATE）の 2 段階更新、途中離脱の再開 |
| `NativeAssetShellActivity.kt` | Web ゲーム・WASM をローカル完全同梱で動かすセキュアシェル（`WebViewAssetLoader`、オリジン限定ブリッジ、外部遷移禁止、COOP/COEP、`.wasm` の MIME、没入モード） |

## 検証（android-play-forge 2.1.0 の作成時）

`../android-build-config/` と組み合わせ、Gradle 9.9.3 / AGP 9.5.3 / KGP 2.4.21 / compileSdk 37.2 / JDK 21 で `./gradlew :app:assembleDebug` が成功（Kotlin の警告 0）。API は実物のライブラリ（OkHttp 5.5.1 の `okhttp3.android.AndroidDns`、Billing 9.1.0、Integrity 1.6.0、App Update 2.1.0、WebKit 1.18.0）に対してコンパイル確認済み。実機での動作確認は案件ごとに行うこと。
