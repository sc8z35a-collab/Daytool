# セキュリティ適合マトリクス — {{APP_NAME}}（{{APPLICATION_ID}}）

- 版: {{VERSION_NAME}}（versionCode {{VERSION_CODE}}） / 作成日: {{DATE}}
- 自動生成部分: `generate_compliance_evidence.py`。人が確認した項目は「確認者・日付」を必ず書く。
- 注意: このマトリクスは第三者認証そのものではない。審査機関・監査人へ提出する証跡の整理表である。

| ID | 統制 | MASVS v2.1 | MASTG テスト | ISO/IEC 27001:2022 | SOC 2 TSC | 実装箇所（file:line） | 自動検証 | 結果 | 確認者・日付 |
| :-- | :-- | :-- | :-- | :-- | :-- | :-- | :-- | :-- | :-- |
| C-01 | 機密データの暗号化保存（Keystore + AES-GCM / SQLCipher） | STORAGE-1/2 | MASTG-TEST-0001 等 | A.8.24 | CC6.1 | | audit: storage.* | | |
| C-02 | バックアップ・端末移行からの秘密除外 | STORAGE-2 | | A.8.12 | C1.1 | | audit: storage.backup | | |
| C-03 | 標準暗号のみ・鍵は取り出し不可 | CRYPTO-1/2 | | A.8.24 | CC6.1 | | audit: crypto.* | | |
| C-04 | Google ID Token の署名・aud・nonce 検証 | AUTH-1 | | A.8.5 | CC6.1 | Worker `auth/google_jwks.ts` | Worker テスト | | |
| C-05 | 短寿命トークン・Refresh ローテーション・再利用検知 | AUTH-2 | | A.5.17 | CC6.2 | Worker `auth/refresh.ts` | Worker テスト | | |
| C-06 | 端末鍵によるリクエスト署名（DPoP 相当） | AUTH-2 / RESILIENCE | | A.8.5 | CC6.6 | Worker `auth/dpop.ts`、`SecureHttpClientFactory.kt` | Worker テスト | | |
| C-07 | TLS 1.3・平文禁止・ユーザー CA 拒否・CT/ECH | NETWORK-1/2 | | A.8.20 / A.8.21 | CC6.7 | `network_security_config.xml` | audit: network.* | | |
| C-08 | エクスポートされたコンポーネントの最小化 | PLATFORM-1 | | A.8.9 | CC6.1 | `AndroidManifest.xml` | audit: platform.exported | | |
| C-09 | WebView の制限（ローカル資産のみ・オリジン限定ブリッジ） | PLATFORM-2 | | A.8.26 | CC6.6 | `NativeAssetShellActivity.kt` | 手動 | | |
| C-10 | 機密画面の FLAG_SECURE | PLATFORM-3 | | A.8.12 | C1.1 | | 手動 | | |
| C-11 | 最新 SDK 水準（targetSdk 37）と依存の脆弱性管理 | CODE-1/3 | | A.8.8 | CC7.1 | `build.gradle.kts`、CI（OSV） | audit: code.* | | |
| C-12 | 強制更新・Kill Switch | CODE-2 | | A.8.8 | CC7.4 | Worker `security/kill_switch.ts` | Worker テスト | | |
| C-13 | 入力検証・スキーマ | CODE-4 | | A.8.28 | CC8.1 | Worker `env.ts` 等 | | | |
| C-14 | 改ざん検知（署名・RASP・Play Integrity） | RESILIENCE-1/2/3/4 | | A.8.7 | CC6.8 | `RaspSecurityGuard.kt`、Worker `security/integrity.ts` | Worker テスト | | |
| C-15 | R8 による難読化・縮小 | RESILIENCE-3 | | A.8.28 | | `build.gradle.kts` | audit: resilience.r8 | | |
| C-16 | 改ざん検知可能な監査ログ（ハッシュ連鎖・PII マスク） | — | | A.8.15 | CC7.2 | Worker `security/audit_log.ts` | Worker テスト | | |
| C-17 | データ最小化・同意・削除・エクスポート | PRIVACY-1/2/3/4 | | A.5.34 | P 系 | Worker `routes/account.ts` | Worker テスト | | |
| C-18 | インシデント対応手順と訓練 | — | | A.5.24〜A.5.28 | CC7.3〜CC7.5 | `INCIDENT_RESPONSE_PLAYBOOK.md` | 手動（訓練記録） | | |
| C-19 | 変更管理（PR・CI ゲート・段階公開） | — | | A.8.32 | CC8.1 | CI ワークフロー | CI 履歴 | | |
| C-20 | バックアップと復旧訓練 | — | | A.8.13 / A.5.30 | A1.2 / A1.3 | `OPERATIONS_RUNBOOK.md` | 手動（訓練記録） | | |

## 組織側で整備が必要なもの（技術的統制の外）

- 情報セキュリティ方針、リスクアセスメント、資産台帳、アクセス権の定期レビュー記録
- 委託先管理（Cloudflare / Google / 決済・分析 SDK）の契約・評価記録
- 従業員教育、入退社手続き、物理的セキュリティ
