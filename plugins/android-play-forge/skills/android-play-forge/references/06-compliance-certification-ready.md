# 06. 主要セキュリティ認証・審査に提出できる水準の証跡設計

> **重要**: AI や本プラグインが第三者認証（App Defense Alliance 認定ラボの評価、ISO/IEC 27001 認証、SOC 2 報告書）を **発行することはできない**。ここで作るのは、審査機関・監査人に提出できる **技術的統制の実装・自動検証レポート・適合証跡マトリクス・申請書類の下書き** であり、合格を保証するものではない。組織的・物理的な統制（人事、教育、入退室、契約、経営レビュー）は利用者側の整備が必要。

## 1. OWASP MASVS v2.1 と MASTG

| MASVS カテゴリ | 要求（要約） | 本プラグインの統制 | 証跡 |
| :-- | :-- | :-- | :-- |
| MASVS-STORAGE | 機密データを安全に保存し、漏らさない | Keystore＋AES-GCM、SQLCipher、`allowBackup=false`/抽出ルール、ログに PII を出さない | 監査 `storage.*`、コード参照 |
| MASVS-CRYPTO | 標準の強い暗号、鍵の適切な管理 | AES-256-GCM、ES256、HS256（サーバー）、自前暗号なし、鍵は取り出し不可 | `crypto.*` |
| MASVS-AUTH | 安全な認証・認可・セッション | Google ID Token の JWKS 検証、短寿命 JWT、Refresh ローテ＋再利用検知、機密操作の再認証 | Worker テスト、`auth.*` |
| MASVS-NETWORK | 通信の機密性・完全性 | TLS 1.3、CT・ECH、平文禁止、ユーザー CA 拒否、リクエスト署名 | `network.*`、NSC |
| MASVS-PLATFORM | プラットフォーム機能の安全な利用 | `exported` 最小化、FileProvider の最小パス、WebView の制限（オリジン限定ブリッジ、外部遷移禁止）、`FLAG_SECURE` の適用範囲 | `platform.*` |
| MASVS-CODE | 最新プラットフォーム・依存の健全性・入力検証 | targetSdk 37、依存の脆弱性検査（OSV）、Renovate、強制更新、入力スキーマ検証 | `code.*`、SBOM |
| MASVS-RESILIENCE | 改ざん・解析への耐性 | R8、署名検証、RASP 3 段階、Play Integrity、デバッガ検知 | `resilience.*` |
| MASVS-PRIVACY | プライバシーの尊重 | データ最小化、同意、削除・エクスポート、Data safety の正確な申告 | `privacy.*`、ポリシー文書 |

- 検証レベルの目安: **L1**（全アプリ）＋ **L2**（機密データ・決済を扱う場合）＋ **R**（改ざん耐性が収益に直結するゲーム・有料コンテンツ）。
- MASTG のテストケース ID を `SECURITY_COMPLIANCE_MATRIX.md` の各行に付け、どのテストで確認したかを残す。

## 2. Google Play の独立したセキュリティ審査（App Defense Alliance / MASA）

- App Defense Alliance の Mobile Application Security Assessment（MASA、MASVS ベース）を認定ラボで受けると、Play のデータセーフティ欄に「独立したセキュリティ審査」の表示ができる。
- 準備物: 監査レポート（`audit_android_security.py`）、適合マトリクス（`generate_compliance_evidence.py`）、ビルド成果物、テスト用アカウント、データフロー図。
- 評価の段階（自己評価・ラボ評価など）や費用はラボと ADA の最新案内に従う。

## 3. ISO/IEC 27001:2022（附属書 A の技術的管理策）との対応

| 管理策 | 内容 | 本プラグインの根拠 |
| :-- | :-- | :-- |
| A.5.15 / A.8.2 / A.8.3 | アクセス制御・特権・情報へのアクセス制限 | JWT のスコープ、管理 API の分離、最小権限のサービスアカウント |
| A.5.17 / A.8.5 | 認証情報・セキュアな認証 | Google 認証、短寿命トークン、ローテーション、DPoP |
| A.5.23 | クラウドサービスの利用 | Cloudflare / Google Cloud の責任分界と設定手順（07） |
| A.5.24〜A.5.28 | インシデント管理・証拠の収集 | `INCIDENT_RESPONSE_PLAYBOOK.md`、ハッシュ連鎖監査ログ |
| A.8.8 | 技術的脆弱性の管理 | OSV-Scanner、Renovate、強制更新 |
| A.8.9 | 構成管理 | Version Catalog、IaC 的な `wrangler.jsonc`、CI |
| A.8.12 | データ漏えい防止 | PII マスク、`FLAG_SECURE`、バックアップ除外 |
| A.8.15 / A.8.16 | ログ取得・監視 | 監査ログ、Kill Switch・サーキットブレーカーのしきい値監視 |
| A.8.24 | 暗号の利用 | Keystore、AES-GCM、TLS 1.3、鍵ローテーション手順 |
| A.8.25 / A.8.28 / A.8.29 | セキュア開発・セキュアコーディング・テスト | 本プラグインの Phase 3 ゲート、フック、CI |
| A.8.32 | 変更管理 | PR レビュー、段階ロールアウト（09） |

## 4. SOC 2 Type II（Trust Services Criteria）との対応

| 規準 | 内容 | 根拠 |
| :-- | :-- | :-- |
| CC6.1 / CC6.2 / CC6.3 | 論理アクセス・認証・権限 | 認証フロー、管理 API、最小権限 |
| CC6.6 / CC6.7 | 境界防御・伝送の保護 | WAF、レート制限、TLS・CT・ECH |
| CC6.8 | 不正ソフトウェアの防止 | Play Integrity、RASP、署名検証 |
| CC7.1 / CC7.2 | 構成・脆弱性・異常の検知 | OSV、監査ログ、しきい値監視 |
| CC7.3〜CC7.5 | インシデントの評価・対応・復旧 | インシデント対応プレイブック、Kill Switch |
| CC8.1 | 変更管理 | CI ゲート、PR、段階ロールアウト |
| A1.2 / A1.3 | 可用性・バックアップ・復旧テスト | D1 のバックアップ/エクスポート、DR 手順（09） |
| C1.1 / P 系 | 機密性・プライバシー | 暗号化、削除・エクスポート、ポリシー |

- Type II は **一定期間（通常 3〜12 か月）統制が運用されていた証跡** が必要。監査ログ・CI 実行履歴・インシデント訓練記録を継続して保存する。

## 5. Google Play 審査で必要な書類

| 書類 | テンプレート | 確認ポイント |
| :-- | :-- | :-- |
| プライバシーポリシー（公開 URL） | `PRIVACY_POLICY_TEMPLATE.md` | 収集データ・目的・共有先・保持期間・削除方法・連絡先 |
| Data safety フォーム | `DATA_SAFETY_DRAFT.md` | SDK を含めた実際のデータ収集と一致しているか |
| アカウント削除 URL | Workers `/account/delete`、`ACCOUNT_DELETION_POLICY.md` | アプリを入れ直さずに削除を依頼できるか |
| 利用規約 | `TERMS_OF_SERVICE_TEMPLATE.md` | 課金・返金・禁止事項・準拠法 |
| アプリのアクセス権 | SETUP_GUIDE 内 | ログイン必須なら審査用の手順・アカウント |
| コンテンツのレーティング（IARC）、ターゲットユーザー、広告の有無 | SETUP_GUIDE 内 | 実態どおりに回答 |

## 6. 自動生成のしかた

```bash
python3 <SKILL_DIR>/scripts/audit_android_security.py --project <TARGET> --json <TARGET>/.android-play-forge/reports/security_audit.json --output <TARGET>/.android-play-forge/reports/security_audit.md
python3 <SKILL_DIR>/scripts/generate_compliance_evidence.py --project <TARGET> --output <TARGET>/.android-play-forge/reports/compliance_evidence.md
```

生成物は「自動で確認できた統制」と「人が確認・整備すべき統制」を分けて出力する。後者を空欄のまま提出しない。
