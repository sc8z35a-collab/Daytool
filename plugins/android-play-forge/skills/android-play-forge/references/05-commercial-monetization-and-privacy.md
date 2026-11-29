# 05. 制限なき商用基盤と国際法規コンプライアンス

## 1. Google Play Billing 9.1.0

- **v8 以上が必須**（v7 は 2026-11-01 で延長期限切れ）。本スタックは 9.1.0（v9 は 2028-08-31 まで新規・更新に使用可）。
- 流れ: `BillingClient` 接続 → `queryProductDetailsAsync` → `launchBillingFlow` → `PurchasesUpdatedListener` → **サーバーで検証**（Android Publisher API: 一回限りの商品は `purchases.products`、定期購入は `purchases.subscriptionsv2`）→ 付与 → **3 日以内に acknowledge**（しないと自動返金）。
- 二重付与防止: `purchaseToken` を一意キーとして D1 に保存し、冪等に処理する。
- リアルタイム通知（RTDN）: Cloud Pub/Sub の push サブスクリプションを Workers のエンドポイントへ向け、解約・返金・保留を反映。
- 不正対策: `obfuscatedAccountId`（ユーザー ID のハッシュ）を購入に付け、サーバー側でユーザーと照合。
- デジタル商品・機能解放は Play Billing 必須（外部決済は Play のポリシーと地域ごとの例外に従う）。物理商品・実世界のサービスは対象外。
- テンプレート: Android `PlayBillingManagerV9.kt`、Workers `src/billing/play_billing.ts`。

## 2. 大容量コンテンツの配信

### Play Asset Delivery（Play Console ヘルプ「最大サイズ」より、2026-11-29 確認）

| 項目 | 上限（圧縮後のダウンロードサイズ） |
| :-- | :-- |
| ベースモジュール | **500 MB** |
| 個別の機能モジュール | 500 MB |
| **個別のアセットパック** | **1.5 GB** |
| 全モジュール＋install-time アセットパックの合計 | **4 GB** |
| on-demand＋fast-follow アセットパックの合計 | **30 GB** |
| アプリ全体 | **34 GB** |
| 1 つの App Bundle のアセットパック数 | 100 |

- install-time はストアの表示サイズに含まれ、fast-follow / on-demand は含まれない。install-time パックはベース APK と同じく、合計サイズの 2 倍程度の空き容量が必要。
- テクスチャ圧縮形式ターゲティング（TCFT）を使うと、上限は形式ごとに適用される。
- 1 GB を超えるアプリは minSdk 21 以上が条件（本スタックは 24 なので満たす）。APK 形式での公開は旧上限（100 MB）なので AAB を使う。

### Cloudflare R2（エグレス無料）

- 頻繁に更新する教材・追加コンテンツ・ユーザーごとのファイルは R2。Workers で **期限付き署名 URL**（または認証付きプロキシ）を発行し、ハッシュ（SHA-256）を一緒に配ってアプリ側で検証。
- 実行コード（`.so`・DEX・スクリプト）をダウンロードして実行しない（Play のポリシーと Android 17 の Safer DCL）。配るのはデータだけ。

## 3. アプリ内アップデート（緊急の強制更新）

- `GET /v1/app-config` の `minVersionCode` / `latestVersionCode` と Play In-App Updates（`app-update-ktx` 2.1.0）を組み合わせる。
- 2 段階: **Soft**（推奨: flexible update、作業を中断しない）→ **Forced**（必須: immediate update、脆弱性・課金不具合など）。テンプレート: `ForcedUpdateManager.kt`。
- 強制更新中でも、オフライン時のローカル閲覧（ユーザーデータの書き出し等）は許可する。

## 4. プライバシーと法令

| 法令・規約 | 主な要件 | 実装 |
| :-- | :-- | :-- |
| GDPR（EU） | 適法根拠、同意、アクセス・削除・ポータビリティ権、DPA、72 時間以内の侵害通知 | 同意画面、データエクスポート API、削除 API、インシデント手順 |
| CCPA/CPRA（カリフォルニア） | 開示・削除・訂正の権利、「販売・共有」のオプトアウト | プライバシーポリシーの開示、オプトアウト設定 |
| 個人情報保護法（日本、改正法） | 利用目的の特定・公表、第三者提供の制限、漏えい時の報告と本人通知、越境移転の情報提供 | ポリシー記載、委託先（Cloudflare / Google）の明記 |
| Google Play「ユーザーデータ」 | **Data safety フォームの正確な申告**、プライバシーポリシー URL、**アカウント削除（アプリ内＋Web）** | `DATA_SAFETY_DRAFT.md`、`PRIVACY_POLICY_TEMPLATE.md`、Workers の削除ページ |
| 子ども向け | 対象年齢に子どもを含むならファミリー ポリシー（広告・データ収集の制限） | ターゲットユーザー設定と SDK の選定 |

- **アカウント削除**: アプリ内の導線に加え、アプリを再インストールしなくても削除を依頼できる **Web ページの URL** を Play Console に登録する（テンプレートの `/account/delete`）。削除の範囲・保持期間（法令で保持が必要なもの）をポリシーに書く。
- ログ・分析は PII をマスクし、保持期間を決める（例: 監査ログ 1 年、アプリログ 30 日）。
- 広告を入れる場合は UMP SDK などで同意を取得し、Data safety に反映する。

## 5. OSS ライセンス（コピーレフト混入の排除）

| 区分 | 例 | クローズドソース商用での扱い |
| :-- | :-- | :-- |
| 寛容型 | MIT, BSD, Apache-2.0, ISC, Zlib | 著作権表示・ライセンス文の同梱で利用可（Apache-2.0 は NOTICE も） |
| 弱いコピーレフト | LGPL, MPL-2.0, EPL | 条件付きで可（LGPL は動的リンク・差し替え可能性、MPL はファイル単位の開示） |
| 強いコピーレフト | **GPL-2.0/3.0, AGPL-3.0** | アプリ全体のソース公開義務が生じる → **クローズド商用とは両立しない** |
| ソース公開型・制限付き | **SSPL**, BSL, Commons Clause, 「非商用」条項 | 商用利用・SaaS 提供が制限される → 原則不可 |
| ライセンスなし | LICENSE ファイルがない | 著作権者の許可がない限り **利用不可** |

- `audit_android_security.py` は依存ファイル（`build.gradle(.kts)`、`pubspec.lock`、`package.json` など）とライセンス文を走査し、コピーレフトを警告する。
- 元プロジェクト自体が GPL の場合: Play での配布自体は可能だが、**完全なソース公開を続ける** 前提になる（DAYTOOL はこの方式）。クローズド化したいなら著作権者の許諾が必要。
- アプリ内に「オープンソースライセンス」画面を用意し、全依存の表示義務を満たす。
