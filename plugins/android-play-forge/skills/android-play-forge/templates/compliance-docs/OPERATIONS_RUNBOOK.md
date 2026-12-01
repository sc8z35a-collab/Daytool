# 運用ランブック — {{APP_NAME}}

| 頻度 | 作業 | 手順・場所 | 記録 |
| :-- | :-- | :-- | :-- |
| 毎日 | Android Vitals（クラッシュ率・ANR 率）、API エラー率、RTDN 配信失敗、日次 Cron（`0 3 * * *`）成功確認 | Play Console / Cloudflare / Pub/Sub | 異常時のみ |
| 毎週 | Renovate の PR（通常更新＋`vulnerabilityAlerts` CVE 即時 PR）を CI 合格分から取り込む、OSV 確認 | GitHub | PR |
| 毎月 | Workers Paid / D1 / Observability（`head_sampling_rate: 0.1`、2026-12-01 新料金）コスト確認、アクセス権の棚卸し | 各ダッシュボード | この表に日付 |
| 四半期 | `JWT_KEYS_JSON` アトミックローテーション、サービスアカウント鍵の更新、料金ページ確認、インシデント訓練 | 下記 | 日付・担当 |
| 半年（3/31・9/30） | （日本向け・有償通貨等あり時）資金決済法の基準日未使用残高チェック（1,000 万円超の届出・供託要否／6 か月有効期限の確認） | `SPECIFIED_COMMERCIAL_TRANSACTIONS_JA.md` | 基準日残高・担当 |
| 毎年 | targetSdk・Billing・折りたたみ／Developer Verification 要件更新、プライバシーポリシー・Data safety・特商法表記の見直し、復旧訓練 | 09 の年間計画 | 日付・担当 |

## `JWT_KEYS_JSON` アトミックローテーション（ゼロダウンタイム）

1. 新しい秘密を作る（64 文字以上）。Cloudflare の単一 Secret `JWT_KEYS_JSON` の**先頭に新鍵を追加**して更新・反映する:
   ```json
   [{"kid":"k2","secret":"<新しい64文字以上の秘密>"},{"kid":"k1","secret":"<現在の秘密>"}]
   ```
   （先頭の `k2` で新規発行し、`k2` と `k1` の両方で検証されるため、2 変数の同期ずれによる 401 が起きない）
2. アクセストークンの寿命（15 分）以上経過し、エラー率に異常がないことを確認したら、`JWT_KEYS_JSON` から旧鍵 `k1` を削除して再反映する:
   ```json
   [{"kid":"k2","secret":"<新しい64文字以上の秘密>"}]
   ```

> 注: `ACCOUNT_ID_PEPPER` は削除済みアカウントの課金再紐付けハッシュに使用しているため、通常ローテーションの対象外（変更しない）。

## 年次 targetSdk・Play ポリシー更新

1. 新しい Android の挙動変更・2027 年の折りたたみ Tier 3（4/30・8/31）・Developer Verification 要件を `references/01` の形式でチェックリスト化。
2. `compileSdk` / `targetSdk` を上げたブランチで全テスト・監査・契約テスト・実機確認。
3. 段階的公開で本番へ（Play の期限の 1 か月前まで）。

## バックアップと復旧

- D1 を定期エクスポート（R2 に暗号化保存）。四半期に 1 回、別環境へ復元して確認。
- 目標: RPO {{RPO}} / RTO {{RTO}}。

## 連絡先

- 一次対応: {{ONCALL_PRIMARY}} / 二次: {{ONCALL_SECONDARY}} / 法務・広報: {{LEGAL_CONTACT}}
