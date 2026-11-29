# 運用ランブック — {{APP_NAME}}

| 頻度 | 作業 | 手順・場所 | 記録 |
| :-- | :-- | :-- | :-- |
| 毎日 | Android Vitals（クラッシュ率・ANR 率）、API エラー率、不正率 | Play Console / Cloudflare ダッシュボード | 異常時のみ |
| 毎週 | Renovate の PR を CI 合格分から取り込む、OSV の新規脆弱性確認 | GitHub | PR |
| 毎月 | 無料枠の使用率、アクセス権の棚卸し（Play Console・Cloudflare・GCP・GitHub） | 各ダッシュボード | この表に日付 |
| 四半期 | JWT 秘密のローテーション（2 鍵方式）、サービスアカウント鍵の更新、料金ページ確認、インシデント訓練 | 下記 | 日付・担当 |
| 毎年 | targetSdk と Billing Library の更新、プライバシーポリシー・Data safety の見直し、復旧訓練 | 09 の年間計画 | 日付・担当 |

## JWT 秘密のローテーション（ゼロダウンタイム）

1. 新しい秘密を作る（64 文字以上）。Cloudflare の Secret `JWT_SECRET_PREVIOUS` に新しい秘密、`JWT_KID_PREVIOUS` に新しい kid（例 `k2`）を設定してデプロイ（検証だけ可能な状態）。
2. 全リージョンに反映後、CURRENT と PREVIOUS を入れ替える（`JWT_SECRET_CURRENT`=新、`JWT_KID_CURRENT`=`k2`、`JWT_SECRET_PREVIOUS`=旧、`JWT_KID_PREVIOUS`=`k1`）。
3. アクセストークンの寿命（15 分）以上たってから、旧秘密を PREVIOUS から削除する。

## 年次 targetSdk 更新

1. 新しい Android の挙動変更を `references/01` の形式でチェックリスト化。
2. `compileSdk` / `targetSdk` を上げたブランチで全テスト・監査・実機確認。
3. 段階的公開で本番へ（Play の期限の 1 か月前まで）。

## バックアップと復旧

- D1 を定期エクスポート（R2 に暗号化保存）。四半期に 1 回、別環境へ復元して確認。
- 目標: RPO {{RPO}} / RTO {{RTO}}。

## 連絡先

- 一次対応: {{ONCALL_PRIMARY}} / 二次: {{ONCALL_SECONDARY}} / 法務・広報: {{LEGAL_CONTACT}}
