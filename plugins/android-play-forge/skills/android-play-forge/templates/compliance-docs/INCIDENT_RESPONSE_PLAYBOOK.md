# インシデント対応プレイブック — {{APP_NAME}}

目標: **検知から 15 分以内に封じ込めを開始** し、影響を最小化する。担当: 一次対応 {{ONCALL_PRIMARY}} / 二次 {{ONCALL_SECONDARY}}。

## 0. 判定（最初の 5 分）

| 重大度 | 例 | 初動 |
| :-- | :-- | :-- |
| SEV1 | 署名鍵・JWT 秘密・サービスアカウント鍵の漏えい、大規模な不正課金、個人データ流出 | 全員招集、封じ込めを即実行 |
| SEV2 | 特定ユーザー・端末の乗っ取り、Refresh 再利用の多発、脆弱な版の悪用 | 一次対応者が封じ込め |
| SEV3 | 単発の不正、誤検知の疑い | 記録して監視 |

## 1. 封じ込め（5〜15 分）— すべて Web 画面か管理 API で実行できる

| 状況 | 手段 |
| :-- | :-- |
| 特定端末の不正 | `POST /v1/admin/contain {"action":"kill_device","userId":"…","deviceId":"…"}` |
| 特定ユーザーのセッション乗っ取り | `POST /v1/admin/contain {"action":"revoke_user","userId":"…"}` |
| 脆弱なアプリ版 | `PUT /v1/admin/app-config` で `killedVersionCodes` に追加・`minVersionCode` を引き上げ（強制更新） |
| 特定機能の悪用 | `PUT /v1/admin/app-config` の `disabledRoutes` / `features.<name>.enabled=false` |
| JWT 秘密の漏えい | Cloudflare の Secret `JWT_SECRET_CURRENT` を新しい値に、`JWT_KID_CURRENT` を新しい kid に変更し、`JWT_SECRET_PREVIOUS` を空にする（全アクセストークン即失効、Refresh で再発行） |
| サービスアカウント鍵の漏えい | Google Cloud Console で鍵を無効化 → 新しい鍵を Secret に登録 |
| アップロード鍵の漏えい | Play Console → アプリの完全性 → アップロード鍵のリセットを依頼 |
| 大量の不正リクエスト | Cloudflare の WAF ルール追加・レート制限の強化・Bot Fight Mode |

## 2. 調査・根絶

- 監査ログ（ハッシュ連鎖）を `verifyAuditChain` で改ざんがないか確認してから分析する。
- 影響範囲（ユーザー数・期間・データ種別）を特定し、原因を修正したリリースを準備する。

## 3. 復旧

- 修正版を段階的公開（1% → 100%）し、`minVersionCode` で旧版を締める。
- 遮断した端末・ユーザーは本人確認のうえ解除する。

## 4. 通知（法令・規約）

| 対象 | 期限の目安 | 内容 |
| :-- | :-- | :-- |
| 個人情報保護委員会（日本） | 速報: 概ね 3〜5 日以内、確報: 30 日以内（不正目的は 60 日） | 漏えい等の報告 |
| EU 監督機関（GDPR） | 認識から 72 時間以内 | 個人データ侵害の通知 |
| 本人 | 速やかに | 事実・影響・対応・問い合わせ先 |
| Google Play | 必要に応じて | ポリシー違反の可能性がある場合 |

（法令の期限は改正される。実際の事案では最新の公式情報と専門家に確認する）

## 5. 振り返り（1 週間以内）

- 時系列、根本原因、再発防止策、検知までの時間・封じ込めまでの時間を記録する。
- 年 1 回以上、この手順で訓練し `OPERATIONS_RUNBOOK.md` に記録する。
