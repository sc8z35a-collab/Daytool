# 09. 3〜10 年止まらない長期運用アーキテクチャと運用ランブック基準

## 1. 鍵とシークレットのローテーション（ゼロダウンタイム）

| 対象 | 方式 | 周期の目安 |
| :-- | :-- | :-- |
| アクセストークン署名鍵（HS256） | **Dual-Key**: `JWT_SECRET_CURRENT`（発行・検証）と `JWT_SECRET_PREVIOUS`（検証のみ）を `kid` で識別。① 新しい鍵を PREVIOUS に入れて検証可能にする → ② CURRENT と入れ替える → ③ アクセストークンの寿命（15 分）経過後に旧鍵を外す | 90 日、漏えい時は即時 |
| Refresh Token | 使用ごとに交換（ローテーション）、再利用検知でファミリー失効 | 常時 |
| Google の公開鍵（JWKS） | `Cache-Control: max-age` に従って自動更新。`kid` が見つからなければ 1 回だけ再取得 | 自動 |
| サービスアカウント鍵 | 新しい鍵を発行 → Secret 差し替え → 旧鍵を無効化 | 90〜180 日 |
| アップロード鍵（Play） | 紛失・漏えい時は Play Console の **アプリの完全性 → アプリ署名 → アップロード鍵のリセットを依頼** | 事故時 |
| アプリ署名鍵（Play 管理） | Google が保管。必要に応じて Play Console の鍵のアップグレード機能を使う | まれ |

- Play App Signing を使うことで、アップロード鍵とアプリ署名鍵を **分離** する。アップロード鍵が漏れても、リセットで復旧できる。

## 2. 後方互換性（API・データ）

- API は `/v1/...` のようにバージョンを付け、**追加は互換、削除・意味の変更は新バージョン** で行う。
- クライアントもサーバーも **未知のフィールドを無視**（tolerant reader）。列挙値の追加に備え、未知の値は安全側の既定にフォールバック。
- 旧版アプリのサポート期限を決め、`minVersionCode` で段階的に締める。
- DB（D1 / SQLite / SQLCipher）は **順方向マイグレーションのみ**。Expand → Migrate → Contract の 3 段階（カラム追加 → データ移行 → 次以降のリリースで旧カラム削除）。マイグレーションは冪等にし、適用前にバックアップ（D1 はエクスポート／Time Travel）。

## 3. リモート制御（強制更新・Feature Flags・Kill Switch）

- `GET /v1/app-config` の例:

```json
{
  "schema": 1,
  "minVersionCode": 120,
  "latestVersionCode": 135,
  "updatePolicy": "soft",
  "features": { "newEditor": { "enabled": true, "rollout": 0.2 } },
  "kill": { "versions": [118], "message": "重要な修正があります。更新してください。" },
  "issuedAt": 1764400000
}
```

- 2 段階更新: `soft`（flexible update を案内）→ `forced`（immediate update。セキュリティ・課金不具合のとき）。
- Feature Flag は **ユーザー ID のハッシュで決定的に割り当て**（同じ人は同じ結果）。問題が出たら即 OFF。
- 設定の配信はキャッシュ（KV / CDN）＋端末側の最終取得値を保持し、オフラインでも前回値で動く。

## 4. 段階的リリースと監視

- Play の段階的公開: 1% → 5% → 20% → 50% → 100%。各段階で 24〜72 時間、Android Vitals（クラッシュ率・ANR 率）、課金エラー、Play Integrity の不正率、API エラー率を見る。
- しきい値（例: ユーザー当たりクラッシュ率 1.09% 超、ANR 0.47% 超は Play の「悪い挙動」基準）に近づいたら公開停止。
- サーキットブレーカー: API のエラー率・不正率がしきい値を超えたら、自動でその機能を Flag OFF。

## 5. 依存関係と SDK の更新

- **Renovate**（`templates/github-workflows/renovate.json`）: AndroidX・Compose・Kotlin などをグループ化、`minimumReleaseAge` で公開直後の版を避け、プレリリースは無視、メジャー更新は手動承認。
- 毎週: Renovate の PR を CI（テスト・監査・16 KB・SBOM・OSV）が通ったものから取り込む。
- **年次の targetSdk 更新**（Google Play は毎年 8 月末前後に要件を引き上げる）:

| 時期 | 作業 |
| :-- | :-- |
| 2〜4 月 | 次の Android の Beta で挙動変更を調査し、チェックリストを更新（01 の形式） |
| 5〜6 月 | 新しい Android の安定版公開後、`compileSdk` / `targetSdk` を上げたブランチで全テスト |
| 7 月 | 段階的公開で本番へ |
| 8 月末 | Play の期限（例: 2026-08-31 に API 36）。延長申請は例外扱い |

- Billing Library は **リリースから約 2 年** で新規・更新に使えなくなる（例: v8 は 2027-08-31）。年次更新に含める。

## 6. 無料枠の監視と無停止スケール

| 項目 | 監視 | 超えそうなとき |
| :-- | :-- | :-- |
| Workers のリクエスト数・CPU | Cloudflare ダッシュボードの分析、通知 | Workers Paid に切替（コード変更なし） |
| D1 の読み書き・容量 | 同上 | クエリ最適化 → Paid → Postgres Adapter へ移行 |
| KV の書き込み | 同上 | 書き込みを D1 へ、または Paid |
| R2 の保存量・操作数 | 同上 | ライフサイクル規則で古いファイルを削除、Paid |
| Play Integrity のクォータ | Play Console | 増枠申請、重要操作に限定して呼ぶ |
| Google Cloud の費用 | 予算アラート | Cloud Run の最大インスタンス制限 |

- 移行は「二重書き込み → 読み取り切替 → 旧系停止」で無停止に（03 の Adapter）。
- 無料枠の上限値は変わることがあるので、四半期ごとに料金ページを確認する。

## 7. バックアップと災害復旧

- D1: 定期エクスポート（R2 へ暗号化保存）、Time Travel による時点復旧の手順を確認。
- 復旧目標（例）: RPO 24 時間、RTO 4 時間。年 1 回は復旧訓練を行い記録する。
- 端末側: ユーザーデータのエクスポート機能（JSON / ZIP）を提供し、機種変更や Crypto-Shredding 後でも復元できるようにする。

## 8. 運用の定期作業（ランブック基準）

| 頻度 | 作業 |
| :-- | :-- |
| 毎日 | Android Vitals・エラー率・不正率の確認、監査ログの異常 |
| 毎週 | 依存更新 PR の取り込み、OSV の新規脆弱性確認 |
| 毎月 | 無料枠の使用率、アクセス権の棚卸し（Play Console・Cloudflare・GCP・GitHub） |
| 四半期 | 鍵ローテーション、料金ページの確認、インシデント訓練 |
| 毎年 | targetSdk・Billing の更新、プライバシーポリシーと Data safety の見直し、復旧訓練 |

テンプレート: `templates/compliance-docs/OPERATIONS_RUNBOOK.md`。
