# 09. 3〜10 年止まらない長期運用アーキテクチャと運用ランブック基準

## 1. 鍵とシークレットのローテーション（ゼロダウンタイム）

| 対象 | 方式 | 周期の目安 |
| :-- | :-- | :-- |
| アクセストークン署名鍵（HS256） | **単一 Secret 配列 (`JWT_KEYS_JSON`) によるアトミック回転**: `[{"kid":"k2","secret":"<新64文字以上>"},{"kid":"k1","secret":"<旧>"}]` のように**先頭に新鍵を追加**して 1 回の Secret 更新でデプロイ（先頭要素で新規発行・全要素で検証）。アクセストークンの寿命（15 分）以上経過後に旧要素を削除。複数 Secret の半端な同期ずれが起きない | 90 日、漏えい時は即時 |
| Refresh Token | 使用ごとに交換（ローテーション）、DPoP バインド＋再利用検知でファミリー失効 | 常時 |
| Google の公開鍵（JWKS） | `Cache-Control: max-age` に従って自動更新。`kid` が見つからなければ 1 回だけ再取得 | 自動 |
| サービスアカウント鍵 | 新しい鍵を発行 → Secret 差し替え → 旧鍵を無効化 | 90〜180 日 |
| `RTDN_WEBHOOK_SECRET` / `ADMIN_TOKEN` | 漏えい懸念時は新値に更新（RTDN は Pub/Sub Push URL も同時更新） | 年 1 回または事故時 |
| `ACCOUNT_ID_PEPPER` | 削除ユーザーの再登録時課金紐付けハッシュの鍵。**変更すると過去の匿名化済み課金と再紐付けできなくなる**ため通常は固定し、漏えい時のみ計画移行 | 原則固定 |
| アップロード鍵（Play） | 紛失・漏えい時は Play Console の **アプリの完全性 → アプリ署名 → アップロード鍵のリセットを依頼** | 事故時 |
| アプリ署名鍵（Play 管理） | Google が保管。必要に応じて Play Console の鍵のアップグレード機能を使う | まれ |

- Play App Signing を使うことで、アップロード鍵とアプリ署名鍵を **分離** する。アップロード鍵が漏れても、リセットで復旧できる。

## 2. 後方互換性（API・データ）

- API は `/v1/...` のようにバージョンを付け、**追加は互換、削除・意味の変更は新バージョン** で行う。
- クライアントもサーバーも **未知のフィールドを無視**（tolerant reader）。列挙値の追加に備え、未知の値は安全側の既定にフォールバック。
- 旧版アプリのサポート期限を決め、`minVersionCode` で段階的に締める。
- DB（D1 / SQLite / SQLCipher）は **順方向マイグレーションのみ**。Expand → Migrate → Contract の 3 段階（カラム追加 → データ移行 → 次以降のリリースで旧カラム削除）。マイグレーションは冪等にし、適用前にバックアップ（D1 はエクスポート／Time Travel）。

## 3. リモート制御（強制更新・Feature Flags・Kill Switch）

- `GET /v1/app-config` の例（Worker Isolate 内で 30 秒メモリキャッシュ＋`Cache-Control: public, max-age=30`、D1 は 1 クエリ読み込み）:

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
- Feature Flag は **ユーザー ID のハッシュで決定的に割り当て**（同じ人は同じ結果）。問題が出たら即 OFF（`POST /v1/admin/config` + `ADMIN_TOKEN`）。
- 設定の配信は 30 秒キャッシュ＋端末側の最終取得値を保持し、オフラインでも前回値で動く。

## 4. 段階的リリースと監視

- Play の段階的公開: 1% → 5% → 20% → 50% → 100%。各段階で 24〜72 時間、Android Vitals（クラッシュ率・ANR 率）、課金エラー・RTDN 配信失敗、Play Integrity の不正率、API エラー率を見る。
- しきい値（例: ユーザー当たりクラッシュ率 1.09% 超、ANR 0.47% 超は Play の「悪い挙動」基準）に近づいたら公開停止。
- サーキットブレーカー: API のエラー率・不正率がしきい値を超えたら、自動でその機能を Flag OFF。
- Cloudflare Workers Observability は **2026-12-01** からイベント数ベースの課金体系に移行するため、`wrangler.jsonc` は `head_sampling_rate: 0.1` を既定とし、毎月ログ件数・コストを確認する。

## 5. 依存関係・SDK・2027 Play ポリシー更新

- **Renovate**（`templates/github-workflows/renovate.json`）: 通常更新は `minimumReleaseAge: "14 days"` でサプライチェーン攻撃の初動を回避しつつ、`osvVulnerabilityAlerts: true` ＋ **`vulnerabilityAlerts` の `minimumReleaseAge: "0 days"`** で CVE 修正だけは即時 PR 化する。
- 毎週: Renovate の PR を CI（テスト・監査・契約テスト・16 KB・SBOM・OSV）が通ったものから取り込む。
- **2027 年の Play 主要マイルストーン（既知）**:
  - **2027-01〜03 以降**: Android Developer Verification（確認済みデベロッパー）の世界展開・本人確認期限に対応。
  - **2027-04-30**: 大画面・折りたたみ端末向け品質要件（折りたたみスクリーンショット 3 枚以上、アプリの Tier 3 基準）。
  - **2027-06**: Play Integrity / 関連 SDK の年次要件見直し確認。
  - **2027-08-31**: ゲームの Tier 3 基準、Play Billing Library v8 期限（v9 以降へ移行済みを維持）、年次 `targetSdk` 引き上げ（API 37）。
- **年次の targetSdk 更新**（Google Play は毎年 8 月末前後に要件を引き上げる）:

| 時期 | 作業 |
| :-- | :-- |
| 2〜4 月 | 次の Android の Beta で挙動変更を調査し、チェックリストを更新（01 の形式） |
| 5〜6 月 | 新しい Android の安定版公開後、`compileSdk` / `targetSdk` を上げたブランチで全テスト |
| 7 月 | 段階的公開で本番へ |
| 8 月末 | Play の期限（例: 2026-08-31 に API 36、2027-08-31 に API 37）。延長申請は例外扱い |

- Billing Library は **リリースから約 2 年** で新規・更新に使えなくなる（例: v8 は 2027-08-31）。年次更新に含める。

## 6. 商用ベースラインと無停止スケール

- **商用本番の推奨開始ライン**: Cloudflare **Workers Paid（US$5/月〜）**。Free プランの D1 日次書き込み上限（100,000 回/日）は課金・ログイン集中時に到達し得るため、本番商用は Paid を前提とする。
- D1 の書き込みと肥大化を抑えるため、`wrangler.jsonc` の日次 Cron（`0 3 * * *`、`scheduled()` → `pruneExpired()`）で期限切れ `sessions`・`rate_limits`・保持期間外の `audit_log` を自動削除し、監査ログはシャード別ハッシュ鎖（`chain_key`）で書き込みロック競合を避ける。

| 項目 | 監視 | 超えそうなとき |
| :-- | :-- | :-- |
| Workers のリクエスト数・CPU・Observability | Cloudflare ダッシュボードの分析、予算アラート | Workers Paid 運用＋`head_sampling_rate` 調整 |
| D1 の読み書き・容量・Cron 実行結果 | 同上（Cron Trigger の失敗ログ確認） | クエリ最適化 → 読み取りレプリカ／Postgres Adapter へ移行 |
| R2 の保存量・操作数 | 同上 | ライフサイクル規則で古いファイルを削除 |
| Play Integrity のクォータ | Play Console | 増枠申請、重要操作に限定して呼ぶ |
| Google Cloud の費用（Pub/Sub 等） | 予算アラート | メッセージ保持期限短縮・再試行バックオフ調整 |

- 移行は「二重書き込み → 読み取り切替 → 旧系停止」で無停止に（03 の Adapter）。
- 料金体系・無料枠の上限値は変わることがあるので、四半期ごとに公式料金ページを確認する。

## 7. バックアップと災害復旧

- D1: 定期エクスポート（R2 へ暗号化保存）、Time Travel による時点復旧の手順を確認。
- 復旧目標（例）: RPO 24 時間、RTO 4 時間。年 1 回は復旧訓練を行い記録する。
- 端末側: ユーザーデータのエクスポート機能（JSON / ZIP）を提供し、機種変更や Crypto-Shredding 後でも復元できるようにする。

## 8. 運用の定期作業（ランブック基準）

| 頻度 | 作業 |
| :-- | :-- |
| 毎日 | Android Vitals・エラー率・不正率・RTDN 配信失敗の確認、日次 Cron（`0 3 * * *`）成功と監査ログの異常確認 |
| 毎週 | Renovate の PR（通常＋`vulnerabilityAlerts` CVE 即時 PR）の取り込み、OSV の新規脆弱性確認 |
| 毎月 | Workers Paid / D1 / Observability（`head_sampling_rate`）使用率、アクセス権の棚卸し（Play Console・Cloudflare・GCP・GitHub） |
| 四半期 | `JWT_KEYS_JSON` アトミックローテーション、料金ページの確認、インシデント訓練 |
| 半年（**3/31・9/30**） | （日本向け・有償ゲーム内通貨／ポイント等がある場合）**資金決済法**の未使用残高集計（基準日 1,000 万円超の届出・供託要否、または有効期限 6 か月以内ルールの運用監査） |
| 毎年 | targetSdk・Billing・2027 以降の折りたたみ／Developer Verification 要件更新、プライバシーポリシー・Data safety・特商法表記の見直し、復旧訓練 |

テンプレート: `templates/compliance-docs/OPERATIONS_RUNBOOK.md`・`templates/compliance-docs/SPECIFIED_COMMERCIAL_TRANSACTIONS_JA.md`。
