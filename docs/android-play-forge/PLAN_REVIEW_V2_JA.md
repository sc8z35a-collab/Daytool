# 実装計画書 V2 の検証レポートと V2.1 修正点（android-play-forge）

- 対象: 「【最終決定版 V2】実装計画書: 商用・エンタープライズ級 Android アプリ化 AI プラグイン（`android-play-forge`）＆ DAYTOOL 配布機能」
- 検証日: **2026-11-29**（Google Maven / Maven Central / Gradle 公式 API / Android SDK リポジトリ XML / Flutter 公式リリース JSON / npm レジストリ / 各公式ドキュメントを直接照会）
- 結果: 大枠は妥当。ただし **そのまま実装すると事故になる事実誤り 6 件・要修正 6 件・設計上の穴 12 件** を確認したため、**V2.1** として修正したうえで実装しました。

---

## 1. 結論（先に要点）

| 判定 | 内容 |
| :--- | :--- |
| ✅ 妥当 | 7 ドメイン別「元要素 100% 保存」戦略、ハードコード Certificate Pinning の廃止、機密画面限定 `FLAG_SECURE`、リスクベース 3 段階 RASP、長期運用（鍵ローテ・強制更新・Feature Flags・年次 targetSdk 更新）、DAYTOOL 側の変更をプラグイン配布機能に限定する方針、AI は認証書を発行できないという注意書き |
| ❌ 誤り | Media3 1.12.0 / Godot 4.8-stable は **未リリース**、Play Asset Delivery の「2 GB/パック」、クローズドテスト要件の対象、ツールチェーン一律適用（Flutter・Unity で破綻）、Billing 9.1.0 の公開日 |
| ⚠ 要修正 | AGP・Kotlin・Flutter は **より新しいパッチ版** が出ている、minSdk 24 の根拠、Unity の minSdk、TypeScript の最新版表記 |
| ➕ 追加 | 署名鍵を AI サンドボックスに置かない、Crypto-Shredding の対象限定、Android 17 の追加挙動変更、実行時のバージョン再検証、権利確認ゲート、Play Console の年齢条件と developer verification |

---

## 2. 事実誤り（一次ソースで確認済み）

| # | V2 の記載 | 確認した事実（2026-11-29） | V2.1 の対応 |
| :-: | :--- | :--- | :--- |
| 1 | **Media3 `1.12.0`**（安定版扱い） | `media3-exoplayer:1.12.0` は **存在しない（404）**。最新は `1.12.0-rc01`（2026-11-25）＝ **プレリリース**。最新安定版は **`1.11.1`（2026-09-11）** | `1.11.1` に固定。V2 自身の「プレリリース混入禁止」原則に反していた |
| 2 | **Godot `4.8-stable`** | 公式ダウンロードの最新安定版は **`4.7.2`（2026-08-18）**。4.8 は **RC 1（2026-11-27）** | `4.7.2` に固定。4.8 は stable 公開後に再検証 |
| 3 | Play Asset Delivery「**アセットパック最大 2 GB/パック**」 | Play Console ヘルプ「最大サイズ」: ベースモジュール **500 MB**（V2 正しい）、**個別アセットパック 1.5 GB**、全モジュール＋install-time 合計 **4 GB**、on-demand＋fast-follow 合計 **30 GB**、アプリ全体 **34 GB**、パック数上限 **100** | 正しい上限値に修正 |
| 4 | 「**組織/個人** 12 名 14 日クローズドテスト」 | ヘルプの要件は **2023-11-13 以降に作成した個人アカウント** 向け（12 名以上が 14 日連続でオプトイン） | 「個人アカウントのみ」に修正 |
| 5 | AGP 9.5 + Gradle 9.9.3 を **全ドメインに一律適用** | Flutter 3.50.1 のツールが認識する上限は **AGP 9.4 / Gradle 9.5.0 / KGP 2.4.20**（Kotlin 完全対応は **AGP 9.3.1** まで）。Unity 6000.3.26f1+ は **同梱 Gradle 9.3.1 / AGP 9.1.1** を使用 | **ドメイン（エンジン）別ツールチェーン表** に変更（DAYTOOL 自体が AGP 9.3.1 + Gradle 9.5.0 なのはこのため） |
| 6 | Play Billing `9.1.0`「**2026-11-13** 公式推奨」 | `billing:9.1.0` の Google Maven 公開日は **2026-06-18** | 日付を修正（v7 が 2026-11-01 で延長期限切れ＝v8 以上必須、という結論は正しい） |

## 3. 要修正（より新しい安定版・根拠の修正）

| # | V2 の記載 | 確認した事実 | V2.1 の対応 |
| :-: | :--- | :--- | :--- |
| 7 | AGP `9.5.0` | 9.5.0（2026-10-28）の後に **9.5.1 / 9.5.2 / 9.5.3（2026-11-25）** のバグ修正版。9.6 は `alpha07`（2026-11-27）まで進行 | ネイティブ構成は **`9.5.3`**（9.6 は引き続き除外） |
| 8 | Kotlin `2.4.20` | **`2.4.21`（2026-10-09）** のパッチあり | ネイティブ構成は `2.4.21`、Flutter 構成は Flutter ツールの既知上限 `2.4.20` |
| 9 | Flutter `3.50.0 (2026-11-09)` | 3.50.0 の公開は **2026-11-11**、最新は **`3.50.1`（2026-11-20）**、Dart 3.14.0 | `3.50.1` |
| 10 | minSdk 24 の根拠「AndroidX / Play Services 下限」 | **Compose UI 1.13.0 が minSdk 24 を要求**。Core 1.19.1・Media3・Credentials・Billing・Integrity は minSdk 23 | 結論（24）は妥当。根拠を修正 |
| 11 | Unity「6000.3+ は minSdk 25」 | 6000.3 は「Android 7.1（API 25）以上」で正しい。ただし新しい 6.x（6000.6 のドキュメント）は API 26 以上 | 「採用するエディタ版の公式要件に従う」 |
| 12 | TypeScript `5.9.3+` | npm の最新は **`7.0.2`**（ネイティブ実装）。DAYTOOL backend は `^5.9.3` で動作実績あり | テンプレートは 5.9 系を維持し、7.x は別途検証後に移行と明記 |

## 4. 正しかった主な項目（確認済み）

- compileSdk 37（Compose 1.13 採用時は 37.1）: Compose UI 1.13.0 の AAR メタデータ `minCompileSdk=37` / `minCompileMinorSdk=1` で確認。なお `platforms;android-37.2` も安定版で公開済み
- Gradle **9.9.3**（2026-11-27、現行版）/ AGP 9.6 は preview / NDK **r30 = 30.0.16248370「2026 LTS」**
- Compose BOM **2026.11.01** / AndroidX Core **1.19.1** / OkHttp **5.5.1**（ECH は 5.5.0 以降で `AndroidDns` か `DnsOverHttps` を設定したとき、かつ Android 17 端末）/ Credentials **1.6.0** / Play Integrity **1.6.0** / Wrangler **4.169.1**
- Android 17（targetSdk 37）で **Certificate Transparency と ECH が既定で有効**、大画面での向き・リサイズ制限は無視され **Android 16 の一時オプトアウトは廃止**、ゲームは `android:appCategory` で除外
- Google Play: **2026-08-31 以降、新規アプリと更新は API 36 必須**（延長は 2026-11-01 まで）/ Billing v7 の延長期限は 2026-11-01
- Claude Code: `claude plugin validate --strict` は実在（CLI 2.1.332 で確認）
- Codex: `.agents/skills/<name>/SKILL.md` と `agents/openai.yaml` の `policy.allow_implicit_invocation`、明示呼び出しは `$android-play-forge`
- Antigravity: ワークスペースは `.agents/skills/`（旧 `.agent/skills` も互換）、グローバルは `~/.gemini/config/skills/`（旧 `~/.gemini/antigravity/skills/`）

## 5. 設計上の穴と V2.1 での改善

| # | 課題 | V2.1 の改善 |
| :-: | :--- | :--- |
| 1 | Phase 5 で「AI がローカル VM で本番署名」を第一優先 → クラウド AI 環境だと **アップロード鍵とパスワードが AI セッションに残る** | **クラウド AI では GitHub Actions（Secrets）署名を第一優先**。ユーザー自身の PC で動く AI（Claude Code CLI 等）のときだけ、ユーザー PC 内の鍵で署名可。パスワードをチャットに書かせない。Play App Signing 前提（アップロード鍵はリセット可能） |
| 2 | High 判定時の「Crypto-Shredding」がユーザーのセーブ・ノートまで消しうる | 破棄対象を **認証トークン・暗号鍵・機密キャッシュに限定**。ユーザー作成データは消さない（V2 の原則 4「正規ユーザーの自由を奪わない」と整合） |
| 3 | 全リクエストを StrongBox 鍵で署名 → StrongBox は全端末にはなく、署名も遅い | 署名鍵は **TEE（StrongBox は利用可能時のみ）**、鍵の数は固定（Android 17 で **アプリ単位の Keystore 上限** が導入） |
| 4 | CT 強制と「任意の動的 SPKI Pinning」の併用 | Android 17 では **custom trust anchors を使う接続で CT 検証が行われない** → 独自 CA / ピンは原則使わない |
| 5 | 監査が `usesCleartextTraffic="false"` を要求 | 属性は **廃止予定**（Android 17 summary）→ Network Security Config 基準で監査 |
| 6 | Android 17 の挙動変更の一部が未記載 | Safer Native DCL（`System.load` 対象は読み取り専用）、バックグラウンド音声は FGS 必須、ローカルネットワーク権限、`static final` の書換え禁止、RemoteViews のメモリ上限（Glance ウィジェット）、`IntentSender` の BAL 強化、SMS OTP の 3 時間遅延、RAM 連動メモリ上限をチェックリスト化 |
| 7 | バージョン表が固定値のみ | 表は「検証日付きスナップショット」と明記し、実行時に **`check_latest_versions.py`** で一次ソースを再照会（pre-release は自動除外） |
| 8 | 「任意の GitHub リポジトリ」を商用化 | Phase 1 に **権利・ライセンス確認ゲート** を追加（他人の作品を無断で商用公開しない） |
| 9 | Phase 4 の Web 登録の前提条件が不足 | **Play Console は 18 歳以上が登録条件**。未成年は保護者のアカウント等が必要。**Android developer verification**（2026-09-30 からブラジル・インドネシア・シンガポール・タイ、2027 年に全世界）と、学生・趣味向け **限定配布アカウント**（最大 20 台・身分証/登録料不要）を案内 |
| 10 | `androidx.core.content.FileProvider` を直接登録 | 他ライブラリと同名 `<provider>` のマニフェスト競合を避けるため **サブクラス `PluginFileProvider`** を登録 |
| 11 | API 24–28 の `Download/DAYTOOL/` 保存に権限処理がない | **`WRITE_EXTERNAL_STORAGE` の実行時許可** を要求（拒否時は「共有」を案内） |
| 12 | `--verify` が ZIP バイト一致のみ | zlib 実装差による CI 誤検知を防ぐため、**バイト一致または内容（ファイル名・中身・属性・時刻）完全一致** で判定し、さらに manifest の SHA-256 と同梱 ZIP の一致を検査 |

## 6. 計画の範囲外だが重要な既存 DAYTOOL の指摘（今回は未変更）

1. **DAYTOOL 本体は `targetSdk = 35`** のため、Google Play では 2026-08-31（延長 2026-11-01）以降 **更新を公開できません**。Android 16 の edge-to-edge 強制などの挙動変更を実機で確認したうえで、別の PR で 36 へ上げることを推奨します（V2 の「DAYTOOL 既存機能へ副作用を出さない」方針に従い、今回は変更していません）。
2. 既存 `MediaStoreExporter` の API 24–28 経路（`Movies/DAYTOOL/` への直接書き込み）は `WRITE_EXTERNAL_STORAGE` の実行時要求がないため、**Android 8.0〜9 では動画保存が失敗する可能性** があります（今回追加したプラグイン保存側は対応済み）。

## 6.5 作業中に入った main のマージ（d4e4cb7）の確認

`feat: upgrade DAYTOOL with MASVS-L2 multi-layer security, dynamic codec FPS, kinetic UX, and Play/direct distribution (#1)`（56 ファイル）を確認しました。

- **競合なし**: DAYTOOL 側のファイルを変更する前に作業ブランチを早送りし、その上に実装しました。
- **計画の小変更**: ハブが「ツールのみ 1 枚＋横画面 2 列」に作り替えられていたため、計画の「4 枚目のカード＋2×2」ではなく **2 枚目のツールカード** として追加しました（遷移・入場アニメは新しい `DaytoolPageRoute` / `StaggeredEntrance` に統一）。
- **注意（未変更）**: 証明書ピン留め `DAYTOOL_TLS_CERT_PINS`（葉証明書のハッシュ照合）が追加されています。V2 計画が地雷と指摘した方式で、Secret を設定すると Cloudflare の証明書更新時に同期が止まる恐れがあります。Secret は空のまま運用することを推奨します。なお Flutter の `dart:io` 通信は Android の CT・ECH・NSC の信頼設定の対象外です（プラグインの 04 リファレンスに追記）。
- `targetSdk = 35` は変わっていません（6 章の 1 のとおり）。

## 7. 出典（一次ソース）

- Google Maven: `https://dl.google.com/dl/android/maven2/<group>/<artifact>/maven-metadata.xml`（AGP / AndroidX / Play ライブラリ、POM の Last-Modified で公開日を確認）
- Maven Central（Google ミラー）: `https://maven-central.storage-download.googleapis.com/maven2/`（Kotlin / OkHttp）
- Gradle: `https://services.gradle.org/versions/current` / `.../versions/all`
- Android SDK リポジトリ: `https://dl.google.com/android/repository/repository2-3.xml`（platforms / build-tools / NDK）
- Flutter: `https://storage.googleapis.com/flutter_infra_release/releases/releases_linux.json`、Flutter 3.50.1 同梱 `flutter_tools/lib/src/android/gradle_utils.dart`
- [Google Play の最大サイズ](https://support.google.com/googleplay/android-developer/answer/9859372) / [Play Asset Delivery](https://developer.android.com/guide/playcore/asset-delivery)
- [新しい個人デベロッパー アカウントのテスト要件](https://support.google.com/googleplay/android-developer/answer/14151465)
- [Android developer verification](https://developer.android.com/developer-verification)
- [Play Billing Library のサポート終了 FAQ](https://developer.android.com/google/play/billing/deprecation-faq)
- [ターゲット API レベルの要件](https://support.google.com/googleplay/android-developer/answer/11926878)
- [Play Console への登録（18 歳以上）](https://support.google.com/googleplay/android-developer/answer/6112435)
- [Android 17 の挙動変更（targetSdk 37）](https://developer.android.com/about/versions/17/behavior-changes-17) / [Android 17 サマリー](https://developer.android.com/about/versions/17/summary)
- [Encrypted Client Hello の導入](https://developer.android.com/privacy-and-security/encrypted-client-hello)
- [Android NDK ダウンロード（r30 LTS）](https://developer.android.com/ndk/downloads)
- [Godot ダウンロード](https://godotengine.org/download/) / [Godot News](https://godotengine.org/news/)
- [Unity 6000.3 Android 要件](https://docs.unity.com/en-us/engine/6000.3/manual/platform-specific/android/introducing/requirements-and-compatibility) / [Unity と Gradle の互換表](https://docs.unity.com/en-us/engine/6000.3/manual/platform-specific/android/introducing/gradle-overview/version-compatibility)
- [Codex Agent Skills](https://learn.chatgpt.com/docs/build-skills) / [Antigravity Agent Skills](https://antigravity.google/docs/skills)
- npm レジストリ: `wrangler` / `typescript` / `@cloudflare/workers-types` / `vitest`

## 8. V2.1 で実装したもの

- `plugins/android-play-forge/`（単一ソース、MIT）: SKILL・9 リファレンス・テンプレート（Cloudflare Worker / Kotlin セキュリティ / ビルド設定 / GitHub Actions / コンプライアンス文書）・検証スクリプト・Claude Code 用サブエージェントとフック・説明書
- `scripts/package_plugin.py`: 4 種の決定的 ZIP ＋ `manifest.json` ＋ `MANUAL_JA.md` を `app/assets/plugins/` へ生成、`--verify` で CI 検証
- DAYTOOL アプリ: ハブの 4 枚目カード「AI アプリ化プラグイン」→ Download 保存・共有・AI 切替・起動プロンプト生成・オフライン説明書（新規外部パッケージなし、SHA-256 改ざんチェック付き）

## 9. 検証結果（2026-11-29、このリポジトリで実行）

| 対象 | 結果 |
| :-- | :-- |
| プラグイン自己検査 `validate_plugin_integrity.py`（＋ `claude plugin validate --strict`、配布カタログ用プロファイル） | エラー 0・警告 0、公式検証も合格 |
| 4 種の ZIP（展開後の各構成を自己検査） | すべて合格。再生成で同一バイト列（再現可能）、改ざん時は `--verify` が検出 |
| Cloudflare Worker テンプレート | TypeScript 型チェック 0 エラー、Vitest 19 件合格、`wrangler deploy --dry-run`・D1 ローカル適用 OK |
| Kotlin テンプレート＋ビルド設定 | Gradle 9.9.3 / AGP 9.5.3 / KGP 2.4.21 / compileSdk 37.2 で `assembleDebug` 成功、警告 0。SBOM（リリース実行時依存 148 件）に OSV の既知脆弱性 0 |
| ワークフロー（テンプレート・DAYTOOL・新規 `plugin_integrity.yml`） | actionlint エラー 0 |
| 監査・証跡・ガードを DAYTOOL に実行 | 監査 FAIL 1（targetSdk 35）/ WARN 6（GPL、証明書ピン留め、強制更新等の未搭載）、秘密情報 0 |
| DAYTOOL `flutter analyze` / `flutter test` | 問題 0 / 56 件合格（新規 17 件を含む） |
| DAYTOOL `flutter build apk --debug` | 成功。同梱 ZIP・manifest・説明書の SHA-256 が一致、`PluginFileProvider`（exported=false）を確認。64 ビット `.so` 27 本はすべて 16 KB 整列 |
| バックエンド既存テスト | 型チェック OK、6 件合格 |

未実施: 実機での保存・共有の動作確認、3 つの AI での実動作スモークテスト（計画書の Manual Verification。ユーザー環境で実施）。

