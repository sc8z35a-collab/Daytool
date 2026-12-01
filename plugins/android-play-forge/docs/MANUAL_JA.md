# android-play-forge 完全説明書（バージョン 2.2.0）

android-play-forge は、AI エージェント（Claude Code / OpenAI Codex / Google Antigravity）に渡して使う **「Android アプリ化プラグイン」** です。あなたのプロジェクトや GitHub リポジトリを、元の機能を一切落とさずに Google Play で配信できる商用品質の Android アプリへ変換し、Web 画面での登録手順を案内して、署名済みの完成品（AAB / APK）まで届けます。

- 対応する AI: Claude Code、OpenAI Codex、Google Antigravity
- 検証日: 2026-11-30（使うたびに AI が最新の安定版を確認し直します）
- ライセンス: MIT（作ったアプリはあなたのものです）

---

## 1. できること

| やること | 内容 |
| :-- | :-- |
| 元要素 100% の変換 | 画面・機能・計算式・画像や音などの素材・設定を一覧表（棚卸し表）にして、全部そろうまで確認します |
| 7 種類のプロジェクトに対応 | 3D/2D ゲーム、Web ゲーム・シミュレータ、学習・教材、日常ツール、AI・Python、業務 Web アプリ、既存のスマホアプリ |
| 最新の開発環境 | Android 17（API 37、NPU 要件対応）、AGP 9.5.3、Gradle 9.9.3、Kotlin 2.4.21 など。Flutter・Unity・Godot はそれぞれが対応している版に合わせます |
| Google アカウントでログイン | Android の Credential Manager と Cloudflare Workers で安全にログイン（DPoP バインド＋Play Integrity Fail-Closed 検証） |
| 6 層のセキュリティ | 通信・端末・データ・サーバー・CI・運用まで多層で守ります（下の 8 章） |
| 商用の仕組み | Google Play Billing v9＋サーバー側 `productsv2`/`subscriptionsv2`＋RTDN Webhook、大容量データ配信、強制アップデート、アカウント削除ページ（削除後の課金復元対応）、日本法（特商法・資金決済法）テンプレート |
| 長く運営できる設計 | `JWT_KEYS_JSON` 単一 Secret による無停止鍵回転、日次 Cron クリーンアップ、年 1 回の targetSdk・2027 折りたたみ要件更新、Renovate（CVE は 0 日即時 PR） |
| コマンド不要の登録手順 | Google Cloud・Cloudflare・Google Play Console・GitHub の操作を、鶏と卵を避けた正しい手順書として案内します |
| 完成品の受け渡し | Google Play 提出用の AAB、スマホで試せる APK、チェックサム、監査＋契約テストレポート |

---

## 2. はじめる前に知っておくこと

1. **Google Play Console の登録は 18 歳以上が条件です。** 18 歳未満の人がアプリを公開するときは、保護者など大人のアカウントで登録してもらいましょう。登録料（US$25、1 回だけ）と本人確認があります。
2. **個人アカウントのテスト要件**: 2023 年 11 月 13 日以降に作った個人のデベロッパーアカウントは、本番公開の前に「12 人以上のテスターが 14 日間連続で参加するクローズドテスト」が必要です。早めにテスターを集めましょう（組織アカウントは対象外）。
3. **Android developer verification と 2027 年の Play 要件**: 2026 年 9 月 30 日から一部の国（ブラジル・インドネシア・シンガポール・タイ）で認定 Android 端末への導入に「確認済みデベロッパー」要件が始まり、2027 年（2027-01/03 以降順次）に全世界へ広がる予定です。学生・趣味の開発者向けに最大 20 台まで共有できる「限定配布アカウント」もあります。また、2027-04-30（アプリ）／2027-08-31（ゲーム）には折りたたみ・大画面端末の品質要件（Tier 3・折りたたみスクリーンショット 3 枚以上）も順次適用されます。
4. **他の人の作品は勝手に商用化しない**: GitHub のリポジトリでも、ライセンスが許していない限り変換・公開はできません。プラグインは最初に権利とライセンスを確認します。
5. **お金（商用ベースライン）**: 検証は Cloudflare の無料枠から始められますが、**商用本番運用は Cloudflare Workers Paid（US$5/月〜）を推奨基準** とします（D1 日次書き込み上限・Cron・2026-12-01 新課金の Observability 余裕のため）。利用量に応じた料金は各サービスの公式料金ページで確認してください。
6. **秘密の情報はチャットに書かない**: パスワードや鍵は、GitHub・Cloudflare・Google Cloud の画面にあなたが直接入力します。AI に教える必要はありません。初回署名鍵の CI 生成は **Private リポジトリ限定** で、GPG AES-256 暗号化して受け渡します。

---

## 3. 使い方（3 ステップ）

### ステップ 1: プラグインを手に入れる

DAYTOOL アプリの「AI アプリ化プラグイン」画面で、使う AI に合わせたパッケージを選び、**保存**（`Download/DAYTOOL/` に保存）または **共有**（Google ドライブ・PC・チャットへ送信）します。

| パッケージ | 使う場面 |
| :-- | :-- |
| 統合版（Universal） | どの AI でも使える。迷ったらこれ |
| Google Antigravity 版 | Antigravity 専用（`.agents/skills/` ＋ `GEMINI.md` ＋ `agents/` ＋ `hooks/` 同梱） |
| Claude Code 版 | Claude Code のプラグイン構成（`Write`/`Edit`/`MultiEdit`/`Bash` フック同梱、厳格検証に合格する形） |
| OpenAI Codex 版 | Codex 専用（`.agents/skills/` ＋ `agents/openai.yaml`） |

### ステップ 2: AI に渡して頼む

- **すぐ試す（ZIP 添付・設定なし）**: AI のチャットに ZIP ファイルを添付し、DAYTOOL の画面で作った「起動プロンプト」を貼り付けて送ります。
  - **注意**: ZIP 添付モードではスキル自動検出や編集時ガードフック（`hooks/hooks.json`）は自動起動しません。代わりに AI が ZIP 内の `START_HERE_JA.md`・`SKILL.md` を読んで進み、Phase 3 で `guard_security_edit.py --scan`・`audit_android_security.py --strict`・`verify_forge_contracts.py` を一括実行します。常時ガードを効かせたい場合は下の 4 章の恒久インストールを使ってください。
- **ずっと使う（恒久インストール）**: 4 章の手順で AI にインストールすると、「このプロジェクトをアプリ化して」と話しかけるだけで動きます。

### ステップ 3: 登録して完成品を受け取る

AI が作った `SETUP_GUIDE_JA.md`（Web 画面の手順書）に沿って登録し、`USER_COMPLETION_FORM_JA.md` に **秘密ではない値だけ** を書いて AI に返します。AI が最終ビルドと検証をして、完成品を渡します。

---

## 4. AI ごとのインストール方法

### Claude Code

1. ZIP（Claude Code 版か統合版）を展開します。
2. ターミナルで次を実行します（どちらか）。
   - ずっと使う: `claude plugin marketplace add <展開したフォルダ>` → `claude plugin install android-play-forge@android-play-forge`
   - 今回だけ: `claude --plugin-dir <展開したフォルダ>`
3. 変換したいプロジェクトのフォルダで Claude Code を開き、「このプロジェクトをアプリ化して」と頼みます。明示的に呼ぶときは `/android-play-forge`。
4. ファイル編集（`Write`/`Edit`/`MultiEdit`）とシェル実行（`Bash`）のたびに、安全チェック（秘密情報の直書き・リポジトリ内への keystore 生成・平文通信・デバッグ署名などのブロック）が自動で動きます（Python 3 が必要）。

### OpenAI Codex

1. ZIP（Codex 版か統合版）を展開します。
2. `.agents/skills/android-play-forge` フォルダを、次のどちらかにコピーします。
   - 全プロジェクトで使う: `~/.agents/skills/`
   - 1 つのプロジェクトだけ: `<プロジェクト>/.agents/skills/`
3. Codex を開いて「このプロジェクトをアプリ化して」と頼みます。明示的に呼ぶときは `$android-play-forge`（`/skills` で一覧も見られます）。Phase 3 では `guard_security_edit.py --scan` と `verify_forge_contracts.py` を必ず実行させます。

### Google Antigravity

1. ZIP（Antigravity 版か統合版）を展開します。
2. `.agents/skills/android-play-forge` フォルダを、次のどちらかにコピーします。
   - そのワークスペースだけ: `<ワークスペース>/.agents/skills/`
   - すべてのワークスペース: `~/.gemini/config/skills/`（古い版は `~/.gemini/antigravity/skills/`）
3. Antigravity 版 ZIP にはサブエージェント定義（`agents/`）とフック定義（`hooks/hooks.json`）も同梱されています。エージェントの「Customizations」でスキルが有効か確認し、「このプロジェクトをアプリ化して」と頼みます。

> 対象プロジェクトに元からある `AGENTS.md` や `GEMINI.md` は上書きしないでください。

---

## 5. 頼み方の例

```text
このプロジェクトを、元の機能を一切落とさずに Google Play 商用 Android アプリにして。
android-play-forge のルールに従い、Phase 0 から順に進めて、Phase 4 で Web 画面の登録手順を出したら止まって。
対象: https://github.com/<あなた>/<リポジトリ>
```

ほかの例（3D ゲーム用・学習アプリ用・日常ツール用・登録完了の報告用など）は `docs/PROMPT_TEMPLATES_JA.md` にあります。DAYTOOL の画面でも、対象を入力するだけでプロンプトを作れます。

---

## 6. AI の中で起きること（Phase 0〜5）

| Phase | 内容 | あなたがすること |
| :-- | :-- | :-- |
| 0 | 依頼の確認、実行環境の確認、作業記録フォルダ `.android-play-forge/` の作成 | なし |
| 1 | 種類（7 ドメイン）の判定、元要素の棚卸し表、ライセンス・権利の確認 | 判定があいまいなときだけ質問に答える |
| 2A | 最新の安定版を一次情報で確認し、開発環境を決める | なし |
| 2B | 変換、ログイン、サーバー、セキュリティ、課金（RTDN 含む）、日本法表記、運用の仕組みを組み込む | なし |
| 3 | 監査（配線検証・未置換チェック含む）・契約テスト（`verify_forge_contracts.py`）・単体テスト・ビルド・16 KB 検証。不合格なら自動で直して再実行 | なし |
| 4 | Web 画面の登録手順書と完了報告フォームを出して止まる | **手順書どおりに登録し、フォームを返す** |
| 5 | 設定を反映し、署名付きビルドを作って検証し、完成品を渡す | GitHub の「Run workflow」を 1 回押す（AI がクラウドで動いている場合） |

---

## 7. 7 種類のプロジェクトへの対応

| 種類 | 方式 | 自由度・体験の守り方 |
| :-- | :-- | :-- |
| 3D/2D ゲーム（Unity・Godot・Unreal・自作エンジン） | エンジンをそのまま使い、AGDK（フレーム制御・低遅延音声・熱制御）と Play Asset Delivery | ゲーム画面はスクショ・録画自由。課金・ランキングだけサーバーで保護 |
| Web ゲーム・WebGL/WebGPU・WASM | Web 版を丸ごとアプリに同梱し、Kotlin の安全なシェルで動かす | オフラインで動く。非 `APP_HOST` のサブリソースは HTTP 403 で遮断し厳格 CSP を付与 |
| 学習・教材 | Compose か Flutter、Media3 で動画・音声、暗号化 DB、オフライン学習 | 有料模試など一部だけ画面保護 |
| 日常ツール | Compose か Flutter、ファイル選択、バックグラウンド処理、ウィジェット | オフラインで制限なく使える |
| AI・Python・計算 | 軽い推論は端末内（Android 17 NPU 宣言は `required="false"`）、重い処理は Cloud Run | API キーを端末に置かない |
| 業務 Web アプリ・SaaS | ネイティブ UI で作り直し、ロジックは 100% 引き継ぐ | 決済・個人情報画面だけ保護と再認証 |
| 既存のスマホアプリ | 今の実装を壊さず最新環境へ段階的に更新 | 既存テストの全合格が条件 |

---

## 8. セキュリティの考え方

| 層 | 守るもの | 主な仕組み |
| :-- | :-- | :-- |
| 1. エッジ | 攻撃的なアクセス | Cloudflare の WAF・ボット対策・Turnstile・CG-NAT 考慮レート制限（認証後はユーザー／端末単位） |
| 2. ゲートウェイ | ログインと API・課金 | Google の署名検証、15 分の短いトークン、DPoP 端末鍵署名＋リフレッシュ再利用検知、Play Integrity **Fail-Closed**（全署名者一致必須）、課金 `productsv2`/`subscriptionsv2`＋RTDN＋Play API 再照会 |
| 3. 端末 | 改ざん・解析 | 3 段階の危険度判定（弱い兆候では止めない・本番での許可証明書未設定は Fail-Closed） |
| 4. データ | 端末内の秘密 | Android Keystore（StrongBox 優先・API 28 未満フォールバック）、AES-256-GCM、暗号化 DB、バックアップ除外 |
| 5. 通信 | 盗聴・なりすまし | TLS 1.3、Android 17 の証明書透明性（CT）と ECH、平文禁止、`allowedApiHosts` 限定 Bearer/DPoP、リダイレクト無効化、任意 DoH |
| 6. 運用・CI | 事故への備え | シャード化ハッシュ連鎖監査ログ、遠隔停止、GitHub Actions 40 桁 SHA ピン留め・Gitleaks・GPG AES-256 暗号化鍵生成・OSV 脆弱性検査 |

大事な方針:

- **証明書のピン留めはしません。** Cloudflare などは証明書を自動で更新するため、アプリに焼き込むと更新の日に全員が通信できなくなります。
- **画面保護（`FLAG_SECURE`）は、ログイン・決済・秘密情報・有料試験の画面だけ** に使います。
- **改ざんが確実なときだけ** ログインを無効にし、端末内の資格情報を消します。**あなたが作ったデータは消しません。**
- **アカウント削除と課金履歴**: 退会時は `purchases` の個人参照を匿名化（`user_id = NULL`）して会計・復元用ハッシュ（`account_hash`）だけ残し、同一 Google アカウントでの再登録時に非消費型／有効サブスクを自動再紐付けします。

### 認証・審査について（正しい位置づけ）

AI やこのプラグインが、ISO/IEC 27001 の認証、SOC 2 の報告書、Google Play の「独立したセキュリティ審査」バッジ（App Defense Alliance の MASA）を **発行することはできません。** プラグインが作るのは、審査機関や監査人に提出できる **技術的な対策・自動検査レポート・証跡の一覧** です。合格を保証するものではありません。

---

## 9. 長く運営するための仕組み

- **鍵の無停止入れ替え**: 単一 Secret の配列 `JWT_KEYS_JSON` の先頭に新鍵を追加して 1 回で更新するため、同期ずれによる 401 なしで利用者を止めず回転できます。
- **強制アップデートと日次保守**: 問題のある版を遠隔で止め（`/v1/app-config` は 30 秒 Isolate キャッシュ）、日次 Cron（`0 3 * * *`）で期限切れレコードを自動掃除して D1 肥大化を防ぎます。
- **年 1 回の更新と 2027 対応**: Google Play の年次 targetSdk・Billing Library 引き上げ、2027 年の折りたたみ Tier 3・Developer Verification、日本向け有償通貨の 3/31・9/30 資金決済法残高確認を手順書化しています。
- **依存ライブラリ**: Renovate で通常更新は公開から 14 日待って取り込みつつ、`vulnerabilityAlerts` により CVE 修正だけは **0 日即時 PR** 化します。
- **商用スケール**: Workers Paid（US$5/月〜）を商用基準とし、Observability は `head_sampling_rate: 0.1` でコストを抑制。成長時は Adapter 経由で無停止移行できます。

---

## 10. 完成品の受け取りとインストール

| ファイル | 使い方 |
| :-- | :-- |
| `app-release.aab` | Google Play Console にアップロード（内部テスト → クローズドテスト → 本番） |
| `app-release.apk` | 自分のスマホで動作確認。「提供元不明のアプリ」を許可して入れます |
| `SHA256SUMS.txt` | ファイルが壊れたり改ざんされたりしていないかの確認 |
| `mapping.txt` | Play Console に登録すると、クラッシュの原因が読めるようになります（公開しない） |
| `reports/` | 監査・契約テスト・適合証跡・テスト結果 |
| `SPECIFIED_COMMERCIAL_TRANSACTIONS_JA.md` | （日本向け課金時）特定商取引法に基づく表記・最終確認画面・資金決済法チェック資料 |

> 確認用の APK は Play を通していないため、Play Integrity の判定が一部「未認識」になります。本番の動作は Play の内部テストから入れて確認してください。

---

## 11. よくある質問

**Q. 本当に元の機能を全部残せますか？**
A. 棚卸し表の全行が「✅ 検証済」になるまで完了にしません。どうしても Android でできない機能があれば、勝手に削らず、代わりの案と一緒にあなたに確認します。

**Q. プログラミングのコマンドを打つ必要はありますか？**
A. 登録作業は原則 Web 画面の操作だけです（初回 CI 鍵生成で GPG 復号を行う場合のみ GUI の Kleopatra / GPG Suite または `gpg --decrypt` を 1 回使います）。インストールも ZIP 添付ならコマンド不要です。

**Q. 18 歳未満でも使えますか？**
A. プラグインで変換や練習をすることはできます。Google Play で公開するには、デベロッパーアカウントを 18 歳以上の人（保護者など）が登録する必要があります。

**Q. 費用はかかりますか？**
A. Google Play の登録料（US$25）が必要です。検証は Cloudflare の無料枠から始められますが、**商用本番運用は Cloudflare Workers Paid（US$5/月〜）** を推奨基準としています。

**Q. AI が使うバージョンが古くなったら？**
A. Phase 2A で、AI が Google などの公式の配布元を見て最新の安定版を確認し直します。ネットにつながらない環境では、この説明書の検証済みの版を使い、その旨を記録します。

**Q. スマホに APK を入れられません。**
A. 「提供元不明のアプリのインストール」を許可してください。developer verification の対象地域では、確認済みデベロッパーでないと入れられない場合があります。

**Q. 秘密のパスワードを AI に聞かれました。**
A. 答えないでください。このプラグインのルールでは、秘密の値はあなたが各サービスの画面に直接入力します。

---

## 12. ファイル構成

```text
android-play-forge/
├── .claude-plugin/           Claude Code のプラグイン情報
├── skills/android-play-forge/
│   ├── SKILL.md              手順の本体（3 つの AI で共通）
│   ├── agents/openai.yaml    Codex 用の設定
│   ├── references/           詳しい資料 9 本
│   ├── templates/            サーバー・Android 部品・ビルド設定・CI・法令／運用文書のひな形
│   └── scripts/              検査・監査・契約テスト・検証のスクリプト
├── agents/                   サブエージェント 3 体（Claude Code・Antigravity 同梱）
├── hooks/hooks.json          安全チェックフック（Write/Edit/MultiEdit/Bash）
├── AGENTS.md / GEMINI.md     Codex / Antigravity 向けの規約
└── docs/                     説明書・プロンプト集
```

## 13. ライセンス

MIT License。プラグインを使って作ったアプリを、クローズドソースで販売しても問題ありません。ただし、変換元のプロジェクトや使うライブラリのライセンス（GPL など）はそれぞれ守る必要があります。
