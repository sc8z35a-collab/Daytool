# android-play-forge コピペ用プロンプト集

`<...>` の部分を書き換えて使います。DAYTOOL アプリの「AI アプリ化プラグイン」画面でも、対象を入力するだけで同じ形のプロンプトを作れます。

## 1. 汎用（迷ったらこれ）

```text
android-play-forge を使って、このプロジェクトを元の機能・画面・アルゴリズム・アセットを一切落とさずに
Google Play 商用 Android アプリにしてください。
対象: <プロジェクトのパス または GitHub URL>

進め方:
- SKILL.md の Phase 0〜5 に従い、各 Phase で指定された references を読んでください。
- バージョンは check_latest_versions.py で一次ソースを確認し、プレリリースは使わないでください。
- 棚卸し表（inventory.md）の全行を検証し、Phase 3 で audit_android_security.py --strict・verify_forge_contracts.py・guard_security_edit.py --scan を全通過してから先へ進んでください。
- 日本向け課金がある場合は SPECIFIED_COMMERCIAL_TRANSACTIONS_JA.md（特商法・資金決済法チェック）も作成してください。
- 秘密情報はチャットに書かせず、Phase 4 で Web 画面の登録手順書（SETUP_GUIDE_JA.md）を出したら止まってください。
- 実行できなかったテストやビルドは「未実行」と正直に報告してください。
```

## 2. 3D / 2D ゲーム（Unity / Godot / Unreal / 自作エンジン）

```text
android-play-forge で、このゲームを Google Play 向け Android 版にしてください。対象: <パス または URL>
- エンジンとシェーダー・物理・アニメーション・音は書き直さず 100% 維持してください（ツールチェーンはエンジン同梱版）。
- Vulkan 優先、AGDK（Frame Pacing / Oboe / Thermal / Game Mode）、Play Asset Delivery で大容量アセットを配信してください。
- android:appCategory="game" を設定し、ゲーム画面はスクショ・録画を妨げないでください（FLAG_SECURE 不要）。
- 課金・ランキング・報酬だけサーバー権威＋Play Integrity（Fail-Closed）＋RTDN で守ってください。
```

## 3. Web ゲーム・WebGL / WebGPU / WASM・シミュレータ

```text
android-play-forge で、この Web ゲームを Android アプリにしてください。対象: <パス または URL>
- Web ビルドを書き直さずアプリに完全同梱し、NativeAssetShellActivity（WebViewAssetLoader）でオフライン 60fps 以上で動かしてください。
- ログイン・暗号化セーブ・課金・Play Integrity・ハプティクスは Kotlin 側で提供し、JS とはオリジン限定のブリッジでつないでください。
- 外部 URL への遷移を禁止し、非 APP_HOST のサブリソースは HTTP 403 で遮断＋厳格な Content-Security-Policy ヘッダを付与してください。
```

## 4. 学習・教育・語学・資格試験

```text
android-play-forge で、この学習アプリ／教材を Android アプリにしてください。対象: <パス または URL>
- 採点・間隔反復（SRS）・進捗の計算はゴールデンテスト付きで完全に移植してください。
- 動画・音声は Media3（倍速・字幕・バックグラウンド再生）、教材は暗号化 DB と R2/PAD で配信し、完全オフラインで学習できるようにしてください。
- タブレットでは 2 ペイン表示、TalkBack とフォント 200% に対応してください。有料模試の画面だけ FLAG_SECURE にしてください。
```

## 5. 日常ツール・ユーティリティ

```text
android-play-forge で、このツールを Android アプリにしてください。対象: <パス または URL>
- 認証が切れてもローカル機能は止めず、オフラインで無制限に使えるようにしてください。
- ファイルは SAF / MediaStore、重い処理は WorkManager か Foreground Service（onTimeout 対応）で、メモリ上限に合わせて分割処理してください。
- 共有インテントの受け取りとホーム画面ウィジェット（Glance）も検討してください。
```

## 6. GitHub の URL を指定する

```text
android-play-forge で、次の GitHub リポジトリを Google Play 商用 Android アプリにしてください。
リポジトリ: https://github.com/<オーナー>/<リポジトリ>
最初にライセンスと権利を確認し、商用化・改変・再配布が許されていない場合は作業を止めて私に知らせてください。
```

## 7. Web 画面の登録が終わったとき（Phase 5 へ）

```text
SETUP_GUIDE_JA.md の手順がすべて終わりました。USER_COMPLETION_FORM_JA.md に秘密ではない値を書きました（下に貼ります）。
android-play-forge の Phase 5 を進めて、署名済み AAB と確認用 APK を作り、16 KB・署名・SHA-256 を検証して渡してください。
クラウドで動いている場合は、GitHub Actions の Run workflow で署名ビルドする手順を教えてください。

<完了報告フォームの内容>
```

## 8. 途中から再開する

```text
android-play-forge の作業の続きをしてください。<対象>/.android-play-forge/state.json と inventory.md / decisions.md を読み、
未完了のゲートから再開してください。
```

## 9. バージョンだけ最新化する（既存の変換済みアプリ）

```text
android-play-forge の check_latest_versions.py で依存を一次ソースと照合し、プレリリースを避けて安定版へ更新してください。
Flutter / Unity / Godot の場合はエンジンが対応している AGP / Gradle の範囲を守り、テスト・監査・16 KB 検証まで通してください。
```
