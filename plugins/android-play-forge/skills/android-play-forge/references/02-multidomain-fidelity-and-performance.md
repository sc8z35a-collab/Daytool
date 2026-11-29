# 02. 7 ドメイン別「元要素 100% 保存」変換と最高性能設計

## 0. Zero Feature Loss Gate（全ドメイン共通）

変換の前に、元プロジェクトの要素を **すべて** `inventory.md` に列挙する（雛形: `templates/forge-workspace/inventory.md`）。

| 区分 | 洗い出し方 | 例 |
| :-- | :-- | :-- |
| 画面・導線 | ルーティング定義、シーン一覧、メニュー、ディープリンク | `routes.ts`、Unity の Build Settings シーン一覧 |
| 機能 | ボタン/コマンド/API ハンドラを起点に列挙 | エクスポート、共有、検索、undo/redo |
| アルゴリズム・数式 | 計算・判定・乱数・物理・採点・SRS ロジック | ダメージ計算、間隔反復の係数 |
| アセット | 画像・音声・動画・フォント・シェーダー・モデル・ローカライズ | `assets/**`、`*.shader`、`*.glb` |
| 設定値 | 定数・難易度・フィーチャーフラグ・既定値 | `config.json`、ScriptableObject |
| 外部連携 | API・SDK・認証・課金・解析・広告 | REST エンドポイント、Firebase |
| 永続データ | 保存形式・スキーマ・マイグレーション | セーブデータ、IndexedDB、SQLite |
| 非機能 | FPS・起動時間・オフライン可否・アクセシビリティ・多言語 | 60fps、完全オフライン、TalkBack |

ルール:
1. 各行に **元の場所（`file:line` か アセットパス）**、**Android での実現方式**、**検証方法**（自動テスト名 / 手動確認手順 / スクリーンショット比較）を書く。
2. 状態は `⏳未着手 → 🔧実装中 → ✅検証済`。`⚠要相談` はユーザー承認を `decisions.md` に記録したものだけ許す。
3. 数式・アルゴリズムは **元実装と同じ入力で同じ出力** になる回帰テストを作る（ゴールデンテスト）。
4. アセットは **ハッシュ一覧**（SHA-256）を変換前後で比較し、欠落・劣化がないことを示す。再圧縮する場合は品質パラメータを記録する。

## 1. 3D/2D ゲーム（Unity / Godot / Unreal / C++・Rust Vulkan）

- **エンジンと描画パイプラインは 100% 維持**（シェーダー・物理・アニメーション・オーディオを書き直さない）。
- ツールチェーンはエンジン同梱（01 のトラック U/G/R）。Unity は Player Settings で `Target API Level`、`Minimum API Level`、`Scripting Backend = IL2CPP`、`ARM64` のみ（ARMv7 は不要なら外す）、`Application Entry Point = GameActivity` を設定。
- グラフィックス: Vulkan を優先し OpenGL ES 3.x をフォールバック。Unity では Auto Graphics API を Vulkan 優先に。
- AGDK: Frame Pacing（Swappy）で 60/90/120Hz の安定化、Oboe で低遅延オーディオ、Android Dynamic Performance Framework（ADPF）/ Thermal API で熱制御、Game Mode API でバッテリー/性能モード対応。
- 大容量アセットは **Play Asset Delivery**（install-time / fast-follow / on-demand）。上限は 05 を参照（個別パック 1.5 GB、ベース 500 MB）。Unity は Addressables + Android asset packs、Godot は PCK を asset pack に分割。
- マニフェスト: `android:appCategory="game"`（Android 17 の大画面向き制限から除外、横固定の没入を維持）、`android:isGame="true"` は旧属性なので `appCategory` を使う。
- 入力: タッチ・ゲームパッド・キーボード/マウス（Chromebook/大画面）を元の操作体系どおりに対応。
- セーブ: ローカル暗号化保存＋任意のクラウド同期。サーバー権威が必要なのは **課金・ランキング・PvP・報酬付与** のみ。
- 本編は `FLAG_SECURE` を付けない（スクショ・録画・共有は自由）。
- C++/Rust の自前エンジン: NDK r30、`GameActivity` か `NativeActivity`、`-Wl,-z,max-page-size=16384`（NDK r28 以降は既定で 16 KB）、Vulkan 1.3（1.4 は端末対応を確認）。

## 2. Web ゲーム・WebGL/WebGPU/Canvas/WASM・シミュレータ

- **書き直さない。** Web ビルド一式を `app/src/main/assets/www/` に完全同梱し、`WebViewAssetLoader`（`https://appassets.androidplatform.net/...`）で配信する。`file://` 直読みは使わない。
- Kotlin の Native Enterprise Shell（`templates/android-security-kotlin/NativeAssetShellActivity.kt`）が以下を担当する: Google 認証、暗号化セーブ、課金、Play Integrity、RASP、ハプティクス、PAD/R2 からのアセット取得、戻るボタン、画面回転、没入モード。
- JS ⇔ Kotlin は `WebViewCompat.addWebMessageListener` で **許可したオリジン（appassets.androidplatform.net）だけ** に限定。`addJavascriptInterface` は使わない。
- 外部 URL への遷移は既定で禁止（必要なら Custom Tabs で外部ブラウザへ）。リモートの JS を読み込まない（全部ローカル署名済みアセット）。
- 性能: ハードウェアアクセラレーション、`WebSettings` の不要機能 OFF、WASM のスレッド/`SharedArrayBuffer` が必要なら COOP/COEP ヘッダーを `WebViewAssetLoader` のレスポンスで付与、WebGPU は端末の WebView 対応を確認しフォールバックを残す。
- オフラインで 60〜120fps を目標に、`requestAnimationFrame` の実測（Macrobenchmark の FrameTimingMetric）で確認。
- Play の「最低限の機能」ポリシー: Web サイトをそのまま包むだけのアプリは審査で不利。ローカル同梱＋ネイティブ機能統合で「アプリとしての価値」を明確にする。

## 3. 学習・教育・語学・資格試験・動画/音声教材

- Native Kotlin（Compose 1.13）か Flutter 3.50.1。既存が Web なら UI は再構築し、**採点・SRS・進捗のロジックはゴールデンテスト付きで移植**。
- 動画・音声は Media3 1.11.1（ExoPlayer + MediaSession）。倍速・字幕・バックグラウンド再生（`mediaPlayback` の Foreground Service、Android 17 ではバックグラウンド音声に FGS が必須）。
- 教材は SQLCipher の暗号化 DB に保存し、差分同期は D1。大容量教材は R2（エグレス無料）か PAD。
- 大画面: Material 3 Adaptive（リスト/詳細の 2 ペイン）、折りたたみ対応、向きを固定しない（Android 17 では無視される）。
- アクセシビリティ: TalkBack のラベル、フォント 200% で崩れない、色だけに頼らない、最小タップ 48dp。
- `FLAG_SECURE` は有料模試・DRM 教材の画面だけ。

## 4. 日常ツール・ユーティリティ・メディア編集・生産性

- Native Kotlin（Compose）か Flutter。**オフラインで無制限に動く**こと（認証切れでもローカル機能を止めない）。
- ファイル: SAF（`ACTION_OPEN_DOCUMENT` / `ACTION_OPEN_DOCUMENT_TREE`）と MediaStore（API 29+ は `IS_PENDING`）。広いストレージ権限は取らない。
- 重い処理: WorkManager か Foreground Service（Android 15+ の `mediaProcessing`、`onTimeout` を必ず実装）。Android 17 のメモリ上限に合わせマイクロチャンクで処理し、一時ファイルは `finally` と起動時スイープで消す（DAYTOOL のメディア連結が実例）。
- 共有インテント受信（`ACTION_SEND` / `ACTION_SEND_MULTIPLE`）、ホーム画面ウィジェット（Glance 1.2、RemoteViews のメモリ上限に注意）、App Shortcuts。
- `FLAG_SECURE` は機密メモ・認証・設定画面だけ。

## 5. AI・Python・科学計算・データ処理・CLI

- 元のアルゴリズムの精度を維持する。移植前に **同じ入力 → 同じ出力（許容誤差を明記）** のテストデータを作る。
- オンデバイスにできる推論は LiteRT / ONNX Runtime Mobile / ExecuTorch（モデルは量子化前後の精度差を測定して記録）。数値計算は Kotlin か NDK（C/C++/Rust）。
- 重い処理（大規模 LLM・長時間の科学計算）は **Workers 認証ゲートウェイ → Google Cloud Run**（ゼロスケール）。API キーは端末に置かず、Secret Manager / Workers Secrets に置く。
- 結果のログは PII をマスクし、ユーザーデータを学習に使う場合は明示同意を取る。

## 6. 業務 Web アプリ・SaaS・SNS・EC

- **薄い WebView ラッパーは禁止。** Compose か Flutter で UI を再構築し、ビジネスロジック・API・状態遷移を 100% 継承する（API クライアントは OpenAPI などから生成）。
- オフラインキャッシュと再送キュー（WorkManager）、FCM 通知、App Links（`assetlinks.json` を Workers で配信）、生体認証での再認証、Play Billing 9.1（デジタル商品の場合）。
- 決済・個人情報・管理画面は `FLAG_SECURE` と生体再認証。

## 7. 既存モバイルアプリ（Kotlin/Java/Flutter/React Native/KMP）

- **既存の画面・DB・ネイティブモジュールを壊さない。** 既存テストの全合格を絶対条件にする。
- 段階移行: ① SDK 水準（target 37 / 16 KB / Billing v8+）→ ② ビルド（トラック表）→ ③ セキュリティ統制の非破壊統合 → ④ 商用・運用基盤。各段階でテストとビルドを通す。
- DB マイグレーションは前方互換（追加のみ → 移行 → 旧カラム削除は次以降のリリース）。

## 8. 性能（全ドメイン）

- **Baseline Profiles**（`androidx.baselineprofile` 1.5.0 + Macrobenchmark）で起動と主要操作を最適化。Flutter はエンジン側の AOT に加え、ネイティブ部分に適用。
- 起動: Application の初期化を遅延（App Startup / 遅延 DI）、最初の画面で必要なものだけ読む。
- 描画: Compose は安定な引数・`remember`・Lazy の key を使い、再コンポーズを計測（Layout Inspector / composition tracing）。120Hz 端末で jank を測る。
- メモリ: 画像はダウンサンプリング、LRU キャッシュ、大きなバッファはチャンク処理。
- ANR: メインスレッドで I/O しない、StrictMode をデバッグで有効化。
- 計測値（起動時間、フレーム時間、メモリ）を Phase 3 のレポートに残す。

## 9. アクセシビリティと多言語（全ドメイン）

- WCAG 2.1 AA 相当: コントラスト比 4.5:1、TalkBack ラベル、フォーカス順、フォント 200%、動きを減らす設定への追従。
- 文字列はリソース化し、元プロジェクトの言語を全部維持。RTL レイアウトの崩れを確認。
