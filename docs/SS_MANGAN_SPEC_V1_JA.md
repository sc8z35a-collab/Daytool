# SS Mangan（セキュリティー・シークレット・マンガン）設計・運用仕様書 v1.0

- **アプリ内ツール名**: SS Mangan（正式名称：**セキュリティー・シークレット・マンガン**）
- **所属アプリ**: DAYTOOL (`io.github.sc8z35a.daytool`, GNU GPL v3.0)
- **想定ターゲット**: POCO F7（Snapdragon 8s Gen 4 / HyperOS 3 最新以降）相当の Android 16（API 36）〜 Android 17（API 37）以上の 64-bit 端末
- **DAYTOOL 互換方針**: アプリ全体の `minSdk = 24` / `targetSdk = 36` を維持し、SS Mangan のみランタイムで **API 36+ / 64-bit / Secua Z2 非 Tier-D / 匿名出口接続済** を厳密検証（未達時は起動遮断）。

---

## 1. 設計目標とアーキテクチャ境界

SS Mangan は、一般的な Chrome / Google 検索と比べて **追跡面（IP・DNS・識別子・指紋・端末残留・検索プロファイリング）を構造的に極小化** しつつ、DAYTOOL 本体の **Secua Z2（テッペキ 24 層）** および **Bucket PASS 2026** の安全性を一切損なわない隔離クライアントとして設計されています。

```text
[DAYTOOL Main Process (io.github.sc8z35a.daytool)]
  ├── WebView.disableWebView() 維持（Secua Z2 L6 rwxp/memfd 保護）
  ├── Flutter Shell (SsManganShellScreen / SsManganController)
  ├── SsManganChannelHandler (BiometricPrompt 認証・PASS 即時ロック・残留ディレクトリ掃討)
  ├── SsManganConfigStore (StrongBox/TEE Keystore + HKDF + AES-256-GCM: 設定のみ保存・履歴ゼロ)
  └── SsManganBrokerService (15秒使い捨てノンス発行・ゼロ PII 診断リングバッファ・L21 キルスイッチ)
          │
          │  単発ノンス付き Intent（履歴・検索語なし）
          ▼
[:ss_mangan Isolated Process (android:exported="false", excludeFromRecents="true")]
  ├── DaytoolApplication: WebView.setDataDirectorySuffix("ss_mangan") + ゼロ永続クラッシュハンドラ
  ├── SsManganActivity (FLAG_SECURE・PassImeGuard・内蔵簡易キーパッド・30秒自動消去クリップボード)
  ├── Rust Core (libmangan_core.so, 16 KB ELF aligned):
  │     ├── URL 正規化・HTTPS-Only・トラッキングパラメータ剥離・SSRF/私設IP遮断
  │     ├── adblock-rust 0.13.6 (MPL-2.0) トラッカー/広告遮断
  │     ├── ローカル・オフライン脅威ハッシュ照合（Google Safe Browsing 非送信）
  │     ├── Airlock HTML5 サニタイザ (ammonia 4.2.5: ゼロJS・ゼロ外部サブリソース)
  │     ├── 端末内ノイズ除去リランカー (uBlacklist 互換・URL重複統合・一次資料ブースト)
  │     ├── RFC 8484 DoH / RFC 9230 ODoH / RFC 9180 HPKE / RFC 9292 BHTTP / RFC 9458 OHTTP
  │     └── 短命ループバックプロキシ (127.0.0.1:0, CONNECT:443 専用, addDirect 禁止)
  ├── SsManganAirlockView (案1: ゼロJS先読み→明示昇格ボタン)
  └── SsManganWebViewHost (ProfileStore 揮発プロファイル・ProxyController・ServiceWorker遮断・
                           WebRTC JS除去・案2 漏洩予算監視＆自動ローテート焼却)
          │
          │  ParcelFileDescriptor パイプ（TOCTOU 防止 SHA-256 照合）
          ▼
[SsManganQuarantineService (android:isolatedProcess="true", 無権限)]
  └── 案4: 外部 JSON (<=2 MiB, 深さ<=32) / HTML (<=4 MiB) / フィルタリスト (<=16 MiB) 事前検疫
```

---

## 2. 確定仕様マトリクス（Q1〜Q24・案 1〜案 4）

| 項目 | 実装方針 | 主な実装箇所 |
| :--- | :--- | :--- |
| **Q1 / Q2 / Q20** 検索バックエンド | 自前サーバー不要・利用規約準拠ハイブリッド。既定は無料インタラクティブ検索（Startpage / DuckDuckGo Lite / Brave Web）、任意で BYOK Brave Search API（月 \$5 無料枠）＋自前 SearXNG JSON API。Google Custom Search JSON API（2027-01-01 廃止）には非依存。 | `SsManganGatePolicy.kt`, `SsManganTransportClient.kt`, `SsManganActivity.kt` |
| **Q3 / Q13 / Q21** 匿名経路・純フェイルクローズ | システム VPN（`TRANSPORT_VPN`）または外部 HTTP/SOCKS5 プロキシ（Orbot 等）が未構成時は全通信を遮断（直結フォールバックなし）。DNS は ODoH / DoH のみ（OS UDP:53 禁止）。 | `SsManganGatePolicy.kt`, `SsManganTransportClient.kt`, `rust/mangan_core/src/dns_wire.rs`, `oblivious.rs` |
| **Q4 / Q14 / Q22** 隔離 WebView | `:ss_mangan` 独立プロセス + `setDataDirectorySuffix("ss_mangan")` + `ProfileStore` 揮発プロファイル + `ProxyController`（`127.0.0.1:<ephemeral>` のみ・`addDirect()` 禁止）+ `X-Requested-With` 無送出（Airlock/Native HTTPS）＋ WebView 内ヘッダ/権限最小化。 | `DaytoolApplication.kt`, `SsManganWebViewHost.kt`, `local_proxy.rs`, `network_security_config.xml` |
| **Q5** 全揮発・パニック消去 | バックグラウンド遷移（`onStop()`）・パニックボタン・Secua Z2 L21 検知時に Cookie/Storage/ProfileStore を即時破棄し `Process.killProcess()`。次回起動前にもメインプロセスから `app_webview_ss_mangan/` をフェイルセーフ掃討。 | `SsManganActivity.kt`, `SsManganBrokerService.kt`, `SsManganWebViewHost.kt` |
| **Q6 / Q14** 認証・PASS 隔離 | 起動時に OS `BiometricPrompt`（`BIOMETRIC_STRONG | DEVICE_CREDENTIAL`）を強制し、進入・起動前に Bucket PASS を即時ロック。`FLAG_SECURE` によりスクショ・録画・Android 17 Content Capture を同時遮断。 | `SsManganChannelHandler.kt`, `SsManganActivity.kt` |
| **Q7 / Q8** 通信・脅威防御 | HTTPS-Only、WebRTC JS API 除去、`ServiceWorkerControllerCompat` 遮断、オフライン脅威ハッシュ照合（Google Safe Browsing 送信なし）、`addJavascriptInterface` 全面禁止。 | `SsManganWebViewHost.kt`, `threat_hash.rs`, `url_policy.rs` |
| **Q9 / Q10** 入力・ロケール保護 | `IME_FLAG_NO_PERSONALIZED_LEARNING`、`PassImeGuard`（プリインストール IME 検査）、任意の内蔵簡易キーパッド、`PassSecureClipboard`（30 秒自動消去）、`ja-JP` / 日本リージョン固定。 | `SsManganActivity.kt`, `SsManganSimpleKeypadView.kt` |
| **Q15 / Q16** ゼロプリフェッチ・ゼロ PII 診断 | 起動前・バックグラウンド通信ゼロ。診断ログはメモリ内リングバッファ最大 256 件で、イベントコード・処理時間・件数のみ記録（検索語・URL・IP・ドメイン記録禁止）。`:ss_mangan` クラッシュもディスク非保存。 | `SsManganBrokerService.kt`, `CrashRecorder.kt` |
| **Q17 / Q18 / Q23** ネイティブ・ライセンス分離 | 独立クレート `rust/mangan_core`（`libmangan_core.so`, 16 KB アライン）＋独立 `mangan_core/deny.toml`（`MPL-2.0` を `mangan_core` 内のみ許可、`pass_core` の制約は無変更）。 | `rust/mangan_core/`, `scripts/build_mangan_core.sh`, `NOTICE.md` |
| **Q24** Android 17 先行対応 | `ACCESS_LOCAL_NETWORK` 非宣言による LAN アクセス自動遮断、`FLAG_SECURE` による Content Capture 保護、`CrashRecorder` での `REASON_MEMORY_LIMITER` 分類。 | `AndroidManifest.xml`, `CrashRecorder.kt` |
| **案 1** Airlock Reader | 遷移前に HTTPS で生 HTML を単発取得（JS ゼロ・Cookie ゼロ・外部サブリソースゼロ）→ `isolatedProcess` 検疫 → Rust `ammonia 4.2.5` 無害化表示。必要時のみ WebView へ明示昇格。 | `SsManganAirlockView.kt`, `airlock_sanitizer.rs`, `SsManganTransportClient.kt` |
| **案 2** プライバシー漏洩予算 | `addDocumentStartJavaScript` による Canvas/WebGL/Audio/Font 指紋 API 監視＋ブロック済みトラッカー＋サードパーティホスト＋JS 滞在分でスコア算出。上限到達または別ルートドメイン遷移時に `ProfileStore` 自動ローテート＆旧プロファイル焼却。 | `SsManganGatePolicy.kt`, `SsManganWebViewHost.kt` |
| **案 3** 端末内ノイズ除去リランカー | uBlacklist 互換ルール（ブロック／`@` 公式一次資料ブースト）、複数エンジン間の URL 正規化重複統合、SEO スパム減点。 | `reranker.rs`, `SsManganShellScreen` |
| **案 4** `isolatedProcess` 事前検疫 | `SsManganQuarantineService`（`android:isolatedProcess="true"`）が `ParcelFileDescriptor` 越しにバイト上限・NUL バイト・JSON ネスト深度（<=32）・SHA-256 TOCTOU を検査。 | `SsManganQuarantineService.kt`, `SsManganGatePolicy.kt` |

---

## 3. STRIDE 脅威モデルと残存リスク

- **Spoofing（なりすまし・MITM）**: `network_security_config.xml` の `<base-config cleartextTrafficPermitted="false">` と System CA 固定を維持し、ユーザー導入 CA による MITM を拒否。`127.0.0.1` のみ `<domain-config includeSubdomains="false">` でインプロセス Rust プロキシ向け `CONNECT` を許可。
- **Tampering（改ざん・TOCTOU）**: `isolatedProcess` 検疫後のバイト列を定数時間 SHA-256 照合し、設定ファイルは Keystore ラップ鍵＋HKDF＋AES-256-GCM（AAD 付き）で保護。
- **Repudiation / Information Disclosure（情報漏えい・残留）**: 検索履歴・閲覧履歴は永続 DB/ファイルに一切書かず、`onStop()` で焼却＋プロセス終了。ただし **OS カーネル/GPU バッファ、VPN/外部プロキシ事業者自身、ならびに検索先 Web サービス本体** からは通信内容やクエリを物理的に隠蔽できません。
- **Denial of Service（DoS・メモリ枯渇）**: JSON 2 MiB / HTML 4 MiB / フィルタリスト 16 MiB・JSON 深度 32・リダイレクト 3 回上限を強制し、Android 17 `REASON_MEMORY_LIMITER` 強制終了時はメイン `last_crash.txt` を汚染せず隔離分類します。
- **Elevation of Privilege（権限昇格・横展開）**: WebView 側へ `@JavascriptInterface` を一切公開せず、`:ss_mangan` 起動前に Bucket PASS を強制ロックします。なお Android の同一 UID 制約により、WebView レンダラー＋ブラウザプロセス双方を突破する重大なゼロデイ（サンドボックス脱出）が発生した場合の同一 UID 資産保護には OS レベルの限界が残ります。

---

## 4. ビルド・テストコマンド

```bash
# 1. Rust コア（ホスト検証）
cd rust/mangan_core
cargo fmt --check
cargo clippy --locked --release --all-targets -- -D warnings
cargo test --locked --release

# 2. Android 64-bit .so クロスビルド＋16 KB ページアライン検査（要 NDK / cargo-ndk）
./scripts/build_mangan_core.sh

# 3. Kotlin 単体・セキュリティポリシーテスト
cd app/android && ./gradlew :app:testDebugUnitTest --no-daemon

# 4. Flutter 静的解析・テスト
cd app && flutter analyze && flutter test
```
