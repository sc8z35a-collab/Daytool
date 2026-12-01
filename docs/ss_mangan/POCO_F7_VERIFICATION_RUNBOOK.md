# SS Mangan — POCO F7（HyperOS 3+ / Android 16〜17）実機検証ランブック

本ランブックは、POCO F7（Snapdragon 8s Gen 4 / HyperOS 3 最新以降 / Android 16〜17）実機へ署名済み APK を導入した後、SS Mangan の匿名性・隔離・全揮発・フェイルクローズが設計どおり動作しているかを確認する手順書です。

---

## 1. 事前確認（ABI・16 KB ページアライン・権限）

```bash
# 16 KB ELF アライン確認（ビルドマシン上）
llvm-readelf -l app/android/app/src/main/jniLibs/arm64-v8a/libmangan_core.so | grep LOAD
# → Align が 0x4000 (16384) であること

# インストール後の権限確認（ACCESS_LOCAL_NETWORK が宣言されていないこと）
adb shell dumpsys package io.github.sc8z35a.daytool | grep -i LOCAL_NETWORK
# → 出力が空であること
```

---

## 2. 純フェイルクローズ（Q21:A）検証

1. システム VPN を OFF にし、SS Mangan 設定の外部プロキシを「なし」にする。
2. DAYTOOL ハブ → **SS Mangan（匿名検索）** を開く。
3. 期待結果:
   - 匿名出口ステータスが「匿名出口未接続（遮断）」と警告表示され、「生体認証で隔離セッションを起動」ボタンが無効化されていること。
4. WireGuard / Mullvad / Proton VPN 等のシステム VPN を ON（または Orbot 等 `127.0.0.1:9050` SOCKS5 を設定）し、右上の再確認ボタンをタップする。
5. 期待結果:
   - 「システム VPN 接続中」または「外部プロキシ構成済」へ切り替わり、生体認証プロンプト経由で `:ss_mangan` が起動すること。

---

## 3. プロセス隔離・Secua Z2 L6 保護検証

```bash
# SS Mangan 起動中にプロセス一覧を確認
adb shell ps -A | grep daytool
# 期待出力:
# - io.github.sc8z35a.daytool            (メイン: WebView ロード無し)
# - io.github.sc8z35a.daytool:ss_mangan  (隔離ブラウザプロセス)
# - isolatedProcess サービス起動時のみ別 UID のサンドボックスプロセスが一時出現

# メインプロセスに WebView / rwxp が出現していないこと（Secua Z2 監査で Tier-A/B 維持）
```

---

## 4. ゼロ DNS 漏洩・WebRTC 除去・`X-Requested-With` 検査

1. Airlock Reader でテストページを開き、以下を確認する:
   - `adb shell` ではなく VPN ルーター／プロキシ側パケットキャプチャで **UDP:53 / TCP:53 クエリが一切発生していないこと**。
   - HTTP リクエストヘッダに `X-Requested-With: io.github.sc8z35a.daytool` が含まれていないこと。
2. WebView 昇格後、WebRTC リーク検査サイトおよび指紋検査サイトを開き、以下を確認する:
   - `window.RTCPeerConnection` が `undefined` であり、ローカル IP が露出しないこと。
   - Canvas / WebGL / AudioContext 読み取り試行で右上の「漏洩予算」メータが増加し、上限（100/100）到達または別ルートドメイン遷移時にプロファイルが自動ローテートされること。

---

## 5. 全揮発焼却・残留ファイル掃討検証

1. SS Mangan セッション中に検索・閲覧を行った後、ホームボタンでバックグラウンド遷移（または上部 **焼却** ボタンをタップ）する。
2. `:ss_mangan` プロセスが消滅していることを確認する:
   ```bash
   adb shell ps -A | grep ss_mangan
   # → 出力が空であること
   ```
3. アプリの履歴一覧（Recents）に SS Mangan の画面サムネイルが表示されないこと（`FLAG_SECURE` + `excludeFromRecents="true"`）。
4. スクリーンショット撮影を試行し、OS によってブロックされることを確認する。
5. デバッグビルドまたは `run-as` で `app_webview_ss_mangan/` が空・削除済みであることを確認する:
   ```bash
   adb shell run-as io.github.sc8z35a.daytool ls -la app_webview_ss_mangan 2>&1
   ```
6. SS Mangan シェル画面の「完全消去」実行後、`files/ss_mangan/` が削除され、BYOK API キーや外部プロキシ設定が初期化されていることを確認する。

---

## 6. HyperOS 3 / Android 16〜17 特有の回帰チェック

- **HyperOS バックグラウンド強制終了・Android 17 `REASON_MEMORY_LIMITER`**:
  - `:ss_mangan` がメモリ制限で OS に終了された後、DAYTOOL メイン画面へ戻っても「前回の強制終了ログを検出しました」の誤アラートがメイン `last_crash.txt` に表示されないこと。
- **IME 学習防止＆独自キーパッド**:
  - 検索バーにシステムキーボードで入力した文字列が予測変換候補へ学習されないこと。
  - 簡易キーパッド（`⌨`）でシステム IME を一切起動せずに検索・URL 入力できること。
- **Bucket PASS 2026 連動**:
  - Bucket PASS を開錠した状態で SS Mangan 画面へ入ると、PASS が即座にロック状態へ戻ることを確認する。
