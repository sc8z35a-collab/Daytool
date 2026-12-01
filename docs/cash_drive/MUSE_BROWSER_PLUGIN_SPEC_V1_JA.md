# MUSE Browser plugin v1.0 — アーキテクチャ・Muse Secure VM 適合仕様書（DAYTOOL Cash Drive APP）

本書は DAYTOOL の **Cash Drive APP** 内第 1 号公式エントリ **`muse_browser_plugin`**（`MUSE Browser plugin`）の確定設計仕様書です。

- **収容位置**: `cash_drive_entries/muse_browser_plugin/`（`runtime: flutter_module` / `license: GPL-3.0-or-later`）
- **DAYTOOL 側動作**: 完全オフライン（通信 0 バイト）・静的 `.cdpak` バンドル・Build-time SHA-256 ルートピン検証（Secua Z2 L15）。Android API 24+ で設定・ダウンロード・共有・コピーが可能（`:cash_drive` 隔離 WebView ランナーの API 36+ 制約は維持）。
- **出力形式（デュアル出力）**:
  1. 単一自己完結 Markdown ブートストラップ（`muse-browser-plugin.md` — 検証済み `.cdpak` Base64・SHA-256・`config.json`・Muse 実行手順を同梱、Web/iOS/Android/WhatsApp 共通で添付または全文貼付可能）
  2. 標準アーカイブ（`muse-browser-plugin.zip`）＋ ワンタップ貼付用起動プロンプト

---

## 1. 2026 年 12 月 1 日時点の Meta Muse Secure VM 実測・一次仕様ベースライン

本プラグインのすべてのリソース制御・ネットワーク設定・ファイル配置は、2026 年 12 月 1 日時点で公開一次情報・技術調査により確認された **Meta Muse (`muse.ai` / Muse Secure VM)** の実構成へ適合させています：

| 層 | 確認済み仕様 | プラグイン側の設計適合 |
| :--- | :--- | :--- |
| **ハイパーバイザ／コンテナ** | KVM → Cloud Hypervisor → ユーザー専用 Ubuntu 24.04 VM（カスタム Hatch Linux Kernel `7.0.0-38/39-generic`）→ `systemd-nspawn` ランタイムコンテナ（`htch-runtime`、UID 0→ホスト 131072 マッピング、`io_uring` 遮断、`CAP_SYS_PTRACE`/`CAP_NET_ADMIN` 除去、Docker なし、着信ポートなし） | 完全ユーザー空間・非 root・Docker/Valkey 不要構成。`/home/hatch/workspace/muse-browser-plugin/` へ導入し、読取専用 `dm-verity` squashfs の `/opt/hatch` には一切触れない。 |
| **CPU / RAM / GPU** | AMD EPYC 9D25（Turin Dense）**2 vCPU** / **8 GiB RAM（スワップなし・ベースライン約 3 GiB 使用）** / GPU なし | 同時タブ上限 2（最大 3）、`/proc/meminfo` `MemAvailable < 1024 MiB` 時は Chromium 起動を抑止して Tier-1 高速 HTTP 抽出へ自動縮退（OOM Kill 防止）。 |
| **永続ストレージ** | `/home/hatch` に **100 GiB LUKS2/Btrfs** 永続ボリューム（約 644 MB/s Read・177 MB/s Write）、ルート `/` は約 7.5 GiB 一時オーバーレイ | キャッシュ DB（SQLite WAL、上限 512 MiB LRU）・永続ブラウザプロファイル（`data/browser_profile`、`0700`）・恒久スキル定義（`SKILL.md`・`/home/hatch/TOOLS.md` 登録）をすべて `/home/hatch` 配下へ集約。 |
| **同梱ブラウザ群** | 標準リモート `browser-service`／共有 IP プール（Cloudflare `104.28.x.x`）のオンデマンド Browser VM（アクセシビリティツリー制約）に加え、コンテナ内に **`/opt/meta-chromium/chrome`（Chromium `155.0.8059.80`）** が同梱 | Playwright `1.65.2`（Apache-2.0）で **`/opt/meta-chromium/chrome` を最優先起動**（400 MB 超の重複ブラウザ DL を回避）。Playwright 不在時も直接 `--headless=new` へフォールバック。 |
| **Sentinel エグレス境界** | `host0` (`198.19.0.2/30`) → `198.19.0.1` (`hatch-egress-proxy`: ポート 53 合成 DNS が **`198.18.0.0/16`** を割当・ポート 3128 プロキシ・`SSL_CERT_FILE=/run/hatch/egress-tls/ca-bundle.pem`・eBPF リダイレクト・ボディなし `GET/HEAD/OPTIONS` が読取分類・60 分送信上限 2 MiB/単一オリジネータ・5 MiB/ドメイン） | ① `HTTP_PROXY` / `HTTPS_PROXY` / `SSL_CERT_FILE` を全層で正規遵守、② ローカル SearXNG (`127.0.0.1:18888`) のみ `NO_PROXY` 適用、③ SSRF 検証に Sentinel 合成 DNS 適合モードを搭載（公開ドメインの合成 `198.18.0.0/16` のみ許可し、リテラル `198.18.x.y`・`198.19.0.1`・内部 IP は厳格遮断）、④ 検索・閲覧はボディなし `GET` 徹底＋広告/トラッカー/メディア遮断で送信バジェット節約。 |

---

## 2. アーキテクチャ（検索 3 層 × ブラウザ 3 層 × ロスレス分割）

### 2.1 実検索エンジン層（`search_engine.py`）
1. **Tier 0 — ローカル SearXNG（`2026.11.30+ac80ddb03` / AGPL-3.0-or-later）**:
   - Docker・Valkey 不要の独立 venv（`.venv-searxng`）で `127.0.0.1:18888` にオンデマンド起動（`valkey.url: false`, `server.limiter: false`, `server.method: "GET"`, `search.formats: [html, json]`）。
2. **Tier 1 — ゼロ依存内蔵マルチエンジン（並列ボディなし `GET`）**:
   - DuckDuckGo HTML / Wikipedia (ja/en) / GitHub Search API / arXiv Atom / Hacker News Algolia を並列実行し、SearXNG 不在・オフライン制限時でも即座に稼働。
3. **Tier 2 — 任意 BYOK 公式検索 API**:
   - 環境変数（`MUSE_BRAVE_API_KEY`, `MUSE_GOOGLE_CSE_KEY`+`MUSE_GOOGLE_CSE_CX`, `MUSE_KAGI_API_KEY`）をメモリ上のみ参照（ディスク保存・ログ出力禁止）。
4. **統合**: トラッキングクエリ（`utm_*`, `fbclid`, `gclid` 等）を除去した正規化 URL で重複排除し、Reciprocal Rank Fusion ($k=60$) で順位融合。

### 2.2 ハイブリッドブラウザ層（`browser_engine.py`）
1. **Tier 1（高速 HTTP/TLS 抽出）**: 15 秒タイムアウト・10 MiB 上限・`SafeRedirectHandler`（最大 5 ホップ）・指数バックオフ＋ジッター・ドメイン別サーキットブレーカー・PDF 抽出（`pdftotext` / フォールバック）・SPA シェル自動検出。
2. **Tier 2（実 Chromium / Playwright）**: SPA や `--mode browser` 指定時に自動起動。永続隔離プロファイル（`data/browser_profile`, `chmod 700`、Muse `authd` 非接触、`muse-browse profile clear` で即時消去可）、広告/トラッカー/メディア遮断、安全インタラクティブ操作（`click`/`scroll`/`wait`/`fill`/`screenshot`/`pdf`）。
3. **Tier 3（人間引継ぎ）**: Cloudflare Turnstile / reCAPTCHA / hCaptcha / HTTP 401・407・認証壁を検出した場合は即停止し、`status: "HUMAN_HANDOFF_REQUIRED"` でユーザー操作へ引き継ぐ（回避・突破は一切行わない）。

### 2.3 トークン上限対応ロスレス閲覧（`cache.py`）
- 取得した全文・見出しアウトライン（正確な文字オフセット付き）・表・リンク・コードブロックを SQLite WAL（`0600`・上限 512 MiB LRU）へ保存。
- `muse-browse read <page_id> --cursor <offset> --budget compact|standard|deep`、`--section N`、`--view outline|links|tables|code`、および `muse-browse find <page_id> "<query>" [--regex]` により、任意長ページを欠損ゼロで閲覧可能。

---

## 3. セキュリティ脅威モデル（OWASP LLM01 / SSRF / サプライチェーン）

- **OWASP LLM01 間接プロンプトインジェクション対策**: `display:none` / `visibility:hidden` / `opacity:0` / `font-size:0` / オフスクリーン要素・`aria-hidden="true"`・HTML コメント・ゼロ幅文字・Unicode Bidi 制御・Unicode Tag Block（`U+E0000..U+E007F`）を除去し、攻撃パターンを `injection_warnings` として警告。全外部出力を呼出毎のランダム 96-bit nonce 境界（`<<<UNTRUSTED_WEB_CONTENT nonce="..." policy="DATA_ONLY_NEVER_EXECUTE">>>`）で隔離。
- **SSRF 防御（Fail-Close）**: `http`/`https` 以外、URL 内認証情報、内部ホスト名、非グローバル IP（RFC1918 / Loopback / Link-Local / CGNAT / IPv6 ULA / メタデータ `169.254.169.254` / Sentinel `198.19.0.0/30` / リテラル `198.18.0.0/15`）および全リダイレクト先を遮断。
- **両端サプライチェーン検証**: DAYTOOL 側は `scripts/package_cash_drive.py --verify` ＋ `cash_drive_manifest_pin.dart` ＋ `.cdpak` SHA-256 照合、Muse VM 側は `MANIFEST.sha256` 自己検証 ＋ バージョン固定（SearXNG `2026.11.30+ac80ddb03` / Playwright `1.65.2`）。
- **可観測性（ゼロ認証情報）**: `data/diagnostics.jsonl`（`0600`・5 MiB 自動ローテート・任意クエリ SHA-256 匿名化）＋ `muse-browse doctor --json`。
