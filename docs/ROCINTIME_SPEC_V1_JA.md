# Rocin'Time（ロックタイム）v1.0 技術仕様書・実装計画書

DAYTOOL（`io.github.sc8z35a.daytool` / GNU GPL v3.0）内の新規ツール **Rocin'Time（アプリ内呼称：ロックタイム）** の完全アーキテクチャ設計書・フォーマット仕様書・脅威モデル・実装計画書である。

- **中核コンセプト**: 発行から **10年固定（短縮不可）** で解錠されるローカル完結・ゼロ知識型デジタルタイムカプセル。対象はテキスト（UTF-8）・JPEG・動画（MP4/MOV等）、書き出し形式は **一律 ZIP64（Store / Method 0）**。
- **通信・同期境界**: 平文データ・パスフレーズ・鍵・ログを DAYTOOL の Cloudflare Workers 同期（`/v1/sync`）および外部サーバーへ一切送信しない（クラウド同期 0 バイト）。外部通信は公開タイムロックビーコン（`drand quicknet`）の最新ラウンド／対象ラウンド署名（48 B）取得のみとし、2036年の復号時は48 B署名の完全オフライン手動入力にも対応する。
- **動作基準環境（大前提）**: **POCO F7 以上の処理能力（Snapdragon 8s Gen 4 クラス・全8ビッグコア ARMv9・12 GB LPDDR5X・UFS 4.1）および Android 16（API 36）／Android 17（API 37）以降・64bit（`arm64-v8a`）専用**。DAYTOOL ハブ本体の `minSdk = 24` は維持しつつ、Rocin'Time 機能自体は実行時ゲートで API 36+／64bit 環境を前提に最適化する。
- **ストレージ予算**: **JPEG・動画は元ファイル比 `<= 3.0x`、テキストは最大 `<= 30.0x`**（3層適応ジオメトリ［MICRO 4 KiB / STANDARD 64 KiB / LARGE_VIDEO 256 KiB］により、JPEG・動画は全レンジで実質 `2.02x〜2.85x <= 3.0x`、テキストは `>= 10 KiB` で `<= 30.0x` を厳格保証）。

---

## 1. 確定要件と発想（1〜10）の統合マッピング

### 1.1 確定要件サマリー（Q1〜Q35 全A＋新基準環境・発想9〜10・サイズ予算反映）

| 領域 | 確定仕様 |
| :--- | :--- |
| **タイムロック方式** | `drand quicknet`（`bls-unchained-g1-rfc9380`、BLS12-381）をスロット0に採用。将来独立した第2公開／耐量子タイムロック網を追加可能な `timelock_slots[]` 拡張配列をヘッダ定義。非常用物理バイパススロットなし（10年未満解読の抜け道ゼロ）。 |
| **10年固定規則** | 発行時オンライン必須。独立2系統以上の公開リレーから最新ラウンド `R_now` の48 B署名をハードコード済み公開鍵でBLS検証し、`R_unlock = R_now + 105_192_000`（`315,576,000秒 = 365.25日 × 10年`、3秒/ラウンド）をコンパイル時定数で固定加算。 |
| **耐量子・2要素保護** | デフォルトは **2要素AND結合（`K_time` AND `K_user`）**。`K_user` は `Argon2id(m = 512 MiB, p = 8, t適応 2.0〜3.5s)`＋256bit対称鍵（任意でタイムロック単体モードも別ドメイン分離・耐量子限界同意付で選択可）。**ZIP内に `K_user` 単独検証子（Oracle）を一切置かない**（2036年前のパスフレーズ総当たり封殺）。 |
| **ペイロード暗号** | 適応チャンク（4 KiB / 64 KiB / 256 KiB）単位の異種二重AEAD（内層 NIST AES-256-GCM ＋ 外層 RFC 8439 ChaCha20-Poly1305、チャンク別 `chunk_salt`、決定的96bitノンス、全フィールドAAD束縛）。内層TLVアーカイブは無圧縮固定。 |
| **ビット腐敗耐性** | 暗号化後の外層に `reed-solomon-simd`（Leopard-RS `GF(2^16)` / AArch64 NEON）で **100%冗長（`M = K`）** を付与＋大容量帯は **4ストライプ・インターリーブ**（連続64 MiBバースト破損／ファイル全体の任意50%破損から100%復元）＋全シャード暗号ハッシュ＋3重自己記述スーパーブロック。 |
| **外装ZIP64＆破壊耐性** | 外部 `zip` クレート不使用。**Store（Method 0）＋ZIP64専用の最小純Rustコーデック**（約400行・展開/symlink/権限処理コード0行）＋ZIPディレクトリ破損時の**カービング復号モード**。 |
| **メタデータ秘匿・対AI** | 拒否プロンプト・トークン爆弾は非採用。外装には最小検証マニフェスト＋IETF `aipref` 準拠の機械可読ポリシー宣言＋無表情定型 `README_2036.txt` のみ配置。実ファイル名・件数・種別・実サイズは内層へ完全隠蔽し、予算適合型ハイブリッドバケットで外装サイズを量子化（JPEG/動画 `<= 3.0x`・テキスト `<= 30.0x`）。 |
| **2036年長期復元性** | ①ネイティブ単独CLI `rocintime-cli` ②任意同梱 `wasm32-wasip2` 復号コア（**ML-DSA-65＋SLH-DSA［FIPS 205］耐量子二重署名**＋再現可能ビルドSHA-512）③常時同梱の形式仕様書 `SPEC_V1.md` ＋テストベクタ `KAT_VECTORS.json` の3段構え。 |
| **DAYTOOL統合＆Android 16+** | 独立クレート `rust/rocintime_core`（共通暗号/メタ剥離は `rust/daytool_crypto_common` へ無破壊抽出）で Bucket PASS の「完全通信ゼロ」不変条件を厳守。Android 16/17+ 64bit専用（16 KB ELFアライン）、SAF取り込み・`MediaStore.Downloads` 書出・`MediaStore.createDeleteRequest()` 承認削除導線、`Secua Z1` 保護ゲート適用。 |

### 1.2 独自発想（発想1〜10）の段階実装計画

| 発想 | 名称 | 実装フェーズ | v1.0 仕様上の扱い |
| :---: | :--- | :---: | :--- |
| **発想1** | 非復号スクラブ＆自動修復再書出し／オニオン再封印 | **v1.0**（修復実装＋再封印ヘッダ予約） | `Root DEK` 非接触でビット腐敗修復・新品ZIP再書出しを実装。ヘッダに `layer_depth` / `outer_wrap` を先行定義し、将来の耐量子タイムロック外層ラッピングへ非破壊対応。 |
| **発想2** | 自己完結 WASI/WASM 復号コア同梱ZIP | **v1.0** | `wasm32-wasip2`（開発元二重耐量子署名＋再現可能ビルドSHA-512）を既定ON（極小テキストの30倍予算優先時は任意OFF）で同梱。最小権限WASI実行手順を明記。 |
| **発想3** | 時間差エスケープハッチ用マルチスロット構造 | **v1.0**（仕様予約） | 物理紙Shamir（10年未満抜け道）は排除。`timelock_slots[]` に将来独立公開／耐量子ネットワークの10.5年後フェイルセーフスロットを追加可能な構造を予約。 |
| **発想4** | ハニー・デコイ・カプセル（Plausible Deniability） | **v1.0 予約 → v1.1 解禁** | v1.0でヘッダ予約ビットおよびパディング領域のCSPRNG不可識別性を組込。UI・2重リカバリシート・両復号プレビュー確認は v1.1 でオプトイン解禁（v1.0の誤混同ゼロ厳守）。 |
| **発想5** | 3層適応ジオメトリ＆ハイブリッドバケット量子化 | **v1.0** | MICRO（4 KiB）/ STANDARD（64 KiB）/ LARGE_VIDEO（256 KiB）と準対数バケットで、JPEG・動画 `<= 3.0x`・テキスト `<= 30.0x` を厳守しつつ種別・サイズ推測を遮断。 |
| **発想6** | 形式仕様書＋テストベクタ同梱（AI独立再構築復号） | **v1.0** | `SPEC_V1.md`＋`KAT_VECTORS.json` を全カプセル標準同梱。CIで独立Python復号器との100%復元一致を検証。 |
| **発想7** | 端末限定 StrongBox/TEE 保護・記憶リハーサル | **v1.1 拡張** | ZIP外・端末内 Keystore 封印のみの任意機能（既定OFF）。v1.0では攻撃面ゼロを優先し、v1.1の拡張インターフェースのみ設計。 |
| **発想8** | マルチコピー・マージ救出モード | **v1.0** | 劣化コピー複数個を同時読込し、シャードハッシュ単位で健全シャードを合成マージしてからRS-FEC復号する救出モードを実装。 |
| **発想9** | ML-DSA-65 ＋ SLH-DSA（FIPS 205）ハッシュベース耐量子二重署名 | **v1.0** | 同梱WASMおよびマニフェストを格子ベース（ML-DSA-65）と純ハッシュベース（SLH-DSA-SHA2-128s）の異種耐量子二重署名で保護。 |
| **発想10** | UFS 4.1 並列ビット腐敗ヘルスゲージ＆修復シミュレータ | **v1.0** | 全ストライプを並列スキャンして健全シャード率・最小余力ストライプ・連続バースト耐性残量を算出し、ワンタップ新品修復へ繋ぐ診断エンジンを実装。 |

---

## 2. 全体システムアーキテクチャ（DAYTOOL モノレポ統合）

```mermaid
flowchart TD
    HUB["DAYTOOL Hub (Flutter / Riverpod)\nminSdk 24 / targetSdk 36 (Android 16)"]
    GATE["Rocin'Time 実行前提ゲート (Kotlin)\nAPI >= 36 (Android 16+) + 64bit arm64-v8a\nSecua Z1 改ざん/フック/デバッガ保護"]
    UI["Flutter UI (app/lib/features/rocintime/)\nPassSecureKeypad 再利用 / テキスト直接入力\n2036互換スコア診断 / クイズドライラン / スクラブUI"]
    OS["Android 16/17 境界 (Kotlin)\nSAF (ACTION_OPEN_DOCUMENT) / MediaStore.Downloads\nMediaStore.createDeleteRequest() / FGS mediaProcessing"]
    NET["公開ビーコン取得クライアント (Rust/Kotlin)\nHTTPS 複数リレー並列フェイルオーバー\n(Android 17+ Certificate Transparency標準有効)\n※手動48B署名入力時は完全オフライン"]
    CORE["Rust 独立ネイティブコア librocintime_core.so\n(arm64-v8a / x86_64, 16 KB ELFアライン, MSRV 1.85+)\nChrono-PQ暗号 / blsful v4.2+ / RS-FEC 100% / 純Rust ZIP64"]
    COMMON["共有内部クレート rust/daytool_crypto_common\nDualKey (AES-256-GCM + ChaCha20-Poly1305)\nmedia_sanitize (JPEG/MP4/MOV無劣化剥離) / SecureBuf"]
    CLI["2036年独立復号成果物 (同一ソース)\n1) rocintime-cli (Linux/macOS/Windows 静的バイナリ)\n2) decryptor.wasm (wasm32-wasip2 + ML-DSA-65署名)"]

    HUB --> GATE --> UI
    UI -->|"MethodChannel rocintime / EventChannel"| OS
    OS -->|"JNI (最小native関数群)"| CORE
    NET -->|"48B署名 / ラウンド番号のみ"| CORE
    CORE --> COMMON
    CORE -.->|"同一アルゴリズム・同一KAT"| CLI
```

### 2.1 リポジトリ配置（Bucket PASS との厳格分離）

| パス | 役割・不変条件 |
| :--- | :--- |
| `rust/daytool_crypto_common/` | `pass_core` と `rocintime_core` が共有する純粋暗号・無劣化メタ剥離・`SecureBuf` クレート（**ネットワーク依存 0**）。 |
| `rust/pass_core/` | 既存 Bucket PASS 2026（完全オフライン・通信コード 0 行の不変条件を維持）。 |
| `rust/rocintime_core/` | Rocin'Time 専用ワークスペースメンバ。`cdylib`（`librocintime_core.so`）、`bin`（`rocintime-cli`）、WASIターゲット（`decryptor.wasm`）の3出力を単一コードベースから生成。 |
| `app/android/.../rocintime/` | Kotlin 境界（`RocinTimeChannelHandler`・`RocinTimeNativeBridge`・`RocinTimeForegroundService`［`mediaProcessing`＋`onTimeout`実装］・`MediaStore` 書出/削除）。 |
| `app/lib/features/rocintime/` | Flutter 画面・状態管理（作成ウィザード・スクラブ/修復・解錠/マルチコピー救出）。 |
| `scripts/build_rocintime_core.sh` | `arm64-v8a` / `x86_64` の `cargo-ndk` ビルド＋16 KB ELFアライン検証＋`wasm32-wasip2` 再現可能ビルド＋ML-DSA-65 署名検証。 |
| `docs/rocintime/SPEC_V1.md` & `KAT_VECTORS.json` | 形式仕様書および既知回答テストベクタ（ZIP同梱の単一ソース）。 |

- **ライセンス整合**: DAYTOOL本体（GPL-3.0）と完全互換な **MIT / Apache-2.0 / BSD-3-Clause** 依存クレートのみ許可し、`cargo-deny` の CI ゲートで強制する。

---

## 3. 暗号アーキテクチャ：「Chrono-PQ 3層エンベロープ」

### 3.1 ハードコード固定パラメータ（`drand quicknet`）

通信応答のパラメータ差し替え（MITM・偽チェーン誘導）を防止するため、以下をバイナリ内にコンパイル時定数としてハードコード固定する（2026-11-30 一次確認値）：

```text
NETWORK_ID    = "quicknet"
SCHEME_ID     = "bls-unchained-g1-rfc9380"
CHAIN_HASH    = 52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971
GENESIS_TIME  = 1692803367          # 2023-08-23T15:09:27Z (Round 1)
PERIOD_SEC    = 3
PUBLIC_KEY_G2 = 83cf0f2896adee7eb8b5f01fcad3912212c437e0073e911fb90022d3e760183c
                8c4b450b6a0a6c3ac6a5776a2d1064510d1fec758c921cc22b0e17e63aaf4bcb
                5ed66304de9cf809bd274ca73bab4af5a6e9c76a4bc09e76eae8991ef5ece45a (96 B)
LOCK_SECONDS  = 315_576_000         # 365.25 days * 10 years
LOCK_ROUNDS   = 105_192_000         # LOCK_SECONDS / 3 (本番コンパイル時定数)
```

- **リレー優先リスト（並列検証フェイルオーバー）**: `https://api.drand.sh` / `https://api2.drand.sh` / `https://api3.drand.sh` / `https://drand.cloudflare.com` / `https://api.drand.secureweb3.com:6875` ＋ユーザー任意カスタムURL欄。
- **発行時サーキットブレーカー**: 独立した2系統以上のリレーから最新ラウンドを取得し、①両者の48 B BLS12-381署名をハードコード済み `PUBLIC_KEY_G2` で検証 ②両リレーのラウンド差が許容範囲内（例：`<= 20` ラウンド＝60秒）かつ端末時刻との乖離が異常でないことを確認できた場合のみ `R_now = max(R_relay1, R_relay2)` と確定する。検証失敗時はフェイルクローズ（発行中止）。
- **テスト隔離（バックドア防止）**: 本番ビルドには短縮ロック引数を一切持たせない。短縮ラウンドE2Eは `#[cfg(feature = "test-short-lock")]` 配下かつ別ドメイン分離文字列 `ROCINTIME-TESTONLY/v1` に完全隔離し、Release CI で同 feature が含まれないことをビルド検査する。

### 3.2 鍵階層とゼロ・オラクル原則

```mermaid
flowchart LR
    PW["パスフレーズ (PassSecureKeypad / 青・緑判定)\nまたは 256bit リカバリコード"] --> ARGON
    ARGON["Argon2id (RFC 9106)\nm = 512 MiB, p = 8, t = 2.0-3.5s適応\nsalt = kdf_salt (32 B)"] --> K_USER["K_user (32 B)\n※ZIP内に単独検証子なし"]
    SIG["未来ラウンド R_unlock の\n48 B G1署名 (2036年取得)"] --> IBE["BLS12-381 Boneh-Franklin IBE\n(blsful v4.2+ 純Rust / Go tlock互換)\n32 B 秘密 K_time 復号"] --> K_TIME["K_time (32 B)"]
    K_USER --> HKDF["Root DEK (64 B) = HKDF-SHA-512(\n  ikm = K_time || K_user,\n  salt = capsule_salt (32 B),\n  info = domain || manifest_core_hash\n)"]
    K_TIME --> HKDF
    HKDF --> CHUNK["チャンク鍵 (72 B) = HKDF-SHA-512(\n  ikm = Root DEK, salt = chunk_salt (16 B),\n  info = 'RT1/chunk' || u64_be(chunk_idx)\n)"]
    CHUNK --> DUAL["異種二重AEAD\n内層 AES-256-GCM + 外層 ChaCha20-Poly1305"]
```

1. **BLS12-381 IBE（32バイト鍵ラップ・`drand quicknet` 本番48B署名完全互換）**:
   - クレート基盤は Kudelski Security 監査済・`RUSTSEC-2026-0387` 修正済の `blsful` v4.2+（純Rust `bls12_381_plus 0.10` バックエンド、薄い `PairingBackend` トレイト1ファイルへ隔離）。
   - 発行時：CSPRNGから256bitの `K_time`（32 B）を生成し、対象ラウンド `R_unlock` のメッセージ `H_1(SHA-256(u64_be(R_unlock)))`（RFC 9380 `BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_NUL_`）に対して Boneh-Franklin FullIdent CCA安全変換（Fujisaki-Okamoto 変換）で32 Bの `K_time` を直接カプセル化し、`U (96 B G2), V (32 B), W (32 B)` を `timelock_slots[0]` に格納する。なお、Go `drand/kilic` 固有の非標準 `Gt^3` 表現による2036年独立再実装（Python `py_ecc` 等）の互換事故を避けるため、`Gt` シリアライズは標準正規 576 B（12個の `Fp` 48 Bビッグエンディアン：`c0.c0.c0..c1.c2.c1`）、`H2`/`H4` は `SHA-256`、`H3` は `HKDF-SHA-512` 64 Bリトルエンディアン剰余還元に統一した（`docs/rocintime/SPEC_V1.md` 参照）。発行完了直後に `K_time`・乱数 `sigma`・`Root DEK` を `SecureBuf` 上で即ゼロ化する。
   - **検証**: 格納直後に `U` の BLS12-381 G2 部分群妥当性（subgroup check）を検証し、CIで実運用 `drand quicknet` Round 1000 公開48B署名（`b44679b9...`）を用いた本番公開鍵暗号化→実署名復号 KAT（`docs/rocintime/KAT_VECTORS.json`）を必須ゲートとする。
2. **2要素モード（デフォルト）とリカバリシート**:
   - 作成時に CSPRNG で256bitの **Capsule Master User Secret（`K_user`）** を生成し、①ユーザーパスフレーズ由来 `Argon2id(m = 512 MiB, p = 8, t_cal)` の鍵ラップ（二重AEAD）スロットと、②紙出力用の **256bit リカバリコード（Crockford Base32、52文字＋行単位CRC-16/チェックサム）** 由来 `Argon2id` のリカバリースロットの2箇所で `K_user` をラップする。
   - **重要（ゼロ・オラクル原則）**: 従来の金庫のように「パスフレーズ単体で `K_user` ラップの認証タグ（MAC）が検証できる」構造にすると、2027年にZIPを盗んだ攻撃者がパスフレーズをオフライン総当たりできてしまう。そのため、**`K_user` ラップスロット自体も `K_time` でさらに外装暗号化（または `KEK_slot = HKDF(K_time || Argon2id(pw))` でラップ）** する！
     - これにより、2036年に `K_time` が公開されるまで、攻撃者は入力したパスワード候補が正しいか否かを判定するオラクルを1ビットも得られない（**10年間のパスフレーズ総当たり完全封殺**）。
   - **作成時ドライラン強制**: パスフレーズ2回入力（`PassSecureKeypad`＋4段階判定「青/緑」必須）＋リカバリシート表示＋ランダム抽出3ブロックの確認クイズに合格するまでZIP書き出しを実行させない。
3. **タイムロック単体モード（上級者オプトイン）**:
   - `K_user` を使わず、`info = "ROCINTIME/v1/timelock-only" || manifest_core_hash` で `Root DEK` を導出。選択時は「10年後流出時は誰でも復号可／2036年前のCRQC出現時はBLS12-381非耐量子限界の影響を直接受ける」旨の明示チェック同意を強制する。
4. **チャンク異種二重AEAD（`daytool_crypto_common::DualKey`）**:
   - 平文（内層TLVアーカイブ＋ハイブリッド適応バケットパディング）を `256 KiB`（`262,144 B`）固定チャンクへ分割。
   - 各チャンク `i` にランダム `chunk_salt[16]` を生成し、`DualKey`（`K_aes[32] || K_chacha[32] || prefix[8]`）を導出、決定的96bitノンス `prefix[0..4] || u64_be(i)` / `prefix[4..8] || u64_be(i)` を使用。
   - `AAD = "RTIME1\0\0" || capsule_id[16] || layer_depth(u8) || u64_be(i) || is_final(u8) || u32_be(plain_len)` を内層AES-256-GCMおよび外層ChaCha20-Poly1305の双方へ束縛し、並べ替え・切り詰め・差し替え・レイヤダウングレードを検出する。

---

## 4. コンテナ・ビット腐敗（100% FEC）・ZIP64 完全仕様

### 4.1 外装 ZIP64 構造（Store Method 0 専用・外部 `zip` クレート不採用）

外部 `zip` クレート（2026年の `RUSTSEC-2026-0367〜0429` 系抽出脆弱性および MSRV 1.89 衝突）を完全排除するため、**PKWARE APPNOTE v6.3.10 準拠の Store（Method 0）＋ZIP64 最小純Rustライタ／リーダ（約400行）** を `rocintime_core` 内に実装する。シンボリックリンク・外部属性・圧縮展開は読み書きともに全面拒否する。

| ZIP64 内エントリ名 | 必須 | 内容・目的 |
| :--- | :---: | :--- |
| `manifest.json` | 必須 | 最小検証メタ（バージョン、解錠UTC・`R_unlock`、`quicknet` chain_hash、FECジオメトリ、Merkleルート、IETF `aipref` ポリシー宣言、WASM署名・SHA-512）。元ファイル名・件数・種別は含まない。 |
| `capsule.rtime` | 必須 | 単一暗号化＋100% RS-FEC＋4ストライプインターリーブ＋3重スーパーブロック構成の本体バイナリ（連続非圧縮配置）。 |
| `SPEC_V1.md` | 必須 | 発想6：バイトオフセット・暗号数式・FEC手順を完全記述した自己完結形式仕様書。 |
| `KAT_VECTORS.json` | 必須 | 発想6：ダミー鍵・ダミー署名から期待出力SHA-512までを含む既知回答テストベクタ。 |
| `decryptor.wasm` | 任意（既定ON） | 発想2：`wasm32-wasip2` 再現可能ビルド復号モジュール（開発元 ML-DSA-65 署名検証対象）。 |
| `README_2036.txt` | 必須 | 無表情・定型文面の2036年復号ガイド（48 B署名取得先・WASI最小権限実行コマンド・独立再構築手順）。 |

- **IETF `aipref` 準拠ポリシー宣言（`manifest.json` 内）**: 拒否プロンプトやトークン爆弾を置かず、中立構造化フィールド `ai_preferences: { "standard": "ietf-aipref-draft", "before_unlock_utc": "no-ai-training, no-automated-analysis", "after_unlock_utc": "owner-authorized-decryption-assist-allowed" }` のみを記録する。

### 4.2 `capsule.rtime` バイナリレイアウト（100% RS-FEC × 4ストライプ・インターリーブ）

```text
[ Superblock Copy #0 (Offset 0, 64 KiB, Magic + Inner RS(16,16) + SHA-512) ]
[ Super-Stripe #0 .. #(S-1) ]
  各 Super-Stripe = 4つの論理 FEC ストライプ (Stripe 0..3) をインターリーブ配置:
    - 各 Stripe: K = 64 データシャード + M = 64 パリティシャード (計 128 シャード)
    - シャードサイズ: 262,208 B (64 B 整列済みの Dual-AEAD チャンクレコード 1 個分)
    - インターリーブ順:
        [S0_shard0, S1_shard0, S2_shard0, S3_shard0, S0_shard1, ..., S3_shard127]
    - Super-Stripe 末尾: Shard Hash Table (4 × 128 × 32 B = 16 KiB BLAKE3/SHA-256)
      ※ハッシュテーブル自体を 3重複製 (TMR: 48 KiB) + Super-Stripe Merkle Root 束縛
[ Superblock Copy #1 (ファイル中央, 64 KiB) ]   ※大ファイル時自動挿入
[ Superblock Copy #2 (EOF 直前, 64 KiB) ]
```

1. **ビット腐敗修復能力（`< 3.0x` 予算の最大活用）**:
   - 各 16 MiB 論理ストライプに **等倍 16 MiB パリティ（`M=64`：100%冗長）** を付与し、さらに **4ストライプ単位（元データ 64 MiB ＋ パリティ 64 MiB ＝ 128 MiB Super-Stripe）でインターリーブ配置**する。
   - **連続バースト破損耐性**: 128 MiB Super-Stripe 内のどこに **最大 64 MiB の連続ゼロ破壊・ランダム化・セクタ不良** が起きても、4ストライプそれぞれ最大 16 MiB（64シャード）ずつの消失に分散されるため **100% バイト完全修復** する。
   - **散在破損耐性**: カプセル全体の **任意の50%** がビット腐敗しても修復可能（`reed-solomon-simd` 必須条件に従い、各シャードを32 Bハッシュ検証し、1ビットでも不一致なら即「消失（Erasure）」として除外してからデコーダへ投入）。
2. **ZIPヘッダ破損時カービング復号モード**:
   - `capsule.rtime` は Store（無圧縮）で格納されているため、ZIP Central Directory が破壊されて通常解凍不能になっても、`.zip` ファイルを 4 KiB 境界でスキャンして 16 B同期マジック `RTIME1_SUPERBLK!` を持つ3重スーパーブロックのいずれか1つを発見すれば、ZIP構造を完全にバイパスして 100% 復号・救出できる。
3. **マルチコピー・マージ救出モード（発想8）**:
   - 劣化コピー2個以上を同時入力すると、全コピーの同一 Super-Stripe／シャード番号ごとに32 Bハッシュを照合し、**いずれか1コピーにでも健全シャードが残っていれば合成採用**した上で `reed-solomon-simd` 修復を行う。2コピーがそれぞれ別領域で75%破損（単体では両方復号不能）していても、合計50%の健全シャードが揃えば 100% 復元する。
4. **オニオン再封印＆非復号スクラブ（発想1）**:
   - スーパーブロックに `layer_depth: u8`（v1.0は `0`）、`outer_wrap_spec`（将来予約）、`timelock_slots[]`（v1.0は `len=1`、`quicknet` のみ）、`decoy_slot_flags`（発想4 v1.1予約）を配置。
   - スクラブ実行時はパスワードも未来署名も不要で、全シャードハッシュ検証→破損シャード自動RS再計算→健全な新品ZIP64への非復号再書き出しを行う。

### 4.3 3層適応ジオメトリ＆ハイブリッドバケット量子化（JPEG・動画 `<= 3.0x`／テキスト `<= 30.0x` 厳格保証）

- **内層 TLV 仮想アーカイブ（無圧縮）**: `[entry_type(text/jpeg/video) | utf8_name | mime | orig_len | raw_bytes | sha256]` を連結し、末尾に CSPRNG パディングを付加する。
- **3層適応ジオメトリ（全層で100% RS-FEC `M = K` を維持しつつ小〜大メディアの予算を超過しない設計）**:
  - **Tier 0（`MICRO`: `S <= 1 MiB`）**: チャンク `4 KiB`（暗号化後 `4,160 B`）、スーパーブロック `4 KiB × 3 = 12 KiB`、インターリーブ `1`。
    - **テキスト専用カプセル**: バケット上限を `min(max(16 KiB, ceil_pow2(S)), floor(S * 28 / 2))` に制限し、100% FEC＋最小同梱物込みで **`>= 10 KiB` のテキストは厳格 `<= 30.0x`**（`< 10 KiB` 極小テキストは `decryptor.wasm` 任意OFF時に最小暗号ヘッダ下限 `~20–40 KiB`）。
    - **JPEG 含む `<= 1 MiB` メディア**: 準対数バケット（`32 / 64 / 96 / 128 / 192 / 256 / 384 / 512 / 768 KiB / 1 MiB`、最大パディング `<= 1.33x`）により **`>= 100 KiB` JPEG でも総サイズ `~2.15x〜2.85x <= 3.0x`**。
  - **Tier 1（`STANDARD`: `1 MiB < S <= 64 MiB`）**: チャンク `64 KiB`（暗号化後 `65,600 B`）、論理ストライプ最大 `K=64, M=64`（`4 MiB + 4 MiB`）、`4` ストライプ・インターリーブ（連続バースト耐性最大 `16 MiB`）、スーパーブロック `16 KiB × 3`。各オクターブ4分割の準対数バケット（最大パディング `<= 1.33x`）→ 100% FEC込み総サイズ **`~2.02x〜2.80x <= 3.0x`**。
  - **Tier 2（`LARGE_VIDEO`: `S > 64 MiB`）**: チャンク `256 KiB`（暗号化後 `262,208 B`）、論理ストライプ `K=64, M=64`（`16 MiB + 16 MiB`）、`4` ストライプ・インターリーブ（連続バースト耐性 **`64 MiB`**）、スーパーブロック `64 KiB × 3`。
    - `64 MiB < S <= 128 MiB`: `16 MiB` 刻み（最大 **`~2.51x <= 3.0x`**）
    - `128 MiB < S <= 512 MiB`: `32 MiB` 刻み（最大 **`~2.51x <= 3.0x`**）
    - `512 MiB < S <= 2 GiB`: `128 MiB` 刻み（最大 **`~2.51x <= 3.0x`**）
    - `S > 2 GiB`: `256 MiB` 刻み（10 GiB動画で **`~2.02x〜2.05x <= 3.0x`**）

---

## 5. POCO F7（Android 16/17+）並列パイプライン＆デメリット解消評価

### 5.1 最新環境・`< 3.0x` 予算前提によるデメリット解消と性能向上の定量的評価

| 項目 | 従来前提（API 24+ / 1.21x） | 新前提（POCO F7+ / Android 16+ / `< 3.0x`） | 効果 |
| :--- | :--- | :--- | :--- |
| **ビット腐敗耐性（FEC）** | 20.3%（`K=64, M=13`）、連続破損 `13 MiB` | **100%（`K=64, M=64`）、4ストライプ連続破損 `64 MiB`・任意50%破壊から復元** | **耐障害性約5倍** |
| **Argon2id 計算飽和強度** | `m = 256 MiB, p = 4` | **`m = 512 MiB, p = 8`（LPDDR5X + 全8ビッグコア）** | **総当たりメモリ帯域コスト2倍** |
| **32bit / レガシーAPI負債** | `armeabi-v7a`・API 24–29削除分岐あり | **64bit `arm64-v8a` 専用・API 36+ 前提でレガシー分岐0** | **ビルド/検証工数・APK大幅削減** |
| **Android 16/17 セキュリティ** | 個別対応が必要 | **16 KBページ必須対応（2027-02-01 Play義務）・Android 17 CT標準ON・Safer Native DCL—C 適合** | **OS層防御の自動底上げ** |
| **処理速度＆リードバック検証** | 単一/少数スレッド・長待機 | **6並列パイプライン（AES-CE + NEON + UFS 4.1）** | **待機時間大幅短縮** |

### 5.2 `[仮定試算]` POCO F7（Snapdragon 8s Gen 4 / 12 GB LPDDR5X / UFS 4.1）での性能・容量

- **仮定値**: 入力動画 `1.00 GiB` および `10.00 GiB`、チャンク `256 KiB`、`K=64, M=64`（100% FEC）、4ストライプ・インターリーブ（1 Super-Stripe ＝ 元64 MiB ＋ パリティ64 MiB ＝ 128 MiB）、6スレッド並列実効スループットを保守仮定：Dual-AEAD 並列 `~900 MiB/s`、RS-FEC NEON 並列 `~2,000 MiB/s`、UFS 4.1 持続シーケンシャル書込 `~800 MiB/s`・読込 `~1,500 MiB/s`（熱スロットリング係数込みで長時間は書込 `~500 MiB/s` 仮定）。
- **1.00 GiB 動画**:
  - 書き出しZIPサイズ：`1.00 GiB`（256 MiB境界整合）× `2.0005`（100% FEC＋チャンクヘッダ）＋同梱物 `< 1 MiB` ≒ **`2.01 GiB`（2.01倍 `< 3.0x`）**
  - ピークRAM：1 Super-Stripe 作業領域 `128 MiB` ＋ 並列I/Oリングバッファ `~64 MiB` ＝ **約 `192〜220 MiB`（12 GB RAM の 1.8% 未満、10 GiB動画でも定数）**
  - 所要時間：`Argon2id 512 MiB (約2.5s) + 暗号化/FEC/書込 (2.01 GiB / 800 MiB/s ≒ 2.6s) + 全量リードバック検証 (2.01 GiB / 1500 MiB/s ≒ 1.4s)` ≒ **約 7〜12 秒**
- **10.00 GiB 動画**:
  - 書き出しZIPサイズ：≒ **`20.05 GiB`（2.01倍 `< 3.0x`）**（事前空き容量チェック：必要サイズ＋1 GiB余裕）
  - 所要時間（サーマルスロットリング込み保守計算）：`Argon2id (2.5s) + 書込 (20.05 GiB / 500 MiB/s ≒ 41s) + リードバック検証 (20.05 GiB / 1200 MiB/s ≒ 17s)` ≒ **約 60〜90 秒**（Android 15/16+ `mediaProcessing` 6時間制限の `< 0.5%`）。
- **サーマル＆中断安全制御**: `PowerManager.getCurrentThermalStatus()`（Android API 29+）を監視し、`THERMAL_STATUS_MODERATE` 以上で並列ワーカー数を `6 → 3 → 2` へ動的スロットルし、完了済み Super-Stripe ごとに暗号化済み `.resume` チェックポイントを記録（平文 0 B）。`Service.onTimeout()` 受信時は安全に現在 Super-Stripe 完了または破棄後に数秒以内で `stopSelf()` する。

---

## 6. STRIDE 脅威モデル＆残存リスク境界

| STRIDE | 想定脅威 | v1.0 設計上の防御策 |
| :--- | :--- | :--- |
| **Spoofing（なりすまし）** | 偽 `drand` リレーによる偽公開鍵・偽ラウンド返却／改ざん `decryptor.wasm` 実行 | `quicknet` 96 B G2公開鍵＆`chain_hash` ハードコード固定＋全応答BLS検証。同梱WASMはML-DSA-65署名検証＋`SPEC_V1.md`独立再構築脱出路。 |
| **Tampering（改ざん）** | チャンク入替・切り詰め・レイヤダウングレード・ZIP破損・ビット腐敗 | 全チャンク異種二重AEAD＋全フィールドAAD束縛。100% RS-FEC＋4ストライプインターリーブ＋3重スーパーブロック＋カービング復号＋書き出し直後全量リードバック検証。 |
| **Repudiation / Clock Attack** | 発行時の端末OS時計巻き戻しによる早期解錠カプセル偽造 | 発行時オンライン必須＋独立2リレーの署名検証済み最新ラウンドへ固定定数 `105,192,000` 加算（端末時計非依存）。 |
| **Information Disclosure** | 2036年前CRQCによるBLS破綻・2027年流出ZIPからのパスフレーズ総当たり・AIメタデータ推論・原本クラウド残存 | 2要素AND結合（対称256bit＋Argon2id 512 MiB）＋**ゼロ・オラクル原則（2036年前総当たり封殺）**＋ハイブリッド適応バケット＋テキスト直接インメモリ入力＋EXIF/MP4無劣化剥離＋`MediaStore.createDeleteRequest()` 削除導線＋同期0バイト。 |
| **Denial of Service** | 巨大動画によるOOM・Android 15+ FGS強制停止・ZIP爆弾・悪性WASM | 定数RAM（~220 MiB）ストリーミング＋`onTimeout`実装＋`.resume`再開＋無圧縮Store専用純Rust ZIP64（展開爆弾ゼロ）＋WASI最小権限実行。 |
| **Elevation of Privilege** | `zip` クレートsymlink/SUID権限昇格・ネイティブコード動的実行（DCL） | 外部 `zip` クレート不採用・読み取り専用静的 `.so`（Android 17 Safer Native DCL—C 準拠）・`Secua Z1` フック/デバッガ保護。 |

### 物理・数学的にゼロ化できない残存リスク（明示受容境界）
1. **League of Entropy 完全解散・鍵破棄**: `Q17:A`（抜け道ゼロ）との二律背反。2036年以前に `quicknet` が完全消滅し鍵シェアが破棄された場合、復号不能。
2. **タイムロック単体モードの非耐量子性**: ユーザーが任意で2要素をOFFにした場合、2036年前のCRQC出現時に BLS12-381 が破られ得る。
3. **2要素鍵（パスワード＋紙リカバリシート）双方の完全紛失**: ゼロ・オラクル＋抜け道排除設計上、復旧不可。
4. **発行前の既アップロード原本・再封印前の既流出ZIP**: 事後的な暗号化・再封印はすでに流出したコピーへ遡及しない。
5. **単一コピーで50%（または連続64 MiB）を超える物理破損**: 複数コピー保管＋発想8（マルチコピー・マージ救出）で運用緩和。

---

## 7. 品質保証・テスト戦略・CIゲート

| ゲート区分 | 必須検証項目 |
| :--- | :--- |
| **暗号 KAT（既知回答テスト）** | RFC 9106（Argon2id）、NIST GCM（AES-256-GCM）、RFC 8439（ChaCha20-Poly1305）、NIST ACVP（ML-DSA-65）、および **Go公式 `drand/tlock` 生成バイナリとのバイト一致クロスKAT**。 |
| **3者独立クロス復号 E2E** | `rocintime_core`（Rust）生成カプセルを、①`rocintime-cli` ②`decryptor.wasm`（Wasmtime上）③`SPEC_V1.md`＋`KAT_VECTORS.json` のみから実装した独立Pythonリファレンス復号器 の3者すべてで100%復元一致検証。 |
| **実ネットワーク短縮ラウンド試験** | `#[cfg(feature = "test-short-lock")]`（別ドメイン分離）＋ `drand quicknet-t` テストネットで、発行→15秒待機→実署名取得→復号の実機E2Eテスト。ReleaseビルドCIで同feature完全排除を検証。 |
| **プロパティベース破壊試験** | ①任意50%シャード破壊からの100%復元 ②64 MiB連続バースト破壊からの100%復元 ③51%破壊・AAD 1ビット改ざん・切り詰めの確実なエラー拒否 ④ZIPヘッダ全破壊からのカービング100%復元 ⑤2コピー各75%非重複破壊からのマージ救出100%復元。 |
| **Android 16/17 ＆サプライチェーン** | `arm64-v8a` / `x86_64` の **16 KB ELFアライン検証**（`llvm-objdump`＋`zipalign -c -P 16`）、`cargo fmt`、`clippy -D warnings`、`cargo-audit`、`cargo-deny`（MIT/Apache-2.0/BSD-3-Clause強制）、`cargo-auditable` SBOM埋込確認。 |

---

## 8. 実装ロードマップ（Phase 0〜Phase 5）

- **Phase 0（共通基盤抽出 — 実装済）**: `rust/pass_core` から `DualKey`・`media_sanitize`・`SecureBuf` を `rust/daytool_crypto_common` へ無破壊抽出し、`pass_core` 既存全テスト（67単体＋4 NIST ACVP KAT）の100%維持を確認。
- **Phase 1（暗号＆フォーマットコア `rust/rocintime_core` — 実装済）**: `blsful` v4.2+ による `drand quicknet` 互換32 B鍵ラップ、ゼロ・オラクル2要素鍵導出（Argon2id 512 MiB）、100% RS-FEC（`reed-solomon-simd`）× 4ストライプ・インターリーブ、Store専用純Rust ZIP64、カービング復号、マルチコピー・マージ救出、ML-DSA-65＋SLH-DSA二重PQC署名、全量リードバック検証を実装。
- **Phase 2（2036年長期復元資産＆3者クロス検証 — 実装済）**: 定数RAMストリーミングエンジン（`src/streaming.rs`）、`rocintime-cli`、`rocintime_wasm.wasm`（`wasm32-wasip2`）、`docs/rocintime/SPEC_V1.md`、`docs/rocintime/KAT_VECTORS.json`、独立Pythonリファレンス復号器（`scripts/ref_decryptor.py`）および `.github/workflows/ci.yml` の `rocintime_core` CIゲートを構築。
- **Phase 3（Android 16/17 Kotlin 境界＆16 KB ネイティブビルド — 実装済）**: `src/jni_bridge.rs`、`scripts/build_rocintime_core.sh`（`arm64-v8a` / `x86_64`, 16 KBアライン検証＋`--wasm`）、API 36+ / 64bit / `Secua Z1` 実行時ゲート（`RocinTimeGatePolicy.kt`）、マルチリレーHTTPSビーコンクライアント（`RocinTimeBeaconClient.kt`）、SAF／`MediaStore.Downloads`／`MediaStore.createDeleteRequest()`（`RocinTimeStorageHelper.kt`）、`RocinTimeForegroundService`（`mediaProcessing`＋`onTimeout`＋熱監視）、R8 `-keep` ルール（`proguard-rules.pro`）および Kotlin 単体テスト（`RocinTimePolicyTest.kt`）を実装。
- **Phase 4（Flutter UI＆作成安全フロー — 実装済）**: ハブ統合（`hub_screen.dart` / `app.dart`）、テキスト直接インメモリ入力、2036年長期コーデック互換スコア診断、`PassSecureKeypad`＋4行リカバリーシート＋3ブロック確認クイズドライラン＋画面消去、並列ビット腐敗ヘルスゲージ＆非復号スクラブ修復UI、解錠・手動48 B署名入力・マルチコピー救出UIおよびウィジェット/単体テスト（`rocintime_screen_test.dart`）を実装。
- **Phase 5（定数RAM 3者クロス統一・オフラインPQC鍵儀式・POCO F7実機検証準備 — 実装済／実機計測待ち）**: `rocintime-cli`・`rocintime_wasm.wasm` の `streaming.rs` 定数RAM統一＋`--recovery-file`＋マルチコピー対応（発想13）、サイズ予算連動の署名済 `decryptor.wasm` 自動同梱＆オフライン二重PQC鍵儀式スクリプト `scripts/rocintime_pqc_ceremony.sh`（発想12・Q39）、POCO F7 実機検証ハーネス `scripts/poco_f7_bench_and_e2e.sh` ＆ `docs/rocintime/POCO_F7_VERIFICATION_RUNBOOK.md`（Q41）、および Wasmtime を含む3者独立クロス復号＋Android 16 KB NDK＋Kotlin 単体テストの CI ゲート（`.github/workflows/ci.yml`）を整備。
- **v1.1 拡張（予約フック解禁）**: 発想4（デコイ鍵スロット：色分け2種リカバリシート＋両復号プレビュー必須化）、発想7（端末限定 StrongBox/TEE 記憶リハーサル・既定OFF）、アプリ内カメラ直接撮影ゼロ痕跡封入。
