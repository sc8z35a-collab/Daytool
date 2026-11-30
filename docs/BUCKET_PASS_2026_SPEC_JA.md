# Bucket PASS 2026（PASS）仕様書・運用手順書

DAYTOOL のハブから開く、完全オフライン・ゼロ知識型の金庫ツール **Bucket PASS 2026**（画面上の表記は **PASS**）の実装仕様です。設計の元になった計画書の内容のうち、実装で変えた点・実機でしか確かめられない点は「12. 残存リスクと実装上の制約」にまとめています。

- PASS は通信しません。DAYTOOL のクラウド同期（`/v1/sync`）にも PASS のデータは一切含まれません（同期 0 バイト）。
- ハブには DAYTOOL 本体のクラウド同期を止めるトグル（`hub_cloud_sync_toggle`）も追加しています。
- 対象: Android 7.0（API 24）以上。推奨基準端末は POCO F7（計画書の想定）。

---

## 1. 4 つの柱

| 柱 | 内容 |
| :--- | :--- |
| 強固な認証と 4 段階判定 | マスターパスワード・バックアップ用パスフレーズは 12〜24 文字の半角英大文字・英小文字・数字・記号（4 種すべて必須、スペース・全角不可）。内蔵判定機関が赤「危険」／オレンジ「ブロック対象」／青「OK」／緑「完全OK」をリアルタイム表示し、赤・オレンジは登録できません。 |
| 耐量子ハイブリッド多重暗号 | ハードウェアペッパー（StrongBox 優先、なければ TEE）＋ Argon2id → ML-KEM-1024 + X25519 ハイブリッド鍵ラップ → 内層 AES-256-GCM ＋ 外層 RFC 8439 ChaCha20-Poly1305 の二重 AEAD。 |
| 3 機能と即時ロック | パスワード格納・メディア格納・刻印ログ。画面を離れた瞬間にロックし、3 回の誤入力ごとに 20 → 40 → 80 → 160 分のロックアウト（単調時計）。 |
| 周辺コンポーネントの強化 | 独自キーパッド、IME ガード、独自ファイルブラウザ、メモリ内動画再生、音声保護、画像キャッシュ回避、PASS 専用の選択メニューなど（「3. 周辺コンポーネント 8 種」）。 |

---

## 2. 全体構成

```mermaid
flowchart TD
    UI["Flutter UI（Dart / Riverpod）\nPassShellScreen・各画面・キーパッド"]
    GATE["PASS 厳格ゲート（Kotlin）\nテッペキ 16 層の結果を PASS ではブロックに昇格"]
    OS["Android 境界（Kotlin）\nKeystore（StrongBox / TEE）・単調時計・30 秒クリップボード\n独自ファイルブラウザ・Media3 DataSource・音声出力監視"]
    RUST["Rust ネイティブコア libpass_core.so（16 KB アライン）\nArgon2id・ML-KEM-1024 / X25519・AES-256-GCM・ChaCha20-Poly1305\nML-DSA-65・刻印ログ・判定機関・メタデータ剥離・バックアップ・アンチタンパ"]
    DISK["アプリ専用領域 files/pass_vault/\nvault_header.bin・secrets.vdb・blobs/*.vp26・log_chain.db ほか"]

    UI -->|"MethodChannel pass_vault / EventChannel pass_events"| GATE
    GATE --> OS
    OS -->|"JNI（12 関数のみ）"| RUST
    RUST --> DISK
    UI -.->|"即時ロック（pause / フォーカス喪失 / 画面オフ / 10 分 / 戻る 2 回）"| OS
    OS -.->|"nativeLockAndZeroize()"| RUST
```

| 層 | 主なファイル |
| :--- | :--- |
| Rust コア | `rust/pass_core/`（`api`・`crypto`・`kdf`・`pqc`・`vault`・`password_judge`・`log_chain`・`media_sanitize`・`media_job`・`backup`・`anti_tamper`・`secure`・`jni_bridge`） |
| Android | `app/android/app/src/main/kotlin/io/github/sc8z35a/daytool/pass/`（`PassVaultChannelHandler`・`jni/PassNativeBridge`・`internal/*`）、`MainActivity`（ロックのフック） |
| Flutter | `app/lib/features/pass/`（`data`・`state`・`presentation`） |
| ビルド | `scripts/build_pass_core.sh`（cargo-ndk ＋ 16 KB 検査）、`scripts/update_attestation_snapshot.py` |

JNI 境界は `PassNativeBridge` の 12 個の `native` 関数だけです（R8 の `-keep` もこのクラスの `native` メソッドのみ）。Rust 側からアプリのクラスを名前で呼び戻すことはありません。

---

## 3. 周辺コンポーネント 8 種のセキュリティ境界

| # | コンポーネント | 独自実装の範囲 | OS に依存する境界と対策 |
| :-: | :--- | :--- | :--- |
| 1 | 独自セキュアキーパッド（`PassSecureKeypad`） | マスターパスワード・パスフレーズ・リカバリーコード・保護文字列の入力は 100% 独自（OS IME を通らない）。配列は固定のまま、表示ごとに位置・余白・キー幅を数 mm ずらして皮脂痕を分散。キーの拡大表示・音・振動なし。 | 日本語のメタデータや `.txt` / `.md` 編集だけ標準 IME を使用。`PassSecureTextField` が学習・予測・自動修正・自動入力・スペルチェックをすべて無効化し、入力欄の上に使用中のキーボード名と検証結果を常に表示。プリインストール（システム署名）以外の IME では入力欄を読み取り専用にします。 |
| 2 | 独自ファイルブラウザ（`PassFileBrowser`） | 走査・フィルタ・マジックバイト確認は 100% 独自。SAF ピッカーを開かないので、選択中にロックされず「最近使ったファイル」にも残りません。 | 対象は共有ストレージ（平文領域）。`StorageManager` の公式ボリューム（内部・SD・USB OTG）だけを列挙し、正規パス化・シンボリックリンク循環検知・深さ上限で外へ出られないようにしています。削除・移動・リネームはできず、復号エクスポートは連番の新規ファイル作成のみ。「すべてのファイルへのアクセス」の許可が必要です。 |
| 3 | 動画のストリーミング復号再生 | 復号とデータ供給（Media3 の `DataSource`）は Rust コアからメモリへ直接（一時ファイル 0 バイト）。FLAG_SECURE の画面上のテクスチャに描画。 | デコードは OS のメディアプロセス（MediaCodec）。音声はアプリ全体で `allowAudioPlaybackCapture=false`、再生は `ALLOW_CAPTURE_BY_NONE`。MediaSession・ロック画面表示なし。再生開始時は常にミュート、イヤホン未接続でのミュート解除は確認を出し、イヤホンが外れたら自動で一時停止＋ミュート。設定で AOSP ソフトウェアデコーダー（`isSoftwareOnly && !isVendor`）を優先できます。 |
| 4 | 画像ビューア・暗号化サムネイル（`PassSecureImage`） | 復号した画像は Flutter の `ImageCache` に登録せず、表示サイズに縮小デコードして描画。 | ロック・画面終了時に `ui.Image.dispose()`、`imageCache.clear()`・`clearLiveImages()`、復号バイト列のゼロ埋めを同期実行します。 |
| 5 | `.txt` / `.md` プレビューと直接編集 | 復号・編集・再暗号化はメモリ内で完結（下書きファイルなし）。保存していない変更は戻る操作で確認を出します。 | 入力は #1 の `PassSecureTextField`。ロック時に編集バッファを消去。 |
| 6 | 4 段階判定機関・緑パスワード生成器（Rust `password_judge`） | 100% 独自・完全オフライン（外部 API 通信なし）。入力バッファは判定直後にゼロ化。 | 個人の禁止語はソルト付き SHA-256 のハッシュだけを金庫内に暗号化保存（一覧表示不可）。 |
| 7 | Rust コア（`libpass_core.so`） | 暗号・剥離・鍵管理・ログ検証は 100% Rust。鍵は `mlock` した領域（`SecureBuf`）に置き、使い終わりとロック時にゼロ化。 | ハードウェアペッパー・ログの ECDSA 署名・状態封印だけ Android Keystore（StrongBox / TEE）を使用。`/proc` の読み取りは直接システムコール、`PR_SET_DUMPABLE=0`。 |
| 8 | 暗号化バックアップ（`.bpass26`） | 独自形式。Google 自動バックアップ・DAYTOOL 同期から切り離し。 | マスターパスワード＋専用パスフレーズの二重認証、作成前の再入力ドライラン、SHA-256 重複排除の統合、ログは別系統アーカイブ。 |

---

## 4. 鍵階層と暗号方式

```mermaid
flowchart LR
    PW["マスターパスワード\n（判定 青 / 緑）"] --> KDF
    HW["Keystore HMAC 鍵 pass_hw_pepper_v1\n（StrongBox / TEE、取り出し不可）"] -->|"hw_salt の HMAC = ペッパー"| KDF
    KDF["Argon2id（RFC 9106）\nペッパーは秘密値 K\nm ≤ 256 MiB・t は端末で調整・p = 4"] -->|"KEK 512 bit"| SLOT
    SLOT["主スロット\nML-KEM-1024 + X25519 ハイブリッド鍵ラップ"] --> DEK["Root DEK 512 bit\n（mlock・ロックでゼロ化）"]
    DEK --> ITEM["アイテム鍵 HKDF-SHA-512\n(file_salt, uuid)"] --> CHUNK["チャンク鍵 HKDF-SHA-512\n(chunk_salt, 番号)"]
    CHUNK --> A1["内層 AES-256-GCM"] --> A2["外層 ChaCha20-Poly1305（RFC 8439）"] --> BLOB[".vp26 レコード"]
```

- **KDF**: 初回セットアップで端末を計測し、2.0〜3.5 秒に収まるよう Argon2id の `t` を決めます。`m` は最大 256 MiB で、空き RAM の 1/4 を超えない範囲（最低 64 MiB）。作業メモリは導出直後にゼロ化します。
- **ペッパー**: Keystore の HMAC-SHA256 鍵（`setUnlockedDeviceRequired`）で `hw_salt` を MAC した 32 バイト。Argon2id の秘密値 `K` に入るため、端末の外では総当たりできません。
- **ハイブリッド鍵ラップ**: ML-KEM-1024（FIPS 203）と X25519（RFC 7748）の共有秘密を、両方の暗号文・公開鍵を含むトランスクリプトと一緒に HKDF-SHA-512 で結合します。どちらか一方が破られなければ安全です。
- **二重 AEAD**: チャンクごとにランダムな `chunk_salt` から鍵を導出し、ノンスは `プレフィックス || u64 チャンク番号` の決定的 96 bit。同じ鍵とノンスの組は二度と使われません（中断後の再暗号化でも新しい `chunk_salt`）。
- **AAD**: `magic || version || item_uuid || u64 番号 || 最終フラグ || 格納長` を両層に結合し、並べ替え・切り詰め・別ファイルからの差し替えを検出します。
- **リカバリーコード**: Crockford Base32 の 25 文字（125 bit、`XXXXX-XXXXX-XXXXX-XXXXX-XXXXX`）。ペッパー付き Argon2id で別スロットに Root DEK をラップ。1 回使うと新しいコードに置き換わります。
- **署名**: ヘッダは ML-DSA-65（FIPS 204）で署名し、さらに Keystore の HMAC 鍵 `pass_state_seal_v1` で封印します。

---

## 5. ファイル形式（`files/pass_vault/`）

| ファイル | 内容 |
| :--- | :--- |
| `vault_header.bin` | `magic "BPASS26\x01" \| version \| flags \| Argon2 m,t,p \| hw_salt \| kdf_salt \| attestation_genesis_hash \| vault_id \| created_at \| 主スロット \| リカバリースロット \| ML-DSA-65 公開鍵`＋ML-DSA-65 署名（3,309 B）＋HMAC（32 B） |
| `secrets.vdb` | 索引（パスワード項目・メディア記録・アーカイブ一覧・設定）。`.vp26` コンテナで暗号化 |
| `blobs/<uuid>.vp26` | メディア本体・サムネイル |
| `blobs/<uuid>.vp26.resume` | 中断した取り込みの完了済み暗号化チャンクだけ（平文 0 バイト） |
| `log_chain.db` / `log_checkpoints.db` | 刻印ログと Merkle チェックポイント |
| `archives/<id>/` | バックアップから復元したログ（別系統・読み取り専用） |
| `pass_state.seal` | ロックアウト状態・ログ先頭・単調時計などの HMAC 封印ファイル（巻き戻し検知用） |

### `.vp26` コンテナ

```text
header (64 B):  magic "VP26BPAS" | version u16 | flags u16 | chunk_size u32 | item_uuid [16] | file_salt [32]
record:         chunk_salt [16] | flags u8 (bit0 = final) | stored_len u32
                | dual-AEAD( data || zero pad || u32_be(real_len) ) + 32 B tags
```

平文は 256 KiB チャンクに分け、最終チャンクだけ 4 KiB 境界までパディングします（保存サイズからは 4 KiB 単位でしか元サイズが分かりません）。

### 刻印ログ

各エントリ: `seq_no | wall_time_ms | monotonic_ms | boot_count | event_type | result | vault_name | item_id | prev_hash (SHA-512)`、その SHA-512 に ECDSA P-256（Keystore 鍵 `pass_log_sign_v1`）と ML-DSA-65 の二重署名。1,000 件ごとに RFC 6962 方式の SHA-512 Merkle ルートを前のチェックポイントと連結して二重署名します。

### `.bpass26` カプセル

`backup_key = Argon2id(マスターパスワード || 0x00 || パスフレーズ, salt, m ≤ 512 MiB)`（ハードウェアペッパーなし＝別端末で復元可能）。ランダムな ML-KEM-1024 + X25519 鍵ペアを `backup_key` で封印し、`data_key = HKDF(backup_key || ハイブリッド共有秘密)`。中身は `.vp26` コンテナ（マニフェスト・パスワード項目・メディア・サムネイル・刻印ログ）。

---

## 6. 入場・認証・ロック

### 6.1 厳格ゲート（第 2 外装）

PASS を開くたびに Secua Z1 / テッペキ 16 層の結果と Rust のアンチタンパ検査をまとめて判定します。DAYTOOL 本体では同期制限で済む項目も、PASS では起動拒否に昇格します。**ゲートは何も消去しません**（理由を表示してハブへ戻るだけ）。

拒否する条件: 暗号コアを読み込めない／アプリの署名・パッケージ・APK 構造の改ざん／初回利用時から DEX・署名ブロックが変化（リリースビルド）／デバッガ・ptrace（リリース）／USB・ワイヤレスデバッグ ON（リリース）／フック・注入（Frida・Xposed・LD_PRELOAD 等）／Root／SELinux Permissive／エミュレータ（リリース）／ブートローダーのロック解除／ハードウェア証明の起動状態が VERIFIED 以外／証明書が Google の失効リストに載っている（APK 同梱のスナップショットと照合）／端末の画面ロック未設定。

### 6.2 パスワード判定（4 段階）

| 段階 | 条件 |
| :--- | :--- |
| 赤「危険」 | 12〜24 文字の範囲外、半角印字可能文字以外、4 種の文字の不足、アプリ関連の禁止語・弱いパスワード辞書・個人禁止語を含む、同じ文字の 4 連続以上、1 文字が全体の 35% 超、推測回数 10^8 未満 |
| オレンジ「ブロック対象」 | 3 連続、1 文字が 25% 超、連番（abcd・1234）、キーボードの並び、反復（abcabc）、日付らしき数字、記号への置き換え（p@ss）、辞書語、ユニーク率 65% 未満、推測回数 10^8〜10^12 |
| 青「OK」 | 上記なし（推測回数 10^12 以上） |
| 緑「完全OK」 | 青の条件に加えて 16 文字以上、ユニーク率 75% 以上、同じ文字は 2 回まで、4 種をそれぞれ 2 文字以上かつ偏りなし、推測回数 10^16 以上 |

推測回数は zxcvbn（禁止語・日本語ローマ字・弱いパスワード一覧を追加辞書として使用）で求めます。辞書は `rust/pass_core/dict/*.txt` で、CI では `PASS_CORE_DICT_DIR` で差し替えられます。「緑パスワード生成」は CSPRNG で緑になるまで生成します。

### 6.3 ロックアウト

- パスワードまたはリカバリーコードの誤入力 3 回ごとに 20 分、その後 40・80・160 分（上限）。成功するとリセット。
- 時間は `elapsedRealtime`（単調時計）と起動回数で管理。日時の変更・アプリの強制終了では短くなりません。再起動すると、最後に確認した残り時間を新しい起動で数え直します（fail-closed）。
- 解除処理の途中でアプリを終了させた試行も失敗として数えます。
- ロックアウト中も PASS 以外の DAYTOOL ツールは使えます。

### 6.4 即時ロック

次のいずれかで即座にロックし、ネイティブの鍵（`nativeLockAndZeroize`）と Dart 側の表示データ（画像・テキスト・一覧）を消去してハブへ戻ります: アプリの一時停止・停止、ウィンドウのフォーカス喪失（通知シェード・着信・権限ダイアログ）、画面オフ、10 分間の無操作、PASS トップでの戻る 2 回、共有シート・設定画面・キーボード選択画面への移動、ロックボタン。

- **戻る操作**: 画面内の戻るボタンはありません。下層の画面は 1 回の戻るで 1 つ前へ。PASS トップ（とサインイン画面）では 1 回目で 1.0 秒のカウントダウンリングを表示し、その間にもう 1 回押すとハブへ戻ってロックします（リングの表示時間がそのまま受付時間。OS の「アニメーションを削除」設定でも 1.0 秒のまま）。初回セットアップで練習ステップがあります。
- ワンタイムのリカバリーコード表示中と、未保存のメモ編集中は、戻る操作で消えないよう確認・案内を出します。

### 6.5 改ざん検知とリカバリー

ログの連鎖・署名・チェックポイント、封印ファイルとの不一致（巻き戻し）を検知すると、改ざん監査記録（`AUDIT_TAMPER_DETECTED`）を刻印して金庫を停止します。リカバリーコードで解除すると、壊れた連鎖を証拠として隔離保存し、`AUDIT_TAMPER_UNLOCKED` を刻印して新しい連鎖を始めます。リカバリーコードでのサインイン後は、新しいリカバリーコードを 1 回だけ表示し、続けて新しいマスターパスワードの設定を求めます。

### 6.6 設定からの重要な変更

マスターパスワードの変更とリカバリーコードの再発行は、現在のマスターパスワードで本人確認してから行います（リカバリーコードでサインインした直後を除く）。設定での本人確認に 3 回失敗すると `AUTH_DENIED_3X` を刻印して PASS をロックします。この確認は Rust コア側で強制しています。

---

## 7. 機能

### 7.1 パスワード格納

- 保護文字列は 100 文字以内・改行なし。入力は独自キーパッドが標準で、日本語が必要なときだけ警告付きで標準 IME に切り替えます。タイトル・ユーザー名・URL・メモ・タグも暗号化され、文字数の上限はありません。
- 表示は 10 秒で自動的に隠れます。コピーは Kotlin 側でだけ行い（値は Dart に渡りません）、`EXTRA_IS_SENSITIVE` を付け、30 秒後に消去します。
- TXT（`タイトル<TAB>値<TAB>ユーザー名<TAB>URL<TAB>メモ`、または値だけの行）と JSON（配列または `{"items": [...]}`、`title|name`・`value|password|secret` などの別名に対応）の取り込みは、必ずドライラン画面で確認します。100 文字を超える行は赤で文字数を表示し、ワンタップで暗号化 `.txt` としてメディア格納へ保存できます。

### 7.2 メディア格納

- 対応形式: JPEG / PNG / MP4 / MOV / UTF-8 の `.txt` / `.md`。容量の上限はありません（端末の空き容量まで）。
- 取り込み前に所要時間と空き容量（残りサイズ＋512 MiB）を確認し、処理中は画面を消灯させません。
- **メタデータ除去（画質無劣化・既定 ON）**: JPEG は EXIF / XMP / IPTC / コメント / 埋め込みサムネイル / EOI 以降を除去（ICC と、既定以外の向きは Orientation だけ残す）。PNG は `eXIf` / `tEXt` / `zTXt` / `iTXt` / `tIME` を除去。MP4 / MOV は `udta` / `meta` / XMP の箱を同じ長さの `free` 箱（ゼロ埋め）に置き換え、オフセットを一切変えません。構造が壊れたファイルは書き換えずにエラーにします。端末上の元ファイルは変更しません。
- **中断と再開**: 取り込み中にロックされると、処理中のチャンクを消去し、完了済みの暗号化チャンクだけを `.vp26.resume` に残します。再開時はサイズ・更新時刻・3 か所 × 1 MiB の SHA-256 で元ファイルを確認し（10 GB でも 50 ms 未満の想定）、続きから暗号化します。元ファイルが変わっていたら再開せずに削除します。期限（既定 7 日・24 時間・手動）を過ぎた途中データは次回サインインの直後に削除し、件数とサイズを PASS トップに表示します。
- 閲覧: 画像（縮小デコード・キャッシュなし）、テキスト / Markdown のプレビューと直接編集、動画（上記 #3 の音声保護。システムの自動字幕は使えないため、金庫内のメモを並べて表示できます）。
- 書き出し: 復号エクスポートは独自ファイルブラウザで選んだフォルダに連番の新規ファイルとして保存。他アプリへの共有は平文では行わず、暗号化カプセル（`.bpass26`）だけです（共有シートが開くと PASS はロックされます）。

### 7.3 刻印ログ

- 記録する種類: パスワード格納の操作、メディア格納の操作、認証拒否（3 回）、改ざん検知（監査）、リカバリー解除（監査）。
- 画面を開くとまず連鎖を確認し、続けて全エントリの二重署名と全チェックポイントをバックグラウンドの並列スレッドで検証して「完全検証済み」バッジを表示します。
- 新しい順の表示・種類での絞り込み・検索ができます。削除・編集・書き出しの機能はありません（ログが端末の外に出るのは暗号化バックアップの中だけ）。

### 7.4 バックアップ・復元

- 作成: 保存先フォルダ → マスターパスワード → バックアップ用パスフレーズ（判定 青以上）→ 両方をもう一度入力（ドライラン。一致しないとカプセルを削除）→ 保管のチェックリスト。
- 復元: カプセルを選ぶ → 作成時のマスターパスワードとパスフレーズ → 検証してから内容（件数・作成日時）を確認 → 統合。まったく同じ内容は SHA-256 で判定してスキップ、名前や ID が重なる別の内容は「（復元 YYYY-MM-DD）」を付けて両方残します。刻印ログはこの端末の連鎖に混ぜず、アーカイブとして別に保管し、元の署名のまま検証できます。

---

## 8. ビルドとテスト

```bash
# Rust コア（ホスト）
cd rust/pass_core
cargo fmt --check
cargo clippy --locked --release --all-targets -- -D warnings
cargo test --locked --release            # 単体テスト + RFC / NIST ACVP 既知回答テスト

# Android 用ビルド（arm64-v8a / armeabi-v7a / x86_64）と 16 KB アライン検査
# 必要: rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android
#       cargo install cargo-ndk --version 4.1.2 --locked、Android NDK
scripts/build_pass_core.sh
scripts/build_pass_core.sh --verify-only   # jniLibs の .so だけ検査

# Key Attestation 失効リストのスナップショット（APK に同梱、PASS はオフライン）
python3 scripts/update_attestation_snapshot.py          # 取得して更新
python3 scripts/update_attestation_snapshot.py --check  # 形式の確認

# Flutter
cd app && flutter analyze && flutter test

# Kotlin 単体テスト（ロックアウト・厳格ゲート・パス制限など）
cd app/android && ./gradlew :app:testDebugUnitTest
```

`app/android/app/src/main/jniLibs/` と `rust/pass_core/target/` はビルド生成物のためコミットしません。

既知回答テストの出典: RFC 9106（Argon2id）、RFC 8439（ChaCha20-Poly1305）、RFC 7748（X25519）、NIST GCM テストベクタ（AES-256-GCM）、NIST ACVP-Server の公開ベクタ（ML-KEM-1024・ML-DSA-65、パブリックドメイン）。

---

## 9. CI

| ワークフロー | PASS 関連の内容 |
| :--- | :--- |
| `ci.yml`（PR・main への push） | `pass_core` ジョブ: `cargo fmt --check`・`clippy`・`cargo test`・`build_pass_core.sh`（3 ABI のクロスビルドと 16 KB アライン検査）・失効リストスナップショットの形式確認。`android_unit` ジョブ: `flutter build apk --config-only` のあと Kotlin 単体テスト。既存の Flutter・Worker ジョブも継続。 |
| `build_android_release.yml`（手動実行） | Rust ツールチェーンと cargo-ndk を用意 → 失効リストを最新化（取得失敗時はコミット済みのものを使用）→ `build_pass_core.sh` → 品質ゲート（`flutter analyze`・`flutter test`・`cargo test`）→ 署名付きビルド → APK / AAB に 3 ABI の `libpass_core.so` が入っているか確認 → R8 の `mapping.txt` を **`daytool-r8-mapping-<sha>`（90 日保存）** としてアップロード（既存の `daytool-dart-symbols-<sha>` と合わせて難読化されたクラッシュを解析可能）。 |

R8 は PASS の内部クラスと `SecurityEngine` も難読化します（`-keep` は JNI のネイティブメソッドと MethodChannel 境界のみ）。

---

## 10. Android Developer Verification（2027 年）への登録手順

Google が予告している「認証済みデベロッパーのアプリしか認定 Android 端末にインストールできない」仕組み（Android Developer Verification）に備え、リリース運用に次の登録を組み込みます。条件（無料のアカウント種別、配布できる端末数など）は変わる可能性があるため、**登録前に Android Developer Console の公式案内で最新の条件を確認してください**（計画書の調査時点では、無料の Limited distribution account で最大 50 台とされています）。

1. Android Developer Console でアカウントを作成し、本人確認を済ませる（少人数配布なら Limited distribution account、一般配布なら通常の登録）。
2. パッケージ名 `io.github.sc8z35a.daytool` を登録する。
3. 署名鍵の SHA-256 を登録する。値は `build_android_release.yml` の実行サマリー（「SHA-256」の行）に表示されます。Google Play で配布する場合は、Play Console の「アプリの完全性」にあるアプリ署名鍵の SHA-256 も登録し、同じ値を Secret `GOOGLE_PLAY_APP_SIGNING_SHA256` に設定します。
4. 署名鍵（Secret `ANDROID_KEYSTORE_BASE64` とパスワード）は変更しない。鍵を変えると登録とアプリの改ざん検知（テッペキ L1・PASS の指紋照合）の両方に影響します。
5. 登録後、サイドロードしたリリース APK が警告なくインストールできることを実機で確認する。

PASS は `MANAGE_EXTERNAL_STORAGE`（独自ファイルブラウザ用）を宣言しているため、Play Protect の警告や Google Play の審査で申告が必要になる可能性があります（PQ6 で受容済み）。

---

## 11. データの消去について

PASS はデータを自動で消去しません（厳格ゲートで止まった場合も、改ざん検知で停止した場合も）。金庫を完全に消す方法は、Android の設定でアプリの「ストレージを消去」またはアンインストールだけです。この操作では金庫と刻印ログもすべて消え、元に戻せません（PQ2）。マスターパスワードとリカバリーコードの両方を失うと、開発者を含め誰も金庫を開けられません。

---

## 12. 残存リスクと実装上の制約

### 12.1 PQ1〜PQ6（計画で確定した残存リスクの境界）

| 項目 | 内容 |
| :-: | :--- |
| PQ1 | 修正されていない OS カーネルのゼロデイによる権限昇格、背後からのカメラ撮影、利用者自身による漏えいは、ソフトウェアの暗号では防げません。 |
| PQ2 | Android の「ストレージを消去」・アンインストールによるロックアウトの初期化は、オフラインのアプリからは禁止できません（同時に金庫と刻印ログも消えます）。 |
| PQ3 | 復号エクスポートしたファイルと、消去されるまでの 30 秒間のクリップボードは PASS の管理外です。 |
| PQ4 | `RLIMIT_MEMLOCK` の範囲で鍵構造体（数 KB）だけを `mlock` し、Argon2id の作業領域（最大 256 MiB）は導出直後にゼロ化します。失効鍵リストはオフラインのため APK 同梱のスナップショットで照合します（ビルド時点までの失効のみ反映）。 |
| PQ5 | DAYTOOL 本体と同じく GPL-3.0 で公開します。Rust の依存クレートは MIT / Apache-2.0 / BSD など GPL-3.0 と両立するライセンスのみです（NOTICE.md）。 |
| PQ6 | `MANAGE_EXTERNAL_STORAGE` と独自ファイルブラウザを維持し、Play Protect 等の警告リスクは受容して Developer Verification の登録で対応します。中断した取り込みは平文を含まない完了済みチャンクだけを保持して再開します（B 案）。 |

### 12.2 実機でまだ確認していない前提（計画書の A1〜A4）

開発環境に POCO F7 などの実機がないため、次は未確認です。リリース前に実機で計測してください（計画書「Manual Verification」の手順）。

- A1: StrongBox が使えること（使えない端末では TEE に自動で切り替わり、画面に保護レベルを表示します）。
- A2: サインインが 4 秒以内に終わること（Argon2id の `t` は端末上で 2.0〜3.5 秒になるよう自動調整しますが、実測値は未確認）。
- A3: 二重 AEAD のスループット（200〜400 MB/s の想定）。所要時間の表示は端末上の計測値から推定します。
- A4: `mlock` と `PR_SET_DUMPABLE` が HyperOS 2 のアプリ権限内で動くこと（`mlock` は失敗しても動作を続けるベストエフォート）。

ほかに、ハードウェア証明（L14）の実端末での値、動画再生と音声出力の切り替え、R8 を適用したリリース版の実機起動、即時ロックの全経路も実機での確認が必要です。ホスト上では、Rust の全テスト、Kotlin の単体テスト、Flutter のテスト、デバッグ版と R8 リリース版の APK ビルド（JNI メソッド名が残ることを dex で確認）まで確認しています。

### 12.3 計画からの変更点・技術的な制約

- **リカバリー後の流れ**: 計画の状態遷移では「リカバリー解除 → サインイン画面」でしたが、実装ではリカバリーコードでサインインした直後に新しいコードを 1 回表示し、続けて新しいマスターパスワードの設定を必須にしています（古いパスワードを知る人物への対策）。
- **ペッパー等の受け渡し**: ハードウェアペッパーと ML-DSA の鍵素材は Keystore の HMAC で Kotlin 側が計算し、バイト配列で Rust に渡した直後にゼロ化します。JVM のガベージコレクタがコピーを作った場合、そのコピーまでは消せません。
- **Dart の文字列**: 表示した保護文字列、編集中のメモ、メタデータは Dart の `String` として一時的にメモリに存在し、ゼロ化できません。表示時間の制限（10 秒）とロック時の破棄で滞在時間を短くしています。マスターパスワード等は `PassSecureBuffer`（上書き可能なバイト列）だけで扱います。
- **zxcvbn の内部メモリ**: 判定ライブラリ内部で作られる文字列はゼロ化できません（入力バッファと自前の作業領域はゼロ化）。
- **画面を離れる操作**: キーボードの切り替え画面、「すべてのファイルへのアクセス」の設定画面、共有シートを開くと PASS はロックされます（仕様どおり）。
- **動画のデコード**: 復号済みの圧縮データは OS のメディアプロセス（MediaCodec）に渡り、デコード後のフレームは OS 側のメモリにあります。

---

## 13. 主な変更ファイル

- 新規: `rust/pass_core/`、`scripts/build_pass_core.sh`、`scripts/update_attestation_snapshot.py`、`app/android/app/src/main/kotlin/.../pass/`、`app/android/app/src/main/assets/pass/attestation_revoked_serials.txt`、`app/android/app/src/main/res/xml/pass_capsule_paths.xml`、`app/lib/features/pass/`、`app/lib/core/settings/local_prefs.dart`、PASS のテスト（Rust・Kotlin・Flutter）。
- 変更: `AndroidManifest.xml`（音声キャプチャ遮断・ストレージ権限・カプセル共有用 Provider）、`proguard-rules.pro`（`-keep` の縮小）、`build.gradle.kts`（Media3）、`MainActivity.kt`（即時ロックのフック）、`SecurityEngine.kt`（詳細スナップショット）、ハブ（PASS カード・同期トグル）、テーマ、同期サービス、CI。
