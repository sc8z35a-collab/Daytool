# Rocin'Time Format Specification v1.0 (`SPEC_V1.md`)

This self-contained document specifies the exact wire format, cryptographic constructions,
erasure coding geometry, and recovery algorithms required to verify, repair, and decrypt a
**Rocin'Time v1.0** digital time capsule in 2036+ without relying on any proprietary software.

---

## 1. Outer Container: Store-Only ZIP64 (Method 0)

Every exported capsule is a standard PKWARE APPNOTE 6.3.10 ZIP64 archive using **ONLY
Store (Compression Method `0`)**. Compression, symlinks, and external Unix permissions are
forbidden. Standard entries:

| Entry | Required | Purpose |
| :--- | :---: | :--- |
| `manifest.json` | Yes | Public verification metadata (unlock round/UTC, `drand quicknet` chain hash, geometry, SHA-512 of `capsule.rtime`, Merkle root, IETF `aipref` policy, optional ML-DSA-65 + SLH-DSA dual PQC signatures). Contains **zero** original filenames, counts, or types. |
| `capsule.rtime` | Yes | Contiguous uncompressed encrypted + 100% RS-FEC + triplicated-Superblock binary. |
| `SPEC_V1.md` | Yes | This formal specification. |
| `KAT_VECTORS.json` | Yes | Known-Answer Test vectors for independent decryptor verification. |
| `README_2036.txt` | Yes | Neutral human/machine recovery instructions. |
| `decryptor.wasm` | Optional | Optional `wasm32-wasip2` decryptor verified by `SHA-512` + dual PQC signature. |

Because `capsule.rtime` is stored uncompressed and contiguously, if the ZIP Central Directory
or Local File Headers are corrupted, a decryptor MAY bypass ZIP parsing completely and scan
the raw `.zip` byte stream for the 16-byte Superblock magic `RTIME1_SUPERBLK!` (carving mode).

---

## 2. Hardcoded `drand quicknet` Timelock Parameters

- **Network**: `quicknet` (`bls-unchained-g1-rfc9380`)
- **Chain Hash (32 B hex)**: `52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971`
- **Genesis Time (Round 1)**: `1692803367` (`2023-08-23T15:09:27Z`), **Period**: `3` seconds
- **Round-to-UTC**: `unix_sec(R) = 1692803367 + (R - 1) * 3`
- **Production Lock Delta**: `LOCK_ROUNDS_10Y = 105_192_000` (`315_576_000 s = 365.25 days * 10`)
- **Master Public Key `P_pub` (G2, 96 B compressed Zcash/IETF BLS12-381 hex)**:
  `83cf0f2896adee7eb8b5f01fcad3912212c437e0073e911fb90022d3e760183c8c4b450b6a0a6c3ac6a5776a2d1064510d1fec758c921cc22b0e17e63aaf4bcb5ed66304de9cf809bd274ca73bab4af5a6e9c76a4bc09e76eae8991ef5ece45a`
- **Hash-to-G1 DST (RFC 9380)**: `BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_NUL_`
- **Round Identity**: `msg = SHA-256(u64_be(unlock_round))`, `Q_id = HashToG1(msg, DST)`.
- **Beacon Signature Verification**: Given 48 B compressed G1 `S_id`, verify canonical encoding,
  prime-order G1 subgroup membership, `S_id != identity`, and `e(S_id, G2_gen) == e(Q_id, P_pub)`.

---

## 3. Chrono-PQ 3-Layer Key Hierarchy

### 3.1 Layer 1: 32-Byte Boneh-Franklin CCA IBE (Fujisaki-Okamoto)

Ciphertext wire layout (`160 B`): `U (96 B compressed G2) || V (32 B) || W (32 B)`.
Target group `Gt` canonical encoding (`576 B`): output of the standard zkcrypto / `blst` /
`bls12_381_plus` optimal Ate pairing (final exponentiation `f^(3 * (p^12 - 1) / r)`,
Hayashida–Hayasaka–Teruya 2020), serialized as 12 `Fp` elements each 48 B big-endian in order
`(c0.c0.c0, c0.c0.c1, c0.c1.c0, c0.c1.c1, c0.c2.c0, c0.c2.c1, c1.c0.c0, c1.c0.c1, c1.c1.c0, c1.c1.c1, c1.c2.c0, c1.c2.c1)`.
(Note: if using a textbook pairing library that raises only to `(p^12 - 1) / r`, cube the `Gt`
result before serializing — verified by `drand_quicknet_round_1000_ibe` in `KAT_VECTORS.json`.)

- `H2(Gt) = SHA-256("ROCINTIME/v1/ibe/H2" || Gt_576)` (32 B)
- `H3(sigma, K_time)`: `wide64 = HKDF-SHA-512(salt="ROCINTIME/v1/ibe/H3", ikm=sigma||K_time, info="r-wide-64", L=64)`,
  `r = int_from_le_bytes(wide64) mod r_bls` (reject `r == 0`)
- `H4(sigma) = SHA-256("ROCINTIME/v1/ibe/H4" || sigma)` (32 B)
- **Seal**: `r = H3(sigma, K_time)`, `U = r * G2_gen`, `G_id = e(Q_id, r * P_pub)`,
  `V = sigma XOR H2(G_id)`, `W = K_time XOR H4(sigma)`.
- **Unseal**: Verify `S_id` for `unlock_round`, validate `U` in G2 subgroup (`U != identity`),
  `G_id' = e(S_id, U)`, `sigma' = V XOR H2(G_id')`, `K_time' = W XOR H4(sigma')`,
  recompute `r' = H3(sigma', K_time')`, verify in constant time `r' * G2_gen == U`.

### 3.2 Layer 2: Zero-Oracle 2-Factor `K_user` Unwrapping

In `protection_mode == 1` (`TwoFactorAnd`), the Superblock stores `Argon2id` params
`(m_kib, t_cost, p_lanes)`, `pw_salt[32]`, `rc_salt[32]`, `pw_wrapped_k_user[64]`, and
`rc_wrapped_k_user[64]`.

1. **Passphrase path**: `pw_h = Argon2id_v13(pw, pw_salt, m, t, p, L=32)`.
   `KEK_pw_72 = HKDF-SHA-512(salt=capsule_salt, ikm=K_time||pw_h, info="ROCINTIME/v1/slot/passphrase", L=72)`.
   Decrypt `pw_wrapped_k_user` with `DualKey(KEK_pw_72)`, `counter=0`, `AAD="RT1/slot/pw"` -> `K_user[32]`.
2. **Recovery sheet path**: 4 lines of `XXXX-XXXX-XXXX-XXXX` Crockford Base32 (`O->0, I/L->1`).
   Each line decodes to `data[8] || crc16_ccitt_be[2]` where CRC-16 (poly `0x1021`, init `0xFFFF`)
   covers `[line_idx: u8] || data[8]`. Concatenate 4×8 B -> `rc_secret[32]`.
   `rc_h = Argon2id_v13(rc_secret, rc_salt, m, t, p, L=32)`.
   `KEK_rc_72 = HKDF-SHA-512(salt=capsule_salt, ikm=K_time||rc_h, info="ROCINTIME/v1/slot/recovery", L=72)`.
   Decrypt `rc_wrapped_k_user` with `DualKey(KEK_rc_72)`, `counter=0`, `AAD="RT1/slot/rc"` -> `K_user[32]`.

Because BOTH slot KEKs mix `K_time`, no passphrase verification oracle exists prior to `unlock_round`.

### 3.3 Root DEK and Per-Chunk Heterogeneous Dual-AEAD

- **Domain String**:
  - Production 2FA (`mode=1, test=0`): `"ROCINTIME/v1/two-factor"`
  - Production TimelockOnly (`mode=2, test=0`): `"ROCINTIME/v1/timelock-only"`
  - Test-only (`test=1`): prefix `"ROCINTIME-TESTONLY/v1/..."` (never produced by release builds)
- `ikm = K_time || K_user` (`mode=1`) or `K_time` (`mode=2`).
- `Root DEK (64 B) = HKDF-SHA-512(salt=capsule_salt, ikm=ikm, info=domain || header_core_hash)`.
- For chunk `i` (`0..total_data_chunks-1`):
  - `key_mat (72 B) = HKDF-SHA-512(salt=chunk_salt[16], ikm=Root DEK, info="RT1/chunk" || u64_be(i))`
  - `K_aes = key_mat[0..32]`, `K_chacha = key_mat[32..64]`, `nonce_aes = key_mat[64..68] || u64_be(i)`,
    `nonce_chacha = key_mat[68..72] || u64_be(i)`.
  - `AAD (38 B) = "RTIME1\0\0" || capsule_id[16] || layer_depth(u8) || u64_be(i) || is_final(u8) || u32_be(plain_len)`.
  - **Seal**: inner `AES-256-GCM(K_aes, nonce_aes, plain, AAD)` (+16 B tag), then outer
    `ChaCha20-Poly1305(K_chacha, nonce_chacha, inner_ct, AAD)` (+16 B tag).
  - **Chunk Shard (`plain_len + 64 B`)**: `chunk_salt[16] || plain_len(u32 BE) || flags(u8: bit0=is_final) || reserved_zero[11] || outer_ct[plain_len + 32]`.

---

## 4. `capsule.rtime` Layout, 3-Tier Geometry & 100% RS-FEC

| Tier ID | Name | Chunk Plain | Shard Size | Superblock Size | Interleave `I` | Max `K` / Stripe |
| :---: | :--- | :---: | :---: | :---: | :---: | :---: |
| `0` | `MICRO` | 4 KiB | 4,160 B | 4 KiB | 1 | 64 |
| `1` | `STANDARD` | 64 KiB | 65,600 B | 16 KiB | 4 | 64 |
| `2` | `LARGE_VIDEO` | 256 KiB | 262,208 B | 64 KiB | 4 | 64 |

### 4.1 File Layout
```text
[ Superblock Copy #0 (offset 0) ]
[ Super-Stripe 0 .. Super-Stripe (mid - 1) ]   // mid = S/2 if S >= 2 else S
[ Superblock Copy #1 ]
[ Super-Stripe mid .. Super-Stripe (S - 1) ]
[ Superblock Copy #2 (EOF - SB_LEN) ]
```

### 4.2 Superblock Wire Format (`SB_LEN` = 4 KiB / 16 KiB / 64 KiB)
- `[0..64]`: Sync Header: `MAGIC("RTIME1_SUPERBLK!")[16] | version(u16 BE) | tier(u8) | copy_idx(u8) | sb_len(u32 BE) | sb_offset(u64 BE) | rtime_total_len(u64 BE) | body_len(u32 BE) | sha256(body)[0..16] | crc32(sync[0..60])(u32 BE)`
- `[64..192]`: `slice_crc32[32]` (`32 × u32 BE`)
- `[192..SB_LEN]`: `16` data slices + `16` Leopard-RS `GF(2^16)` (`reed-solomon-simd`) parity slices, each `(SB_LEN - 192) / 32` bytes.
- Decoded `body[0..body_len]` ends with `SHA-512(body[0..body_len-64])` and encodes all big-endian header fields, `timelock_slots[]`, optional `user_slots`, `super_stripe_roots[]`, and `capsule_merkle_root`.

### 4.3 Super-Stripe Layout (100% RS-FEC + 3x TMR Hash Table)
For Super-Stripe `ss` with `K` data shards and `M = K` parity shards per logical stripe across `I` stripes:
- Global chunk `g` inside `ss` maps to `stripe = g % I`, `slot = g / I`.
- Parity shards (`slot = K..2K-1`) are generated per stripe via `reed-solomon-simd` (`GF(2^16)` Leopard-RS, `original_count = K, recovery_count = K`).
- On-disk interleaved shard order: `for slot in 0..2K { for s in 0..I { write shard(s, slot) } }`.
- Followed immediately by **3 identical copies** of `SHA-256(shard)` for all `I * 2K` shards in flat disk order (`3 * I * 2K * 32` B).
- `super_stripe_root = SHA-256("RT1/super-stripe-hashes/v1" || u64_be(I*2K) || shard_hashes)`.
- `capsule_merkle_root = SHA-256("RT1/capsule-merkle/v1" || u64_be(S) || super_stripe_roots)`.
- **Mandatory Decode Rule**: Recover shard hash table via TMR majority vote verified against `super_stripe_root`. Verify EVERY shard's `SHA-256` BEFORE passing to RS decode; omit any mismatching shard as an erasure. Multi-copy rescue selects any healthy shard matching the hash from any copy before RS decode.

---

## 5. Inner TLV Virtual Archive (Uncompressed)

Concatenating all decrypted chunks yields `padded_plain[0..padded_plain_len]`:
```text
[0..8]   magic = "RT1ARCV\0"
[8..12]  entry_count (u32 BE)
[12..20] raw_end_offset (u64 BE)
Repeat entry_count times:
  entry_type (u8: 1=UTF-8 Text, 2=JPEG, 3=Video)
  name_len (u16 BE) | name_utf8
  mime_len (u16 BE) | mime_utf8
  data_len (u64 BE) | raw_data | sha256(raw_data) (32 B)
[raw_end_offset .. padded_plain_len] CSPRNG random padding (discard on decode)
```

---

## 6. Dual Post-Quantum Signatures (`manifest.json` & `decryptor.wasm`)

When signed, both **ML-DSA-65 (NIST FIPS 204)** and **SLH-DSA-SHA2-128s (NIST FIPS 205)** signatures MUST verify independently (AND semantics) with context strings:
- Manifest: `"ROCINTIME/v1/manifest-sig"` over compact JSON bytes of `manifest.core`.
- WASM: `"ROCINTIME/v1/wasm-decryptor-sig"` over raw `decryptor.wasm` bytes.
