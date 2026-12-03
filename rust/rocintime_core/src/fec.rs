//! 100% RS-FEC (`reed-solomon-simd`, Leopard-RS `GF(2^16)`) with 4-stripe interleaving,
//! 3x TMR shard hash tables, Merkle root commitment, parallel bit-rot health gauge (Idea 10),
//! non-decrypting scrub & repair (Idea 1), and multi-copy merge rescue (Idea 8).

#[cfg(feature = "parallel")]
use rayon::prelude::*;
use sha2::{Digest, Sha256};

use crate::error::{Result, RocinError};

/// Encoded Super-Stripe bytes ready to write sequentially to `capsule.rtime`,
/// together with its 32-byte Merkle/digest root for Superblock commitment.
#[derive(Clone, Debug)]
pub struct EncodedSuperStripe {
    pub wire_bytes: Vec<u8>,
    pub super_stripe_root: [u8; 32],
}

/// Bit-rot diagnostic health metrics for one Super-Stripe (Idea 10).
#[derive(Clone, Debug, PartialEq)]
pub struct SuperStripeHealth {
    pub super_stripe_index: u64,
    pub interleave_stripes: usize,
    pub k_per_stripe: usize,
    pub total_shards: usize,
    pub healthy_shards: usize,
    pub damaged_shards: usize,
    /// Minimum number of healthy shards across the logical stripes (`>= k_per_stripe` => recoverable).
    pub min_stripe_healthy: usize,
    /// Remaining redundancy margin on the worst stripe (`min_stripe_healthy - k_per_stripe`, or `< 0` if unrecoverable).
    pub worst_stripe_margin: isize,
    pub recoverable: bool,
    pub tmr_hash_table_repaired: bool,
}

/// Computes `SHA-256` of one shard.
#[inline]
pub fn hash_shard(shard: &[u8]) -> [u8; 32] {
    Sha256::digest(shard).into()
}

/// Computes the canonical 32-byte root committing to an ordered shard hash table.
pub fn compute_hash_table_root(hashes: &[[u8; 32]]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"RT1/super-stripe-hashes/v1");
    h.update((hashes.len() as u64).to_be_bytes());
    for digest in hashes {
        h.update(digest);
    }
    h.finalize().into()
}

/// Computes the capsule-wide Merkle root over all Super-Stripe roots.
pub fn compute_capsule_merkle_root(super_stripe_roots: &[[u8; 32]]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"RT1/capsule-merkle/v1");
    h.update((super_stripe_roots.len() as u64).to_be_bytes());
    for r in super_stripe_roots {
        h.update(r);
    }
    h.finalize().into()
}

const MAX_MERGE_COPIES: usize = 32;
const MAX_INTERLEAVE_STRIPES: usize = 64;
const MAX_TOTAL_SHARDS: usize = 262_144;
const MAX_SHARD_LEN: usize = 16 * 1024 * 1024;

fn checked_super_stripe_dims(
    interleave_stripes: usize,
    k_per_stripe: usize,
    shard_len: usize,
) -> Result<(usize, usize, usize, usize)> {
    if interleave_stripes == 0
        || interleave_stripes > MAX_INTERLEAVE_STRIPES
        || k_per_stripe == 0
        || k_per_stripe > 32_768
    {
        return Err(RocinError::InvalidInput(
            "invalid FEC interleave_stripes or k_per_stripe".into(),
        ));
    }
    if shard_len == 0 || shard_len % 2 != 0 || shard_len > MAX_SHARD_LEN {
        return Err(RocinError::InvalidInput(
            "shard_len must be non-zero, even, and <= 16 MiB".into(),
        ));
    }
    let shards_per_stripe = k_per_stripe
        .checked_mul(2)
        .ok_or_else(|| RocinError::Format("FEC shards_per_stripe overflow".into()))?;
    let total_shards = interleave_stripes
        .checked_mul(shards_per_stripe)
        .ok_or_else(|| RocinError::Format("FEC total_shards overflow".into()))?;
    if total_shards > MAX_TOTAL_SHARDS {
        return Err(RocinError::Format(
            "FEC total_shards exceeds safety limit".into(),
        ));
    }
    let data_region_len = total_shards
        .checked_mul(shard_len)
        .ok_or_else(|| RocinError::Format("FEC data_region_len overflow".into()))?;
    let tmr_len = total_shards
        .checked_mul(32)
        .and_then(|n| n.checked_mul(3))
        .ok_or_else(|| RocinError::Format("FEC TMR table length overflow".into()))?;
    let expected_wire = data_region_len
        .checked_add(tmr_len)
        .ok_or_else(|| RocinError::Format("FEC wire length overflow".into()))?;
    Ok((
        shards_per_stripe,
        total_shards,
        data_region_len,
        expected_wire,
    ))
}

/// Encodes `interleave_stripes * k_per_stripe` data shards (each `shard_len` bytes) into one
/// interleaved Super-Stripe with 100% RS-FEC (`M = K`) and a 3x TMR shard hash table.
///
/// Interleave disk order:
/// `[S0_sh0, S1_sh0, ..., S{I-1}_sh0, S0_sh1, ..., S{I-1}_sh{2K-1}]`
/// followed by 3 identical copies of `shard_hashes[0 .. I*2K]` (each 32 bytes).
///
/// Data chunks are assigned round-robin across stripes:
/// global chunk `g` inside this Super-Stripe maps to `stripe = g % I`, `local_idx = g / I`.
pub fn encode_super_stripe(
    data_shards: &[Vec<u8>],
    interleave_stripes: usize,
    k_per_stripe: usize,
    shard_len: usize,
) -> Result<EncodedSuperStripe> {
    let (shards_per_stripe, total_shards, _data_region_len, wire_len) =
        checked_super_stripe_dims(interleave_stripes, k_per_stripe, shard_len)?;
    let expected_data = interleave_stripes
        .checked_mul(k_per_stripe)
        .ok_or_else(|| RocinError::Format("FEC expected_data overflow".into()))?;
    if data_shards.len() != expected_data {
        return Err(RocinError::InvalidInput(format!(
            "expected {expected_data} data shards, got {}",
            data_shards.len()
        )));
    }
    if data_shards.iter().any(|s| s.len() != shard_len) {
        return Err(RocinError::InvalidInput(
            "all data shards must match shard_len".into(),
        ));
    }

    let encode_stripe = |s: usize| -> Result<Vec<Vec<u8>>> {
        let originals: Vec<&[u8]> = (0..k_per_stripe)
            .map(|j| data_shards[j * interleave_stripes + s].as_slice())
            .collect();
        reed_solomon_simd::encode(k_per_stripe, k_per_stripe, originals)
            .map_err(|e| RocinError::Crypto(leak_rs_err(e)))
    };

    #[cfg(feature = "parallel")]
    let parity_per_stripe: Vec<Vec<Vec<u8>>> = (0..interleave_stripes)
        .into_par_iter()
        .map(encode_stripe)
        .collect::<Result<Vec<_>>>()?;
    #[cfg(not(feature = "parallel"))]
    let parity_per_stripe: Vec<Vec<Vec<u8>>> = (0..interleave_stripes)
        .map(encode_stripe)
        .collect::<Result<Vec<_>>>()?;

    let hash_table_bytes = total_shards * 32;
    let mut wire_bytes = Vec::new();
    wire_bytes
        .try_reserve_exact(wire_len)
        .map_err(|_| RocinError::Format("Super-Stripe wire allocation failed".into()))?;
    let mut shard_hashes = Vec::new();
    shard_hashes
        .try_reserve_exact(total_shards)
        .map_err(|_| RocinError::Format("Super-Stripe hash table allocation failed".into()))?;

    // Emit interleaved shards: for slot_in_stripe in 0..2K, for stripe in 0..I.
    for slot in 0..shards_per_stripe {
        for s in 0..interleave_stripes {
            let shard: &[u8] = if slot < k_per_stripe {
                &data_shards[slot * interleave_stripes + s]
            } else {
                &parity_per_stripe[s][slot - k_per_stripe]
            };
            if shard.len() != shard_len {
                return Err(RocinError::Format(
                    "shard length mismatch during encode".into(),
                ));
            }
            shard_hashes.push(hash_shard(shard));
            wire_bytes.extend_from_slice(shard);
        }
    }

    let super_stripe_root = compute_hash_table_root(&shard_hashes);

    // Append 3x TMR copies of the shard hash table.
    let mut hash_table_raw = Vec::new();
    hash_table_raw
        .try_reserve_exact(hash_table_bytes)
        .map_err(|_| RocinError::Format("TMR hash table buffer allocation failed".into()))?;
    for d in &shard_hashes {
        hash_table_raw.extend_from_slice(d);
    }
    for _ in 0..3 {
        wire_bytes.extend_from_slice(&hash_table_raw);
    }
    debug_assert_eq!(wire_bytes.len(), wire_len);

    Ok(EncodedSuperStripe {
        wire_bytes,
        super_stripe_root,
    })
}

fn leak_rs_err(_e: reed_solomon_simd::Error) -> &'static str {
    "reed-solomon-simd operation failed"
}

fn compute_hash_table_root_from_raw(raw: &[u8], total_shards: usize) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"RT1/super-stripe-hashes/v1");
    h.update((total_shards as u64).to_be_bytes());
    h.update(raw);
    h.finalize().into()
}

fn parse_hashes(raw: &[u8], total_shards: usize) -> Result<Vec<[u8; 32]>> {
    let mut out = Vec::new();
    out.try_reserve_exact(total_shards)
        .map_err(|_| RocinError::Format("TMR hash table allocation failed".into()))?;
    for i in 0..total_shards {
        let mut h = [0u8; 32];
        h.copy_from_slice(&raw[i * 32..(i + 1) * 32]);
        out.push(h);
    }
    Ok(out)
}

/// Recovers the authoritative shard hash table from its 3x TMR suffix using bitwise/bytewise
/// majority voting, verified against `expected_root` if provided.
pub fn recover_tmr_hash_table(
    tmr_bytes: &[u8],
    total_shards: usize,
    expected_root: Option<&[u8; 32]>,
) -> Result<(Vec<[u8; 32]>, bool)> {
    if total_shards == 0 || total_shards > MAX_TOTAL_SHARDS {
        return Err(RocinError::Format("invalid TMR total_shards count".into()));
    }
    let table_len = total_shards
        .checked_mul(32)
        .ok_or_else(|| RocinError::Format("TMR hash table size overflow".into()))?;
    let expected_tmr_len = table_len
        .checked_mul(3)
        .ok_or_else(|| RocinError::Format("TMR hash table size overflow".into()))?;
    if tmr_bytes.len() != expected_tmr_len {
        return Err(RocinError::Format("invalid TMR hash table size".into()));
    }
    let c0 = &tmr_bytes[0..table_len];
    let c1 = &tmr_bytes[table_len..2 * table_len];
    let c2 = &tmr_bytes[2 * table_len..3 * table_len];
    let all_equal = c0 == c1 && c1 == c2;

    // Fast path: stream-hash each copy BEFORE allocating Vec<[u8; 32]>.
    let copies = [c0, c1, c2];
    if let Some(root) = expected_root {
        for copy in copies {
            let root_i = compute_hash_table_root_from_raw(copy, total_shards);
            if daytool_crypto_common::secure::ct_eq(&root_i, root) {
                return Ok((parse_hashes(copy, total_shards)?, !all_equal));
            }
        }
    } else if all_equal {
        return Ok((parse_hashes(c0, total_shards)?, false));
    }

    // Bitwise majority vote across the 3 copies: (a & b) | (b & c) | (a & c).
    let mut voted = Vec::new();
    voted
        .try_reserve_exact(table_len)
        .map_err(|_| RocinError::Format("TMR hash table allocation failed".into()))?;
    voted.resize(table_len, 0u8);
    for i in 0..table_len {
        let a = c0[i];
        let b = c1[i];
        let c = c2[i];
        voted[i] = (a & b) | (b & c) | (a & c);
    }
    if let Some(root) = expected_root {
        let voted_root = compute_hash_table_root_from_raw(&voted, total_shards);
        if !daytool_crypto_common::secure::ct_eq(&voted_root, root) {
            return Err(RocinError::Tampered(
                "Super-Stripe TMR hash table failed Merkle root check".into(),
            ));
        }
    }
    Ok((parse_hashes(&voted, total_shards)?, !all_equal))
}

pub(crate) fn recover_tmr_slices(
    tmr_copies: &[&[u8]],
    total_shards: usize,
    expected_root: Option<&[u8; 32]>,
) -> Result<Vec<[u8; 32]>> {
    // 1. Prefer any copy whose TMR table matches `expected_root` (or, when `expected_root` is
    //    `None`, prefer a copy whose 3 TMR slices are unanimous before falling back to voted).
    let mut fallback_unverified: Option<Vec<[u8; 32]>> = None;
    for tmr in tmr_copies {
        if let Ok((h, tmr_repaired)) = recover_tmr_hash_table(tmr, total_shards, expected_root) {
            if expected_root.is_some() || !tmr_repaired {
                return Ok(h);
            }
            if fallback_unverified.is_none() {
                fallback_unverified = Some(h);
            }
        }
    }
    if let Some(h) = fallback_unverified {
        return Ok(h);
    }

    // 2. Cross-copy bitwise majority vote across all `3 * tmr_copies.len()` TMR hash table slices.
    if tmr_copies.len() >= 2 {
        let table_len = total_shards
            .checked_mul(32)
            .ok_or_else(|| RocinError::Format("TMR hash table size overflow".into()))?;
        let mut slices: Vec<&[u8]> = Vec::with_capacity(tmr_copies.len() * 3);
        for tmr in tmr_copies {
            if tmr.len() == table_len * 3 {
                slices.push(&tmr[0..table_len]);
                slices.push(&tmr[table_len..2 * table_len]);
                slices.push(&tmr[2 * table_len..3 * table_len]);
            }
        }
        if slices.len() >= 6 {
            let mut voted = Vec::new();
            voted
                .try_reserve_exact(table_len)
                .map_err(|_| RocinError::Format("TMR cross-copy allocation failed".into()))?;
            voted.resize(table_len, 0u8);
            let total_votes = slices.len();
            for i in 0..table_len {
                let mut byte = 0u8;
                for bit in 0..8u8 {
                    let mask = 1u8 << bit;
                    let mut ones = 0usize;
                    for s in &slices {
                        if (s[i] & mask) != 0 {
                            ones += 1;
                        }
                    }
                    if ones * 2 > total_votes {
                        byte |= mask;
                    }
                }
                voted[i] = byte;
            }
            if let Some(root) = expected_root {
                let voted_root = compute_hash_table_root_from_raw(&voted, total_shards);
                if daytool_crypto_common::secure::ct_eq(&voted_root, root) {
                    return parse_hashes(&voted, total_shards);
                }
            } else {
                return parse_hashes(&voted, total_shards);
            }
        }
    }

    Err(RocinError::Tampered(
        "no copy contained a valid Super-Stripe TMR hash table".into(),
    ))
}

fn recover_tmr_across_copies(
    copies: &[&[u8]],
    data_region_len: usize,
    total_shards: usize,
    expected_root: Option<&[u8; 32]>,
) -> Result<Vec<[u8; 32]>> {
    let tmr_copies: Vec<&[u8]> = copies.iter().map(|c| &c[data_region_len..]).collect();
    recover_tmr_slices(&tmr_copies, total_shards, expected_root)
}

/// Idea 10: Scans one Super-Stripe in parallel without decrypting and computes exact
/// bit-rot health metrics and remaining redundancy margin.
pub fn inspect_super_stripe_health(
    wire_bytes: &[u8],
    super_stripe_index: u64,
    interleave_stripes: usize,
    k_per_stripe: usize,
    shard_len: usize,
    expected_root: Option<&[u8; 32]>,
) -> Result<SuperStripeHealth> {
    let (shards_per_stripe, total_shards, data_region_len, expected_wire) =
        checked_super_stripe_dims(interleave_stripes, k_per_stripe, shard_len)?;
    if wire_bytes.len() != expected_wire {
        return Err(RocinError::Format(
            "Super-Stripe wire length mismatch".into(),
        ));
    }

    let (hashes, tmr_repaired) =
        recover_tmr_hash_table(&wire_bytes[data_region_len..], total_shards, expected_root)?;

    let check_shard = |flat_idx: usize| -> bool {
        let start = flat_idx * shard_len;
        let shard = &wire_bytes[start..start + shard_len];
        daytool_crypto_common::secure::ct_eq(&hash_shard(shard), &hashes[flat_idx])
    };
    #[cfg(feature = "parallel")]
    let ok_flags: Vec<bool> = (0..total_shards).into_par_iter().map(check_shard).collect();
    #[cfg(not(feature = "parallel"))]
    let ok_flags: Vec<bool> = (0..total_shards).map(check_shard).collect();

    let mut min_stripe_healthy = usize::MAX;
    let mut healthy_shards = 0usize;
    for s in 0..interleave_stripes {
        let mut stripe_ok = 0usize;
        for slot in 0..shards_per_stripe {
            let flat_idx = slot * interleave_stripes + s;
            if ok_flags[flat_idx] {
                stripe_ok += 1;
            }
        }
        healthy_shards += stripe_ok;
        min_stripe_healthy = min_stripe_healthy.min(stripe_ok);
    }

    let damaged_shards = total_shards - healthy_shards;
    let worst_stripe_margin = (min_stripe_healthy as isize) - (k_per_stripe as isize);
    let recoverable = min_stripe_healthy >= k_per_stripe;

    Ok(SuperStripeHealth {
        super_stripe_index,
        interleave_stripes,
        k_per_stripe,
        total_shards,
        healthy_shards,
        damaged_shards,
        min_stripe_healthy,
        worst_stripe_margin,
        recoverable,
        tmr_hash_table_repaired: tmr_repaired,
    })
}

/// Decodes and repairs all `interleave_stripes * k_per_stripe` original data shards from
/// **one or more** copies of a Super-Stripe (Idea 8: Multi-Copy Merge Rescue when `copies.len() >= 2`).
///
/// Every shard is hash-checked before entering `reed-solomon-simd` (erasure-only contract).
/// Reconstructed original shards are ALSO hash-checked against the authoritative shard hash table!
pub fn decode_or_merge_super_stripe(
    copies: &[&[u8]],
    interleave_stripes: usize,
    k_per_stripe: usize,
    shard_len: usize,
    expected_root: Option<&[u8; 32]>,
) -> Result<(Vec<Vec<u8>>, usize)> {
    if copies.is_empty() || copies.len() > MAX_MERGE_COPIES {
        return Err(RocinError::InvalidInput(
            "Super-Stripe copies count out of bounds (1..=32)".into(),
        ));
    }
    let (shards_per_stripe, total_shards, data_region_len, expected_wire) =
        checked_super_stripe_dims(interleave_stripes, k_per_stripe, shard_len)?;

    for c in copies {
        if c.len() != expected_wire {
            return Err(RocinError::Format(
                "Super-Stripe copy has wrong byte length".into(),
            ));
        }
    }

    let hashes = recover_tmr_across_copies(copies, data_region_len, total_shards, expected_root)?;

    // Track both the winning shard slice AND whether copy 0 was damaged at that slot
    // so multi-copy merge rescue accurately reports repaired data shards.
    let select_shard = |flat_idx: usize| -> (Option<&[u8]>, bool) {
        let start = flat_idx * shard_len;
        let expected = &hashes[flat_idx];
        for (copy_i, c) in copies.iter().enumerate() {
            let candidate = &c[start..start + shard_len];
            if daytool_crypto_common::secure::ct_eq(&hash_shard(candidate), expected) {
                return (Some(candidate), copy_i > 0);
            }
        }
        (None, true)
    };

    #[cfg(feature = "parallel")]
    let merged_shards: Vec<(Option<&[u8]>, bool)> = (0..total_shards)
        .into_par_iter()
        .map(select_shard)
        .collect();
    #[cfg(not(feature = "parallel"))]
    let merged_shards: Vec<(Option<&[u8]>, bool)> = (0..total_shards).map(select_shard).collect();

    let decode_one_stripe = |s: usize| -> Result<(Vec<Vec<u8>>, usize)> {
        let mut orig_present: Vec<(usize, &[u8])> = Vec::with_capacity(k_per_stripe);
        let mut rec_present: Vec<(usize, &[u8])> = Vec::with_capacity(k_per_stripe);
        let mut rescued_from_peer_copies = 0usize;

        for slot in 0..k_per_stripe {
            let flat_idx = slot * interleave_stripes + s;
            let (sh_opt, copy0_damaged) = merged_shards[flat_idx];
            if let Some(sh) = sh_opt {
                orig_present.push((slot, sh));
                if copy0_damaged {
                    rescued_from_peer_copies += 1;
                }
            }
        }
        if orig_present.len() == k_per_stripe {
            let out: Vec<Vec<u8>> = orig_present.into_iter().map(|(_, b)| b.to_vec()).collect();
            return Ok((out, rescued_from_peer_copies));
        }

        for slot in k_per_stripe..shards_per_stripe {
            let flat_idx = slot * interleave_stripes + s;
            if let Some(sh) = merged_shards[flat_idx].0 {
                rec_present.push((slot - k_per_stripe, sh));
            }
        }
        let total_ok = orig_present.len() + rec_present.len();
        if total_ok < k_per_stripe {
            return Err(RocinError::FecUnrecoverable {
                stripe_index: s,
                present: total_ok,
                required: k_per_stripe,
            });
        }

        let missing_originals = k_per_stripe - orig_present.len();
        let restored = reed_solomon_simd::decode(
            k_per_stripe,
            k_per_stripe,
            orig_present.iter().copied(),
            rec_present.iter().copied(),
        )
        .map_err(|_| RocinError::FecUnrecoverable {
            stripe_index: s,
            present: total_ok,
            required: k_per_stripe,
        })?;

        let mut out = Vec::with_capacity(k_per_stripe);
        for slot in 0..k_per_stripe {
            let flat_idx = slot * interleave_stripes + s;
            let shard_vec = if let Some(sh) = merged_shards[flat_idx].0 {
                sh.to_vec()
            } else {
                let rec = restored.get(&slot).ok_or_else(|| {
                    RocinError::Tampered("RS decoder omitted expected shard".into())
                })?;
                if !daytool_crypto_common::secure::ct_eq(&hash_shard(rec), &hashes[flat_idx]) {
                    return Err(RocinError::Tampered(
                        "RS-restored shard failed SHA-256 verification".into(),
                    ));
                }
                rec.clone()
            };
            out.push(shard_vec);
        }
        Ok((out, missing_originals + rescued_from_peer_copies))
    };

    #[cfg(feature = "parallel")]
    let stripe_results: Vec<(Vec<Vec<u8>>, usize)> = (0..interleave_stripes)
        .into_par_iter()
        .map(decode_one_stripe)
        .collect::<Result<Vec<_>>>()?;
    #[cfg(not(feature = "parallel"))]
    let stripe_results: Vec<(Vec<Vec<u8>>, usize)> = (0..interleave_stripes)
        .map(decode_one_stripe)
        .collect::<Result<Vec<_>>>()?;

    // Un-interleave back to sequential chunk order `j * I + s`.
    let mut data_shards = vec![Vec::new(); interleave_stripes * k_per_stripe];
    let mut repaired_count = 0usize;
    for (s, (stripe_data, rep)) in stripe_results.into_iter().enumerate() {
        repaired_count += rep;
        for (j, shard) in stripe_data.into_iter().enumerate() {
            data_shards[j * interleave_stripes + s] = shard;
        }
    }

    Ok((data_shards, repaired_count))
}

/// Idea 1: Non-decrypting Scrub & Repair of a single Super-Stripe.
///
/// Repairs all corrupted data AND parity shards AND any damaged TMR hash-table copies
/// purely from ciphertext + RS parity, returning a pristine bit-exact `EncodedSuperStripe`.
pub fn scrub_and_repair_super_stripe(
    copies: &[&[u8]],
    interleave_stripes: usize,
    k_per_stripe: usize,
    shard_len: usize,
    expected_root: &[u8; 32],
) -> Result<(EncodedSuperStripe, usize)> {
    let (_shards_per_stripe, total_shards, _data_region_len, _expected_wire) =
        checked_super_stripe_dims(interleave_stripes, k_per_stripe, shard_len)?;
    let (data_shards, _repaired_data) = decode_or_merge_super_stripe(
        copies,
        interleave_stripes,
        k_per_stripe,
        shard_len,
        Some(expected_root),
    )?;
    let rebuilt = encode_super_stripe(&data_shards, interleave_stripes, k_per_stripe, shard_len)?;
    if !daytool_crypto_common::secure::ct_eq(&rebuilt.super_stripe_root, expected_root) {
        return Err(RocinError::Tampered(
            "rebuilt Super-Stripe Merkle root mismatch after scrub".into(),
        ));
    }
    // Count every shard (both data and parity) that differed in copy 0 compared to the pristine rebuilt output.
    let copy0 = copies[0];
    let mut repaired_total = 0usize;
    for flat_idx in 0..total_shards {
        let start = flat_idx * shard_len;
        let end = start + shard_len;
        if copy0[start..end] != rebuilt.wire_bytes[start..end] {
            repaired_total += 1;
        }
    }
    Ok((rebuilt, repaired_total))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_shards(count: usize, shard_len: usize) -> Vec<Vec<u8>> {
        (0..count)
            .map(|i| {
                let mut v = vec![0u8; shard_len];
                for (j, b) in v.iter_mut().enumerate() {
                    *b = ((i * 31 + j * 17 + 7) & 0xFF) as u8;
                }
                v
            })
            .collect()
    }

    #[test]
    fn survives_50_percent_random_and_continuous_burst_destruction() {
        let interleave = 4;
        let k = 16; // 4 stripes * 16 data = 64 data + 64 parity = 128 shards
        let shard_len = 4160;
        let orig = sample_shards(interleave * k, shard_len);
        let enc = encode_super_stripe(&orig, interleave, k, shard_len).unwrap();

        // 1. Continuous 50% burst wipe right across the middle of the interleaved region!
        let mut burst = enc.wire_bytes.clone();
        let data_region = interleave * 2 * k * shard_len;
        let burst_len = data_region / 2;
        let burst_start = data_region / 4;
        for b in &mut burst[burst_start..burst_start + burst_len] {
            *b = 0x00;
        }

        let health = inspect_super_stripe_health(
            &burst,
            0,
            interleave,
            k,
            shard_len,
            Some(&enc.super_stripe_root),
        )
        .unwrap();
        assert!(health.recoverable);
        assert_eq!(health.worst_stripe_margin, 0);

        let (dec, _) = decode_or_merge_super_stripe(
            &[&burst],
            interleave,
            k,
            shard_len,
            Some(&enc.super_stripe_root),
        )
        .unwrap();
        assert_eq!(dec, orig);

        // Non-decrypting scrub restores exact original wire_bytes byte-for-byte!
        let (rebuilt, _) = scrub_and_repair_super_stripe(
            &[&burst],
            interleave,
            k,
            shard_len,
            &enc.super_stripe_root,
        )
        .unwrap();
        assert_eq!(rebuilt.wire_bytes, enc.wire_bytes);

        // 2. Corrupting 1 MORE shard (> 50% in one stripe) must fail with FecUnrecoverable
        let mut over = burst.clone();
        // Flip a byte in shard 0 (which wasn't in the middle burst)
        over[0] ^= 0xFF;
        let health_over = inspect_super_stripe_health(
            &over,
            0,
            interleave,
            k,
            shard_len,
            Some(&enc.super_stripe_root),
        )
        .unwrap();
        assert!(!health_over.recoverable);
        assert!(health_over.worst_stripe_margin < 0);
        assert!(decode_or_merge_super_stripe(
            &[&over],
            interleave,
            k,
            shard_len,
            Some(&enc.super_stripe_root),
        )
        .is_err());
    }

    #[test]
    fn multi_copy_merge_rescue_recovers_two_75_percent_destroyed_copies() {
        let interleave = 4;
        let k = 8; // 32 data + 32 parity = 64 shards
        let shard_len = 4160;
        let orig = sample_shards(interleave * k, shard_len);
        let enc = encode_super_stripe(&orig, interleave, k, shard_len).unwrap();

        let total_shards = interleave * 2 * k;
        let mut copy_a = enc.wire_bytes.clone();
        let mut copy_b = enc.wire_bytes.clone();

        // Destroy 75% of shards in copy_a (keep slots 0..4 in every stripe = 25%)
        // Destroy 75% of shards in copy_b (keep slots 4..8 in every stripe = 25%, disjoint!)
        for slot in 0..(2 * k) {
            for s in 0..interleave {
                let flat = slot * interleave + s;
                let off = flat * shard_len;
                if slot >= k / 2 {
                    copy_a[off] ^= 0xAA;
                }
                if slot < k / 2 || slot >= k {
                    copy_b[off] ^= 0x55;
                }
            }
        }

        // Neither copy can recover alone!
        assert!(decode_or_merge_super_stripe(
            &[&copy_a],
            interleave,
            k,
            shard_len,
            Some(&enc.super_stripe_root)
        )
        .is_err());
        assert!(decode_or_merge_super_stripe(
            &[&copy_b],
            interleave,
            k,
            shard_len,
            Some(&enc.super_stripe_root)
        )
        .is_err());

        // Merging copy_a + copy_b yields 50% healthy shards -> 100% lossless recovery!
        let (merged, _) = decode_or_merge_super_stripe(
            &[&copy_a, &copy_b],
            interleave,
            k,
            shard_len,
            Some(&enc.super_stripe_root),
        )
        .unwrap();
        assert_eq!(merged, orig);

        // Also test TMR hash table damage (corrupt 1 full copy of the hash table)
        let mut copy_c = enc.wire_bytes.clone();
        let data_region = total_shards * shard_len;
        for b in &mut copy_c[data_region..data_region + total_shards * 32] {
            *b ^= 0xFF;
        }
        let h_c = inspect_super_stripe_health(
            &copy_c,
            0,
            interleave,
            k,
            shard_len,
            Some(&enc.super_stripe_root),
        )
        .unwrap();
        assert!(h_c.tmr_hash_table_repaired);
        assert!(h_c.recoverable);
    }
}
