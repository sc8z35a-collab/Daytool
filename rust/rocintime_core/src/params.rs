//! Hardcoded `drand quicknet` parameters, compile-time 10-year lock enforcement,
//! and 3-tier adaptive geometry / size-budget planner.

use crate::error::{Result, RocinError};

/// Format version of `capsule.rtime` and `manifest.json`.
pub const FORMAT_VERSION: u16 = 1;

/// 16-byte sync magic placed at the start of every Superblock copy (for carving).
pub const SUPERBLOCK_MAGIC: [u8; 16] = *b"RTIME1_SUPERBLK!";

/// Domain separator for production 10-year capsules.
pub const DOMAIN_PROD_2FA: &[u8] = b"ROCINTIME/v1/two-factor";
pub const DOMAIN_PROD_TIMELOCK_ONLY: &[u8] = b"ROCINTIME/v1/timelock-only";

/// Separate domain prefix used ONLY when compiled with `--features test-short-lock`.
#[cfg(feature = "test-short-lock")]
pub const DOMAIN_TEST_2FA: &[u8] = b"ROCINTIME-TESTONLY/v1/two-factor";
#[cfg(feature = "test-short-lock")]
pub const DOMAIN_TEST_TIMELOCK_ONLY: &[u8] = b"ROCINTIME-TESTONLY/v1/timelock-only";

/// Hardcoded `drand quicknet` mainnet parameters (primary verified 2026-11-30).
pub const DRAND_NETWORK_ID: &str = "quicknet";
pub const DRAND_SCHEME_ID: &str = "bls-unchained-g1-rfc9380";
pub const DRAND_CHAIN_HASH_HEX: &str =
    "52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971";
pub const DRAND_CHAIN_HASH: [u8; 32] = [
    0x52, 0xdb, 0x9b, 0xa7, 0x0e, 0x0c, 0xc0, 0xf6, 0xea, 0xf7, 0x80, 0x3d, 0xd0, 0x74, 0x47, 0xa1,
    0xf5, 0x47, 0x77, 0x35, 0xfd, 0x3f, 0x66, 0x17, 0x92, 0xba, 0x94, 0x60, 0x0c, 0x84, 0xe9, 0x71,
];
/// Round 1 timestamp: 2023-08-23T15:09:27Z.
pub const DRAND_GENESIS_TIME: u64 = 1_692_803_367;
/// Period between rounds in seconds.
pub const DRAND_PERIOD_SEC: u64 = 3;

/// Hardcoded 96-byte compressed BLS12-381 G2 master public key of `drand quicknet`.
pub const DRAND_PUBLIC_KEY_G2_HEX: &str = "83cf0f2896adee7eb8b5f01fcad3912212c437e0073e911fb90022d3e760183c8c4b450b6a0a6c3ac6a5776a2d1064510d1fec758c921cc22b0e17e63aaf4bcb5ed66304de9cf809bd274ca73bab4af5a6e9c76a4bc09e76eae8991ef5ece45a";
pub const DRAND_PUBLIC_KEY_G2: [u8; 96] = [
    0x83, 0xcf, 0x0f, 0x28, 0x96, 0xad, 0xee, 0x7e, 0xb8, 0xb5, 0xf0, 0x1f, 0xca, 0xd3, 0x91, 0x22,
    0x12, 0xc4, 0x37, 0xe0, 0x07, 0x3e, 0x91, 0x1f, 0xb9, 0x00, 0x22, 0xd3, 0xe7, 0x60, 0x18, 0x3c,
    0x8c, 0x4b, 0x45, 0x0b, 0x6a, 0x0a, 0x6c, 0x3a, 0xc6, 0xa5, 0x77, 0x6a, 0x2d, 0x10, 0x64, 0x51,
    0x0d, 0x1f, 0xec, 0x75, 0x8c, 0x92, 0x1c, 0xc2, 0x2b, 0x0e, 0x17, 0xe6, 0x3a, 0xaf, 0x4b, 0xcb,
    0x5e, 0xd6, 0x63, 0x04, 0xde, 0x9c, 0xf8, 0x09, 0xbd, 0x27, 0x4c, 0xa7, 0x3b, 0xab, 0x4a, 0xf5,
    0xa6, 0xe9, 0xc7, 0x6a, 0x4b, 0xc0, 0x9e, 0x76, 0xea, 0xe8, 0x99, 0x1e, 0xf5, 0xec, 0xe4, 0x5a,
];

/// Hardcoded public `drand quicknet` relays for independent multi-relay quorum fetching.
pub const DRAND_DEFAULT_RELAYS: &[&str] = &[
    "https://api.drand.sh",
    "https://api2.drand.sh",
    "https://api3.drand.sh",
    "https://drand.cloudflare.com",
    "https://api.drand.secureweb3.com:6875",
];

/// Fixed 10-year lock duration in seconds (`365.25 days * 10 years`).
pub const LOCK_SECONDS_10Y: u64 = 315_576_000;
/// Fixed 10-year lock duration in `drand quicknet` rounds (`315_576_000 / 3`).
pub const LOCK_ROUNDS_10Y: u64 = LOCK_SECONDS_10Y / DRAND_PERIOD_SEC;

/// Maximum permitted divergence between two independent relays at sealing time (20 rounds = 60s).
pub const MAX_RELAY_ROUND_SKEW: u64 = 20;

/// Storage budget multipliers (strict upper bounds).
pub const MAX_MEDIA_SIZE_MULTIPLIER: f64 = 3.0;
pub const MAX_TEXT_SIZE_MULTIPLIER: f64 = 30.0;

/// Chunk record framing overhead: 32 B chunk header + 32 B Dual-AEAD tags = 64 B.
pub const CHUNK_RECORD_OVERHEAD: usize = 64;

/// Lock duration policy enforced by the type system.
///
/// In default / production builds, ONLY [`LockDuration::FixedTenYears`] exists —
/// there is literally no API or runtime parameter to shorten the 10-year lock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LockDuration {
    /// Strict 10-year production lock (`+105_192_000` rounds on `drand quicknet`).
    FixedTenYears,
    /// Test-only short lock under a completely separate cryptographic domain.
    #[cfg(feature = "test-short-lock")]
    TestOnlyRounds(u64),
}

impl LockDuration {
    /// Returns the round delta to add to the verified current round `R_now`.
    pub const fn delta_rounds(self) -> u64 {
        match self {
            Self::FixedTenYears => LOCK_ROUNDS_10Y,
            #[cfg(feature = "test-short-lock")]
            Self::TestOnlyRounds(r) => r,
        }
    }

    pub const fn is_test_only(self) -> bool {
        match self {
            Self::FixedTenYears => false,
            #[cfg(feature = "test-short-lock")]
            Self::TestOnlyRounds(_) => true,
        }
    }

    /// Computes `R_unlock = R_now + delta_rounds` with overflow protection.
    pub fn compute_unlock_round(self, current_round: u64) -> Result<u64> {
        if current_round == 0 {
            return Err(RocinError::InvalidInput(
                "current round must be >= 1".into(),
            ));
        }
        let delta = self.delta_rounds();
        if delta == 0 {
            return Err(RocinError::InvalidInput(
                "lock duration delta_rounds must be >= 1".into(),
            ));
        }
        let unlock = current_round
            .checked_add(delta)
            .ok_or_else(|| RocinError::InvalidInput("unlock round overflow".into()))?;
        checked_quicknet_round_to_unix(unlock)
            .ok_or_else(|| RocinError::InvalidInput("unlock timestamp overflow".into()))?;
        Ok(unlock)
    }
}

/// Checked conversion of a `drand quicknet` round number (`>= 1`) to its canonical Unix timestamp
/// (UTC seconds). Returns `None` on `round == 0` or `u64` overflow.
pub const fn checked_quicknet_round_to_unix(round: u64) -> Option<u64> {
    if round == 0 {
        return None;
    }
    match (round - 1).checked_mul(DRAND_PERIOD_SEC) {
        Some(offset) => DRAND_GENESIS_TIME.checked_add(offset),
        None => None,
    }
}

/// Converts a `drand quicknet` round number (`>= 1`) to its canonical Unix timestamp (UTC seconds).
pub const fn quicknet_round_to_unix(round: u64) -> u64 {
    if round <= 1 {
        DRAND_GENESIS_TIME
    } else {
        DRAND_GENESIS_TIME.saturating_add((round - 1).saturating_mul(DRAND_PERIOD_SEC))
    }
}

/// Protection mode stored in the capsule header and bound into HKDF domain separation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ProtectionMode {
    /// Default: 2-factor AND binding (`K_time` AND `K_user`) with zero offline passphrase oracle.
    TwoFactorAnd = 1,
    /// Opt-in: timelock-only (`K_time` only, no user secret; caller must record explicit consent).
    TimelockOnly = 2,
}

impl ProtectionMode {
    pub fn from_u8(v: u8) -> Result<Self> {
        match v {
            1 => Ok(Self::TwoFactorAnd),
            2 => Ok(Self::TimelockOnly),
            _ => Err(RocinError::Format(format!("invalid protection mode {v}"))),
        }
    }

    pub fn hkdf_domain(self, lock: LockDuration) -> &'static [u8] {
        match (self, lock.is_test_only()) {
            (Self::TwoFactorAnd, false) => DOMAIN_PROD_2FA,
            (Self::TimelockOnly, false) => DOMAIN_PROD_TIMELOCK_ONLY,
            #[cfg(feature = "test-short-lock")]
            (Self::TwoFactorAnd, true) => DOMAIN_TEST_2FA,
            #[cfg(feature = "test-short-lock")]
            (Self::TimelockOnly, true) => DOMAIN_TEST_TIMELOCK_ONLY,
            #[cfg(not(feature = "test-short-lock"))]
            (_, true) => unreachable!(),
        }
    }
}

/// 3-tier adaptive geometry tier selector.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum GeometryTier {
    /// `<= 1 MiB`: 4 KiB chunks, 4 KiB superblocks, 1-stripe interleave.
    Micro = 0,
    /// `1 MiB ..= 64 MiB`: 64 KiB chunks, 16 KiB superblocks, 4-stripe interleave (up to 16 MiB burst).
    Standard = 1,
    /// `> 64 MiB`: 256 KiB chunks, 64 KiB superblocks, 4-stripe interleave (up to 64 MiB burst).
    LargeVideo = 2,
}

impl GeometryTier {
    pub fn from_u8(v: u8) -> Result<Self> {
        match v {
            0 => Ok(Self::Micro),
            1 => Ok(Self::Standard),
            2 => Ok(Self::LargeVideo),
            _ => Err(RocinError::Format(format!("invalid geometry tier {v}"))),
        }
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::Micro => "MICRO",
            Self::Standard => "STANDARD",
            Self::LargeVideo => "LARGE_VIDEO",
        }
    }

    pub const fn chunk_plain_len(self) -> usize {
        match self {
            Self::Micro => 4 * 1024,
            Self::Standard => 64 * 1024,
            Self::LargeVideo => 256 * 1024,
        }
    }

    pub const fn shard_len(self) -> usize {
        self.chunk_plain_len() + CHUNK_RECORD_OVERHEAD
    }

    pub const fn superblock_len(self) -> usize {
        match self {
            Self::Micro => 4 * 1024,
            Self::Standard => 16 * 1024,
            Self::LargeVideo => 64 * 1024,
        }
    }

    pub const fn interleave_stripes(self) -> usize {
        match self {
            Self::Micro => 1,
            Self::Standard | Self::LargeVideo => 4,
        }
    }

    pub const fn max_k_per_stripe(self) -> usize {
        64
    }

    /// Physical RS(16,16) Superblock body capacity in bytes (`16 * ((sb_len - 192) / 32)`).
    pub const fn max_superblock_body_capacity(self) -> usize {
        16 * ((self.superblock_len() - 192) / 32)
    }

    /// Maximum number of Super-Stripes whose 32-byte Merkle roots can physically fit inside
    /// a tier's RS(16,16) Superblock body alongside fixed metadata, IBE slot, and 2FA slots.
    pub const fn max_super_stripes(self) -> u64 {
        match self {
            Self::Micro => 48,
            Self::Standard => 240,
            Self::LargeVideo => 1008,
        }
    }
}

/// Fully resolved container geometry for a specific archive size.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CapsuleGeometry {
    pub tier: GeometryTier,
    /// Plaintext chunk payload size (4 KiB / 64 KiB / 256 KiB).
    pub chunk_plain_len: usize,
    /// Encrypted chunk record size (`chunk_plain_len + 64`, 64-byte aligned).
    pub shard_len: usize,
    /// Size of each replicated superblock (4 KiB / 16 KiB / 64 KiB).
    pub superblock_len: usize,
    /// Number of logical stripes interleaved per Super-Stripe (1 for MICRO, 4 for STANDARD/LARGE_VIDEO).
    pub interleave_stripes: usize,
    /// Maximum data shards `K` per logical stripe (parity `M = K`, 100% FEC).
    pub max_k_per_stripe: usize,
    /// Target padded inner archive length in bytes (always an exact multiple of `chunk_plain_len * interleave_stripes`).
    pub padded_plain_len: u64,
    /// Total number of plaintext chunks (`padded_plain_len / chunk_plain_len`).
    pub total_data_chunks: u64,
    /// Total number of Super-Stripes.
    pub super_stripe_count: u64,
}

impl CapsuleGeometry {
    /// Plans the 3-tier adaptive geometry and quantized bucket size so that:
    /// - Every stripe has 100% RS-FEC (`M = K`).
    /// - JPEG / Video archives remain strictly within `<= 3.0x` of `orig_content_bytes`
    ///   (for realistic media `>= 50 KiB`).
    /// - Text-only archives (`>= 10 KiB`) remain strictly within `<= 30.0x` of `orig_content_bytes`.
    pub fn plan(archive_raw_len: u64, orig_content_bytes: u64, is_text_only: bool) -> Result<Self> {
        if archive_raw_len == 0 {
            return Err(RocinError::InvalidInput("empty archive".into()));
        }
        const MIB: u64 = 1024 * 1024;
        const KIB: u64 = 1024;

        let tier = if archive_raw_len <= MIB {
            GeometryTier::Micro
        } else if archive_raw_len <= 64 * MIB {
            GeometryTier::Standard
        } else {
            GeometryTier::LargeVideo
        };

        let padded_plain_len = match tier {
            GeometryTier::Micro => {
                if is_text_only {
                    // Text bucket: quasi-log hiding within <= 30x budget (down to 2 KiB text).
                    let candidates: &[u64] = &[
                        4 * KIB,
                        8 * KIB,
                        12 * KIB,
                        16 * KIB,
                        32 * KIB,
                        64 * KIB,
                        128 * KIB,
                        256 * KIB,
                        512 * KIB,
                        768 * KIB,
                        1024 * KIB,
                    ];
                    let min_req = archive_raw_len
                        .div_ceil(4 * KIB)
                        .checked_mul(4 * KIB)
                        .ok_or_else(|| RocinError::Format("padded_plain_len overflow".into()))?;
                    let target_floor = if orig_content_bytes >= 10 * KIB {
                        16 * KIB
                    } else {
                        4 * KIB
                    };
                    let chosen = candidates
                        .iter()
                        .copied()
                        .find(|&b| b >= archive_raw_len.max(target_floor))
                        .unwrap_or(1024 * KIB);
                    // Clamp so text stays well within 30x.
                    let budget_cap_plain = ((orig_content_bytes.saturating_mul(12)) / (4 * KIB))
                        .saturating_mul(4 * KIB);
                    if orig_content_bytes >= 2 * KIB && chosen > budget_cap_plain {
                        min_req.max(4 * KIB)
                    } else {
                        chosen.max(min_req)
                    }
                } else {
                    // Media (JPEG <= 1 MiB): 4-sub-bucket octave spacing (~<= 1.25x pad -> total <= 2.85x).
                    let candidates: &[u64] = &[
                        16 * KIB,
                        24 * KIB,
                        32 * KIB,
                        40 * KIB,
                        48 * KIB,
                        56 * KIB,
                        64 * KIB,
                        72 * KIB,
                        80 * KIB,
                        96 * KIB,
                        112 * KIB,
                        128 * KIB,
                        160 * KIB,
                        192 * KIB,
                        224 * KIB,
                        256 * KIB,
                        320 * KIB,
                        384 * KIB,
                        448 * KIB,
                        512 * KIB,
                        640 * KIB,
                        768 * KIB,
                        896 * KIB,
                        1024 * KIB,
                    ];
                    candidates
                        .iter()
                        .copied()
                        .find(|&b| b >= archive_raw_len)
                        .unwrap_or(1024 * KIB)
                }
            }
            GeometryTier::Standard => {
                // 4-sub-bucket octave spacing, every bucket is a multiple of 256 KiB (4 * 64 KiB).
                let candidates_kib: &[u64] = &[
                    1280, 1536, 1792, 2048, 2560, 3072, 3584, 4096, 5120, 6144, 7168, 8192, 10240,
                    12288, 14336, 16384, 20480, 24576, 28672, 32768, 40960, 49152, 57344, 65536,
                ];
                candidates_kib
                    .iter()
                    .map(|&k| k * KIB)
                    .find(|&b| b >= archive_raw_len)
                    .unwrap_or(64 * MIB)
            }
            GeometryTier::LargeVideo => {
                // Linear adaptive steps, always a multiple of 16 MiB (= 4 stripes * 16 chunks * 256 KiB).
                let step = if archive_raw_len <= 128 * MIB {
                    16 * MIB
                } else if archive_raw_len <= 512 * MIB {
                    32 * MIB
                } else if archive_raw_len <= 2048 * MIB {
                    128 * MIB
                } else {
                    256 * MIB
                };
                archive_raw_len
                    .div_ceil(step)
                    .checked_mul(step)
                    .ok_or_else(|| RocinError::Format("padded_plain_len overflow".into()))?
            }
        };

        Self::from_exact_params(tier, padded_plain_len)
    }

    /// Reconstructs and validates geometry from stored header parameters.
    pub fn from_exact_params(tier: GeometryTier, padded_plain_len: u64) -> Result<Self> {
        let max_super_stripes = tier.max_super_stripes();
        let chunk_plain_len = tier.chunk_plain_len();
        let interleave_stripes = tier.interleave_stripes();
        let unit = (chunk_plain_len as u64)
            .checked_mul(interleave_stripes as u64)
            .ok_or_else(|| RocinError::Format("geometry unit overflow".into()))?;
        if padded_plain_len == 0 || padded_plain_len % unit != 0 {
            return Err(RocinError::Format(format!(
                "padded_plain_len {padded_plain_len} not aligned to {unit} bytes for tier {}",
                tier.name()
            )));
        }
        let total_data_chunks = padded_plain_len / (chunk_plain_len as u64);
        let max_k_per_stripe = tier.max_k_per_stripe();
        let max_chunks_per_super = (interleave_stripes as u64)
            .checked_mul(max_k_per_stripe as u64)
            .ok_or_else(|| RocinError::Format("max_chunks_per_super overflow".into()))?;
        let super_stripe_count = total_data_chunks.div_ceil(max_chunks_per_super);
        if super_stripe_count == 0 || super_stripe_count > max_super_stripes {
            return Err(RocinError::Format(format!(
                "super_stripe_count {super_stripe_count} exceeds tier {} max {max_super_stripes}",
                tier.name()
            )));
        }
        Ok(Self {
            tier,
            chunk_plain_len,
            shard_len: tier.shard_len(),
            superblock_len: tier.superblock_len(),
            interleave_stripes,
            max_k_per_stripe,
            padded_plain_len,
            total_data_chunks,
            super_stripe_count,
        })
    }

    /// Returns `(k_per_stripe, m_per_stripe)` for a given `super_stripe_idx`.
    /// Every logical stripe in that Super-Stripe has `k_per_stripe` data shards and
    /// `m_per_stripe == k_per_stripe` parity shards (100% RS-FEC).
    pub fn super_stripe_km(&self, super_stripe_idx: u64) -> Result<(usize, usize)> {
        if super_stripe_idx >= self.super_stripe_count {
            return Err(RocinError::Format("super-stripe index out of range".into()));
        }
        let max_chunks_per_super = (self.interleave_stripes as u64)
            .checked_mul(self.max_k_per_stripe as u64)
            .ok_or_else(|| RocinError::Format("max_chunks_per_super overflow".into()))?;
        let start_chunk = super_stripe_idx
            .checked_mul(max_chunks_per_super)
            .ok_or_else(|| RocinError::Format("start_chunk overflow".into()))?;
        let remaining = self
            .total_data_chunks
            .checked_sub(start_chunk)
            .ok_or_else(|| RocinError::Format("remaining chunks underflow".into()))?;
        let super_chunks = usize::try_from(remaining.min(max_chunks_per_super))
            .map_err(|_| RocinError::Format("super-stripe chunk count exceeds usize".into()))?;
        if super_chunks == 0 || super_chunks % self.interleave_stripes != 0 {
            return Err(RocinError::Format(
                "super-stripe chunk count not divisible by interleave_stripes".into(),
            ));
        }
        let k = super_chunks / self.interleave_stripes;
        Ok((k, k))
    }

    /// Exact byte length of one Super-Stripe on disk:
    /// interleaved shards `(interleave * 2 * k * shard_len)` + 3x TMR shard hash table `(3 * (interleave * 2 * k * 32))`.
    pub fn super_stripe_wire_len(&self, super_stripe_idx: u64) -> Result<u64> {
        let (k, m) = self.super_stripe_km(super_stripe_idx)?;
        let total_shards =
            (self.interleave_stripes as u64)
                .checked_mul((k as u64).checked_add(m as u64).ok_or_else(|| {
                    RocinError::Format("super-stripe shard count overflow".into())
                })?)
                .ok_or_else(|| RocinError::Format("super-stripe shard count overflow".into()))?;
        let shards_bytes = total_shards
            .checked_mul(self.shard_len as u64)
            .ok_or_else(|| RocinError::Format("super-stripe shards_bytes overflow".into()))?;
        let tmr_hash_bytes = total_shards
            .checked_mul(3 * 32)
            .ok_or_else(|| RocinError::Format("super-stripe tmr_hash_bytes overflow".into()))?;
        shards_bytes
            .checked_add(tmr_hash_bytes)
            .ok_or_else(|| RocinError::Format("super-stripe wire length overflow".into()))
    }

    /// Returns the index of the Super-Stripe after which Superblock Copy #1 is placed.
    /// For `S >= 2`, Copy #1 sits in the exact middle (`S / 2`).
    /// For `S == 1`, Copy #1 sits immediately after Super-Stripe #0 (and before Copy #2).
    pub const fn mid_superblock_after_stripe(&self) -> u64 {
        if self.super_stripe_count >= 2 {
            self.super_stripe_count / 2
        } else {
            self.super_stripe_count
        }
    }

    /// Computes exact byte offsets of Superblock Copies `[0, 1, 2]` and total `capsule.rtime` length.
    pub fn layout_offsets(&self) -> Result<([u64; 3], Vec<u64>, u64)> {
        let ss_cap = usize::try_from(self.super_stripe_count)
            .map_err(|_| RocinError::Format("super_stripe_count exceeds platform usize".into()))?;
        let sb = self.superblock_len as u64;
        let mid_after = self.mid_superblock_after_stripe();
        let mut cursor = sb; // Copy #0 is at offset 0
        let mut ss_offsets = Vec::with_capacity(ss_cap);
        let mut sb1_offset = 0u64;

        for idx in 0..self.super_stripe_count {
            ss_offsets.push(cursor);
            let wire_len = self.super_stripe_wire_len(idx)?;
            cursor = cursor
                .checked_add(wire_len)
                .ok_or_else(|| RocinError::Format("container layout offset overflow".into()))?;
            if idx + 1 == mid_after {
                sb1_offset = cursor;
                cursor = cursor
                    .checked_add(sb)
                    .ok_or_else(|| RocinError::Format("container layout offset overflow".into()))?;
            }
        }
        let sb2_offset = cursor;
        cursor = cursor
            .checked_add(sb)
            .ok_or_else(|| RocinError::Format("container layout offset overflow".into()))?;
        Ok(([0, sb1_offset, sb2_offset], ss_offsets, cursor))
    }

    /// Maximum continuous burst corruption (in bytes) tolerated inside a single full Super-Stripe.
    pub const fn max_continuous_burst_bytes(&self) -> u64 {
        (self.interleave_stripes as u64)
            .saturating_mul(self.max_k_per_stripe as u64)
            .saturating_mul(self.shard_len as u64)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_ten_year_constants() {
        assert_eq!(LOCK_SECONDS_10Y, 315_576_000);
        assert_eq!(LOCK_ROUNDS_10Y, 105_192_000);
        assert_eq!(
            quicknet_round_to_unix(1000),
            1_692_803_367 + 999 * 3 // 2023-08-23T15:59:24Z
        );
        let r = LockDuration::FixedTenYears
            .compute_unlock_round(1_000)
            .unwrap();
        assert_eq!(r, 105_193_000);
    }

    #[test]
    fn media_budget_stays_under_3x_across_all_tiers() {
        let sizes: &[u64] = &[
            60 * 1024,
            100 * 1024,
            129 * 1024,
            513 * 1024,
            1024 * 1024,
            1025 * 1024,
            3 * 1024 * 1024,
            17 * 1024 * 1024,
            64 * 1024 * 1024,
            65 * 1024 * 1024,
            129 * 1024 * 1024,
            513 * 1024 * 1024,
            1024 * 1024 * 1024,
            10 * 1024 * 1024 * 1024,
        ];
        const COMPANION_OVERHEAD: u64 = 24 * 1024;
        for &s in sizes {
            let geom = CapsuleGeometry::plan(s + 128, s, false).unwrap();
            let (_, _, rtime_len) = geom.layout_offsets().unwrap();
            let total = rtime_len + COMPANION_OVERHEAD;
            let ratio = total as f64 / s as f64;
            assert!(
                ratio <= MAX_MEDIA_SIZE_MULTIPLIER,
                "size {s} (tier {:?}) ratio {ratio:.3}x exceeded 3.0x (total={total})",
                geom.tier
            );
        }
    }

    #[test]
    fn text_budget_stays_under_30x() {
        let sizes: &[u64] = &[
            2 * 1024,
            10 * 1024,
            50 * 1024,
            200 * 1024,
            1024 * 1024,
            2 * 1024 * 1024,
        ];
        const COMPANION_OVERHEAD: u64 = 18 * 1024;
        for &s in sizes {
            let geom = CapsuleGeometry::plan(s + 128, s, true).unwrap();
            let (_, _, rtime_len) = geom.layout_offsets().unwrap();
            let total = rtime_len + COMPANION_OVERHEAD;
            let ratio = total as f64 / s as f64;
            assert!(
                ratio <= MAX_TEXT_SIZE_MULTIPLIER,
                "text size {s} ratio {ratio:.3}x exceeded 30.0x (total={total})"
            );
        }
    }
}
