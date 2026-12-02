//! `capsule.rtime` binary container: triplicated RS(16,16)-protected self-describing
//! Superblocks, streaming Dual-AEAD chunk encryption with full AAD binding,
//! 100% RS-FEC Super-Stripes, ZIP-bypass carving, non-decrypting scrub/repair (Idea 1),
//! multi-copy merge rescue (Idea 8), and parallel bit-rot health gauge (Idea 10).

use daytool_crypto_common::dual::DualKey;
use daytool_crypto_common::secure::{random_array, SecureBuf};
#[cfg(feature = "parallel")]
use rayon::prelude::*;
use sha2::{Digest, Sha256, Sha512};
use zeroize::Zeroize;

use crate::error::{Result, RocinError};
use crate::fec::{
    compute_capsule_merkle_root, decode_or_merge_super_stripe, encode_super_stripe,
    inspect_super_stripe_health, scrub_and_repair_super_stripe, SuperStripeHealth,
};
use crate::kdf::{
    derive_chunk_dual_key, derive_root_dek, Argon2Config, ZeroOracleUserSlots,
    WRAPPED_USER_SLOT_LEN,
};
use crate::params::{
    CapsuleGeometry, GeometryTier, LockDuration, ProtectionMode, CHUNK_RECORD_OVERHEAD,
    DRAND_CHAIN_HASH, FORMAT_VERSION, SUPERBLOCK_MAGIC,
};
use crate::tlock_ibe::{TimelockCiphertext, TIMELOCK_CT_LEN};

const CHUNK_AAD_MAGIC: [u8; 8] = *b"RTIME1\0\0";
const CHUNK_HDR_LEN: usize = 32;
const SB_SYNC_HDR_LEN: usize = 64;
const SB_SLICE_CRCS_LEN: usize = 32 * 4; // 128 B
const SB_META_PREFIX_LEN: usize = SB_SYNC_HDR_LEN + SB_SLICE_CRCS_LEN; // 192 B
const SB_RS_K: usize = 16;
const SB_RS_M: usize = 16;

/// Extensible timelock slot (Idea 3: `timelock_slots[]` array allows future independent
/// public or post-quantum timelock networks without breaking v1.0 containers).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TimelockSlot {
    /// `1` = `drand quicknet` (`bls-unchained-g1-rfc9380`).
    pub slot_type: u8,
    pub chain_hash: [u8; 32],
    pub unlock_round: u64,
    pub ciphertext: TimelockCiphertext,
}

/// Self-describing Superblock replicated 3x (start, middle, end) inside `capsule.rtime`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Superblock {
    pub format_version: u16,
    /// Onion re-sealing depth (Idea 1: `0` in v1.0; incremented when wrapped by a future PQC outer layer).
    pub layer_depth: u8,
    /// Reserved flags for future outer onion wrapping (Idea 1).
    pub outer_wrap_flags: u32,
    /// Reserved flags for v1.1 decoy / plausible deniability slots (Idea 4; `0` in v1.0).
    pub decoy_slot_flags: u32,
    pub protection_mode: ProtectionMode,
    pub is_test_only_domain: bool,
    pub tier: GeometryTier,
    pub padded_plain_len: u64,
    pub capsule_id: [u8; 16],
    pub capsule_salt: [u8; 32],
    pub created_round: u64,
    pub unlock_round: u64,
    pub unlock_utc_sec: u64,
    pub timelock_slots: Vec<TimelockSlot>,
    pub user_slots: Option<ZeroOracleUserSlots>,
    pub super_stripe_roots: Vec<[u8; 32]>,
    pub capsule_merkle_root: [u8; 32],
}

/// Located Superblock plus its reconstructed `capsule.rtime` byte span inside a buffer or `.zip`.
#[derive(Clone, Debug)]
pub struct LocatedContainer {
    pub superblock: Superblock,
    pub geometry: CapsuleGeometry,
    /// Byte offset where `capsule.rtime` begins in the scanned input slice.
    pub rtime_start: usize,
    /// Expected total byte length of `capsule.rtime`.
    pub rtime_len: usize,
    /// Which Superblock copy (`0`, `1`, or `2`) succeeded.
    pub recovered_from_copy: u8,
    /// Whether inner RS(16, 16) had to repair bit-rot inside the Superblock itself.
    pub superblock_rs_repaired: bool,
}

/// Capsule-wide bit-rot health report (Idea 10).
#[derive(Clone, Debug)]
pub struct ContainerHealthReport {
    pub geometry: CapsuleGeometry,
    pub healthy_superblock_copies: u8,
    pub total_shards: usize,
    pub healthy_shards: usize,
    pub damaged_shards: usize,
    pub health_ratio: f64,
    pub worst_stripe_margin: isize,
    pub remaining_burst_tolerance_bytes: u64,
    pub recoverable: bool,
    pub needs_repair: bool,
    pub super_stripes: Vec<SuperStripeHealth>,
}

impl Superblock {
    /// Canonical hash of the core immutable header parameters (excluding Merkle roots so
    /// `Root DEK` can be derived BEFORE chunks are encrypted, while still binding
    /// version, layer_depth, mode, domain, geometry, capsule_id, salts, unlock_round, and IBE slots).
    pub fn header_core_hash(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"RT1/header-core/v1");
        h.update(self.format_version.to_be_bytes());
        h.update([self.layer_depth]);
        h.update(self.outer_wrap_flags.to_be_bytes());
        h.update(self.decoy_slot_flags.to_be_bytes());
        h.update([
            self.protection_mode as u8,
            u8::from(self.is_test_only_domain),
        ]);
        h.update([self.tier as u8]);
        h.update(self.padded_plain_len.to_be_bytes());
        h.update(self.capsule_id);
        h.update(self.capsule_salt);
        h.update(self.created_round.to_be_bytes());
        h.update(self.unlock_round.to_be_bytes());
        h.update(self.unlock_utc_sec.to_be_bytes());
        h.update((self.timelock_slots.len() as u16).to_be_bytes());
        for slot in &self.timelock_slots {
            h.update([slot.slot_type]);
            h.update(slot.chain_hash);
            h.update(slot.unlock_round.to_be_bytes());
            h.update(slot.ciphertext.to_bytes());
        }
        if let Some(ref us) = self.user_slots {
            h.update([1u8]);
            h.update(us.argon2.m_kib.to_be_bytes());
            h.update(us.argon2.t_cost.to_be_bytes());
            h.update(us.argon2.p_lanes.to_be_bytes());
            h.update(us.pw_salt);
            h.update(us.rc_salt);
            h.update(us.pw_wrapped_k_user);
            h.update(us.rc_wrapped_k_user);
        } else {
            h.update([0u8]);
        }
        h.finalize().into()
    }

    pub fn geometry(&self) -> Result<CapsuleGeometry> {
        CapsuleGeometry::from_exact_params(self.tier, self.padded_plain_len)
    }

    /// Serializes the canonical Superblock body followed by a 64-byte SHA-512 integrity trailer.
    pub fn serialize_body(&self) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(512 + self.super_stripe_roots.len() * 32);
        out.extend_from_slice(&self.format_version.to_be_bytes());
        out.push(self.layer_depth);
        out.extend_from_slice(&self.outer_wrap_flags.to_be_bytes());
        out.extend_from_slice(&self.decoy_slot_flags.to_be_bytes());
        out.push(self.protection_mode as u8);
        out.push(u8::from(self.is_test_only_domain));
        out.push(self.tier as u8);
        out.extend_from_slice(&self.padded_plain_len.to_be_bytes());
        out.extend_from_slice(&self.capsule_id);
        out.extend_from_slice(&self.capsule_salt);
        out.extend_from_slice(&self.created_round.to_be_bytes());
        out.extend_from_slice(&self.unlock_round.to_be_bytes());
        out.extend_from_slice(&self.unlock_utc_sec.to_be_bytes());

        if self.timelock_slots.is_empty() || self.timelock_slots.len() > 8 {
            return Err(RocinError::Format("invalid timelock_slots count".into()));
        }
        out.push(self.timelock_slots.len() as u8);
        for slot in &self.timelock_slots {
            out.push(slot.slot_type);
            out.extend_from_slice(&slot.chain_hash);
            out.extend_from_slice(&slot.unlock_round.to_be_bytes());
            out.extend_from_slice(&slot.ciphertext.to_bytes());
        }

        if let Some(ref us) = self.user_slots {
            out.push(1);
            out.extend_from_slice(&us.argon2.m_kib.to_be_bytes());
            out.extend_from_slice(&us.argon2.t_cost.to_be_bytes());
            out.extend_from_slice(&us.argon2.p_lanes.to_be_bytes());
            out.extend_from_slice(&us.pw_salt);
            out.extend_from_slice(&us.rc_salt);
            out.extend_from_slice(&us.pw_wrapped_k_user);
            out.extend_from_slice(&us.rc_wrapped_k_user);
        } else {
            out.push(0);
        }

        if self.super_stripe_roots.is_empty() || self.super_stripe_roots.len() > 10_000 {
            return Err(RocinError::Format(
                "invalid super_stripe_roots count".into(),
            ));
        }
        out.extend_from_slice(&(self.super_stripe_roots.len() as u32).to_be_bytes());
        for r in &self.super_stripe_roots {
            out.extend_from_slice(r);
        }
        out.extend_from_slice(&self.capsule_merkle_root);

        let digest = Sha512::digest(&out);
        out.extend_from_slice(&digest);
        Ok(out)
    }

    pub fn deserialize_body(raw: &[u8]) -> Result<Self> {
        if raw.len() < 128 {
            return Err(RocinError::Format("Superblock body too short".into()));
        }
        let body = &raw[..raw.len() - 64];
        let expected_sha = &raw[raw.len() - 64..];
        let actual_sha = Sha512::digest(body);
        if !daytool_crypto_common::secure::ct_eq(actual_sha.as_slice(), expected_sha) {
            return Err(RocinError::Tampered("Superblock SHA-512 mismatch".into()));
        }

        let mut p = 0usize;
        let read_exact = |p: &mut usize, n: usize| -> Result<&[u8]> {
            let end = p
                .checked_add(n)
                .ok_or_else(|| RocinError::Format("Superblock cursor overflow".into()))?;
            if end > body.len() {
                return Err(RocinError::Format("truncated Superblock body".into()));
            }
            let s = &body[*p..end];
            *p = end;
            Ok(s)
        };

        let format_version = u16::from_be_bytes(read_exact(&mut p, 2)?.try_into().unwrap());
        if format_version != FORMAT_VERSION {
            return Err(RocinError::UnsupportedVersion(format_version));
        }
        let layer_depth = read_exact(&mut p, 1)?[0];
        let outer_wrap_flags = u32::from_be_bytes(read_exact(&mut p, 4)?.try_into().unwrap());
        let decoy_slot_flags = u32::from_be_bytes(read_exact(&mut p, 4)?.try_into().unwrap());
        if layer_depth != 0 || outer_wrap_flags != 0 || decoy_slot_flags != 0 {
            return Err(RocinError::Format(
                "unsupported non-zero v1.0 Superblock extension flags".into(),
            ));
        }
        let protection_mode = ProtectionMode::from_u8(read_exact(&mut p, 1)?[0])?;
        let is_test_only_domain = match read_exact(&mut p, 1)?[0] {
            0 => false,
            1 => true,
            _ => return Err(RocinError::Format("invalid domain flag".into())),
        };
        let tier = GeometryTier::from_u8(read_exact(&mut p, 1)?[0])?;
        let padded_plain_len = u64::from_be_bytes(read_exact(&mut p, 8)?.try_into().unwrap());
        let mut capsule_id = [0u8; 16];
        capsule_id.copy_from_slice(read_exact(&mut p, 16)?);
        let mut capsule_salt = [0u8; 32];
        capsule_salt.copy_from_slice(read_exact(&mut p, 32)?);
        let created_round = u64::from_be_bytes(read_exact(&mut p, 8)?.try_into().unwrap());
        let unlock_round = u64::from_be_bytes(read_exact(&mut p, 8)?.try_into().unwrap());
        let unlock_utc_sec = u64::from_be_bytes(read_exact(&mut p, 8)?.try_into().unwrap());

        if created_round == 0
            || unlock_round == 0
            || unlock_round < created_round
            || unlock_utc_sec != crate::params::quicknet_round_to_unix(unlock_round)
        {
            return Err(RocinError::Format(
                "Superblock round or unlock_utc_sec inconsistent".into(),
            ));
        }

        let slot_count = read_exact(&mut p, 1)?[0] as usize;
        if slot_count == 0 || slot_count > 8 {
            return Err(RocinError::Format("invalid timelock_slots count".into()));
        }
        let mut timelock_slots = Vec::with_capacity(slot_count);
        for _ in 0..slot_count {
            let slot_type = read_exact(&mut p, 1)?[0];
            let mut chain_hash = [0u8; 32];
            chain_hash.copy_from_slice(read_exact(&mut p, 32)?);
            let slot_round = u64::from_be_bytes(read_exact(&mut p, 8)?.try_into().unwrap());
            let ct = TimelockCiphertext::from_bytes(read_exact(&mut p, TIMELOCK_CT_LEN)?)?;
            if slot_type != 1 || chain_hash != DRAND_CHAIN_HASH || slot_round != unlock_round {
                return Err(RocinError::Tampered(
                    "Superblock timelock slot inconsistent with drand quicknet header".into(),
                ));
            }
            timelock_slots.push(TimelockSlot {
                slot_type,
                chain_hash,
                unlock_round: slot_round,
                ciphertext: ct,
            });
        }

        let has_user_slots = read_exact(&mut p, 1)?[0];
        let user_slots = match has_user_slots {
            0 => None,
            1 => {
                let m_kib = u32::from_be_bytes(read_exact(&mut p, 4)?.try_into().unwrap());
                let t_cost = u32::from_be_bytes(read_exact(&mut p, 4)?.try_into().unwrap());
                let p_lanes = u32::from_be_bytes(read_exact(&mut p, 4)?.try_into().unwrap());
                let argon2 = Argon2Config {
                    m_kib,
                    t_cost,
                    p_lanes,
                };
                argon2.validate()?;
                let mut pw_salt = [0u8; 32];
                pw_salt.copy_from_slice(read_exact(&mut p, 32)?);
                let mut rc_salt = [0u8; 32];
                rc_salt.copy_from_slice(read_exact(&mut p, 32)?);
                let mut pw_wrapped_k_user = [0u8; WRAPPED_USER_SLOT_LEN];
                pw_wrapped_k_user.copy_from_slice(read_exact(&mut p, WRAPPED_USER_SLOT_LEN)?);
                let mut rc_wrapped_k_user = [0u8; WRAPPED_USER_SLOT_LEN];
                rc_wrapped_k_user.copy_from_slice(read_exact(&mut p, WRAPPED_USER_SLOT_LEN)?);
                Some(ZeroOracleUserSlots {
                    argon2,
                    pw_salt,
                    rc_salt,
                    pw_wrapped_k_user,
                    rc_wrapped_k_user,
                })
            }
            _ => {
                return Err(RocinError::Format(
                    "invalid user_slots presence flag".into(),
                ))
            }
        };
        match (protection_mode, &user_slots) {
            (ProtectionMode::TwoFactorAnd, Some(_)) | (ProtectionMode::TimelockOnly, None) => {}
            _ => {
                return Err(RocinError::Format(
                    "Superblock protection_mode inconsistent with user_slots".into(),
                ));
            }
        }

        let root_count = u32::from_be_bytes(read_exact(&mut p, 4)?.try_into().unwrap()) as usize;
        if root_count == 0 || root_count > 10_000 {
            return Err(RocinError::Format(
                "invalid super_stripe_roots count".into(),
            ));
        }
        let mut super_stripe_roots = Vec::with_capacity(root_count);
        for _ in 0..root_count {
            let mut r = [0u8; 32];
            r.copy_from_slice(read_exact(&mut p, 32)?);
            super_stripe_roots.push(r);
        }
        let mut capsule_merkle_root = [0u8; 32];
        capsule_merkle_root.copy_from_slice(read_exact(&mut p, 32)?);

        if p != body.len() {
            return Err(RocinError::Format(
                "trailing bytes in Superblock body".into(),
            ));
        }
        if !daytool_crypto_common::secure::ct_eq(
            &compute_capsule_merkle_root(&super_stripe_roots),
            &capsule_merkle_root,
        ) {
            return Err(RocinError::Tampered(
                "Superblock capsule_merkle_root inconsistent with super_stripe_roots".into(),
            ));
        }

        let sb = Self {
            format_version,
            layer_depth,
            outer_wrap_flags,
            decoy_slot_flags,
            protection_mode,
            is_test_only_domain,
            tier,
            padded_plain_len,
            capsule_id,
            capsule_salt,
            created_round,
            unlock_round,
            unlock_utc_sec,
            timelock_slots,
            user_slots,
            super_stripe_roots,
            capsule_merkle_root,
        };
        let geom = sb.geometry()?;
        if geom.super_stripe_count != sb.super_stripe_roots.len() as u64 {
            return Err(RocinError::Format(
                "super_stripe_roots count mismatch with geometry".into(),
            ));
        }
        Ok(sb)
    }

    /// Encodes one RS(16, 16)-protected Superblock copy of exact length `tier.superblock_len()`.
    pub fn encode_copy(
        &self,
        copy_index: u8,
        sb_offset: u64,
        rtime_total_len: u64,
    ) -> Result<Vec<u8>> {
        let sb_len = self.tier.superblock_len();
        let slice_len = (sb_len - SB_META_PREFIX_LEN) / (SB_RS_K + SB_RS_M);
        debug_assert_eq!(SB_META_PREFIX_LEN + (SB_RS_K + SB_RS_M) * slice_len, sb_len);
        let data_capacity = SB_RS_K * slice_len;

        let body = self.serialize_body()?;
        if body.len() > data_capacity {
            return Err(RocinError::Format(format!(
                "Superblock body ({} B) exceeds tier {} capacity ({} B)",
                body.len(),
                self.tier.name(),
                data_capacity
            )));
        }

        let mut padded_data = vec![0u8; data_capacity];
        padded_data[..body.len()].copy_from_slice(&body);
        let data_slices: Vec<&[u8]> = padded_data.chunks_exact(slice_len).collect();
        let parity_slices =
            reed_solomon_simd::encode(SB_RS_K, SB_RS_M, data_slices.iter().copied())
                .map_err(|_| RocinError::Crypto("Superblock inner RS encode failed"))?;

        let sb_len_u32 = u32::try_from(sb_len)
            .map_err(|_| RocinError::Format("Superblock length exceeds u32::MAX".into()))?;
        let body_len_u32 = u32::try_from(body.len())
            .map_err(|_| RocinError::Format("Superblock body length exceeds u32::MAX".into()))?;
        let mut out = Vec::with_capacity(sb_len);
        // 64-byte Sync Header
        let mut sync_hdr = [0u8; SB_SYNC_HDR_LEN];
        sync_hdr[0..16].copy_from_slice(&SUPERBLOCK_MAGIC);
        sync_hdr[16..18].copy_from_slice(&self.format_version.to_be_bytes());
        sync_hdr[18] = self.tier as u8;
        sync_hdr[19] = copy_index;
        sync_hdr[20..24].copy_from_slice(&sb_len_u32.to_be_bytes());
        sync_hdr[24..32].copy_from_slice(&sb_offset.to_be_bytes());
        sync_hdr[32..40].copy_from_slice(&rtime_total_len.to_be_bytes());
        sync_hdr[40..44].copy_from_slice(&body_len_u32.to_be_bytes());
        let body_sha = Sha256::digest(&body);
        sync_hdr[44..60].copy_from_slice(&body_sha[..16]);
        let hdr_crc = crc32fast::hash(&sync_hdr[0..60]);
        sync_hdr[60..64].copy_from_slice(&hdr_crc.to_be_bytes());
        out.extend_from_slice(&sync_hdr);

        // 32 x CRC-32 for inner RS(16, 16) slice erasure detection
        for s in &data_slices {
            out.extend_from_slice(&crc32fast::hash(s).to_be_bytes());
        }
        for s in &parity_slices {
            out.extend_from_slice(&crc32fast::hash(s).to_be_bytes());
        }
        // 16 data slices + 16 parity slices
        for s in &data_slices {
            out.extend_from_slice(s);
        }
        for s in &parity_slices {
            out.extend_from_slice(s);
        }
        debug_assert_eq!(out.len(), sb_len);
        Ok(out)
    }

    /// Decodes a single Superblock copy at `slice`, applying inner RS(16, 16) repair if needed.
    /// Returns `(Superblock, copy_index, sb_offset, rtime_total_len, rs_was_used)`.
    pub fn decode_copy(slice: &[u8]) -> Result<(Self, u8, u64, u64, bool)> {
        if slice.len() < SB_SYNC_HDR_LEN || slice[0..16] != SUPERBLOCK_MAGIC {
            return Err(RocinError::Format("missing Superblock magic".into()));
        }
        let expected_crc = u32::from_be_bytes(slice[60..64].try_into().unwrap());
        if crc32fast::hash(&slice[0..60]) != expected_crc {
            return Err(RocinError::Tampered(
                "Superblock sync header CRC mismatch".into(),
            ));
        }
        let version = u16::from_be_bytes(slice[16..18].try_into().unwrap());
        if version != FORMAT_VERSION {
            return Err(RocinError::UnsupportedVersion(version));
        }
        let tier = GeometryTier::from_u8(slice[18])?;
        let copy_index = slice[19];
        let sb_len = u32::from_be_bytes(slice[20..24].try_into().unwrap()) as usize;
        if sb_len != tier.superblock_len() || slice.len() < sb_len {
            return Err(RocinError::Format("Superblock length mismatch".into()));
        }
        let sb_offset = u64::from_be_bytes(slice[24..32].try_into().unwrap());
        let rtime_total_len = u64::from_be_bytes(slice[32..40].try_into().unwrap());
        let body_len = u32::from_be_bytes(slice[40..44].try_into().unwrap()) as usize;
        let expected_sha_prefix = &slice[44..60];

        let slice_len = (sb_len - SB_META_PREFIX_LEN) / (SB_RS_K + SB_RS_M);
        let data_capacity = SB_RS_K * slice_len;
        if body_len < 128 || body_len > data_capacity {
            return Err(RocinError::Format(
                "Superblock body_len out of range".into(),
            ));
        }

        let crcs_raw = &slice[SB_SYNC_HDR_LEN..SB_META_PREFIX_LEN];
        let slices_raw = &slice[SB_META_PREFIX_LEN..sb_len];

        let mut orig_ok: Vec<(usize, &[u8])> = Vec::with_capacity(SB_RS_K);
        let mut rec_ok: Vec<(usize, &[u8])> = Vec::with_capacity(SB_RS_M);
        for i in 0..(SB_RS_K + SB_RS_M) {
            let want_crc = u32::from_be_bytes(crcs_raw[i * 4..(i + 1) * 4].try_into().unwrap());
            let sh = &slices_raw[i * slice_len..(i + 1) * slice_len];
            if crc32fast::hash(sh) == want_crc {
                if i < SB_RS_K {
                    orig_ok.push((i, sh));
                } else {
                    rec_ok.push((i - SB_RS_K, sh));
                }
            }
        }

        let mut rs_damaged = rec_ok.len() < SB_RS_M;
        let reconstructed = if orig_ok.len() == SB_RS_K {
            let mut v = Vec::with_capacity(data_capacity);
            for (_, sh) in orig_ok {
                v.extend_from_slice(sh);
            }
            v
        } else {
            if orig_ok.len() + rec_ok.len() < SB_RS_K {
                return Err(RocinError::Tampered(
                    "Superblock inner RS(16,16) unrecoverable".into(),
                ));
            }
            rs_damaged = true;
            let restored = reed_solomon_simd::decode(
                SB_RS_K,
                SB_RS_M,
                orig_ok.iter().copied(),
                rec_ok.iter().copied(),
            )
            .map_err(|_| RocinError::Tampered("Superblock inner RS decode failed".into()))?;
            let mut v = Vec::with_capacity(data_capacity);
            for i in 0..SB_RS_K {
                if let Some((_, sh)) = orig_ok.iter().find(|(idx, _)| *idx == i) {
                    v.extend_from_slice(sh);
                } else if let Some(sh) = restored.get(&i) {
                    v.extend_from_slice(sh);
                } else {
                    return Err(RocinError::Tampered(
                        "missing restored Superblock slice".into(),
                    ));
                }
            }
            v
        };

        let body = &reconstructed[..body_len];
        let body_sha = Sha256::digest(body);
        if !daytool_crypto_common::secure::ct_eq(&body_sha[..16], expected_sha_prefix) {
            return Err(RocinError::Tampered(
                "Superblock body SHA prefix mismatch".into(),
            ));
        }
        let sb = Self::deserialize_body(body)?;
        if sb.tier != tier {
            return Err(RocinError::Tampered(
                "Superblock sync header tier mismatch with body".into(),
            ));
        }
        let geom = sb.geometry()?;
        let (sb_offsets, _, expected_total) = geom.layout_offsets()?;
        if copy_index > 2
            || sb_offsets[copy_index as usize] != sb_offset
            || expected_total != rtime_total_len
        {
            return Err(RocinError::Tampered(
                "Superblock offset/length inconsistent with geometry".into(),
            ));
        }

        Ok((sb, copy_index, sb_offset, rtime_total_len, rs_damaged))
    }
}

/// Builds the full authenticated AAD for chunk `chunk_idx`.
fn build_chunk_aad(
    capsule_id: &[u8; 16],
    layer_depth: u8,
    chunk_idx: u64,
    is_final: bool,
    plain_len: u32,
) -> [u8; 38] {
    let mut aad = [0u8; 38];
    aad[0..8].copy_from_slice(&CHUNK_AAD_MAGIC);
    aad[8..24].copy_from_slice(capsule_id);
    aad[24] = layer_depth;
    aad[25..33].copy_from_slice(&chunk_idx.to_be_bytes());
    aad[33] = u8::from(is_final);
    aad[34..38].copy_from_slice(&plain_len.to_be_bytes());
    aad
}

/// Encrypts one plaintext chunk into a 64-byte-aligned Dual-AEAD shard (`plain.len() + 64 B`).
pub(crate) fn encrypt_chunk_record(
    root_dek: &[u8],
    capsule_id: &[u8; 16],
    layer_depth: u8,
    chunk_idx: u64,
    is_final: bool,
    plain: &[u8],
) -> Result<Vec<u8>> {
    let plain_len_u32 = u32::try_from(plain.len())
        .map_err(|_| RocinError::InvalidInput("chunk plaintext exceeds u32::MAX".into()))?;
    let shard_cap = plain
        .len()
        .checked_add(CHUNK_RECORD_OVERHEAD)
        .ok_or_else(|| RocinError::Format("chunk shard length overflow".into()))?;
    let chunk_salt = zeroize::Zeroizing::new(random_array::<16>()?);
    let dk: DualKey = derive_chunk_dual_key(root_dek, &chunk_salt, chunk_idx)?;
    let aad = build_chunk_aad(capsule_id, layer_depth, chunk_idx, is_final, plain_len_u32);

    let mut ct = zeroize::Zeroizing::new(plain.to_vec());
    dk.seal_in_place(chunk_idx, &aad, &mut ct)?;

    let mut shard = Vec::with_capacity(shard_cap);
    shard.extend_from_slice(&*chunk_salt);
    shard.extend_from_slice(&plain_len_u32.to_be_bytes());
    shard.push(u8::from(is_final));
    shard.extend_from_slice(&[0u8; 11]); // reserved
    debug_assert_eq!(shard.len(), CHUNK_HDR_LEN);
    shard.extend_from_slice(&ct);
    debug_assert_eq!(shard.len(), shard_cap);
    Ok(shard)
}

/// Decrypts one Dual-AEAD shard and strictly verifies its AAD & framing.
pub(crate) fn decrypt_chunk_record(
    root_dek: &[u8],
    capsule_id: &[u8; 16],
    layer_depth: u8,
    chunk_idx: u64,
    expected_is_final: bool,
    expected_plain_len: usize,
    shard: &[u8],
) -> Result<Vec<u8>> {
    let expected_plain_u32 = u32::try_from(expected_plain_len)
        .map_err(|_| RocinError::InvalidInput("expected chunk length exceeds u32::MAX".into()))?;
    let expected_shard_len = expected_plain_len
        .checked_add(CHUNK_RECORD_OVERHEAD)
        .ok_or_else(|| RocinError::Format("chunk shard length overflow".into()))?;
    if shard.len() != expected_shard_len {
        return Err(RocinError::Tampered("chunk shard length mismatch".into()));
    }
    let mut chunk_salt = zeroize::Zeroizing::new([0u8; 16]);
    chunk_salt.copy_from_slice(&shard[0..16]);
    let stored_plain_len = u32::from_be_bytes(shard[16..20].try_into().unwrap()) as usize;
    let flags = shard[20];
    let is_final = (flags & 1) != 0;
    if stored_plain_len != expected_plain_len
        || is_final != expected_is_final
        || (flags & !1) != 0
        || shard[21..32] != [0u8; 11]
    {
        return Err(RocinError::Tampered("chunk header fields tampered".into()));
    }

    let dk = derive_chunk_dual_key(root_dek, &chunk_salt, chunk_idx)?;
    let aad = build_chunk_aad(
        capsule_id,
        layer_depth,
        chunk_idx,
        expected_is_final,
        expected_plain_u32,
    );
    let mut buf = zeroize::Zeroizing::new(shard[CHUNK_HDR_LEN..].to_vec());
    dk.open_in_place(chunk_idx, &aad, &mut buf)?;
    if buf.len() != expected_plain_len {
        return Err(RocinError::Tampered(
            "decrypted chunk length mismatch".into(),
        ));
    }
    Ok(std::mem::take(&mut *buf))
}

/// Parameters for sealing a `capsule.rtime` container.
pub struct SealContainerParams<'a> {
    pub geometry: CapsuleGeometry,
    pub protection_mode: ProtectionMode,
    pub lock_duration: LockDuration,
    pub created_round: u64,
    pub unlock_round: u64,
    pub unlock_utc_sec: u64,
    pub capsule_id: [u8; 16],
    pub capsule_salt: [u8; 32],
    pub timelock_ct: TimelockCiphertext,
    pub k_time: &'a [u8],
    pub k_user: Option<&'a [u8]>,
    pub user_slots: Option<ZeroOracleUserSlots>,
    pub padded_archive: &'a [u8],
}

/// Seals a padded inner archive into a complete `capsule.rtime` byte buffer with
/// triplicated RS(16,16) Superblocks and 100% RS-FEC interleaved Super-Stripes.
pub fn seal_rtime_container(params: SealContainerParams<'_>) -> Result<(Vec<u8>, Superblock)> {
    let geom = params.geometry;
    if params.padded_archive.len() as u64 != geom.padded_plain_len {
        return Err(RocinError::InvalidInput(
            "padded_archive length does not match CapsuleGeometry".into(),
        ));
    }

    let mut sb = Superblock {
        format_version: FORMAT_VERSION,
        layer_depth: 0,
        outer_wrap_flags: 0,
        decoy_slot_flags: 0,
        protection_mode: params.protection_mode,
        is_test_only_domain: params.lock_duration.is_test_only(),
        tier: geom.tier,
        padded_plain_len: geom.padded_plain_len,
        capsule_id: params.capsule_id,
        capsule_salt: params.capsule_salt,
        created_round: params.created_round,
        unlock_round: params.unlock_round,
        unlock_utc_sec: params.unlock_utc_sec,
        timelock_slots: vec![TimelockSlot {
            slot_type: 1,
            chain_hash: DRAND_CHAIN_HASH,
            unlock_round: params.unlock_round,
            ciphertext: params.timelock_ct,
        }],
        user_slots: params.user_slots,
        super_stripe_roots: Vec::with_capacity(geom.super_stripe_count as usize),
        capsule_merkle_root: [0u8; 32],
    };

    let header_core_hash = sb.header_core_hash();
    let root_dek: SecureBuf = derive_root_dek(
        params.k_time,
        params.k_user,
        &sb.capsule_salt,
        sb.protection_mode,
        params.lock_duration,
        &header_core_hash,
    )?;

    let total_chunks = geom.total_data_chunks;
    let chunk_plain_len = geom.chunk_plain_len;

    // Parallel Dual-AEAD chunk encryption + 100% RS-FEC Super-Stripe encoding.
    let mut encoded_stripes = Vec::with_capacity(geom.super_stripe_count as usize);
    let mut global_chunk_start = 0u64;
    for ss_idx in 0..geom.super_stripe_count {
        let (k, _m) = geom.super_stripe_km(ss_idx)?;
        let n_chunks = geom.interleave_stripes * k;
        let enc_chunk = |local_i: usize| -> Result<Vec<u8>> {
            let c_idx = global_chunk_start + local_i as u64;
            let off = (c_idx as usize) * chunk_plain_len;
            let plain = &params.padded_archive[off..off + chunk_plain_len];
            let is_final = c_idx + 1 == total_chunks;
            encrypt_chunk_record(
                root_dek.as_slice(),
                &sb.capsule_id,
                sb.layer_depth,
                c_idx,
                is_final,
                plain,
            )
        };
        #[cfg(feature = "parallel")]
        let shards: Vec<Vec<u8>> = (0..n_chunks)
            .into_par_iter()
            .map(enc_chunk)
            .collect::<Result<Vec<_>>>()?;
        #[cfg(not(feature = "parallel"))]
        let shards: Vec<Vec<u8>> = (0..n_chunks).map(enc_chunk).collect::<Result<Vec<_>>>()?;
        global_chunk_start += n_chunks as u64;

        let enc_ss = encode_super_stripe(&shards, geom.interleave_stripes, k, geom.shard_len)?;
        sb.super_stripe_roots.push(enc_ss.super_stripe_root);
        encoded_stripes.push(enc_ss.wire_bytes);
    }

    sb.capsule_merkle_root = compute_capsule_merkle_root(&sb.super_stripe_roots);
    let (sb_offsets, _, total_len) = geom.layout_offsets()?;

    let sb_copy0 = sb.encode_copy(0, sb_offsets[0], total_len)?;
    let sb_copy1 = sb.encode_copy(1, sb_offsets[1], total_len)?;
    let sb_copy2 = sb.encode_copy(2, sb_offsets[2], total_len)?;

    let mid_after = geom.mid_superblock_after_stripe() as usize;
    let mut out = Vec::with_capacity(total_len as usize);
    out.extend_from_slice(&sb_copy0);
    for (idx, ss_bytes) in encoded_stripes.into_iter().enumerate() {
        out.extend_from_slice(&ss_bytes);
        if idx + 1 == mid_after {
            out.extend_from_slice(&sb_copy1);
        }
    }
    out.extend_from_slice(&sb_copy2);
    debug_assert_eq!(out.len() as u64, total_len);
    Ok((out, sb))
}

const MAX_CARVE_CANDIDATES: usize = 65_536;
const MAX_CONTAINER_COPIES: usize = 32;

/// Locates and validates a `capsule.rtime` container either directly from raw `capsule.rtime`
/// bytes OR by **carving** across a damaged `.zip` file whose ZIP Central Directory was destroyed!
pub fn locate_or_carve_container(blob: &[u8]) -> Result<LocatedContainer> {
    // Fast path: check offset 0 directly (normal raw capsule.rtime).
    if blob.len() >= SB_SYNC_HDR_LEN && blob[0..16] == SUPERBLOCK_MAGIC {
        if let Ok((sb, copy_idx, sb_off, total_len, rs_used)) = Superblock::decode_copy(blob) {
            if let Ok(total_usize) = usize::try_from(total_len) {
                if sb_off == 0 && total_usize <= blob.len() {
                    let geometry = sb.geometry()?;
                    return Ok(LocatedContainer {
                        superblock: sb,
                        geometry,
                        rtime_start: 0,
                        rtime_len: total_usize,
                        recovered_from_copy: copy_idx,
                        superblock_rs_repaired: rs_used,
                    });
                }
            }
        }
    }

    // Carving path: scan entire blob for 16-byte sync magic `RTIME1_SUPERBLK!`.
    let mut pos = 0usize;
    let mut candidates_checked = 0usize;
    while pos + SB_SYNC_HDR_LEN <= blob.len() {
        if let Some(rel) = find_magic(&blob[pos..], &SUPERBLOCK_MAGIC) {
            candidates_checked += 1;
            if candidates_checked > MAX_CARVE_CANDIDATES {
                return Err(RocinError::Format(
                    "superblock carving candidate limit exceeded".into(),
                ));
            }
            let hit = pos + rel;
            if let Ok((sb, copy_idx, sb_off, total_len, rs_used)) =
                Superblock::decode_copy(&blob[hit..])
            {
                if let (Ok(sb_off_usize), Ok(total_usize)) =
                    (usize::try_from(sb_off), usize::try_from(total_len))
                {
                    if hit >= sb_off_usize {
                        let rtime_start = hit - sb_off_usize;
                        if rtime_start
                            .checked_add(total_usize)
                            .is_some_and(|end| end <= blob.len())
                        {
                            let geometry = sb.geometry()?;
                            return Ok(LocatedContainer {
                                superblock: sb,
                                geometry,
                                rtime_start,
                                rtime_len: total_usize,
                                recovered_from_copy: copy_idx,
                                superblock_rs_repaired: rs_used,
                            });
                        }
                    }
                }
            }
            pos = hit + 1;
        } else {
            break;
        }
    }

    Err(RocinError::Format(
        "no valid Rocin'Time Superblock found (normal or carving)".into(),
    ))
}

fn find_magic(haystack: &[u8], needle: &[u8; 16]) -> Option<usize> {
    haystack.windows(16).position(|w| w == needle)
}

fn checked_subslice(buf: &[u8], offset: u64, len: usize) -> Result<&[u8]> {
    let start = usize::try_from(offset)
        .map_err(|_| RocinError::Format("container offset exceeds platform usize".into()))?;
    let end = start
        .checked_add(len)
        .ok_or_else(|| RocinError::Format("container slice offset overflow".into()))?;
    buf.get(start..end)
        .ok_or_else(|| RocinError::Format("container slice out of bounds".into()))
}

/// Idea 10: Performs a full parallel non-decrypting bit-rot health scan of a `capsule.rtime`
/// (or a `.zip` blob via automatic carving).
pub fn inspect_container_health(blob: &[u8]) -> Result<ContainerHealthReport> {
    let loc = locate_or_carve_container(blob)?;
    let rtime = blob
        .get(
            loc.rtime_start
                ..loc
                    .rtime_start
                    .checked_add(loc.rtime_len)
                    .ok_or_else(|| RocinError::Format("rtime span overflow".into()))?,
        )
        .ok_or_else(|| RocinError::Format("rtime span out of bounds".into()))?;
    let geom = loc.geometry;
    let (sb_offsets, ss_offsets, _) = geom.layout_offsets()?;

    let mut healthy_sb_copies = 0u8;
    let mut sb_needs_repair = false;
    for (idx, &off) in sb_offsets.iter().enumerate() {
        if let Ok(sb_slice) = checked_subslice(rtime, off, geom.superblock_len) {
            match Superblock::decode_copy(sb_slice) {
                Ok((sb_i, copy_i, _, _, rs_used))
                    if copy_i == idx as u8 && sb_i == loc.superblock =>
                {
                    healthy_sb_copies += 1;
                    if rs_used {
                        sb_needs_repair = true;
                    }
                }
                _ => {
                    sb_needs_repair = true;
                }
            }
        } else {
            sb_needs_repair = true;
        }
    }

    let mut stripes_health = Vec::with_capacity(geom.super_stripe_count as usize);
    let mut total_shards = 0usize;
    let mut healthy_shards = 0usize;
    let mut worst_margin = isize::MAX;
    let mut all_recoverable = true;
    let mut any_tmr_repaired = false;

    for ss_idx in 0..geom.super_stripe_count {
        let (k, _) = geom.super_stripe_km(ss_idx)?;
        let wire_len = usize::try_from(geom.super_stripe_wire_len(ss_idx)?).map_err(|_| {
            RocinError::Format("super-stripe wire_len exceeds platform usize".into())
        })?;
        let slice = checked_subslice(rtime, ss_offsets[ss_idx as usize], wire_len)?;
        let expected_root = &loc.superblock.super_stripe_roots[ss_idx as usize];
        let h = inspect_super_stripe_health(
            slice,
            ss_idx,
            geom.interleave_stripes,
            k,
            geom.shard_len,
            Some(expected_root),
        )?;
        total_shards = total_shards.saturating_add(h.total_shards);
        healthy_shards = healthy_shards.saturating_add(h.healthy_shards);
        worst_margin = worst_margin.min(h.worst_stripe_margin);
        if !h.recoverable {
            all_recoverable = false;
        }
        if h.tmr_hash_table_repaired {
            any_tmr_repaired = true;
        }
        stripes_health.push(h);
    }

    if worst_margin == isize::MAX {
        worst_margin = 0;
    }
    let damaged_shards = total_shards.saturating_sub(healthy_shards);
    let health_ratio = if total_shards == 0 {
        0.0
    } else {
        healthy_shards as f64 / total_shards as f64
    };
    let remaining_burst_tolerance_bytes = if worst_margin <= 0 {
        0
    } else {
        (worst_margin as u64)
            .saturating_mul(geom.interleave_stripes as u64)
            .saturating_mul(geom.shard_len as u64)
    };
    let needs_repair =
        damaged_shards > 0 || sb_needs_repair || healthy_sb_copies < 3 || any_tmr_repaired;

    Ok(ContainerHealthReport {
        geometry: geom,
        healthy_superblock_copies: healthy_sb_copies,
        total_shards,
        healthy_shards,
        damaged_shards,
        health_ratio,
        worst_stripe_margin: worst_margin,
        remaining_burst_tolerance_bytes,
        recoverable: all_recoverable,
        needs_repair,
        super_stripes: stripes_health,
    })
}

/// Idea 1 + Idea 8: Non-decrypting Scrub & Repair (works on 1 or multiple degraded copies,
/// raw `capsule.rtime` OR damaged `.zip` blobs) producing a pristine `capsule.rtime`.
pub fn scrub_and_repair_containers(blobs: &[&[u8]]) -> Result<(Vec<u8>, Superblock, usize)> {
    if blobs.is_empty() || blobs.len() > MAX_CONTAINER_COPIES {
        return Err(RocinError::InvalidInput(
            "container copies count out of bounds (1..=32)".into(),
        ));
    }
    let mut located: Vec<(&[u8], LocatedContainer)> = Vec::new();
    for &blob in blobs {
        if let Ok(loc) = locate_or_carve_container(blob) {
            located.push((blob, loc));
        }
    }
    if located.is_empty() {
        return Err(RocinError::Format(
            "none of the copies contained a valid Superblock".into(),
        ));
    }
    let sb = located[0].1.superblock.clone();
    let geom = located[0].1.geometry;
    let (sb_offsets, ss_offsets, total_len) = geom.layout_offsets()?;

    // Collect slices from all copies that share the exact same capsule_id, Merkle root,
    // geometry, and container length.
    let mut rtime_slices: Vec<&[u8]> = Vec::new();
    for (blob, loc) in &located {
        if loc.superblock.capsule_id == sb.capsule_id
            && loc.superblock.capsule_merkle_root == sb.capsule_merkle_root
            && loc.geometry == geom
            && loc.rtime_len as u64 == total_len
        {
            let slice = checked_subslice(blob, loc.rtime_start as u64, loc.rtime_len)?;
            rtime_slices.push(slice);
        }
    }
    if rtime_slices.is_empty() {
        return Err(RocinError::Format(
            "no located copy matched expected container length".into(),
        ));
    }

    let sb_copy0 = sb.encode_copy(0, sb_offsets[0], total_len)?;
    let sb_copy1 = sb.encode_copy(1, sb_offsets[1], total_len)?;
    let sb_copy2 = sb.encode_copy(2, sb_offsets[2], total_len)?;

    let mid_after = geom.mid_superblock_after_stripe() as usize;
    let total_len_usize = usize::try_from(total_len)
        .map_err(|_| RocinError::Format("container total_len exceeds platform usize".into()))?;
    let mut out = Vec::new();
    out.try_reserve_exact(total_len_usize)
        .map_err(|_| RocinError::Format("repaired container allocation failed".into()))?;
    out.extend_from_slice(&sb_copy0);

    let mut total_repaired_data = 0usize;
    for ss_idx in 0..geom.super_stripe_count {
        let (k, _) = geom.super_stripe_km(ss_idx)?;
        let wire_len = usize::try_from(geom.super_stripe_wire_len(ss_idx)?).map_err(|_| {
            RocinError::Format("super-stripe wire_len exceeds platform usize".into())
        })?;
        let mut ss_copies: Vec<&[u8]> = Vec::with_capacity(rtime_slices.len());
        for r in &rtime_slices {
            ss_copies.push(checked_subslice(r, ss_offsets[ss_idx as usize], wire_len)?);
        }
        let expected_root = &sb.super_stripe_roots[ss_idx as usize];
        let (rebuilt, rep) = scrub_and_repair_super_stripe(
            &ss_copies,
            geom.interleave_stripes,
            k,
            geom.shard_len,
            expected_root,
        )?;
        total_repaired_data += rep;
        out.extend_from_slice(&rebuilt.wire_bytes);
        if (ss_idx as usize) + 1 == mid_after {
            out.extend_from_slice(&sb_copy1);
        }
    }
    out.extend_from_slice(&sb_copy2);
    debug_assert_eq!(out.len() as u64, total_len);
    Ok((out, sb, total_repaired_data))
}

/// Unlocks and decrypts the padded inner archive from 1 or more copies (`capsule.rtime` or `.zip`),
/// automatically performing carving, multi-copy merge rescue (Idea 8), 100% RS-FEC recovery,
/// and Dual-AEAD AAD-authenticated decryption!
pub fn unlock_and_decrypt_containers(
    blobs: &[&[u8]],
    k_time: &[u8],
    k_user: Option<&[u8]>,
    lock_duration: LockDuration,
) -> Result<(Vec<u8>, Superblock, usize)> {
    if blobs.is_empty() || blobs.len() > MAX_CONTAINER_COPIES {
        return Err(RocinError::InvalidInput(
            "container copies count out of bounds (1..=32)".into(),
        ));
    }
    let mut located: Vec<(&[u8], LocatedContainer)> = Vec::new();
    for &blob in blobs {
        if let Ok(loc) = locate_or_carve_container(blob) {
            located.push((blob, loc));
        }
    }
    if located.is_empty() {
        return Err(RocinError::Format(
            "unable to locate any valid Rocin'Time Superblock".into(),
        ));
    }

    let sb = located[0].1.superblock.clone();
    let geom = located[0].1.geometry;
    if sb.is_test_only_domain != lock_duration.is_test_only() {
        return Err(RocinError::Tampered(
            "production/test domain separation mismatch".into(),
        ));
    }

    let header_core_hash = sb.header_core_hash();
    let root_dek = derive_root_dek(
        k_time,
        k_user,
        &sb.capsule_salt,
        sb.protection_mode,
        lock_duration,
        &header_core_hash,
    )?;

    let (_, ss_offsets, total_len) = geom.layout_offsets()?;
    let mut rtime_slices: Vec<&[u8]> = Vec::new();
    for (b, l) in &located {
        if l.superblock.capsule_id == sb.capsule_id
            && l.superblock.capsule_merkle_root == sb.capsule_merkle_root
            && l.geometry == geom
            && l.rtime_len as u64 == total_len
        {
            rtime_slices.push(checked_subslice(b, l.rtime_start as u64, l.rtime_len)?);
        }
    }
    if rtime_slices.is_empty() {
        return Err(RocinError::Format(
            "no located copy matched expected container length".into(),
        ));
    }

    let total_chunks = geom.total_data_chunks;
    let chunk_plain_len = geom.chunk_plain_len;
    let padded_cap = usize::try_from(geom.padded_plain_len)
        .map_err(|_| RocinError::Format("padded_plain_len exceeds platform usize".into()))?;
    let mut padded_plain_raw = Vec::new();
    padded_plain_raw
        .try_reserve_exact(padded_cap)
        .map_err(|_| RocinError::Format("decrypted archive buffer allocation failed".into()))?;
    let mut padded_plain = zeroize::Zeroizing::new(padded_plain_raw);
    let mut global_chunk_start = 0u64;
    let mut total_repaired_shards = 0usize;

    for ss_idx in 0..geom.super_stripe_count {
        let (k, _) = geom.super_stripe_km(ss_idx)?;
        let wire_len = usize::try_from(geom.super_stripe_wire_len(ss_idx)?).map_err(|_| {
            RocinError::Format("super-stripe wire_len exceeds platform usize".into())
        })?;
        let mut ss_copies: Vec<&[u8]> = Vec::with_capacity(rtime_slices.len());
        for r in &rtime_slices {
            ss_copies.push(checked_subslice(r, ss_offsets[ss_idx as usize], wire_len)?);
        }
        let expected_root = &sb.super_stripe_roots[ss_idx as usize];

        let (data_shards, rep) = decode_or_merge_super_stripe(
            &ss_copies,
            geom.interleave_stripes,
            k,
            geom.shard_len,
            Some(expected_root),
        )?;
        total_repaired_shards += rep;

        let dec_chunk = |(local_i, shard): (usize, &Vec<u8>)| -> Result<Vec<u8>> {
            let c_idx = global_chunk_start + local_i as u64;
            let is_final = c_idx + 1 == total_chunks;
            decrypt_chunk_record(
                root_dek.as_slice(),
                &sb.capsule_id,
                sb.layer_depth,
                c_idx,
                is_final,
                chunk_plain_len,
                shard,
            )
        };
        #[cfg(feature = "parallel")]
        let decrypted_chunks: Vec<Vec<u8>> = data_shards
            .par_iter()
            .enumerate()
            .map(dec_chunk)
            .collect::<Result<Vec<_>>>()?;
        #[cfg(not(feature = "parallel"))]
        let decrypted_chunks: Vec<Vec<u8>> = data_shards
            .iter()
            .enumerate()
            .map(dec_chunk)
            .collect::<Result<Vec<_>>>()?;

        global_chunk_start += data_shards.len() as u64;
        for mut chunk in decrypted_chunks {
            padded_plain.extend_from_slice(&chunk);
            chunk.zeroize();
        }
    }

    Ok((
        std::mem::take(&mut *padded_plain),
        sb,
        total_repaired_shards,
    ))
}
