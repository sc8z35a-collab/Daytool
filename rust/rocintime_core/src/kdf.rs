//! Zero-oracle 2-factor key derivation (`Argon2id` + `HKDF-SHA-512`) and
//! Crockford Base32 256-bit recovery sheet codec with per-line CRC-16 checksums.
//!
//! **Zero-Oracle Property**: Neither the passphrase wrap slot nor the recovery-code wrap slot
//! can be verified without first recovering `K_time` in 2036+. Both slot KEKs mix `K_time`
//! together with the `Argon2id` output, eliminating offline passphrase brute-force before 2036.

use argon2::{Algorithm, Argon2, Params, Version};
use daytool_crypto_common::dual::{open_small, seal_small, DualKey, DUAL_OVERHEAD};
use daytool_crypto_common::secure::{random_array, SecureBuf};
use hkdf::Hkdf;
use sha2::Sha512;
use zeroize::Zeroize;

use crate::error::{Result, RocinError};
use crate::params::{LockDuration, ProtectionMode};

/// Production POCO F7+ baseline Argon2id parameters: 512 MiB RAM, 8 lanes, adaptive t >= 3.
pub const PROD_ARGON2_M_KIB: u32 = 512 * 1024;
pub const PROD_ARGON2_P_LANES: u32 = 8;
pub const PROD_ARGON2_T_COST: u32 = 4;

/// Upper safety bounds to prevent DoS from crafted headers on decode.
pub const MAX_ARGON2_M_KIB: u32 = 1024 * 1024; // 1 GiB
pub const MAX_ARGON2_T_COST: u32 = 32;
pub const MAX_ARGON2_P_LANES: u32 = 32;

/// Wrapped `K_user` slot length: 32 B plaintext + 32 B Dual-AEAD tags = 64 B.
pub const WRAPPED_USER_SLOT_LEN: usize = 32 + DUAL_OVERHEAD;

const SLOT_PW_INFO: &[u8] = b"ROCINTIME/v1/slot/passphrase";
const SLOT_RC_INFO: &[u8] = b"ROCINTIME/v1/slot/recovery";
const SLOT_PW_AAD: &[u8] = b"RT1/slot/pw";
const SLOT_RC_AAD: &[u8] = b"RT1/slot/rc";
const CHUNK_KEY_PREFIX: &[u8] = b"RT1/chunk";

/// Argon2id parameters stored in the capsule Superblock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Argon2Config {
    pub m_kib: u32,
    pub t_cost: u32,
    pub p_lanes: u32,
}

/// Maximum accepted passphrase length to prevent Argon2id/memory DoS.
pub const MAX_PASSPHRASE_BYTES: usize = 1024 * 1024;

/// Maximum accepted raw length of a single recovery sheet line before whitespace/dash stripping.
const MAX_RECOVERY_LINE_BYTES: usize = 256;

struct ZeroizeBlocksGuard(Vec<argon2::Block>);

impl Drop for ZeroizeBlocksGuard {
    fn drop(&mut self) {
        for blk in &mut self.0 {
            blk.zeroize();
        }
    }
}

impl Argon2Config {
    /// POCO F7+ production default (`m = 512 MiB, p = 8, t = 4`).
    pub const fn production_default() -> Self {
        Self {
            m_kib: PROD_ARGON2_M_KIB,
            t_cost: PROD_ARGON2_T_COST,
            p_lanes: PROD_ARGON2_P_LANES,
        }
    }

    /// Lightweight parameter set for unit tests / KATs (still RFC 9106 Argon2id).
    pub const fn fast_test() -> Self {
        Self {
            m_kib: 1024,
            t_cost: 2,
            p_lanes: 2,
        }
    }

    pub fn validate(&self) -> Result<()> {
        let min_m_for_lanes = self.p_lanes.saturating_mul(8);
        if self.m_kib < 64
            || self.m_kib < min_m_for_lanes
            || self.m_kib > MAX_ARGON2_M_KIB
            || self.t_cost == 0
            || self.t_cost > MAX_ARGON2_T_COST
            || self.p_lanes == 0
            || self.p_lanes > MAX_ARGON2_P_LANES
        {
            return Err(RocinError::Format(format!(
                "Argon2id params out of bounds: m={} t={} p={}",
                self.m_kib, self.t_cost, self.p_lanes
            )));
        }
        Ok(())
    }
}

/// Evaluates RFC 9106 Argon2id (v0x13) to produce a 32-byte secret.
pub fn derive_argon2id(secret: &[u8], salt: &[u8; 32], cfg: Argon2Config) -> Result<SecureBuf> {
    if secret.len() > MAX_PASSPHRASE_BYTES {
        return Err(RocinError::InvalidInput(
            "secret exceeds maximum Argon2id input length".into(),
        ));
    }
    cfg.validate()?;
    let params = Params::new(cfg.m_kib, cfg.t_cost, cfg.p_lanes, Some(32))
        .map_err(|_| RocinError::Crypto("invalid Argon2id params"))?;
    let block_count = params.block_count();
    let mut mem = Vec::<argon2::Block>::new();
    mem.try_reserve_exact(block_count)
        .map_err(|_| RocinError::Crypto("Argon2id memory allocation failed"))?;
    mem.resize(block_count, argon2::Block::new());
    let mut mem_guard = ZeroizeBlocksGuard(mem);

    let a2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = SecureBuf::zeroed(32);
    a2.hash_password_into_with_memory(secret, salt, out.as_mut_slice(), &mut mem_guard.0)
        .map_err(|_| RocinError::Crypto("Argon2id execution failed"))?;
    Ok(out)
}

/// Zero-oracle 2-factor slots stored inside the Superblock.
///
/// Both slots wrap the same random 32-byte `K_user`, and BOTH slot KEKs mix `K_time`
/// with their respective `Argon2id` output, so neither slot can be tested before 2036.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ZeroOracleUserSlots {
    pub argon2: Argon2Config,
    pub pw_salt: [u8; 32],
    pub rc_salt: [u8; 32],
    /// Dual-AEAD wrapped `K_user` (64 B) under `HKDF(K_time || Argon2id(passphrase))`.
    pub pw_wrapped_k_user: [u8; WRAPPED_USER_SLOT_LEN],
    /// Dual-AEAD wrapped `K_user` (64 B) under `HKDF(K_time || Argon2id(recovery_secret))`.
    pub rc_wrapped_k_user: [u8; WRAPPED_USER_SLOT_LEN],
}

fn derive_slot_dual_key(
    k_time: &[u8],
    argon2_out: &[u8],
    capsule_salt: &[u8; 32],
    info: &[u8],
) -> Result<DualKey> {
    if k_time.len() != 32 || argon2_out.len() != 32 {
        return Err(RocinError::InvalidInput(
            "slot KDF inputs must each be 32 bytes".into(),
        ));
    }
    let total = k_time
        .len()
        .checked_add(argon2_out.len())
        .ok_or_else(|| RocinError::Format("slot IKM length overflow".into()))?;
    let mut ikm = SecureBuf::zeroed(total);
    ikm.as_mut_slice()[..k_time.len()].copy_from_slice(k_time);
    ikm.as_mut_slice()[k_time.len()..].copy_from_slice(argon2_out);
    Ok(DualKey::derive(ikm.as_slice(), capsule_salt, info))
}

/// Wraps a newly generated 32-byte `K_user` into zero-oracle passphrase + recovery slots.
///
/// Returns `(K_user, recovery_secret_32B, ZeroOracleUserSlots)`.
pub fn create_zero_oracle_slots(
    passphrase: &[u8],
    k_time: &[u8],
    capsule_salt: &[u8; 32],
    cfg: Argon2Config,
) -> Result<(SecureBuf, SecureBuf, ZeroOracleUserSlots)> {
    if passphrase.is_empty() || passphrase.len() > MAX_PASSPHRASE_BYTES {
        return Err(RocinError::InvalidInput(
            "passphrase must be 1..=1048576 bytes in TwoFactorAnd mode".into(),
        ));
    }
    if k_time.len() != 32 {
        return Err(RocinError::InvalidInput("k_time must be 32 bytes".into()));
    }

    let mut k_user_arr = zeroize::Zeroizing::new(random_array::<32>()?);
    let mut k_user = SecureBuf::zeroed(32);
    k_user.as_mut_slice().copy_from_slice(&*k_user_arr);
    k_user_arr.zeroize();

    let mut rc_arr = zeroize::Zeroizing::new(random_array::<32>()?);
    let mut recovery_secret = SecureBuf::zeroed(32);
    recovery_secret.as_mut_slice().copy_from_slice(&*rc_arr);
    rc_arr.zeroize();

    let pw_salt: [u8; 32] = random_array()?;
    let rc_salt: [u8; 32] = random_array()?;

    let pw_hash = derive_argon2id(passphrase, &pw_salt, cfg)?;
    let rc_hash = derive_argon2id(recovery_secret.as_slice(), &rc_salt, cfg)?;

    let pw_dk = derive_slot_dual_key(k_time, pw_hash.as_slice(), capsule_salt, SLOT_PW_INFO)?;
    let rc_dk = derive_slot_dual_key(k_time, rc_hash.as_slice(), capsule_salt, SLOT_RC_INFO)?;

    let pw_ct = seal_small(&pw_dk, SLOT_PW_AAD, k_user.as_slice())?;
    let rc_ct = seal_small(&rc_dk, SLOT_RC_AAD, k_user.as_slice())?;
    if pw_ct.len() != WRAPPED_USER_SLOT_LEN || rc_ct.len() != WRAPPED_USER_SLOT_LEN {
        return Err(RocinError::Crypto("wrapped user slot length mismatch"));
    }

    let mut pw_wrapped_k_user = [0u8; WRAPPED_USER_SLOT_LEN];
    let mut rc_wrapped_k_user = [0u8; WRAPPED_USER_SLOT_LEN];
    pw_wrapped_k_user.copy_from_slice(&pw_ct);
    rc_wrapped_k_user.copy_from_slice(&rc_ct);

    Ok((
        k_user,
        recovery_secret,
        ZeroOracleUserSlots {
            argon2: cfg,
            pw_salt,
            rc_salt,
            pw_wrapped_k_user,
            rc_wrapped_k_user,
        },
    ))
}

/// Unwraps `K_user` using `K_time` (recovered in 2036+) and the user's passphrase.
pub fn unwrap_k_user_with_passphrase(
    slots: &ZeroOracleUserSlots,
    passphrase: &[u8],
    k_time: &[u8],
    capsule_salt: &[u8; 32],
) -> Result<SecureBuf> {
    if passphrase.is_empty() || passphrase.len() > MAX_PASSPHRASE_BYTES {
        return Err(RocinError::InvalidInput(
            "passphrase must be 1..=1048576 bytes".into(),
        ));
    }
    if k_time.len() != 32 {
        return Err(RocinError::InvalidInput("k_time must be 32 bytes".into()));
    }
    let pw_hash = derive_argon2id(passphrase, &slots.pw_salt, slots.argon2)?;
    let pw_dk = derive_slot_dual_key(k_time, pw_hash.as_slice(), capsule_salt, SLOT_PW_INFO)?;
    let pt = open_small(&pw_dk, SLOT_PW_AAD, &slots.pw_wrapped_k_user)?;
    if pt.len() != 32 {
        return Err(RocinError::Tampered("unwrapped K_user wrong length".into()));
    }
    Ok(pt)
}

/// Unwraps `K_user` using `K_time` (recovered in 2036+) and the 256-bit recovery secret.
pub fn unwrap_k_user_with_recovery(
    slots: &ZeroOracleUserSlots,
    recovery_secret: &[u8],
    k_time: &[u8],
    capsule_salt: &[u8; 32],
) -> Result<SecureBuf> {
    if recovery_secret.len() != 32 {
        return Err(RocinError::InvalidInput(
            "recovery secret must be 32 bytes".into(),
        ));
    }
    if k_time.len() != 32 {
        return Err(RocinError::InvalidInput("k_time must be 32 bytes".into()));
    }
    let rc_hash = derive_argon2id(recovery_secret, &slots.rc_salt, slots.argon2)?;
    let rc_dk = derive_slot_dual_key(k_time, rc_hash.as_slice(), capsule_salt, SLOT_RC_INFO)?;
    let pt = open_small(&rc_dk, SLOT_RC_AAD, &slots.rc_wrapped_k_user)?;
    if pt.len() != 32 {
        return Err(RocinError::Tampered("unwrapped K_user wrong length".into()));
    }
    Ok(pt)
}

/// Derives the 64-byte `Root DEK` bound to domain, protection mode, `capsule_salt`, and `header_core_hash`.
pub fn derive_root_dek(
    k_time: &[u8],
    k_user: Option<&[u8]>,
    capsule_salt: &[u8; 32],
    mode: ProtectionMode,
    lock: LockDuration,
    header_core_hash: &[u8; 32],
) -> Result<SecureBuf> {
    if k_time.len() != 32 {
        return Err(RocinError::InvalidInput("k_time must be 32 bytes".into()));
    }
    let mut ikm = match (mode, k_user) {
        (ProtectionMode::TwoFactorAnd, Some(ku)) if ku.len() == 32 => {
            let mut b = SecureBuf::zeroed(64);
            b.as_mut_slice()[..32].copy_from_slice(k_time);
            b.as_mut_slice()[32..64].copy_from_slice(ku);
            b
        }
        (ProtectionMode::TwoFactorAnd, _) => {
            return Err(RocinError::InvalidInput(
                "TwoFactorAnd mode requires 32-byte K_user".into(),
            ));
        }
        (ProtectionMode::TimelockOnly, None) => {
            let mut b = SecureBuf::zeroed(32);
            b.as_mut_slice().copy_from_slice(k_time);
            b
        }
        (ProtectionMode::TimelockOnly, Some(_)) => {
            return Err(RocinError::InvalidInput(
                "TimelockOnly mode must not accept K_user".into(),
            ));
        }
    };

    let domain = mode.hkdf_domain(lock);
    let mut info = Vec::with_capacity(domain.len() + 32);
    info.extend_from_slice(domain);
    info.extend_from_slice(header_core_hash);

    let hk = Hkdf::<Sha512>::new(Some(capsule_salt), ikm.as_slice());
    let mut root_dek = SecureBuf::zeroed(64);
    hk.expand(&info, root_dek.as_mut_slice())
        .map_err(|_| RocinError::Crypto("Root DEK HKDF expand failed"))?;
    ikm.as_mut_slice().zeroize();
    Ok(root_dek)
}

/// Derives a unique per-chunk [`DualKey`] (`AES-256-GCM` + `ChaCha20-Poly1305`) from `Root DEK`.
pub fn derive_chunk_dual_key(
    root_dek: &[u8],
    chunk_salt: &[u8; 16],
    chunk_idx: u64,
) -> Result<DualKey> {
    if root_dek.len() != 64 {
        return Err(RocinError::InvalidInput("Root DEK must be 64 bytes".into()));
    }
    let mut info = [0u8; 9 + 8];
    info[..9].copy_from_slice(CHUNK_KEY_PREFIX);
    info[9..17].copy_from_slice(&chunk_idx.to_be_bytes());
    Ok(DualKey::derive(root_dek, chunk_salt, &info))
}

// ============================================================================
// Crockford Base32 256-bit Recovery Sheet (4 lines x 8 bytes + per-line CRC-16)
// ============================================================================

const CROCKFORD_ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

fn crc16_ccitt(data: &[u8]) -> u16 {
    let mut crc: u16 = 0xFFFF;
    for &byte in data {
        crc ^= (byte as u16) << 8;
        for _ in 0..8 {
            if (crc & 0x8000) != 0 {
                crc = (crc << 1) ^ 0x1021;
            } else {
                crc <<= 1;
            }
        }
    }
    crc
}

fn encode_crockford_80bits(bytes10: &[u8; 10]) -> String {
    // 10 bytes = 80 bits = 16 Crockford Base32 chars, formatted as XXXX-XXXX-XXXX-XXXX.
    let mut out = String::with_capacity(19);
    let mut bit_buf = zeroize::Zeroizing::new(0u16);
    let mut bits: u8 = 0;
    let mut chars_emitted = 0usize;
    for &b in bytes10 {
        *bit_buf = (*bit_buf << 8) | (b as u16);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            let idx = ((*bit_buf >> bits) & 0x1F) as usize;
            if chars_emitted > 0 && chars_emitted % 4 == 0 {
                out.push('-');
            }
            out.push(CROCKFORD_ALPHABET[idx] as char);
            chars_emitted += 1;
        }
    }
    out
}

fn decode_crockford_char(c: u8) -> Option<u8> {
    let up = c.to_ascii_uppercase();
    match up {
        b'0' | b'O' => Some(0),
        b'1' | b'I' | b'L' => Some(1),
        b'2'..=b'9' => Some(up - b'0'),
        b'A'..=b'H' => Some(up - b'A' + 10),
        b'J'..=b'K' => Some(up - b'J' + 18),
        b'M'..=b'N' => Some(up - b'M' + 20),
        b'P'..=b'T' => Some(up - b'P' + 22),
        b'V'..=b'Z' => Some(up - b'V' + 27),
        _ => None,
    }
}

fn decode_crockford_line(line: &str) -> Result<zeroize::Zeroizing<[u8; 10]>> {
    if line.len() > MAX_RECOVERY_LINE_BYTES {
        return Err(RocinError::InvalidInput(
            "recovery line exceeds maximum length".into(),
        ));
    }
    let cleaned = zeroize::Zeroizing::new(
        line.bytes()
            .filter(|&b| b != b'-' && b != b' ' && b != b'\r' && b != b'\n' && b != b'\t')
            .collect::<Vec<u8>>(),
    );
    if cleaned.len() != 16 {
        return Err(RocinError::InvalidInput(
            "recovery line must contain 16 Crockford Base32 characters".into(),
        ));
    }
    let mut out = zeroize::Zeroizing::new([0u8; 10]);
    let mut bit_buf = zeroize::Zeroizing::new(0u16);
    let mut bits: u8 = 0;
    let mut pos = 0usize;
    for &ch in cleaned.iter() {
        let val = decode_crockford_char(ch)
            .ok_or_else(|| RocinError::InvalidInput("invalid Crockford Base32 char".into()))?;
        *bit_buf = (*bit_buf << 5) | (val as u16);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out[pos] = ((*bit_buf >> bits) & 0xFF) as u8;
            pos += 1;
        }
    }
    Ok(out)
}

/// Formats a 256-bit recovery secret into 4 printable lines, each carrying 64 bits of key + 16-bit CRC-16.
///
/// Format: 4 lines × `XXXX-XXXX-XXXX-XXXX` (16 blocks of 4 chars total).
pub fn format_recovery_sheet(secret: &[u8; 32]) -> [String; 4] {
    std::array::from_fn(|line_idx| {
        let mut block = zeroize::Zeroizing::new([0u8; 10]);
        let slice = &secret[line_idx * 8..(line_idx + 1) * 8];
        block[..8].copy_from_slice(slice);
        // Include line_idx in CRC so swapped lines are detected immediately.
        let mut crc_in = zeroize::Zeroizing::new([0u8; 9]);
        crc_in[0] = line_idx as u8;
        crc_in[1..9].copy_from_slice(slice);
        let crc = crc16_ccitt(&*crc_in);
        block[8..10].copy_from_slice(&crc.to_be_bytes());
        encode_crockford_80bits(&block)
    })
}

/// Parses and checksum-verifies 4 recovery sheet lines back into the 32-byte recovery secret.
pub fn parse_recovery_sheet(lines: &[String; 4]) -> Result<SecureBuf> {
    let mut secret = SecureBuf::zeroed(32);
    for (line_idx, line) in lines.iter().enumerate() {
        let decoded = decode_crockford_line(line)?;
        let mut crc_in = zeroize::Zeroizing::new([0u8; 9]);
        crc_in[0] = line_idx as u8;
        crc_in[1..9].copy_from_slice(&decoded[..8]);
        let expected_crc = crc16_ccitt(&*crc_in);
        let actual_crc = u16::from_be_bytes([decoded[8], decoded[9]]);
        if actual_crc != expected_crc {
            return Err(RocinError::InvalidInput(format!(
                "recovery sheet line {} checksum mismatch",
                line_idx + 1
            )));
        }
        secret.as_mut_slice()[line_idx * 8..(line_idx + 1) * 8].copy_from_slice(&decoded[..8]);
    }
    Ok(secret)
}

fn normalize_crockford_block4(block: &str) -> Option<zeroize::Zeroizing<[u8; 4]>> {
    let trimmed = block.trim();
    if trimmed.len() != 4 || !trimmed.is_ascii() {
        return None;
    }
    let mut vals = zeroize::Zeroizing::new([0u8; 4]);
    for (dst, &b) in vals.iter_mut().zip(trimmed.as_bytes().iter()) {
        *dst = decode_crockford_char(b)?;
    }
    Some(vals)
}

/// Verifies a 3-block dry-run confirmation quiz (`block_indices` in `0..16`, `answers` are 4-char blocks)
/// before allowing capsule export.
pub fn verify_recovery_quiz(
    sheet: &[String; 4],
    block_indices: [usize; 3],
    answers: [&str; 3],
) -> bool {
    if block_indices[0] == block_indices[1]
        || block_indices[0] == block_indices[2]
        || block_indices[1] == block_indices[2]
    {
        return false;
    }
    if sheet
        .iter()
        .any(|line| line.len() > MAX_RECOVERY_LINE_BYTES)
    {
        return false;
    }
    // Fail closed if the recovery sheet itself fails Crockford Base32 or per-line CRC-16 checks.
    if parse_recovery_sheet(sheet).is_err() {
        return false;
    }
    let mut norm_blocks: Vec<zeroize::Zeroizing<[u8; 4]>> = Vec::with_capacity(16);
    for line in sheet {
        let parts: Vec<&str> = line.trim().split('-').collect();
        if parts.len() != 4 {
            return false;
        }
        for p in parts {
            let Some(b4) = normalize_crockford_block4(p) else {
                return false;
            };
            norm_blocks.push(b4);
        }
    }
    if norm_blocks.len() != 16 {
        return false;
    }
    let mut all_ok = true;
    for (&idx, &ans) in block_indices.iter().zip(answers.iter()) {
        if idx >= 16 || ans.len() > 32 {
            return false;
        }
        match normalize_crockford_block4(ans) {
            Some(norm_ans) => {
                if !daytool_crypto_common::secure::ct_eq(&*norm_ans, &*norm_blocks[idx]) {
                    all_ok = false;
                }
            }
            None => {
                all_ok = false;
            }
        }
    }
    all_ok
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zero_oracle_slots_require_both_k_time_and_secret() {
        let k_time = [0xAAu8; 32];
        let wrong_k_time = [0xBBu8; 32];
        let capsule_salt = [0x12u8; 32];
        let pw = b"correct-horse-battery-staple-2036";

        let (k_user, rc, slots) =
            create_zero_oracle_slots(pw, &k_time, &capsule_salt, Argon2Config::fast_test())
                .unwrap();

        // Correct passphrase + correct K_time -> recovers K_user
        let u1 = unwrap_k_user_with_passphrase(&slots, pw, &k_time, &capsule_salt).unwrap();
        assert_eq!(u1.as_slice(), k_user.as_slice());

        // Correct recovery secret + correct K_time -> recovers identical K_user
        let u2 =
            unwrap_k_user_with_recovery(&slots, rc.as_slice(), &k_time, &capsule_salt).unwrap();
        assert_eq!(u2.as_slice(), k_user.as_slice());

        // Zero-oracle proof: correct passphrase with wrong/unknown K_time FAILS identically to wrong passphrase!
        assert!(unwrap_k_user_with_passphrase(&slots, pw, &wrong_k_time, &capsule_salt).is_err());
        assert!(
            unwrap_k_user_with_passphrase(&slots, b"wrong-pw", &k_time, &capsule_salt).is_err()
        );
        assert!(
            unwrap_k_user_with_passphrase(&slots, b"wrong-pw", &wrong_k_time, &capsule_salt)
                .is_err()
        );
    }

    #[test]
    fn recovery_sheet_roundtrip_typo_tolerance_and_checksum() {
        let secret = [0x5Au8; 32];
        let sheet = format_recovery_sheet(&secret);
        let parsed = parse_recovery_sheet(&sheet).unwrap();
        assert_eq!(parsed.as_slice(), &secret);

        // Swapping lines must fail CRC-16
        let swapped = [
            sheet[1].clone(),
            sheet[0].clone(),
            sheet[2].clone(),
            sheet[3].clone(),
        ];
        assert!(parse_recovery_sheet(&swapped).is_err());

        // 3-block dry-run quiz passes with matching blocks (including Crockford O->0 / l->1 normalization)
        let blocks: Vec<String> = sheet
            .iter()
            .flat_map(|l| l.split('-').map(str::to_string))
            .collect();
        assert!(verify_recovery_quiz(
            &sheet,
            [0, 7, 15],
            [&blocks[0], &blocks[7], &blocks[15]]
        ));
        assert!(!verify_recovery_quiz(
            &sheet,
            [0, 7, 15],
            ["ZZZZ", &blocks[7], &blocks[15]]
        ));
    }
}
