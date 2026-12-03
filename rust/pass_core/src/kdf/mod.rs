//! Argon2id (RFC 9106) key derivation with a hardware pepper, plus on-device calibration.
//!
//! The hardware pepper is the Android Keystore HMAC-SHA256 output (`pass_hw_pepper_v1`,
//! StrongBox when available) over the vault's `hw_salt`; it enters Argon2id as the
//! RFC 9106 secret value `K`, so the KEK cannot be brute-forced away from this phone.
//! The 256 MiB working memory is owned here and zeroized right after the derivation (PQ4).

use std::time::Instant;

use argon2::{Algorithm, Argon2, Block, Params, Version};
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::error::{PassError, Result};
use crate::secure::SecureBuf;

/// Argon2id cost parameters as stored in the vault header (`argon2_params`, 12 bytes).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KdfParams {
    /// Memory in KiB.
    pub m_kib: u32,
    /// Passes over memory.
    pub t_cost: u32,
    /// Lanes (computed on parallel threads).
    pub p_lanes: u32,
}

impl KdfParams {
    /// Plan default for the reference device (POCO F7): m = 256 MiB, t = 6, p = 4.
    pub const RECOMMENDED: KdfParams = KdfParams {
        m_kib: 256 * 1024,
        t_cost: 6,
        p_lanes: 4,
    };

    /// Floor below which a vault is never created (keeps offline guessing expensive).
    pub const MIN_M_KIB: u32 = 64 * 1024;
    pub const MIN_T: u32 = 2;

    pub fn validate(&self) -> Result<()> {
        // Upper bounds stop a forged header from requesting absurd work (DoS).
        if self.p_lanes == 0 || self.p_lanes > 16 {
            return Err(PassError::InvalidInput("argon2 lanes out of range".into()));
        }
        if self.t_cost == 0 || self.t_cost > 64 {
            return Err(PassError::InvalidInput("argon2 passes out of range".into()));
        }
        let min_m = 8u32.saturating_mul(self.p_lanes);
        if self.m_kib < min_m || self.m_kib > 2 * 1024 * 1024 {
            return Err(PassError::InvalidInput("argon2 memory out of range".into()));
        }
        Ok(())
    }
}

struct ZeroizeBlocksGuard(Vec<Block>);

impl Drop for ZeroizeBlocksGuard {
    fn drop(&mut self) {
        for b in self.0.iter_mut() {
            b.zeroize();
        }
    }
}

/// Derives `out_len` bytes with Argon2id(password, salt, secret = pepper).
///
/// The working memory is allocated here and zeroized before returning, on success, error,
/// and panic unwind alike.
pub fn argon2id(
    password: &[u8],
    pepper: &[u8],
    salt: &[u8],
    params: KdfParams,
    out_len: usize,
) -> Result<SecureBuf> {
    const MAX_PASSWORD_BYTES: usize = 64 * 1024;
    const MAX_PEPPER_BYTES: usize = 1024;
    const MAX_SALT_BYTES: usize = 1024;
    const MAX_OUT_LEN: usize = 1024;
    params.validate()?;
    if out_len == 0 || out_len > MAX_OUT_LEN {
        return Err(PassError::InvalidInput(
            "argon2 output length out of range".into(),
        ));
    }
    if salt.len() < 8 || salt.len() > MAX_SALT_BYTES {
        return Err(PassError::InvalidInput(
            "argon2 salt length out of range".into(),
        ));
    }
    if password.len() > MAX_PASSWORD_BYTES || pepper.len() > MAX_PEPPER_BYTES {
        return Err(PassError::InvalidInput("argon2 input too large".into()));
    }
    let p = Params::new(params.m_kib, params.t_cost, params.p_lanes, Some(out_len))
        .map_err(|_| PassError::InvalidInput("argon2 params".into()))?;
    let ctx = if pepper.is_empty() {
        Argon2::new(Algorithm::Argon2id, Version::V0x13, p)
    } else {
        Argon2::new_with_secret(pepper, Algorithm::Argon2id, Version::V0x13, p)
            .map_err(|_| PassError::InvalidInput("argon2 secret".into()))?
    };
    let block_count = ctx.params().block_count();
    let mut blocks: Vec<Block> = Vec::new();
    blocks
        .try_reserve_exact(block_count)
        .map_err(|_| PassError::InvalidInput("argon2 memory allocation failed".into()))?;
    blocks.resize(block_count, Block::default());
    let mut blocks_guard = ZeroizeBlocksGuard(blocks);
    let mut out = SecureBuf::zeroed(out_len);
    let res = ctx.hash_password_into_with_memory(
        password,
        salt,
        out.as_mut_slice(),
        &mut blocks_guard.0[..],
    );
    drop(blocks_guard);
    res.map_err(|_| PassError::Crypto("argon2"))?;
    Ok(out)
}

/// The vault KEK: 64 bytes (512-bit) from the master password and the hardware pepper.
pub fn derive_kek(
    password: &[u8],
    pepper: &[u8],
    kdf_salt: &[u8; 32],
    params: KdfParams,
) -> Result<SecureBuf> {
    argon2id(password, pepper, kdf_salt, params, 64)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Calibration {
    pub params: KdfParams,
    /// Measured time of one derivation with the chosen parameters (estimate).
    pub estimated_ms: u64,
    /// Time of one pass at the chosen memory size.
    pub per_pass_ms: u64,
    /// True when even the minimum safe parameters exceed `target_max_ms`
    /// (device slower than the reference class: unlock takes longer than planned).
    pub slow_device: bool,
}

/// Chooses Argon2id parameters so that one derivation takes between `target_min_ms` and
/// `target_max_ms` on this device: memory first (up to `max_m_kib`), then passes.
pub fn calibrate(
    target_min_ms: u64,
    target_max_ms: u64,
    max_m_kib: u32,
    lanes: u32,
) -> Result<Calibration> {
    let lanes = lanes.clamp(1, 8);
    let target_min_ms = target_min_ms.clamp(100, 60_000);
    let target_max_ms = target_max_ms.clamp(target_min_ms.saturating_add(100), 120_000);
    let target_mid = target_min_ms + (target_max_ms - target_min_ms) / 2;
    let effective_max = if max_m_kib == 0 {
        KdfParams::MIN_M_KIB
    } else {
        max_m_kib
    };
    let mut m_kib = effective_max.clamp(
        KdfParams::MIN_M_KIB.min(effective_max.max(8 * lanes)),
        KdfParams::RECOMMENDED.m_kib,
    );
    let probe_pw = b"calibration-probe";
    let probe_salt = [0x5au8; 32];

    for _ in 0..32 {
        let one = KdfParams {
            m_kib,
            t_cost: 1,
            p_lanes: lanes,
        };
        let started = Instant::now();
        let _ = argon2id(probe_pw, &[], &probe_salt, one, 32)?;
        let per_pass = started.elapsed().as_millis().max(1) as u64;
        // A pass costs about the same regardless of t; fill/finalize overhead is small.
        let mut t = (target_mid / per_pass).clamp(1, 12) as u32;
        let floor_t = KdfParams::MIN_T;
        if t < floor_t {
            if m_kib > KdfParams::MIN_M_KIB {
                m_kib = (m_kib / 2).max(KdfParams::MIN_M_KIB);
                continue;
            }
            t = floor_t;
        }
        let estimated = per_pass.saturating_mul(t as u64);
        return Ok(Calibration {
            params: KdfParams {
                m_kib,
                t_cost: t,
                p_lanes: lanes,
            },
            estimated_ms: estimated,
            per_pass_ms: per_pass,
            slow_device: estimated > target_max_ms,
        });
    }
    Err(PassError::Crypto("calibration did not converge"))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 9106 §5.3 Argon2id test vector (password 32×0x01, salt 16×0x02,
    /// secret 8×0x03, associated data 12×0x04, m = 32 KiB, t = 3, p = 4).
    #[test]
    fn rfc9106_argon2id_kat() {
        let password = [0x01u8; 32];
        let salt = [0x02u8; 16];
        let secret = [0x03u8; 8];
        let ad = [0x04u8; 12];
        let params = argon2::ParamsBuilder::new()
            .m_cost(32)
            .t_cost(3)
            .p_cost(4)
            .data(argon2::AssociatedData::new(&ad).unwrap())
            .output_len(32)
            .build()
            .unwrap();
        let ctx =
            Argon2::new_with_secret(&secret, Algorithm::Argon2id, Version::V0x13, params).unwrap();
        let mut out = [0u8; 32];
        ctx.hash_password_into(&password, &salt, &mut out).unwrap();
        assert_eq!(
            crate::util::hex(&out),
            "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659"
        );
    }

    #[test]
    fn kek_depends_on_password_pepper_and_salt() {
        let params = KdfParams {
            m_kib: 64,
            t_cost: 1,
            p_lanes: 2,
        };
        let salt = [7u8; 32];
        let a = derive_kek(b"Correct-Horse-9!", b"pepper-a", &salt, params).unwrap();
        let a2 = derive_kek(b"Correct-Horse-9!", b"pepper-a", &salt, params).unwrap();
        let b = derive_kek(b"Correct-Horse-9?", b"pepper-a", &salt, params).unwrap();
        let c = derive_kek(b"Correct-Horse-9!", b"pepper-b", &salt, params).unwrap();
        let d = derive_kek(b"Correct-Horse-9!", b"pepper-a", &[8u8; 32], params).unwrap();
        assert_eq!(a.len(), 64);
        assert_eq!(a.as_slice(), a2.as_slice());
        assert_ne!(a.as_slice(), b.as_slice());
        assert_ne!(a.as_slice(), c.as_slice());
        assert_ne!(a.as_slice(), d.as_slice());
    }

    #[test]
    fn params_are_bounded() {
        assert!(KdfParams {
            m_kib: 4 * 1024 * 1024,
            t_cost: 3,
            p_lanes: 4
        }
        .validate()
        .is_err());
        assert!(KdfParams {
            m_kib: 1024,
            t_cost: 0,
            p_lanes: 4
        }
        .validate()
        .is_err());
        assert!(KdfParams {
            m_kib: 1024,
            t_cost: 3,
            p_lanes: 64
        }
        .validate()
        .is_err());
        assert!(KdfParams::RECOMMENDED.validate().is_ok());
    }

    #[test]
    fn calibration_returns_safe_floor() {
        // Tiny memory budget so the test stays fast on CI.
        let cal = calibrate(150, 400, 1024, 2).unwrap();
        assert!(cal.params.t_cost >= KdfParams::MIN_T);
        assert!(cal.params.validate().is_ok());
    }

    #[test]
    fn calibration_handles_u64_max_without_overflow() {
        let cal = calibrate(u64::MAX, u64::MAX, 1024, 1).unwrap();
        assert!(cal.params.validate().is_ok());
    }
}
