//! Optional ML-DSA-65 (FIPS 204) blueprint signing & constant-time SHA-256 TOCTOU checks (Q22:A).

use daytool_crypto_common::secure::random_array;
use ml_dsa::{
    EncodedSignature as MlDsaEncodedSig, KeyExport as _, KeyInit as _, Keypair as _, MlDsa65,
    Signature as MlDsaSig, SigningKey as MlDsaSigningKey, VerifyingKey as MlDsaVerifyingKey,
};
use subtle::{Choice, ConstantTimeEq};
use zeroize::{Zeroize, Zeroizing};

use crate::error::{Result, SimCodecError};

pub const MLDSA65_PK_LEN: usize = 1952;
pub const MLDSA65_SIG_LEN: usize = 3309;
pub const CTX_BLUEPRINT_V1: &[u8] = b"DAYTOOL/SIMBENCH/v1/blueprint-mldsa65";

pub struct BlueprintSigner {
    sk: MlDsaSigningKey<MlDsa65>,
}

impl std::fmt::Debug for BlueprintSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("BlueprintSigner(<redacted>)")
    }
}

impl BlueprintSigner {
    pub fn generate() -> Result<Self> {
        let mut seed_raw: [u8; 32] = random_array()?;
        let seed = Zeroizing::new(ml_dsa::Seed::from(seed_raw));
        seed_raw.zeroize();
        let sk = MlDsaSigningKey::<MlDsa65>::from_seed(&seed);
        Ok(Self { sk })
    }

    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let seed_arr = Zeroizing::new(ml_dsa::Seed::from(*seed));
        let sk = MlDsaSigningKey::<MlDsa65>::from_seed(&seed_arr);
        Self { sk }
    }

    pub fn public_key_hex(&self) -> String {
        hex_encode(self.sk.verifying_key().to_bytes().as_slice())
    }

    pub fn sign_deterministic_hex(&self, canonical_sbir: &[u8]) -> Result<String> {
        let sig = self
            .sk
            .expanded_key()
            .sign_deterministic(canonical_sbir, CTX_BLUEPRINT_V1)
            .map_err(|_| SimCodecError::Crypto("ML-DSA-65 sign failed"))?;
        Ok(hex_encode(sig.encode().as_slice()))
    }
}

pub fn verify_blueprint_mldsa65_hex(canonical_sbir: &[u8], pk_hex: &str, sig_hex: &str) -> bool {
    let pk_clean = pk_hex.trim_ascii();
    let sig_clean = sig_hex.trim_ascii();
    if pk_clean.len() != MLDSA65_PK_LEN * 2 || sig_clean.len() != MLDSA65_SIG_LEN * 2 {
        return false;
    }
    let Ok(pk) = hex_decode(pk_clean) else {
        return false;
    };
    let Ok(sig_bytes) = hex_decode(sig_clean) else {
        return false;
    };
    if pk.len() != MLDSA65_PK_LEN || sig_bytes.len() != MLDSA65_SIG_LEN {
        return false;
    }
    let Ok(vk) = MlDsaVerifyingKey::<MlDsa65>::new_from_slice(&pk) else {
        return false;
    };
    let Ok(enc) = MlDsaEncodedSig::<MlDsa65>::try_from(sig_bytes.as_slice()) else {
        return false;
    };
    let Some(sig) = MlDsaSig::<MlDsa65>::decode(&enc) else {
        return false;
    };
    vk.verify_with_context(canonical_sbir, CTX_BLUEPRINT_V1, &sig)
}

#[inline]
fn ct_hex_nibble(b: u8) -> (u8, Choice) {
    let d_digit = b.wrapping_sub(b'0');
    let is_digit = Choice::from(u8::from(d_digit < 10));
    let d_lower = b.wrapping_sub(b'a');
    let is_lower = Choice::from(u8::from(d_lower < 6));
    let d_upper = b.wrapping_sub(b'A');
    let is_upper = Choice::from(u8::from(d_upper < 6));

    let valid = is_digit | is_lower | is_upper;
    let m_digit = 0u8.wrapping_sub(is_digit.unwrap_u8());
    let m_lower = 0u8.wrapping_sub(is_lower.unwrap_u8());
    let m_upper = 0u8.wrapping_sub(is_upper.unwrap_u8());
    let val = (d_digit & m_digit)
        | (d_lower.wrapping_add(10) & m_lower)
        | (d_upper.wrapping_add(10) & m_upper);
    (val, valid)
}

pub fn constant_time_sha256_hex_eq(a: &str, b: &str) -> bool {
    let a_bytes = a.trim_ascii().as_bytes();
    let b_bytes = b.trim_ascii().as_bytes();
    if a_bytes.len() != 64 || b_bytes.len() != 64 {
        return false;
    }
    let mut a_decoded = [0u8; 32];
    let mut b_decoded = [0u8; 32];
    let mut valid = Choice::from(1u8);
    for i in 0..32 {
        let (a_hi, ca1) = ct_hex_nibble(a_bytes[i * 2]);
        let (a_lo, ca2) = ct_hex_nibble(a_bytes[i * 2 + 1]);
        a_decoded[i] = (a_hi << 4) | a_lo;
        let (b_hi, cb1) = ct_hex_nibble(b_bytes[i * 2]);
        let (b_lo, cb2) = ct_hex_nibble(b_bytes[i * 2 + 1]);
        b_decoded[i] = (b_hi << 4) | b_lo;
        valid &= ca1 & ca2 & cb1 & cb2;
    }
    bool::from(valid & a_decoded.ct_eq(&b_decoded))
}

pub fn hex_encode(bytes: &[u8]) -> String {
    const LUT: &[u8; 16] = b"0123456789abcdef";
    let cap = bytes
        .len()
        .checked_mul(2)
        .expect("hex_encode size overflow");
    let mut out = Vec::with_capacity(cap);
    for &b in bytes {
        out.push(LUT[(b >> 4) as usize]);
        out.push(LUT[(b & 0x0f) as usize]);
    }
    // SAFETY: LUT contains only ASCII hex bytes.
    String::from_utf8(out).expect("ASCII hex")
}

pub fn hex_decode(hex: &str) -> Result<Vec<u8>> {
    let clean = hex.trim_ascii();
    if clean.len() % 2 != 0 {
        return Err(SimCodecError::InvalidInput("odd hex length".into()));
    }
    let byte_len = clean.len() / 2;
    let mut out = Vec::new();
    out.try_reserve_exact(byte_len)
        .map_err(|_| SimCodecError::QuotaExceeded("hex_decode allocation failed".into()))?;
    let bytes = clean.as_bytes();
    for i in (0..bytes.len()).step_by(2) {
        let (hi, c1) = ct_hex_nibble(bytes[i]);
        let (lo, c2) = ct_hex_nibble(bytes[i + 1]);
        if !bool::from(c1 & c2) {
            return Err(SimCodecError::InvalidInput("invalid hex char".into()));
        }
        out.push((hi << 4) | lo);
    }
    Ok(out)
}
