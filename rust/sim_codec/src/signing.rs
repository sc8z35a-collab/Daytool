//! Optional ML-DSA-65 (FIPS 204) blueprint signing & constant-time SHA-256 TOCTOU checks (Q22:A).

use daytool_crypto_common::secure::{ct_eq, random_array};
use ml_dsa::{
    EncodedSignature as MlDsaEncodedSig, KeyExport as _, KeyInit as _, Keypair as _, MlDsa65,
    Signature as MlDsaSig, SigningKey as MlDsaSigningKey, VerifyingKey as MlDsaVerifyingKey,
};
use zeroize::Zeroize;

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
        let mut seed: [u8; 32] = random_array()?;
        let sk = MlDsaSigningKey::<MlDsa65>::from_seed(&seed.into());
        seed.zeroize();
        Ok(Self { sk })
    }

    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let mut seed_copy = *seed;
        let sk = MlDsaSigningKey::<MlDsa65>::from_seed(&seed_copy.into());
        seed_copy.zeroize();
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
    let pk_clean = pk_hex.trim();
    let sig_clean = sig_hex.trim();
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

pub fn constant_time_sha256_hex_eq(a: &str, b: &str) -> bool {
    let a_bytes = a.trim().as_bytes();
    let b_bytes = b.trim().as_bytes();
    if a_bytes.len() != 64 || b_bytes.len() != 64 {
        return false;
    }
    let mut a_decoded = [0u8; 32];
    let mut b_decoded = [0u8; 32];
    let mut valid = true;
    for i in 0..32 {
        match (hex_nibble(a_bytes[i * 2]), hex_nibble(a_bytes[i * 2 + 1])) {
            (Ok(hi), Ok(lo)) => a_decoded[i] = (hi << 4) | lo,
            _ => valid = false,
        }
        match (hex_nibble(b_bytes[i * 2]), hex_nibble(b_bytes[i * 2 + 1])) {
            (Ok(hi), Ok(lo)) => b_decoded[i] = (hi << 4) | lo,
            _ => valid = false,
        }
    }
    valid && ct_eq(&a_decoded, &b_decoded)
}

pub fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

pub fn hex_decode(hex: &str) -> Result<Vec<u8>> {
    let clean = hex.trim();
    if clean.len() % 2 != 0 {
        return Err(SimCodecError::InvalidInput("odd hex length".into()));
    }
    let mut out = Vec::with_capacity(clean.len() / 2);
    let bytes = clean.as_bytes();
    for i in (0..bytes.len()).step_by(2) {
        let hi = hex_nibble(bytes[i])?;
        let lo = hex_nibble(bytes[i + 1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(SimCodecError::InvalidInput("invalid hex char".into())),
    }
}
