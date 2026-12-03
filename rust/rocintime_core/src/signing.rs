//! Idea 9: Heterogeneous Dual Post-Quantum Signatures (**ML-DSA-65 [FIPS 204]** +
//! **SLH-DSA-SHA2-128s [FIPS 205]**) for authenticating `manifest.json` and embedded `decryptor.wasm`.
//!
//! Both signatures MUST verify independently (AND semantics): even if lattice assumptions
//! are weakened in the future, pure SHA-256 hash-based SLH-DSA preserves authenticity.

use daytool_crypto_common::secure::random_array;
use ml_dsa::{
    EncodedSignature as MlDsaEncodedSig, KeyExport as _, KeyInit as _, Keypair as _, MlDsa65,
    Signature as MlDsaSig, SigningKey as MlDsaSigningKey, VerifyingKey as MlDsaVerifyingKey,
};
use slh_dsa::{
    Sha2_128s, Signature as SlhSignature, SigningKey as SlhSigningKey,
    VerifyingKey as SlhVerifyingKey,
};

use crate::error::{Result, RocinError};

pub const MLDSA65_PK_LEN: usize = 1952;
pub const MLDSA65_SIG_LEN: usize = 3309;
pub const SLH_DSA_SHA2_128S_PK_LEN: usize = 32;
pub const SLH_DSA_SHA2_128S_SIG_LEN: usize = 7856;

/// Domain-separation context for `manifest.json` dual PQC signature.
pub const CTX_MANIFEST_V1: &[u8] = b"ROCINTIME/v1/manifest-sig";
/// Domain-separation context for embedded `decryptor.wasm` dual PQC signature.
pub const CTX_WASM_V1: &[u8] = b"ROCINTIME/v1/wasm-decryptor-sig";

/// Q37 Policy: ZERO production signing private keys are ever committed to this repository
/// or embedded in any APK. Release builds inject the offline-generated public key pair
/// (`ML-DSA-65` 1952 B + `SLH-DSA-SHA2-128s` 32 B) via build-time configuration, while
/// unpinned development builds return `None` (requiring explicit caller-supplied trust key).
pub const PINNED_RELEASE_MLDSA65_PK_HEX: Option<&str> =
    option_env!("ROCINTIME_RELEASE_MLDSA65_PK_HEX");
pub const PINNED_RELEASE_SLH_DSA_PK_HEX: Option<&str> =
    option_env!("ROCINTIME_RELEASE_SLH_DSA_PK_HEX");

/// Total seed length for an offline Dual PQC keypair (`32 B ML-DSA + 48 B SLH-DSA = 80 B`).
pub const DUAL_PQ_PACKED_SEED_LEN: usize = 80;

/// Parses compile-time pinned release public key hex strings with fail-closed semantics:
/// - Both absent/empty -> `Ok(None)` (unpinned development build).
/// - Partial, invalid hex, or wrong key length -> `Err(RocinError::SignatureInvalid)` (fail closed).
pub fn parse_pinned_release_keys(
    ml_env: Option<&str>,
    slh_env: Option<&str>,
) -> Result<Option<DualPqPublicKey>> {
    let ml_hex = ml_env.map(str::trim).filter(|s| !s.is_empty());
    let slh_hex = slh_env.map(str::trim).filter(|s| !s.is_empty());
    match (ml_hex, slh_hex) {
        (None, None) => Ok(None),
        (Some(ml), Some(slh)) => {
            if ml.len() != MLDSA65_PK_LEN * 2 || slh.len() != SLH_DSA_SHA2_128S_PK_LEN * 2 {
                return Err(RocinError::SignatureInvalid(
                    "pinned release public key length mismatch",
                ));
            }
            let mldsa65_pk = crate::capsule::hex_decode(ml).map_err(|_| {
                RocinError::SignatureInvalid("malformed pinned ML-DSA-65 public key hex")
            })?;
            let slh_dsa_pk = crate::capsule::hex_decode(slh).map_err(|_| {
                RocinError::SignatureInvalid("malformed pinned SLH-DSA public key hex")
            })?;
            if mldsa65_pk.len() != MLDSA65_PK_LEN || slh_dsa_pk.len() != SLH_DSA_SHA2_128S_PK_LEN {
                return Err(RocinError::SignatureInvalid(
                    "pinned release public key length mismatch",
                ));
            }
            Ok(Some(DualPqPublicKey {
                mldsa65_pk,
                slh_dsa_pk,
            }))
        }
        _ => Err(RocinError::SignatureInvalid(
            "incomplete compile-time pinned release public key pair",
        )),
    }
}

/// Fail-closed accessor for the compile-time pinned release public key pair injected via
/// `ROCINTIME_RELEASE_MLDSA65_PK_HEX` and `ROCINTIME_RELEASE_SLH_DSA_PK_HEX`.
pub fn pinned_release_public_key_checked() -> Result<Option<DualPqPublicKey>> {
    parse_pinned_release_keys(PINNED_RELEASE_MLDSA65_PK_HEX, PINNED_RELEASE_SLH_DSA_PK_HEX)
}

/// Parses the compile-time pinned release public key pair injected via
/// `ROCINTIME_RELEASE_MLDSA65_PK_HEX` and `ROCINTIME_RELEASE_SLH_DSA_PK_HEX`.
/// Returns `None` in unpinned development builds; prefer [`pinned_release_public_key_checked`]
/// for fail-closed error reporting.
pub fn pinned_release_public_key() -> Option<DualPqPublicKey> {
    pinned_release_public_key_checked().ok().flatten()
}

/// Public verification key bundle containing both ML-DSA-65 and SLH-DSA-SHA2-128s keys.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DualPqPublicKey {
    pub mldsa65_pk: Vec<u8>,
    pub slh_dsa_pk: Vec<u8>,
}

/// Dual post-quantum signature bundle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DualPqSignature {
    pub mldsa65_sig: Vec<u8>,
    pub slh_dsa_sig: Vec<u8>,
}

/// Dual post-quantum signing keypair (lattice ML-DSA-65 + hash-based SLH-DSA-SHA2-128s).
pub struct DualPqKeypair {
    mldsa: MlDsaSigningKey<MlDsa65>,
    slh: SlhSigningKey<Sha2_128s>,
}

impl std::fmt::Debug for DualPqKeypair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DualPqKeypair([REDACTED])")
    }
}

const MAX_EMBED_WASM_BYTES: usize = 32 * 1024 * 1024;
const MAX_WASM_SIG_JSON_BYTES: usize = 1024 * 1024;

impl DualPqKeypair {
    /// Generates a fresh random dual PQC keypair from OS CSPRNG without leaving an unzeroized seed copy on stack.
    pub fn generate() -> Result<Self> {
        let seed = zeroize::Zeroizing::new(random_array::<DUAL_PQ_PACKED_SEED_LEN>()?);
        Ok(Self::from_packed_seed(&seed))
    }

    /// Generates a fresh random dual PQC keypair and returns its 80-byte packed offline seed
    /// (for air-gapped release key ceremony storage; caller must zeroize after writing `0600`).
    pub fn generate_with_packed_seed() -> Result<(Self, [u8; DUAL_PQ_PACKED_SEED_LEN])> {
        let seed = zeroize::Zeroizing::new(random_array::<DUAL_PQ_PACKED_SEED_LEN>()?);
        let kp = Self::from_packed_seed(&seed);
        Ok((kp, *seed))
    }

    /// Reconstructs a dual PQC keypair from an 80-byte packed offline seed.
    pub fn from_packed_seed(seed80: &[u8; DUAL_PQ_PACKED_SEED_LEN]) -> Self {
        let mut mldsa_seed = zeroize::Zeroizing::new([0u8; 32]);
        let mut slh_sk_seed = zeroize::Zeroizing::new([0u8; 16]);
        let mut slh_sk_prf = zeroize::Zeroizing::new([0u8; 16]);
        let mut slh_pk_seed = zeroize::Zeroizing::new([0u8; 16]);
        mldsa_seed.copy_from_slice(&seed80[0..32]);
        slh_sk_seed.copy_from_slice(&seed80[32..48]);
        slh_sk_prf.copy_from_slice(&seed80[48..64]);
        slh_pk_seed.copy_from_slice(&seed80[64..80]);
        Self::from_seeds(&mldsa_seed, &slh_sk_seed, &slh_sk_prf, &slh_pk_seed)
    }

    /// Deterministically derives a dual PQC keypair from explicit seeds (for reproducible KATs).
    pub fn from_seeds(
        mldsa_seed: &[u8; 32],
        slh_sk_seed: &[u8; 16],
        slh_sk_prf: &[u8; 16],
        slh_pk_seed: &[u8; 16],
    ) -> Self {
        let mldsa = MlDsaSigningKey::<MlDsa65>::from_seed(&(*mldsa_seed).into());
        let slh =
            SlhSigningKey::<Sha2_128s>::slh_keygen_internal(slh_sk_seed, slh_sk_prf, slh_pk_seed);
        Self { mldsa, slh }
    }

    pub fn public_key(&self) -> DualPqPublicKey {
        DualPqPublicKey {
            mldsa65_pk: self.mldsa.verifying_key().to_bytes().to_vec(),
            slh_dsa_pk: self.slh.verifying_key().to_vec(),
        }
    }

    /// Signs `msg` under domain-separating `ctx` (<= 255 B) with both ML-DSA-65 and SLH-DSA-SHA2-128s.
    pub fn sign(&self, msg: &[u8], ctx: &[u8]) -> Result<DualPqSignature> {
        if ctx.len() > 255 {
            return Err(RocinError::InvalidInput(
                "signature context > 255 bytes".into(),
            ));
        }
        // Pass fallible `getrandom::SysRng` directly (no panicking `UnwrapErr` wrapper).
        let mut rng = getrandom::SysRng;
        let ml_sig = self
            .mldsa
            .expanded_key()
            .sign_randomized(msg, ctx, &mut rng)
            .map_err(|_| RocinError::Crypto("ML-DSA-65 sign failed"))?;

        let opt_rand = zeroize::Zeroizing::new(random_array::<16>()?);
        let slh_sig = self
            .slh
            .try_sign_with_context(msg, ctx, Some(&*opt_rand))
            .map_err(|_| RocinError::Crypto("SLH-DSA sign failed"))?;

        Ok(DualPqSignature {
            mldsa65_sig: ml_sig.encode().to_vec(),
            slh_dsa_sig: slh_sig.to_vec(),
        })
    }

    /// Deterministic signing for reproducible KATs.
    pub fn sign_deterministic(&self, msg: &[u8], ctx: &[u8]) -> Result<DualPqSignature> {
        if ctx.len() > 255 {
            return Err(RocinError::InvalidInput(
                "signature context > 255 bytes".into(),
            ));
        }
        let ml_sig = self
            .mldsa
            .expanded_key()
            .sign_deterministic(msg, ctx)
            .map_err(|_| RocinError::Crypto("ML-DSA-65 deterministic sign failed"))?;
        let slh_sig = self
            .slh
            .try_sign_with_context(msg, ctx, None)
            .map_err(|_| RocinError::Crypto("SLH-DSA deterministic sign failed"))?;
        Ok(DualPqSignature {
            mldsa65_sig: ml_sig.encode().to_vec(),
            slh_dsa_sig: slh_sig.to_vec(),
        })
    }
}

impl DualPqPublicKey {
    /// Verifies BOTH ML-DSA-65 AND SLH-DSA-SHA2-128s signatures under `ctx`.
    pub fn verify(&self, msg: &[u8], ctx: &[u8], sig: &DualPqSignature) -> bool {
        if self.mldsa65_pk.len() != MLDSA65_PK_LEN
            || sig.mldsa65_sig.len() != MLDSA65_SIG_LEN
            || self.slh_dsa_pk.len() != SLH_DSA_SHA2_128S_PK_LEN
            || sig.slh_dsa_sig.len() != SLH_DSA_SHA2_128S_SIG_LEN
            || ctx.len() > 255
        {
            return false;
        }

        // 1. Verify ML-DSA-65 (FIPS 204)
        let Ok(ml_vk) = MlDsaVerifyingKey::<MlDsa65>::new_from_slice(&self.mldsa65_pk) else {
            return false;
        };
        let Ok(ml_enc) = MlDsaEncodedSig::<MlDsa65>::try_from(sig.mldsa65_sig.as_slice()) else {
            return false;
        };
        let Some(ml_sig) = MlDsaSig::<MlDsa65>::decode(&ml_enc) else {
            return false;
        };
        if !ml_vk.verify_with_context(msg, ctx, &ml_sig) {
            return false;
        }

        // 2. Verify SLH-DSA-SHA2-128s (FIPS 205)
        let Ok(slh_vk) = SlhVerifyingKey::<Sha2_128s>::try_from(self.slh_dsa_pk.as_slice()) else {
            return false;
        };
        let Ok(slh_sig) = SlhSignature::<Sha2_128s>::try_from(sig.slh_dsa_sig.as_slice()) else {
            return false;
        };
        slh_vk.try_verify_with_context(msg, ctx, &slh_sig).is_ok()
    }
}

/// Idea 14: Validates an APK-bundled `decryptor.wasm` before embedding into a capsule.
///
/// - When `pinned_pk` is `Some(pk)` (production pinned release build): **fail-closed** — requires
///   `sig_json` to be present, verifies the SHA-512 hash (if present in JSON) AND verifies BOTH
///   ML-DSA-65 and SLH-DSA-SHA2-128s signatures under `CTX_WASM_V1`. Any mismatch or missing
///   signature returns `Err(RocinError::SignatureInvalid)`.
/// - When `pinned_pk` is `None` (unpinned build before initial offline key ceremony): permits
///   embedding without a PQC signature (`Ok(None)`) while preserving SHA-512 recording in
///   `manifest.json`.
pub fn verify_wasm_for_embed(
    wasm_bytes: &[u8],
    sig_json: Option<&str>,
    pinned_pk: Option<&DualPqPublicKey>,
) -> Result<Option<crate::capsule::DualPqSigHex>> {
    use sha2::{Digest, Sha512};

    if wasm_bytes.len() > MAX_EMBED_WASM_BYTES {
        return Err(RocinError::Format(
            "bundled decryptor.wasm exceeds maximum allowed size".into(),
        ));
    }
    if wasm_bytes.len() < 8 || &wasm_bytes[0..4] != b"\x00asm" || wasm_bytes[4..8] != [1, 0, 0, 0] {
        return Err(RocinError::Format(
            "bundled decryptor.wasm missing valid WebAssembly v1 magic/version header".into(),
        ));
    }

    let parsed_sig: Option<(
        Option<String>,
        crate::capsule::DualPqSigHex,
        DualPqSignature,
    )> = match sig_json {
        Some(raw) if !raw.trim().is_empty() => {
            if raw.len() > MAX_WASM_SIG_JSON_BYTES {
                return Err(RocinError::Format(
                    "wasm sig json exceeds maximum allowed size".into(),
                ));
            }
            let v: serde_json::Value = serde_json::from_str(raw)
                .map_err(|e| RocinError::Format(format!("invalid wasm sig json: {e}")))?;
            let obj = v
                .as_object()
                .ok_or_else(|| RocinError::Format("wasm sig json must be an object".into()))?;
            if let Some(sz_val) = obj.get("wasm_size_bytes") {
                let sz = sz_val.as_u64().ok_or_else(|| {
                    RocinError::Format("wasm_size_bytes must be an unsigned integer".into())
                })?;
                if sz != wasm_bytes.len() as u64 {
                    return Err(RocinError::SignatureInvalid(
                        "bundled decryptor.wasm size mismatch",
                    ));
                }
            }
            let ml_hex = obj
                .get("mldsa65_sig_hex")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| RocinError::Format("missing mldsa65_sig_hex".into()))?;
            let slh_hex = obj
                .get("slh_dsa_sha2_128s_sig_hex")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| RocinError::Format("missing slh_dsa_sha2_128s_sig_hex".into()))?;
            if ml_hex.len() != MLDSA65_SIG_LEN * 2 || slh_hex.len() != SLH_DSA_SHA2_128S_SIG_LEN * 2
            {
                return Err(RocinError::SignatureInvalid(
                    "bundled decryptor.wasm PQC signature length mismatch",
                ));
            }
            let mldsa65_sig = crate::capsule::hex_decode(ml_hex)?;
            let slh_dsa_sig = crate::capsule::hex_decode(slh_hex)?;
            if mldsa65_sig.len() != MLDSA65_SIG_LEN
                || slh_dsa_sig.len() != SLH_DSA_SHA2_128S_SIG_LEN
            {
                return Err(RocinError::SignatureInvalid(
                    "bundled decryptor.wasm PQC signature length mismatch",
                ));
            }
            let sha_opt = match obj.get("wasm_sha512_hex") {
                Some(val) => {
                    let s = val.as_str().ok_or_else(|| {
                        RocinError::Format("wasm_sha512_hex must be a string".into())
                    })?;
                    if s.len() != 128 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
                        return Err(RocinError::SignatureInvalid(
                            "bundled decryptor.wasm SHA-512 hex invalid",
                        ));
                    }
                    Some(s.to_ascii_lowercase())
                }
                None => None,
            };
            let canonical_hex = crate::capsule::DualPqSigHex {
                mldsa65_sig_hex: crate::capsule::hex_encode(&mldsa65_sig),
                slh_dsa_sha2_128s_sig_hex: crate::capsule::hex_encode(&slh_dsa_sig),
            };
            Some((
                sha_opt,
                canonical_hex,
                DualPqSignature {
                    mldsa65_sig,
                    slh_dsa_sig,
                },
            ))
        }
        _ => None,
    };

    if let Some((Some(expected_sha), _, _)) = &parsed_sig {
        let actual_sha: [u8; 64] = Sha512::digest(wasm_bytes).into();
        let actual_hex = crate::capsule::hex_encode(&actual_sha);
        if !daytool_crypto_common::secure::ct_eq(actual_hex.as_bytes(), expected_sha.as_bytes()) {
            return Err(RocinError::SignatureInvalid(
                "bundled decryptor.wasm SHA-512 mismatch",
            ));
        }
    }

    match pinned_pk {
        Some(pk) => {
            let (_, sig_hex, sig) = parsed_sig.ok_or(RocinError::SignatureInvalid(
                "pinned release build requires Dual PQC signature for decryptor.wasm",
            ))?;
            if !pk.verify(wasm_bytes, CTX_WASM_V1, &sig) {
                return Err(RocinError::SignatureInvalid(
                    "bundled decryptor.wasm Dual PQC signature verification failed",
                ));
            }
            Ok(Some(sig_hex))
        }
        None => Ok(parsed_sig.map(|(_, s, _)| s)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dual_pqc_sign_verify_and_and_semantics() {
        let kp = DualPqKeypair::from_seeds(&[0x11; 32], &[0x22; 16], &[0x33; 16], &[0x44; 16]);
        let pk = kp.public_key();
        assert_eq!(pk.mldsa65_pk.len(), MLDSA65_PK_LEN);
        assert_eq!(pk.slh_dsa_pk.len(), SLH_DSA_SHA2_128S_PK_LEN);

        let msg = b"rocintime-manifest-canonical-payload";
        let sig = kp.sign_deterministic(msg, CTX_MANIFEST_V1).unwrap();
        assert_eq!(sig.mldsa65_sig.len(), MLDSA65_SIG_LEN);
        assert_eq!(sig.slh_dsa_sig.len(), SLH_DSA_SHA2_128S_SIG_LEN);
        assert!(pk.verify(msg, CTX_MANIFEST_V1, &sig));

        // Context separation
        assert!(!pk.verify(msg, CTX_WASM_V1, &sig));
        // Tampered message
        assert!(!pk.verify(b"tampered", CTX_MANIFEST_V1, &sig));

        // Breaking ML-DSA alone must fail
        let mut bad_ml = sig.clone();
        bad_ml.mldsa65_sig[0] ^= 0x01;
        assert!(!pk.verify(msg, CTX_MANIFEST_V1, &bad_ml));

        // Breaking SLH-DSA alone must fail
        let mut bad_slh = sig.clone();
        bad_slh.slh_dsa_sig[0] ^= 0x01;
        assert!(!pk.verify(msg, CTX_MANIFEST_V1, &bad_slh));
    }

    #[test]
    fn wasm_embed_verification_fail_closed_when_pinned() {
        use sha2::{Digest, Sha512};

        let kp = DualPqKeypair::from_seeds(&[0x55; 32], &[0x66; 16], &[0x77; 16], &[0x88; 16]);
        let pk = kp.public_key();
        let wasm = b"\x00asm\x01\x00\x00\x00valid-wasm-payload";
        let sha: [u8; 64] = Sha512::digest(wasm).into();
        let sig = kp.sign_deterministic(wasm, CTX_WASM_V1).unwrap();
        let sig_json = serde_json::json!({
            "wasm_sha512_hex": crate::capsule::hex_encode(&sha),
            "mldsa65_sig_hex": crate::capsule::hex_encode(&sig.mldsa65_sig),
            "slh_dsa_sha2_128s_sig_hex": crate::capsule::hex_encode(&sig.slh_dsa_sig),
        })
        .to_string();

        // 1. Pinned PK + valid Dual PQC sig -> Ok(Some(..))
        assert!(verify_wasm_for_embed(wasm, Some(&sig_json), Some(&pk))
            .unwrap()
            .is_some());

        // 2. Pinned PK + missing sig -> fail-closed Err
        assert!(verify_wasm_for_embed(wasm, None, Some(&pk)).is_err());

        // 3. Pinned PK + 1-bit tampered WASM -> fail-closed Err
        let mut bad_wasm = wasm.to_vec();
        bad_wasm[9] ^= 0x01;
        assert!(verify_wasm_for_embed(&bad_wasm, Some(&sig_json), Some(&pk)).is_err());

        // 4. Unpinned build + no sig -> Ok(None) (valid magic still enforced)
        assert!(verify_wasm_for_embed(wasm, None, None).unwrap().is_none());
        assert!(verify_wasm_for_embed(b"not-wasm", None, None).is_err());
    }
}
