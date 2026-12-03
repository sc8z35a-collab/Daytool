//! Post-quantum hybrid key encapsulation and signatures.
//!
//! - KEM: NIST FIPS 203 ML-KEM-1024 combined with X25519 (RFC 7748). The two shared
//!   secrets go through HKDF-SHA-512 together with the full transcript (both ciphertexts
//!   and both public keys), so the result stays secret as long as *either* primitive holds.
//! - Signatures: NIST FIPS 204 ML-DSA-65, always with a domain-separating context string.

use hkdf::Hkdf;
use ml_dsa::{KeyExport as _, Keypair as _, MlDsa65, Signature, SigningKey, VerifyingKey};
use ml_kem::{Decapsulate, FromSeed, Kem, MlKem1024};
use sha2::{Digest, Sha512};
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey as XPublic, StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::{PassError, Result};
use crate::secure::{random_array, SecureBuf};

pub const MLKEM1024_EK_LEN: usize = 1568;
pub const MLKEM1024_CT_LEN: usize = 1568;
pub const MLKEM_SEED_LEN: usize = 64;
pub const X25519_LEN: usize = 32;
pub const MLDSA65_PK_LEN: usize = 1952;
pub const MLDSA65_SIG_LEN: usize = 3309;
pub const MLDSA_MAX_CONTEXT_LEN: usize = 255;

const HYBRID_LABEL: &[u8] = b"BPASS26/hybrid-kem/ML-KEM-1024+X25519/v1";

fn ct_is_all_zero(bytes: &[u8]) -> bool {
    let acc = bytes.iter().fold(0u8, |a, &b| a | b);
    bool::from(acc.ct_eq(&0u8))
}

/// Secret half of a hybrid key pair: the 64-byte ML-KEM seed (d || z) and an X25519 scalar.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct HybridSecret {
    pub mlkem_seed: [u8; MLKEM_SEED_LEN],
    pub x25519_sk: [u8; X25519_LEN],
}

impl std::fmt::Debug for HybridSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HybridSecret")
            .field("mlkem_seed", &"<redacted>")
            .field("x25519_sk", &"<redacted>")
            .finish()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HybridPublic {
    pub mlkem_ek: Vec<u8>,
    pub x25519_pk: [u8; X25519_LEN],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HybridCiphertext {
    pub mlkem_ct: Vec<u8>,
    pub x25519_eph_pk: [u8; X25519_LEN],
}

impl HybridSecret {
    pub fn generate() -> Result<Self> {
        let mlkem_seed = Zeroizing::new(random_array::<MLKEM_SEED_LEN>()?);
        let x25519_sk = Zeroizing::new(random_array::<X25519_LEN>()?);
        Ok(HybridSecret {
            mlkem_seed: *mlkem_seed,
            x25519_sk: *x25519_sk,
        })
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != MLKEM_SEED_LEN + X25519_LEN {
            return Err(PassError::Format("hybrid secret length".into()));
        }
        let mut s = HybridSecret {
            mlkem_seed: [0; MLKEM_SEED_LEN],
            x25519_sk: [0; X25519_LEN],
        };
        s.mlkem_seed.copy_from_slice(&bytes[..MLKEM_SEED_LEN]);
        s.x25519_sk.copy_from_slice(&bytes[MLKEM_SEED_LEN..]);
        Ok(s)
    }

    pub fn to_secure_bytes(&self) -> SecureBuf {
        let mut out = SecureBuf::zeroed(MLKEM_SEED_LEN + X25519_LEN);
        out.as_mut_slice()[..MLKEM_SEED_LEN].copy_from_slice(&self.mlkem_seed);
        out.as_mut_slice()[MLKEM_SEED_LEN..].copy_from_slice(&self.x25519_sk);
        out
    }

    pub fn public(&self) -> HybridPublic {
        let seed = Zeroizing::new(ml_kem::Seed::from(self.mlkem_seed));
        let (_dk, ek) = MlKem1024::from_seed(&seed);
        let x = StaticSecret::from(self.x25519_sk);
        HybridPublic {
            mlkem_ek: ek_bytes(&ek),
            x25519_pk: XPublic::from(&x).to_bytes(),
        }
    }
}

fn ek_bytes(ek: &<MlKem1024 as Kem>::EncapsulationKey) -> Vec<u8> {
    use ml_kem::KeyExport;
    ek.to_bytes().to_vec()
}

/// HKDF-SHA-512 combiner over both shared secrets and the whole transcript.
fn combine(
    ss_mlkem: &[u8],
    ss_x25519: &[u8],
    ct: &HybridCiphertext,
    pk: &HybridPublic,
    context: &[u8],
) -> Result<SecureBuf> {
    let ctx_len = u32::try_from(context.len())
        .map_err(|_| PassError::InvalidInput("hybrid kem context exceeds u32::MAX".into()))?;
    let mut ikm = SecureBuf::zeroed(ss_mlkem.len() + ss_x25519.len());
    ikm.as_mut_slice()[..ss_mlkem.len()].copy_from_slice(ss_mlkem);
    ikm.as_mut_slice()[ss_mlkem.len()..].copy_from_slice(ss_x25519);
    let mut transcript = Sha512::new();
    transcript.update(HYBRID_LABEL);
    transcript.update(&ct.mlkem_ct);
    transcript.update(ct.x25519_eph_pk);
    transcript.update(&pk.mlkem_ek);
    transcript.update(pk.x25519_pk);
    transcript.update(ctx_len.to_be_bytes());
    transcript.update(context);
    let info = transcript.finalize();
    let hk = Hkdf::<Sha512>::new(Some(HYBRID_LABEL), ikm.as_slice());
    let mut out = SecureBuf::zeroed(64);
    hk.expand(&info, out.as_mut_slice()).expect("64 <= 255*64");
    Ok(out)
}

/// Encapsulates a fresh 64-byte hybrid shared secret to `pk`.
pub fn encapsulate(pk: &HybridPublic, context: &[u8]) -> Result<(HybridCiphertext, SecureBuf)> {
    use ml_kem::TryKeyInit;
    if pk.mlkem_ek.len() != MLKEM1024_EK_LEN {
        return Err(PassError::Format("ml-kem encapsulation key length".into()));
    }
    if ct_is_all_zero(&pk.x25519_pk) {
        return Err(PassError::InvalidInput("x25519 zero public key".into()));
    }
    let _ = u32::try_from(context.len())
        .map_err(|_| PassError::InvalidInput("hybrid kem context exceeds u32::MAX".into()))?;
    let ek = <MlKem1024 as Kem>::EncapsulationKey::new_from_slice(&pk.mlkem_ek)
        .map_err(|_| PassError::Format("ml-kem encapsulation key".into()))?;
    let kem_rand = Zeroizing::new(random_array::<32>()?);
    let (ct, ss_mlkem_raw) = ek.encapsulate_deterministic(&(*kem_rand).into());
    let ss_mlkem = Zeroizing::new(ss_mlkem_raw);
    let eph_bytes = Zeroizing::new(random_array::<32>()?);
    let eph = StaticSecret::from(*eph_bytes);
    let eph_pub = XPublic::from(&eph).to_bytes();
    let shared = eph.diffie_hellman(&XPublic::from(pk.x25519_pk));
    if !shared.was_contributory() {
        return Err(PassError::Crypto("x25519 non-contributory"));
    }
    let hct = HybridCiphertext {
        mlkem_ct: ct.to_vec(),
        x25519_eph_pk: eph_pub,
    };
    let ss_x = Zeroizing::new(shared.to_bytes());
    let out = combine(ss_mlkem.as_slice(), ss_x.as_slice(), &hct, pk, context)?;
    Ok((hct, out))
}

/// Recovers the hybrid shared secret. ML-KEM uses implicit rejection, so a forged
/// ciphertext yields an unrelated secret (the following AEAD then fails), never an error
/// that would act as an oracle.
pub fn decapsulate(sk: &HybridSecret, ct: &HybridCiphertext, context: &[u8]) -> Result<SecureBuf> {
    if ct.mlkem_ct.len() != MLKEM1024_CT_LEN {
        return Err(PassError::Format("ml-kem ciphertext length".into()));
    }
    let _ = u32::try_from(context.len())
        .map_err(|_| PassError::InvalidInput("hybrid kem context exceeds u32::MAX".into()))?;
    let seed = Zeroizing::new(ml_kem::Seed::from(sk.mlkem_seed));
    let (dk, ek) = MlKem1024::from_seed(&seed);
    let ss_mlkem = Zeroizing::new(
        dk.decapsulate_slice(&ct.mlkem_ct)
            .map_err(|_| PassError::Format("ml-kem ciphertext".into()))?,
    );
    let x = StaticSecret::from(sk.x25519_sk);
    let shared = x.diffie_hellman(&XPublic::from(ct.x25519_eph_pk));
    if !shared.was_contributory() {
        return Err(PassError::Tampered("x25519 non-contributory".into()));
    }
    let pk = HybridPublic {
        mlkem_ek: ek_bytes(&ek),
        x25519_pk: XPublic::from(&x).to_bytes(),
    };
    let ss_x = Zeroizing::new(shared.to_bytes());
    combine(ss_mlkem.as_slice(), ss_x.as_slice(), ct, &pk, context)
}

/// ML-DSA-65 key pair derived deterministically from a 32-byte seed ξ (FIPS 204 Alg. 6).
pub struct MlDsaKeypair {
    sk: SigningKey<MlDsa65>,
}

impl std::fmt::Debug for MlDsaKeypair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MlDsaKeypair")
            .field("sk", &"<redacted>")
            .finish()
    }
}

impl MlDsaKeypair {
    pub fn from_seed(seed: &[u8]) -> Result<Self> {
        if seed.len() != 32 {
            return Err(PassError::InvalidInput(
                "ml-dsa seed must be 32 bytes".into(),
            ));
        }
        let mut xi = Zeroizing::new([0u8; 32]);
        xi.copy_from_slice(seed);
        let sk = SigningKey::<MlDsa65>::from_seed(&(*xi).into());
        Ok(MlDsaKeypair { sk })
    }

    pub fn public_key(&self) -> Vec<u8> {
        self.sk.verifying_key().to_bytes().to_vec()
    }

    /// Hedged (randomized) ML-DSA signature with a context string (≤ 255 bytes).
    pub fn sign(&self, msg: &[u8], ctx: &[u8]) -> Result<Vec<u8>> {
        if ctx.len() > MLDSA_MAX_CONTEXT_LEN {
            return Err(PassError::InvalidInput(
                "ml-dsa context exceeds 255 bytes".into(),
            ));
        }
        let mut rng = getrandom::SysRng;
        let sig = self
            .sk
            .expanded_key()
            .sign_randomized(msg, ctx, &mut rng)
            .map_err(|_| PassError::Crypto("ml-dsa sign"))?;
        Ok(sig.encode().to_vec())
    }
}

pub fn mldsa_verify(pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
    use ml_dsa::KeyInit;
    if ctx.len() > MLDSA_MAX_CONTEXT_LEN
        || pk.len() != MLDSA65_PK_LEN
        || sig.len() != MLDSA65_SIG_LEN
    {
        return false;
    }
    let vk = match VerifyingKey::<MlDsa65>::new_from_slice(pk) {
        Ok(vk) => vk,
        Err(_) => return false,
    };
    let enc = match ml_dsa::EncodedSignature::<MlDsa65>::try_from(sig) {
        Ok(e) => e,
        Err(_) => return false,
    };
    match Signature::<MlDsa65>::decode(&enc) {
        Some(s) => vk.verify_with_context(msg, ctx, &s),
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hybrid_roundtrip() {
        let sk = HybridSecret::generate().unwrap();
        let pk = sk.public();
        assert_eq!(pk.mlkem_ek.len(), MLKEM1024_EK_LEN);
        let (ct, ss1) = encapsulate(&pk, b"ctx").unwrap();
        assert_eq!(ct.mlkem_ct.len(), MLKEM1024_CT_LEN);
        let ss2 = decapsulate(&sk, &ct, b"ctx").unwrap();
        assert_eq!(ss1.as_slice(), ss2.as_slice());
        assert_eq!(ss1.len(), 64);
    }

    #[test]
    fn hybrid_binds_context_and_rejects_forgery() {
        let sk = HybridSecret::generate().unwrap();
        let pk = sk.public();
        let (ct, ss1) = encapsulate(&pk, b"vault").unwrap();
        // Another context: different secret.
        let other = decapsulate(&sk, &ct, b"backup").unwrap();
        assert_ne!(ss1.as_slice(), other.as_slice());
        // Flipped ML-KEM ciphertext bit: implicit rejection gives an unrelated secret.
        let mut bad = ct.clone();
        bad.mlkem_ct[10] ^= 1;
        let ss_bad = decapsulate(&sk, &bad, b"vault").unwrap();
        assert_ne!(ss1.as_slice(), ss_bad.as_slice());
        // Swapped ephemeral X25519 key: unrelated secret as well.
        let mut bad2 = ct.clone();
        bad2.x25519_eph_pk = XPublic::from(&StaticSecret::from([9u8; 32])).to_bytes();
        let ss_bad2 = decapsulate(&sk, &bad2, b"vault").unwrap();
        assert_ne!(ss1.as_slice(), ss_bad2.as_slice());
        // Low-order X25519 point (all zero) is refused.
        let mut zero = ct;
        zero.x25519_eph_pk = [0u8; 32];
        assert!(decapsulate(&sk, &zero, b"vault").is_err());
    }

    #[test]
    fn mlkem_from_seed_is_deterministic() {
        let sk = HybridSecret {
            mlkem_seed: [3u8; 64],
            x25519_sk: [4u8; 32],
        };
        assert_eq!(sk.public(), sk.public());
        let bytes = sk.to_secure_bytes();
        let back = HybridSecret::from_bytes(bytes.as_slice()).unwrap();
        assert_eq!(back.public(), sk.public());
    }

    /// RFC 7748 §6.1 X25519 Diffie-Hellman test vector.
    #[test]
    fn rfc7748_x25519_kat() {
        let a_sk =
            crate::util::unhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
                .unwrap();
        let b_pk =
            crate::util::unhex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
                .unwrap();
        let mut a = [0u8; 32];
        a.copy_from_slice(&a_sk);
        let mut b = [0u8; 32];
        b.copy_from_slice(&b_pk);
        let a_secret = StaticSecret::from(a);
        assert_eq!(
            crate::util::hex(XPublic::from(&a_secret).as_bytes()),
            "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
        );
        let shared = a_secret.diffie_hellman(&XPublic::from(b));
        assert_eq!(
            crate::util::hex(shared.as_bytes()),
            "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"
        );
    }

    #[test]
    fn mldsa_sign_verify_and_context_separation() {
        let kp = MlDsaKeypair::from_seed(&[42u8; 32]).unwrap();
        let pk = kp.public_key();
        assert_eq!(pk.len(), MLDSA65_PK_LEN);
        let sig = kp.sign(b"entry-hash", b"BPASS26-LOG").unwrap();
        assert_eq!(sig.len(), MLDSA65_SIG_LEN);
        assert!(mldsa_verify(&pk, b"entry-hash", b"BPASS26-LOG", &sig));
        assert!(!mldsa_verify(&pk, b"entry-hasH", b"BPASS26-LOG", &sig));
        assert!(!mldsa_verify(&pk, b"entry-hash", b"BPASS26-CKP", &sig));
        let mut bad = sig.clone();
        bad[100] ^= 0x01;
        assert!(!mldsa_verify(&pk, b"entry-hash", b"BPASS26-LOG", &bad));
        // Same seed: same public key (the hardware-derived seed reproduces the key).
        assert_eq!(
            MlDsaKeypair::from_seed(&[42u8; 32]).unwrap().public_key(),
            pk
        );
    }
}
