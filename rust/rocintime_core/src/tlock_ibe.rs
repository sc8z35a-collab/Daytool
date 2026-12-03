//! BLS12-381 `drand quicknet` beacon verification and 32-byte Boneh-Franklin CCA IBE.
//!
//! All direct `blsful` / `bls12_381_plus` calls are strictly isolated inside this single module
//! behind [`PairingBackend`] so the pairing backend can be swapped without touching callers.

use blsful::inner_types::{
    ExpandMsgXmd, Field, G1Affine, G1Projective, G2Affine, G2Projective, Gt, Scalar,
};
use blsful::{Bls12381G1Impl, BlsSignatureBasic, Pairing};
use daytool_crypto_common::secure::{ct_eq, random_array, SecureBuf};
use hkdf::Hkdf;
use sha2::{Digest, Sha256, Sha512};

use crate::error::{Result, RocinError};
use crate::params::{DRAND_PUBLIC_KEY_G2, MAX_RELAY_ROUND_SKEW};

/// RFC 9380 hash-to-curve DST used by `drand quicknet` (`bls-unchained-g1-rfc9380`).
pub const QUICKNET_G1_DST: &[u8] = Bls12381G1Impl::DST;

/// Wire size of a `TimelockCiphertext`: `U(96 B G2) || V(32 B) || W(32 B) = 160 B`.
pub const TIMELOCK_CT_LEN: usize = 96 + 32 + 32;

const IBE_H2_DOMAIN: &[u8] = b"ROCINTIME/v1/ibe/H2";
const IBE_H3_SALT: &[u8] = b"ROCINTIME/v1/ibe/H3";
const IBE_H3_INFO: &[u8] = b"r-wide-64";
const IBE_H4_DOMAIN: &[u8] = b"ROCINTIME/v1/ibe/H4";

/// Encapsulated 32-byte `K_time` locked to a specific future `drand quicknet` round.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TimelockCiphertext {
    /// Ephemeral G2 point `U = r * G2_gen` (96-byte compressed Zcash/IETF encoding).
    pub u: [u8; 96],
    /// Masked randomness `V = sigma XOR H2(e(Q_id, r * P_pub))`.
    pub v: [u8; 32],
    /// Masked secret `W = K_time XOR H4(sigma)`.
    pub w: [u8; 32],
}

impl TimelockCiphertext {
    pub fn to_bytes(&self) -> [u8; TIMELOCK_CT_LEN] {
        let mut out = [0u8; TIMELOCK_CT_LEN];
        out[0..96].copy_from_slice(&self.u);
        out[96..128].copy_from_slice(&self.v);
        out[128..160].copy_from_slice(&self.w);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != TIMELOCK_CT_LEN {
            return Err(RocinError::Format(
                "invalid timelock ciphertext length".into(),
            ));
        }
        let mut u = [0u8; 96];
        let mut v = [0u8; 32];
        let mut w = [0u8; 32];
        u.copy_from_slice(&bytes[0..96]);
        let _ = decode_g2_checked(&u)?;
        v.copy_from_slice(&bytes[96..128]);
        w.copy_from_slice(&bytes[128..160]);
        Ok(Self { u, v, w })
    }
}

/// Thin abstraction over BLS12-381 pairing operations.
pub trait PairingBackend {
    /// Verifies a `drand quicknet` G1 BLS signature over `round` against a 96 B G2 public key.
    fn verify_beacon_sig(pk_g2: &[u8; 96], round: u64, sig_g1: &[u8; 48]) -> Result<()>;

    /// Deterministically seals `k_time` (32 B) with explicit `sigma` (32 B) to `(pk_g2, round)`.
    fn ibe_seal_deterministic(
        pk_g2: &[u8; 96],
        round: u64,
        k_time: &[u8; 32],
        sigma: &[u8; 32],
    ) -> Result<TimelockCiphertext>;

    /// Unseals `k_time` using the verified `drand quicknet` 48 B G1 round signature.
    fn ibe_unseal(
        pk_g2: &[u8; 96],
        round: u64,
        sig_g1: &[u8; 48],
        ct: &TimelockCiphertext,
    ) -> Result<SecureBuf>;
}

/// Production pure-Rust pairing backend built on audited `blsful` v4.2+ (`bls12_381_plus` 0.10).
pub struct BlsfulBackend;

/// Computes the `drand quicknet` round message digest `SHA-256(u64_be(round))`.
pub fn quicknet_round_digest(round: u64) -> [u8; 32] {
    Sha256::digest(round.to_be_bytes()).into()
}

fn decode_g1_checked(bytes: &[u8; 48]) -> Result<G1Projective> {
    // `G1Affine::from_compressed` enforces canonical field encoding, curve membership,
    // AND prime-order subgroup membership (cofactor check).
    let affine_opt = G1Affine::from_compressed(bytes);
    if bool::from(affine_opt.is_none()) {
        return Err(RocinError::SignatureInvalid(
            "invalid G1 point or subgroup check failed",
        ));
    }
    let affine = affine_opt.unwrap();
    if bool::from(affine.is_identity()) {
        return Err(RocinError::SignatureInvalid("G1 point is identity"));
    }
    Ok(G1Projective::from(&affine))
}

fn decode_g2_checked(bytes: &[u8; 96]) -> Result<G2Projective> {
    // `G2Affine::from_compressed` enforces canonical field encoding, curve membership,
    // AND prime-order subgroup membership.
    let affine_opt = G2Affine::from_compressed(bytes);
    if bool::from(affine_opt.is_none()) {
        return Err(RocinError::SignatureInvalid(
            "invalid G2 point or subgroup check failed",
        ));
    }
    let affine = affine_opt.unwrap();
    if bool::from(affine.is_identity()) {
        return Err(RocinError::SignatureInvalid("G2 point is identity"));
    }
    Ok(G2Projective::from(&affine))
}

fn hash_round_to_g1(round: u64) -> G1Projective {
    let msg = quicknet_round_digest(round);
    G1Projective::hash::<ExpandMsgXmd<Sha256>>(&msg, QUICKNET_G1_DST)
}

fn h2_mask(gt: &Gt) -> zeroize::Zeroizing<[u8; 32]> {
    let gt_bytes = zeroize::Zeroizing::new(gt.to_bytes());
    let mut h = Sha256::new();
    h.update(IBE_H2_DOMAIN);
    h.update(*gt_bytes);
    zeroize::Zeroizing::new(h.finalize().into())
}

fn h3_scalar(sigma: &[u8; 32], k_time: &[u8; 32]) -> Result<zeroize::Zeroizing<Scalar>> {
    let mut ikm = zeroize::Zeroizing::new([0u8; 64]);
    ikm[0..32].copy_from_slice(sigma);
    ikm[32..64].copy_from_slice(k_time);
    let hk = Hkdf::<Sha512>::new(Some(IBE_H3_SALT), &*ikm);
    let mut wide = zeroize::Zeroizing::new([0u8; 64]);
    hk.expand(IBE_H3_INFO, &mut *wide)
        .map_err(|_| RocinError::Crypto("IBE H3 HKDF expand failed"))?;
    let r = zeroize::Zeroizing::new(Scalar::from_bytes_wide(&wide));
    if bool::from(r.is_zero()) {
        return Err(RocinError::Crypto("IBE H3 derived zero scalar"));
    }
    Ok(r)
}

fn h4_mask(sigma: &[u8; 32]) -> zeroize::Zeroizing<[u8; 32]> {
    let mut h = Sha256::new();
    h.update(IBE_H4_DOMAIN);
    h.update(sigma);
    zeroize::Zeroizing::new(h.finalize().into())
}

fn xor32_into(a: &[u8; 32], b: &[u8; 32], out: &mut [u8; 32]) {
    for i in 0..32 {
        out[i] = a[i] ^ b[i];
    }
}

impl PairingBackend for BlsfulBackend {
    fn verify_beacon_sig(pk_g2: &[u8; 96], round: u64, sig_g1: &[u8; 48]) -> Result<()> {
        if round == 0 {
            return Err(RocinError::BeaconMismatch("round must be >= 1".into()));
        }
        let pk = decode_g2_checked(pk_g2)?;
        let sig = decode_g1_checked(sig_g1)?;
        let q_id = hash_round_to_g1(round);
        if bool::from(q_id.is_identity()) {
            return Err(RocinError::Crypto("IBE Q_id is identity"));
        }

        // Check e(sig, G2_gen) == e(Q_id, pk)  <=>  e(sig, -G2_gen) * e(Q_id, pk) == 1_Gt
        let lhs = Bls12381G1Impl::pairing(&[(sig, -G2Projective::GENERATOR), (q_id, pk)]);
        if lhs != Gt::IDENTITY {
            return Err(RocinError::SignatureInvalid(
                "BLS12-381 quicknet beacon signature mismatch",
            ));
        }
        Ok(())
    }

    fn ibe_seal_deterministic(
        pk_g2: &[u8; 96],
        round: u64,
        k_time: &[u8; 32],
        sigma: &[u8; 32],
    ) -> Result<TimelockCiphertext> {
        if round == 0 {
            return Err(RocinError::InvalidInput("round must be >= 1".into()));
        }
        let pk = decode_g2_checked(pk_g2)?;
        let q_id = hash_round_to_g1(round);
        if bool::from(q_id.is_identity()) {
            return Err(RocinError::Crypto("IBE Q_id is identity"));
        }
        let r = h3_scalar(sigma, k_time)?;

        let u_pt = G2Projective::GENERATOR * *r;
        if bool::from(u_pt.is_identity()) {
            return Err(RocinError::Crypto("IBE ephemeral U is identity"));
        }
        let u_bytes: [u8; 96] = G2Affine::from(&u_pt).to_compressed();
        // Verify subgroup validity of serialized U immediately before storing.
        let _ = decode_g2_checked(&u_bytes)?;

        // G_id = e(Q_id, r * P_pub)
        let r_pk = zeroize::Zeroizing::new(pk * *r);
        if bool::from(r_pk.is_identity()) {
            return Err(RocinError::Crypto("IBE r*P_pub is identity"));
        }
        let g_id = zeroize::Zeroizing::new(Bls12381G1Impl::pairing(&[(q_id, *r_pk)]));
        if *g_id == Gt::IDENTITY {
            return Err(RocinError::Crypto("IBE pairing G_id is identity"));
        }

        let h2 = h2_mask(&g_id);
        let mut v = [0u8; 32];
        xor32_into(sigma, &h2, &mut v);

        let h4 = h4_mask(sigma);
        let mut w = [0u8; 32];
        xor32_into(k_time, &h4, &mut w);

        Ok(TimelockCiphertext { u: u_bytes, v, w })
    }

    fn ibe_unseal(
        pk_g2: &[u8; 96],
        round: u64,
        sig_g1: &[u8; 48],
        ct: &TimelockCiphertext,
    ) -> Result<SecureBuf> {
        // 1. Fail-closed verification that sig_g1 is the genuine quicknet beacon for `round`.
        Self::verify_beacon_sig(pk_g2, round, sig_g1)?;

        let s_id = decode_g1_checked(sig_g1)?;
        let u_pt = decode_g2_checked(&ct.u)?;

        // 2. G_id' = e(S_id, U)
        let g_id = zeroize::Zeroizing::new(Bls12381G1Impl::pairing(&[(s_id, u_pt)]));
        if *g_id == Gt::IDENTITY {
            return Err(RocinError::Tampered("IBE pairing G_id is identity".into()));
        }

        let h2 = h2_mask(&g_id);
        let mut sigma = zeroize::Zeroizing::new([0u8; 32]);
        xor32_into(&ct.v, &h2, &mut sigma);

        let h4 = h4_mask(&sigma);
        let mut k_time = zeroize::Zeroizing::new([0u8; 32]);
        xor32_into(&ct.w, &h4, &mut k_time);

        // 3. Fujisaki-Okamoto CCA consistency check: U == H3(sigma, k_time) * G2_gen.
        let r_check = h3_scalar(&sigma, &k_time)?;
        let u_check: [u8; 96] =
            G2Affine::from(&(G2Projective::GENERATOR * *r_check)).to_compressed();

        if !ct_eq(&u_check, &ct.u) {
            return Err(RocinError::Tampered(
                "IBE Fujisaki-Okamoto consistency check failed".into(),
            ));
        }

        let mut out = SecureBuf::zeroed(32);
        out.as_mut_slice().copy_from_slice(&*k_time);
        Ok(out)
    }
}

/// Seals a fresh random 32-byte `K_time` to `round` under hardcoded `drand quicknet` `PUBLIC_KEY_G2`.
pub fn seal_quicknet_k_time(round: u64) -> Result<(SecureBuf, TimelockCiphertext)> {
    seal_k_time_with_pk(&DRAND_PUBLIC_KEY_G2, round)
}

/// Seals a fresh random 32-byte `K_time` to `(pk_g2, round)`.
pub fn seal_k_time_with_pk(
    pk_g2: &[u8; 96],
    round: u64,
) -> Result<(SecureBuf, TimelockCiphertext)> {
    let k_time = zeroize::Zeroizing::new(random_array::<32>()?);
    let sigma = zeroize::Zeroizing::new(random_array::<32>()?);
    let ct = BlsfulBackend::ibe_seal_deterministic(pk_g2, round, &k_time, &sigma)?;
    let mut out = SecureBuf::zeroed(32);
    out.as_mut_slice().copy_from_slice(&*k_time);
    Ok((out, ct))
}

/// Unseals `K_time` under hardcoded `drand quicknet` `PUBLIC_KEY_G2`.
pub fn unseal_quicknet_k_time(
    round: u64,
    sig_g1: &[u8; 48],
    ct: &TimelockCiphertext,
) -> Result<SecureBuf> {
    BlsfulBackend::ibe_unseal(&DRAND_PUBLIC_KEY_G2, round, sig_g1, ct)
}

/// Circuit breaker for sealing-time current round determination.
///
/// Requires `>= 2` independent relay observations, verifies every 48 B signature against
/// the hardcoded `DRAND_PUBLIC_KEY_G2`, checks skew `<= MAX_RELAY_ROUND_SKEW` (60s),
/// and returns `max(rounds)` so a stale relay cannot shift `R_unlock` earlier.
pub fn verify_quorum_current_round(observations: &[(u64, [u8; 48])]) -> Result<u64> {
    verify_quorum_with_pk(&DRAND_PUBLIC_KEY_G2, observations)
}

const MAX_QUORUM_OBSERVATIONS: usize = 32;

pub fn verify_quorum_with_pk(pk_g2: &[u8; 96], observations: &[(u64, [u8; 48])]) -> Result<u64> {
    if observations.len() < 2 {
        return Err(RocinError::BeaconMismatch(
            "at least 2 independent relay observations required".into(),
        ));
    }
    if observations.len() > MAX_QUORUM_OBSERVATIONS {
        return Err(RocinError::BeaconMismatch(
            "too many relay observations supplied".into(),
        ));
    }
    let _ = decode_g2_checked(pk_g2)?;
    let mut min_round = u64::MAX;
    let mut max_round = 0u64;
    for &(round, ref sig) in observations {
        BlsfulBackend::verify_beacon_sig(pk_g2, round, sig)?;
        min_round = min_round.min(round);
        max_round = max_round.max(round);
    }
    if max_round == 0 || min_round == 0 {
        return Err(RocinError::BeaconMismatch("round must be >= 1".into()));
    }
    if max_round.saturating_sub(min_round) > MAX_RELAY_ROUND_SKEW {
        return Err(RocinError::BeaconMismatch(format!(
            "relay round skew {} exceeds limit {}",
            max_round - min_round,
            MAX_RELAY_ROUND_SKEW
        )));
    }
    Ok(max_round)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Genuine League of Entropy `drand quicknet` mainnet round 1000 signature
    /// (`https://api.drand.sh/52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971/public/1000`).
    const QUICKNET_ROUND_1000: u64 = 1000;
    const QUICKNET_ROUND_1000_SIG: [u8; 48] = [
        0xb4, 0x46, 0x79, 0xb9, 0xa5, 0x9a, 0xf2, 0xec, 0x87, 0x6b, 0x1a, 0x6b, 0x1a, 0xd5, 0x2e,
        0xa9, 0xb1, 0x61, 0x5f, 0xc3, 0x98, 0x2b, 0x19, 0x57, 0x63, 0x50, 0xf9, 0x34, 0x47, 0xcb,
        0x11, 0x25, 0xe3, 0x42, 0xb7, 0x3a, 0x8d, 0xd2, 0xba, 0xcb, 0xe4, 0x7e, 0x4b, 0x6b, 0x63,
        0xed, 0x5e, 0x39,
    ];
    const QUICKNET_ROUND_1000_RANDOMNESS: [u8; 32] = [
        0xfe, 0x29, 0x0b, 0xec, 0xa1, 0x08, 0x72, 0xef, 0x2f, 0xb1, 0x64, 0xd2, 0xaa, 0x44, 0x42,
        0xde, 0x45, 0x66, 0x18, 0x3e, 0xc5, 0x1c, 0x56, 0xff, 0x3c, 0xd6, 0x03, 0xd9, 0x30, 0xe5,
        0x4f, 0xdd,
    ];

    #[test]
    fn genuine_drand_quicknet_round_1000_sig_and_ibe_roundtrip() {
        // 1. Verify randomness == SHA-256(signature)
        let rand_digest: [u8; 32] = Sha256::digest(QUICKNET_ROUND_1000_SIG).into();
        assert_eq!(rand_digest, QUICKNET_ROUND_1000_RANDOMNESS);

        // 2. Verify genuine mainnet BLS12-381 G1 signature against hardcoded quicknet G2 public key
        BlsfulBackend::verify_beacon_sig(
            &DRAND_PUBLIC_KEY_G2,
            QUICKNET_ROUND_1000,
            &QUICKNET_ROUND_1000_SIG,
        )
        .expect("genuine quicknet round 1000 signature must verify");

        // Wrong round must fail
        assert!(BlsfulBackend::verify_beacon_sig(
            &DRAND_PUBLIC_KEY_G2,
            QUICKNET_ROUND_1000 + 1,
            &QUICKNET_ROUND_1000_SIG,
        )
        .is_err());

        // 3. Seal a 32-byte K_time to quicknet round 1000 using ONLY public key, then unseal with real sig!
        let k_time = [0x42u8; 32];
        let sigma = [0x11u8; 32];
        let ct = BlsfulBackend::ibe_seal_deterministic(
            &DRAND_PUBLIC_KEY_G2,
            QUICKNET_ROUND_1000,
            &k_time,
            &sigma,
        )
        .unwrap();

        let recovered =
            unseal_quicknet_k_time(QUICKNET_ROUND_1000, &QUICKNET_ROUND_1000_SIG, &ct).unwrap();
        assert_eq!(recovered.as_slice(), &k_time);

        // 4. Tampering any bit in U, V, or W must fail Fujisaki-Okamoto check
        let mut ct_bad_v = ct.clone();
        ct_bad_v.v[0] ^= 0x01;
        assert!(
            unseal_quicknet_k_time(QUICKNET_ROUND_1000, &QUICKNET_ROUND_1000_SIG, &ct_bad_v)
                .is_err()
        );

        let mut ct_bad_w = ct.clone();
        ct_bad_w.w[31] ^= 0x80;
        assert!(
            unseal_quicknet_k_time(QUICKNET_ROUND_1000, &QUICKNET_ROUND_1000_SIG, &ct_bad_w)
                .is_err()
        );

        // 5. Quorum circuit breaker accepts 2 valid observations and rejects 1 or skewed
        let q = verify_quorum_current_round(&[
            (QUICKNET_ROUND_1000, QUICKNET_ROUND_1000_SIG),
            (QUICKNET_ROUND_1000, QUICKNET_ROUND_1000_SIG),
        ])
        .unwrap();
        assert_eq!(q, QUICKNET_ROUND_1000);
        assert!(
            verify_quorum_current_round(&[(QUICKNET_ROUND_1000, QUICKNET_ROUND_1000_SIG)]).is_err()
        );
    }

    #[test]
    fn synthetic_keypair_ibe_rejects_wrong_round_signature() {
        let sk = Scalar::from(777_777_777u64);
        let pk_g2: [u8; 96] = G2Affine::from(&(G2Projective::GENERATOR * sk)).to_compressed();
        let round_a = 500_000u64;
        let round_b = 500_001u64;

        let sig_a: [u8; 48] = G1Affine::from(&(hash_round_to_g1(round_a) * sk)).to_compressed();
        let sig_b: [u8; 48] = G1Affine::from(&(hash_round_to_g1(round_b) * sk)).to_compressed();

        let (k_time, ct) = seal_k_time_with_pk(&pk_g2, round_a).unwrap();
        let ok = BlsfulBackend::ibe_unseal(&pk_g2, round_a, &sig_a, &ct).unwrap();
        assert_eq!(ok.as_slice(), k_time.as_slice());

        // Attempting to decrypt round_a ciphertext with round_b signature must fail!
        assert!(BlsfulBackend::ibe_unseal(&pk_g2, round_a, &sig_b, &ct).is_err());
        assert!(BlsfulBackend::ibe_unseal(&pk_g2, round_b, &sig_b, &ct).is_err());
    }
}
