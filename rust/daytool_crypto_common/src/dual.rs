//! Heterogeneous double AEAD: inner NIST AES-256-GCM, outer RFC 8439 ChaCha20-Poly1305.
//!
//! Every [`DualKey`] is single-purpose: it comes from HKDF-SHA-512 with a fresh salt per
//! chunk / slot, and its 96-bit nonces are `prefix[4] || u64_be(counter)` (deterministic,
//! so they can never collide under one key).

use aes_gcm::aead::AeadInOut;
use aes_gcm::{Aes256Gcm, KeyInit as _};
use chacha20poly1305::ChaCha20Poly1305;
use hkdf::Hkdf;
use sha2::Sha512;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::{CommonError, Result};
use crate::secure::SecureBuf;

pub const TAG_LEN: usize = 16;
/// Bytes added by [`DualKey::seal_in_place`].
pub const DUAL_OVERHEAD: usize = 2 * TAG_LEN;
/// NIST SP 800-38D AES-GCM single-message plaintext limit (2^36 - 32 bytes).
const MAX_AES_GCM_PLAINTEXT_LEN: u64 = (1u64 << 36) - 32;

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct DualKey {
    k_aes: [u8; 32],
    k_chacha: [u8; 32],
    prefix: [u8; 8],
}

impl DualKey {
    /// HKDF-SHA-512(ikm, salt, info) → 72 bytes = K_aes || K_chacha || nonce prefixes.
    pub fn derive(ikm: &[u8], salt: &[u8], info: &[u8]) -> DualKey {
        let hk = Hkdf::<Sha512>::new(Some(salt), ikm);
        let mut okm = Zeroizing::new([0u8; 72]);
        hk.expand(info, &mut *okm).expect("72 <= 255*64");
        let mut k = DualKey {
            k_aes: [0; 32],
            k_chacha: [0; 32],
            prefix: [0; 8],
        };
        k.k_aes.copy_from_slice(&okm[..32]);
        k.k_chacha.copy_from_slice(&okm[32..64]);
        k.prefix.copy_from_slice(&okm[64..72]);
        k
    }

    pub fn nonces(&self, counter: u64) -> ([u8; 12], [u8; 12]) {
        let mut n_aes = [0u8; 12];
        let mut n_chacha = [0u8; 12];
        n_aes[..4].copy_from_slice(&self.prefix[..4]);
        n_aes[4..].copy_from_slice(&counter.to_be_bytes());
        n_chacha[..4].copy_from_slice(&self.prefix[4..]);
        n_chacha[4..].copy_from_slice(&counter.to_be_bytes());
        (n_aes, n_chacha)
    }

    fn nonces_zeroizing(&self, counter: u64) -> (Zeroizing<[u8; 12]>, Zeroizing<[u8; 12]>) {
        let mut n_aes = Zeroizing::new([0u8; 12]);
        let mut n_chacha = Zeroizing::new([0u8; 12]);
        let ctr = counter.to_be_bytes();
        n_aes[..4].copy_from_slice(&self.prefix[..4]);
        n_aes[4..].copy_from_slice(&ctr);
        n_chacha[..4].copy_from_slice(&self.prefix[4..]);
        n_chacha[4..].copy_from_slice(&ctr);
        (n_aes, n_chacha)
    }

    /// Encrypts `buf` in place and appends both tags (`buf.len()` grows by 32).
    /// Both layers authenticate the same `aad`.
    pub fn seal_in_place(&self, counter: u64, aad: &[u8], buf: &mut Vec<u8>) -> Result<()> {
        let Some(needed_cap) = buf.len().checked_add(DUAL_OVERHEAD) else {
            buf.zeroize();
            return Err(CommonError::Crypto("plaintext length overflow"));
        };
        if (buf.len() as u64) > MAX_AES_GCM_PLAINTEXT_LEN {
            buf.zeroize();
            return Err(CommonError::Crypto("plaintext exceeds AES-GCM limit"));
        }
        // Ensure capacity for both tags without reallocating a plaintext buffer in place
        // (Vec::reserve can move plaintext to a new heap block leaving the old copy unwiped).
        if buf.capacity() < needed_cap {
            let mut next = Vec::new();
            if next.try_reserve_exact(needed_cap).is_err() {
                buf.zeroize();
                return Err(CommonError::Crypto("aead buffer allocation failed"));
            }
            next.extend_from_slice(buf);
            buf.zeroize();
            *buf = next;
        }
        let (n_aes, n_chacha) = self.nonces_zeroizing(counter);
        let aes = match Aes256Gcm::new_from_slice(&self.k_aes) {
            Ok(a) => a,
            Err(_) => {
                buf.zeroize();
                return Err(CommonError::Crypto("aes key"));
            }
        };
        let mut tag1 =
            match aes.encrypt_inout_detached((&*n_aes).into(), aad, buf.as_mut_slice().into()) {
                Ok(t) => t,
                Err(_) => {
                    buf.zeroize();
                    return Err(CommonError::Crypto("aes-gcm seal"));
                }
            };
        buf.extend_from_slice(&tag1);
        tag1.as_mut_slice().zeroize();
        let chacha = match ChaCha20Poly1305::new_from_slice(&self.k_chacha) {
            Ok(c) => c,
            Err(_) => {
                buf.zeroize();
                return Err(CommonError::Crypto("chacha key"));
            }
        };
        let mut tag2 = match chacha.encrypt_inout_detached(
            (&*n_chacha).into(),
            aad,
            buf.as_mut_slice().into(),
        ) {
            Ok(t) => t,
            Err(_) => {
                buf.zeroize();
                return Err(CommonError::Crypto("chacha seal"));
            }
        };
        buf.extend_from_slice(&tag2);
        tag2.as_mut_slice().zeroize();
        Ok(())
    }

    fn open_in_place_slice(&self, counter: u64, aad: &[u8], buf: &mut [u8]) -> Result<usize> {
        if buf.len() < DUAL_OVERHEAD {
            buf.zeroize();
            return Err(CommonError::Tampered("ciphertext shorter than tags".into()));
        }
        let plain_len = buf.len() - DUAL_OVERHEAD;
        if (plain_len as u64) > MAX_AES_GCM_PLAINTEXT_LEN {
            buf.zeroize();
            return Err(CommonError::Tampered(
                "ciphertext exceeds AES-GCM limit".into(),
            ));
        }
        let (n_aes, n_chacha) = self.nonces_zeroizing(counter);
        let chacha = match ChaCha20Poly1305::new_from_slice(&self.k_chacha) {
            Ok(c) => c,
            Err(_) => {
                buf.zeroize();
                return Err(CommonError::Crypto("chacha key"));
            }
        };
        let outer_len = buf.len() - TAG_LEN;
        let mut tag2 = Zeroizing::new([0u8; TAG_LEN]);
        tag2.copy_from_slice(&buf[outer_len..]);
        if chacha
            .decrypt_inout_detached(
                (&*n_chacha).into(),
                aad,
                (&mut buf[..outer_len]).into(),
                (&*tag2).into(),
            )
            .is_err()
        {
            buf.zeroize();
            return Err(CommonError::Tampered(
                "outer ChaCha20-Poly1305 tag mismatch".into(),
            ));
        }
        buf[outer_len..].zeroize();
        let aes = match Aes256Gcm::new_from_slice(&self.k_aes) {
            Ok(a) => a,
            Err(_) => {
                buf.zeroize();
                return Err(CommonError::Crypto("aes key"));
            }
        };
        let mut tag1 = Zeroizing::new([0u8; TAG_LEN]);
        tag1.copy_from_slice(&buf[plain_len..outer_len]);
        let res = aes.decrypt_inout_detached(
            (&*n_aes).into(),
            aad,
            (&mut buf[..plain_len]).into(),
            (&*tag1).into(),
        );
        if res.is_err() {
            // The buffer now holds AES-CTR garbage; never hand it out.
            buf.zeroize();
            return Err(CommonError::Tampered(
                "inner AES-256-GCM tag mismatch".into(),
            ));
        }
        buf[plain_len..outer_len].zeroize();
        Ok(plain_len)
    }

    /// Reverses [`seal_in_place`]; on success `buf` holds the plaintext.
    /// Any modification of ciphertext, tags or AAD returns [`CommonError::Tampered`].
    pub fn open_in_place(&self, counter: u64, aad: &[u8], buf: &mut Vec<u8>) -> Result<()> {
        let plain_len = self.open_in_place_slice(counter, aad, buf.as_mut_slice())?;
        buf.truncate(plain_len);
        Ok(())
    }
}

/// One-shot helpers for small secrets (key slots): returns ciphertext || tags.
pub fn seal_small(key: &DualKey, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
    if (plaintext.len() as u64) > MAX_AES_GCM_PLAINTEXT_LEN {
        return Err(CommonError::Crypto("plaintext exceeds AES-GCM limit"));
    }
    let cap = plaintext
        .len()
        .checked_add(DUAL_OVERHEAD)
        .ok_or(CommonError::Crypto("plaintext length overflow"))?;
    let mut buf = Vec::new();
    buf.try_reserve_exact(cap)
        .map_err(|_| CommonError::Crypto("aead buffer allocation failed"))?;
    buf.extend_from_slice(plaintext);
    if let Err(e) = key.seal_in_place(0, aad, &mut buf) {
        buf.zeroize();
        return Err(e);
    }
    Ok(buf)
}

pub fn open_small(key: &DualKey, aad: &[u8], sealed: &[u8]) -> Result<SecureBuf> {
    if sealed.len() < DUAL_OVERHEAD {
        return Err(CommonError::Tampered("ciphertext shorter than tags".into()));
    }
    let plain_len = sealed.len() - DUAL_OVERHEAD;
    if (plain_len as u64) > MAX_AES_GCM_PLAINTEXT_LEN {
        return Err(CommonError::Tampered(
            "ciphertext exceeds AES-GCM limit".into(),
        ));
    }
    let mut work = SecureBuf::try_zeroed(sealed.len())?;
    work.as_mut_slice().copy_from_slice(sealed);
    key.open_in_place_slice(0, aad, work.as_mut_slice())?;
    let mut out = SecureBuf::try_zeroed(plain_len)?;
    out.as_mut_slice()
        .copy_from_slice(&work.as_slice()[..plain_len]);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn aes256_gcm_kat() {
        let aes = Aes256Gcm::new_from_slice(&[0u8; 32]).unwrap();
        let nonce = [0u8; 12];
        let mut empty: [u8; 0] = [];
        let tag = aes
            .encrypt_inout_detached(&nonce.into(), b"", empty.as_mut_slice().into())
            .unwrap();
        assert_eq!(hex(&tag), "530f8afbc74536b9a963b4f1c4cb738b");
        let mut block = [0u8; 16];
        let tag = aes
            .encrypt_inout_detached(&nonce.into(), b"", block.as_mut_slice().into())
            .unwrap();
        assert_eq!(hex(&block), "cea7403d4d606b6e074ec5d3baf39d18");
        assert_eq!(hex(&tag), "d0d1c8a799996bf0265b98b5d48ab919");
    }

    #[test]
    fn rfc8439_chacha20_poly1305_kat() {
        let key = unhex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
        let nonce = unhex("070000004041424344454647");
        let aad = unhex("50515253c0c1c2c3c4c5c6c7");
        let mut msg = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.".to_vec();
        let c = ChaCha20Poly1305::new_from_slice(&key).unwrap();
        let mut n = [0u8; 12];
        n.copy_from_slice(&nonce);
        let tag = c
            .encrypt_inout_detached(&n.into(), &aad, msg.as_mut_slice().into())
            .unwrap();
        assert_eq!(
            hex(&msg),
            "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b3692ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc3ff4def08e4b7a9de576d26586cec64b6116"
        );
        assert_eq!(hex(&tag), "1ae10b594f09e26a7e902ecbd0600691");
    }

    #[test]
    fn dual_roundtrip_and_tamper_detection() {
        let k = DualKey::derive(b"ikm", b"salt", b"info");
        let mut buf = b"hello dual aead".to_vec();
        k.seal_in_place(5, b"aad", &mut buf).unwrap();
        assert_eq!(buf.len(), 15 + DUAL_OVERHEAD);
        let sealed = buf.clone();
        k.open_in_place(5, b"aad", &mut buf).unwrap();
        assert_eq!(buf, b"hello dual aead");

        let mut b1 = sealed.clone();
        assert!(k.open_in_place(6, b"aad", &mut b1).is_err());
        let mut b2 = sealed.clone();
        assert!(k.open_in_place(5, b"aaD", &mut b2).is_err());
        for i in [0usize, 7, 15, 20, 31, 40, 46] {
            let mut b = sealed.clone();
            b[i] ^= 0x80;
            assert!(k.open_in_place(5, b"aad", &mut b).is_err(), "byte {i}");
        }
    }

    #[test]
    fn dual_tight_capacity_reallocation_and_short_open_small() {
        let k = DualKey::derive(b"ikm-tight", b"salt-tight", b"info-tight");
        // Exact-capacity Vec forces zeroizing pre-reallocation path in seal_in_place
        let mut tight = Vec::with_capacity(11);
        tight.extend_from_slice(b"secret-data");
        assert_eq!(tight.capacity(), 11);
        k.seal_in_place(42, b"aad", &mut tight).unwrap();
        assert_eq!(tight.len(), 11 + DUAL_OVERHEAD);
        let mut reopened = tight.clone();
        k.open_in_place(42, b"aad", &mut reopened).unwrap();
        assert_eq!(reopened, b"secret-data");

        // Short inputs rejected before allocation in open_small and zeroized in open_in_place
        assert!(open_small(&k, b"aad", &[0xAA; DUAL_OVERHEAD - 1]).is_err());
        let mut short_buf = vec![0xBB; DUAL_OVERHEAD - 1];
        assert!(k.open_in_place(0, b"aad", &mut short_buf).is_err());
        assert!(short_buf.iter().all(|&b| b == 0));

        // seal_small + open_small roundtrip
        let sealed = seal_small(&k, b"slot", b"master-key-32bytes").unwrap();
        let opened = open_small(&k, b"slot", &sealed).unwrap();
        assert_eq!(opened.as_slice(), b"master-key-32bytes");
    }
}
