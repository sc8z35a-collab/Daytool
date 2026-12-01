//! Heterogeneous double AEAD: inner NIST AES-256-GCM, outer RFC 8439 ChaCha20-Poly1305.
//! Delegated to `daytool_crypto_common::dual`.

pub use daytool_crypto_common::dual::{DualKey, DUAL_OVERHEAD, TAG_LEN};

use crate::error::Result;
use crate::secure::SecureBuf;

/// One-shot helpers for small secrets (key slots): returns ciphertext || tags.
pub fn seal_small(key: &DualKey, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
    Ok(daytool_crypto_common::dual::seal_small(
        key, aad, plaintext,
    )?)
}

pub fn open_small(key: &DualKey, aad: &[u8], sealed: &[u8]) -> Result<SecureBuf> {
    Ok(daytool_crypto_common::dual::open_small(key, aad, sealed)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util::{hex, unhex};
    use aes_gcm::aead::AeadInOut;
    use aes_gcm::{Aes256Gcm, KeyInit as _};
    use chacha20poly1305::ChaCha20Poly1305;

    /// NIST GCM specification test cases 13 and 14 (AES-256, zero key and IV).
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

    /// RFC 8439 §2.8.2 AEAD_CHACHA20_POLY1305 test vector.
    #[test]
    fn rfc8439_chacha20_poly1305_kat() {
        let key =
            unhex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f").unwrap();
        let nonce = unhex("070000004041424344454647").unwrap();
        let aad = unhex("50515253c0c1c2c3c4c5c6c7").unwrap();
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
    fn nonces_are_distinct_per_layer_and_counter() {
        let k = DualKey::derive(b"ikm", b"salt", b"info");
        let (a0, c0) = k.nonces(0);
        let (a1, c1) = k.nonces(1);
        assert_ne!(a0, a1);
        assert_ne!(c0, c1);
        assert_eq!(&a1[4..], &1u64.to_be_bytes());
    }
}
