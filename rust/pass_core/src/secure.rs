//! Secret-holding memory (delegated to `daytool_crypto_common::secure`).

pub use daytool_crypto_common::secure::{ct_eq, SecureBuf};

use crate::error::Result;

/// Fill `dest` from the OS CSPRNG.
pub fn fill_random(dest: &mut [u8]) -> Result<()> {
    Ok(daytool_crypto_common::secure::fill_random(dest)?)
}

pub fn random_array<const N: usize>() -> Result<[u8; N]> {
    Ok(daytool_crypto_common::secure::random_array()?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secure_buf_roundtrip_and_redacted_debug() {
        let buf = SecureBuf::from_slice(b"top-secret-key-material");
        assert_eq!(buf.as_slice(), b"top-secret-key-material");
        let dbg = format!("{buf:?}");
        assert!(!dbg.contains("secret-key"));
        assert!(dbg.contains("redacted"));
    }

    #[test]
    fn random_buffers_differ() {
        let a = SecureBuf::random(32).unwrap();
        let b = SecureBuf::random(32).unwrap();
        assert_ne!(a.as_slice(), b.as_slice());
    }

    #[test]
    fn ct_eq_works() {
        assert!(ct_eq(b"abc", b"abc"));
        assert!(!ct_eq(b"abc", b"abd"));
        assert!(!ct_eq(b"abc", b"abcd"));
    }
}
