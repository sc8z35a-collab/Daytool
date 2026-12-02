//! Explicit memory zeroization utilities and constant-time digest checks.

use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

/// Zeroes a mutable UTF-8 string buffer in place before clearing its length.
pub fn wipe_string(s: &mut String) {
    s.zeroize();
}

/// Zeroes a mutable byte vector in place.
pub fn wipe_bytes(buf: &mut Vec<u8>) {
    buf.zeroize();
}

/// Computes lowercase hex SHA-256 of arbitrary bytes.
pub fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Constant-time comparison of two lowercase/uppercase hex SHA-256 digests (TOCTOU check).
pub fn constant_time_sha256_eq(a: &str, b: &str) -> bool {
    let at = a.trim().as_bytes();
    let bt = b.trim().as_bytes();
    if at.len() != 64 || bt.len() != 64 {
        return false;
    }
    let mut ab = Zeroizing::new([0u8; 64]);
    let mut bb = Zeroizing::new([0u8; 64]);
    let mut a_hex = 1u8;
    let mut b_hex = 1u8;
    for i in 0..64 {
        let ca = at[i].to_ascii_lowercase();
        let cb = bt[i].to_ascii_lowercase();
        a_hex &= u8::from(ca.is_ascii_hexdigit());
        b_hex &= u8::from(cb.is_ascii_hexdigit());
        ab[i] = ca;
        bb[i] = cb;
    }
    let valid_hex = (a_hex & b_hex).ct_eq(&1u8);
    bool::from(ab.as_slice().ct_eq(bb.as_slice()) & valid_hex)
}

/// Holds transient secret material (e.g., BYOK API key or query buffer) with automatic drop wipe.
pub struct EphemeralSecret(Zeroizing<Vec<u8>>);

impl std::fmt::Debug for EphemeralSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EphemeralSecret")
            .field("len", &self.0.len())
            .field("bytes", &"<redacted>")
            .finish()
    }
}

impl EphemeralSecret {
    pub fn from_bytes(bytes: Vec<u8>) -> Self {
        Self(Zeroizing::new(bytes))
    }

    pub fn as_slice(&self) -> &[u8] {
        self.0.as_slice()
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}
