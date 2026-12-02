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
    let ab = a.trim().to_ascii_lowercase();
    let bb = b.trim().to_ascii_lowercase();
    if ab.len() != 64 || bb.len() != 64 {
        return false;
    }
    let a_hex = ab
        .bytes()
        .fold(1u8, |acc, c| acc & u8::from(c.is_ascii_hexdigit()));
    let b_hex = bb
        .bytes()
        .fold(1u8, |acc, c| acc & u8::from(c.is_ascii_hexdigit()));
    let valid_hex = (a_hex & b_hex).ct_eq(&1u8);
    bool::from(ab.as_bytes().ct_eq(bb.as_bytes()) & valid_hex)
}

/// Holds transient secret material (e.g., BYOK API key or query buffer) with automatic drop wipe.
pub struct EphemeralSecret(Zeroizing<Vec<u8>>);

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
