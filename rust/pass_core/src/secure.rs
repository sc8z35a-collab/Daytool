//! Secret-holding memory.
//!
//! [`SecureBuf`] is a fixed-size heap buffer that is `mlock`ed (best effort: the
//! process `RLIMIT_MEMLOCK` decides how much can be locked, PQ4) so that keys are not
//! written to swap / zram, and that is overwritten with zeros before it is freed.

use zeroize::Zeroize;

use crate::error::{PassError, Result};

pub struct SecureBuf {
    data: Box<[u8]>,
    locked: bool,
}

impl SecureBuf {
    /// A zero-filled buffer of `len` bytes.
    pub fn zeroed(len: usize) -> Self {
        let data = vec![0u8; len].into_boxed_slice();
        let locked = lock_memory(&data);
        SecureBuf { data, locked }
    }

    pub fn from_slice(src: &[u8]) -> Self {
        let mut buf = SecureBuf::zeroed(src.len());
        buf.data.copy_from_slice(src);
        buf
    }

    /// Random bytes from the OS CSPRNG.
    pub fn random(len: usize) -> Result<Self> {
        let mut buf = SecureBuf::zeroed(len);
        getrandom::fill(&mut buf.data).map_err(|_| PassError::Crypto("rng"))?;
        Ok(buf)
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.data
    }

    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.data
    }

    pub fn len(&self) -> usize {
        self.data.len()
    }

    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    /// Whether the pages could be locked in RAM.
    pub fn is_locked(&self) -> bool {
        self.locked
    }

    /// Explicit copy (secrets are never `Clone` by accident).
    pub fn duplicate(&self) -> SecureBuf {
        SecureBuf::from_slice(&self.data)
    }
}

impl Drop for SecureBuf {
    fn drop(&mut self) {
        self.data.as_mut().zeroize();
        if self.locked {
            unlock_memory(&self.data);
        }
    }
}

impl std::fmt::Debug for SecureBuf {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SecureBuf({} bytes, redacted)", self.data.len())
    }
}

#[cfg(unix)]
fn lock_memory(data: &[u8]) -> bool {
    if data.is_empty() {
        return false;
    }
    // SAFETY: the pointer and length describe a live allocation owned by the caller.
    unsafe { libc::mlock(data.as_ptr() as *const libc::c_void, data.len()) == 0 }
}

#[cfg(unix)]
fn unlock_memory(data: &[u8]) {
    if data.is_empty() {
        return;
    }
    // SAFETY: same allocation that was locked in `lock_memory`.
    unsafe {
        libc::munlock(data.as_ptr() as *const libc::c_void, data.len());
    }
}

#[cfg(not(unix))]
fn lock_memory(_data: &[u8]) -> bool {
    false
}

#[cfg(not(unix))]
fn unlock_memory(_data: &[u8]) {}

/// Constant-time equality for secrets and MACs.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    use subtle::ConstantTimeEq;
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

/// Fill `dest` from the OS CSPRNG.
pub fn fill_random(dest: &mut [u8]) -> Result<()> {
    getrandom::fill(dest).map_err(|_| PassError::Crypto("rng"))
}

pub fn random_array<const N: usize>() -> Result<[u8; N]> {
    let mut out = [0u8; N];
    fill_random(&mut out)?;
    Ok(out)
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
