//! Secret-holding memory.
//!
//! [`SecureBuf`] is a fixed-size heap buffer that is `mlock`ed on Unix targets
//! (best effort subject to `RLIMIT_MEMLOCK`) so that keys are not written to
//! swap / zram, and is overwritten with zeros before being freed.

use zeroize::Zeroize;

use crate::error::{CommonError, Result};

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
        getrandom::fill(&mut buf.data).map_err(|_| CommonError::Crypto("rng"))?;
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
mod page_lock {
    use std::collections::HashMap;
    use std::sync::{Mutex, OnceLock};

    static PAGE_REFS: OnceLock<Mutex<HashMap<usize, usize>>> = OnceLock::new();

    fn page_size() -> usize {
        static PAGE_SIZE: OnceLock<usize> = OnceLock::new();
        *PAGE_SIZE.get_or_init(|| {
            // SAFETY: sysconf(_SC_PAGESIZE) has no pointer arguments and is thread-safe.
            let sz = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
            if sz > 0 {
                let ps = sz as usize;
                if ps.is_power_of_two() {
                    return ps;
                }
            }
            4096
        })
    }

    fn page_range(data: &[u8]) -> Option<(usize, usize, usize)> {
        if data.is_empty() {
            return None;
        }
        let ps = page_size();
        let start = data.as_ptr() as usize;
        let end = start.checked_add(data.len())?.checked_sub(1)?;
        let first_page = start & !(ps - 1);
        let last_page = end & !(ps - 1);
        Some((first_page, last_page, ps))
    }

    fn rollback_pages(pages: &[usize], ps: usize) {
        for &p in pages {
            #[cfg(any(target_os = "linux", target_os = "android"))]
            unsafe {
                let _ = libc::madvise(p as *mut libc::c_void, ps, libc::MADV_DODUMP);
            }
            // SAFETY: page was locked by this call and had refcount 0.
            unsafe {
                libc::munlock(p as *const libc::c_void, ps);
            }
        }
    }

    pub fn lock(data: &[u8]) -> bool {
        let Some((first_page, last_page, ps)) = page_range(data) else {
            return false;
        };
        let table = PAGE_REFS.get_or_init(|| Mutex::new(HashMap::new()));
        let mut guard = table.lock().unwrap_or_else(|e| e.into_inner());
        let mut newly_locked: Vec<usize> = Vec::new();
        let mut page = first_page;
        loop {
            let count = guard.get(&page).copied().unwrap_or(0);
            if count == usize::MAX {
                rollback_pages(&newly_locked, ps);
                return false;
            }
            if count == 0 {
                // SAFETY: `page` is page-aligned and overlaps the live allocation `data`.
                let rc = unsafe { libc::mlock(page as *const libc::c_void, ps) };
                if rc != 0 {
                    rollback_pages(&newly_locked, ps);
                    return false;
                }
                #[cfg(any(target_os = "linux", target_os = "android"))]
                unsafe {
                    // Best-effort exclusion from core dumps for locked secret pages.
                    let _ = libc::madvise(page as *mut libc::c_void, ps, libc::MADV_DONTDUMP);
                }
                newly_locked.push(page);
            }
            if page == last_page {
                break;
            }
            page = match page.checked_add(ps) {
                Some(next) if next <= last_page => next,
                _ => {
                    rollback_pages(&newly_locked, ps);
                    return false;
                }
            };
        }

        let mut page = first_page;
        loop {
            let entry = guard.entry(page).or_insert(0);
            *entry = entry.saturating_add(1);
            if page == last_page {
                break;
            }
            page = match page.checked_add(ps) {
                Some(next) if next <= last_page => next,
                _ => break,
            };
        }
        true
    }

    pub fn unlock(data: &[u8]) {
        let Some((first_page, last_page, ps)) = page_range(data) else {
            return;
        };
        let table = PAGE_REFS.get_or_init(|| Mutex::new(HashMap::new()));
        let mut guard = table.lock().unwrap_or_else(|e| e.into_inner());
        let mut page = first_page;
        loop {
            if let Some(count) = guard.get_mut(&page) {
                if *count <= 1 {
                    guard.remove(&page);
                    #[cfg(any(target_os = "linux", target_os = "android"))]
                    unsafe {
                        let _ = libc::madvise(page as *mut libc::c_void, ps, libc::MADV_DODUMP);
                    }
                    // SAFETY: refcount reached zero for this page locked by `lock`.
                    unsafe {
                        libc::munlock(page as *const libc::c_void, ps);
                    }
                } else {
                    *count -= 1;
                }
            }
            if page == last_page {
                break;
            }
            page = match page.checked_add(ps) {
                Some(next) if next <= last_page => next,
                _ => break,
            };
        }
    }
}

#[cfg(unix)]
fn lock_memory(data: &[u8]) -> bool {
    page_lock::lock(data)
}

#[cfg(unix)]
fn unlock_memory(data: &[u8]) {
    page_lock::unlock(data);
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
    getrandom::fill(dest).map_err(|_| CommonError::Crypto("rng"))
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
