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
    #[cfg(any(target_os = "linux", target_os = "android"))]
    dontdump: bool,
}

impl SecureBuf {
    /// Fallibly allocates a zero-filled buffer of `len` bytes without aborting on OOM.
    pub fn try_zeroed(len: usize) -> Result<Self> {
        let mut vec = Vec::new();
        vec.try_reserve_exact(len)
            .map_err(|_| CommonError::Crypto("secure buffer allocation failed"))?;
        vec.resize(len, 0u8);
        let data = vec.into_boxed_slice();
        let (locked, _dontdump) = lock_memory(&data);
        Ok(SecureBuf {
            data,
            locked,
            #[cfg(any(target_os = "linux", target_os = "android"))]
            dontdump: _dontdump,
        })
    }

    /// A zero-filled buffer of `len` bytes.
    pub fn zeroed(len: usize) -> Self {
        let data = vec![0u8; len].into_boxed_slice();
        let (locked, _dontdump) = lock_memory(&data);
        SecureBuf {
            data,
            locked,
            #[cfg(any(target_os = "linux", target_os = "android"))]
            dontdump: _dontdump,
        }
    }

    pub fn from_slice(src: &[u8]) -> Self {
        let mut buf = SecureBuf::zeroed(src.len());
        buf.data.copy_from_slice(src);
        buf
    }

    /// Random bytes from the OS CSPRNG.
    pub fn random(len: usize) -> Result<Self> {
        let mut buf = SecureBuf::try_zeroed(len)?;
        fill_random(&mut buf.data)?;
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
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let dontdump = self.dontdump;
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let dontdump = false;
        if self.locked || dontdump {
            unlock_memory(&self.data, self.locked, dontdump);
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

    #[derive(Default, Copy, Clone)]
    struct PageCounts {
        locked: usize,
        #[cfg(any(target_os = "linux", target_os = "android"))]
        dontdump: usize,
    }

    static PAGE_REFS: OnceLock<Mutex<HashMap<usize, PageCounts>>> = OnceLock::new();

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

    fn page_range(data: &[u8]) -> Option<(usize, usize, usize, usize)> {
        if data.is_empty() {
            return None;
        }
        let ps = page_size();
        let start = data.as_ptr() as usize;
        let end = start.checked_add(data.len())?.checked_sub(1)?;
        let first_page = start & !(ps - 1);
        let last_page = end & !(ps - 1);
        let count = (last_page - first_page) / ps + 1;
        Some((first_page, last_page, ps, count))
    }

    fn rollback_mlock(pages: &[usize], ps: usize) {
        for &p in pages {
            // SAFETY: page was locked by this call and had refcount 0.
            unsafe {
                libc::munlock(p as *const libc::c_void, ps);
            }
        }
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn rollback_dontdump(pages: &[usize], ps: usize) {
        for &p in pages {
            // SAFETY: page was marked MADV_DONTDUMP by this call and had refcount 0.
            unsafe {
                let _ = libc::madvise(p as *mut libc::c_void, ps, libc::MADV_DODUMP);
            }
        }
    }

    pub fn lock(data: &[u8]) -> (bool, bool) {
        let Some((first_page, last_page, ps, page_count)) = page_range(data) else {
            return (false, false);
        };
        let table = PAGE_REFS.get_or_init(|| Mutex::new(HashMap::new()));
        let mut guard = table.lock().unwrap_or_else(|e| e.into_inner());
        if guard.try_reserve(page_count).is_err() {
            return (false, false);
        }

        // Apply MADV_DONTDUMP independently of mlock so core-dump exclusion still protects
        // secret pages even when RLIMIT_MEMLOCK prevents mlock.
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let dontdump_ok = {
            let mut newly_marked: Vec<usize> = Vec::new();
            let mut ok = newly_marked.try_reserve_exact(page_count).is_ok();
            if ok {
                let mut page = first_page;
                loop {
                    let count = guard.get(&page).map(|c| c.dontdump).unwrap_or(0);
                    if count == usize::MAX {
                        ok = false;
                        break;
                    }
                    if count == 0 {
                        // SAFETY: `page` is page-aligned and overlaps the live allocation `data`.
                        let rc = unsafe {
                            libc::madvise(page as *mut libc::c_void, ps, libc::MADV_DONTDUMP)
                        };
                        if rc != 0 {
                            ok = false;
                            break;
                        }
                        newly_marked.push(page);
                    }
                    if page == last_page {
                        break;
                    }
                    page = match page.checked_add(ps) {
                        Some(next) if next <= last_page => next,
                        _ => {
                            ok = false;
                            break;
                        }
                    };
                }
                if ok {
                    let mut page = first_page;
                    loop {
                        let entry = guard.entry(page).or_default();
                        entry.dontdump = entry.dontdump.saturating_add(1);
                        if page == last_page {
                            break;
                        }
                        page = match page.checked_add(ps) {
                            Some(next) if next <= last_page => next,
                            _ => break,
                        };
                    }
                } else {
                    rollback_dontdump(&newly_marked, ps);
                }
            }
            ok
        };
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let dontdump_ok = false;

        let mut newly_locked: Vec<usize> = Vec::new();
        if newly_locked.try_reserve_exact(page_count).is_err() {
            return (false, dontdump_ok);
        }
        let mut page = first_page;
        loop {
            let count = guard.get(&page).map(|c| c.locked).unwrap_or(0);
            if count == usize::MAX {
                rollback_mlock(&newly_locked, ps);
                return (false, dontdump_ok);
            }
            if count == 0 {
                // SAFETY: `page` is page-aligned and overlaps the live allocation `data`.
                let rc = unsafe { libc::mlock(page as *const libc::c_void, ps) };
                if rc != 0 {
                    rollback_mlock(&newly_locked, ps);
                    return (false, dontdump_ok);
                }
                newly_locked.push(page);
            }
            if page == last_page {
                break;
            }
            page = match page.checked_add(ps) {
                Some(next) if next <= last_page => next,
                _ => {
                    rollback_mlock(&newly_locked, ps);
                    return (false, dontdump_ok);
                }
            };
        }

        let mut page = first_page;
        loop {
            let entry = guard.entry(page).or_default();
            entry.locked = entry.locked.saturating_add(1);
            if page == last_page {
                break;
            }
            page = match page.checked_add(ps) {
                Some(next) if next <= last_page => next,
                _ => break,
            };
        }
        (true, dontdump_ok)
    }

    pub fn unlock(data: &[u8], was_locked: bool, was_dontdump: bool) {
        let Some((first_page, last_page, ps, _)) = page_range(data) else {
            return;
        };
        let table = PAGE_REFS.get_or_init(|| Mutex::new(HashMap::new()));
        let mut guard = table.lock().unwrap_or_else(|e| e.into_inner());
        let mut page = first_page;
        loop {
            let mut remove_entry = false;
            if let Some(counts) = guard.get_mut(&page) {
                if was_locked && counts.locked > 0 {
                    counts.locked -= 1;
                    if counts.locked == 0 {
                        // SAFETY: refcount reached zero for this page locked by `lock`.
                        unsafe {
                            libc::munlock(page as *const libc::c_void, ps);
                        }
                    }
                }
                #[cfg(any(target_os = "linux", target_os = "android"))]
                if was_dontdump && counts.dontdump > 0 {
                    counts.dontdump -= 1;
                    if counts.dontdump == 0 {
                        // SAFETY: refcount reached zero for this page marked MADV_DONTDUMP.
                        unsafe {
                            let _ = libc::madvise(page as *mut libc::c_void, ps, libc::MADV_DODUMP);
                        }
                    }
                }
                #[cfg(not(any(target_os = "linux", target_os = "android")))]
                let _ = was_dontdump;
                #[cfg(any(target_os = "linux", target_os = "android"))]
                {
                    remove_entry = counts.locked == 0 && counts.dontdump == 0;
                }
                #[cfg(not(any(target_os = "linux", target_os = "android")))]
                {
                    remove_entry = counts.locked == 0;
                }
            }
            if remove_entry {
                guard.remove(&page);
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
fn lock_memory(data: &[u8]) -> (bool, bool) {
    page_lock::lock(data)
}

#[cfg(unix)]
fn unlock_memory(data: &[u8], was_locked: bool, was_dontdump: bool) {
    page_lock::unlock(data, was_locked, was_dontdump);
}

#[cfg(not(unix))]
fn lock_memory(_data: &[u8]) -> (bool, bool) {
    (false, false)
}

#[cfg(not(unix))]
fn unlock_memory(_data: &[u8], _was_locked: bool, _was_dontdump: bool) {}

/// Constant-time equality for secrets and MACs.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    use subtle::ConstantTimeEq;
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

/// Fill `dest` from the OS CSPRNG.
pub fn fill_random(dest: &mut [u8]) -> Result<()> {
    if getrandom::fill(dest).is_err() {
        dest.zeroize();
        return Err(CommonError::Crypto("rng"));
    }
    Ok(())
}

pub fn random_array<const N: usize>() -> Result<[u8; N]> {
    let mut out = [0u8; N];
    if let Err(e) = fill_random(&mut out) {
        out.zeroize();
        return Err(e);
    }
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
