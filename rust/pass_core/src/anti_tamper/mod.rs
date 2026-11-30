//! Native anti-tamper checks for the PASS strict gate.
//!
//! The `/proc` reads go through direct `svc` / `syscall` instructions on arm64 and
//! x86_64 (no libc `open` / `read` that an injected hook could rewrite); other
//! architectures use `libc::syscall`. Checks:
//! - `TracerPid` in `/proc/self/status` (debugger / ptrace),
//! - Frida / Xposed / Substrate libraries mapped in `/proc/self/maps`,
//! - instrumentation threads (`gum-js-loop`, `frida…`) in `/proc/self/task/*/comm`,
//! - `prctl(PR_SET_DUMPABLE, 0)` so other processes cannot attach or read memory,
//! - SHA-256 fingerprint of every `classes*.dex` and of the APK Signing Block of
//!   `base.apk` (compared with the value recorded at first use, on the Kotlin side).

use std::ffi::CString;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::util::hex;

#[derive(Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AntiTamperReport {
    pub tracer_pid: i64,
    pub hook_hits: Vec<String>,
    pub root_hits: Vec<String>,
    pub suspicious_threads: Vec<String>,
    pub dumpable_disabled: bool,
    pub direct_syscalls: bool,
    pub apk_fingerprint: Option<String>,
    pub dex_files: usize,
    pub errors: Vec<String>,
}

impl AntiTamperReport {
    /// Findings that must block PASS (root traces are reported separately).
    pub fn compromised(&self) -> bool {
        self.tracer_pid != 0 || !self.hook_hits.is_empty() || !self.suspicious_threads.is_empty()
    }
}

#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    target_arch = "aarch64"
))]
unsafe fn sys3(n: libc::c_long, a0: usize, a1: usize, a2: usize) -> isize {
    let ret: isize;
    core::arch::asm!(
        "svc 0",
        in("x8") n,
        inlateout("x0") a0 => ret,
        in("x1") a1,
        in("x2") a2,
        options(nostack)
    );
    ret
}

#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    target_arch = "x86_64"
))]
unsafe fn sys3(n: libc::c_long, a0: usize, a1: usize, a2: usize) -> isize {
    let ret: isize;
    core::arch::asm!(
        "syscall",
        inlateout("rax") n as isize => ret,
        in("rdi") a0,
        in("rsi") a1,
        in("rdx") a2,
        lateout("rcx") _,
        lateout("r11") _,
        options(nostack)
    );
    ret
}

#[cfg(not(all(
    any(target_os = "linux", target_os = "android"),
    any(target_arch = "aarch64", target_arch = "x86_64")
)))]
unsafe fn sys3(n: libc::c_long, a0: usize, a1: usize, a2: usize) -> isize {
    libc::syscall(n, a0, a1, a2) as isize
}

pub const DIRECT_SYSCALLS: bool = cfg!(all(
    any(target_os = "linux", target_os = "android"),
    any(target_arch = "aarch64", target_arch = "x86_64")
));

fn raw_open(path: &str, flags: i32) -> Option<i32> {
    let c = CString::new(path).ok()?;
    // SAFETY: valid NUL-terminated path; openat(AT_FDCWD, path, flags).
    let fd = unsafe {
        sys3(
            libc::SYS_openat,
            libc::AT_FDCWD as isize as usize,
            c.as_ptr() as usize,
            flags as usize,
        )
    };
    if fd < 0 {
        None
    } else {
        Some(fd as i32)
    }
}

fn raw_close(fd: i32) {
    // SAFETY: closing a descriptor we opened.
    unsafe {
        sys3(libc::SYS_close, fd as usize, 0, 0);
    }
}

/// Reads a (small, /proc) file with raw syscalls.
pub fn raw_read_file(path: &str, limit: usize) -> Option<Vec<u8>> {
    let fd = raw_open(path, libc::O_RDONLY | libc::O_CLOEXEC)?;
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        // SAFETY: buf is valid for writes of its length.
        let n = unsafe {
            sys3(
                libc::SYS_read,
                fd as usize,
                buf.as_mut_ptr() as usize,
                buf.len(),
            )
        };
        if n <= 0 {
            break;
        }
        out.extend_from_slice(&buf[..n as usize]);
        if out.len() >= limit {
            break;
        }
    }
    raw_close(fd);
    Some(out)
}

/// Directory entry names with raw `getdents64`.
pub fn raw_list_dir(path: &str) -> Vec<String> {
    let Some(fd) = raw_open(path, libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC) else {
        return Vec::new();
    };
    let mut names = Vec::new();
    let mut buf = vec![0u8; 16 * 1024];
    loop {
        // SAFETY: buf is valid for writes of its length.
        let n = unsafe {
            sys3(
                libc::SYS_getdents64,
                fd as usize,
                buf.as_mut_ptr() as usize,
                buf.len(),
            )
        };
        if n <= 0 {
            break;
        }
        let mut off = 0usize;
        while off + 19 <= n as usize {
            let reclen = u16::from_ne_bytes([buf[off + 16], buf[off + 17]]) as usize;
            if reclen == 0 || off + reclen > n as usize {
                break;
            }
            let name_bytes = &buf[off + 19..off + reclen];
            let end = name_bytes
                .iter()
                .position(|&b| b == 0)
                .unwrap_or(name_bytes.len());
            if let Ok(name) = std::str::from_utf8(&name_bytes[..end]) {
                if name != "." && name != ".." {
                    names.push(name.to_string());
                }
            }
            off += reclen;
        }
        if names.len() > 4096 {
            break;
        }
    }
    raw_close(fd);
    names
}

const HOOK_SIGNATURES: &[&str] = &[
    "frida",
    "gum-js",
    "gadget",
    "xposed",
    "lsposed",
    "edxposed",
    "libsubstrate",
    "cycript",
    "libriru_edxp",
];
const ROOT_SIGNATURES: &[&str] = &["zygisk", "magisk", "libriru", "kernelsu"];

pub fn tracer_pid() -> Option<i64> {
    let status = raw_read_file("/proc/self/status", 64 * 1024)?;
    let text = String::from_utf8_lossy(&status);
    text.lines()
        .find(|l| l.starts_with("TracerPid:"))
        .and_then(|l| l["TracerPid:".len()..].trim().parse().ok())
}

pub fn scan_maps() -> (Vec<String>, Vec<String>) {
    let mut hooks = Vec::new();
    let mut roots = Vec::new();
    if let Some(maps) = raw_read_file("/proc/self/maps", 32 * 1024 * 1024) {
        for line in String::from_utf8_lossy(&maps).lines() {
            let lower = line.to_lowercase();
            // Our own library name contains "pass": only file paths matter.
            let path = lower.split_whitespace().nth(5).unwrap_or("");
            if path.is_empty() {
                continue;
            }
            if let Some(sig) = HOOK_SIGNATURES.iter().find(|s| path.contains(**s)) {
                if !hooks.iter().any(|h: &String| h == sig) {
                    hooks.push(sig.to_string());
                }
            }
            if let Some(sig) = ROOT_SIGNATURES.iter().find(|s| path.contains(**s)) {
                if !roots.iter().any(|h: &String| h == sig) {
                    roots.push(sig.to_string());
                }
            }
        }
    }
    (hooks, roots)
}

pub fn scan_threads() -> Vec<String> {
    let mut hits = Vec::new();
    for tid in raw_list_dir("/proc/self/task") {
        if let Some(comm) = raw_read_file(&format!("/proc/self/task/{tid}/comm"), 256) {
            let name = String::from_utf8_lossy(&comm).trim().to_string();
            let lower = name.to_lowercase();
            if lower.contains("gum-js-loop") || lower.contains("frida") {
                hits.push(name);
            }
        }
    }
    hits
}

/// Marks the process non-dumpable (no ptrace attach, no /proc/<pid>/mem for others).
pub fn set_non_dumpable() -> bool {
    // SAFETY: plain prctl calls without pointers.
    unsafe {
        libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
        libc::prctl(libc::PR_GET_DUMPABLE, 0, 0, 0, 0) == 0
    }
}

/// SHA-256 over every `classes*.dex` entry (raw stored bytes) and the APK Signing Block.
pub fn apk_fingerprint(apk: &Path) -> std::io::Result<(String, usize)> {
    let mut f = File::open(apk)?;
    let len = f.seek(SeekFrom::End(0))?;
    let tail_len = len.min(65_557);
    f.seek(SeekFrom::Start(len - tail_len))?;
    let mut tail = vec![0u8; tail_len as usize];
    f.read_exact(&mut tail)?;
    let eocd = tail
        .windows(4)
        .rposition(|w| w == [0x50, 0x4b, 0x05, 0x06])
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidData, "no EOCD"))?;
    let e = &tail[eocd..];
    if e.len() < 22 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "short EOCD",
        ));
    }
    let cd_size = u32::from_le_bytes([e[12], e[13], e[14], e[15]]) as u64;
    let cd_off = u32::from_le_bytes([e[16], e[17], e[18], e[19]]) as u64;
    if cd_off + cd_size > len {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "central directory out of range",
        ));
    }
    f.seek(SeekFrom::Start(cd_off))?;
    let mut cd = vec![0u8; cd_size as usize];
    f.read_exact(&mut cd)?;
    let mut entries: Vec<(String, u64, u64)> = Vec::new();
    let mut p = 0usize;
    while p + 46 <= cd.len() && cd[p..p + 4] == [0x50, 0x4b, 0x01, 0x02] {
        let csize = u32::from_le_bytes([cd[p + 20], cd[p + 21], cd[p + 22], cd[p + 23]]) as u64;
        let nlen = u16::from_le_bytes([cd[p + 28], cd[p + 29]]) as usize;
        let xlen = u16::from_le_bytes([cd[p + 30], cd[p + 31]]) as usize;
        let clen = u16::from_le_bytes([cd[p + 32], cd[p + 33]]) as usize;
        let loff = u32::from_le_bytes([cd[p + 42], cd[p + 43], cd[p + 44], cd[p + 45]]) as u64;
        let name = String::from_utf8_lossy(&cd[p + 46..(p + 46 + nlen).min(cd.len())]).into_owned();
        let is_dex = name.starts_with("classes") && name.ends_with(".dex") && !name.contains('/');
        if is_dex {
            entries.push((name, loff, csize));
        }
        p += 46 + nlen + xlen + clen;
    }
    entries.sort();
    let mut fp = Sha256::new();
    fp.update(b"BPASS26/apk-fingerprint/v1");
    for (name, loff, csize) in &entries {
        let mut lh = [0u8; 30];
        f.seek(SeekFrom::Start(*loff))?;
        f.read_exact(&mut lh)?;
        if lh[..4] != [0x50, 0x4b, 0x03, 0x04] {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "bad local header",
            ));
        }
        let nlen = u16::from_le_bytes([lh[26], lh[27]]) as u64;
        let xlen = u16::from_le_bytes([lh[28], lh[29]]) as u64;
        f.seek(SeekFrom::Start(loff + 30 + nlen + xlen))?;
        let mut h = Sha256::new();
        let mut left = *csize;
        let mut buf = vec![0u8; 256 * 1024];
        while left > 0 {
            let n = left.min(buf.len() as u64) as usize;
            f.read_exact(&mut buf[..n])?;
            h.update(&buf[..n]);
            left -= n as u64;
        }
        fp.update(name.as_bytes());
        fp.update(h.finalize());
    }
    // APK Signing Block (v2/v3 signatures) sits right before the central directory.
    if cd_off >= 32 {
        f.seek(SeekFrom::Start(cd_off - 24))?;
        let mut footer = [0u8; 24];
        f.read_exact(&mut footer)?;
        if &footer[8..] == b"APK Sig Block 42" {
            let size = u64::from_le_bytes(footer[..8].try_into().unwrap());
            if size + 8 <= cd_off {
                let start = cd_off - size - 8;
                f.seek(SeekFrom::Start(start))?;
                let mut h = Sha256::new();
                let mut left = size + 8;
                let mut buf = vec![0u8; 64 * 1024];
                while left > 0 {
                    let n = left.min(buf.len() as u64) as usize;
                    f.read_exact(&mut buf[..n])?;
                    h.update(&buf[..n]);
                    left -= n as u64;
                }
                fp.update(b"signing-block");
                fp.update(h.finalize());
            }
        }
    }
    Ok((hex(&fp.finalize()), entries.len()))
}

/// Runs every native check. `harden` (release builds) also makes the process
/// non-dumpable.
pub fn run(apk: Option<&Path>, harden: bool) -> AntiTamperReport {
    let mut r = AntiTamperReport {
        direct_syscalls: DIRECT_SYSCALLS,
        ..Default::default()
    };
    match tracer_pid() {
        Some(t) => r.tracer_pid = t,
        None => r.errors.push("status unreadable".into()),
    }
    let (hooks, roots) = scan_maps();
    r.hook_hits = hooks;
    r.root_hits = roots;
    r.suspicious_threads = scan_threads();
    if harden {
        r.dumpable_disabled = set_non_dumpable();
    }
    if let Some(apk) = apk {
        match apk_fingerprint(apk) {
            Ok((fp, n)) => {
                r.apk_fingerprint = Some(fp);
                r.dex_files = n;
            }
            Err(e) => r.errors.push(format!("apk: {e}")),
        }
    }
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn raw_syscalls_read_proc() {
        let status = raw_read_file("/proc/self/status", 64 * 1024).unwrap();
        assert!(String::from_utf8_lossy(&status).contains("TracerPid:"));
        assert!(tracer_pid().is_some());
        let tasks = raw_list_dir("/proc/self/task");
        assert!(!tasks.is_empty());
        assert!(raw_read_file("/nonexistent/file", 10).is_none());
    }

    #[test]
    fn clean_test_process_has_no_hook_hits() {
        let r = run(None, false);
        assert!(r.hook_hits.is_empty(), "{:?}", r.hook_hits);
        assert!(r.suspicious_threads.is_empty());
        assert_eq!(
            r.direct_syscalls,
            cfg!(any(target_arch = "aarch64", target_arch = "x86_64"))
        );
    }

    fn zip_with(entries: &[(&str, &[u8])], sig_block: Option<&[u8]>) -> Vec<u8> {
        let mut out = Vec::new();
        let mut cd = Vec::new();
        for (name, data) in entries {
            let off = out.len() as u32;
            out.extend_from_slice(&[0x50, 0x4b, 0x03, 0x04]);
            out.extend_from_slice(&[20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
            out.extend_from_slice(&(data.len() as u32).to_le_bytes());
            out.extend_from_slice(&(data.len() as u32).to_le_bytes());
            out.extend_from_slice(&(name.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(data);
            cd.extend_from_slice(&[0x50, 0x4b, 0x01, 0x02]);
            cd.extend_from_slice(&[20, 0, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
            cd.extend_from_slice(&(data.len() as u32).to_le_bytes());
            cd.extend_from_slice(&(data.len() as u32).to_le_bytes());
            cd.extend_from_slice(&(name.len() as u16).to_le_bytes());
            cd.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
            cd.extend_from_slice(&off.to_le_bytes());
            cd.extend_from_slice(name.as_bytes());
        }
        if let Some(block) = sig_block {
            let size = (block.len() + 24) as u64;
            out.extend_from_slice(&size.to_le_bytes());
            out.extend_from_slice(block);
            out.extend_from_slice(&size.to_le_bytes());
            out.extend_from_slice(b"APK Sig Block 42");
        }
        let cd_off = out.len() as u32;
        out.extend_from_slice(&cd);
        out.extend_from_slice(&[0x50, 0x4b, 0x05, 0x06, 0, 0, 0, 0]);
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&(cd.len() as u32).to_le_bytes());
        out.extend_from_slice(&cd_off.to_le_bytes());
        out.extend_from_slice(&[0, 0]);
        out
    }

    #[test]
    fn apk_fingerprint_tracks_dex_and_signature() {
        let dir = std::env::temp_dir();
        let write = |name: &str, bytes: Vec<u8>| {
            let p = dir.join(format!("{name}_{}.apk", crate::util::new_id().unwrap()));
            std::fs::write(&p, bytes).unwrap();
            p
        };
        let a = write(
            "a",
            zip_with(
                &[
                    ("classes.dex", b"dex-one"),
                    ("classes2.dex", b"dex-two"),
                    ("res/a.png", b"png"),
                ],
                Some(b"signer-A"),
            ),
        );
        let b = write(
            "b",
            zip_with(
                &[
                    ("classes.dex", b"dex-one"),
                    ("classes2.dex", b"dex-TWO"),
                    ("res/a.png", b"png"),
                ],
                Some(b"signer-A"),
            ),
        );
        let c = write(
            "c",
            zip_with(
                &[
                    ("classes.dex", b"dex-one"),
                    ("classes2.dex", b"dex-two"),
                    ("res/a.png", b"png"),
                ],
                Some(b"signer-B"),
            ),
        );
        let a2 = write(
            "a2",
            zip_with(
                &[
                    ("classes.dex", b"dex-one"),
                    ("classes2.dex", b"dex-two"),
                    ("res/a.png", b"PNG"),
                ],
                Some(b"signer-A"),
            ),
        );
        let (fa, n) = apk_fingerprint(&a).unwrap();
        assert_eq!(n, 2);
        assert_ne!(fa, apk_fingerprint(&b).unwrap().0, "dex change");
        assert_ne!(fa, apk_fingerprint(&c).unwrap().0, "re-signed");
        assert_eq!(
            fa,
            apk_fingerprint(&a2).unwrap().0,
            "non-dex resource change is not part of it"
        );
        for p in [a, b, c, a2] {
            std::fs::remove_file(p).ok();
        }
    }
}
