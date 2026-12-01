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
    pub mount_hits: Vec<String>,
    pub memory_anomalies: Vec<String>,
    pub suspicious_threads: Vec<String>,
    pub dumpable_disabled: bool,
    pub direct_syscalls: bool,
    pub apk_fingerprint: Option<String>,
    pub dex_files: usize,
    pub native_libs: usize,
    pub manifest_sha256: Option<String>,
    pub errors: Vec<String>,
}

impl AntiTamperReport {
    /// Findings that must block PASS and trigger Secua Z2 critical lockdown.
    pub fn compromised(&self) -> bool {
        self.tracer_pid != 0
            || !self.hook_hits.is_empty()
            || !self.suspicious_threads.is_empty()
            || !self.memory_anomalies.is_empty()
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
    "lsplant",
    "dobby",
    "sandhook",
    "libwhale",
    "libpine",
];
const ROOT_SIGNATURES: &[&str] = &[
    "zygisk",
    "zygisknext",
    "rezygisk",
    "magisk",
    "libriru",
    "kernelsu",
    "apatch",
    "shamiko",
    "trickystore",
    "sukisu",
];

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

/// Pure parser for `/proc/self/mountinfo` detecting overlayfs / root-module bind mounts.
pub fn parse_mountinfo_anomalies(text: &str) -> Vec<String> {
    const SYSTEM_TARGETS: &[&str] = &["/system", "/vendor", "/product", "/apex", "/odm"];
    const SUSPICIOUS_TOKENS: &[&str] = &[
        "magisk",
        "/data/adb",
        "kernelsu",
        "ksu",
        "apatch",
        "shamiko",
        "zygisk",
        "trickystore",
    ];
    let mut hits = Vec::new();
    for line in text.lines() {
        let lower = line.to_ascii_lowercase();
        let Some((left, right)) = lower.split_once(" - ") else {
            continue;
        };
        let left_fields: Vec<&str> = left.split_whitespace().collect();
        let right_fields: Vec<&str> = right.split_whitespace().collect();
        if left_fields.len() < 5 || right_fields.len() < 2 {
            continue;
        }
        let mount_point = left_fields[4];
        let fs_type = right_fields[0];
        let mount_source = right_fields[1];
        let super_opts = right_fields.get(2).copied().unwrap_or("");

        let mut marker: Option<String> = None;
        if let Some(tok) = SUSPICIOUS_TOKENS.iter().find(|t| {
            mount_source.contains(**t) || super_opts.contains(**t) || mount_point.contains(**t)
        }) {
            marker = Some(format!("mount:{tok}@{mount_point}"));
        } else if fs_type == "overlay"
            && SYSTEM_TARGETS
                .iter()
                .any(|p| mount_point == *p || mount_point.starts_with(&format!("{p}/")))
        {
            marker = Some(format!("overlay:{mount_point}"));
        }
        if let Some(m) = marker {
            if !hits.iter().any(|h| h == &m) {
                hits.push(m);
            }
        }
    }
    hits
}

pub fn scan_mountinfo() -> Vec<String> {
    raw_read_file("/proc/self/mountinfo", 4 * 1024 * 1024)
        .map(|b| parse_mountinfo_anomalies(&String::from_utf8_lossy(&b)))
        .unwrap_or_default()
}

/// Pure parser for `/proc/self/maps` detecting anonymous `rwxp` shellcode mappings and executable `memfd:` regions.
pub fn parse_memory_anomalies(text: &str) -> Vec<String> {
    let mut hits = Vec::new();
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        let _addr = parts.next().unwrap_or("");
        let perms = parts.next().unwrap_or("");
        let _off = parts.next().unwrap_or("");
        let _dev = parts.next().unwrap_or("");
        let _inode = parts.next().unwrap_or("");
        let path = parts.collect::<Vec<_>>().join(" ");
        let lower_path = path.to_ascii_lowercase();

        if perms.contains('x') && lower_path.contains("memfd:") {
            let tag = format!("exec_memfd:{perms}");
            if !hits.iter().any(|h| h == &tag) {
                hits.push(tag);
            }
            continue;
        }
        if perms == "rwxp" {
            // Allowlist standard ART / Dalvik JIT cache mappings.
            let is_benign_jit = lower_path.contains("jit-cache")
                || lower_path.contains("dalvik-jit")
                || lower_path.contains("zygote");
            if !is_benign_jit
                && (lower_path.is_empty()
                    || lower_path.starts_with("[anon")
                    || lower_path.contains("frida"))
            {
                let tag = if lower_path.is_empty() {
                    "anon_rwxp".to_string()
                } else {
                    format!("rwxp:{lower_path}")
                };
                if !hits.iter().any(|h| h == &tag) {
                    hits.push(tag);
                }
            }
        }
    }
    hits
}

pub fn scan_memory_anomalies() -> Vec<String> {
    raw_read_file("/proc/self/maps", 32 * 1024 * 1024)
        .map(|b| parse_memory_anomalies(&String::from_utf8_lossy(&b)))
        .unwrap_or_default()
}

pub fn scan_threads() -> Vec<String> {
    let mut hits = Vec::new();
    for tid in raw_list_dir("/proc/self/task") {
        if let Some(comm) = raw_read_file(&format!("/proc/self/task/{tid}/comm"), 256) {
            let name = String::from_utf8_lossy(&comm).trim().to_string();
            let lower = name.to_lowercase();
            if lower.contains("gum-js-loop")
                || lower.contains("frida")
                || lower.contains("gmain") && lower.contains("frida")
            {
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApkFingerprint {
    pub digest_hex: String,
    pub dex_files: usize,
    pub native_libs: usize,
    pub manifest_sha256: Option<String>,
}

/// SHA-256 over every `classes*.dex`, `lib/*/lib*.so`, optional plugin `manifest.json`,
/// and the APK Signing Block of `base.apk`.
pub fn apk_fingerprint_detailed(apk: &Path) -> std::io::Result<ApkFingerprint> {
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
    let mut dex_files = 0usize;
    let mut native_libs = 0usize;
    let mut p = 0usize;
    while p + 46 <= cd.len() && cd[p..p + 4] == [0x50, 0x4b, 0x01, 0x02] {
        let csize = u32::from_le_bytes([cd[p + 20], cd[p + 21], cd[p + 22], cd[p + 23]]) as u64;
        let nlen = u16::from_le_bytes([cd[p + 28], cd[p + 29]]) as usize;
        let xlen = u16::from_le_bytes([cd[p + 30], cd[p + 31]]) as usize;
        let clen = u16::from_le_bytes([cd[p + 32], cd[p + 33]]) as usize;
        let loff = u32::from_le_bytes([cd[p + 42], cd[p + 43], cd[p + 44], cd[p + 45]]) as u64;
        let name = String::from_utf8_lossy(&cd[p + 46..(p + 46 + nlen).min(cd.len())]).into_owned();
        let is_dex = name.starts_with("classes") && name.ends_with(".dex") && !name.contains('/');
        let is_so = name.starts_with("lib/") && name.ends_with(".so");
        let is_plugin_manifest = name == "assets/flutter_assets/assets/plugins/manifest.json"
            || name == "assets/plugins/manifest.json";
        if is_dex {
            dex_files += 1;
            entries.push((name, loff, csize));
        } else if is_so {
            native_libs += 1;
            entries.push((name, loff, csize));
        } else if is_plugin_manifest {
            entries.push((name, loff, csize));
        }
        p += 46 + nlen + xlen + clen;
    }
    entries.sort();
    let mut fp = Sha256::new();
    fp.update(b"BPASS26/apk-fingerprint/v2");
    let mut manifest_sha256: Option<String> = None;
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
        let digest = h.finalize();
        if name.ends_with("assets/plugins/manifest.json") {
            manifest_sha256 = Some(hex(&digest));
        }
        fp.update(name.as_bytes());
        fp.update(digest);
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
    Ok(ApkFingerprint {
        digest_hex: hex(&fp.finalize()),
        dex_files,
        native_libs,
        manifest_sha256,
    })
}

/// Convenience wrapper preserving the `(digest_hex, dex_count)` tuple signature.
pub fn apk_fingerprint(apk: &Path) -> std::io::Result<(String, usize)> {
    let detailed = apk_fingerprint_detailed(apk)?;
    Ok((detailed.digest_hex, detailed.dex_files))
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
    r.mount_hits = scan_mountinfo();
    r.memory_anomalies = scan_memory_anomalies();
    r.suspicious_threads = scan_threads();
    if harden {
        r.dumpable_disabled = set_non_dumpable();
    }
    if let Some(apk) = apk {
        match apk_fingerprint_detailed(apk) {
            Ok(fp) => {
                r.apk_fingerprint = Some(fp.digest_hex);
                r.dex_files = fp.dex_files;
                r.native_libs = fp.native_libs;
                r.manifest_sha256 = fp.manifest_sha256;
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
        assert!(r.memory_anomalies.is_empty(), "{:?}", r.memory_anomalies);
        assert_eq!(
            r.direct_syscalls,
            cfg!(any(target_arch = "aarch64", target_arch = "x86_64"))
        );
    }

    #[test]
    fn mountinfo_parser_flags_system_overlay_and_root_modules() {
        let sample = "\
22 1 253:0 / / ro,relatime - ext4 /dev/block/dm-0 ro
45 22 0:31 / /system/bin ro,relatime - overlay KSU lowerdir=/data/adb/modules/foo:/system/bin
46 22 0:32 / /vendor/lib64 ro,relatime - overlay overlay lowerdir=/vendor/lib64
47 22 0:33 / /data/local/tmp rw,relatime - tmpfs tmpfs rw
";
        let hits = parse_mountinfo_anomalies(sample);
        assert!(
            hits.iter()
                .any(|h| h.contains("ksu") || h.contains("/data/adb")),
            "{hits:?}"
        );
        assert!(
            hits.iter().any(|h| h == "overlay:/vendor/lib64"),
            "{hits:?}"
        );
        assert!(
            !hits.iter().any(|h| h.contains("/data/local/tmp")),
            "{hits:?}"
        );
    }

    #[test]
    fn memory_anomaly_parser_flags_anon_rwx_and_exec_memfd_but_allows_jit() {
        let sample = "\
70000000-70010000 r-xp 00000000 00:00 0 /system/lib64/libc.so
70020000-70030000 rwxp 00000000 00:00 0 [anon:dalvik-jit-code-cache]
70040000-70050000 rwxp 00000000 00:00 0
70060000-70070000 r-xp 00000000 00:00 123 /memfd:jit-payload (deleted)
";
        let hits = parse_memory_anomalies(sample);
        assert!(hits.contains(&"anon_rwxp".to_string()), "{hits:?}");
        assert!(hits.contains(&"exec_memfd:r-xp".to_string()), "{hits:?}");
        assert!(!hits.iter().any(|h| h.contains("dalvik-jit")), "{hits:?}");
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
    fn apk_fingerprint_tracks_dex_so_manifest_and_signature() {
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
                    ("lib/arm64-v8a/libpass_core.so", b"elf-v1"),
                    ("assets/plugins/manifest.json", b"{\"v\":1}"),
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
                    ("lib/arm64-v8a/libpass_core.so", b"elf-v1"),
                    ("assets/plugins/manifest.json", b"{\"v\":1}"),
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
                    ("lib/arm64-v8a/libpass_core.so", b"elf-PATCHED"),
                    ("assets/plugins/manifest.json", b"{\"v\":1}"),
                    ("res/a.png", b"png"),
                ],
                Some(b"signer-A"),
            ),
        );
        let d = write(
            "d",
            zip_with(
                &[
                    ("classes.dex", b"dex-one"),
                    ("classes2.dex", b"dex-two"),
                    ("lib/arm64-v8a/libpass_core.so", b"elf-v1"),
                    ("assets/plugins/manifest.json", b"{\"v\":2}"),
                    ("res/a.png", b"png"),
                ],
                Some(b"signer-A"),
            ),
        );
        let e = write(
            "e",
            zip_with(
                &[
                    ("classes.dex", b"dex-one"),
                    ("classes2.dex", b"dex-two"),
                    ("lib/arm64-v8a/libpass_core.so", b"elf-v1"),
                    ("assets/plugins/manifest.json", b"{\"v\":1}"),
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
                    ("lib/arm64-v8a/libpass_core.so", b"elf-v1"),
                    ("assets/plugins/manifest.json", b"{\"v\":1}"),
                    ("res/a.png", b"PNG"),
                ],
                Some(b"signer-A"),
            ),
        );
        let fa = apk_fingerprint_detailed(&a).unwrap();
        assert_eq!(fa.dex_files, 2);
        assert_eq!(fa.native_libs, 1);
        assert!(fa.manifest_sha256.is_some());
        assert_ne!(fa.digest_hex, apk_fingerprint(&b).unwrap().0, "dex change");
        assert_ne!(fa.digest_hex, apk_fingerprint(&c).unwrap().0, ".so change");
        assert_ne!(
            fa.digest_hex,
            apk_fingerprint(&d).unwrap().0,
            "manifest change"
        );
        assert_ne!(fa.digest_hex, apk_fingerprint(&e).unwrap().0, "re-signed");
        assert_eq!(
            fa.digest_hex,
            apk_fingerprint(&a2).unwrap().0,
            "non-code resource change is not part of it"
        );
        for p in [a, b, c, d, e, a2] {
            std::fs::remove_file(p).ok();
        }
    }
}
