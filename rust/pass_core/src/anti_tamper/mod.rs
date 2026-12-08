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
    let r = libc::syscall(n, a0, a1, a2) as isize;
    if r == -1 {
        -(std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EIO) as isize)
    } else {
        r
    }
}

pub const DIRECT_SYSCALLS: bool = cfg!(all(
    any(target_os = "linux", target_os = "android"),
    any(target_arch = "aarch64", target_arch = "x86_64")
));

fn raw_open(path: &str, flags: i32) -> Option<i32> {
    let c = CString::new(path).ok()?;
    loop {
        // SAFETY: valid NUL-terminated path; openat(AT_FDCWD, path, flags).
        let fd = unsafe {
            sys3(
                libc::SYS_openat,
                libc::AT_FDCWD as isize as usize,
                c.as_ptr() as usize,
                flags as usize,
            )
        };
        if fd == -(libc::EINTR as isize) {
            continue;
        }
        return if fd < 0 { None } else { Some(fd as i32) };
    }
}

fn raw_close(fd: i32) {
    // SAFETY: closing a descriptor we opened.
    unsafe {
        sys3(libc::SYS_close, fd as usize, 0, 0);
    }
}

/// Reads a (small, /proc) file with raw syscalls; fails closed (`None`) on any read error.
pub fn raw_read_file(path: &str, limit: usize) -> Option<Vec<u8>> {
    let fd = raw_open(path, libc::O_RDONLY | libc::O_CLOEXEC)?;
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    let mut failed = false;
    while out.len() < limit {
        let want = (limit - out.len()).min(buf.len());
        // SAFETY: buf is valid for writes of `want` bytes.
        let n = unsafe { sys3(libc::SYS_read, fd as usize, buf.as_mut_ptr() as usize, want) };
        if n == -(libc::EINTR as isize) {
            continue;
        }
        if n < 0 {
            failed = true;
            break;
        }
        if n == 0 {
            break;
        }
        let n_usize = n as usize;
        if out.try_reserve(n_usize).is_err() {
            failed = true;
            break;
        }
        out.extend_from_slice(&buf[..n_usize]);
    }
    raw_close(fd);
    if failed {
        None
    } else {
        Some(out)
    }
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
        if n == -(libc::EINTR as isize) {
            continue;
        }
        if n <= 0 {
            break;
        }
        let n_usize = n as usize;
        let mut off = 0usize;
        while off + 19 <= n_usize {
            let reclen = u16::from_ne_bytes([buf[off + 16], buf[off + 17]]) as usize;
            if reclen < 19 || off.checked_add(reclen).is_none_or(|end| end > n_usize) {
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
    "frida-gadget",
    "libgadget.so",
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

fn parse_maps_hooks_and_roots(text: &str) -> (Vec<String>, Vec<String>) {
    let mut hooks = Vec::new();
    let mut roots = Vec::new();
    for line in text.lines() {
        let lower = line.to_lowercase();
        // Our own library name contains "pass": only full mapped file paths matter,
        // preserving spaces in pathnames (6th column onward).
        let mut parts = lower.split_whitespace();
        for _ in 0..5 {
            if parts.next().is_none() {
                break;
            }
        }
        let path = parts.collect::<Vec<_>>().join(" ");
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
    (hooks, roots)
}

pub fn scan_maps() -> (Vec<String>, Vec<String>) {
    match raw_read_file("/proc/self/maps", 32 * 1024 * 1024) {
        Some(maps) => parse_maps_hooks_and_roots(&String::from_utf8_lossy(&maps)),
        None => (Vec::new(), Vec::new()),
    }
}

fn unescape_mountinfo(field: &str) -> String {
    field
        .replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\012", "\n")
        .replace("\\134", "\\")
}

/// Pure parser for `/proc/self/mountinfo` detecting overlayfs / tmpfs / root-module bind mounts.
pub fn parse_mountinfo_anomalies(text: &str) -> Vec<String> {
    const SYSTEM_OVERLAY_TARGETS: &[&str] = &["/system", "/vendor", "/product", "/apex", "/odm"];
    // Stock Android 10-16 always mounts `/apex` as `tmpfs` (apexd); only flag tmpfs masking
    // executable/library system subtrees (classic Magisk magic-mount / module injection).
    const SYSTEM_TMPFS_TARGETS: &[&str] = &[
        "/system/bin",
        "/system/xbin",
        "/system/lib",
        "/system/lib64",
        "/system/framework",
        "/system/app",
        "/system/priv-app",
        "/vendor/bin",
        "/vendor/lib",
        "/vendor/lib64",
        "/product/bin",
        "/product/lib",
        "/product/lib64",
        "/odm/bin",
        "/odm/lib",
        "/odm/lib64",
    ];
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
        let mount_root = unescape_mountinfo(left_fields[3]);
        let mount_point = unescape_mountinfo(left_fields[4]);
        let mount_opts = unescape_mountinfo(left_fields.get(5).copied().unwrap_or(""));
        let fs_type = right_fields[0];
        let mount_source = unescape_mountinfo(right_fields[1]);
        let super_opts = unescape_mountinfo(right_fields.get(2).copied().unwrap_or(""));

        let is_system_overlay_target = SYSTEM_OVERLAY_TARGETS
            .iter()
            .any(|p| mount_point == *p || mount_point.starts_with(&format!("{p}/")));
        let is_system_tmpfs_target = SYSTEM_TMPFS_TARGETS
            .iter()
            .any(|p| mount_point == *p || mount_point.starts_with(&format!("{p}/")));

        let mut marker: Option<String> = None;
        if let Some(tok) = SUSPICIOUS_TOKENS.iter().find(|t| {
            mount_root.contains(**t)
                || mount_point.contains(**t)
                || mount_opts.contains(**t)
                || mount_source.contains(**t)
                || super_opts.contains(**t)
        }) {
            marker = Some(format!("mount:{tok}@{mount_point}"));
        } else if (fs_type == "overlay" && is_system_overlay_target)
            || (fs_type == "tmpfs" && is_system_tmpfs_target)
        {
            marker = Some(format!("{fs_type}:{mount_point}"));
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

fn is_benign_art_jit_mapping(lower_path: &str) -> bool {
    const ALLOWED_ANON_JIT: &[&str] = &[
        "[anon:dalvik-jit-code-cache]",
        "[anon:dalvik-jit-code-cache (deleted)]",
        "[anon:jit-cache]",
        "[anon:jit-cache (deleted)]",
        "[anon:jit-zygote-cache]",
        "[anon:jit-zygote-cache (deleted)]",
    ];
    if ALLOWED_ANON_JIT.contains(&lower_path) {
        return true;
    }
    if lower_path.starts_with("/dev/ashmem/dalvik-jit-code-cache") && !lower_path.contains("frida")
    {
        return true;
    }
    // Android ART can also name JIT cache mappings `[anon:dalvik-jit-code-cache...]` with
    // numeric suffix; never allow arbitrary file-backed or frida names.
    lower_path.starts_with("[anon:dalvik-jit-code-cache")
        && lower_path.ends_with(']')
        && !lower_path.contains("frida")
}

/// Stock Android 10-16 ART dual-view JIT maps an RX-only view of `/memfd:jit-cache` or
/// `/memfd:jit-zygote-cache` (separate from the RW view). Only exact AOSP ART JIT names
/// without write permission are permitted; arbitrary or writable memfd executions remain flagged.
fn is_benign_art_jit_memfd(perms: &str, lower_path: &str) -> bool {
    if perms.contains('w') {
        return false;
    }
    matches!(
        lower_path,
        "/memfd:jit-cache"
            | "/memfd:jit-cache (deleted)"
            | "/memfd:jit-zygote-cache"
            | "/memfd:jit-zygote-cache (deleted)"
            | "/memfd:jit-cache-mf"
            | "/memfd:jit-cache-mf (deleted)"
    )
}

/// Pure parser for `/proc/self/maps` detecting writable+executable (`w+x`) shellcode mappings,
/// executable `memfd:` regions, and executable payloads mapped from `/data/local/tmp/`.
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
            if !is_benign_art_jit_memfd(perms, &lower_path) {
                let tag = format!("exec_memfd:{perms}");
                if !hits.iter().any(|h| h == &tag) {
                    hits.push(tag);
                }
            }
            continue;
        }
        if perms.contains('x') && lower_path.contains("/data/local/tmp/") {
            let tag = format!("exec_tmp:{perms}:{lower_path}");
            if !hits.iter().any(|h| h == &tag) {
                hits.push(tag);
            }
            continue;
        }
        if perms.contains('w') && perms.contains('x') && !is_benign_art_jit_mapping(&lower_path) {
            let tag = if lower_path.is_empty() {
                if perms == "rwxp" {
                    "anon_rwxp".to_string()
                } else {
                    format!("anon_{perms}")
                }
            } else {
                format!("{perms}:{lower_path}")
            };
            if !hits.iter().any(|h| h == &tag) {
                hits.push(tag);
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
                || lower.contains("linjector")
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

const MAX_CENTRAL_DIR_BYTES: u64 = 64 * 1024 * 1024;
const MAX_SIGNING_BLOCK_BYTES: u64 = 32 * 1024 * 1024;

/// SHA-256 over every `classes*.dex`, `lib/*/lib*.so`, optional plugin `manifest.json`,
/// and the APK Signing Block of `base.apk`.
pub fn apk_fingerprint_detailed(apk: &Path) -> std::io::Result<ApkFingerprint> {
    const MAX_CD_ENTRIES: usize = 65_535;
    let mut f = File::open(apk)?;
    let len = f.seek(SeekFrom::End(0))?;
    if len < 22 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "APK too small for EOCD",
        ));
    }
    let tail_len = len.min(65_557);
    f.seek(SeekFrom::Start(len - tail_len))?;
    let mut tail = vec![0u8; tail_len as usize];
    f.read_exact(&mut tail)?;
    let mut eocd_opt = None;
    for pos in (0..=tail.len() - 22).rev() {
        if tail[pos..pos + 4] == [0x50, 0x4b, 0x05, 0x06] {
            let comment_len = u16::from_le_bytes([tail[pos + 20], tail[pos + 21]]) as usize;
            if pos + 22 + comment_len == tail.len() {
                eocd_opt = Some(pos);
                break;
            }
        }
    }
    let eocd = eocd_opt
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidData, "no valid EOCD"))?;
    let eocd_abs_off = (len - tail_len) + eocd as u64;
    let e = &tail[eocd..];
    let disk = u16::from_le_bytes([e[4], e[5]]);
    let cd_disk = u16::from_le_bytes([e[6], e[7]]);
    if disk != 0 || cd_disk != 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "multi-disk APK unsupported",
        ));
    }
    let cd_size_raw = u32::from_le_bytes([e[12], e[13], e[14], e[15]]);
    let cd_off_raw = u32::from_le_bytes([e[16], e[17], e[18], e[19]]);
    if cd_size_raw == u32::MAX || cd_off_raw == u32::MAX {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "zip64 APK unsupported",
        ));
    }
    let cd_size = cd_size_raw as u64;
    let cd_off = cd_off_raw as u64;
    if cd_size > MAX_CENTRAL_DIR_BYTES
        || cd_off
            .checked_add(cd_size)
            .is_none_or(|end| end > eocd_abs_off)
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "central directory out of range",
        ));
    }
    f.seek(SeekFrom::Start(cd_off))?;
    let cd_size_usize = usize::try_from(cd_size).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "central directory too large",
        )
    })?;
    let mut cd = Vec::new();
    cd.try_reserve_exact(cd_size_usize)
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::OutOfMemory, "cd alloc failed"))?;
    cd.resize(cd_size_usize, 0u8);
    f.read_exact(&mut cd)?;
    // (name, local_offset, comp_size, comp_method, crc32)
    let mut entries: Vec<(String, u64, u64, u16, u32)> = Vec::new();
    let mut seen_names = std::collections::HashSet::<String>::new();
    let mut dex_files = 0usize;
    let mut native_libs = 0usize;
    let mut cd_entry_count = 0usize;
    let mut p = 0usize;
    while p < cd.len() {
        cd_entry_count += 1;
        if cd_entry_count > MAX_CD_ENTRIES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "too many central directory entries",
            ));
        }
        if p + 46 > cd.len() || cd[p..p + 4] != [0x50, 0x4b, 0x01, 0x02] {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "malformed central directory entry",
            ));
        }
        let method = u16::from_le_bytes([cd[p + 10], cd[p + 11]]);
        let crc32 = u32::from_le_bytes([cd[p + 16], cd[p + 17], cd[p + 18], cd[p + 19]]);
        let csize_raw = u32::from_le_bytes([cd[p + 20], cd[p + 21], cd[p + 22], cd[p + 23]]);
        let nlen = u16::from_le_bytes([cd[p + 28], cd[p + 29]]) as usize;
        let xlen = u16::from_le_bytes([cd[p + 30], cd[p + 31]]) as usize;
        let clen = u16::from_le_bytes([cd[p + 32], cd[p + 33]]) as usize;
        let loff_raw = u32::from_le_bytes([cd[p + 42], cd[p + 43], cd[p + 44], cd[p + 45]]);
        if csize_raw == u32::MAX || loff_raw == u32::MAX {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "zip64 APK entry unsupported",
            ));
        }
        let csize = csize_raw as u64;
        let loff = loff_raw as u64;
        let entry_end = p
            .checked_add(46)
            .and_then(|v| v.checked_add(nlen))
            .and_then(|v| v.checked_add(xlen))
            .and_then(|v| v.checked_add(clen))
            .ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::InvalidData, "cd entry overflow")
            })?;
        if entry_end > cd.len() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "truncated central directory entry",
            ));
        }
        let name = String::from_utf8_lossy(&cd[p + 46..p + 46 + nlen]).into_owned();
        let is_dex = name.starts_with("classes") && name.ends_with(".dex") && !name.contains('/');
        let is_so = name.starts_with("lib/") && name.ends_with(".so");
        let is_plugin_manifest = name == "assets/flutter_assets/assets/plugins/manifest.json"
            || name == "assets/plugins/manifest.json";
        if is_dex || is_so || is_plugin_manifest {
            if !seen_names.insert(name.clone()) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "duplicate protected APK entry",
                ));
            }
            if is_dex {
                dex_files += 1;
            } else if is_so {
                native_libs += 1;
            }
            entries.push((name, loff, csize, method, crc32));
        }
        p = entry_end;
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    let mut fp = Sha256::new();
    fp.update(b"BPASS26/apk-fingerprint/v2");
    let mut manifest_sha256: Option<String> = None;
    let mut max_entry_end = 0u64;
    for (name, loff, csize, cd_method, cd_crc32) in &entries {
        let mut lh = [0u8; 30];
        f.seek(SeekFrom::Start(*loff))?;
        f.read_exact(&mut lh)?;
        if lh[..4] != [0x50, 0x4b, 0x03, 0x04] {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "bad local header",
            ));
        }
        let lh_flags = u16::from_le_bytes([lh[6], lh[7]]);
        let lh_method = u16::from_le_bytes([lh[8], lh[9]]);
        let lh_crc32 = u32::from_le_bytes([lh[14], lh[15], lh[16], lh[17]]);
        let lh_csize = u32::from_le_bytes([lh[18], lh[19], lh[20], lh[21]]) as u64;
        if lh_method != *cd_method {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "local header compression method mismatch",
            ));
        }
        if (lh_flags & 0x0008) == 0 && (lh_csize != *csize || lh_crc32 != *cd_crc32) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "local header metadata mismatch",
            ));
        }
        let nlen = u16::from_le_bytes([lh[26], lh[27]]) as usize;
        let xlen = u16::from_le_bytes([lh[28], lh[29]]) as u64;
        if nlen != name.len() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "local header filename length mismatch",
            ));
        }
        let mut lh_name = vec![0u8; nlen];
        f.read_exact(&mut lh_name)?;
        if lh_name.as_slice() != name.as_bytes() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "local header filename mismatch",
            ));
        }
        let data_off = loff
            .checked_add(30)
            .and_then(|v| v.checked_add(nlen as u64))
            .and_then(|v| v.checked_add(xlen))
            .ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::InvalidData, "local header overflow")
            })?;
        let data_end = data_off.checked_add(*csize).ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, "local entry overflow")
        })?;
        if data_end > cd_off {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "local entry out of range",
            ));
        }
        max_entry_end = max_entry_end.max(data_end);
        f.seek(SeekFrom::Start(data_off))?;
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
            let total = size.checked_add(8).ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::InvalidData, "signing block overflow")
            })?;
            if size < 24 || total > cd_off || total > MAX_SIGNING_BLOCK_BYTES {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "invalid APK signing block size",
                ));
            }
            let start = cd_off - total;
            if start < max_entry_end {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "APK signing block overlaps entry data",
                ));
            }
            f.seek(SeekFrom::Start(start))?;
            let mut lead_size_bytes = [0u8; 8];
            f.read_exact(&mut lead_size_bytes)?;
            let lead_size = u64::from_le_bytes(lead_size_bytes);
            if lead_size != size {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "APK signing block size mismatch",
                ));
            }
            let mut h = Sha256::new();
            h.update(lead_size_bytes);
            let mut left = size;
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
    match raw_read_file("/proc/self/maps", 32 * 1024 * 1024) {
        Some(maps) => {
            let text = String::from_utf8_lossy(&maps);
            let (hooks, roots) = parse_maps_hooks_and_roots(&text);
            r.hook_hits = hooks;
            r.root_hits = roots;
            r.memory_anomalies = parse_memory_anomalies(&text);
        }
        None => r.errors.push("maps unreadable".into()),
    }
    match raw_read_file("/proc/self/mountinfo", 4 * 1024 * 1024) {
        Some(mi) => r.mount_hits = parse_mountinfo_anomalies(&String::from_utf8_lossy(&mi)),
        None => r.errors.push("mountinfo unreadable".into()),
    }
    let tids = raw_list_dir("/proc/self/task");
    if tids.is_empty() {
        r.errors.push("task unreadable".into());
    } else {
        for tid in tids {
            if let Some(comm) = raw_read_file(&format!("/proc/self/task/{tid}/comm"), 256) {
                let name = String::from_utf8_lossy(&comm).trim().to_string();
                let lower = name.to_lowercase();
                if lower.contains("gum-js-loop")
                    || lower.contains("frida")
                    || lower.contains("linjector")
                {
                    r.suspicious_threads.push(name);
                }
            }
        }
    }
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

    #[test]
    fn memory_anomaly_parser_catches_rwxs_and_spoofed_jit_path() {
        let sample = "\
70000000-70010000 rwxs 00000000 00:00 0
70020000-70030000 rwxp 00000000 00:00 0 /data/local/tmp/dalvik-jit-evil.so
70040000-70050000 rwxp 00000000 00:00 0 [anon:jit-zygote-cache]
";
        let hits = parse_memory_anomalies(sample);
        assert!(hits.contains(&"anon_rwxs".to_string()), "{hits:?}");
        assert!(
            hits.iter().any(|h| h.contains("dalvik-jit-evil.so")),
            "{hits:?}"
        );
        assert!(
            !hits.iter().any(|h| h.contains("jit-zygote-cache")),
            "{hits:?}"
        );
    }

    #[test]
    fn apk_fingerprint_rejects_duplicate_dex_and_mismatched_sig_block_sizes() {
        let dir = std::env::temp_dir();
        let dup_path = dir.join(format!("dup_{}.apk", crate::util::new_id().unwrap()));
        std::fs::write(
            &dup_path,
            zip_with(
                &[("classes.dex", b"real-dex"), ("classes.dex", b"shadow-dex")],
                Some(b"signer-A"),
            ),
        )
        .unwrap();
        assert!(apk_fingerprint_detailed(&dup_path).is_err());
        let _ = std::fs::remove_file(&dup_path);

        let mut bad_sig = zip_with(&[("classes.dex", b"dex")], Some(b"signer-A"));
        // Corrupt leading 8-byte size of APK Signing Block (located right before b"signer-A").
        if let Some(pos) = bad_sig.windows(8).position(|w| w == b"signer-A") {
            bad_sig[pos - 8] ^= 0x01;
        }
        let bad_sig_path = dir.join(format!("badsig_{}.apk", crate::util::new_id().unwrap()));
        std::fs::write(&bad_sig_path, bad_sig).unwrap();
        assert!(apk_fingerprint_detailed(&bad_sig_path).is_err());
        let _ = std::fs::remove_file(&bad_sig_path);
    }

    #[test]
    fn stock_android_apex_tmpfs_art_dual_view_jit_and_oem_gadget_do_not_false_positive() {
        // Stock Android 10-16 apexd mounts /apex as tmpfs; must not trip root mount warning.
        let stock_mounts = "\
22 1 253:0 / / ro,relatime - erofs /dev/block/dm-0 ro
31 22 0:20 / /apex rw,nosuid,nodev,noexec,relatime - tmpfs tmpfs rw
32 31 253:4 / /apex/com.android.art ro,nodev,noatime - ext4 /dev/block/dm-4 ro
";
        assert!(
            parse_mountinfo_anomalies(stock_mounts).is_empty(),
            "stock /apex tmpfs must not trigger root warning"
        );
        // Magisk tmpfs masking /system/bin must still be caught.
        let magisk_tmpfs = "40 22 0:30 / /system/bin rw,relatime - tmpfs tmpfs rw\n";
        assert_eq!(
            parse_mountinfo_anomalies(magisk_tmpfs),
            vec!["tmpfs:/system/bin".to_string()]
        );

        // Stock Android 10-16 ART dual-view JIT maps /memfd:jit-cache (deleted) as r-xp / r-xs.
        let stock_maps = "\
70000000-70080000 r-xp 00000000 00:01 100 /memfd:jit-cache (deleted)
70080000-70100000 rw-p 00000000 00:01 100 /memfd:jit-cache (deleted)
70100000-70180000 r-xs 00000000 00:01 101 /memfd:jit-zygote-cache (deleted)
70200000-70210000 r-xp 00000000 fd:01 200 /vendor/lib64/libmiui_gadget_helper.so
";
        assert!(
            parse_memory_anomalies(stock_maps).is_empty(),
            "stock ART dual-view JIT memfd must not trigger memory anomaly"
        );
        let (hooks, roots) = parse_maps_hooks_and_roots(stock_maps);
        assert!(
            hooks.is_empty(),
            "OEM gadget library must not trigger Frida hit: {hooks:?}"
        );
        assert!(roots.is_empty());

        // Writable+executable /memfd:jit-cache and real Frida gadget must still be caught.
        let hostile_maps = "\
70000000-70010000 rwxp 00000000 00:01 100 /memfd:jit-cache (deleted)
70020000-70030000 r-xp 00000000 fd:01 201 /data/local/tmp/libfrida-gadget.so
";
        assert!(parse_memory_anomalies(hostile_maps).contains(&"exec_memfd:rwxp".to_string()));
        let (hostile_hooks, _) = parse_maps_hooks_and_roots(hostile_maps);
        assert!(!hostile_hooks.is_empty());
    }
}
