//! Small helpers: canonical big-endian encoding, hex, atomic file writes, clock.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::error::{PassError, Result};

/// Append-only canonical encoder (big-endian, length-prefixed byte strings).
#[derive(Default)]
pub struct ByteWriter {
    pub buf: Vec<u8>,
}

impl ByteWriter {
    pub fn new() -> Self {
        ByteWriter { buf: Vec::new() }
    }

    pub fn with_capacity(cap: usize) -> Self {
        ByteWriter {
            buf: Vec::with_capacity(cap),
        }
    }

    pub fn raw(&mut self, bytes: &[u8]) -> &mut Self {
        self.buf.extend_from_slice(bytes);
        self
    }

    pub fn u8(&mut self, v: u8) -> &mut Self {
        self.buf.push(v);
        self
    }

    pub fn u16(&mut self, v: u16) -> &mut Self {
        self.buf.extend_from_slice(&v.to_be_bytes());
        self
    }

    pub fn u32(&mut self, v: u32) -> &mut Self {
        self.buf.extend_from_slice(&v.to_be_bytes());
        self
    }

    pub fn u64(&mut self, v: u64) -> &mut Self {
        self.buf.extend_from_slice(&v.to_be_bytes());
        self
    }

    pub fn i64(&mut self, v: i64) -> &mut Self {
        self.buf.extend_from_slice(&v.to_be_bytes());
        self
    }

    /// u32 length + bytes.
    pub fn bytes32(&mut self, v: &[u8]) -> &mut Self {
        let len = u32::try_from(v.len()).expect("bytes32 length exceeds u32::MAX");
        self.u32(len);
        self.raw(v)
    }

    /// u16 length + UTF-8 (callers keep strings short: event fields).
    pub fn str16(&mut self, v: &str) -> &mut Self {
        let mut len = v.len().min(u16::MAX as usize);
        while len > 0 && !v.is_char_boundary(len) {
            len -= 1;
        }
        self.u16(len as u16);
        self.raw(&v.as_bytes()[..len])
    }

    pub fn into_vec(self) -> Vec<u8> {
        self.buf
    }
}

/// Bounds-checked decoder matching [`ByteWriter`].
pub struct ByteReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> ByteReader<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        ByteReader { data, pos: 0 }
    }

    pub fn position(&self) -> usize {
        self.pos
    }

    pub fn remaining(&self) -> usize {
        self.data.len() - self.pos
    }

    pub fn is_empty(&self) -> bool {
        self.remaining() == 0
    }

    pub fn raw(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self
            .pos
            .checked_add(n)
            .filter(|&e| e <= self.data.len())
            .ok_or_else(|| {
                PassError::Format(format!(
                    "truncated at {} (need {n}, have {})",
                    self.pos,
                    self.remaining()
                ))
            })?;
        let out = &self.data[self.pos..end];
        self.pos = end;
        Ok(out)
    }

    pub fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        let mut out = [0u8; N];
        out.copy_from_slice(self.raw(N)?);
        Ok(out)
    }

    pub fn u8(&mut self) -> Result<u8> {
        Ok(self.raw(1)?[0])
    }

    pub fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_be_bytes(self.array()?))
    }

    pub fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_be_bytes(self.array()?))
    }

    pub fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_be_bytes(self.array()?))
    }

    pub fn i64(&mut self) -> Result<i64> {
        Ok(i64::from_be_bytes(self.array()?))
    }

    /// u32 length + bytes, with an upper bound so a corrupt length cannot allocate GBs.
    pub fn bytes32(&mut self, max: usize) -> Result<&'a [u8]> {
        let len = self.u32()? as usize;
        if len > max {
            return Err(PassError::Format(format!("field too long ({len} > {max})")));
        }
        self.raw(len)
    }

    pub fn str16(&mut self) -> Result<String> {
        let len = self.u16()? as usize;
        let raw = self.raw(len)?;
        String::from_utf8(raw.to_vec()).map_err(|_| PassError::Format("invalid utf-8".into()))
    }
}

pub fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let cap = bytes.len().checked_mul(2).expect("hex length overflow");
    let mut s = String::with_capacity(cap);
    for b in bytes {
        s.push(DIGITS[(b >> 4) as usize] as char);
        s.push(DIGITS[(b & 0x0f) as usize] as char);
    }
    s
}

pub fn unhex(s: &str) -> Result<Vec<u8>> {
    const MAX_UNHEX_CHARS: usize = 32 * 1024 * 1024;
    let s = s.trim();
    if s.len() > MAX_UNHEX_CHARS {
        return Err(PassError::InvalidInput("hex string too long".into()));
    }
    if s.len() % 2 != 0 {
        return Err(PassError::InvalidInput("odd hex length".into()));
    }
    let nibble = |c: u8| -> Result<u8> {
        match c {
            b'0'..=b'9' => Ok(c - b'0'),
            b'a'..=b'f' => Ok(c - b'a' + 10),
            b'A'..=b'F' => Ok(c - b'A' + 10),
            _ => Err(PassError::InvalidInput("bad hex digit".into())),
        }
    };
    let bytes = s.as_bytes();
    let mut out = Vec::new();
    out.try_reserve_exact(bytes.len() / 2)
        .map_err(|_| PassError::InvalidInput("hex allocation failed".into()))?;
    for pair in bytes.chunks(2) {
        out.push((nibble(pair[0])? << 4) | nibble(pair[1])?);
    }
    Ok(out)
}

/// 16 random bytes as 32 lowercase hex chars (item / job identifiers, file names).
pub fn new_id() -> Result<String> {
    let raw: [u8; 16] = crate::secure::random_array()?;
    Ok(hex(&raw))
}

/// Validates an identifier received from the outside before it is used in a path.
pub fn check_id(id: &str) -> Result<[u8; 16]> {
    if id.len() != 32
        || !id
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    {
        return Err(PassError::InvalidInput("bad id".into()));
    }
    let raw = unhex(id)?;
    let mut out = [0u8; 16];
    out.copy_from_slice(&raw);
    Ok(out)
}

pub fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// Opens a regular file read-only without following symlinks (`O_NOFOLLOW` on Unix) and
/// verifies via `fstat` that the opened descriptor is a regular file (never a FIFO/device).
pub(crate) fn open_regular_readonly(path: &Path) -> Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let f = opts.open(path)?;
    let meta = f.metadata()?;
    if !meta.file_type().is_file() {
        return Err(PassError::InvalidInput("expected a regular file".into()));
    }
    Ok(f)
}

/// Writes `data` to `path` atomically: unique temp file in the same directory, fsync,
/// rename, then fsync of the directory, so a crash leaves either the old or the new file.
pub fn atomic_write(path: &Path, data: &[u8]) -> Result<()> {
    let file_name = path
        .file_name()
        .ok_or_else(|| PassError::InvalidInput("path without file name".into()))?;
    let dir = path
        .parent()
        .ok_or_else(|| PassError::InvalidInput("path without parent".into()))?;
    if !dir.as_os_str().is_empty() {
        fs::create_dir_all(dir)?;
    }
    let suffix = new_id()?;
    let mut name = file_name.to_os_string();
    name.push(format!(".{suffix}.tmp"));
    let tmp = path.with_file_name(name);

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }

    let write_res = (|| -> Result<()> {
        let mut f = opts.open(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(e) = write_res {
        shred_file(&tmp);
        return Err(e);
    }
    if let Err(e) = fs::rename(&tmp, path) {
        shred_file(&tmp);
        return Err(e.into());
    }
    sync_dir(dir);
    Ok(())
}

pub fn tmp_path(path: &Path) -> PathBuf {
    let mut name = path
        .file_name()
        .map(|n| n.to_os_string())
        .unwrap_or_default();
    name.push(".tmp");
    path.with_file_name(name)
}

pub fn sync_dir(dir: &Path) {
    let target = if dir.as_os_str().is_empty() {
        Path::new(".")
    } else {
        dir
    };
    if let Ok(d) = File::open(target) {
        let _ = d.sync_all();
    }
}

/// Overwrites a regular file (never following symlinks) with zeros (best effort, flash
/// may keep old pages) and deletes it.
pub fn shred_file(path: &Path) {
    let mut opts = OpenOptions::new();
    opts.write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    if let Ok(mut f) = opts.open(path) {
        if let Ok(meta) = f.metadata() {
            if meta.file_type().is_file() {
                let zeros = [0u8; 64 * 1024];
                let mut left = meta.len();
                while left > 0 {
                    let n = left.min(zeros.len() as u64) as usize;
                    if f.write_all(&zeros[..n]).is_err() {
                        break;
                    }
                    left -= n as u64;
                }
                let _ = f.sync_all();
            }
        }
    }
    let _ = fs::remove_file(path);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codec_roundtrip() {
        let mut w = ByteWriter::new();
        w.u8(7)
            .u16(513)
            .u32(70000)
            .u64(1 << 40)
            .i64(-5)
            .bytes32(b"abc")
            .str16("日本");
        let v = w.into_vec();
        let mut r = ByteReader::new(&v);
        assert_eq!(r.u8().unwrap(), 7);
        assert_eq!(r.u16().unwrap(), 513);
        assert_eq!(r.u32().unwrap(), 70000);
        assert_eq!(r.u64().unwrap(), 1 << 40);
        assert_eq!(r.i64().unwrap(), -5);
        assert_eq!(r.bytes32(10).unwrap(), b"abc");
        assert_eq!(r.str16().unwrap(), "日本");
        assert!(r.is_empty());
        assert!(r.u8().is_err());
    }

    #[test]
    fn bounded_lengths_reject_huge_fields() {
        let mut w = ByteWriter::new();
        w.u32(u32::MAX);
        let v = w.into_vec();
        assert!(ByteReader::new(&v).bytes32(1024).is_err());
    }

    #[test]
    fn hex_roundtrip_and_id_check() {
        assert_eq!(hex(&[0x00, 0xab, 0xff]), "00abff");
        assert_eq!(unhex("00ABff").unwrap(), vec![0, 0xab, 0xff]);
        let id = new_id().unwrap();
        assert!(check_id(&id).is_ok());
        assert!(check_id("../../etc/passwd").is_err());
        assert!(check_id("ABCDEF0123456789ABCDEF0123456789").is_err());
    }

    #[test]
    fn str16_truncates_on_utf8_char_boundary() {
        // 3-byte Japanese char repeated past 65535 bytes must stay valid UTF-8.
        let s = "あ".repeat(25_000);
        let mut w = ByteWriter::new();
        w.str16(&s);
        let bytes = w.into_vec();
        let mut r = ByteReader::new(&bytes);
        let decoded = r.str16().unwrap();
        assert_eq!(decoded.len(), 65535);
        assert!(decoded.chars().all(|c| c == 'あ'));
    }

    #[cfg(unix)]
    #[test]
    fn shred_file_does_not_overwrite_symlink_target() {
        let dir = std::env::temp_dir().join(format!("pass_core_shred_{}", new_id().unwrap()));
        fs::create_dir_all(&dir).unwrap();
        let target = dir.join("victim.txt");
        let link = dir.join("link.txt");
        fs::write(&target, b"keep-me-intact").unwrap();
        std::os::unix::fs::symlink(&target, &link).unwrap();
        shred_file(&link);
        assert!(!link.exists());
        assert_eq!(fs::read(&target).unwrap(), b"keep-me-intact");
        let _ = fs::remove_dir_all(&dir);
    }
}
