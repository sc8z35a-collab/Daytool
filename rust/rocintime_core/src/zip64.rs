//! Minimal pure-Rust PKWARE APPNOTE 6.3.10 Store-only (Method 0) ZIP64 codec.
//!
//! Deliberately omits ALL compression/decompression, symlinks, external permissions,
//! path traversal, and multi-disk features so the outer container has near-zero attack
//! surface and zero dependency on external `zip` crates.

use std::io::{Read, Seek, SeekFrom, Write};

use crate::error::{Result, RocinError};

const SIG_LOCAL_FILE_HEADER: u32 = 0x0403_4b50;
const SIG_CENTRAL_DIR_HEADER: u32 = 0x0201_4b50;
const SIG_ZIP64_EOCD: u32 = 0x0606_4b50;
const SIG_ZIP64_EOCD_LOCATOR: u32 = 0x0706_4b50;
const SIG_EOCD: u32 = 0x0605_4b50;

const ZIP64_EXTRA_TAG: u16 = 0x0001;
const VERSION_NEEDED_ZIP64: u16 = 45; // 4.5 (ZIP64)
const VERSION_MADE_BY: u16 = 45; // MS-DOS (0) | 4.5
const FLAG_UTF8: u16 = 1 << 11;
const METHOD_STORE: u16 = 0;

/// Fixed deterministic DOS timestamp (2026-01-01 00:00:00) so ZIP headers leak zero local clock info.
const FIXED_DOS_TIME: u16 = 0x0000;
const FIXED_DOS_DATE: u16 = ((2026 - 1980) << 9) | (1 << 5) | 1;

const MAX_ENTRIES: usize = 64;
const MAX_NAME_LEN: usize = 256;
const MAX_CD_SIZE: u64 = 16 * 1024 * 1024;

/// Metadata for one entry inside a Store-only ZIP64 archive.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ZipEntryInfo {
    pub name: String,
    pub crc32: u32,
    pub size: u64,
    /// Exact byte offset of the raw entry data in the ZIP file (contiguous, uncompressed).
    pub data_offset: u64,
    /// Byte offset of the Local File Header.
    pub local_header_offset: u64,
}

fn is_bidi_control(c: char) -> bool {
    matches!(
        c,
        '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{200E}' | '\u{200F}' | '\u{061C}'
    )
}

fn is_reserved_windows_stem(seg: &str) -> bool {
    let stem = seg.split('.').next().unwrap_or("").trim_end_matches(' ');
    let upper = stem.to_uppercase();
    matches!(
        upper.as_str(),
        "CON"
            | "CONIN$"
            | "CONOUT$"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM0"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "COM\u{00B9}"
            | "COM\u{00B2}"
            | "COM\u{00B3}"
            | "LPT0"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
            | "LPT\u{00B9}"
            | "LPT\u{00B2}"
            | "LPT\u{00B3}"
    )
}

fn validate_entry_name(name: &str) -> Result<()> {
    if name.is_empty() || name.len() > MAX_NAME_LEN {
        return Err(RocinError::InvalidInput(
            "invalid ZIP entry name length".into(),
        ));
    }
    if name.starts_with('/')
        || name.ends_with('/')
        || name.starts_with('\\')
        || name.contains('\\')
        || name.contains(':')
        || name.chars().any(|c| {
            matches!(c, '*' | '?' | '"' | '<' | '>' | '|') || c.is_control() || is_bidi_control(c)
        })
        || name.bytes().any(|b| b < 0x20 || b == 0x7f)
        || name.split('/').any(|seg| {
            seg.is_empty()
                || seg == "."
                || seg == ".."
                || seg.ends_with('.')
                || seg.ends_with(' ')
                || is_reserved_windows_stem(seg)
        })
    {
        return Err(RocinError::InvalidInput(format!(
            "unsafe ZIP entry name: {name}"
        )));
    }
    Ok(())
}

struct WrittenEntry {
    name: Vec<u8>,
    crc32: u32,
    size: u64,
    local_header_offset: u64,
}

/// Streaming Store-only (Method 0) ZIP64 writer.
///
/// Always emits ZIP64 extended information extra fields so files of any size
/// (including `> 4 GiB` videos) are valid without backtracking sizes in 32-bit fields.
pub struct Zip64Writer<W: Write + Seek> {
    inner: W,
    entries: Vec<WrittenEntry>,
    finished: bool,
    poisoned: bool,
}

impl<W: Write + Seek> Zip64Writer<W> {
    pub fn new(inner: W) -> Self {
        Self {
            inner,
            entries: Vec::new(),
            finished: false,
            poisoned: false,
        }
    }

    /// Writes a small in-memory entry in one call.
    pub fn write_bytes_entry(&mut self, name: &str, data: &[u8]) -> Result<ZipEntryInfo> {
        let mut cursor = std::io::Cursor::new(data);
        self.write_stream_entry(name, &mut cursor)
    }

    /// Streams an arbitrary-size entry (`u64`) directly to disk while computing CRC-32 on the fly.
    pub fn write_stream_entry<R: Read>(
        &mut self,
        name: &str,
        reader: &mut R,
    ) -> Result<ZipEntryInfo> {
        if self.finished {
            return Err(RocinError::InvalidInput(
                "ZIP writer already finalized".into(),
            ));
        }
        if self.poisoned {
            return Err(RocinError::Format(
                "ZIP writer stream poisoned after prior write error".into(),
            ));
        }
        if self.entries.len() >= MAX_ENTRIES {
            return Err(RocinError::InvalidInput("too many ZIP entries".into()));
        }
        validate_entry_name(name)?;
        if self
            .entries
            .iter()
            .any(|e| e.name.as_slice() == name.as_bytes())
        {
            return Err(RocinError::InvalidInput(format!(
                "duplicate ZIP entry: {name}"
            )));
        }

        let name_bytes = name.as_bytes();
        let local_header_offset = self.inner.stream_position()?;

        // Mark poisoned before writing to `inner` so any mid-entry I/O error prevents
        // subsequent entries or `finish()` from producing a corrupt ZIP stream.
        self.poisoned = true;

        // Local File Header (30 B) + filename + ZIP64 extra field (20 B: tag(2)+sz(2)+uncomp(8)+comp(8)).
        write_local_header(&mut self.inner, name_bytes, 0, 0)?;
        let data_offset = self.inner.stream_position()?;

        let mut hasher = crc32fast::Hasher::new();
        let mut buf = vec![0u8; 64 * 1024];
        let mut total_size: u64 = 0;
        loop {
            let n = match reader.read(&mut buf) {
                Ok(n) => n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e.into()),
            };
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
            self.inner.write_all(&buf[..n])?;
            total_size = total_size
                .checked_add(n as u64)
                .ok_or_else(|| RocinError::Format("ZIP entry size overflow".into()))?;
        }
        let crc32 = hasher.finalize();
        let end_offset = self.inner.stream_position()?;

        // Patch CRC-32 and 64-bit sizes in the Local File Header.
        self.inner.seek(SeekFrom::Start(local_header_offset))?;
        write_local_header(&mut self.inner, name_bytes, crc32, total_size)?;
        self.inner.seek(SeekFrom::Start(end_offset))?;

        self.entries.push(WrittenEntry {
            name: name_bytes.to_vec(),
            crc32,
            size: total_size,
            local_header_offset,
        });
        self.poisoned = false;

        Ok(ZipEntryInfo {
            name: name.to_string(),
            crc32,
            size: total_size,
            data_offset,
            local_header_offset,
        })
    }

    /// Finalizes the Central Directory, ZIP64 EOCD, ZIP64 EOCD Locator, and standard EOCD.
    pub fn finish(mut self) -> Result<W> {
        if self.finished {
            return Err(RocinError::InvalidInput(
                "ZIP writer already finalized".into(),
            ));
        }
        if self.poisoned {
            return Err(RocinError::Format(
                "cannot finalize poisoned ZIP writer".into(),
            ));
        }
        self.finished = true;

        let cd_offset = self.inner.stream_position()?;
        for entry in &self.entries {
            write_central_header(&mut self.inner, entry)?;
        }
        let cd_end = self.inner.stream_position()?;
        let cd_size = cd_end
            .checked_sub(cd_offset)
            .ok_or_else(|| RocinError::Format("ZIP central directory position regressed".into()))?;
        let entry_count = self.entries.len() as u64;

        // ZIP64 End of Central Directory Record (56 bytes total; size field = 44).
        let zip64_eocd_offset = cd_end;
        self.inner.write_all(&SIG_ZIP64_EOCD.to_le_bytes())?;
        self.inner.write_all(&44u64.to_le_bytes())?;
        self.inner.write_all(&VERSION_MADE_BY.to_le_bytes())?;
        self.inner.write_all(&VERSION_NEEDED_ZIP64.to_le_bytes())?;
        self.inner.write_all(&0u32.to_le_bytes())?; // disk number
        self.inner.write_all(&0u32.to_le_bytes())?; // cd start disk
        self.inner.write_all(&entry_count.to_le_bytes())?;
        self.inner.write_all(&entry_count.to_le_bytes())?;
        self.inner.write_all(&cd_size.to_le_bytes())?;
        self.inner.write_all(&cd_offset.to_le_bytes())?;

        // ZIP64 End of Central Directory Locator (20 bytes).
        self.inner
            .write_all(&SIG_ZIP64_EOCD_LOCATOR.to_le_bytes())?;
        self.inner.write_all(&0u32.to_le_bytes())?; // disk with zip64 eocd
        self.inner.write_all(&zip64_eocd_offset.to_le_bytes())?;
        self.inner.write_all(&1u32.to_le_bytes())?; // total disks

        // Standard End of Central Directory Record (22 bytes) with 0xFFFF/0xFFFFFFFF sentinels where needed.
        let eocd_entries = entry_count.min(u16::MAX as u64) as u16;
        let eocd_cd_size = cd_size.min(u32::MAX as u64) as u32;
        let eocd_cd_offset = cd_offset.min(u32::MAX as u64) as u32;
        self.inner.write_all(&SIG_EOCD.to_le_bytes())?;
        self.inner.write_all(&0u16.to_le_bytes())?;
        self.inner.write_all(&0u16.to_le_bytes())?;
        self.inner.write_all(&eocd_entries.to_le_bytes())?;
        self.inner.write_all(&eocd_entries.to_le_bytes())?;
        self.inner.write_all(&eocd_cd_size.to_le_bytes())?;
        self.inner.write_all(&eocd_cd_offset.to_le_bytes())?;
        self.inner.write_all(&0u16.to_le_bytes())?; // comment len

        self.inner.flush()?;
        Ok(self.inner)
    }
}

fn write_local_header<W: Write>(w: &mut W, name: &[u8], crc32: u32, size: u64) -> Result<()> {
    let extra_len: u16 = 20; // tag(2) + data_size(2) + uncomp(8) + comp(8)
    w.write_all(&SIG_LOCAL_FILE_HEADER.to_le_bytes())?;
    w.write_all(&VERSION_NEEDED_ZIP64.to_le_bytes())?;
    w.write_all(&FLAG_UTF8.to_le_bytes())?;
    w.write_all(&METHOD_STORE.to_le_bytes())?;
    w.write_all(&FIXED_DOS_TIME.to_le_bytes())?;
    w.write_all(&FIXED_DOS_DATE.to_le_bytes())?;
    w.write_all(&crc32.to_le_bytes())?;
    w.write_all(&u32::MAX.to_le_bytes())?; // compressed size in ZIP64 extra
    w.write_all(&u32::MAX.to_le_bytes())?; // uncompressed size in ZIP64 extra
    w.write_all(&(name.len() as u16).to_le_bytes())?;
    w.write_all(&extra_len.to_le_bytes())?;
    w.write_all(name)?;
    // ZIP64 Extended Information Extra Field
    w.write_all(&ZIP64_EXTRA_TAG.to_le_bytes())?;
    w.write_all(&16u16.to_le_bytes())?;
    w.write_all(&size.to_le_bytes())?;
    w.write_all(&size.to_le_bytes())?;
    Ok(())
}

fn write_central_header<W: Write>(w: &mut W, e: &WrittenEntry) -> Result<()> {
    let extra_len: u16 = 28; // tag(2) + data_size(2) + uncomp(8) + comp(8) + lfh_offset(8)
    w.write_all(&SIG_CENTRAL_DIR_HEADER.to_le_bytes())?;
    w.write_all(&VERSION_MADE_BY.to_le_bytes())?;
    w.write_all(&VERSION_NEEDED_ZIP64.to_le_bytes())?;
    w.write_all(&FLAG_UTF8.to_le_bytes())?;
    w.write_all(&METHOD_STORE.to_le_bytes())?;
    w.write_all(&FIXED_DOS_TIME.to_le_bytes())?;
    w.write_all(&FIXED_DOS_DATE.to_le_bytes())?;
    w.write_all(&e.crc32.to_le_bytes())?;
    w.write_all(&u32::MAX.to_le_bytes())?; // compressed size in ZIP64 extra
    w.write_all(&u32::MAX.to_le_bytes())?; // uncompressed size in ZIP64 extra
    w.write_all(&(e.name.len() as u16).to_le_bytes())?;
    w.write_all(&extra_len.to_le_bytes())?;
    w.write_all(&0u16.to_le_bytes())?; // comment len
    w.write_all(&0u16.to_le_bytes())?; // disk start
    w.write_all(&0u16.to_le_bytes())?; // internal attrs
    w.write_all(&0u32.to_le_bytes())?; // external attrs (zero: no symlink/exec bits)
    w.write_all(&u32::MAX.to_le_bytes())?; // local header offset in ZIP64 extra
    w.write_all(&e.name)?;
    // ZIP64 Extended Information Extra Field
    w.write_all(&ZIP64_EXTRA_TAG.to_le_bytes())?;
    w.write_all(&24u16.to_le_bytes())?;
    w.write_all(&e.size.to_le_bytes())?;
    w.write_all(&e.size.to_le_bytes())?;
    w.write_all(&e.local_header_offset.to_le_bytes())?;
    Ok(())
}

/// Strict Store-only (Method 0) ZIP64 reader.
///
/// Rejects any compressed entry, multi-disk archive, path-traversal name, or
/// truncated/overlapping header.
pub struct Zip64Reader<R: Read + Seek> {
    inner: R,
    entries: Vec<ZipEntryInfo>,
}

impl<R: Read + Seek> Zip64Reader<R> {
    pub fn open(mut inner: R) -> Result<Self> {
        let file_len = inner.seek(SeekFrom::End(0))?;
        if file_len < 22 {
            return Err(RocinError::Format("ZIP file too short".into()));
        }

        // Locate EOCD near end of file (allow up to 64 KiB + 22 B per APPNOTE).
        let search_len = file_len.min(65_535 + 22) as usize;
        let search_start = file_len - search_len as u64;
        inner.seek(SeekFrom::Start(search_start))?;
        let mut tail = vec![0u8; search_len];
        inner.read_exact(&mut tail)?;

        let eocd_rel = (0..=tail.len() - 22)
            .rev()
            .find(|&i| {
                u32::from_le_bytes(tail[i..i + 4].try_into().unwrap()) == SIG_EOCD && {
                    let comment_len =
                        u16::from_le_bytes(tail[i + 20..i + 22].try_into().unwrap()) as usize;
                    i + 22 + comment_len == tail.len()
                }
            })
            .ok_or_else(|| RocinError::Format("ZIP EOCD not found".into()))?;
        let eocd_pos = search_start + eocd_rel as u64;
        let eocd = &tail[eocd_rel..eocd_rel + 22];

        let disk_no = u16::from_le_bytes(eocd[4..6].try_into().unwrap());
        let cd_disk = u16::from_le_bytes(eocd[6..8].try_into().unwrap());
        let disk_entries_16 = u16::from_le_bytes(eocd[8..10].try_into().unwrap());
        let total_entries_16 = u16::from_le_bytes(eocd[10..12].try_into().unwrap());
        let eocd_cd_size_32 = u32::from_le_bytes(eocd[12..16].try_into().unwrap());
        let eocd_cd_offset_32 = u32::from_le_bytes(eocd[16..20].try_into().unwrap());
        if disk_no != 0 || cd_disk != 0 {
            return Err(RocinError::Format("multi-disk ZIP not supported".into()));
        }

        let mut total_entries = total_entries_16 as u64;
        let mut cd_size = eocd_cd_size_32 as u64;
        let mut cd_offset = eocd_cd_offset_32 as u64;
        let mut cd_upper_bound = eocd_pos;
        let mut has_zip64 = false;

        // Check for ZIP64 EOCD Locator immediately preceding EOCD.
        if eocd_pos >= 20 {
            inner.seek(SeekFrom::Start(eocd_pos - 20))?;
            let mut loc = [0u8; 20];
            inner.read_exact(&mut loc)?;
            if u32::from_le_bytes(loc[0..4].try_into().unwrap()) == SIG_ZIP64_EOCD_LOCATOR {
                let z64_disk = u32::from_le_bytes(loc[4..8].try_into().unwrap());
                let z64_offset = u64::from_le_bytes(loc[8..16].try_into().unwrap());
                let total_disks = u32::from_le_bytes(loc[16..20].try_into().unwrap());
                if z64_disk != 0 || total_disks != 1 {
                    return Err(RocinError::Format("multi-disk ZIP64 not supported".into()));
                }
                if z64_offset
                    .checked_add(56)
                    .is_none_or(|end| end > eocd_pos - 20)
                {
                    return Err(RocinError::Format("invalid ZIP64 EOCD offset".into()));
                }
                inner.seek(SeekFrom::Start(z64_offset))?;
                let mut z64 = [0u8; 56];
                inner.read_exact(&mut z64)?;
                if u32::from_le_bytes(z64[0..4].try_into().unwrap()) != SIG_ZIP64_EOCD {
                    return Err(RocinError::Format("bad ZIP64 EOCD signature".into()));
                }
                let z64_rec_size = u64::from_le_bytes(z64[4..12].try_into().unwrap());
                if z64_rec_size < 44
                    || z64_offset
                        .checked_add(12)
                        .and_then(|o| o.checked_add(z64_rec_size))
                        .is_none_or(|end| end > eocd_pos - 20)
                {
                    return Err(RocinError::Format("invalid ZIP64 EOCD record size".into()));
                }
                let z64_disk_no = u32::from_le_bytes(z64[16..20].try_into().unwrap());
                let z64_cd_disk = u32::from_le_bytes(z64[20..24].try_into().unwrap());
                let z64_disk_entries = u64::from_le_bytes(z64[24..32].try_into().unwrap());
                total_entries = u64::from_le_bytes(z64[32..40].try_into().unwrap());
                if z64_disk_no != 0 || z64_cd_disk != 0 || z64_disk_entries != total_entries {
                    return Err(RocinError::Format("multi-disk ZIP64 not supported".into()));
                }
                cd_size = u64::from_le_bytes(z64[40..48].try_into().unwrap());
                cd_offset = u64::from_le_bytes(z64[48..56].try_into().unwrap());
                cd_upper_bound = z64_offset;
                has_zip64 = true;

                // Cross-check non-sentinel standard EOCD fields against ZIP64 EOCD.
                if (disk_entries_16 != u16::MAX && disk_entries_16 as u64 != total_entries)
                    || (total_entries_16 != u16::MAX && total_entries_16 as u64 != total_entries)
                    || (eocd_cd_size_32 != u32::MAX && eocd_cd_size_32 as u64 != cd_size)
                    || (eocd_cd_offset_32 != u32::MAX && eocd_cd_offset_32 as u64 != cd_offset)
                {
                    return Err(RocinError::Format(
                        "ZIP EOCD fields inconsistent with ZIP64 EOCD".into(),
                    ));
                }
            }
        }

        if !has_zip64 {
            if disk_entries_16 == u16::MAX
                || total_entries_16 == u16::MAX
                || eocd_cd_size_32 == u32::MAX
                || eocd_cd_offset_32 == u32::MAX
            {
                return Err(RocinError::Format(
                    "ZIP EOCD sentinel present without valid ZIP64 EOCD".into(),
                ));
            }
            if disk_entries_16 != total_entries_16 {
                return Err(RocinError::Format(
                    "multi-disk ZIP entry count mismatch".into(),
                ));
            }
        }

        if total_entries > MAX_ENTRIES as u64 {
            return Err(RocinError::Format("too many ZIP entries".into()));
        }
        if cd_size > MAX_CD_SIZE {
            return Err(RocinError::Format(
                "ZIP central directory exceeds safety limit".into(),
            ));
        }
        if total_entries
            .checked_mul(46)
            .is_none_or(|min_cd| cd_size < min_cd)
        {
            return Err(RocinError::Format(
                "ZIP central directory smaller than minimum entry header size".into(),
            ));
        }
        if cd_offset
            .checked_add(cd_size)
            .is_none_or(|end| end > cd_upper_bound)
        {
            return Err(RocinError::Format(
                "ZIP central directory out of bounds".into(),
            ));
        }

        inner.seek(SeekFrom::Start(cd_offset))?;
        let cd_size_usize = usize::try_from(cd_size)
            .map_err(|_| RocinError::Format("ZIP central directory size overflow".into()))?;
        let mut cd_buf = Vec::new();
        cd_buf
            .try_reserve_exact(cd_size_usize)
            .map_err(|_| RocinError::Format("ZIP central directory allocation failed".into()))?;
        cd_buf.resize(cd_size_usize, 0u8);
        inner.read_exact(&mut cd_buf)?;

        let mut pos = 0usize;
        let mut entries = Vec::with_capacity(total_entries as usize);
        let mut seen_names = std::collections::HashSet::with_capacity(total_entries as usize);
        let mut spans: Vec<(u64, u64)> = Vec::with_capacity(total_entries as usize);
        for _ in 0..total_entries {
            if pos.checked_add(46).is_none_or(|end| end > cd_buf.len()) {
                return Err(RocinError::Format(
                    "truncated central directory entry".into(),
                ));
            }
            let h = &cd_buf[pos..pos + 46];
            if u32::from_le_bytes(h[0..4].try_into().unwrap()) != SIG_CENTRAL_DIR_HEADER {
                return Err(RocinError::Format("bad central directory signature".into()));
            }
            let cd_flags = u16::from_le_bytes(h[8..10].try_into().unwrap());
            if (cd_flags & !FLAG_UTF8) != 0 {
                return Err(RocinError::Format(
                    "unsupported ZIP general-purpose bit flags in central directory".into(),
                ));
            }
            let method = u16::from_le_bytes(h[10..12].try_into().unwrap());
            if method != METHOD_STORE {
                return Err(RocinError::Format(format!(
                    "unsupported ZIP compression method {method} (Store/0 only)"
                )));
            }
            let crc32 = u32::from_le_bytes(h[16..20].try_into().unwrap());
            let comp_32 = u32::from_le_bytes(h[20..24].try_into().unwrap());
            let uncomp_32 = u32::from_le_bytes(h[24..28].try_into().unwrap());
            let name_len = u16::from_le_bytes(h[28..30].try_into().unwrap()) as usize;
            let extra_len = u16::from_le_bytes(h[30..32].try_into().unwrap()) as usize;
            let comment_len = u16::from_le_bytes(h[32..34].try_into().unwrap()) as usize;
            let disk_start = u16::from_le_bytes(h[34..36].try_into().unwrap());
            if disk_start != 0 {
                return Err(RocinError::Format(
                    "multi-disk ZIP central directory entry not supported".into(),
                ));
            }
            let ext_attrs = u32::from_le_bytes(h[38..42].try_into().unwrap());
            // Reject MS-DOS directory bit (0x10) and any non-regular UNIX file type bits
            // (symlinks, FIFOs, devices, sockets, directories).
            if (ext_attrs & 0x10) != 0 {
                return Err(RocinError::Format(
                    "directory entries forbidden in ZIP64".into(),
                ));
            }
            let unix_mode = (ext_attrs >> 16) & 0o170_000;
            if unix_mode != 0 && unix_mode != 0o100_000 {
                return Err(RocinError::Format(
                    "non-regular Unix file types forbidden in ZIP64".into(),
                ));
            }
            let lfh_32 = u32::from_le_bytes(h[42..46].try_into().unwrap());

            pos += 46;
            let fields_end = pos
                .checked_add(name_len)
                .and_then(|e| e.checked_add(extra_len))
                .and_then(|e| e.checked_add(comment_len))
                .ok_or_else(|| RocinError::Format("central directory field overflow".into()))?;
            if fields_end > cd_buf.len() {
                return Err(RocinError::Format(
                    "truncated central directory fields".into(),
                ));
            }
            let name = std::str::from_utf8(&cd_buf[pos..pos + name_len])
                .map_err(|_| RocinError::Format("non-UTF-8 ZIP entry name".into()))?
                .to_string();
            validate_entry_name(&name)?;
            if !seen_names.insert(name.clone()) {
                return Err(RocinError::Format(format!(
                    "duplicate ZIP entry in central directory: {name}"
                )));
            }
            let extra = &cd_buf[pos + name_len..pos + name_len + extra_len];
            pos = fields_end;

            let (uncomp_size, comp_size, lfh_offset) =
                parse_zip64_extra(extra, uncomp_32, comp_32, lfh_32)?;
            if uncomp_size != comp_size {
                return Err(RocinError::Format(
                    "Store entry compressed/uncompressed size mismatch".into(),
                ));
            }

            // Verify Local File Header at lfh_offset.
            if lfh_offset.checked_add(30).is_none_or(|end| end > cd_offset) {
                return Err(RocinError::Format("local file header out of bounds".into()));
            }
            inner.seek(SeekFrom::Start(lfh_offset))?;
            let mut lfh = [0u8; 30];
            inner.read_exact(&mut lfh)?;
            if u32::from_le_bytes(lfh[0..4].try_into().unwrap()) != SIG_LOCAL_FILE_HEADER {
                return Err(RocinError::Format("bad local file header signature".into()));
            }
            let lfh_flags = u16::from_le_bytes(lfh[6..8].try_into().unwrap());
            if (lfh_flags & !FLAG_UTF8) != 0 || lfh_flags != cd_flags {
                return Err(RocinError::Format(
                    "LFH general-purpose bit flags unsupported or mismatched with central directory"
                        .into(),
                ));
            }
            let lfh_method = u16::from_le_bytes(lfh[8..10].try_into().unwrap());
            if lfh_method != METHOD_STORE {
                return Err(RocinError::Format("LFH compression method != Store".into()));
            }
            let lfh_crc32 = u32::from_le_bytes(lfh[14..18].try_into().unwrap());
            if lfh_crc32 != crc32 {
                return Err(RocinError::Format(
                    "LFH CRC-32 mismatch with central directory".into(),
                ));
            }
            let lfh_comp_32 = u32::from_le_bytes(lfh[18..22].try_into().unwrap());
            let lfh_uncomp_32 = u32::from_le_bytes(lfh[22..26].try_into().unwrap());
            let lfh_name_len = u16::from_le_bytes(lfh[26..28].try_into().unwrap()) as u64;
            let lfh_extra_len = u16::from_le_bytes(lfh[28..30].try_into().unwrap()) as u64;
            if lfh_name_len != name.len() as u64 {
                return Err(RocinError::Format(
                    "LFH entry name length mismatch with central directory".into(),
                ));
            }
            let data_offset = lfh_offset
                .checked_add(30)
                .and_then(|o| o.checked_add(lfh_name_len))
                .and_then(|o| o.checked_add(lfh_extra_len))
                .ok_or_else(|| RocinError::Format("ZIP data_offset overflow".into()))?;
            let data_end = data_offset
                .checked_add(uncomp_size)
                .filter(|&end| end <= cd_offset)
                .ok_or_else(|| RocinError::Format("ZIP entry data out of bounds".into()))?;
            let mut lfh_name = vec![0u8; name.len()];
            inner.read_exact(&mut lfh_name)?;
            if lfh_name.as_slice() != name.as_bytes() {
                return Err(RocinError::Format(
                    "LFH entry name mismatch with central directory".into(),
                ));
            }
            let mut lfh_extra = vec![0u8; lfh_extra_len as usize];
            inner.read_exact(&mut lfh_extra)?;
            let (lfh_uncomp, lfh_comp, _) =
                parse_zip64_extra(&lfh_extra, lfh_uncomp_32, lfh_comp_32, 0)?;
            if lfh_uncomp != uncomp_size || lfh_comp != comp_size {
                return Err(RocinError::Format(
                    "LFH entry size mismatch with central directory".into(),
                ));
            }

            spans.push((lfh_offset, data_end));
            entries.push(ZipEntryInfo {
                name,
                crc32,
                size: uncomp_size,
                data_offset,
                local_header_offset: lfh_offset,
            });
        }

        if pos != cd_buf.len() {
            return Err(RocinError::Format(
                "trailing bytes in ZIP central directory".into(),
            ));
        }

        spans.sort_unstable_by_key(|&(start, _)| start);
        for pair in spans.windows(2) {
            if pair[0].1 > pair[1].0 {
                return Err(RocinError::Format(
                    "overlapping ZIP entry spans detected".into(),
                ));
            }
        }

        Ok(Self { inner, entries })
    }

    pub fn entries(&self) -> &[ZipEntryInfo] {
        &self.entries
    }

    pub fn find_entry(&self, name: &str) -> Option<&ZipEntryInfo> {
        self.entries.iter().find(|e| e.name == name)
    }

    /// Reads a bounded in-memory entry and strictly verifies its CRC-32.
    pub fn read_entry_bytes(&mut self, name: &str, max_bytes: usize) -> Result<Vec<u8>> {
        let info = self
            .find_entry(name)
            .ok_or_else(|| RocinError::Format(format!("missing ZIP entry: {name}")))?
            .clone();
        if info.size > max_bytes as u64 {
            return Err(RocinError::Format(format!(
                "ZIP entry {name} exceeds max_bytes {max_bytes}"
            )));
        }
        let alloc_len = info.size as usize;
        self.inner.seek(SeekFrom::Start(info.data_offset))?;
        let mut out = Vec::new();
        out.try_reserve_exact(alloc_len)
            .map_err(|_| RocinError::Format("ZIP entry allocation failed".into()))?;
        out.resize(alloc_len, 0u8);
        self.inner.read_exact(&mut out)?;
        let actual_crc = crc32fast::hash(&out);
        if actual_crc != info.crc32 {
            return Err(RocinError::Tampered(format!(
                "CRC-32 mismatch for ZIP entry {name}"
            )));
        }
        Ok(out)
    }

    /// Streams CRC-32 verification of an entry without buffering it in memory.
    pub fn verify_entry_crc(&mut self, name: &str) -> Result<bool> {
        let info = self
            .find_entry(name)
            .ok_or_else(|| RocinError::Format(format!("missing ZIP entry: {name}")))?
            .clone();
        self.inner.seek(SeekFrom::Start(info.data_offset))?;
        let mut hasher = crc32fast::Hasher::new();
        let mut buf = vec![0u8; 64 * 1024];
        let mut rem = info.size;
        while rem > 0 {
            let take = rem.min(buf.len() as u64) as usize;
            self.inner.read_exact(&mut buf[..take])?;
            hasher.update(&buf[..take]);
            rem -= take as u64;
        }
        Ok(hasher.finalize() == info.crc32)
    }

    pub fn into_inner(self) -> R {
        self.inner
    }
}

fn parse_zip64_extra(
    extra: &[u8],
    uncomp_32: u32,
    comp_32: u32,
    lfh_32: u32,
) -> Result<(u64, u64, u64)> {
    let mut uncomp = uncomp_32 as u64;
    let mut comp = comp_32 as u64;
    let mut lfh = lfh_32 as u64;
    let needs_z64 = uncomp_32 == u32::MAX || comp_32 == u32::MAX || lfh_32 == u32::MAX;
    let mut found_z64 = false;

    let mut i = 0usize;
    while i + 4 <= extra.len() {
        let tag = u16::from_le_bytes(extra[i..i + 2].try_into().unwrap());
        let sz = u16::from_le_bytes(extra[i + 2..i + 4].try_into().unwrap()) as usize;
        i += 4;
        if i.checked_add(sz).is_none_or(|end| end > extra.len()) {
            return Err(RocinError::Format("truncated ZIP extra field".into()));
        }
        if tag == ZIP64_EXTRA_TAG {
            if found_z64 {
                return Err(RocinError::Format(
                    "duplicate ZIP64 extra field block".into(),
                ));
            }
            found_z64 = true;
            let mut p = i;
            if uncomp_32 == u32::MAX {
                if p + 8 > i + sz {
                    return Err(RocinError::Format("truncated ZIP64 uncomp size".into()));
                }
                uncomp = u64::from_le_bytes(extra[p..p + 8].try_into().unwrap());
                p += 8;
            }
            if comp_32 == u32::MAX {
                if p + 8 > i + sz {
                    return Err(RocinError::Format("truncated ZIP64 comp size".into()));
                }
                comp = u64::from_le_bytes(extra[p..p + 8].try_into().unwrap());
                p += 8;
            }
            if lfh_32 == u32::MAX {
                if p + 8 > i + sz {
                    return Err(RocinError::Format("truncated ZIP64 LFH offset".into()));
                }
                lfh = u64::from_le_bytes(extra[p..p + 8].try_into().unwrap());
                p += 8;
            }
            if p != i + sz {
                return Err(RocinError::Format(
                    "unexpected trailing bytes in ZIP64 extra field".into(),
                ));
            }
        }
        i += sz;
    }
    if i != extra.len() {
        return Err(RocinError::Format(
            "trailing malformed bytes in ZIP extra field".into(),
        ));
    }

    if needs_z64 && !found_z64 {
        return Err(RocinError::Format(
            "ZIP64 sentinel present without ZIP64 extra field".into(),
        ));
    }
    Ok((uncomp, comp, lfh))
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    #[test]
    fn zip64_store_roundtrip_and_tamper_detection() {
        let mut raw = Vec::new();
        let mut w = Zip64Writer::new(Cursor::new(&mut raw));
        w.write_bytes_entry("manifest.json", br#"{"v":1}"#).unwrap();
        w.write_bytes_entry("capsule.rtime", &[0xA5u8; 4096])
            .unwrap();
        let _ = w.finish().unwrap();

        let mut r = Zip64Reader::open(Cursor::new(&raw)).unwrap();
        assert_eq!(r.entries().len(), 2);
        assert_eq!(
            r.read_entry_bytes("manifest.json", 1024).unwrap(),
            br#"{"v":1}"#
        );
        assert_eq!(
            r.read_entry_bytes("capsule.rtime", 8192).unwrap(),
            vec![0xA5u8; 4096]
        );
        assert!(r.verify_entry_crc("capsule.rtime").unwrap());

        // Flip one byte inside capsule.rtime data -> CRC mismatch.
        let off = r.find_entry("capsule.rtime").unwrap().data_offset as usize;
        raw[off + 100] ^= 0x01;
        let mut r2 = Zip64Reader::open(Cursor::new(&raw)).unwrap();
        assert!(!r2.verify_entry_crc("capsule.rtime").unwrap());
        assert!(r2.read_entry_bytes("capsule.rtime", 8192).is_err());
    }

    #[test]
    fn rejects_path_traversal_names() {
        let mut raw = Vec::new();
        let mut w = Zip64Writer::new(Cursor::new(&mut raw));
        assert!(w.write_bytes_entry("../evil.txt", b"x").is_err());
        assert!(w.write_bytes_entry("/abs.txt", b"x").is_err());
        assert!(w.write_bytes_entry("a\\b.txt", b"x").is_err());
    }
}
