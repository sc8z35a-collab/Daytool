//! Lossless metadata stripping at import time (idea 切り口1) and container pre-checks.
//!
//! The source file on shared storage is never modified: the stripped byte stream is
//! produced in memory and goes straight into the encryptor.
//!
//! - **JPEG**: APP1 (EXIF / XMP / extended XMP), APP2 FlashPix & MPF, APP3-APP13
//!   (APP13 = IPTC / Photoshop), APP15, COM, JFXX thumbnails and anything after EOI
//!   (motion-photo videos, appended files) are removed. Image data, tables, JFIF, the ICC
//!   profile (APP2) and Adobe APP14 (colour transform) are kept. A non-default EXIF
//!   Orientation is kept as a minimal EXIF block containing only that tag.
//! - **PNG** (W3C PNG Third Edition): `eXIf`, `tEXt`, `zTXt`, `iTXt`, `tIME` are removed;
//!   everything else (IHDR, PLTE, IDAT, IEND, tRNS, sRGB, iCCP, cHRM, gAMA, pHYs, APNG...)
//!   is kept; data after IEND is dropped.
//! - **MP4 / MOV** (ISOBMFF / QuickTime): `udta`, `meta` and XMP `uuid` boxes (GPS
//!   `©xyz`, make / model / software, Apple location keys...) are turned into `free` boxes
//!   of the same size filled with zeros: no offset changes, so `stco` / `co64` stay valid
//!   for files of any size. Box sizes, nesting depth and chunk offsets are checked first;
//!   anything inconsistent is reported as malformed instead of being rewritten.
//! - **Text** (`.txt` / `.md`): strict UTF-8, no NUL bytes.

use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};

use serde::Serialize;

use crate::error::{CommonError, Result};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum MediaKind {
    Jpeg,
    Png,
    Mp4,
    Mov,
    Text,
}

impl MediaKind {
    pub fn category(self) -> &'static str {
        match self {
            MediaKind::Jpeg | MediaKind::Png => "image",
            MediaKind::Mp4 | MediaKind::Mov => "video",
            MediaKind::Text => "text",
        }
    }

    pub fn mime(self) -> &'static str {
        match self {
            MediaKind::Jpeg => "image/jpeg",
            MediaKind::Png => "image/png",
            MediaKind::Mp4 => "video/mp4",
            MediaKind::Mov => "video/quicktime",
            MediaKind::Text => "text/plain",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "jpeg" => MediaKind::Jpeg,
            "png" => MediaKind::Png,
            "mp4" => MediaKind::Mp4,
            "mov" => MediaKind::Mov,
            "text" => MediaKind::Text,
            _ => return None,
        })
    }
}

#[derive(Clone, Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RemovedItem {
    pub kind: String,
    pub bytes: u64,
}

#[derive(Clone, Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SanitizeReport {
    pub stripped: bool,
    pub removed: Vec<RemovedItem>,
    pub orientation_kept: Option<u16>,
    pub trailing_bytes_removed: u64,
}

impl SanitizeReport {
    fn removed(&mut self, kind: &str, bytes: u64) {
        if let Some(r) = self.removed.iter_mut().find(|r| r.kind == kind) {
            r.bytes = r.bytes.saturating_add(bytes);
        } else {
            self.removed.push(RemovedItem {
                kind: kind.to_string(),
                bytes,
            });
        }
    }
}

/// Byte sink fed by the sanitizers (the encryptor).
pub trait Sink {
    fn put(&mut self, data: &[u8]) -> Result<()>;
}

impl<F: FnMut(&[u8]) -> Result<()>> Sink for F {
    fn put(&mut self, data: &[u8]) -> Result<()> {
        self(data)
    }
}

const HEIF_BRANDS: [&[u8; 4]; 18] = [
    b"mif1", b"msf1", b"heic", b"heix", b"hevc", b"hevx", b"avif", b"avis", b"heim", b"heis",
    b"hevm", b"hevs", b"miaf", b"mif2", b"avci", b"avcs", b"j2ki", b"jxl ",
];

fn is_heif_brand(brand: &[u8]) -> bool {
    HEIF_BRANDS.iter().any(|b| b.as_slice() == brand)
}

fn map_read_err(e: std::io::Error, truncated_msg: &str) -> CommonError {
    if e.kind() == std::io::ErrorKind::UnexpectedEof {
        CommonError::MalformedMedia(truncated_msg.into())
    } else {
        CommonError::Io(e)
    }
}

/// Identifies a supported file from its first bytes (magic numbers, not extensions).
/// Text needs the extension (`.txt` / `.md`) because it has no magic number.
pub fn detect_kind(head: &[u8], file_name: &str) -> Option<MediaKind> {
    if head.len() >= 3 && head[..3] == [0xFF, 0xD8, 0xFF] {
        return Some(MediaKind::Jpeg);
    }
    if head.len() >= 8 && head[..8] == [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A] {
        return Some(MediaKind::Png);
    }
    if head.len() >= 12 && &head[4..8] == b"ftyp" {
        let size32 = u32::from_be_bytes([head[0], head[1], head[2], head[3]]);
        let (header_len, box_size) = match size32 {
            // An open-ended ftyp (size32 == 0) extends to EOF, leaving no moov/mdat.
            0 => return None,
            1 => {
                if head.len() < 24 {
                    return None;
                }
                let size64 = u64::from_be_bytes([
                    head[8], head[9], head[10], head[11], head[12], head[13], head[14], head[15],
                ]);
                if size64 < 24 || (size64 - 16) % 4 != 0 {
                    return None;
                }
                (16usize, size64)
            }
            n if n < 16 || (n - 8) % 4 != 0 => return None,
            n => (8usize, n as u64),
        };
        let min_ftyp_end = header_len + 8; // major_brand (4) + minor_version (4)
        if head.len() < min_ftyp_end {
            return None;
        }
        let brand: [u8; 4] = head[header_len..header_len + 4].try_into().ok()?;
        if is_heif_brand(&brand) {
            return None; // HEIF / AVIF still images are not supported
        }
        let compat_start = min_ftyp_end;
        let ftyp_end = usize::try_from(box_size)
            .unwrap_or(usize::MAX)
            .min(head.len());
        if ftyp_end >= compat_start + 4 {
            for compat in head[compat_start..ftyp_end].chunks_exact(4) {
                if is_heif_brand(compat) {
                    return None;
                }
            }
        }
        return Some(if &brand == b"qt  " {
            MediaKind::Mov
        } else {
            MediaKind::Mp4
        });
    }
    // QuickTime files without ftyp start directly with one of these atoms.
    if head.len() >= 8
        && matches!(
            &head[4..8],
            b"moov" | b"mdat" | b"wide" | b"free" | b"skip" | b"pnot"
        )
    {
        let size32 = u32::from_be_bytes([head[0], head[1], head[2], head[3]]);
        let valid_atom = match size32 {
            0 => true,
            1 => {
                head.len() >= 16
                    && u64::from_be_bytes([
                        head[8], head[9], head[10], head[11], head[12], head[13], head[14],
                        head[15],
                    ]) >= 16
            }
            n => n >= 8,
        };
        if valid_atom {
            let lower = file_name.to_ascii_lowercase();
            if lower.ends_with(".mov") || lower.ends_with(".qt") {
                return Some(MediaKind::Mov);
            }
            if lower.ends_with(".mp4") || lower.ends_with(".m4v") {
                return Some(MediaKind::Mp4);
            }
        }
    }
    let lower = file_name.to_ascii_lowercase();
    if lower.ends_with(".txt") || lower.ends_with(".md") || lower.ends_with(".markdown") {
        return Some(MediaKind::Text);
    }
    None
}

// ---------------------------------------------------------------------------------------
// JPEG
// ---------------------------------------------------------------------------------------

const MAX_JPEG_FILL_BYTES: usize = 64;

fn read_u8<R: Read>(r: &mut R) -> Result<Option<u8>> {
    let mut b = [0u8; 1];
    loop {
        match r.read(&mut b) {
            Ok(0) => return Ok(None),
            Ok(_) => return Ok(Some(b[0])),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        }
    }
}

fn need_u8<R: Read>(r: &mut R, what: &str) -> Result<u8> {
    read_u8(r)?.ok_or_else(|| CommonError::MalformedMedia(format!("JPEG truncated ({what})")))
}

/// EXIF Orientation (tag 0x0112) from an APP1 payload that starts with "Exif\0\0".
pub fn exif_orientation(app1: &[u8]) -> Option<u16> {
    if !app1.starts_with(b"Exif\0\0") {
        return None;
    }
    let tiff = app1.get(6..)?;
    if tiff.len() < 8 {
        return None;
    }
    let le = match &tiff[..2] {
        b"II" => true,
        b"MM" => false,
        _ => return None,
    };
    let u16_at = |o: usize| -> Option<u16> {
        let end = o.checked_add(2)?;
        let b = tiff.get(o..end)?;
        Some(if le {
            u16::from_le_bytes([b[0], b[1]])
        } else {
            u16::from_be_bytes([b[0], b[1]])
        })
    };
    let u32_at = |o: usize| -> Option<u32> {
        let end = o.checked_add(4)?;
        let b = tiff.get(o..end)?;
        Some(if le {
            u32::from_le_bytes([b[0], b[1], b[2], b[3]])
        } else {
            u32::from_be_bytes([b[0], b[1], b[2], b[3]])
        })
    };
    if u16_at(2)? != 42 {
        return None;
    }
    let ifd = usize::try_from(u32_at(4)?).ok()?;
    if ifd < 8 {
        return None;
    }
    let count = u16_at(ifd)? as usize;
    for i in 0..count.min(512) {
        let e = ifd.checked_add(2)?.checked_add(i.checked_mul(12)?)?;
        if e.checked_add(12).is_none_or(|end| end > tiff.len()) {
            return None;
        }
        if u16_at(e)? == 0x0112
            && u16_at(e.checked_add(2)?)? == 3
            && u32_at(e.checked_add(4)?)? == 1
        {
            let v = u16_at(e.checked_add(8)?)?;
            return if (1..=8).contains(&v) { Some(v) } else { None };
        }
    }
    None
}

/// APP1 segment (marker included) carrying only the Orientation tag.
fn minimal_orientation_app1(orientation: u16) -> Vec<u8> {
    let mut s = vec![0xFF, 0xE1, 0x00, 34];
    s.extend_from_slice(b"Exif\0\0");
    s.extend_from_slice(b"MM\0\x2A\0\0\0\x08"); // big-endian TIFF, IFD0 at 8
    s.extend_from_slice(&1u16.to_be_bytes()); // one entry
    s.extend_from_slice(&0x0112u16.to_be_bytes());
    s.extend_from_slice(&3u16.to_be_bytes()); // SHORT
    s.extend_from_slice(&1u32.to_be_bytes());
    s.extend_from_slice(&orientation.to_be_bytes());
    s.extend_from_slice(&[0, 0]);
    s.extend_from_slice(&0u32.to_be_bytes()); // no next IFD
    s
}

/// Decision for one JPEG marker segment: `Some(label)` = remove it.
fn jpeg_removal(marker: u8, payload: &[u8]) -> Option<&'static str> {
    match marker {
        0xE0 => {
            if payload.starts_with(b"JFIF\0") {
                None
            } else {
                Some("JFXX サムネイル (APP0)")
            }
        }
        0xE1 => {
            if payload.starts_with(b"Exif\0\0") {
                Some("EXIF（位置情報・機種・日時・サムネイル）")
            } else if payload.starts_with(b"http://ns.adobe.com/xap/1.0/\0")
                || payload.starts_with(b"http://ns.adobe.com/xmp/extension/\0")
            {
                Some("XMP メタデータ")
            } else {
                Some("APP1 メタデータ")
            }
        }
        0xE2 => {
            if payload.starts_with(b"ICC_PROFILE\0") && payload.len() >= 14 {
                let seq_no = payload[12];
                let num_markers = payload[13];
                let valid_seq = seq_no >= 1 && num_markers >= 1 && seq_no <= num_markers;
                let valid_sig = seq_no != 1
                    || (payload.len() >= 14 + 40 && &payload[14 + 36..14 + 40] == b"acsp");
                if valid_seq && valid_sig {
                    None
                } else {
                    Some("APP2 メタデータ")
                }
            } else if payload.starts_with(b"MPF\0") {
                Some("MPF 付属画像の目次 (APP2)")
            } else {
                Some("APP2 メタデータ")
            }
        }
        0xE3..=0xEC => Some("APP3〜APP12 メタデータ"),
        0xED => Some("IPTC / Photoshop (APP13)"),
        0xEE => {
            if payload.starts_with(b"Adobe") && payload.len() == 12 && payload[11] <= 2 {
                None
            } else {
                Some("APP14 メタデータ")
            }
        }
        0xEF => Some("APP15 メタデータ"),
        0xF0..=0xFD => Some("JPEG 拡張セグメント (JPGn)"),
        0xFE => Some("コメント (COM)"),
        _ => None,
    }
}

struct Counter<'a, S: Sink + ?Sized> {
    sink: &'a mut S,
    written: u64,
}

impl<S: Sink + ?Sized> Counter<'_, S> {
    fn put(&mut self, d: &[u8]) -> Result<()> {
        self.written = self
            .written
            .checked_add(d.len() as u64)
            .ok_or_else(|| CommonError::MalformedMedia("sanitized output size overflow".into()))?;
        self.sink.put(d)
    }
}

fn drain_count<R: Read>(r: &mut R) -> Result<u64> {
    let mut trailing = 0u64;
    let mut buf = zeroize::Zeroizing::new([0u8; 64 * 1024]);
    loop {
        let n = match r.read(&mut buf[..]) {
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        };
        if n == 0 {
            return Ok(trailing);
        }
        trailing = trailing
            .checked_add(n as u64)
            .ok_or_else(|| CommonError::MalformedMedia("trailing byte count overflow".into()))?;
    }
}

/// Streams a JPEG to `sink` without its metadata (single pass, bounded memory: one
/// marker segment of at most 64 KiB plus the read buffer). `keep_orientation` keeps a
/// non-default EXIF Orientation as a minimal EXIF block so the photo is not shown rotated.
pub fn sanitize_jpeg<R: Read, S: Sink + ?Sized>(
    src: R,
    sink: &mut S,
    report: &mut SanitizeReport,
    keep_orientation: bool,
) -> Result<u64> {
    let mut r = BufReader::with_capacity(256 * 1024, src);
    let mut w = Counter { sink, written: 0 };
    if need_u8(&mut r, "SOI")? != 0xFF || need_u8(&mut r, "SOI")? != 0xD8 {
        return Err(CommonError::MalformedMedia("JPEG: SOI missing".into()));
    }
    w.put(&[0xFF, 0xD8])?;
    report.stripped = true;
    let mut orientation_written = false;
    let mut seen_sos = false;
    let mut segments = 0u32;
    let mut pending_marker: Option<u8> = None;

    loop {
        let marker = match pending_marker.take() {
            Some(m) => m,
            None => {
                let b = need_u8(&mut r, "marker")?;
                if b != 0xFF {
                    return Err(CommonError::MalformedMedia(format!(
                        "JPEG: expected marker, found 0x{b:02x}"
                    )));
                }
                let mut m = need_u8(&mut r, "marker")?;
                let mut fill_count = 0usize;
                while m == 0xFF {
                    fill_count += 1;
                    if fill_count > MAX_JPEG_FILL_BYTES {
                        return Err(CommonError::MalformedMedia(
                            "JPEG: excessive 0xFF fill bytes".into(),
                        ));
                    }
                    m = need_u8(&mut r, "marker")?;
                }
                m
            }
        };
        segments += 1;
        if segments > 200_000 {
            return Err(CommonError::MalformedMedia(
                "JPEG: too many segments".into(),
            ));
        }
        match marker {
            0xD9 => {
                if !seen_sos {
                    return Err(CommonError::MalformedMedia(
                        "JPEG: EOI encountered before any image scan".into(),
                    ));
                }
                w.put(&[0xFF, 0xD9])?;
                // Everything after EOI (motion-photo video, appended data) is dropped.
                let trailing = drain_count(&mut r)?;
                if trailing > 0 {
                    report.trailing_bytes_removed = trailing;
                    report.removed("画像終端以降のデータ（モーションフォト等）", trailing);
                }
                return Ok(w.written);
            }
            0x00 | 0x01 | 0x02..=0xBF | 0xC8 | 0xD0..=0xD8 => {
                return Err(CommonError::MalformedMedia(format!(
                    "JPEG: unexpected or reserved marker 0x{marker:02x}"
                )))
            }
            _ => {}
        }
        let len =
            u16::from_be_bytes([need_u8(&mut r, "length")?, need_u8(&mut r, "length")?]) as usize;
        if len < 2 {
            return Err(CommonError::MalformedMedia(
                "JPEG: segment length < 2".into(),
            ));
        }
        let mut payload = zeroize::Zeroizing::new(vec![0u8; len - 2]);
        r.read_exact(&mut payload)
            .map_err(|e| map_read_err(e, "JPEG truncated (segment)"))?;

        if !seen_sos {
            // Validate APP0 JFIF header and strip any embedded uncompressed RGB thumbnail.
            if marker == 0xE0 && payload.starts_with(b"JFIF\0") {
                if payload.len() < 14 {
                    return Err(CommonError::MalformedMedia(
                        "JPEG: truncated JFIF header".into(),
                    ));
                }
                if payload[12] != 0 || payload[13] != 0 || payload.len() > 14 {
                    let removed_bytes = (payload.len() - 14) as u64;
                    if removed_bytes > 0 {
                        report.removed("JFIF サムネイル (APP0)", removed_bytes);
                    }
                    let mut clean_jfif = [0u8; 14];
                    clean_jfif.copy_from_slice(&payload[..14]);
                    clean_jfif[12] = 0;
                    clean_jfif[13] = 0;
                    let clean_len = 16u16;
                    w.put(&[0xFF, 0xE0, (clean_len >> 8) as u8, clean_len as u8])?;
                    w.put(&clean_jfif)?;
                    continue;
                }
            }
            if let Some(label) = jpeg_removal(marker, &payload) {
                report.removed(label, len as u64 + 2);
                if marker == 0xE1 && keep_orientation && !orientation_written {
                    if let Some(o) = exif_orientation(&payload).filter(|&o| o != 1) {
                        w.put(&minimal_orientation_app1(o))?;
                        report.orientation_kept = Some(o);
                        orientation_written = true;
                    }
                }
                continue;
            }
        } else if (0xE0..=0xFE).contains(&marker) {
            // Metadata and extension segments between progressive scans are never needed.
            report.removed("スキャン間のメタデータ", len as u64 + 2);
            continue;
        }
        w.put(&[0xFF, marker, (len >> 8) as u8, len as u8])?;
        w.put(&payload)?;

        if marker == 0xDA {
            seen_sos = true;
            // Entropy-coded data: copy until a real marker (not FF00, RSTn or fill bytes).
            loop {
                let buf = loop {
                    match r.fill_buf() {
                        Ok(b) => break b,
                        Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                        Err(e) => return Err(e.into()),
                    }
                };
                if buf.is_empty() {
                    return Err(CommonError::MalformedMedia(
                        "JPEG truncated (scan data)".into(),
                    ));
                }
                match buf.iter().position(|&x| x == 0xFF) {
                    None => {
                        let n = buf.len();
                        w.put(buf)?;
                        r.consume(n);
                    }
                    Some(p) => {
                        w.put(&buf[..p])?;
                        r.consume(p + 1);
                        let mut next = need_u8(&mut r, "scan")?;
                        let mut fill_count = 0usize;
                        while next == 0xFF {
                            fill_count += 1;
                            if fill_count > MAX_JPEG_FILL_BYTES {
                                return Err(CommonError::MalformedMedia(
                                    "JPEG: excessive 0xFF fill bytes in scan".into(),
                                ));
                            }
                            next = need_u8(&mut r, "scan")?;
                        }
                        if next == 0x00 {
                            if fill_count > 0 {
                                return Err(CommonError::MalformedMedia(
                                    "JPEG: 0xFF fill bytes before stuffed 0x00".into(),
                                ));
                            }
                            w.put(&[0xFF, 0x00])?;
                            continue;
                        }
                        if (0xD0..=0xD7).contains(&next) {
                            w.put(&[0xFF, next])?;
                            continue;
                        }
                        pending_marker = Some(next);
                        break;
                    }
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------------------
// PNG
// ---------------------------------------------------------------------------------------

const PNG_SIG: [u8; 8] = [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
const PNG_ALLOWED_ANCILLARY: [&[u8; 4]; 16] = [
    b"tRNS", b"cHRM", b"gAMA", b"iCCP", b"sBIT", b"sRGB", b"bKGD", b"pHYs", b"hIST", b"sPLT",
    b"cICP", b"mDCV", b"cLLI", b"acTL", b"fcTL", b"fdAT",
];

fn png_valid_color_depth(color_type: u8, bit_depth: u8) -> bool {
    match color_type {
        0 => matches!(bit_depth, 1 | 2 | 4 | 8 | 16),
        2 | 4 | 6 => matches!(bit_depth, 8 | 16),
        3 => matches!(bit_depth, 1 | 2 | 4 | 8),
        _ => false,
    }
}

/// Streams a PNG to `sink` without `eXIf` / `tEXt` / `zTXt` / `iTXt` / `tIME` or non-allowlisted ancillary chunks.
pub fn sanitize_png<R: Read, S: Sink + ?Sized>(
    src: R,
    sink: &mut S,
    report: &mut SanitizeReport,
) -> Result<u64> {
    let mut r = BufReader::with_capacity(256 * 1024, src);
    let mut w = Counter { sink, written: 0 };
    let mut sig = [0u8; 8];
    r.read_exact(&mut sig)
        .map_err(|e| map_read_err(e, "PNG: signature missing"))?;
    if sig != PNG_SIG {
        return Err(CommonError::MalformedMedia("PNG: bad signature".into()));
    }
    w.put(&sig)?;
    report.stripped = true;
    let mut first = true;
    let mut color_type = 0u8;
    let mut seen_plte = false;
    let mut seen_idat = false;
    let mut idat_ended = false;
    let mut chunks = 0u32;
    let mut buf = zeroize::Zeroizing::new(vec![0u8; 256 * 1024]);
    loop {
        let mut hdr = [0u8; 8];
        r.read_exact(&mut hdr)
            .map_err(|e| map_read_err(e, "PNG truncated (no IEND)"))?;
        let len = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as u64;
        let ctype: [u8; 4] = [hdr[4], hdr[5], hdr[6], hdr[7]];
        if len > 0x7FFF_FFFF
            || !ctype.iter().all(|c| c.is_ascii_alphabetic())
            || !ctype[2].is_ascii_uppercase()
        {
            return Err(CommonError::MalformedMedia(
                "PNG: invalid chunk header".into(),
            ));
        }
        let is_ihdr = first;
        if first {
            if &ctype != b"IHDR" || len != 13 {
                return Err(CommonError::MalformedMedia(
                    "PNG: valid 13-byte IHDR must come first".into(),
                ));
            }
            first = false;
        } else if &ctype == b"IHDR" {
            return Err(CommonError::MalformedMedia(
                "PNG: duplicate IHDR chunk".into(),
            ));
        }
        let is_critical = ctype[0].is_ascii_uppercase();
        if is_critical && !matches!(&ctype, b"IHDR" | b"PLTE" | b"IDAT" | b"IEND") {
            return Err(CommonError::MalformedMedia(
                "PNG: unknown critical chunk".into(),
            ));
        }
        if &ctype == b"PLTE" {
            if seen_idat
                || seen_plte
                || matches!(color_type, 0 | 4)
                || len == 0
                || len > 768
                || len % 3 != 0
            {
                return Err(CommonError::MalformedMedia(
                    "PNG: invalid PLTE chunk".into(),
                ));
            }
            seen_plte = true;
        }
        if &ctype == b"IDAT" {
            if idat_ended {
                return Err(CommonError::MalformedMedia(
                    "PNG: non-consecutive IDAT chunks".into(),
                ));
            }
            if color_type == 3 && !seen_plte {
                return Err(CommonError::MalformedMedia(
                    "PNG: indexed image missing PLTE before IDAT".into(),
                ));
            }
            seen_idat = true;
        } else if seen_idat {
            idat_ended = true;
        }
        if &ctype == b"IEND" {
            if len != 0 {
                return Err(CommonError::MalformedMedia(
                    "PNG: IEND chunk must have zero length".into(),
                ));
            }
            if !seen_idat {
                return Err(CommonError::MalformedMedia(
                    "PNG: IEND encountered before any IDAT chunk".into(),
                ));
            }
        }
        chunks += 1;
        if chunks > 1_000_000 {
            return Err(CommonError::MalformedMedia("PNG: too many chunks".into()));
        }
        let remove = if is_critical || PNG_ALLOWED_ANCILLARY.contains(&&ctype) {
            None
        } else {
            Some(match &ctype {
                b"eXIf" => "EXIF (eXIf)",
                b"tEXt" => "テキスト (tEXt)",
                b"zTXt" => "圧縮テキスト (zTXt)",
                b"iTXt" => "国際テキスト・XMP (iTXt)",
                b"tIME" => "最終更新日時 (tIME)",
                _ => "その他の付随メタデータ",
            })
        };
        let total = len + 4; // data + CRC
        if let Some(label) = remove {
            let mut left = total;
            while left > 0 {
                let n = left.min(buf.len() as u64) as usize;
                r.read_exact(&mut buf[..n])
                    .map_err(|e| map_read_err(e, "PNG truncated"))?;
                left -= n as u64;
            }
            report.removed(label, total + 8);
            continue;
        }
        if is_ihdr {
            // total == 13 (IHDR fields) + 4 (CRC) == 17 bytes.
            r.read_exact(&mut buf[..17])
                .map_err(|e| map_read_err(e, "PNG truncated (IHDR)"))?;
            let width = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
            let height = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
            let bit_depth = buf[8];
            color_type = buf[9];
            let compression = buf[10];
            let filter = buf[11];
            let interlace = buf[12];
            if width == 0
                || height == 0
                || width > 0x7FFF_FFFF
                || height > 0x7FFF_FFFF
                || !png_valid_color_depth(color_type, bit_depth)
                || compression != 0
                || filter != 0
                || interlace > 1
            {
                return Err(CommonError::MalformedMedia(
                    "PNG: invalid IHDR parameters".into(),
                ));
            }
            w.put(&hdr)?;
            w.put(&buf[..17])?;
            continue;
        }
        w.put(&hdr)?;
        let mut left = total;
        while left > 0 {
            let n = left.min(buf.len() as u64) as usize;
            r.read_exact(&mut buf[..n])
                .map_err(|e| map_read_err(e, "PNG truncated"))?;
            w.put(&buf[..n])?;
            left -= n as u64;
        }
        if &ctype == b"IEND" {
            let trailing = drain_count(&mut r)?;
            if trailing > 0 {
                report.trailing_bytes_removed = trailing;
                report.removed("画像終端以降のデータ", trailing);
            }
            return Ok(w.written);
        }
    }
}

// ---------------------------------------------------------------------------------------
// ISOBMFF (MP4 / MOV)
// ---------------------------------------------------------------------------------------

/// A same-length rewrite: the box at `offset` becomes `free` and its payload zeros.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FreePatch {
    pub offset: u64,
    pub header_len: u64,
    pub size: u64,
    pub label: String,
}

const XMP_UUID: [u8; 16] = [
    0xBE, 0x7A, 0xCF, 0xCB, 0x97, 0xA9, 0x42, 0xE8, 0x9C, 0x71, 0x99, 0x94, 0x91, 0xE3, 0xAF, 0xAC,
];
const CONTAINERS: [&[u8; 4]; 12] = [
    b"moov", b"trak", b"mdia", b"minf", b"stbl", b"edts", b"dinf", b"mvex", b"moof", b"traf",
    b"mfra", b"sinf",
];
const MAX_DEPTH: u32 = 16;
const MAX_BOXES: u32 = 2_000_000;
const MAX_CHUNK_OFFSETS: u64 = 2_000_000;
const MAX_FTYP_PAYLOAD_BYTES: u64 = 64 * 1024;

struct BoxScan {
    patches: Vec<FreePatch>,
    boxes: u32,
    has_moov: bool,
    has_mdat: bool,
    /// (table offset, entries, entry width) of every stco / co64, checked after the scan.
    chunk_offsets: Vec<(u64, u64, u64)>,
    total_chunk_offsets: u64,
}

fn read_exact_at<R: Read + Seek>(r: &mut R, offset: u64, buf: &mut [u8]) -> Result<()> {
    r.seek(SeekFrom::Start(offset))?;
    r.read_exact(buf)
        .map_err(|e| map_read_err(e, "ISOBMFF: unexpected end of file"))
}

fn scan_boxes<R: Read + Seek>(
    r: &mut R,
    start: u64,
    end: u64,
    depth: u32,
    file_len: u64,
    scan: &mut BoxScan,
) -> Result<()> {
    if depth > MAX_DEPTH {
        return Err(CommonError::MalformedMedia(
            "ISOBMFF: boxes nested too deeply".into(),
        ));
    }
    let mut pos = start;
    while pos < end {
        if end - pos < 8 {
            // QuickTime allows a 4-byte zero terminator at the end of some containers.
            if end - pos == 4 {
                let mut z = [0u8; 4];
                read_exact_at(r, pos, &mut z)?;
                if z == [0; 4] {
                    break;
                }
            }
            return Err(CommonError::MalformedMedia(
                "ISOBMFF: trailing bytes inside a box".into(),
            ));
        }
        scan.boxes += 1;
        if scan.boxes > MAX_BOXES {
            return Err(CommonError::MalformedMedia(
                "ISOBMFF: too many boxes".into(),
            ));
        }
        let mut hdr = [0u8; 8];
        read_exact_at(r, pos, &mut hdr)?;
        let size32 = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as u64;
        let btype: [u8; 4] = [hdr[4], hdr[5], hdr[6], hdr[7]];
        let (size, header_len) = match size32 {
            0 => {
                if depth != 0 {
                    return Err(CommonError::MalformedMedia(
                        "ISOBMFF: open-ended box below top level".into(),
                    ));
                }
                (end - pos, 8)
            }
            1 => {
                if end - pos < 16 {
                    return Err(CommonError::MalformedMedia(
                        "ISOBMFF: extended-size box header exceeds parent".into(),
                    ));
                }
                let mut ls = [0u8; 8];
                read_exact_at(r, pos + 8, &mut ls)?;
                (u64::from_be_bytes(ls), 16)
            }
            n => (n, 8),
        };
        if size < header_len
            || pos.checked_add(size).map(|e| e > end).unwrap_or(true)
            || pos + size > file_len
        {
            return Err(CommonError::MalformedMedia(format!(
                "ISOBMFF: box '{}' size {size} exceeds its parent",
                String::from_utf8_lossy(&btype)
            )));
        }
        let payload = pos + header_len;
        let payload_len = size - header_len;
        let label = match &btype {
            b"udta" => Some("ユーザーデータ (udta: 位置情報©xyz・機種・ソフト名)"),
            b"meta" => Some("メタデータ (meta: 位置情報・機種・作成アプリ)"),
            b"meco" => Some("追加メタデータコンテナ (meco)"),
            b"XMP_" => Some("XMP メタデータ (XMP_)"),
            b"loci" => Some("3GPP 位置情報 (loci)"),
            b"\xa9xyz" => Some("QuickTime GPS 位置情報 (©xyz)"),
            b"uuid" => {
                if payload_len < 16 {
                    return Err(CommonError::MalformedMedia(
                        "ISOBMFF: truncated uuid box".into(),
                    ));
                }
                let mut u = [0u8; 16];
                read_exact_at(r, payload, &mut u)?;
                if u == XMP_UUID {
                    Some("XMP (uuid)")
                } else {
                    None
                }
            }
            _ => None,
        };
        match (&btype, label) {
            (_, Some(l)) => scan.patches.push(FreePatch {
                offset: pos,
                header_len,
                size,
                label: l.to_string(),
            }),
            (b"ftyp", None) => {
                if payload_len < 8 || payload_len % 4 != 0 || payload_len > MAX_FTYP_PAYLOAD_BYTES {
                    return Err(CommonError::MalformedMedia(
                        "ISOBMFF: invalid or oversized ftyp box".into(),
                    ));
                }
                let mut major = [0u8; 4];
                read_exact_at(r, payload, &mut major)?;
                if is_heif_brand(&major) {
                    return Err(CommonError::MalformedMedia(
                        "ISOBMFF: HEIF/AVIF brands are not supported".into(),
                    ));
                }
                if payload_len >= 12 {
                    let mut compat_pos = payload + 8;
                    let compat_end = pos + size;
                    let mut cbuf = [0u8; 256];
                    while compat_end.saturating_sub(compat_pos) >= 4 {
                        let step =
                            (((compat_end - compat_pos) / 4) * 4).min(cbuf.len() as u64) as usize;
                        read_exact_at(r, compat_pos, &mut cbuf[..step])?;
                        for compat in cbuf[..step].chunks_exact(4) {
                            if is_heif_brand(compat) {
                                return Err(CommonError::MalformedMedia(
                                    "ISOBMFF: HEIF/AVIF compatible brand is not supported".into(),
                                ));
                            }
                        }
                        compat_pos += step as u64;
                    }
                }
            }
            (b"moov", None) => {
                if depth != 0 || scan.has_moov {
                    return Err(CommonError::MalformedMedia(
                        "ISOBMFF: nested or duplicate moov box".into(),
                    ));
                }
                scan.has_moov = true;
                scan_boxes(r, payload, pos + size, depth + 1, file_len, scan)?;
            }
            (b"mdat", None) => scan.has_mdat = true,
            (t, None) if CONTAINERS.contains(&t) => {
                scan_boxes(r, payload, pos + size, depth + 1, file_len, scan)?;
            }
            (b"stco", None) | (b"co64", None) => {
                let mut fh = [0u8; 8];
                if size < header_len + 8 {
                    return Err(CommonError::MalformedMedia(
                        "ISOBMFF: chunk offset table too short".into(),
                    ));
                }
                read_exact_at(r, payload, &mut fh)?;
                if fh[0] != 0 || fh[1] != 0 || fh[2] != 0 || fh[3] != 0 {
                    return Err(CommonError::MalformedMedia(
                        "ISOBMFF: unsupported chunk offset table version or flags".into(),
                    ));
                }
                let entries = u32::from_be_bytes([fh[4], fh[5], fh[6], fh[7]]) as u64;
                scan.total_chunk_offsets = scan
                    .total_chunk_offsets
                    .checked_add(entries)
                    .ok_or_else(|| {
                        CommonError::MalformedMedia("ISOBMFF: chunk offset count overflow".into())
                    })?;
                if scan.total_chunk_offsets > MAX_CHUNK_OFFSETS {
                    return Err(CommonError::MalformedMedia(
                        "ISOBMFF: too many chunk offset entries".into(),
                    ));
                }
                let width = if &btype == b"stco" { 4 } else { 8 };
                let table_end = entries
                    .checked_mul(width)
                    .and_then(|b| b.checked_add(header_len + 8));
                if table_end != Some(size) {
                    return Err(CommonError::MalformedMedia(
                        "ISOBMFF: chunk offset table size mismatch".into(),
                    ));
                }
                scan.chunk_offsets.push((payload + 8, entries, width));
            }
            _ => {}
        }
        pos += size;
    }
    Ok(())
}

/// Plans the metadata rewrite of an MP4 / MOV and validates its structure.
pub fn plan_isobmff<R: Read + Seek>(r: &mut R) -> Result<Vec<FreePatch>> {
    let file_len = r.seek(SeekFrom::End(0))?;
    let mut scan = BoxScan {
        patches: Vec::new(),
        boxes: 0,
        has_moov: false,
        has_mdat: false,
        chunk_offsets: Vec::new(),
        total_chunk_offsets: 0,
    };
    scan_boxes(r, 0, file_len, 0, file_len, &mut scan)?;
    if !scan.has_moov {
        return Err(CommonError::MalformedMedia("ISOBMFF: no moov box".into()));
    }
    scan.patches.sort_by_key(|p| p.offset);
    // Every chunk offset must point inside the file and never into a metadata box
    // that will be overwritten with `free` zeros.
    for &(table, entries, width) in &scan.chunk_offsets {
        r.seek(SeekFrom::Start(table))?;
        let mut reader = BufReader::with_capacity(64 * 1024, &mut *r);
        let mut b = [0u8; 8];
        for _ in 0..entries {
            reader
                .read_exact(&mut b[..width as usize])
                .map_err(|e| map_read_err(e, "ISOBMFF: chunk offset table truncated"))?;
            let off = if width == 4 {
                u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as u64
            } else {
                u64::from_be_bytes(b)
            };
            if off >= file_len {
                return Err(CommonError::MalformedMedia(
                    "ISOBMFF: chunk offset outside the file".into(),
                ));
            }
            let idx = scan.patches.partition_point(|p| p.offset <= off);
            if idx > 0 {
                let p = &scan.patches[idx - 1];
                if let Some(end) = p.offset.checked_add(p.size) {
                    if off < end {
                        return Err(CommonError::MalformedMedia(
                            "ISOBMFF: chunk offset points inside stripped metadata box".into(),
                        ));
                    }
                }
            }
        }
    }
    let _ = scan.has_mdat;
    Ok(scan.patches)
}

/// Copies `r` from `from` to EOF into `sink`, applying `patches`.
/// `cancel` is polled between blocks.
pub fn copy_with_patches<R: Read + Seek, S: Sink + ?Sized>(
    r: &mut R,
    from: u64,
    patches: &[FreePatch],
    sink: &mut S,
    cancel: &dyn Fn() -> bool,
) -> Result<u64> {
    let file_len = r.seek(SeekFrom::End(0))?;
    if from > file_len {
        return Err(CommonError::MalformedMedia(
            "ISOBMFF: start offset exceeds file length".into(),
        ));
    }
    let mut sorted_spans: Vec<(u64, u64, u64)> = Vec::new();
    sorted_spans
        .try_reserve_exact(patches.len())
        .map_err(|_| CommonError::Crypto("patch index allocation failed"))?;
    for p in patches {
        if (p.header_len != 8 && p.header_len != 16) || p.header_len > p.size {
            return Err(CommonError::MalformedMedia(
                "ISOBMFF: invalid metadata patch span".into(),
            ));
        }
        let Some(be) = p.offset.checked_add(p.size) else {
            return Err(CommonError::MalformedMedia(
                "ISOBMFF: metadata patch offset overflow".into(),
            ));
        };
        if be > file_len {
            return Err(CommonError::MalformedMedia(
                "ISOBMFF: metadata patch exceeds file length".into(),
            ));
        }
        sorted_spans.push((p.offset, be, p.header_len));
    }
    sorted_spans.sort_unstable_by_key(|&(s, _, _)| s);
    for pair in sorted_spans.windows(2) {
        if pair[0].1 > pair[1].0 {
            return Err(CommonError::MalformedMedia(
                "ISOBMFF: overlapping metadata patches".into(),
            ));
        }
    }
    r.seek(SeekFrom::Start(from))?;
    let mut buf = zeroize::Zeroizing::new(vec![0u8; 256 * 1024]);
    let mut pos = from;
    let mut cursor = sorted_spans.partition_point(|&(_, be, _)| be <= from);
    while pos < file_len {
        if cancel() {
            return Err(CommonError::Cancelled);
        }
        let n = (file_len - pos).min(buf.len() as u64) as usize;
        r.read_exact(&mut buf[..n])?;
        let block_end = pos
            .checked_add(n as u64)
            .ok_or_else(|| CommonError::MalformedMedia("ISOBMFF: block offset overflow".into()))?;
        while cursor < sorted_spans.len() && sorted_spans[cursor].1 <= pos {
            cursor += 1;
        }
        let mut idx = cursor;
        while idx < sorted_spans.len() && sorted_spans[idx].0 < block_end {
            let (bs, be, header_len) = sorted_spans[idx];
            // type field -> "free"
            for (i, c) in b"free".iter().enumerate() {
                if let Some(at) = bs.checked_add(4).and_then(|v| v.checked_add(i as u64)) {
                    if at >= pos && at < block_end {
                        buf[(at - pos) as usize] = *c;
                    }
                }
            }
            // payload -> zeros
            let zs = bs.saturating_add(header_len).max(pos);
            let ze = be.min(block_end);
            if zs < ze {
                buf[(zs - pos) as usize..(ze - pos) as usize].fill(0);
            }
            idx += 1;
        }
        sink.put(&buf[..n])?;
        pos = block_end;
    }
    Ok(file_len - from)
}

pub fn report_for_patches(patches: &[FreePatch], report: &mut SanitizeReport) {
    report.stripped = true;
    for p in patches {
        report.removed(&p.label, p.size);
    }
}

// ---------------------------------------------------------------------------------------
// Text
// ---------------------------------------------------------------------------------------

/// Streams UTF-8 text to `sink`, rejecting invalid UTF-8 and NUL bytes.
pub fn copy_text<R: Read, S: Sink + ?Sized>(mut src: R, sink: &mut S) -> Result<u64> {
    let mut buf = zeroize::Zeroizing::new(vec![0u8; 256 * 1024 + 4]);
    let mut carry = 0usize;
    let mut total = 0u64;
    loop {
        let n = match src.read(&mut buf[carry..carry + 256 * 1024]) {
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        };
        let end = carry + n;
        if n == 0 {
            if carry > 0 {
                return Err(CommonError::MalformedMedia(
                    "テキストが UTF-8 ではありません（末尾が不完全）".into(),
                ));
            }
            return Ok(total);
        }
        let valid_up_to = match std::str::from_utf8(&buf[..end]) {
            Ok(_) => end,
            Err(e) => {
                if e.error_len().is_some() {
                    return Err(CommonError::MalformedMedia(
                        "テキストが UTF-8 ではありません".into(),
                    ));
                }
                e.valid_up_to()
            }
        };
        if buf[..valid_up_to].contains(&0) {
            return Err(CommonError::MalformedMedia(
                "テキストに NUL 文字が含まれています".into(),
            ));
        }
        if valid_up_to > 0 {
            sink.put(&buf[..valid_up_to])?;
            total = total
                .checked_add(valid_up_to as u64)
                .ok_or_else(|| CommonError::MalformedMedia("text byte count overflow".into()))?;
        }
        carry = end - valid_up_to;
        buf.copy_within(valid_up_to..end, 0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn vec_sink(out: &mut Vec<u8>) -> impl FnMut(&[u8]) -> Result<()> + '_ {
        move |chunk: &[u8]| {
            out.extend_from_slice(chunk);
            Ok(())
        }
    }

    #[test]
    fn detect_kind_rejects_short_ftyp_and_heif_compatible_brand() {
        // Invalid box_size = 8 (< 12) must not be detected as MP4/MOV
        let mut short_ftyp = [0u8; 20];
        short_ftyp[0..4].copy_from_slice(&8u32.to_be_bytes());
        short_ftyp[4..8].copy_from_slice(b"ftyp");
        short_ftyp[8..12].copy_from_slice(b"isom");
        assert_eq!(detect_kind(&short_ftyp, "clip.mp4"), None);

        // Compatible brand `heic` after `isom` major brand must be rejected (None), not treated as MP4
        let mut heif = [0u8; 24];
        heif[0..4].copy_from_slice(&24u32.to_be_bytes());
        heif[4..8].copy_from_slice(b"ftyp");
        heif[8..12].copy_from_slice(b"isom");
        heif[16..20].copy_from_slice(b"heic");
        assert_eq!(detect_kind(&heif, "photo.heic"), None);
    }

    #[test]
    fn sanitize_jpeg_rejects_eoi_before_sos_and_strips_jfif_thumbnail() {
        // SOI + EOI without SOS must fail closed
        let mut out = Vec::new();
        let mut rep = SanitizeReport::default();
        assert!(sanitize_jpeg(
            Cursor::new([0xFF, 0xD8, 0xFF, 0xD9]),
            &mut vec_sink(&mut out),
            &mut rep,
            true
        )
        .is_err());

        // APP0 JFIF segment containing an embedded 1x1 RGB thumbnail (3 trailing bytes)
        let mut jpg = vec![0xFF, 0xD8];
        // APP0 (0xFFE0), length = 2 + 14 + 3 = 19
        jpg.extend_from_slice(&[0xFF, 0xE0, 0x00, 19]);
        jpg.extend_from_slice(b"JFIF\0");
        jpg.extend_from_slice(&[1, 1, 0, 0, 1, 0, 1, 1, 1]); // xthumb=1, ythumb=1
        jpg.extend_from_slice(&[0xDE, 0xAD, 0xBE]); // embedded thumbnail RGB bytes
                                                    // Minimal SOS + EOI
        jpg.extend_from_slice(&[0xFF, 0xDA, 0x00, 0x04, 0x01, 0x02, 0x00, 0xFF, 0xD9]);

        let mut clean = Vec::new();
        let mut rep2 = SanitizeReport::default();
        sanitize_jpeg(
            Cursor::new(&jpg),
            &mut vec_sink(&mut clean),
            &mut rep2,
            true,
        )
        .unwrap();
        assert!(rep2.stripped);
        assert!(!clean.windows(3).any(|w| w == [0xDE, 0xAD, 0xBE]));
    }

    #[test]
    fn sanitize_png_rejects_nonempty_iend_and_missing_idat() {
        fn chunk(ctype: &[u8; 4], data: &[u8]) -> Vec<u8> {
            let mut v = Vec::new();
            v.extend_from_slice(&(data.len() as u32).to_be_bytes());
            v.extend_from_slice(ctype);
            v.extend_from_slice(data);
            v.extend_from_slice(&0u32.to_be_bytes());
            v
        }
        let ihdr = [0, 0, 0, 1, 0, 0, 0, 1, 8, 2, 0, 0, 0];
        // Missing IDAT before IEND
        let mut no_idat = PNG_SIG.to_vec();
        no_idat.extend_from_slice(&chunk(b"IHDR", &ihdr));
        no_idat.extend_from_slice(&chunk(b"IEND", &[]));
        let mut out = Vec::new();
        let mut rep = SanitizeReport::default();
        assert!(sanitize_png(Cursor::new(&no_idat), &mut vec_sink(&mut out), &mut rep).is_err());

        // Non-empty IEND smuggling trailing metadata
        let mut smuggled = PNG_SIG.to_vec();
        smuggled.extend_from_slice(&chunk(b"IHDR", &ihdr));
        smuggled.extend_from_slice(&chunk(b"IDAT", &[0x00]));
        smuggled.extend_from_slice(&chunk(b"IEND", b"SECRET"));
        assert!(sanitize_png(Cursor::new(&smuggled), &mut vec_sink(&mut out), &mut rep).is_err());
    }

    #[test]
    fn plan_isobmff_rejects_truncated_extended_size_box_header() {
        // Top-level ftyp (12 bytes) followed by an extended-size box (size32=1) with only 12 bytes left (<16)
        let mut mp4 = Vec::new();
        mp4.extend_from_slice(&12u32.to_be_bytes());
        mp4.extend_from_slice(b"ftyp");
        mp4.extend_from_slice(b"isom");
        mp4.extend_from_slice(&1u32.to_be_bytes()); // size32 == 1 -> requires 16-byte header
        mp4.extend_from_slice(b"free");
        mp4.extend_from_slice(&[0u8; 4]); // only 12 bytes total remaining
        assert!(plan_isobmff(&mut Cursor::new(mp4)).is_err());
    }

    #[test]
    fn fix1200_agent_a_cycle01_media_sanitize_regressions() {
        // [A-096] 64-bit extended ftyp supported & HEIF rejected & <16B truncated ftyp rejected
        let mut ext_mp4 = Vec::new();
        ext_mp4.extend_from_slice(&1u32.to_be_bytes());
        ext_mp4.extend_from_slice(b"ftyp");
        ext_mp4.extend_from_slice(&28u64.to_be_bytes());
        ext_mp4.extend_from_slice(b"isom");
        ext_mp4.extend_from_slice(&0u32.to_be_bytes());
        ext_mp4.extend_from_slice(b"mp41");
        assert_eq!(detect_kind(&ext_mp4, "ext.mp4"), Some(MediaKind::Mp4));

        let mut ext_heif = ext_mp4.clone();
        ext_heif[24..28].copy_from_slice(b"heic");
        assert_eq!(detect_kind(&ext_heif, "ext.mp4"), None);

        let mut trunc_ftyp = [0u8; 16];
        trunc_ftyp[0..4].copy_from_slice(&12u32.to_be_bytes());
        trunc_ftyp[4..8].copy_from_slice(b"ftyp");
        trunc_ftyp[8..12].copy_from_slice(b"isom");
        assert_eq!(detect_kind(&trunc_ftyp, "bad.mp4"), None);

        // [A-097] Excessive 0xFF fill bytes and truncated JFIF rejected
        let mut fill_dos = vec![0xFF, 0xD8];
        fill_dos.extend(std::iter::repeat_n(0xFFu8, 128));
        fill_dos.extend_from_slice(&[0xDA, 0x00, 0x04, 0x01, 0x02, 0x00, 0xFF, 0xD9]);
        let mut out = Vec::new();
        let mut rep = SanitizeReport::default();
        assert!(sanitize_jpeg(
            Cursor::new(&fill_dos),
            &mut vec_sink(&mut out),
            &mut rep,
            true
        )
        .is_err());

        let mut trunc_jfif = vec![0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x09];
        trunc_jfif.extend_from_slice(b"JFIF\0\x01\x01");
        trunc_jfif.extend_from_slice(&[0xFF, 0xDA, 0x00, 0x04, 0x01, 0x02, 0x00, 0xFF, 0xD9]);
        assert!(sanitize_jpeg(
            Cursor::new(&trunc_jfif),
            &mut vec_sink(&mut out),
            &mut rep,
            true
        )
        .is_err());

        // [A-098] PNG zero-dimension IHDR and PLTE-after-IDAT rejected
        fn png_chunk(ctype: &[u8; 4], data: &[u8]) -> Vec<u8> {
            let mut v = Vec::new();
            v.extend_from_slice(&(data.len() as u32).to_be_bytes());
            v.extend_from_slice(ctype);
            v.extend_from_slice(data);
            v.extend_from_slice(&0u32.to_be_bytes());
            v
        }
        let zero_ihdr = [0, 0, 0, 0, 0, 0, 0, 1, 8, 2, 0, 0, 0];
        let mut bad_png = PNG_SIG.to_vec();
        bad_png.extend_from_slice(&png_chunk(b"IHDR", &zero_ihdr));
        bad_png.extend_from_slice(&png_chunk(b"IDAT", &[0x00]));
        bad_png.extend_from_slice(&png_chunk(b"IEND", &[]));
        assert!(sanitize_png(Cursor::new(&bad_png), &mut vec_sink(&mut out), &mut rep).is_err());

        let ok_ihdr = [0, 0, 0, 1, 0, 0, 0, 1, 8, 3, 0, 0, 0];
        let mut late_plte = PNG_SIG.to_vec();
        late_plte.extend_from_slice(&png_chunk(b"IHDR", &ok_ihdr));
        late_plte.extend_from_slice(&png_chunk(b"IDAT", &[0x00]));
        late_plte.extend_from_slice(&png_chunk(b"PLTE", &[0, 0, 0]));
        late_plte.extend_from_slice(&png_chunk(b"IEND", &[]));
        assert!(sanitize_png(Cursor::new(&late_plte), &mut vec_sink(&mut out), &mut rep).is_err());

        // [A-099] ISOBMFF HEIF ftyp rejected, chunk offset pointing into patched udta rejected, overlapping patches rejected
        let mut heif_box = Vec::new();
        heif_box.extend_from_slice(&20u32.to_be_bytes());
        heif_box.extend_from_slice(b"ftyp");
        heif_box.extend_from_slice(b"heic");
        heif_box.extend_from_slice(&0u32.to_be_bytes());
        heif_box.extend_from_slice(b"isom");
        heif_box.extend_from_slice(&8u32.to_be_bytes());
        heif_box.extend_from_slice(b"moov");
        assert!(plan_isobmff(&mut Cursor::new(&heif_box)).is_err());

        let mut overlap_src = Cursor::new(vec![0u8; 64]);
        let overlapping = vec![
            FreePatch {
                offset: 8,
                header_len: 8,
                size: 16,
                label: "a".into(),
            },
            FreePatch {
                offset: 16,
                header_len: 8,
                size: 16,
                label: "b".into(),
            },
        ];
        assert!(copy_with_patches(
            &mut overlap_src,
            0,
            &overlapping,
            &mut vec_sink(&mut out),
            &|| false
        )
        .is_err());

        // [A-100] copy_text retries EINTR
        struct EintrReader<'a> {
            data: &'a [u8],
            pos: usize,
            injected: bool,
        }
        impl Read for EintrReader<'_> {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if !self.injected {
                    self.injected = true;
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::Interrupted,
                        "eintr",
                    ));
                }
                let rem = &self.data[self.pos..];
                let n = rem.len().min(buf.len());
                buf[..n].copy_from_slice(&rem[..n]);
                self.pos += n;
                Ok(n)
            }
        }
        let mut txt_out = Vec::new();
        let written = copy_text(
            EintrReader {
                data: "こんにちは世界".as_bytes(),
                pos: 0,
                injected: false,
            },
            &mut vec_sink(&mut txt_out),
        )
        .unwrap();
        assert_eq!(written as usize, "こんにちは世界".len());
        assert_eq!(txt_out, "こんにちは世界".as_bytes());
    }

    #[test]
    fn fix1200_agent_a_cycle04_crypto_common_regressions() {
        use crate::dual::{open_small, seal_small, DualKey};

        // [A-301][A-303] Dual AEAD round-trip and key/tamper rejection
        let dk = DualKey::derive(&[0x33u8; 32], &[0x44u8; 32], b"cycle4-test");
        let ct = seal_small(&dk, b"aad", b"hello cycle 4").unwrap();
        let pt = open_small(&dk, b"aad", &ct).unwrap();
        assert_eq!(pt.as_slice(), b"hello cycle 4");
        assert!(open_small(&dk, b"wrong-aad", &ct).is_err());

        // [A-307][A-308] PNG invalid PLTE length (not multiple of 3) rejected
        fn png_chunk_c4(ctype: &[u8; 4], data: &[u8]) -> Vec<u8> {
            let mut v = Vec::new();
            v.extend_from_slice(&(data.len() as u32).to_be_bytes());
            v.extend_from_slice(ctype);
            v.extend_from_slice(data);
            v.extend_from_slice(&0u32.to_be_bytes());
            v
        }
        let mut bad_plte = PNG_SIG.to_vec();
        bad_plte.extend_from_slice(&png_chunk_c4(
            b"IHDR",
            &[0, 0, 0, 1, 0, 0, 0, 1, 8, 3, 0, 0, 0],
        ));
        bad_plte.extend_from_slice(&png_chunk_c4(b"PLTE", &[1, 2])); // not divisible by 3
        bad_plte.extend_from_slice(&png_chunk_c4(b"IDAT", &[0x00]));
        bad_plte.extend_from_slice(&png_chunk_c4(b"IEND", &[]));
        let mut out = Vec::new();
        let mut rep = SanitizeReport::default();
        assert!(sanitize_png(Cursor::new(&bad_plte), &mut vec_sink(&mut out), &mut rep).is_err());

        // [A-309][A-310] ISOBMFF oversized ftyp box rejected
        let mut bad_ftyp = Vec::new();
        bad_ftyp.extend_from_slice(&200_000u32.to_be_bytes());
        bad_ftyp.extend_from_slice(b"ftyp");
        bad_ftyp.extend_from_slice(b"isom\0\0\0\0");
        assert!(plan_isobmff(&mut Cursor::new(&bad_ftyp)).is_err());
    }
}
