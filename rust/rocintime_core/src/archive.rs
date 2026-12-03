//! Uncompressed inner TLV virtual archive, lossless metadata sanitization,
//! 2036 long-term codec compatibility diagnostics, and CSPRNG bucket padding.

use std::io::Cursor;

use daytool_crypto_common::media_sanitize::{
    copy_text, copy_with_patches, detect_kind, plan_isobmff, sanitize_jpeg, MediaKind,
    SanitizeReport,
};
use daytool_crypto_common::secure::fill_random;
use sha2::{Digest, Sha256};

use crate::error::{Result, RocinError};

pub const ARCHIVE_MAGIC: [u8; 8] = *b"RT1ARCV\0";
const MAX_ARCHIVE_ENTRIES: usize = 1024;
const MAX_NAME_LEN: usize = 255;

/// Supported Rocin'Time payload types.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum EntryType {
    TextUtf8 = 1,
    Jpeg = 2,
    Video = 3,
}

impl EntryType {
    pub fn from_u8(v: u8) -> Result<Self> {
        match v {
            1 => Ok(Self::TextUtf8),
            2 => Ok(Self::Jpeg),
            3 => Ok(Self::Video),
            _ => Err(RocinError::Format(format!("unknown entry type {v}"))),
        }
    }

    pub const fn default_mime(self) -> &'static str {
        match self {
            Self::TextUtf8 => "text/plain; charset=utf-8",
            Self::Jpeg => "image/jpeg",
            Self::Video => "video/mp4",
        }
    }
}

/// An item supplied by the user for inclusion in the capsule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArchiveInputItem {
    pub entry_type: EntryType,
    pub name: String,
    pub mime: String,
    pub data: Vec<u8>,
}

/// Decoded item recovered from an unlocked capsule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArchiveRecoveredItem {
    pub entry_type: EntryType,
    pub name: String,
    pub mime: String,
    pub data: Vec<u8>,
    pub sha256: [u8; 32],
}

/// 2036 long-term playability diagnostic for media items.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CodecCompatReport {
    /// 0..=100 score (100 = UTF-8 text / baseline JPEG / H.264+AAC MP4).
    pub score: u8,
    pub codec_summary: String,
    pub warnings: Vec<String>,
}

/// Inspects an input item and produces a deterministic 2036 long-term compatibility report
/// without transcoding or degrading pixels/frames.
pub fn diagnose_2036_compatibility(item: &ArchiveInputItem) -> CodecCompatReport {
    let mut warnings = Vec::new();
    match item.entry_type {
        EntryType::TextUtf8 => CodecCompatReport {
            score: 100,
            codec_summary: "UTF-8 Plain Text".into(),
            warnings,
        },
        EntryType::Jpeg => {
            if item.data.starts_with(&[0xFF, 0xD8]) {
                CodecCompatReport {
                    score: 100,
                    codec_summary: "ISO/IEC 10918-1 JPEG".into(),
                    warnings,
                }
            } else {
                warnings.push("Missing JPEG SOI marker".into());
                CodecCompatReport {
                    score: 40,
                    codec_summary: "Unknown Image".into(),
                    warnings,
                }
            }
        }
        EntryType::Video => {
            // Lightweight FourCC scan in ISOBMFF head (first 64 KiB) and tail (last 64 KiB, for moov-at-EOF).
            let head = &item.data[..item.data.len().min(65_536)];
            let tail = if item.data.len() > 65_536 {
                &item.data[item.data.len() - 65_536..]
            } else {
                &[]
            };
            let has_4cc = |cc: &[u8; 4]| contains_fourcc(head, cc) || contains_fourcc(tail, cc);
            let has_avc = has_4cc(b"avc1") || has_4cc(b"avc3");
            let has_hevc = has_4cc(b"hvc1") || has_4cc(b"hev1");
            let has_av1 = has_4cc(b"av01");
            let has_aac = has_4cc(b"mp4a");
            let has_ftyp = head.len() >= 8 && &head[4..8] == b"ftyp";

            let mut score = 95u8;
            let mut tags = Vec::new();
            if !has_ftyp {
                score = score.saturating_sub(35);
                warnings.push("Non-ISOBMFF video container; verify 2036 player support".into());
            }
            if has_avc {
                tags.push("H.264/AVC");
            }
            if has_hevc {
                tags.push("H.265/HEVC");
                score = score.saturating_sub(5);
            }
            if has_av1 {
                tags.push("AV1");
            }
            if has_aac {
                tags.push("AAC");
            }
            if tags.is_empty() {
                tags.push("ISOBMFF/UnknownCodec");
                score = score.saturating_sub(20);
                warnings.push("Codec FourCC not recognized in first/last 64 KiB".into());
            }
            CodecCompatReport {
                score,
                codec_summary: tags.join(" + "),
                warnings,
            }
        }
    }
}

fn contains_fourcc(haystack: &[u8], needle: &[u8; 4]) -> bool {
    haystack.windows(4).any(|w| w == needle)
}

/// Validates that an archive item name is a plain safe filename with zero path traversal or control chars.
pub fn validate_archive_item_name(name: &str) -> Result<()> {
    if name.is_empty() || name.len() > MAX_NAME_LEN {
        return Err(RocinError::InvalidInput("invalid item name length".into()));
    }
    if name == "."
        || name == ".."
        || name.ends_with('.')
        || name.ends_with(' ')
        || name.contains('/')
        || name.contains('\\')
        || name.contains(':')
        || name.chars().any(|c| {
            matches!(c, '*' | '?' | '"' | '<' | '>' | '|') || c.is_control() || is_bidi_control(c)
        })
        || name.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err(RocinError::InvalidInput(format!(
            "unsafe archive item name: {name}"
        )));
    }
    let stem = name.split('.').next().unwrap_or("").trim_end_matches(' ');
    let stem_upper = stem.to_uppercase();
    if matches!(
        stem_upper.as_str(),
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
    ) {
        return Err(RocinError::InvalidInput(format!(
            "unsafe reserved archive item name: {name}"
        )));
    }
    Ok(())
}

fn is_bidi_control(c: char) -> bool {
    matches!(
        c,
        '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{200E}' | '\u{200F}' | '\u{061C}'
    )
}

pub(crate) fn validate_mime(mime: &str) -> Result<()> {
    if mime.len() > MAX_NAME_LEN
        || mime.bytes().any(|b| b < 0x20 || b == 0x7f)
        || mime.chars().any(|c| c.is_control() || is_bidi_control(c))
    {
        return Err(RocinError::InvalidInput("item mime invalid".into()));
    }
    Ok(())
}

/// Losslessly strips metadata (EXIF/XMP/IPTC/GPS for JPEG; GPS/user metadata for MP4/MOV;
/// validates UTF-8 for Text) using the shared zero-network `daytool_crypto_common::media_sanitize`.
pub fn sanitize_item(item: &ArchiveInputItem) -> Result<ArchiveInputItem> {
    validate_archive_item_name(&item.name)?;
    validate_mime(&item.mime)?;
    let mut sanitized_raw = Vec::new();
    sanitized_raw
        .try_reserve_exact(item.data.len())
        .map_err(|_| RocinError::Format("sanitized item buffer allocation failed".into()))?;
    let mut sanitized = zeroize::Zeroizing::new(sanitized_raw);
    let mut sink = |chunk: &[u8]| -> daytool_crypto_common::Result<()> {
        sanitized.extend_from_slice(chunk);
        Ok(())
    };

    match item.entry_type {
        EntryType::TextUtf8 => {
            let src = Cursor::new(&item.data);
            copy_text(src, &mut sink)?;
        }
        EntryType::Jpeg => {
            let detected = detect_kind(&item.data, &item.name);
            if detected != Some(MediaKind::Jpeg) {
                return Err(RocinError::MalformedMedia(
                    "input declared as JPEG does not have JPEG magic".into(),
                ));
            }
            let src = Cursor::new(&item.data);
            let mut report = SanitizeReport::default();
            sanitize_jpeg(src, &mut sink, &mut report, true)?;
        }
        EntryType::Video => {
            match detect_kind(&item.data, &item.name) {
                Some(MediaKind::Mp4) | Some(MediaKind::Mov) => {}
                _ => {
                    return Err(RocinError::MalformedMedia(
                        "input declared as Video is not a valid MP4/MOV ISOBMFF container".into(),
                    ));
                }
            }
            let mut src = Cursor::new(&item.data);
            let patches = plan_isobmff(&mut src)?;
            copy_with_patches(&mut src, 0, &patches, &mut sink, &|| false)?;
        }
    }

    Ok(ArchiveInputItem {
        entry_type: item.entry_type,
        name: item.name.clone(),
        mime: if item.mime.is_empty() {
            item.entry_type.default_mime().to_string()
        } else {
            item.mime.clone()
        },
        data: std::mem::take(&mut *sanitized),
    })
}

/// Encodes items into an uncompressed TLV inner archive, returning the exact raw length
/// BEFORE CSPRNG bucket padding.
///
/// Binary layout:
/// ```text
/// [0..8]   magic = "RT1ARCV\0"
/// [8..12]  entry_count (u32 BE)
/// [12..20] raw_payload_end_offset (u64 BE)  // excludes trailing CSPRNG padding
/// For each entry:
///   entry_type (u8)
///   name_len   (u16 BE) | name_utf8
///   mime_len   (u16 BE) | mime_utf8
///   data_len   (u64 BE) | raw_data | sha256(raw_data) (32 B)
/// [raw_payload_end_offset .. padded_plain_len] CSPRNG random padding
/// ```
pub fn encode_archive_unpadded(items: &[ArchiveInputItem]) -> Result<Vec<u8>> {
    if items.is_empty() || items.len() > MAX_ARCHIVE_ENTRIES {
        return Err(RocinError::InvalidInput(
            "archive must contain 1..=1024 items".into(),
        ));
    }
    let mut total_est = 20usize;
    let mut seen_names = std::collections::HashSet::with_capacity(items.len());
    for it in items {
        validate_archive_item_name(&it.name)?;
        if !seen_names.insert(it.name.to_lowercase()) {
            return Err(RocinError::InvalidInput(format!(
                "duplicate archive item name: {}",
                it.name
            )));
        }
        validate_mime(&it.mime)?;
        total_est = total_est
            .checked_add(1 + 2 + it.name.len() + 2 + it.mime.len() + 8)
            .and_then(|v| v.checked_add(it.data.len()))
            .and_then(|v| v.checked_add(32))
            .ok_or_else(|| RocinError::Format("archive size overflow".into()))?;
    }

    let mut out = Vec::new();
    out.try_reserve_exact(total_est)
        .map_err(|_| RocinError::Format("archive buffer allocation failed".into()))?;
    out.extend_from_slice(&ARCHIVE_MAGIC);
    out.extend_from_slice(&(items.len() as u32).to_be_bytes());
    out.extend_from_slice(&(total_est as u64).to_be_bytes());

    for it in items {
        let digest: [u8; 32] = Sha256::digest(&it.data).into();
        out.push(it.entry_type as u8);
        out.extend_from_slice(&(it.name.len() as u16).to_be_bytes());
        out.extend_from_slice(it.name.as_bytes());
        out.extend_from_slice(&(it.mime.len() as u16).to_be_bytes());
        out.extend_from_slice(it.mime.as_bytes());
        out.extend_from_slice(&(it.data.len() as u64).to_be_bytes());
        out.extend_from_slice(&it.data);
        out.extend_from_slice(&digest);
    }
    debug_assert_eq!(out.len(), total_est);
    Ok(out)
}

/// Appends cryptographically indistinguishable CSPRNG padding up to `target_padded_len`.
/// (Also prepares indistinguishable padding space for v1.1 decoy slots / Idea 4.)
pub fn pad_archive_csprng(raw: &mut Vec<u8>, target_padded_len: usize) -> Result<()> {
    if target_padded_len < raw.len() {
        return Err(RocinError::InvalidInput(
            "target padded length smaller than raw archive".into(),
        ));
    }
    let pad_len = target_padded_len - raw.len();
    if pad_len > 0 {
        let old_len = raw.len();
        raw.try_reserve_exact(pad_len)
            .map_err(|_| RocinError::Format("archive padding allocation failed".into()))?;
        raw.resize(target_padded_len, 0u8);
        fill_random(&mut raw[old_len..])?;
    }
    Ok(())
}

struct ZeroizingRecoveredGuard(Vec<ArchiveRecoveredItem>);

impl Drop for ZeroizingRecoveredGuard {
    fn drop(&mut self) {
        use zeroize::Zeroize as _;
        for item in &mut self.0 {
            item.data.zeroize();
            item.sha256.zeroize();
        }
    }
}

/// Decodes an inner TLV archive, discarding trailing CSPRNG padding and verifying per-item SHA-256.
pub fn decode_archive(padded: &[u8]) -> Result<Vec<ArchiveRecoveredItem>> {
    if padded.len() < 20 || padded[0..8] != ARCHIVE_MAGIC {
        return Err(RocinError::Tampered("invalid inner archive magic".into()));
    }
    let entry_count = u32::from_be_bytes(padded[8..12].try_into().unwrap()) as usize;
    let raw_end_u64 = u64::from_be_bytes(padded[12..20].try_into().unwrap());
    if entry_count == 0 || entry_count > MAX_ARCHIVE_ENTRIES {
        return Err(RocinError::Format(
            "invalid inner archive entry count".into(),
        ));
    }
    let raw_end = usize::try_from(raw_end_u64)
        .ok()
        .filter(|&e| e >= 20 && e <= padded.len())
        .ok_or_else(|| RocinError::Tampered("inner archive raw_end out of bounds".into()))?;

    let mut pos = 20usize;
    let mut items = ZeroizingRecoveredGuard(Vec::with_capacity(entry_count));
    let mut seen_names = std::collections::HashSet::with_capacity(entry_count);
    for _ in 0..entry_count {
        if pos.checked_add(3).is_none_or(|e| e > raw_end) {
            return Err(RocinError::Tampered("truncated archive entry".into()));
        }
        let entry_type = EntryType::from_u8(padded[pos])?;
        pos += 1;

        let name_len = u16::from_be_bytes(padded[pos..pos + 2].try_into().unwrap()) as usize;
        pos += 2;
        if name_len == 0
            || name_len > MAX_NAME_LEN
            || pos
                .checked_add(name_len)
                .and_then(|e| e.checked_add(2))
                .is_none_or(|e| e > raw_end)
        {
            return Err(RocinError::Tampered("invalid archive entry name".into()));
        }
        let name = std::str::from_utf8(&padded[pos..pos + name_len])
            .map_err(|_| RocinError::Tampered("non-UTF-8 entry name".into()))?
            .to_string();
        validate_archive_item_name(&name)
            .map_err(|_| RocinError::Tampered("unsafe archive entry name".into()))?;
        if !seen_names.insert(name.to_lowercase()) {
            return Err(RocinError::Tampered(format!(
                "duplicate archive item name: {name}"
            )));
        }
        pos += name_len;

        let mime_len = u16::from_be_bytes(padded[pos..pos + 2].try_into().unwrap()) as usize;
        pos += 2;
        if mime_len > MAX_NAME_LEN
            || pos
                .checked_add(mime_len)
                .and_then(|e| e.checked_add(8))
                .is_none_or(|e| e > raw_end)
        {
            return Err(RocinError::Tampered("invalid archive entry mime".into()));
        }
        let mime = std::str::from_utf8(&padded[pos..pos + mime_len])
            .map_err(|_| RocinError::Tampered("non-UTF-8 entry mime".into()))?
            .to_string();
        validate_mime(&mime)
            .map_err(|_| RocinError::Tampered("invalid archive entry mime".into()))?;
        pos += mime_len;

        let data_len_u64 = u64::from_be_bytes(padded[pos..pos + 8].try_into().unwrap());
        pos += 8;
        let data_len = usize::try_from(data_len_u64)
            .map_err(|_| RocinError::Tampered("archive entry data_len overflow".into()))?;
        let data_end = pos
            .checked_add(data_len)
            .ok_or_else(|| RocinError::Tampered("truncated archive entry data".into()))?;
        let sha_end = data_end
            .checked_add(32)
            .filter(|&e| e <= raw_end)
            .ok_or_else(|| RocinError::Tampered("truncated archive entry data".into()))?;

        // Verify SHA-256 directly over the source slice BEFORE copying plaintext bytes.
        let mut expected_sha = [0u8; 32];
        expected_sha.copy_from_slice(&padded[data_end..sha_end]);
        let actual_sha: [u8; 32] = Sha256::digest(&padded[pos..data_end]).into();
        if !daytool_crypto_common::secure::ct_eq(&actual_sha, &expected_sha) {
            return Err(RocinError::Tampered(format!(
                "SHA-256 mismatch for recovered item {name}"
            )));
        }

        let mut data = Vec::new();
        data.try_reserve_exact(data_len)
            .map_err(|_| RocinError::Format("archive item allocation failed".into()))?;
        data.extend_from_slice(&padded[pos..data_end]);
        pos = sha_end;

        items.0.push(ArchiveRecoveredItem {
            entry_type,
            name,
            mime,
            data,
            sha256: expected_sha,
        });
    }

    if pos != raw_end {
        return Err(RocinError::Tampered(
            "inner archive trailing bytes before raw_end".into(),
        ));
    }
    Ok(std::mem::take(&mut items.0))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_pad_decode_roundtrip() {
        let items = vec![ArchiveInputItem {
            entry_type: EntryType::TextUtf8,
            name: "letter_2036.txt".into(),
            mime: "text/plain; charset=utf-8".into(),
            data: "2036年の自分へ".as_bytes().to_vec(),
        }];
        let mut raw = encode_archive_unpadded(&items).unwrap();
        pad_archive_csprng(&mut raw, 16 * 1024).unwrap();
        assert_eq!(raw.len(), 16 * 1024);

        let recovered = decode_archive(&raw).unwrap();
        assert_eq!(recovered.len(), 1);
        assert_eq!(recovered[0].name, "letter_2036.txt");
        assert_eq!(recovered[0].data, "2036年の自分へ".as_bytes());
    }
}
