//! Constant-RAM streaming file-I/O Super-Stripe engine for large (1 GiB–10 GiB+) videos.
//!
//! Processes exactly ONE Super-Stripe at a time (peak RAM `<= ~220 MiB` even for 10 GiB videos),
//! performs lossless streaming EXIF/MP4 metadata sanitization, supports progress reporting and
//! cooperative cancellation (for Android 16/17 `mediaProcessing` `onTimeout()` & thermal
//! throttling), and implements streaming carving, non-decrypting scrub/repair, and multi-copy
//! merge rescue.

use std::cell::Cell;
use std::fs::File;
use std::io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use daytool_crypto_common::media_sanitize::{
    copy_text, copy_with_patches, detect_kind, plan_isobmff, sanitize_jpeg, MediaKind,
    SanitizeReport,
};
use daytool_crypto_common::secure::{ct_eq, fill_random, random_array, SecureBuf};
#[cfg(feature = "parallel")]
use rayon::prelude::*;
use serde::Serialize;
use sha2::{Digest, Sha256, Sha512};
use zeroize::{Zeroize, Zeroizing};

use crate::archive::{
    diagnose_2036_compatibility, validate_archive_item_name, validate_mime, ArchiveInputItem,
    CodecCompatReport, EntryType, ARCHIVE_MAGIC,
};
use crate::capsule::{
    hex_encode, AiPreferences, CapsuleManifest, DualPqSigHex, EmbeddedWasmMeta, ManifestCore,
    SealSecret, UnlockSecret, EMBEDDED_KAT_VECTORS_JSON, EMBEDDED_SPEC_V1_MD, README_2036_TEMPLATE,
};
use crate::container::{
    decrypt_chunk_record, encrypt_chunk_record, ContainerHealthReport, Superblock, TimelockSlot,
};
use crate::error::{Result, RocinError};
use crate::fec::{
    compute_capsule_merkle_root, decode_or_merge_super_stripe, encode_super_stripe, hash_shard,
    inspect_super_stripe_health, recover_tmr_slices, SuperStripeHealth,
};
use crate::kdf::{
    create_zero_oracle_slots, derive_root_dek, format_recovery_sheet, parse_recovery_sheet,
    unwrap_k_user_with_passphrase, unwrap_k_user_with_recovery,
};
use crate::params::{
    checked_quicknet_round_to_unix, CapsuleGeometry, LockDuration, ProtectionMode,
    DRAND_CHAIN_HASH, DRAND_CHAIN_HASH_HEX, DRAND_DEFAULT_RELAYS, DRAND_NETWORK_ID,
    DRAND_PUBLIC_KEY_G2, DRAND_SCHEME_ID, FORMAT_VERSION, SUPERBLOCK_MAGIC,
};
use crate::tlock_ibe::{seal_k_time_with_pk, BlsfulBackend, PairingBackend};
use crate::zip64::{Zip64Reader, Zip64Writer};

/// Idea 12: Minimum original content size thresholds for budget-safe automatic WASM embedding.
pub const AUTO_WASM_MIN_MEDIA_BYTES: u64 = 320 * 1024;
pub const AUTO_WASM_MIN_TEXT_BYTES: u64 = 25 * 1024;

const MAX_STREAM_OPTIONAL_WASM_BYTES: usize = 32 * 1024 * 1024;
const MAX_MEDIA_BUDGET_MUL: u128 = 3;
const MAX_TEXT_BUDGET_MUL: u128 = 30;

/// Decides whether embedding `decryptor.wasm` fits strictly within the storage budget
/// (`<= 3.0x` for JPEG/Video, `<= 30.0x` for Text).
pub fn should_auto_embed_wasm(
    orig_content_bytes: u64,
    is_text_only: bool,
    base_rtime_bytes: u64,
    wasm_bytes_len: u64,
) -> bool {
    // Covers SPEC_V1.md + KAT_VECTORS.json + README.txt + manifest.json (including ~22 KiB Dual PQC sig hex) + ZIP64 headers.
    const ZIP_META_OVERHEAD: u64 = 64 * 1024;
    let projected = (base_rtime_bytes as u128)
        .saturating_add(wasm_bytes_len as u128)
        .saturating_add(ZIP_META_OVERHEAD as u128);
    if is_text_only {
        orig_content_bytes >= AUTO_WASM_MIN_TEXT_BYTES
            && projected <= (orig_content_bytes as u128).saturating_mul(MAX_TEXT_BUDGET_MUL)
    } else {
        orig_content_bytes >= AUTO_WASM_MIN_MEDIA_BYTES
            && projected <= (orig_content_bytes as u128).saturating_mul(MAX_MEDIA_BUDGET_MUL)
    }
}

fn open_private_new_file(path: &Path, read: bool) -> Result<File> {
    let mut opts = File::options();
    opts.write(true).create_new(true).read(read);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    Ok(opts.open(path)?)
}

fn open_private_create_file(path: &Path) -> Result<File> {
    let mut opts = File::options();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    Ok(opts.open(path)?)
}

fn sync_parent_dir(path: &Path) {
    #[cfg(unix)]
    {
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        if let Ok(dir) = File::open(parent) {
            let _ = dir.sync_all();
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

/// Opens a regular non-symlink file read-only and verifies no symlink/file replacement
/// occurred between `symlink_metadata` and `File::open` (`dev`/`ino` check on Unix).
fn open_regular_readonly(path: &Path) -> Result<(File, std::fs::Metadata)> {
    let lmeta = std::fs::symlink_metadata(path)?;
    if !lmeta.file_type().is_file() {
        return Err(RocinError::InvalidInput(
            "input path must be a regular non-symlink file".into(),
        ));
    }
    let file = File::open(path)?;
    let fmeta = file.metadata()?;
    if !fmeta.file_type().is_file() {
        return Err(RocinError::InvalidInput(
            "input path must be a regular non-symlink file".into(),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if lmeta.dev() != fmeta.dev() || lmeta.ino() != fmeta.ino() {
            return Err(RocinError::Tampered(
                "input file changed concurrently while opening".into(),
            ));
        }
    }
    Ok((file, fmeta))
}

fn ensure_not_symlink_or_dir(path: &Path, label: &str) -> Result<()> {
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() || meta.is_dir() {
            return Err(RocinError::InvalidInput(format!(
                "refusing to overwrite symlink or directory at {label}"
            )));
        }
    }
    Ok(())
}

/// Input item backed by a file path on disk (zero full-file RAM buffering).
#[derive(Clone, Debug)]
pub struct StreamInputFile {
    pub entry_type: EntryType,
    pub name: String,
    pub mime: String,
    pub path: PathBuf,
}

/// Configuration for constant-RAM streaming seal.
pub struct StreamSealOptions<'a> {
    pub current_round: u64,
    pub lock_duration: LockDuration,
    pub secret: SealSecret<'a>,
    pub beacon_pk_g2_override: Option<[u8; 96]>,
    pub sanitize_media: bool,
    pub enforce_size_budget: bool,
    /// Optional pre-built `decryptor.wasm` payload (Idea 2 + Idea 12).
    pub optional_wasm: Option<&'a [u8]>,
    /// Optional offline-generated Dual PQC signature over `optional_wasm` (Q37: zero private keys in APK).
    pub optional_wasm_sig: Option<DualPqSigHex>,
    /// When true, automatically skips `optional_wasm` if embedding would exceed the 3x/30x budget.
    pub auto_embed_wasm_within_budget: bool,
}

/// Output summary from streaming seal to disk (after mandatory readback verification).
#[derive(Clone, Debug)]
pub struct StreamSealedResult {
    pub output_zip_bytes: u64,
    pub manifest: CapsuleManifest,
    pub recovery_sheet: Option<[String; 4]>,
    pub geometry: CapsuleGeometry,
    pub readback_health: ContainerHealthReport,
}

/// Output summary from streaming non-decrypting scrub & repair.
#[derive(Clone, Debug)]
pub struct StreamScrubResult {
    pub output_zip_bytes: u64,
    pub repaired_shards: usize,
    pub used_carving: bool,
    pub health: ContainerHealthReport,
}

/// Output summary from streaming unlock / multi-copy merge rescue.
#[derive(Clone, Debug)]
pub struct StreamUnlockResult {
    pub extracted_files: Vec<String>,
    pub repaired_shards: usize,
    pub used_carving: bool,
    pub unlock_round: u64,
    pub unlock_utc_unix: u64,
}

/// Non-secret inspection summary of a `.zip` capsule (for UI health & unlock pre-flight).
#[derive(Clone, Debug, Serialize)]
pub struct CapsuleInspectSummary {
    pub capsule_id_hex: String,
    pub protection_mode: String,
    pub is_test_only_domain: bool,
    pub created_round: u64,
    pub unlock_round: u64,
    pub unlock_utc_unix: u64,
    pub used_carving: bool,
    pub geometry_tier: String,
    pub healthy_superblock_copies: u8,
    pub total_shards: usize,
    pub healthy_shards: usize,
    pub damaged_shards: usize,
    pub health_ratio: f64,
    pub worst_stripe_margin: isize,
    pub remaining_burst_tolerance_bytes: u64,
    pub recoverable: bool,
    pub needs_repair: bool,
}

const MAX_STREAM_COPY_PATHS: usize = 32;
const MAX_STREAM_CARVE_CANDIDATES: usize = 65_536;

fn read_retry_eintr<R: Read>(reader: &mut R, buf: &mut [u8]) -> std::io::Result<usize> {
    loop {
        match reader.read(buf) {
            Ok(n) => return Ok(n),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
}

fn canonical_parent_and_name(p: &Path) -> Option<(PathBuf, std::ffi::OsString)> {
    let name = p.file_name()?.to_os_string();
    let parent = p
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let canon_parent = std::fs::canonicalize(parent).ok()?;
    Some((canon_parent, name))
}

fn paths_may_collide(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }
    if let (Ok(ca), Ok(cb)) = (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        if ca == cb {
            return true;
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let (Ok(ma), Ok(mb)) = (std::fs::symlink_metadata(a), std::fs::symlink_metadata(b)) {
            if ma.dev() == mb.dev() && ma.ino() == mb.ino() {
                return true;
            }
        }
    }
    if let (Some(pa), Some(pb)) = (canonical_parent_and_name(a), canonical_parent_and_name(b)) {
        if pa == pb {
            return true;
        }
    }
    false
}

fn shred_and_remove_file(path: &Path) {
    if let Ok(lmeta) = std::fs::symlink_metadata(path) {
        if lmeta.file_type().is_file() {
            if let Ok(mut f) = File::options().write(true).open(path) {
                let same_file = f.metadata().is_ok_and(|fmeta| {
                    if !fmeta.file_type().is_file() {
                        return false;
                    }
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::MetadataExt;
                        lmeta.dev() == fmeta.dev() && lmeta.ino() == fmeta.ino()
                    }
                    #[cfg(not(unix))]
                    {
                        true
                    }
                });
                if same_file {
                    let len = f.metadata().map(|m| m.len()).unwrap_or(lmeta.len());
                    if len > 0 {
                        let zeros = [0u8; 64 * 1024];
                        let mut rem = len;
                        while rem > 0 {
                            let take = rem.min(zeros.len() as u64) as usize;
                            if f.write_all(&zeros[..take]).is_err() {
                                break;
                            }
                            rem -= take as u64;
                        }
                        let _ = f.flush();
                        let _ = f.sync_all();
                        let _ = f.set_len(0);
                    }
                }
            }
        }
    }
    let _ = std::fs::remove_file(path);
}

/// Diagnoses 2036 long-term codec playability by reading at most the first 64 KiB
/// (plus the last 64 KiB for MP4/MOV videos where `moov` is stored at EOF).
pub fn diagnose_file_2036_compatibility(
    path: &Path,
    entry_type: EntryType,
) -> Result<CodecCompatReport> {
    let (mut f, meta) = open_regular_readonly(path)?;
    let mut head = vec![0u8; 65_536];
    let mut total = 0usize;
    while total < head.len() {
        let n = read_retry_eintr(&mut f, &mut head[total..])?;
        if n == 0 {
            break;
        }
        total += n;
    }
    head.truncate(total);
    // For videos with `moov` at EOF, append up to the last 64 KiB so codec FourCCs are visible.
    if entry_type == EntryType::Video && meta.len() > 65_536 {
        let tail_start = meta.len().saturating_sub(65_536);
        if f.seek(SeekFrom::Start(tail_start)).is_ok() {
            let mut tail = vec![0u8; 65_536];
            let mut tail_total = 0usize;
            while tail_total < tail.len() {
                match read_retry_eintr(&mut f, &mut tail[tail_total..]) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => tail_total += n,
                }
            }
            head.extend_from_slice(&tail[..tail_total]);
        }
    }
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("media")
        .to_string();
    let probe = ArchiveInputItem {
        entry_type,
        name,
        mime: entry_type.default_mime().into(),
        data: head,
    };
    Ok(diagnose_2036_compatibility(&probe))
}

/// Losslessly strips EXIF/XMP/GPS (JPEG) or ISOBMFF GPS/user metadata (MP4/MOV) or validates
/// UTF-8 (Text) from `src_path` to `dst_path` in constant RAM.
pub fn sanitize_file_streaming(
    src_path: &Path,
    dst_path: &Path,
    entry_type: EntryType,
    name_hint: &str,
) -> Result<u64> {
    sanitize_file_streaming_cancelable(src_path, dst_path, entry_type, name_hint, &|| false)
}

fn sanitize_file_streaming_cancelable(
    src_path: &Path,
    dst_path: &Path,
    entry_type: EntryType,
    name_hint: &str,
    is_cancelled: &dyn Fn() -> bool,
) -> Result<u64> {
    ensure_not_symlink_or_dir(dst_path, "sanitization destination")?;
    if paths_may_collide(src_path, dst_path) {
        return Err(RocinError::InvalidInput(
            "sanitization destination must not collide with source file".into(),
        ));
    }
    let (mut src_file, _) = open_regular_readonly(src_path)?;
    let mut head = [0u8; 64];
    let mut head_len = 0usize;
    while head_len < head.len() {
        let n = read_retry_eintr(&mut src_file, &mut head[head_len..])?;
        if n == 0 {
            break;
        }
        head_len += n;
    }
    src_file.seek(SeekFrom::Start(0))?;

    let out_file = open_private_create_file(dst_path)?;
    let mut dst_guard = SensitiveTempFilesGuard(vec![dst_path.to_path_buf()]);
    let mut writer = BufWriter::with_capacity(256 * 1024, out_file);
    let mut written = 0u64;
    let mut write_err: Option<std::io::Error> = None;
    let mut cancelled = false;

    {
        let mut sink = |chunk: &[u8]| -> daytool_crypto_common::Result<()> {
            if is_cancelled() {
                cancelled = true;
                return Err(daytool_crypto_common::CommonError::Cancelled);
            }
            if let Err(e) = writer.write_all(chunk) {
                write_err = Some(e);
                return Err(daytool_crypto_common::CommonError::Io(
                    std::io::Error::other("sanitize write failed"),
                ));
            }
            written = written.saturating_add(chunk.len() as u64);
            Ok(())
        };

        let res: daytool_crypto_common::Result<()> = match entry_type {
            EntryType::TextUtf8 => {
                let reader = BufReader::with_capacity(256 * 1024, src_file);
                copy_text(reader, &mut sink).map(|_| ())
            }
            EntryType::Jpeg => {
                if detect_kind(&head[..head_len], name_hint) != Some(MediaKind::Jpeg) {
                    return Err(RocinError::MalformedMedia(
                        "input declared as JPEG does not have JPEG magic".into(),
                    ));
                }
                let reader = BufReader::with_capacity(256 * 1024, src_file);
                let mut report = SanitizeReport::default();
                sanitize_jpeg(reader, &mut sink, &mut report, true).map(|_| ())
            }
            EntryType::Video => {
                match detect_kind(&head[..head_len], name_hint) {
                    Some(MediaKind::Mp4) | Some(MediaKind::Mov) => {}
                    _ => {
                        return Err(RocinError::MalformedMedia(
                            "input declared as Video is not a valid MP4/MOV ISOBMFF container"
                                .into(),
                        ));
                    }
                }
                let patches = plan_isobmff(&mut src_file)?;
                copy_with_patches(&mut src_file, 0, &patches, &mut sink, is_cancelled).map(|_| ())
            }
        };

        if cancelled || matches!(res, Err(daytool_crypto_common::CommonError::Cancelled)) {
            return Err(RocinError::InvalidInput("cancelled by caller".into()));
        }
        if let Some(io_e) = write_err {
            return Err(RocinError::Io(io_e));
        }
        if let Err(e) = res {
            return Err(e.into());
        }
    }

    writer.flush()?;
    dst_guard.0.clear();
    Ok(written)
}

/// RAII guard that removes temporary files even on early error/cancellation.
struct TempFilesGuard(Vec<PathBuf>);

impl Drop for TempFilesGuard {
    fn drop(&mut self) {
        for p in &self.0 {
            let _ = std::fs::remove_file(p);
        }
    }
}

/// RAII guard that overwrites sensitive plaintext temporary files with zeros before removing them.
struct SensitiveTempFilesGuard(Vec<PathBuf>);

impl Drop for SensitiveTempFilesGuard {
    fn drop(&mut self) {
        for p in &self.0 {
            shred_and_remove_file(p);
        }
    }
}

struct ZeroizingOptSheet(Option<[String; 4]>);

impl Drop for ZeroizingOptSheet {
    fn drop(&mut self) {
        if let Some(ref mut lines) = self.0 {
            for l in lines.iter_mut() {
                l.zeroize();
            }
        }
    }
}

const MAX_STREAM_ARCHIVE_ENTRIES: usize = 1024;
const MAX_STREAM_NAME_LEN: usize = 255;

struct PreparedStreamItem {
    meta: StreamInputFile,
    file_len: u64,
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
    entry_prefix: Vec<u8>,
}

/// Streaming reader that produces the uncompressed inner TLV archive + trailing CSPRNG padding
/// on demand without buffering entire multi-gigabyte media in RAM.
struct StreamingTlvReader {
    header: Vec<u8>,
    header_pos: usize,
    items: Vec<PreparedStreamItem>,
    cur_item: usize,
    cur_stage: u8, // 0=prefix, 1=file_body, 2=sha256_trailer
    cur_prefix_pos: usize,
    cur_file: Option<File>,
    cur_file_rem: u64,
    cur_hasher: Sha256,
    cur_trailer: [u8; 32],
    cur_trailer_pos: usize,
    emitted: u64,
    padded_target: u64,
}

impl StreamingTlvReader {
    fn new(files: &[StreamInputFile], padded_target: u64) -> Result<Self> {
        if files.is_empty() || files.len() > MAX_STREAM_ARCHIVE_ENTRIES {
            return Err(RocinError::InvalidInput(
                "archive must contain 1..=1024 items".into(),
            ));
        }
        let mut prepared = Vec::with_capacity(files.len());
        let mut seen_lower = std::collections::HashSet::with_capacity(files.len());
        let mut total_raw: u64 = 20;
        for f in files {
            validate_archive_item_name(&f.name)?;
            validate_mime(&f.mime)?;
            if !seen_lower.insert(f.name.to_lowercase()) {
                return Err(RocinError::InvalidInput(format!(
                    "duplicate archive item name (case-insensitive): {}",
                    f.name
                )));
            }
            let (_opened, meta) = open_regular_readonly(&f.path)?;
            let len = meta.len();
            #[cfg(unix)]
            let (dev, ino) = {
                use std::os::unix::fs::MetadataExt;
                (meta.dev(), meta.ino())
            };
            let mut prefix = Vec::with_capacity(1 + 2 + f.name.len() + 2 + f.mime.len() + 8);
            prefix.push(f.entry_type as u8);
            prefix.extend_from_slice(&(f.name.len() as u16).to_be_bytes());
            prefix.extend_from_slice(f.name.as_bytes());
            prefix.extend_from_slice(&(f.mime.len() as u16).to_be_bytes());
            prefix.extend_from_slice(f.mime.as_bytes());
            prefix.extend_from_slice(&len.to_be_bytes());
            let entry_len = (prefix.len() as u64)
                .checked_add(len)
                .and_then(|v| v.checked_add(32))
                .ok_or_else(|| RocinError::Format("streaming archive overflow".into()))?;
            total_raw = total_raw
                .checked_add(entry_len)
                .ok_or_else(|| RocinError::Format("streaming archive overflow".into()))?;
            prepared.push(PreparedStreamItem {
                meta: f.clone(),
                file_len: len,
                #[cfg(unix)]
                dev,
                #[cfg(unix)]
                ino,
                entry_prefix: prefix,
            });
        }
        if padded_target < total_raw {
            return Err(RocinError::InvalidInput(
                "padded_target smaller than streaming archive".into(),
            ));
        }
        let mut header = Vec::with_capacity(20);
        header.extend_from_slice(&ARCHIVE_MAGIC);
        header.extend_from_slice(&(files.len() as u32).to_be_bytes());
        header.extend_from_slice(&total_raw.to_be_bytes());

        Ok(Self {
            header,
            header_pos: 0,
            items: prepared,
            cur_item: 0,
            cur_stage: 0,
            cur_prefix_pos: 0,
            cur_file: None,
            cur_file_rem: 0,
            cur_hasher: Sha256::new(),
            cur_trailer: [0u8; 32],
            cur_trailer_pos: 0,
            emitted: 0,
            padded_target,
        })
    }

    fn read_exact_chunk(&mut self, dst: &mut [u8]) -> Result<()> {
        let mut filled = 0usize;
        while filled < dst.len() {
            if self.header_pos < self.header.len() {
                let n = (self.header.len() - self.header_pos).min(dst.len() - filled);
                dst[filled..filled + n]
                    .copy_from_slice(&self.header[self.header_pos..self.header_pos + n]);
                self.header_pos += n;
                filled += n;
                self.emitted += n as u64;
                continue;
            }
            if self.cur_item < self.items.len() {
                match self.cur_stage {
                    0 => {
                        let prefix = &self.items[self.cur_item].entry_prefix;
                        let n = (prefix.len() - self.cur_prefix_pos).min(dst.len() - filled);
                        dst[filled..filled + n]
                            .copy_from_slice(&prefix[self.cur_prefix_pos..self.cur_prefix_pos + n]);
                        self.cur_prefix_pos += n;
                        filled += n;
                        self.emitted += n as u64;
                        if self.cur_prefix_pos == prefix.len() {
                            let item = &self.items[self.cur_item];
                            let (file, fmeta) = open_regular_readonly(&item.meta.path)?;
                            if fmeta.len() != item.file_len {
                                return Err(RocinError::InvalidInput(
                                    "input file size changed before reading".into(),
                                ));
                            }
                            #[cfg(unix)]
                            {
                                use std::os::unix::fs::MetadataExt;
                                if fmeta.dev() != item.dev || fmeta.ino() != item.ino {
                                    return Err(RocinError::Tampered(
                                        "input file replaced concurrently while sealing".into(),
                                    ));
                                }
                            }
                            self.cur_file = Some(file);
                            self.cur_file_rem = item.file_len;
                            self.cur_hasher = Sha256::new();
                            self.cur_stage = 1;
                        }
                    }
                    1 => {
                        let f = self.cur_file.as_mut().ok_or_else(|| {
                            RocinError::Format("streaming TLV reader missing open file".into())
                        })?;
                        if self.cur_file_rem == 0 {
                            let mut probe = [0u8; 1];
                            if read_retry_eintr(f, &mut probe)? != 0 {
                                return Err(RocinError::InvalidInput(
                                    "input file grew while sealing".into(),
                                ));
                            }
                            self.cur_file = None;
                            self.cur_trailer =
                                std::mem::take(&mut self.cur_hasher).finalize().into();
                            self.cur_trailer_pos = 0;
                            self.cur_stage = 2;
                        } else {
                            let want = self.cur_file_rem.min((dst.len() - filled) as u64) as usize;
                            let n = read_retry_eintr(f, &mut dst[filled..filled + want])?;
                            if n == 0 {
                                return Err(RocinError::InvalidInput(
                                    "input file truncated while sealing".into(),
                                ));
                            }
                            self.cur_hasher.update(&dst[filled..filled + n]);
                            filled += n;
                            self.cur_file_rem -= n as u64;
                            self.emitted += n as u64;
                        }
                    }
                    _ => {
                        let n = (32 - self.cur_trailer_pos).min(dst.len() - filled);
                        dst[filled..filled + n].copy_from_slice(
                            &self.cur_trailer[self.cur_trailer_pos..self.cur_trailer_pos + n],
                        );
                        self.cur_trailer_pos += n;
                        filled += n;
                        self.emitted += n as u64;
                        if self.cur_trailer_pos == 32 {
                            self.cur_item += 1;
                            self.cur_stage = 0;
                            self.cur_prefix_pos = 0;
                        }
                    }
                }
                continue;
            }
            // Trailing CSPRNG padding up to padded_target
            let n = (self.padded_target - self.emitted).min((dst.len() - filled) as u64) as usize;
            if n == 0 {
                return Err(RocinError::Format("unexpected EOF in streaming TLV".into()));
            }
            fill_random(&mut dst[filled..filled + n])?;
            filled += n;
            self.emitted += n as u64;
        }
        Ok(())
    }
}

/// Seals one or more files from disk into `out_zip_path` using constant RAM (`<= 1 Super-Stripe`),
/// optional lossless streaming metadata sanitization, size-budget verification, and **mandatory
/// post-export full readback verification**.
///
/// `progress_cb(completed_super_stripes, total_super_stripes)` returns `false` to cooperatively cancel.
pub fn seal_files_streaming(
    files: &[StreamInputFile],
    out_zip_path: &Path,
    opts: StreamSealOptions<'_>,
    progress_cb: Option<&dyn Fn(u64, u64) -> bool>,
) -> Result<StreamSealedResult> {
    if files.is_empty() || files.len() > MAX_STREAM_ARCHIVE_ENTRIES {
        return Err(RocinError::InvalidInput(
            "archive must contain 1..=1024 input files".into(),
        ));
    }
    if let Some(w) = opts.optional_wasm {
        if w.len() > MAX_STREAM_OPTIONAL_WASM_BYTES {
            return Err(RocinError::InvalidInput(
                "optional_wasm exceeds 32 MiB safety limit".into(),
            ));
        }
    }
    ensure_not_symlink_or_dir(out_zip_path, "output ZIP path")?;

    let mut seen_input_names = std::collections::HashSet::with_capacity(files.len());
    for f in files {
        validate_archive_item_name(&f.name)?;
        validate_mime(&f.mime)?;
        let _ = open_regular_readonly(&f.path)?;
        if paths_may_collide(&f.path, out_zip_path) {
            return Err(RocinError::InvalidInput(
                "output ZIP path must not collide with an input file".into(),
            ));
        }
        if !seen_input_names.insert(f.name.to_lowercase()) {
            return Err(RocinError::InvalidInput(format!(
                "duplicate archive item name (case-insensitive): {}",
                f.name
            )));
        }
    }

    let mut temp_guard = TempFilesGuard(Vec::new());
    let mut sensitive_guard = SensitiveTempFilesGuard(Vec::new());
    let work_dir = out_zip_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

    // Optional streaming lossless EXIF/MP4 sanitization into sibling temp files
    let effective_files: Vec<StreamInputFile> = if opts.sanitize_media {
        let mut out = Vec::with_capacity(files.len());
        let nonce: [u8; 8] = random_array()?;
        let nonce_hex = hex_encode(&nonce);
        let cancelled = Cell::new(false);
        let check_cancel = || -> bool {
            if cancelled.get() {
                return true;
            }
            if let Some(cb) = progress_cb {
                if !cb(0, 0) {
                    cancelled.set(true);
                    return true;
                }
            }
            false
        };
        for (idx, f) in files.iter().enumerate() {
            if check_cancel() {
                return Err(RocinError::InvalidInput("cancelled by caller".into()));
            }
            let tmp_path = work_dir.join(format!(".rt_san_{nonce_hex}_{idx}.tmp"));
            sensitive_guard.0.push(tmp_path.clone());
            sanitize_file_streaming_cancelable(
                &f.path,
                &tmp_path,
                f.entry_type,
                &f.name,
                &check_cancel,
            )?;
            out.push(StreamInputFile {
                entry_type: f.entry_type,
                name: f.name.clone(),
                mime: if f.mime.is_empty() {
                    f.entry_type.default_mime().into()
                } else {
                    f.mime.clone()
                },
                path: tmp_path,
            });
        }
        out
    } else {
        files.to_vec()
    };

    let mut orig_content_bytes = 0u64;
    let mut raw_archive_len = 20u64;
    let is_text_only = effective_files
        .iter()
        .all(|f| f.entry_type == EntryType::TextUtf8);
    for f in &effective_files {
        let (_opened, meta) = open_regular_readonly(&f.path)?;
        let sz = meta.len();
        orig_content_bytes = orig_content_bytes
            .checked_add(sz)
            .ok_or_else(|| RocinError::Format("archive content size overflow".into()))?;
        let entry_overhead = 1u64 + 2 + f.name.len() as u64 + 2 + f.mime.len() as u64 + 8 + 32;
        raw_archive_len = raw_archive_len
            .checked_add(entry_overhead)
            .and_then(|v| v.checked_add(sz))
            .ok_or_else(|| RocinError::Format("archive length overflow".into()))?;
    }

    let geom = CapsuleGeometry::plan(raw_archive_len, orig_content_bytes.max(1), is_text_only)?;
    let unlock_round = opts
        .lock_duration
        .compute_unlock_round(opts.current_round)?;
    let unlock_utc_sec = checked_quicknet_round_to_unix(unlock_round)
        .ok_or_else(|| RocinError::InvalidInput("unlock timestamp overflow".into()))?;
    let capsule_id: [u8; 16] = random_array()?;
    let capsule_salt: [u8; 32] = random_array()?;

    let beacon_pk = opts.beacon_pk_g2_override.unwrap_or(DRAND_PUBLIC_KEY_G2);
    let (k_time, timelock_ct) = seal_k_time_with_pk(&beacon_pk, unlock_round)?;

    let (protection_mode, k_user_opt, user_slots, recovery_sheet_raw) = match opts.secret {
        SealSecret::TwoFactorPassphrase { passphrase, argon2 } => {
            let (k_user, rc_secret, slots) =
                create_zero_oracle_slots(passphrase, k_time.as_slice(), &capsule_salt, argon2)?;
            let mut rc_arr = zeroize::Zeroizing::new([0u8; 32]);
            rc_arr.copy_from_slice(rc_secret.as_slice());
            let sheet = format_recovery_sheet(&rc_arr);
            (
                ProtectionMode::TwoFactorAnd,
                Some(k_user),
                Some(slots),
                Some(sheet),
            )
        }
        SealSecret::TimelockOnly {
            acknowledge_non_pq_and_public_unlock,
        } => {
            if !acknowledge_non_pq_and_public_unlock {
                return Err(RocinError::InvalidInput(
                    "TimelockOnly requires explicit consent".into(),
                ));
            }
            (ProtectionMode::TimelockOnly, None, None, None)
        }
    };
    let mut recovery_sheet_guard = ZeroizingOptSheet(recovery_sheet_raw);

    let ss_count_usize = usize::try_from(geom.super_stripe_count)
        .map_err(|_| RocinError::Format("super-stripe count exceeds usize".into()))?;
    let mut sb = Superblock {
        format_version: FORMAT_VERSION,
        layer_depth: 0,
        outer_wrap_flags: 0,
        decoy_slot_flags: 0,
        protection_mode,
        is_test_only_domain: opts.lock_duration.is_test_only(),
        tier: geom.tier,
        padded_plain_len: geom.padded_plain_len,
        capsule_id,
        capsule_salt,
        created_round: opts.current_round,
        unlock_round,
        unlock_utc_sec,
        timelock_slots: vec![TimelockSlot {
            slot_type: 1,
            chain_hash: DRAND_CHAIN_HASH,
            unlock_round,
            ciphertext: timelock_ct,
        }],
        user_slots,
        super_stripe_roots: Vec::with_capacity(ss_count_usize),
        capsule_merkle_root: [0u8; 32],
    };
    // Verify Superblock body capacity BEFORE running expensive multi-gigabyte encryption.
    sb.check_body_capacity(geom.super_stripe_count)?;

    let header_core_hash = sb.header_core_hash();
    let root_dek: SecureBuf = derive_root_dek(
        k_time.as_slice(),
        k_user_opt.as_ref().map(SecureBuf::as_slice),
        &sb.capsule_salt,
        sb.protection_mode,
        opts.lock_duration,
        &header_core_hash,
    )?;
    drop(k_time);
    drop(k_user_opt);

    // Write `capsule.rtime` into a unique sibling temp file one Super-Stripe at a time (constant RAM).
    let rtime_nonce: [u8; 8] = random_array()?;
    let tmp_rtime_path = work_dir.join(format!(".rt_seal_{}.rtime.tmp", hex_encode(&rtime_nonce)));
    temp_guard.0.push(tmp_rtime_path.clone());
    let (sb_offsets, _, total_rtime_len) = geom.layout_offsets()?;
    let mid_after = geom.mid_superblock_after_stripe();

    let rtime_sha512: [u8; 64] = {
        let mut rtime_file = open_private_new_file(&tmp_rtime_path, true)?;
        let zeros = vec![0u8; geom.superblock_len];
        rtime_file.write_all(&zeros)?;

        let mut tlv = StreamingTlvReader::new(&effective_files, geom.padded_plain_len)?;
        let mut global_chunk_start = 0u64;
        let total_chunks = geom.total_data_chunks;
        let chunk_plain_len = geom.chunk_plain_len;

        for ss_idx in 0..geom.super_stripe_count {
            if let Some(cb) = progress_cb {
                if !cb(ss_idx, geom.super_stripe_count) {
                    return Err(RocinError::InvalidInput("cancelled by caller".into()));
                }
            }
            let (k, _) = geom.super_stripe_km(ss_idx)?;
            let n_chunks = geom.interleave_stripes * k;
            let mut plain_chunks: Vec<zeroize::Zeroizing<Vec<u8>>> = Vec::with_capacity(n_chunks);
            for _ in 0..n_chunks {
                let mut buf = zeroize::Zeroizing::new(vec![0u8; chunk_plain_len]);
                tlv.read_exact_chunk(&mut buf)?;
                plain_chunks.push(buf);
            }

            let enc_chunk =
                |(local_i, plain): (usize, &zeroize::Zeroizing<Vec<u8>>)| -> Result<Vec<u8>> {
                    let c_idx = global_chunk_start + local_i as u64;
                    let is_final = c_idx + 1 == total_chunks;
                    encrypt_chunk_record(
                        root_dek.as_slice(),
                        &sb.capsule_id,
                        sb.layer_depth,
                        c_idx,
                        is_final,
                        plain.as_slice(),
                    )
                };
            #[cfg(feature = "parallel")]
            let shards: Vec<Vec<u8>> = plain_chunks
                .par_iter()
                .enumerate()
                .map(enc_chunk)
                .collect::<Result<Vec<_>>>()?;
            #[cfg(not(feature = "parallel"))]
            let shards: Vec<Vec<u8>> = plain_chunks
                .iter()
                .enumerate()
                .map(enc_chunk)
                .collect::<Result<Vec<_>>>()?;

            drop(plain_chunks);
            global_chunk_start += n_chunks as u64;

            let enc_ss = encode_super_stripe(&shards, geom.interleave_stripes, k, geom.shard_len)?;
            sb.super_stripe_roots.push(enc_ss.super_stripe_root);
            rtime_file.write_all(&enc_ss.wire_bytes)?;

            if ss_idx + 1 == mid_after {
                rtime_file.write_all(&zeros)?;
            }
        }
        // Zeroize root DEK immediately after encrypting the final Super-Stripe.
        drop(root_dek);
        rtime_file.write_all(&zeros)?;

        sb.capsule_merkle_root = compute_capsule_merkle_root(&sb.super_stripe_roots);
        for (copy_i, &off) in sb_offsets.iter().enumerate() {
            let encoded = sb.encode_copy(copy_i as u8, off, total_rtime_len)?;
            rtime_file.seek(SeekFrom::Start(off))?;
            rtime_file.write_all(&encoded)?;
        }
        rtime_file.flush()?;

        rtime_file.seek(SeekFrom::Start(0))?;
        let mut sha = Sha512::new();
        let mut buf = vec![0u8; 256 * 1024];
        loop {
            let n = read_retry_eintr(&mut rtime_file, &mut buf)?;
            if n == 0 {
                break;
            }
            sha.update(&buf[..n]);
        }
        sha.finalize().into()
    };

    let wasm_to_embed: Option<&[u8]> = opts.optional_wasm.filter(|w| {
        !opts.auto_embed_wasm_within_budget
            || should_auto_embed_wasm(
                orig_content_bytes,
                is_text_only,
                total_rtime_len,
                w.len() as u64,
            )
    });
    let embedded_wasm_meta = wasm_to_embed.map(|w| {
        let wasm_sha512: [u8; 64] = Sha512::digest(w).into();
        EmbeddedWasmMeta {
            filename: "decryptor.wasm".into(),
            sha512_hex: hex_encode(&wasm_sha512),
            size_bytes: w.len() as u64,
            dual_pqc_signature: opts.optional_wasm_sig.clone(),
        }
    });

    let manifest = build_manifest_from_sb(
        &sb,
        &geom,
        total_rtime_len,
        &rtime_sha512,
        embedded_wasm_meta,
    );

    // Stage ZIP in sibling temp file, enforce exact u128 size budget, and complete full
    // readback verification BEFORE atomically renaming to `out_zip_path`.
    let zip_nonce: [u8; 8] = random_array()?;
    let tmp_zip = work_dir.join(format!(".rt_zip_{}.tmp", hex_encode(&zip_nonce)));
    let mut tmp_zip_guard = TempFilesGuard(vec![tmp_zip.clone()]);
    let output_zip_bytes =
        write_capsule_zip_to_temp(&tmp_zip, &manifest, &tmp_rtime_path, wasm_to_embed)?;

    if opts.enforce_size_budget {
        if is_text_only {
            if orig_content_bytes >= 10 * 1024 {
                let limit_u128 = (orig_content_bytes as u128).saturating_mul(MAX_TEXT_BUDGET_MUL);
                if (output_zip_bytes as u128) > limit_u128 {
                    return Err(RocinError::BudgetExceeded {
                        actual_bytes: output_zip_bytes,
                        limit_bytes: limit_u128.min(u64::MAX as u128) as u64,
                    });
                }
            }
        } else if orig_content_bytes >= 60 * 1024 {
            let limit_u128 = (orig_content_bytes as u128).saturating_mul(MAX_MEDIA_BUDGET_MUL);
            if (output_zip_bytes as u128) > limit_u128 {
                return Err(RocinError::BudgetExceeded {
                    actual_bytes: output_zip_bytes,
                    limit_bytes: limit_u128.min(u64::MAX as u128) as u64,
                });
            }
        }
    }

    // Mandatory post-export full readback verification BEFORE atomic publish!
    let readback_health = verify_capsule_zip_file_readback(&tmp_zip, &manifest)?;
    ensure_not_symlink_or_dir(out_zip_path, "output ZIP path")?;
    std::fs::rename(&tmp_zip, out_zip_path)?;
    sync_parent_dir(out_zip_path);
    tmp_zip_guard.0.clear();

    if let Some(cb) = progress_cb {
        let _ = cb(geom.super_stripe_count, geom.super_stripe_count);
    }

    Ok(StreamSealedResult {
        output_zip_bytes,
        manifest,
        recovery_sheet: recovery_sheet_guard.0.take(),
        geometry: geom,
        readback_health,
    })
}

fn stream_entry_sha512(file: &mut File, data_offset: u64, size: u64) -> Result<[u8; 64]> {
    file.seek(SeekFrom::Start(data_offset))?;
    let mut sha = Sha512::new();
    let mut buf = vec![0u8; 256 * 1024];
    let mut rem = size;
    while rem > 0 {
        let take = rem.min(buf.len() as u64) as usize;
        file.read_exact(&mut buf[..take])?;
        sha.update(&buf[..take]);
        rem -= take as u64;
    }
    Ok(sha.finalize().into())
}

fn verify_capsule_zip_file_readback(
    zip_path: &Path,
    expected_manifest: &CapsuleManifest,
) -> Result<ContainerHealthReport> {
    let (file, _) = open_regular_readonly(zip_path)?;
    let mut zr = Zip64Reader::open(file)?;

    let expect_wasm = expected_manifest.core.embedded_wasm.is_some();
    let expected_count = if expect_wasm { 6 } else { 5 };
    if zr.entries().len() != expected_count {
        return Err(RocinError::Tampered(
            "unexpected ZIP64 entry count during readback".into(),
        ));
    }
    for entry in zr.entries().to_vec() {
        let allowed = matches!(
            entry.name.as_str(),
            "manifest.json"
                | "capsule.rtime"
                | "SPEC_V1.md"
                | "KAT_VECTORS.json"
                | "README_2036.txt"
        ) || (expect_wasm && entry.name == "decryptor.wasm");
        if !allowed {
            return Err(RocinError::Tampered(format!(
                "unexpected ZIP64 entry during readback: {}",
                entry.name
            )));
        }
        if !zr.verify_entry_crc(&entry.name)? {
            return Err(RocinError::Tampered(format!(
                "ZIP64 CRC-32 readback failed for {}",
                entry.name
            )));
        }
    }

    let manifest_bytes = zr.read_entry_bytes("manifest.json", 1024 * 1024)?;
    let parsed_manifest: CapsuleManifest = serde_json::from_slice(&manifest_bytes)
        .map_err(|e| RocinError::Tampered(format!("readback manifest.json parse failed: {e}")))?;
    if &parsed_manifest != expected_manifest {
        return Err(RocinError::Tampered(
            "readback manifest.json content mismatch".into(),
        ));
    }

    let spec_bytes = zr.read_entry_bytes("SPEC_V1.md", 4 * 1024 * 1024)?;
    let spec_sha: [u8; 32] = Sha256::digest(&spec_bytes).into();
    if !ct_eq(
        hex_encode(&spec_sha).as_bytes(),
        expected_manifest.core.spec_sha256_hex.as_bytes(),
    ) {
        return Err(RocinError::Tampered(
            "readback SPEC_V1.md SHA-256 mismatch".into(),
        ));
    }

    let kat_bytes = zr.read_entry_bytes("KAT_VECTORS.json", 4 * 1024 * 1024)?;
    let kat_sha: [u8; 32] = Sha256::digest(&kat_bytes).into();
    if !ct_eq(
        hex_encode(&kat_sha).as_bytes(),
        expected_manifest.core.kat_sha256_hex.as_bytes(),
    ) {
        return Err(RocinError::Tampered(
            "readback KAT_VECTORS.json SHA-256 mismatch".into(),
        ));
    }

    let readme_bytes = zr.read_entry_bytes("README_2036.txt", 256 * 1024)?;
    if readme_bytes != README_2036_TEMPLATE.as_bytes() {
        return Err(RocinError::Tampered(
            "readback README_2036.txt content mismatch".into(),
        ));
    }

    let rtime_info = zr
        .find_entry("capsule.rtime")
        .ok_or_else(|| RocinError::Tampered("readback missing capsule.rtime".into()))?
        .clone();
    if rtime_info.size != expected_manifest.core.capsule_rtime_bytes {
        return Err(RocinError::Tampered(
            "readback capsule.rtime byte length mismatch".into(),
        ));
    }
    let wasm_info_opt = zr.find_entry("decryptor.wasm").cloned();

    let mut inner_file = zr.into_inner();
    let actual_rtime_sha =
        stream_entry_sha512(&mut inner_file, rtime_info.data_offset, rtime_info.size)?;
    if !ct_eq(
        hex_encode(&actual_rtime_sha).as_bytes(),
        expected_manifest.core.capsule_rtime_sha512_hex.as_bytes(),
    ) {
        return Err(RocinError::Tampered(
            "readback capsule.rtime SHA-512 mismatch".into(),
        ));
    }

    if let Some(ref wm) = expected_manifest.core.embedded_wasm {
        let wi = wasm_info_opt
            .ok_or_else(|| RocinError::Tampered("readback missing decryptor.wasm".into()))?;
        if wi.size != wm.size_bytes {
            return Err(RocinError::Tampered(
                "readback decryptor.wasm byte length mismatch".into(),
            ));
        }
        let actual_wasm_sha = stream_entry_sha512(&mut inner_file, wi.data_offset, wi.size)?;
        if !ct_eq(
            hex_encode(&actual_wasm_sha).as_bytes(),
            wm.sha512_hex.as_bytes(),
        ) {
            return Err(RocinError::Tampered(
                "readback decryptor.wasm SHA-512 mismatch".into(),
            ));
        }
    }
    drop(inner_file);

    let (sb, geom, rtime_start, rtime_len, used_carving) = locate_rtime_in_file(zip_path)?;
    if used_carving || rtime_len != expected_manifest.core.capsule_rtime_bytes {
        return Err(RocinError::Tampered(
            "readback capsule.rtime was not cleanly locatable via ZIP64".into(),
        ));
    }
    if !ct_eq(
        hex_encode(&sb.capsule_merkle_root).as_bytes(),
        expected_manifest.core.capsule_merkle_root_hex.as_bytes(),
    ) {
        return Err(RocinError::Tampered(
            "readback capsule Merkle root mismatch".into(),
        ));
    }
    let health = inspect_health_inner(zip_path, &sb, &geom, rtime_start)?;
    if !health.recoverable || health.needs_repair || health.healthy_superblock_copies != 3 {
        return Err(RocinError::Tampered(
            "mandatory post-export readback health check failed".into(),
        ));
    }
    Ok(health)
}

fn build_manifest_from_sb(
    sb: &Superblock,
    geom: &CapsuleGeometry,
    total_rtime_len: u64,
    rtime_sha512: &[u8; 64],
    embedded_wasm: Option<EmbeddedWasmMeta>,
) -> CapsuleManifest {
    let spec_sha256: [u8; 32] = Sha256::digest(EMBEDDED_SPEC_V1_MD.as_bytes()).into();
    let kat_sha256: [u8; 32] = Sha256::digest(EMBEDDED_KAT_VECTORS_JSON.as_bytes()).into();
    let core = ManifestCore {
        format_version: FORMAT_VERSION,
        layer_depth: sb.layer_depth,
        capsule_id_hex: hex_encode(&sb.capsule_id),
        protection_mode: match sb.protection_mode {
            ProtectionMode::TwoFactorAnd => "two-factor-and".into(),
            ProtectionMode::TimelockOnly => "timelock-only".into(),
        },
        is_test_only_domain: sb.is_test_only_domain,
        beacon_network: DRAND_NETWORK_ID.into(),
        beacon_scheme: DRAND_SCHEME_ID.into(),
        beacon_chain_hash: DRAND_CHAIN_HASH_HEX.into(),
        created_round: sb.created_round,
        unlock_round: sb.unlock_round,
        unlock_utc_unix: sb.unlock_utc_sec,
        geometry_tier: geom.tier.name().into(),
        chunk_plain_bytes: geom.chunk_plain_len,
        interleave_stripes: geom.interleave_stripes,
        fec_redundancy_percent: 100,
        capsule_rtime_bytes: total_rtime_len,
        capsule_rtime_sha512_hex: hex_encode(rtime_sha512),
        capsule_merkle_root_hex: hex_encode(&sb.capsule_merkle_root),
        spec_sha256_hex: hex_encode(&spec_sha256),
        kat_sha256_hex: hex_encode(&kat_sha256),
        embedded_wasm,
        ai_preferences: AiPreferences::default(),
        default_relays: DRAND_DEFAULT_RELAYS.iter().map(|s| (*s).into()).collect(),
    };
    CapsuleManifest {
        core,
        manifest_signer_mldsa65_pk_hex: None,
        manifest_signer_slh_dsa_pk_hex: None,
        manifest_dual_pqc_sig: None,
    }
}

fn write_capsule_zip_to_temp(
    tmp_zip_path: &Path,
    manifest: &CapsuleManifest,
    rtime_path: &Path,
    optional_wasm: Option<&[u8]>,
) -> Result<u64> {
    let manifest_bytes = serde_json::to_vec_pretty(manifest)
        .map_err(|e| RocinError::Format(format!("manifest json error: {e}")))?;
    let out_file = open_private_new_file(tmp_zip_path, false)?;
    let mut zw = Zip64Writer::new(out_file);
    zw.write_bytes_entry("manifest.json", &manifest_bytes)?;
    let (mut rtime_reader, _) = open_regular_readonly(rtime_path)?;
    zw.write_stream_entry("capsule.rtime", &mut rtime_reader)?;
    zw.write_bytes_entry("SPEC_V1.md", EMBEDDED_SPEC_V1_MD.as_bytes())?;
    zw.write_bytes_entry("KAT_VECTORS.json", EMBEDDED_KAT_VECTORS_JSON.as_bytes())?;
    zw.write_bytes_entry("README_2036.txt", README_2036_TEMPLATE.as_bytes())?;
    if let Some(wasm) = optional_wasm {
        zw.write_bytes_entry("decryptor.wasm", wasm)?;
    }
    let mut f = zw.finish()?;
    f.sync_all()?;
    let total_len = f.seek(SeekFrom::End(0))?;
    Ok(total_len)
}

/// Locates `capsule.rtime` inside a `.zip` file using ZIP64 metadata or streaming block-carving
/// (reads 1 MiB windows instead of loading a 20 GiB file into RAM).
pub fn locate_rtime_in_file(path: &Path) -> Result<(Superblock, CapsuleGeometry, u64, u64, bool)> {
    let (mut f, _) = open_regular_readonly(path)?;
    let file_len = f.seek(SeekFrom::End(0))?;
    let mut sb_buf = vec![0u8; 64 * 1024];

    // Fast path: standard ZIP64 reader (probe SB Copy #0 at start, then SB Copy #2 at tail).
    if let Ok((zip_file, _)) = open_regular_readonly(path) {
        if let Ok(zr) = Zip64Reader::open(zip_file) {
            if let Some(info) = zr.find_entry("capsule.rtime") {
                if info
                    .data_offset
                    .checked_add(info.size)
                    .is_some_and(|end| end <= file_len)
                {
                    let read_len = info.size.min(sb_buf.len() as u64) as usize;
                    if f.seek(SeekFrom::Start(info.data_offset)).is_ok()
                        && f.read_exact(&mut sb_buf[..read_len]).is_ok()
                    {
                        if let Ok((sb, _, 0, total, _)) =
                            Superblock::decode_copy(&sb_buf[..read_len])
                        {
                            if total == info.size {
                                let geom = sb.geometry()?;
                                return Ok((sb, geom, info.data_offset, total, false));
                            }
                        }
                    }
                    // If SB Copy #0 is damaged, probe SB Copy #2 at the exact tail of `capsule.rtime`
                    // before falling back to full-file streaming carving.
                    for &sb_len in &[4096usize, 16_384, 65_536] {
                        if let Some(rel_off) = info.size.checked_sub(sb_len as u64) {
                            let tail_abs = info.data_offset + rel_off;
                            if f.seek(SeekFrom::Start(tail_abs)).is_ok()
                                && f.read_exact(&mut sb_buf[..sb_len]).is_ok()
                            {
                                if let Ok((sb, 2, sb_off, total, _)) =
                                    Superblock::decode_copy(&sb_buf[..sb_len])
                                {
                                    if sb_off == rel_off && total == info.size {
                                        let geom = sb.geometry()?;
                                        if geom.superblock_len == sb_len {
                                            return Ok((sb, geom, info.data_offset, total, false));
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // Streaming carving path: scan 1 MiB overlapping windows for `RTIME1_SUPERBLK!`.
    const WINDOW: usize = 1024 * 1024;
    const OVERLAP: usize = 64 * 1024;
    let mut offset = 0u64;
    let mut candidates_checked = 0usize;
    let mut buf = vec![0u8; WINDOW + OVERLAP];
    while offset < file_len {
        let to_read = (file_len - offset).min(buf.len() as u64) as usize;
        f.seek(SeekFrom::Start(offset))?;
        f.read_exact(&mut buf[..to_read])?;

        let mut pos = 0usize;
        while pos + 64 <= to_read {
            if let Some(rel) = buf[pos..to_read]
                .windows(16)
                .position(|w| w == SUPERBLOCK_MAGIC)
            {
                candidates_checked += 1;
                if candidates_checked > MAX_STREAM_CARVE_CANDIDATES {
                    return Err(RocinError::Format(
                        "superblock carving candidate limit exceeded".into(),
                    ));
                }
                let hit = pos + rel;
                let abs_hit = offset + hit as u64;
                let sb_read = (file_len - abs_hit).min(sb_buf.len() as u64) as usize;
                f.seek(SeekFrom::Start(abs_hit))?;
                f.read_exact(&mut sb_buf[..sb_read])?;
                if Superblock::parse_sync_header(&sb_buf[..sb_read]).is_ok() {
                    if let Ok((sb, _, sb_off, total_len, _)) =
                        Superblock::decode_copy(&sb_buf[..sb_read])
                    {
                        if abs_hit >= sb_off
                            && (abs_hit - sb_off)
                                .checked_add(total_len)
                                .is_some_and(|end| end <= file_len)
                        {
                            let geom = sb.geometry()?;
                            return Ok((sb, geom, abs_hit - sb_off, total_len, true));
                        }
                    }
                }
                pos = hit + 1;
            } else {
                break;
            }
        }
        if offset + to_read as u64 >= file_len {
            break;
        }
        offset += WINDOW as u64;
    }

    Err(RocinError::Format(
        "no valid Rocin'Time Superblock found in file".into(),
    ))
}

/// Constant-RAM streaming parallel bit-rot health scan for arbitrarily large `.zip` capsules.
pub fn inspect_file_health_streaming(path: &Path) -> Result<ContainerHealthReport> {
    let (sb, geom, rtime_start, _rtime_len, _) = locate_rtime_in_file(path)?;
    inspect_health_inner(path, &sb, &geom, rtime_start)
}

/// Full non-secret metadata + bit-rot health summary for UI display.
pub fn inspect_file_summary_streaming(path: &Path) -> Result<CapsuleInspectSummary> {
    let (sb, geom, rtime_start, _rtime_len, used_carving) = locate_rtime_in_file(path)?;
    let h = inspect_health_inner(path, &sb, &geom, rtime_start)?;
    Ok(CapsuleInspectSummary {
        capsule_id_hex: hex_encode(&sb.capsule_id),
        protection_mode: match sb.protection_mode {
            ProtectionMode::TwoFactorAnd => "two-factor-and".into(),
            ProtectionMode::TimelockOnly => "timelock-only".into(),
        },
        is_test_only_domain: sb.is_test_only_domain,
        created_round: sb.created_round,
        unlock_round: sb.unlock_round,
        unlock_utc_unix: sb.unlock_utc_sec,
        used_carving,
        geometry_tier: geom.tier.name().into(),
        healthy_superblock_copies: h.healthy_superblock_copies,
        total_shards: h.total_shards,
        healthy_shards: h.healthy_shards,
        damaged_shards: h.damaged_shards,
        health_ratio: h.health_ratio,
        worst_stripe_margin: h.worst_stripe_margin,
        remaining_burst_tolerance_bytes: h.remaining_burst_tolerance_bytes,
        recoverable: h.recoverable,
        needs_repair: h.needs_repair,
    })
}

fn inspect_health_inner(
    path: &Path,
    sb: &Superblock,
    geom: &CapsuleGeometry,
    rtime_start: u64,
) -> Result<ContainerHealthReport> {
    let (sb_offsets, ss_offsets, _) = geom.layout_offsets()?;
    let (mut f, _) = open_regular_readonly(path)?;

    let mut healthy_sb_copies = 0u8;
    let mut sb_needs_repair = false;
    let mut sb_buf = vec![0u8; geom.superblock_len];
    for (idx, &off) in sb_offsets.iter().enumerate() {
        let abs_off = rtime_start
            .checked_add(off)
            .ok_or_else(|| RocinError::Format("superblock file offset overflow".into()))?;
        if f.seek(SeekFrom::Start(abs_off)).is_ok() && f.read_exact(&mut sb_buf).is_ok() {
            match Superblock::decode_copy(&sb_buf) {
                Ok((sb_i, copy_i, _, _, rs_used)) if copy_i == idx as u8 && &sb_i == sb => {
                    healthy_sb_copies += 1;
                    if rs_used {
                        sb_needs_repair = true;
                    }
                }
                _ => sb_needs_repair = true,
            }
        } else {
            sb_needs_repair = true;
        }
    }

    let ss_count = usize::try_from(geom.super_stripe_count)
        .map_err(|_| RocinError::Format("super-stripe count exceeds platform usize".into()))?;
    if sb.super_stripe_roots.len() != ss_count {
        return Err(RocinError::Format(
            "super_stripe_roots count mismatch with geometry".into(),
        ));
    }
    let mut stripes_health: Vec<SuperStripeHealth> = Vec::new();
    stripes_health
        .try_reserve_exact(ss_count)
        .map_err(|_| RocinError::Format("health report allocation failed".into()))?;
    let mut total_shards = 0usize;
    let mut healthy_shards = 0usize;
    let mut worst_margin = isize::MAX;
    let mut all_recoverable = true;
    let mut any_tmr_repaired = false;

    for ss_idx in 0..geom.super_stripe_count {
        let (k, _) = geom.super_stripe_km(ss_idx)?;
        let wire_len = usize::try_from(geom.super_stripe_wire_len(ss_idx)?)
            .map_err(|_| RocinError::Format("super-stripe wire length exceeds usize".into()))?;
        let ss_pos = rtime_start
            .checked_add(ss_offsets[ss_idx as usize])
            .ok_or_else(|| RocinError::Format("super-stripe file offset overflow".into()))?;
        let mut ss_buf = Vec::new();
        ss_buf
            .try_reserve_exact(wire_len)
            .map_err(|_| RocinError::Format("super-stripe read buffer allocation failed".into()))?;
        ss_buf.resize(wire_len, 0u8);
        f.seek(SeekFrom::Start(ss_pos))?;
        f.read_exact(&mut ss_buf)?;
        let h = inspect_super_stripe_health(
            &ss_buf,
            ss_idx,
            geom.interleave_stripes,
            k,
            geom.shard_len,
            Some(&sb.super_stripe_roots[ss_idx as usize]),
        )?;
        total_shards = total_shards.saturating_add(h.total_shards);
        healthy_shards = healthy_shards.saturating_add(h.healthy_shards);
        worst_margin = worst_margin.min(h.worst_stripe_margin);
        if !h.recoverable {
            all_recoverable = false;
        }
        if h.tmr_hash_table_repaired {
            any_tmr_repaired = true;
        }
        stripes_health.push(h);
    }

    if worst_margin == isize::MAX {
        worst_margin = 0;
    }
    let damaged_shards = total_shards.saturating_sub(healthy_shards);
    let health_ratio = if total_shards == 0 {
        0.0
    } else {
        healthy_shards as f64 / total_shards as f64
    };
    let remaining_burst_tolerance_bytes = if worst_margin <= 0 {
        0
    } else {
        (worst_margin as u64)
            .saturating_mul(geom.interleave_stripes as u64)
            .saturating_mul(geom.shard_len as u64)
    };
    let needs_repair =
        damaged_shards > 0 || sb_needs_repair || healthy_sb_copies < 3 || any_tmr_repaired;

    Ok(ContainerHealthReport {
        geometry: *geom,
        healthy_superblock_copies: healthy_sb_copies,
        total_shards,
        healthy_shards,
        damaged_shards,
        health_ratio,
        worst_stripe_margin: worst_margin,
        remaining_burst_tolerance_bytes,
        recoverable: all_recoverable,
        needs_repair,
        super_stripes: stripes_health,
    })
}

/// Constant-RAM streaming reader & multi-copy shard merger for a single Super-Stripe.
///
/// Peak RAM is bounded to ONE Super-Stripe (`merged_buf`) regardless of how many copies
/// (`1..=32`) are supplied. Returns `(data_shards, copy0_damaged_data, copy0_damaged_all)`.
#[allow(clippy::too_many_arguments)]
fn read_and_merge_super_stripe_streaming(
    files: &mut [(File, u64)],
    ss_offset: u64,
    interleave_stripes: usize,
    k: usize,
    shard_len: usize,
    wire_len: usize,
    expected_root: &[u8; 32],
) -> Result<(Vec<Vec<u8>>, usize, usize)> {
    let data_shard_count = interleave_stripes
        .checked_mul(k)
        .ok_or_else(|| RocinError::Format("super-stripe data shard count overflow".into()))?;
    let total_shards = data_shard_count
        .checked_mul(2)
        .ok_or_else(|| RocinError::Format("super-stripe total shard count overflow".into()))?;
    let data_region_len = total_shards
        .checked_mul(shard_len)
        .ok_or_else(|| RocinError::Format("super-stripe data region overflow".into()))?;
    let table_len = total_shards
        .checked_mul(32)
        .ok_or_else(|| RocinError::Format("super-stripe hash table overflow".into()))?;
    let tmr_len = table_len
        .checked_mul(3)
        .ok_or_else(|| RocinError::Format("super-stripe TMR table overflow".into()))?;
    if data_region_len
        .checked_add(tmr_len)
        .is_none_or(|sum| sum != wire_len)
    {
        return Err(RocinError::Format(
            "super-stripe wire length mismatch".into(),
        ));
    }

    // 1. Read only the compact 3x TMR suffix from every readable copy first.
    let mut tmr_bufs: Vec<Vec<u8>> = Vec::with_capacity(files.len());
    for (f, rtime_start) in files.iter_mut() {
        let Some(tmr_pos) = rtime_start
            .checked_add(ss_offset)
            .and_then(|p| p.checked_add(data_region_len as u64))
        else {
            continue;
        };
        let mut tmr = Vec::new();
        tmr.try_reserve_exact(tmr_len)
            .map_err(|_| RocinError::Format("super-stripe TMR buffer allocation failed".into()))?;
        tmr.resize(tmr_len, 0u8);
        if f.seek(SeekFrom::Start(tmr_pos)).is_ok() && f.read_exact(&mut tmr).is_ok() {
            tmr_bufs.push(tmr);
        }
    }
    if tmr_bufs.is_empty() {
        return Err(RocinError::Format(
            "no readable copies of super-stripe".into(),
        ));
    }
    let tmr_views: Vec<&[u8]> = tmr_bufs.iter().map(Vec::as_slice).collect();
    let hashes = recover_tmr_slices(&tmr_views, total_shards, Some(expected_root))?;
    drop(tmr_bufs);

    // 2. Allocate ONE Super-Stripe buffer and populate its authoritative 3x TMR suffix.
    let mut merged_buf = Vec::new();
    merged_buf
        .try_reserve_exact(wire_len)
        .map_err(|_| RocinError::Format("super-stripe merge buffer allocation failed".into()))?;
    merged_buf.resize(wire_len, 0u8);
    for copy_i in 0..3 {
        let base = data_region_len + copy_i * table_len;
        for (idx, digest) in hashes.iter().enumerate() {
            let off = base + idx * 32;
            merged_buf[off..off + 32].copy_from_slice(digest);
        }
    }

    // 3. Load copy 0 into `merged_buf[..data_region_len]` and validate every shard hash.
    let mut filled = vec![false; total_shards];
    let mut shard_scratch = Vec::new();
    shard_scratch
        .try_reserve_exact(shard_len)
        .map_err(|_| RocinError::Format("shard scratch buffer allocation failed".into()))?;
    shard_scratch.resize(shard_len, 0u8);

    if let Some((f0, rtime_start0)) = files.first_mut() {
        if let Some(ss_pos0) = rtime_start0.checked_add(ss_offset) {
            if f0.seek(SeekFrom::Start(ss_pos0)).is_ok()
                && f0.read_exact(&mut merged_buf[..data_region_len]).is_ok()
            {
                let check_idx = |flat_idx: usize| -> bool {
                    let start = flat_idx * shard_len;
                    ct_eq(
                        &hash_shard(&merged_buf[start..start + shard_len]),
                        &hashes[flat_idx],
                    )
                };
                #[cfg(feature = "parallel")]
                {
                    filled = (0..total_shards).into_par_iter().map(check_idx).collect();
                }
                #[cfg(not(feature = "parallel"))]
                {
                    filled = (0..total_shards).map(check_idx).collect();
                }
            } else {
                // Truncated/short copy 0: rescue any intact shards individually.
                for flat_idx in 0..total_shards {
                    let Some(sh_pos) = ss_pos0.checked_add((flat_idx * shard_len) as u64) else {
                        continue;
                    };
                    if f0.seek(SeekFrom::Start(sh_pos)).is_ok()
                        && f0.read_exact(&mut shard_scratch).is_ok()
                        && ct_eq(&hash_shard(&shard_scratch), &hashes[flat_idx])
                    {
                        let start = flat_idx * shard_len;
                        merged_buf[start..start + shard_len].copy_from_slice(&shard_scratch);
                        filled[flat_idx] = true;
                    }
                }
            }
        }
    }

    let mut copy0_damaged_data = 0usize;
    let mut copy0_damaged_all = 0usize;
    for (flat_idx, &ok) in filled.iter().enumerate() {
        if !ok {
            copy0_damaged_all += 1;
            if flat_idx < data_shard_count {
                copy0_damaged_data += 1;
            }
        }
    }

    // 4. For any shard missing/corrupt in copy 0, stream-merge from peer copies without
    //    allocating additional full Super-Stripe buffers.
    if copy0_damaged_all > 0 && files.len() > 1 {
        let mut remaining = copy0_damaged_all;
        for (f, rtime_start) in files.iter_mut().skip(1) {
            if remaining == 0 {
                break;
            }
            let Some(ss_pos) = rtime_start.checked_add(ss_offset) else {
                continue;
            };
            for flat_idx in 0..total_shards {
                if filled[flat_idx] {
                    continue;
                }
                let Some(sh_pos) = ss_pos.checked_add((flat_idx * shard_len) as u64) else {
                    continue;
                };
                if f.seek(SeekFrom::Start(sh_pos)).is_ok()
                    && f.read_exact(&mut shard_scratch).is_ok()
                    && ct_eq(&hash_shard(&shard_scratch), &hashes[flat_idx])
                {
                    let start = flat_idx * shard_len;
                    merged_buf[start..start + shard_len].copy_from_slice(&shard_scratch);
                    filled[flat_idx] = true;
                    remaining -= 1;
                    if remaining == 0 {
                        break;
                    }
                }
            }
        }
    }

    // Ensure any still-unfilled shard slot cannot accidentally match its expected hash.
    for (flat_idx, &ok) in filled.iter().enumerate() {
        if !ok {
            let start = flat_idx * shard_len;
            if ct_eq(
                &hash_shard(&merged_buf[start..start + shard_len]),
                &hashes[flat_idx],
            ) {
                merged_buf[start] ^= 0xFF;
            }
        }
    }
    drop(shard_scratch);

    let (data_shards, _rs_repaired) = decode_or_merge_super_stripe(
        &[merged_buf.as_slice()],
        interleave_stripes,
        k,
        shard_len,
        Some(expected_root),
    )?;
    drop(merged_buf);

    Ok((data_shards, copy0_damaged_data, copy0_damaged_all))
}

/// Constant-RAM streaming non-decrypting Scrub & Repair (Idea 1 + Idea 8 multi-copy merge).
///
/// Works WITHOUT `drand` signature or passphrase: merges surviving shards across all provided
/// copies of the same capsule, repairs damaged shards via RS-FEC, and writes a fresh 100%-healthy
/// Store-only ZIP64 to `out_zip_path`.
pub fn scrub_files_streaming(
    paths: &[&Path],
    out_zip_path: &Path,
    progress_cb: Option<&dyn Fn(u64, u64) -> bool>,
) -> Result<StreamScrubResult> {
    if paths.is_empty() || paths.len() > MAX_STREAM_COPY_PATHS {
        return Err(RocinError::InvalidInput(
            "input capsule paths count out of bounds (1..=32)".into(),
        ));
    }
    ensure_not_symlink_or_dir(out_zip_path, "scrub output ZIP path")?;
    for &p in paths {
        if paths_may_collide(p, out_zip_path) {
            return Err(RocinError::InvalidInput(
                "scrub output ZIP path must not collide with an input capsule file".into(),
            ));
        }
    }
    let mut located = Vec::with_capacity(paths.len());
    let mut used_carving = false;
    for &p in paths {
        if let Ok(loc) = locate_rtime_in_file(p) {
            if loc.4 {
                used_carving = true;
            }
            located.push((p, loc));
        }
    }
    if located.is_empty() {
        return Err(RocinError::Format(
            "none of the input files contained a valid Rocin'Time Superblock".into(),
        ));
    }
    let (sb, geom, _, total_rtime_len, _) = located[0].1.clone();
    for (_, loc) in &located[1..] {
        if loc.0 != sb || loc.1 != geom || loc.3 != total_rtime_len {
            return Err(RocinError::InvalidInput(
                "input files belong to different capsules".into(),
            ));
        }
    }

    let (sb_offsets, ss_offsets, expected_len) = geom.layout_offsets()?;
    if expected_len != total_rtime_len {
        return Err(RocinError::Format(
            "superblock total length mismatch".into(),
        ));
    }
    let mid_after = geom.mid_superblock_after_stripe();

    let work_dir = out_zip_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let scrub_nonce: [u8; 8] = random_array()?;
    let tmp_rtime_path = work_dir.join(format!(".rt_scrub_{}.rtime.tmp", hex_encode(&scrub_nonce)));
    let _guard = TempFilesGuard(vec![tmp_rtime_path.clone()]);

    let mut files: Vec<(File, u64)> = Vec::with_capacity(located.len());
    for (p, loc) in &located {
        let (f, _) = open_regular_readonly(p)?;
        files.push((f, loc.2));
    }

    let mut out_rtime = open_private_new_file(&tmp_rtime_path, true)?;
    let sb0 = sb.encode_copy(0, sb_offsets[0], total_rtime_len)?;
    out_rtime.write_all(&sb0)?;

    let mut total_repaired = 0usize;
    for ss_idx in 0..geom.super_stripe_count {
        if let Some(cb) = progress_cb {
            if !cb(ss_idx, geom.super_stripe_count) {
                return Err(RocinError::InvalidInput("cancelled by caller".into()));
            }
        }
        let (k, _) = geom.super_stripe_km(ss_idx)?;
        let wire_len = usize::try_from(geom.super_stripe_wire_len(ss_idx)?)
            .map_err(|_| RocinError::Format("super-stripe wire length exceeds usize".into()))?;
        let (data_shards, _repaired_data, repaired_all) = read_and_merge_super_stripe_streaming(
            &mut files,
            ss_offsets[ss_idx as usize],
            geom.interleave_stripes,
            k,
            geom.shard_len,
            wire_len,
            &sb.super_stripe_roots[ss_idx as usize],
        )?;
        total_repaired += repaired_all;
        let fresh_ss =
            encode_super_stripe(&data_shards, geom.interleave_stripes, k, geom.shard_len)?;
        if !ct_eq(
            &fresh_ss.super_stripe_root,
            &sb.super_stripe_roots[ss_idx as usize],
        ) {
            return Err(RocinError::Tampered(
                "scrubbed super-stripe Merkle root mismatch".into(),
            ));
        }
        out_rtime.write_all(&fresh_ss.wire_bytes)?;

        if ss_idx + 1 == mid_after {
            let sb1 = sb.encode_copy(1, sb_offsets[1], total_rtime_len)?;
            out_rtime.write_all(&sb1)?;
        }
    }
    let sb2 = sb.encode_copy(2, sb_offsets[2], total_rtime_len)?;
    out_rtime.write_all(&sb2)?;
    out_rtime.flush()?;

    out_rtime.seek(SeekFrom::Start(0))?;
    let mut sha = Sha512::new();
    let mut io_buf = vec![0u8; 256 * 1024];
    loop {
        let n = read_retry_eintr(&mut out_rtime, &mut io_buf)?;
        if n == 0 {
            break;
        }
        sha.update(&io_buf[..n]);
    }
    let rtime_sha512: [u8; 64] = sha.finalize().into();
    drop(out_rtime);

    let manifest = build_manifest_from_sb(&sb, &geom, total_rtime_len, &rtime_sha512, None);

    // Stage ZIP -> full streaming readback -> atomic rename + parent dir fsync!
    let zip_nonce: [u8; 8] = random_array()?;
    let tmp_zip = work_dir.join(format!(".rt_scrub_zip_{}.tmp", hex_encode(&zip_nonce)));
    let mut tmp_zip_guard = TempFilesGuard(vec![tmp_zip.clone()]);
    let output_zip_bytes = write_capsule_zip_to_temp(&tmp_zip, &manifest, &tmp_rtime_path, None)?;
    let health = verify_capsule_zip_file_readback(&tmp_zip, &manifest)?;
    ensure_not_symlink_or_dir(out_zip_path, "scrub output ZIP path")?;
    std::fs::rename(&tmp_zip, out_zip_path)?;
    sync_parent_dir(out_zip_path);
    tmp_zip_guard.0.clear();

    if let Some(cb) = progress_cb {
        let _ = cb(geom.super_stripe_count, geom.super_stripe_count);
    }

    Ok(StreamScrubResult {
        output_zip_bytes,
        repaired_shards: total_repaired,
        used_carving,
        health,
    })
}

/// Constant-RAM streaming unlock (supports single-copy carving AND multi-copy merge rescue).
#[allow(clippy::too_many_arguments)]
pub fn unlock_files_streaming(
    paths: &[&Path],
    sig_g1: &[u8; 48],
    secret: UnlockSecret<'_>,
    lock_duration: LockDuration,
    beacon_pk_g2_override: Option<[u8; 96]>,
    out_dir: &Path,
    progress_cb: Option<&dyn Fn(u64, u64) -> bool>,
) -> Result<StreamUnlockResult> {
    if paths.is_empty() || paths.len() > MAX_STREAM_COPY_PATHS {
        return Err(RocinError::InvalidInput(
            "input capsule paths count out of bounds (1..=32)".into(),
        ));
    }
    let mut located = Vec::with_capacity(paths.len());
    let mut used_carving = false;
    for &p in paths {
        if let Ok(loc) = locate_rtime_in_file(p) {
            if loc.4 {
                used_carving = true;
            }
            located.push((p, loc));
        }
    }
    if located.is_empty() {
        return Err(RocinError::Format(
            "none of the input files contained a valid Rocin'Time Superblock".into(),
        ));
    }
    let (sb, geom, _, total_rtime_len, _) = located[0].1.clone();
    for (_, loc) in &located[1..] {
        if loc.0 != sb || loc.1 != geom || loc.3 != total_rtime_len {
            return Err(RocinError::InvalidInput(
                "input files belong to different capsules".into(),
            ));
        }
    }
    if sb.is_test_only_domain != lock_duration.is_test_only() {
        return Err(RocinError::Tampered(
            "production/test domain separation mismatch".into(),
        ));
    }
    let tslot = sb
        .timelock_slots
        .first()
        .ok_or_else(|| RocinError::Format("missing timelock slot".into()))?;
    let beacon_pk = beacon_pk_g2_override.unwrap_or(DRAND_PUBLIC_KEY_G2);
    let k_time =
        BlsfulBackend::ibe_unseal(&beacon_pk, tslot.unlock_round, sig_g1, &tslot.ciphertext)?;

    let k_user_opt: Option<SecureBuf> = match sb.protection_mode {
        ProtectionMode::TimelockOnly => {
            if !matches!(secret, UnlockSecret::TimelockOnly) {
                return Err(RocinError::InvalidInput(
                    "TimelockOnly capsule does not accept passphrase or recovery sheet".into(),
                ));
            }
            None
        }
        ProtectionMode::TwoFactorAnd => {
            let slots = sb
                .user_slots
                .as_ref()
                .ok_or_else(|| RocinError::Format("missing 2FA user slots".into()))?;
            match secret {
                UnlockSecret::Passphrase(pw) => Some(unwrap_k_user_with_passphrase(
                    slots,
                    pw,
                    k_time.as_slice(),
                    &sb.capsule_salt,
                )?),
                UnlockSecret::RecoverySheet(lines) => {
                    let rc_secret = parse_recovery_sheet(lines)?;
                    Some(unwrap_k_user_with_recovery(
                        slots,
                        rc_secret.as_slice(),
                        k_time.as_slice(),
                        &sb.capsule_salt,
                    )?)
                }
                UnlockSecret::TimelockOnly => {
                    return Err(RocinError::InvalidInput(
                        "2FA capsule requires passphrase or 4-line recovery sheet".into(),
                    ));
                }
            }
        }
    };

    let header_core_hash = sb.header_core_hash();
    let root_dek = derive_root_dek(
        k_time.as_slice(),
        k_user_opt.as_ref().map(SecureBuf::as_slice),
        &sb.capsule_salt,
        sb.protection_mode,
        lock_duration,
        &header_core_hash,
    )?;
    drop(k_time);
    drop(k_user_opt);

    let (_, ss_offsets, _) = geom.layout_offsets()?;
    let mut files: Vec<(File, u64)> = Vec::with_capacity(located.len());
    for (p, loc) in &located {
        let (f, _) = open_regular_readonly(p)?;
        files.push((f, loc.2));
    }

    if let Ok(meta) = std::fs::symlink_metadata(out_dir) {
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(RocinError::InvalidInput(
                "output directory must be a real non-symlink directory".into(),
            ));
        }
    } else {
        std::fs::create_dir_all(out_dir)?;
    }
    let out_dir_meta = std::fs::symlink_metadata(out_dir)?;
    if out_dir_meta.file_type().is_symlink() || !out_dir_meta.is_dir() {
        return Err(RocinError::InvalidInput(
            "output directory must be a real non-symlink directory".into(),
        ));
    }

    let tlv_nonce: [u8; 8] = random_array()?;
    let tmp_tlv = out_dir.join(format!(".rocintime_unlock_{}.tmp", hex_encode(&tlv_nonce)));
    let _guard = SensitiveTempFilesGuard(vec![tmp_tlv.clone()]);

    let mut total_repaired = 0usize;
    {
        let mut tlv_out = open_private_new_file(&tmp_tlv, false)?;
        let mut global_chunk_start = 0u64;
        let total_chunks = geom.total_data_chunks;
        let chunk_plain_len = geom.chunk_plain_len;

        for ss_idx in 0..geom.super_stripe_count {
            if let Some(cb) = progress_cb {
                if !cb(ss_idx, geom.super_stripe_count) {
                    return Err(RocinError::InvalidInput("cancelled by caller".into()));
                }
            }
            let (k, _) = geom.super_stripe_km(ss_idx)?;
            let wire_len = usize::try_from(geom.super_stripe_wire_len(ss_idx)?)
                .map_err(|_| RocinError::Format("super-stripe wire length exceeds usize".into()))?;
            let (data_shards, repaired_data, _repaired_all) =
                read_and_merge_super_stripe_streaming(
                    &mut files,
                    ss_offsets[ss_idx as usize],
                    geom.interleave_stripes,
                    k,
                    geom.shard_len,
                    wire_len,
                    &sb.super_stripe_roots[ss_idx as usize],
                )?;
            total_repaired += repaired_data;

            let dec_chunk = |(local_i, shard): (usize, &Vec<u8>)| -> Result<Zeroizing<Vec<u8>>> {
                let c_idx = global_chunk_start + local_i as u64;
                let is_final = c_idx + 1 == total_chunks;
                decrypt_chunk_record(
                    root_dek.as_slice(),
                    &sb.capsule_id,
                    sb.layer_depth,
                    c_idx,
                    is_final,
                    chunk_plain_len,
                    shard,
                )
            };
            #[cfg(feature = "parallel")]
            let chunks: Vec<Zeroizing<Vec<u8>>> = data_shards
                .par_iter()
                .enumerate()
                .map(dec_chunk)
                .collect::<Result<Vec<_>>>()?;
            #[cfg(not(feature = "parallel"))]
            let chunks: Vec<Zeroizing<Vec<u8>>> = data_shards
                .iter()
                .enumerate()
                .map(dec_chunk)
                .collect::<Result<Vec<_>>>()?;

            global_chunk_start += data_shards.len() as u64;
            for ch in chunks {
                tlv_out.write_all(ch.as_slice())?;
            }
        }
        tlv_out.flush()?;
    }
    // Zeroize root DEK before extracting plaintext files to disk.
    drop(root_dek);

    let extracted_files = extract_tlv_file_to_dir(&tmp_tlv, out_dir, paths)?;
    if let Some(cb) = progress_cb {
        let _ = cb(geom.super_stripe_count, geom.super_stripe_count);
    }

    Ok(StreamUnlockResult {
        extracted_files,
        repaired_shards: total_repaired,
        used_carving,
        unlock_round: sb.unlock_round,
        unlock_utc_unix: sb.unlock_utc_sec,
    })
}

fn ensure_tlv_bytes_available(tlv_in: &mut File, raw_end: u64, needed: u64) -> Result<()> {
    let pos = tlv_in.stream_position()?;
    if pos.checked_add(needed).is_none_or(|end| end > raw_end) {
        return Err(RocinError::Tampered(
            "inner archive truncated before raw_end".into(),
        ));
    }
    Ok(())
}

fn extract_tlv_file_to_dir(
    tlv_path: &Path,
    out_dir: &Path,
    input_paths: &[&Path],
) -> Result<Vec<String>> {
    let out_dir_meta = std::fs::symlink_metadata(out_dir)?;
    if out_dir_meta.file_type().is_symlink() || !out_dir_meta.is_dir() {
        return Err(RocinError::InvalidInput(
            "output directory must be a real non-symlink directory".into(),
        ));
    }

    let (mut tlv_in, _) = open_regular_readonly(tlv_path)?;
    let file_len = tlv_in.seek(SeekFrom::End(0))?;
    tlv_in.seek(SeekFrom::Start(0))?;
    if file_len < 20 {
        return Err(RocinError::Tampered(
            "truncated inner archive header".into(),
        ));
    }

    let mut hdr = [0u8; 20];
    tlv_in.read_exact(&mut hdr)?;
    if hdr[0..8] != ARCHIVE_MAGIC {
        return Err(RocinError::Tampered("bad inner archive magic".into()));
    }
    let count = u32::from_be_bytes(hdr[8..12].try_into().unwrap()) as usize;
    let raw_end = u64::from_be_bytes(hdr[12..20].try_into().unwrap());
    if count == 0 || count > MAX_STREAM_ARCHIVE_ENTRIES {
        return Err(RocinError::Format(
            "invalid inner archive entry count".into(),
        ));
    }
    if raw_end < 20 || raw_end > file_len {
        return Err(RocinError::Tampered(
            "inner archive raw_end out of bounds".into(),
        ));
    }

    let mut seen_names = std::collections::HashSet::with_capacity(count);
    let mut staged: Vec<(PathBuf, PathBuf, String)> = Vec::with_capacity(count);
    let mut staged_guard = SensitiveTempFilesGuard(Vec::new());
    let mut io_buf = Zeroizing::new(vec![0u8; 256 * 1024]);

    for _ in 0..count {
        ensure_tlv_bytes_available(&mut tlv_in, raw_end, 3)?;
        let mut b1 = [0u8; 1];
        tlv_in.read_exact(&mut b1)?;
        let _et = EntryType::from_u8(b1[0])?;

        let mut u2 = [0u8; 2];
        tlv_in.read_exact(&mut u2)?;
        let name_len = u16::from_be_bytes(u2) as usize;
        if name_len == 0 || name_len > MAX_STREAM_NAME_LEN {
            return Err(RocinError::Tampered("invalid archive entry name".into()));
        }
        ensure_tlv_bytes_available(&mut tlv_in, raw_end, (name_len as u64) + 2)?;
        let mut name_buf = vec![0u8; name_len];
        tlv_in.read_exact(&mut name_buf)?;
        let name = String::from_utf8(name_buf)
            .map_err(|_| RocinError::Tampered("non-UTF-8 item name".into()))?;
        validate_archive_item_name(&name)
            .map_err(|_| RocinError::Tampered("unsafe output filename".into()))?;
        if !seen_names.insert(name.to_lowercase()) {
            return Err(RocinError::Tampered(format!(
                "duplicate archive filename (case-insensitive): {name}"
            )));
        }

        tlv_in.read_exact(&mut u2)?;
        let mime_len = u16::from_be_bytes(u2) as usize;
        if mime_len > MAX_STREAM_NAME_LEN {
            return Err(RocinError::Tampered("invalid archive entry mime".into()));
        }
        ensure_tlv_bytes_available(&mut tlv_in, raw_end, (mime_len as u64) + 8)?;
        let mut mime_buf = vec![0u8; mime_len];
        tlv_in.read_exact(&mut mime_buf)?;
        let mime_str = std::str::from_utf8(&mime_buf)
            .map_err(|_| RocinError::Tampered("non-UTF-8 entry mime".into()))?;
        validate_mime(mime_str)
            .map_err(|_| RocinError::Tampered("invalid archive entry mime".into()))?;

        let mut u8b = [0u8; 8];
        tlv_in.read_exact(&mut u8b)?;
        let mut rem = u64::from_be_bytes(u8b);
        let pos_before_data = tlv_in.stream_position()?;
        if pos_before_data
            .checked_add(rem)
            .and_then(|p| p.checked_add(32))
            .is_none_or(|end| end > raw_end)
        {
            return Err(RocinError::Tampered("truncated archive entry data".into()));
        }

        let out_path = out_dir.join(&name);
        if paths_may_collide(&out_path, tlv_path) {
            return Err(RocinError::Tampered(
                "output filename collides with temporary TLV file".into(),
            ));
        }
        if input_paths.iter().any(|&p| paths_may_collide(p, &out_path)) {
            return Err(RocinError::Tampered(format!(
                "output filename collides with input capsule file: {name}"
            )));
        }
        ensure_not_symlink_or_dir(&out_path, &name).map_err(|_| {
            RocinError::Tampered(format!(
                "refusing to overwrite symlink or directory: {name}"
            ))
        })?;

        let item_nonce: [u8; 8] = random_array()?;
        let tmp_item = out_dir.join(format!(".rt_ext_{}.tmp", hex_encode(&item_nonce)));
        staged_guard.0.push(tmp_item.clone());
        let mut item_out = open_private_new_file(&tmp_item, false)?;
        let mut hasher = Sha256::new();
        while rem > 0 {
            let take = rem.min(io_buf.len() as u64) as usize;
            tlv_in.read_exact(&mut io_buf[..take])?;
            hasher.update(&io_buf[..take]);
            item_out.write_all(&io_buf[..take])?;
            rem -= take as u64;
        }
        item_out.flush()?;
        item_out.sync_all()?;
        drop(item_out);

        let mut expected_sha = [0u8; 32];
        tlv_in.read_exact(&mut expected_sha)?;
        let actual_sha: [u8; 32] = hasher.finalize().into();
        if !ct_eq(&actual_sha, &expected_sha) {
            return Err(RocinError::Tampered(format!(
                "SHA-256 mismatch extracting {name}"
            )));
        }
        staged.push((tmp_item, out_path, name));
    }

    if tlv_in.stream_position()? != raw_end {
        return Err(RocinError::Tampered(
            "inner archive trailing bytes before raw_end".into(),
        ));
    }

    // All entries + SHA-256 trailers + exact raw_end verified: now publish atomically.
    let mut published_guard = SensitiveTempFilesGuard(Vec::new());
    let mut extracted_names = Vec::with_capacity(staged.len());
    for (tmp_item, out_path, name) in staged {
        ensure_not_symlink_or_dir(&out_path, &name).map_err(|_| {
            RocinError::Tampered(format!(
                "refusing to overwrite symlink or directory: {name}"
            ))
        })?;
        std::fs::rename(&tmp_item, &out_path)?;
        if let Some(pos) = staged_guard.0.iter().position(|p| p == &tmp_item) {
            staged_guard.0.swap_remove(pos);
        }
        published_guard.0.push(out_path);
        extracted_names.push(name);
    }
    sync_parent_dir(out_dir);

    // Disarm cleanup guards once every item is published.
    staged_guard.0.clear();
    published_guard.0.clear();
    Ok(extracted_names)
}

/// Helper converting an in-memory item to a temp file for tests.
pub fn write_temp_input(dir: &Path, item: &ArchiveInputItem) -> Result<StreamInputFile> {
    validate_archive_item_name(&item.name)?;
    let p = dir.join(&item.name);
    std::fs::write(&p, &item.data)?;
    Ok(StreamInputFile {
        entry_type: item.entry_type,
        name: item.name.clone(),
        mime: item.mime.clone(),
        path: p,
    })
}
