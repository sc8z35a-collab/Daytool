//! Constant-RAM streaming file-I/O Super-Stripe engine for large (1 GiB–10 GiB+) videos.
//!
//! Processes exactly ONE Super-Stripe at a time (peak RAM `<= ~220 MiB` even for 10 GiB videos),
//! performs lossless streaming EXIF/MP4 metadata sanitization, supports progress reporting and
//! cooperative cancellation (for Android 16/17 `mediaProcessing` `onTimeout()` & thermal
//! throttling), and implements streaming carving, non-decrypting scrub/repair, and multi-copy
//! merge rescue.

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
use zeroize::Zeroizing;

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
    compute_capsule_merkle_root, decode_or_merge_super_stripe, encode_super_stripe,
    inspect_super_stripe_health, SuperStripeHealth,
};
use crate::kdf::{
    create_zero_oracle_slots, derive_root_dek, format_recovery_sheet, parse_recovery_sheet,
    unwrap_k_user_with_passphrase, unwrap_k_user_with_recovery,
};
use crate::params::{
    quicknet_round_to_unix, CapsuleGeometry, LockDuration, ProtectionMode, DRAND_CHAIN_HASH,
    DRAND_CHAIN_HASH_HEX, DRAND_DEFAULT_RELAYS, DRAND_NETWORK_ID, DRAND_PUBLIC_KEY_G2,
    DRAND_SCHEME_ID, FORMAT_VERSION, MAX_MEDIA_SIZE_MULTIPLIER, MAX_TEXT_SIZE_MULTIPLIER,
    SUPERBLOCK_MAGIC,
};
use crate::tlock_ibe::{seal_k_time_with_pk, BlsfulBackend, PairingBackend};
use crate::zip64::{Zip64Reader, Zip64Writer};

/// Idea 12: Minimum original content size thresholds for budget-safe automatic WASM embedding.
pub const AUTO_WASM_MIN_MEDIA_BYTES: u64 = 320 * 1024;
pub const AUTO_WASM_MIN_TEXT_BYTES: u64 = 25 * 1024;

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
            && projected <= (orig_content_bytes as u128).saturating_mul(30)
    } else {
        orig_content_bytes >= AUTO_WASM_MIN_MEDIA_BYTES
            && projected <= (orig_content_bytes as u128).saturating_mul(3)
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

fn ensure_regular_input_file(path: &Path) -> Result<std::fs::Metadata> {
    let meta = std::fs::symlink_metadata(path)?;
    if !meta.file_type().is_file() {
        return Err(RocinError::InvalidInput(
            "input path must be a regular non-symlink file".into(),
        ));
    }
    Ok(meta)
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
    false
}

fn shred_and_remove_file(path: &Path) {
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_file() {
            let len = meta.len();
            if len > 0 {
                if let Ok(mut f) = File::options().write(true).open(path) {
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
                }
            }
        }
    }
    let _ = std::fs::remove_file(path);
}

/// Diagnoses 2036 long-term codec playability by reading at most the first 64 KiB of a file.
pub fn diagnose_file_2036_compatibility(
    path: &Path,
    entry_type: EntryType,
) -> Result<CodecCompatReport> {
    let _ = ensure_regular_input_file(path)?;
    let mut f = File::open(path)?;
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
    let _ = ensure_regular_input_file(src_path)?;
    if paths_may_collide(src_path, dst_path) {
        return Err(RocinError::InvalidInput(
            "sanitization destination must not collide with source file".into(),
        ));
    }
    let mut probe_file = File::open(src_path)?;
    let mut head = [0u8; 64];
    let mut head_len = 0usize;
    while head_len < head.len() {
        let n = read_retry_eintr(&mut probe_file, &mut head[head_len..])?;
        if n == 0 {
            break;
        }
        head_len += n;
    }
    drop(probe_file);

    let out_file = open_private_create_file(dst_path)?;
    let mut dst_guard = SensitiveTempFilesGuard(vec![dst_path.to_path_buf()]);
    let mut writer = BufWriter::with_capacity(256 * 1024, out_file);
    let mut written = 0u64;
    let mut write_err: Option<std::io::Error> = None;

    {
        let mut sink = |chunk: &[u8]| -> daytool_crypto_common::Result<()> {
            if let Err(e) = writer.write_all(chunk) {
                write_err = Some(e);
                return Err(daytool_crypto_common::CommonError::Io(
                    std::io::Error::other("sanitize write failed"),
                ));
            }
            written += chunk.len() as u64;
            Ok(())
        };

        let res: daytool_crypto_common::Result<()> = match entry_type {
            EntryType::TextUtf8 => {
                let reader = BufReader::with_capacity(256 * 1024, File::open(src_path)?);
                copy_text(reader, &mut sink).map(|_| ())
            }
            EntryType::Jpeg => {
                if detect_kind(&head[..head_len], name_hint) != Some(MediaKind::Jpeg) {
                    return Err(RocinError::MalformedMedia(
                        "input declared as JPEG does not have JPEG magic".into(),
                    ));
                }
                let reader = BufReader::with_capacity(256 * 1024, File::open(src_path)?);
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
                let mut f = File::open(src_path)?;
                let patches = plan_isobmff(&mut f)?;
                copy_with_patches(&mut f, 0, &patches, &mut sink, &|| false).map(|_| ())
            }
        };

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

const MAX_STREAM_ARCHIVE_ENTRIES: usize = 1024;
const MAX_STREAM_NAME_LEN: usize = 255;

/// Streaming reader that produces the uncompressed inner TLV archive + trailing CSPRNG padding
/// on demand without buffering entire multi-gigabyte media in RAM.
struct StreamingTlvReader {
    header: Vec<u8>,
    header_pos: usize,
    items: Vec<(StreamInputFile, u64, Vec<u8>)>, // (meta, file_len, entry_prefix_bytes)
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
        let mut total_raw: u64 = 20;
        for f in files {
            validate_archive_item_name(&f.name)?;
            validate_mime(&f.mime)?;
            let meta = ensure_regular_input_file(&f.path)?;
            let len = meta.len();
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
            prepared.push((f.clone(), len, prefix));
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
                        let prefix = &self.items[self.cur_item].2;
                        let n = (prefix.len() - self.cur_prefix_pos).min(dst.len() - filled);
                        dst[filled..filled + n]
                            .copy_from_slice(&prefix[self.cur_prefix_pos..self.cur_prefix_pos + n]);
                        self.cur_prefix_pos += n;
                        filled += n;
                        self.emitted += n as u64;
                        if self.cur_prefix_pos == prefix.len() {
                            self.cur_file = Some(File::open(&self.items[self.cur_item].0.path)?);
                            self.cur_file_rem = self.items[self.cur_item].1;
                            self.cur_hasher = Sha256::new();
                            self.cur_stage = 1;
                        }
                    }
                    1 => {
                        let f = self.cur_file.as_mut().unwrap();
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
    let mut seen_input_names = std::collections::HashSet::with_capacity(files.len());
    for f in files {
        validate_archive_item_name(&f.name)?;
        validate_mime(&f.mime)?;
        let _ = ensure_regular_input_file(&f.path)?;
        if paths_may_collide(&f.path, out_zip_path) {
            return Err(RocinError::InvalidInput(
                "output ZIP path must not collide with an input file".into(),
            ));
        }
        if !seen_input_names.insert(f.name.as_str()) {
            return Err(RocinError::InvalidInput(format!(
                "duplicate archive item name: {}",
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
        for (idx, f) in files.iter().enumerate() {
            let tmp_path = work_dir.join(format!(".rt_san_{nonce_hex}_{idx}.tmp"));
            sensitive_guard.0.push(tmp_path.clone());
            sanitize_file_streaming(&f.path, &tmp_path, f.entry_type, &f.name)?;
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
        let sz = ensure_regular_input_file(&f.path)?.len();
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
    let unlock_utc_sec = quicknet_round_to_unix(unlock_round);
    let capsule_id: [u8; 16] = random_array()?;
    let capsule_salt: [u8; 32] = random_array()?;

    let beacon_pk = opts.beacon_pk_g2_override.unwrap_or(DRAND_PUBLIC_KEY_G2);
    let (k_time, timelock_ct) = seal_k_time_with_pk(&beacon_pk, unlock_round)?;

    let (protection_mode, k_user_opt, user_slots, recovery_sheet) = match opts.secret {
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
        super_stripe_roots: Vec::with_capacity(geom.super_stripe_count as usize),
        capsule_merkle_root: [0u8; 32],
    };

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
    let output_zip_bytes =
        write_capsule_zip_from_rtime(out_zip_path, &manifest, &tmp_rtime_path, wasm_to_embed)?;

    if opts.enforce_size_budget {
        if is_text_only {
            if orig_content_bytes >= 10 * 1024 {
                let limit = (orig_content_bytes as f64 * MAX_TEXT_SIZE_MULTIPLIER) as u64;
                if output_zip_bytes > limit {
                    let _ = std::fs::remove_file(out_zip_path);
                    return Err(RocinError::BudgetExceeded {
                        actual_bytes: output_zip_bytes,
                        limit_bytes: limit,
                    });
                }
            }
        } else if orig_content_bytes >= 60 * 1024 {
            let limit = (orig_content_bytes as f64 * MAX_MEDIA_SIZE_MULTIPLIER) as u64;
            if output_zip_bytes > limit {
                let _ = std::fs::remove_file(out_zip_path);
                return Err(RocinError::BudgetExceeded {
                    actual_bytes: output_zip_bytes,
                    limit_bytes: limit,
                });
            }
        }
    }

    // Mandatory post-export full readback verification (ZIP64 CRCs + container health)!
    if let Err(e) = verify_zip_entries_crc_streaming(out_zip_path) {
        let _ = std::fs::remove_file(out_zip_path);
        return Err(e);
    }
    let readback_health = inspect_file_health_streaming(out_zip_path)?;
    if !readback_health.recoverable
        || readback_health.needs_repair
        || readback_health.healthy_superblock_copies != 3
    {
        let _ = std::fs::remove_file(out_zip_path);
        return Err(RocinError::Tampered(
            "mandatory post-export readback health check failed".into(),
        ));
    }

    if let Some(cb) = progress_cb {
        let _ = cb(geom.super_stripe_count, geom.super_stripe_count);
    }

    Ok(StreamSealedResult {
        output_zip_bytes,
        manifest,
        recovery_sheet,
        geometry: geom,
        readback_health,
    })
}

fn verify_zip_entries_crc_streaming(zip_path: &Path) -> Result<()> {
    let mut zr = Zip64Reader::open(File::open(zip_path)?)?;
    for entry in zr.entries().to_vec() {
        if !zr.verify_entry_crc(&entry.name)? {
            return Err(RocinError::Tampered(format!(
                "ZIP64 CRC-32 readback failed for {}",
                entry.name
            )));
        }
    }
    Ok(())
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

fn write_capsule_zip_from_rtime(
    out_zip_path: &Path,
    manifest: &CapsuleManifest,
    rtime_path: &Path,
    optional_wasm: Option<&[u8]>,
) -> Result<u64> {
    let manifest_bytes = serde_json::to_vec_pretty(manifest)
        .map_err(|e| RocinError::Format(format!("manifest json error: {e}")))?;
    let parent = out_zip_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let nonce: [u8; 8] = random_array()?;
    let tmp_zip = parent.join(format!(".rt_zip_{}.tmp", hex_encode(&nonce)));
    let mut tmp_guard = TempFilesGuard(vec![tmp_zip.clone()]);
    let out_file = open_private_new_file(&tmp_zip, false)?;
    let mut zw = Zip64Writer::new(out_file);
    zw.write_bytes_entry("manifest.json", &manifest_bytes)?;
    let mut rtime_reader = File::open(rtime_path)?;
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
    drop(f);
    std::fs::rename(&tmp_zip, out_zip_path)?;
    tmp_guard.0.clear();
    Ok(total_len)
}

/// Locates `capsule.rtime` inside a `.zip` file using ZIP64 metadata or streaming block-carving
/// (reads 1 MiB windows instead of loading a 20 GiB file into RAM).
pub fn locate_rtime_in_file(path: &Path) -> Result<(Superblock, CapsuleGeometry, u64, u64, bool)> {
    let _ = ensure_regular_input_file(path)?;
    let mut f = File::open(path)?;
    let file_len = f.seek(SeekFrom::End(0))?;
    let mut sb_buf = vec![0u8; 64 * 1024];

    // Fast path: standard ZIP64 reader
    if let Ok(zr) = Zip64Reader::open(File::open(path)?) {
        if let Some(info) = zr.find_entry("capsule.rtime") {
            let read_len = info.size.min(sb_buf.len() as u64) as usize;
            if info
                .data_offset
                .checked_add(read_len as u64)
                .is_some_and(|end| end <= file_len)
                && f.seek(SeekFrom::Start(info.data_offset)).is_ok()
                && f.read_exact(&mut sb_buf[..read_len]).is_ok()
            {
                if let Ok((sb, _, 0, total, _)) = Superblock::decode_copy(&sb_buf[..read_len]) {
                    if total == info.size
                        && info
                            .data_offset
                            .checked_add(total)
                            .is_some_and(|end| end <= file_len)
                    {
                        let geom = sb.geometry()?;
                        return Ok((sb, geom, info.data_offset, total, false));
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
    let mut f = File::open(path)?;

    let mut healthy_sb_copies = 0u8;
    let mut sb_needs_repair = false;
    let mut sb_buf = vec![0u8; geom.superblock_len];
    for (idx, &off) in sb_offsets.iter().enumerate() {
        let abs_off = rtime_start
            .checked_add(off)
            .ok_or_else(|| RocinError::Format("superblock file offset overflow".into()))?;
        f.seek(SeekFrom::Start(abs_off))?;
        if f.read_exact(&mut sb_buf).is_ok() {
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
    let mut stripes_health: Vec<SuperStripeHealth> = Vec::with_capacity(ss_count);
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
        let mut ss_buf = vec![0u8; wire_len];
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
        if loc.0.capsule_id != sb.capsule_id
            || loc.0.capsule_merkle_root != sb.capsule_merkle_root
            || loc.1 != geom
            || loc.3 != total_rtime_len
        {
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
        files.push((File::open(p)?, loc.2));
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
        let mut copy_bufs: Vec<Vec<u8>> = Vec::with_capacity(files.len());
        for (f, rtime_start) in &mut files {
            let ss_pos = rtime_start
                .checked_add(ss_offsets[ss_idx as usize])
                .ok_or_else(|| RocinError::Format("super-stripe file offset overflow".into()))?;
            let mut b = vec![0u8; wire_len];
            f.seek(SeekFrom::Start(ss_pos))?;
            if f.read_exact(&mut b).is_ok() {
                copy_bufs.push(b);
            }
        }
        let views: Vec<&[u8]> = copy_bufs.iter().map(Vec::as_slice).collect();
        if views.is_empty() {
            return Err(RocinError::Format(
                "no readable copies of super-stripe".into(),
            ));
        }
        let (data_shards, repaired) = decode_or_merge_super_stripe(
            &views,
            geom.interleave_stripes,
            k,
            geom.shard_len,
            Some(&sb.super_stripe_roots[ss_idx as usize]),
        )?;
        total_repaired += repaired;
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
    let output_zip_bytes =
        write_capsule_zip_from_rtime(out_zip_path, &manifest, &tmp_rtime_path, None)?;
    if let Err(e) = verify_zip_entries_crc_streaming(out_zip_path) {
        let _ = std::fs::remove_file(out_zip_path);
        return Err(e);
    }
    let health = inspect_file_health_streaming(out_zip_path)?;
    if !health.recoverable || health.needs_repair || health.healthy_superblock_copies != 3 {
        let _ = std::fs::remove_file(out_zip_path);
        return Err(RocinError::Tampered(
            "scrubbed output failed readback".into(),
        ));
    }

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
        if loc.0.capsule_id != sb.capsule_id
            || loc.0.capsule_merkle_root != sb.capsule_merkle_root
            || loc.1 != geom
            || loc.3 != total_rtime_len
        {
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
        files.push((File::open(p)?, loc.2));
    }

    std::fs::create_dir_all(out_dir)?;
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
            let mut copy_bufs: Vec<Vec<u8>> = Vec::with_capacity(files.len());
            for (f, rtime_start) in &mut files {
                let ss_pos = rtime_start
                    .checked_add(ss_offsets[ss_idx as usize])
                    .ok_or_else(|| {
                        RocinError::Format("super-stripe file offset overflow".into())
                    })?;
                let mut b = vec![0u8; wire_len];
                f.seek(SeekFrom::Start(ss_pos))?;
                if f.read_exact(&mut b).is_ok() {
                    copy_bufs.push(b);
                }
            }
            let views: Vec<&[u8]> = copy_bufs.iter().map(Vec::as_slice).collect();
            if views.is_empty() {
                return Err(RocinError::Format(
                    "no readable copies of super-stripe".into(),
                ));
            }
            let (data_shards, repaired) = decode_or_merge_super_stripe(
                &views,
                geom.interleave_stripes,
                k,
                geom.shard_len,
                Some(&sb.super_stripe_roots[ss_idx as usize]),
            )?;
            total_repaired += repaired;

            let dec_chunk = |(local_i, shard): (usize, &Vec<u8>)| -> Result<Zeroizing<Vec<u8>>> {
                let c_idx = global_chunk_start + local_i as u64;
                let is_final = c_idx + 1 == total_chunks;
                let plain = decrypt_chunk_record(
                    root_dek.as_slice(),
                    &sb.capsule_id,
                    sb.layer_depth,
                    c_idx,
                    is_final,
                    chunk_plain_len,
                    shard,
                )?;
                Ok(Zeroizing::new(plain))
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

    let extracted_files = extract_tlv_file_to_dir(&tmp_tlv, out_dir)?;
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

fn extract_tlv_file_to_dir(tlv_path: &Path, out_dir: &Path) -> Result<Vec<String>> {
    let mut tlv_in = File::open(tlv_path)?;
    let file_len = tlv_in.seek(SeekFrom::End(0))?;
    tlv_in.seek(SeekFrom::Start(0))?;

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

    let mut extracted_names = Vec::with_capacity(count);
    let mut seen_names = std::collections::HashSet::with_capacity(count);
    let mut created_guard = SensitiveTempFilesGuard(Vec::new());
    let mut io_buf = Zeroizing::new(vec![0u8; 256 * 1024]);

    for _ in 0..count {
        if tlv_in.stream_position()? >= raw_end {
            return Err(RocinError::Tampered(
                "inner archive entry exceeds raw_end".into(),
            ));
        }
        let mut b1 = [0u8; 1];
        tlv_in.read_exact(&mut b1)?;
        let _et = EntryType::from_u8(b1[0])?;

        let mut u2 = [0u8; 2];
        tlv_in.read_exact(&mut u2)?;
        let name_len = u16::from_be_bytes(u2) as usize;
        if name_len == 0 || name_len > MAX_STREAM_NAME_LEN {
            return Err(RocinError::Tampered("invalid archive entry name".into()));
        }
        let mut name_buf = vec![0u8; name_len];
        tlv_in.read_exact(&mut name_buf)?;
        let name = String::from_utf8(name_buf)
            .map_err(|_| RocinError::Tampered("non-UTF-8 item name".into()))?;
        validate_archive_item_name(&name)
            .map_err(|_| RocinError::Tampered("unsafe output filename".into()))?;
        if !seen_names.insert(name.clone()) {
            return Err(RocinError::Tampered(format!(
                "duplicate archive filename: {name}"
            )));
        }

        tlv_in.read_exact(&mut u2)?;
        let mime_len = u16::from_be_bytes(u2) as usize;
        if mime_len > MAX_STREAM_NAME_LEN {
            return Err(RocinError::Tampered("invalid archive entry mime".into()));
        }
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
        if out_path == tlv_path {
            return Err(RocinError::Tampered(
                "output filename collides with temporary TLV file".into(),
            ));
        }
        if let Ok(meta) = std::fs::symlink_metadata(&out_path) {
            if meta.file_type().is_symlink() || meta.is_dir() {
                return Err(RocinError::Tampered(format!(
                    "refusing to overwrite symlink or directory: {name}"
                )));
            }
        }
        let item_nonce: [u8; 8] = random_array()?;
        let tmp_item = out_dir.join(format!(".rt_ext_{}.tmp", hex_encode(&item_nonce)));
        let mut tmp_item_guard = SensitiveTempFilesGuard(vec![tmp_item.clone()]);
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
        std::fs::rename(&tmp_item, &out_path)?;
        tmp_item_guard.0.clear();
        created_guard.0.push(out_path);
        extracted_names.push(name);
    }

    if tlv_in.stream_position()? != raw_end {
        return Err(RocinError::Tampered(
            "inner archive trailing bytes before raw_end".into(),
        ));
    }

    // Disarm cleanup guard only once every item and trailer verified cleanly.
    created_guard.0.clear();
    Ok(extracted_names)
}

/// Helper converting an in-memory item to a temp file for tests.
pub fn write_temp_input(dir: &Path, item: &ArchiveInputItem) -> Result<StreamInputFile> {
    let p = dir.join(&item.name);
    std::fs::write(&p, &item.data)?;
    Ok(StreamInputFile {
        entry_type: item.entry_type,
        name: item.name.clone(),
        mime: item.mime.clone(),
        path: p,
    })
}
