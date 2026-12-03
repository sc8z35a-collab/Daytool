//! Media import: stripping + streaming double-AEAD encryption, with interruption-safe
//! resume (PQ6-B).
//!
//! - While a job runs, only *completed encrypted records* are on disk
//!   (`blobs/<id>.vp26.resume`); plaintext lives in zeroizing buffers only.
//! - Every 64 chunks (16 MiB) or 2 s the job publishes a sealed checkpoint (`ResumeMeta`,
//!   encrypted under a key derived from the Root DEK); the Kotlin side adds the hardware
//!   HMAC (`pass_state_seal_v1`) and persists it.
//! - On lock / call / leaving the app the cancel flag stops the job at once: the chunk in
//!   progress is wiped, the final checkpoint is returned, the file keeps only completed
//!   records.
//! - Resuming checks size + mtime + three 1 MiB SHA-256 samples (head, middle, just before
//!   the completed point: 3 MiB, < 50 ms even for 10 GB), truncates the file to the
//!   recorded record count and continues. The final AEAD tags of every chunk still
//!   authenticate the whole result.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Instant, UNIX_EPOCH};

use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha512;
use zeroize::{Zeroize, Zeroizing};

use crate::crypto::container::{
    read_header, ContainerHeader, ContainerWriter, CHUNK, FULL_REC, HEADER_LEN,
};
use crate::crypto::dual::{open_small, seal_small, DualKey};
use crate::error::{PassError, Result};
use crate::media_sanitize::{self as ms, MediaKind, SanitizeReport};
use crate::secure::{random_array, SecureBuf};
use crate::util::{check_id, hex, now_ms, unhex};
use crate::vault::session::{sha256_range, ContentHasher};

const META_MAGIC: &[u8; 8] = b"BPRSM26\x01";
const FP_LEN: u64 = 1024 * 1024;
const CHECKPOINT_CHUNKS: u64 = 64;
const CHECKPOINT_SECS: u64 = 2;

/// Key root for resume metadata, derived once per job so an interrupted job can still
/// seal its final checkpoint after the Root DEK has been wiped.
pub fn meta_root(root_dek: &SecureBuf) -> SecureBuf {
    let hk = Hkdf::<Sha512>::new(None, root_dek.as_slice());
    let mut out = SecureBuf::zeroed(64);
    hk.expand(b"BPASS26/resume-root/v1", out.as_mut_slice())
        .expect("64 bytes");
    out
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Fingerprint {
    pub len: u64,
    pub head: String,
    pub mid_offset: u64,
    pub mid: String,
    pub tail_offset: u64,
    pub tail: String,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResumeMeta {
    pub v: u32,
    pub item_id: String,
    pub source_path: String,
    pub display_name: String,
    pub kind: String,
    pub strip: bool,
    pub keep_orientation: bool,
    pub source_size: u64,
    pub source_mtime_ms: i64,
    pub created_at_ms: i64,
    pub completed_chunks: u64,
    pub file_salt: String,
    pub chain_hash: String,
    pub fingerprint: Fingerprint,
    pub width: u32,
    pub height: u32,
    pub duration_ms: u64,
}

impl std::fmt::Debug for ResumeMeta {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResumeMeta")
            .field("v", &self.v)
            .field("item_id", &self.item_id)
            .field("source_path", &"<redacted>")
            .field("display_name", &"<redacted>")
            .field("kind", &self.kind)
            .field("source_size", &self.source_size)
            .field("completed_chunks", &self.completed_chunks)
            .field("file_salt", &"<redacted>")
            .field("chain_hash", &"<redacted>")
            .finish()
    }
}

impl Drop for ResumeMeta {
    fn drop(&mut self) {
        self.item_id.zeroize();
        self.source_path.zeroize();
        self.display_name.zeroize();
        self.file_salt.zeroize();
        self.chain_hash.zeroize();
        self.fingerprint.head.zeroize();
        self.fingerprint.mid.zeroize();
        self.fingerprint.tail.zeroize();
    }
}

pub fn seal_meta(meta_root: &SecureBuf, meta: &ResumeMeta) -> Result<Vec<u8>> {
    let item = check_id(&meta.item_id)?;
    let salt: [u8; 32] = random_array()?;
    let mut info = b"BPASS26/resume-meta/v1".to_vec();
    info.extend_from_slice(&item);
    let key = DualKey::derive(meta_root.as_slice(), &salt, &info);
    let json =
        Zeroizing::new(serde_json::to_vec(meta).map_err(|_| PassError::Crypto("meta serialize"))?);
    let mut aad = META_MAGIC.to_vec();
    aad.extend_from_slice(&item);
    let sealed = seal_small(&key, &aad, &json)?;
    let total = (8 + 32 + 16usize)
        .checked_add(sealed.len())
        .ok_or(PassError::Crypto("resume meta overflow"))?;
    let mut out = Vec::new();
    out.try_reserve_exact(total)
        .map_err(|_| PassError::Crypto("resume meta allocation failed"))?;
    out.extend_from_slice(META_MAGIC);
    out.extend_from_slice(&salt);
    out.extend_from_slice(&item);
    out.extend_from_slice(&sealed);
    Ok(out)
}

pub fn open_meta(meta_root: &SecureBuf, bytes: &[u8]) -> Result<ResumeMeta> {
    const MAX_RESUME_META_BYTES: usize = 1024 * 1024;
    if bytes.len() > MAX_RESUME_META_BYTES
        || bytes.len() < 8 + 32 + 16 + 32
        || &bytes[..8] != META_MAGIC
    {
        return Err(PassError::Format("not a resume checkpoint".into()));
    }
    let salt = &bytes[8..40];
    let item: [u8; 16] = bytes[40..56].try_into().unwrap();
    let mut info = b"BPASS26/resume-meta/v1".to_vec();
    info.extend_from_slice(&item);
    let key = DualKey::derive(meta_root.as_slice(), salt, &info);
    let mut aad = META_MAGIC.to_vec();
    aad.extend_from_slice(&item);
    let json = open_small(&key, &aad, &bytes[56..])?;
    let meta: ResumeMeta = serde_json::from_slice(json.as_slice())
        .map_err(|_| PassError::Tampered("resume checkpoint content".into()))?;
    if meta.v != 1 {
        return Err(PassError::Unsupported(format!(
            "resume checkpoint version {}",
            meta.v
        )));
    }
    if !crate::secure::ct_eq(&check_id(&meta.item_id)?, &item) {
        return Err(PassError::Tampered("resume checkpoint item".into()));
    }
    Ok(meta)
}

/// Live state shared with the polling (Kotlin) side.
pub struct JobShared {
    pub job_id: String,
    pub item_id: String,
    pub cancel: AtomicBool,
    pub done: AtomicU64,
    pub total: AtomicU64,
    pub checkpoint_seq: AtomicU64,
    pub checkpoint: Mutex<Option<Vec<u8>>>,
    pub started: Instant,
    /// Raises `cancel` once this many output bytes were accepted (0 = off). Lets tests
    /// interrupt a job at an exact point; never set by the app.
    pub cancel_after_bytes: AtomicU64,
}

impl JobShared {
    pub fn new(job_id: String, item_id: String, total: u64) -> Self {
        JobShared {
            job_id,
            item_id,
            cancel_after_bytes: AtomicU64::new(0),
            cancel: AtomicBool::new(false),
            done: AtomicU64::new(0),
            total: AtomicU64::new(total),
            checkpoint_seq: AtomicU64::new(0),
            checkpoint: Mutex::new(None),
            started: Instant::now(),
        }
    }
}

#[derive(Clone, Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct JobProgress {
    pub job_id: String,
    pub item_id: String,
    pub done_bytes: u64,
    pub total_bytes: u64,
    pub eta_ms: u64,
    pub checkpoint_seq: u64,
}

impl JobShared {
    pub fn progress(&self) -> JobProgress {
        let done = self.done.load(Ordering::Relaxed);
        let total = self.total.load(Ordering::Relaxed).max(1);
        let elapsed = self.started.elapsed().as_millis() as u64;
        let eta = if done > 0 && done < total {
            (total - done).saturating_mul(elapsed) / done
        } else {
            0
        };
        JobProgress {
            job_id: self.job_id.clone(),
            item_id: self.item_id.clone(),
            done_bytes: done,
            total_bytes: total,
            eta_ms: eta,
            checkpoint_seq: self.checkpoint_seq.load(Ordering::Acquire),
        }
    }
}

/// Everything a job needs, prepared while the vault session is locked in memory.
pub struct ImportWork {
    pub meta: ResumeMeta,
    pub kind: MediaKind,
    pub writer: ContainerWriter<File>,
    pub resume_path: PathBuf,
    pub final_path: PathBuf,
    pub meta_root: SecureBuf,
    pub hasher: ContentHasher,
    /// Output bytes to drop before encrypting (resume through a re-parsed stream).
    pub skip_output: u64,
}

fn initial_boundaries(hasher: &ContentHasher) -> Vec<(u64, [u8; 32])> {
    let (chain, total) = hasher.boundary_state();
    vec![(total / CHUNK as u64, chain)]
}

pub struct ImportRequest<'a> {
    pub source_path: &'a Path,
    pub display_name: &'a str,
    pub strip: bool,
    pub keep_orientation: bool,
    pub width: u32,
    pub height: u32,
    pub duration_ms: u64,
}

fn mtime_ms_from_meta(meta: &fs::Metadata) -> i64 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// Detects the type by magic bytes (never by extension alone).
pub fn probe_kind(path: &Path, name: &str) -> Result<MediaKind> {
    let mut head = [0u8; 128];
    let mut f = crate::util::open_regular_readonly(path)?;
    let mut filled = 0usize;
    while filled < head.len() {
        match f.read(&mut head[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        }
    }
    ms::detect_kind(&head[..filled], name)
        .ok_or_else(|| PassError::Unsupported("対応していないファイル形式です".into()))
}

fn fingerprint(path: &Path, size: u64, tail_end: u64) -> Result<Fingerprint> {
    let head_len = size.min(FP_LEN);
    let mid_offset = (size / 2).saturating_sub(FP_LEN / 2);
    let tail_offset = tail_end.min(size).saturating_sub(FP_LEN);
    Ok(Fingerprint {
        len: FP_LEN,
        head: hex(&sha256_range(path, 0, head_len)?),
        mid_offset,
        mid: hex(&sha256_range(
            path,
            mid_offset,
            FP_LEN.min(size - mid_offset),
        )?),
        tail_offset,
        tail: hex(&sha256_range(
            path,
            tail_offset,
            FP_LEN.min(size - tail_offset),
        )?),
    })
}

/// Prepares a new import. `root_dek` is only used here (key derivation).
pub fn prepare_new(
    blobs_dir: &Path,
    root_dek: &SecureBuf,
    req: &ImportRequest,
    item_id: &str,
) -> Result<ImportWork> {
    let kind = probe_kind(req.source_path, req.display_name)?;
    let src_file = crate::util::open_regular_readonly(req.source_path)?;
    let src_meta = src_file.metadata()?;
    let size = src_meta.len();
    let source_mtime_ms = mtime_ms_from_meta(&src_meta);
    drop(src_file);
    let raw_id = check_id(item_id)?;
    let fp = fingerprint(req.source_path, size, 0)?;
    fs::create_dir_all(blobs_dir)?;
    let resume_path = blobs_dir.join(format!("{item_id}.vp26.resume"));
    let final_path = blobs_dir.join(format!("{item_id}.vp26"));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts.open(&resume_path)?;
    let writer = match ContainerWriter::create(file, root_dek.as_slice(), raw_id) {
        Ok(w) => w,
        Err(e) => {
            let _ = fs::remove_file(&resume_path);
            return Err(e);
        }
    };
    let hasher = ContentHasher::new();
    let (chain, _) = hasher.boundary_state();
    let meta = ResumeMeta {
        v: 1,
        item_id: item_id.to_string(),
        source_path: req.source_path.to_string_lossy().into_owned(),
        display_name: crate::vault::session::sanitize_name(req.display_name),
        kind: format!("{kind:?}").to_lowercase(),
        strip: req.strip,
        keep_orientation: req.keep_orientation,
        source_size: size,
        source_mtime_ms,
        created_at_ms: now_ms(),
        completed_chunks: 0,
        file_salt: hex(&writer.header().file_salt),
        chain_hash: hex(&chain),
        fingerprint: fp,
        width: req.width,
        height: req.height,
        duration_ms: req.duration_ms,
    };
    Ok(ImportWork {
        meta,
        kind,
        writer,
        resume_path,
        final_path,
        meta_root: meta_root(root_dek),
        hasher,
        skip_output: 0,
    })
}

/// Checks a checkpoint against the source file and the partial container.
pub fn verify_resume(blobs_dir: &Path, meta: &ResumeMeta) -> Result<()> {
    let expected_uuid = check_id(&meta.item_id)?;
    let src = Path::new(&meta.source_path);
    let src_file = crate::util::open_regular_readonly(src)
        .map_err(|_| PassError::Tampered("元ファイルが見つかりません".into()))?;
    let md = src_file
        .metadata()
        .map_err(|_| PassError::Tampered("元ファイルが見つかりません".into()))?;
    if md.len() != meta.source_size || mtime_ms_from_meta(&md) != meta.source_mtime_ms {
        return Err(PassError::Tampered(
            "元ファイルが変更されています（サイズ・更新日時）".into(),
        ));
    }
    drop(src_file);
    let fp = &meta.fingerprint;
    let size = meta.source_size;
    let head = hex(&sha256_range(src, 0, size.min(fp.len))?);
    let mid = hex(&sha256_range(
        src,
        fp.mid_offset,
        fp.len.min(size.saturating_sub(fp.mid_offset)),
    )?);
    let tail = hex(&sha256_range(
        src,
        fp.tail_offset,
        fp.len.min(size.saturating_sub(fp.tail_offset)),
    )?);
    if !crate::secure::ct_eq(head.as_bytes(), fp.head.as_bytes())
        || !crate::secure::ct_eq(mid.as_bytes(), fp.mid.as_bytes())
        || !crate::secure::ct_eq(tail.as_bytes(), fp.tail.as_bytes())
    {
        return Err(PassError::Tampered(
            "元ファイルの内容が変更されています（3 MiB 検証）".into(),
        ));
    }
    let partial = blobs_dir.join(format!("{}.vp26.resume", meta.item_id));
    let mut f = crate::util::open_regular_readonly(&partial)
        .map_err(|_| PassError::NotFound("中断データがありません".into()))?;
    let needed = meta
        .completed_chunks
        .checked_mul(FULL_REC)
        .and_then(|v| v.checked_add(HEADER_LEN))
        .ok_or_else(|| PassError::Tampered("中断データのチャンク数が不正です".into()))?;
    if f.seek(SeekFrom::End(0))? < needed {
        return Err(PassError::Tampered("中断データが記録より短い".into()));
    }
    let header = read_header(&mut f)?;
    if !crate::secure::ct_eq(hex(&header.file_salt).as_bytes(), meta.file_salt.as_bytes())
        || !crate::secure::ct_eq(&header.item_uuid, &expected_uuid)
    {
        return Err(PassError::Tampered(
            "中断データの見出しが一致しません".into(),
        ));
    }
    Ok(())
}

/// Prepares a resumed import from a verified checkpoint.
pub fn prepare_resume(
    blobs_dir: &Path,
    root_dek: &SecureBuf,
    meta: ResumeMeta,
) -> Result<ImportWork> {
    verify_resume(blobs_dir, &meta)?;
    let kind = MediaKind::parse(&meta.kind).ok_or_else(|| PassError::Format("kind".into()))?;
    let resume_path = blobs_dir.join(format!("{}.vp26.resume", meta.item_id));
    let final_path = blobs_dir.join(format!("{}.vp26", meta.item_id));
    let mut opts = OpenOptions::new();
    opts.read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let mut file = opts.open(&resume_path)?;
    if !file.metadata()?.file_type().is_file() {
        return Err(PassError::Tampered(
            "中断データが通常ファイルではありません".into(),
        ));
    }
    let header: ContainerHeader = read_header(&mut file)?;
    let keep = meta
        .completed_chunks
        .checked_mul(FULL_REC)
        .and_then(|v| v.checked_add(HEADER_LEN))
        .ok_or_else(|| PassError::Tampered("中断データのチャンク数が不正です".into()))?;
    let done = meta
        .completed_chunks
        .checked_mul(CHUNK as u64)
        .ok_or_else(|| PassError::Tampered("中断データのバイト数が不正です".into()))?;
    file.set_len(keep)?;
    file.sync_all()?;
    file.seek(SeekFrom::Start(keep))?;
    let writer =
        ContainerWriter::try_resume(file, root_dek.as_slice(), header, meta.completed_chunks)?;
    let chain: [u8; 32] = unhex(&meta.chain_hash)?
        .try_into()
        .map_err(|_| PassError::Format("chain".into()))?;
    let hasher = ContentHasher::resume(chain, done);
    Ok(ImportWork {
        meta,
        kind,
        writer,
        resume_path,
        final_path,
        meta_root: meta_root(root_dek),
        hasher,
        skip_output: done,
    })
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportOutcome {
    pub item_id: String,
    pub status: String, // "done" | "interrupted"
    pub plaintext_len: u64,
    pub content_hash: String,
    pub report: SanitizeReport,
    /// Sealed final checkpoint when interrupted (hex), for the hardware seal.
    pub checkpoint_hex: Option<String>,
}

struct JobSink<'a> {
    writer: &'a mut ContainerWriter<File>,
    hasher: &'a mut ContentHasher,
    meta: &'a mut ResumeMeta,
    meta_root: &'a SecureBuf,
    /// Chain value at the last few chunk boundaries (records on disk lag one chunk).
    boundaries: &'a mut Vec<(u64, [u8; 32])>,
    shared: &'a JobShared,
    skip: u64,
    out_total: u64,
    last_ckp_chunks: u64,
    last_ckp_at: Instant,
}

impl JobSink<'_> {
    fn publish_checkpoint(&mut self) -> Result<()> {
        let n = self.writer.completed_chunks();
        let Some(&(_, chain)) = self.boundaries.iter().find(|(c, _)| *c == n) else {
            return Ok(());
        };
        self.writer.get_mut().sync_data()?;
        let src = PathBuf::from(&self.meta.source_path);
        let size = self.meta.source_size;
        self.meta.fingerprint = fingerprint(&src, size, n.saturating_mul(CHUNK as u64).min(size))?;
        self.meta.completed_chunks = n;
        self.meta.chain_hash = hex(&chain);
        let sealed = seal_meta(self.meta_root, self.meta)?;
        let mut slot = self
            .shared
            .checkpoint
            .lock()
            .map_err(|_| PassError::Crypto("checkpoint mutex poisoned"))?;
        *slot = Some(sealed);
        drop(slot);
        self.shared.checkpoint_seq.fetch_add(1, Ordering::Release);
        self.last_ckp_chunks = n;
        self.last_ckp_at = Instant::now();
        Ok(())
    }

    fn accept(&mut self, mut data: &[u8]) -> Result<()> {
        if self.shared.cancel.load(Ordering::Relaxed) {
            return Err(PassError::Cancelled);
        }
        if self.skip > 0 {
            let s = self.skip.min(data.len() as u64) as usize;
            self.skip -= s as u64;
            data = &data[s..];
            if data.is_empty() {
                return Ok(());
            }
        }
        // Hash and encrypt in chunk-aligned pieces so that hash boundary states line up
        // with the records the writer completes.
        while !data.is_empty() {
            let room = CHUNK - (self.out_total % CHUNK as u64) as usize;
            let take = room.min(data.len());
            self.hasher.update(&data[..take]);
            self.writer.write(&data[..take])?;
            self.out_total += take as u64;
            data = &data[take..];
            if self.out_total % CHUNK as u64 == 0 {
                let (chain, total) = self.hasher.boundary_state();
                self.boundaries.push((total / CHUNK as u64, chain));
                if self.boundaries.len() > 4 {
                    self.boundaries.remove(0);
                }
            }
            if self.shared.cancel.load(Ordering::Relaxed) {
                return Err(PassError::Cancelled);
            }
        }
        self.shared
            .done
            .store(self.out_total.min(self.meta.source_size), Ordering::Relaxed);
        let limit = self.shared.cancel_after_bytes.load(Ordering::Relaxed);
        if limit > 0 && self.out_total >= limit {
            self.shared.cancel.store(true, Ordering::Relaxed);
        }
        let n = self.writer.completed_chunks();
        if n >= self.last_ckp_chunks + CHECKPOINT_CHUNKS
            || (n > self.last_ckp_chunks && self.last_ckp_at.elapsed().as_secs() >= CHECKPOINT_SECS)
        {
            self.publish_checkpoint()?;
        }
        Ok(())
    }
}

/// Runs (or resumes) a job to completion or interruption. Stripped images and text are
/// re-read from the start (deterministic output; `skip` drops what is already
/// encrypted); identity-mapped video seeks straight to the resume point.
pub fn run(work: ImportWork, shared: &JobShared) -> Result<ImportOutcome> {
    let ImportWork {
        mut meta,
        kind,
        mut writer,
        resume_path,
        final_path,
        meta_root,
        mut hasher,
        skip_output,
    } = work;
    let mut boundaries = initial_boundaries(&hasher);
    let src_path = PathBuf::from(&meta.source_path);
    let mut src = match crate::util::open_regular_readonly(&src_path) {
        Ok(f) => f,
        Err(e) => {
            drop(writer.abandon());
            crate::util::shred_file(&resume_path);
            return Err(e);
        }
    };
    let size = meta.source_size;
    if src.metadata().map(|m| m.len()).ok() != Some(size) {
        drop(writer.abandon());
        crate::util::shred_file(&resume_path);
        return Err(PassError::Tampered(
            "元ファイルのサイズが取り込み開始前に変更されました".into(),
        ));
    }
    shared.total.store(size, Ordering::Relaxed);
    shared.done.store(skip_output.min(size), Ordering::Relaxed);
    let mut report = SanitizeReport::default();
    let identity = matches!(kind, MediaKind::Mp4 | MediaKind::Mov);
    let strip = meta.strip;
    let keep_orientation = meta.keep_orientation;
    let start_chunks = skip_output / CHUNK as u64;

    let result: Result<u64> = {
        let mut sink = JobSink {
            writer: &mut writer,
            hasher: &mut hasher,
            meta: &mut meta,
            meta_root: &meta_root,
            boundaries: &mut boundaries,
            shared,
            skip: if identity { 0 } else { skip_output },
            out_total: skip_output,
            last_ckp_chunks: start_chunks,
            last_ckp_at: Instant::now(),
        };
        let mut put = |d: &[u8]| -> Result<()> { sink.accept(d) };
        // A closure so that `?` inside ends here (cleanup below), not in `run`.
        let mut stream = || -> Result<u64> {
            match kind {
                MediaKind::Jpeg if strip => {
                    ms::sanitize_jpeg(&mut src, &mut put, &mut report, keep_orientation)
                }
                MediaKind::Png if strip => ms::sanitize_png(&mut src, &mut put, &mut report),
                MediaKind::Mp4 | MediaKind::Mov => {
                    let patches = if strip {
                        ms::plan_isobmff(&mut src)?
                    } else {
                        Vec::new()
                    };
                    ms::report_for_patches(&patches, &mut report);
                    report.stripped = strip;
                    let cancel = || shared.cancel.load(Ordering::Relaxed);
                    ms::copy_with_patches(&mut src, skip_output, &patches, &mut put, &cancel)
                }
                MediaKind::Text => ms::copy_text(&mut src, &mut put),
                _ => {
                    // Stripping turned off for this image type: byte-exact copy.
                    let mut buf = Zeroizing::new(vec![0u8; CHUNK]);
                    let mut copied = 0u64;
                    loop {
                        let n = match src.read(&mut buf) {
                            Ok(n) => n,
                            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                            Err(e) => return Err(e.into()),
                        };
                        if n == 0 {
                            break Ok(copied);
                        }
                        put(&buf[..n])?;
                        copied += n as u64;
                    }
                }
            }
        };
        stream()
    };

    match result {
        Ok(_) => {
            let finalize_res = (|| -> Result<u64> {
                let (file, plain_len) = writer.finish()?;
                file.sync_all()?;
                drop(file);
                fs::rename(&resume_path, &final_path)?;
                crate::util::sync_dir(final_path.parent().unwrap_or(Path::new(".")));
                Ok(plain_len)
            })();
            match finalize_res {
                Ok(plain_len) => {
                    let hash = hasher.finish();
                    shared.done.store(size, Ordering::Relaxed);
                    Ok(ImportOutcome {
                        item_id: meta.item_id.clone(),
                        status: "done".into(),
                        plaintext_len: plain_len,
                        content_hash: hash,
                        report,
                        checkpoint_hex: None,
                    })
                }
                Err(e) => {
                    crate::util::shred_file(&resume_path);
                    Err(e)
                }
            }
        }
        Err(PassError::Cancelled) => {
            // Final checkpoint over the records already on disk; the buffered chunk dies.
            let n = writer.completed_chunks();
            let chain = boundaries.iter().find(|(c, _)| *c == n).map(|b| b.1);
            let file = writer.abandon();
            file.sync_all()?;
            drop(file);
            let last_published = || {
                shared
                    .checkpoint
                    .lock()
                    .ok()
                    .and_then(|c| c.clone())
                    .map(|b| hex(&b))
            };
            let checkpoint_hex = match chain {
                Some(chain) => {
                    meta.completed_chunks = n;
                    meta.chain_hash = hex(&chain);
                    match fingerprint(&src_path, size, n.saturating_mul(CHUNK as u64).min(size))
                        .and_then(|fp| {
                            meta.fingerprint = fp;
                            seal_meta(&meta_root, &meta)
                        }) {
                        Ok(sealed) => Some(hex(&sealed)),
                        Err(_) => last_published(),
                    }
                }
                // Fall back to the last published checkpoint (it records fewer records;
                // resuming truncates the file to them).
                None => last_published(),
            };
            Ok(ImportOutcome {
                item_id: meta.item_id.clone(),
                status: "interrupted".into(),
                plaintext_len: meta.completed_chunks.saturating_mul(CHUNK as u64),
                content_hash: String::new(),
                report,
                checkpoint_hex,
            })
        }
        Err(e) => {
            // Hard failure (malformed media, I/O): nothing resumable is kept.
            drop(writer.abandon());
            crate::util::shred_file(&resume_path);
            Err(e)
        }
    }
}

/// Public information about a checkpoint (for the "unfinished jobs" banner).
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ResumeInfo {
    pub item_id: String,
    pub display_name: String,
    /// Original file (shown so the user knows what will be re-read; never stored in clear).
    pub source_path: String,
    pub kind: String,
    pub source_size: u64,
    pub done_bytes: u64,
    pub partial_file_bytes: u64,
    pub created_at_ms: i64,
    pub expires_at_ms: Option<i64>,
    pub expired: bool,
}

pub fn resume_info(
    blobs_dir: &Path,
    meta: &ResumeMeta,
    ttl_ms: Option<i64>,
    now: i64,
) -> ResumeInfo {
    let partial = if check_id(&meta.item_id).is_ok() {
        fs::symlink_metadata(blobs_dir.join(format!("{}.vp26.resume", meta.item_id)))
            .ok()
            .filter(|m| m.file_type().is_file())
            .map(|m| m.len())
            .unwrap_or(0)
    } else {
        0
    };
    let expires = ttl_ms.map(|t| meta.created_at_ms.saturating_add(t));
    ResumeInfo {
        item_id: meta.item_id.clone(),
        display_name: meta.display_name.clone(),
        source_path: meta.source_path.clone(),
        kind: meta.kind.clone(),
        source_size: meta.source_size,
        done_bytes: meta
            .completed_chunks
            .saturating_mul(CHUNK as u64)
            .min(meta.source_size),
        partial_file_bytes: partial,
        created_at_ms: meta.created_at_ms,
        expires_at_ms: expires,
        expired: expires.map(|e| now >= e).unwrap_or(false),
    }
}

/// Deletes the partial container of an abandoned / expired job (never following symlinks).
pub fn discard_partial(blobs_dir: &Path, item_id: &str) -> Result<u64> {
    check_id(item_id)?;
    let p = blobs_dir.join(format!("{item_id}.vp26.resume"));
    let len = match fs::symlink_metadata(&p) {
        Ok(m) => {
            let l = if m.file_type().is_file() { m.len() } else { 0 };
            crate::util::shred_file(&p);
            crate::util::sync_dir(blobs_dir);
            l
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => 0,
        Err(e) => return Err(e.into()),
    };
    Ok(len)
}

#[cfg(test)]
mod tests;
