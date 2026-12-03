//! Tamper-evident engraved log (刻印ログ).
//!
//! - Every entry is linked to the previous one by SHA-512 (`prev_hash`) and signed twice:
//!   ECDSA P-256 by the Android Keystore key `pass_log_sign_v1` (computed on the Kotlin
//!   side, StrongBox / TEE) and ML-DSA-65 (FIPS 204) with a key derived from a hardware
//!   HMAC seed. Appending is two-phase: [`LogStore::prepare`] returns the hashes to sign,
//!   [`LogStore::commit`] appends the entry with both signatures.
//! - Every 1,000 entries a checkpoint stores the RFC 6962-style SHA-512 Merkle root of the
//!   segment, linked to the previous checkpoint and signed twice as well. Start-up checks
//!   the whole hash chain, every checkpoint and the latest segment; the per-entry
//!   signatures of older segments are verified in the background on parallel threads.
//! - There is no API to delete or edit entries. Tampering found later is itself engraved
//!   (`AUDIT_TAMPER_DETECTED` / `AUDIT_TAMPER_UNLOCKED`).

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

use p256::ecdsa::signature::Verifier;
use serde::Serialize;
use sha2::{Digest, Sha512};

use crate::error::{PassError, Result};
use crate::pqc::{mldsa_verify, MlDsaKeypair, MLDSA65_PK_LEN, MLDSA65_SIG_LEN};
use crate::util::{hex, ByteReader, ByteWriter};

pub const LOG_FILE: &str = "log_chain.db";
pub const CKP_FILE: &str = "log_checkpoints.db";
const LOG_MAGIC: &[u8; 8] = b"BPLOG26\x01";
const CKP_MAGIC: &[u8; 8] = b"BPCKP26\x01";
const ENTRY_CTX: &[u8] = b"BPASS26-LOG-v1";
const CKP_CTX: &[u8] = b"BPASS26-CKP-v1";
pub const CHECKPOINT_INTERVAL: u64 = 1000;
const ECDSA_SIG_LEN: usize = 64;
const MAX_RECORD: usize = 64 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum EventType {
    VaultPasswordAccess,
    VaultMediaAccess,
    // serde would write "AUTH_DENIED3X"; the wire name (Kotlin, Dart, `parse`) has `_3X`.
    #[serde(rename = "AUTH_DENIED_3X")]
    AuthDenied3x,
    AuditTamperDetected,
    AuditTamperUnlocked,
}

impl EventType {
    pub fn code(self) -> u8 {
        match self {
            EventType::VaultPasswordAccess => 1,
            EventType::VaultMediaAccess => 2,
            EventType::AuthDenied3x => 3,
            EventType::AuditTamperDetected => 4,
            EventType::AuditTamperUnlocked => 5,
        }
    }

    pub fn from_code(c: u8) -> Result<Self> {
        Ok(match c {
            1 => EventType::VaultPasswordAccess,
            2 => EventType::VaultMediaAccess,
            3 => EventType::AuthDenied3x,
            4 => EventType::AuditTamperDetected,
            5 => EventType::AuditTamperUnlocked,
            _ => return Err(PassError::Format(format!("event type {c}"))),
        })
    }

    pub fn parse(name: &str) -> Result<Self> {
        Ok(match name {
            "VAULT_PASSWORD_ACCESS" => EventType::VaultPasswordAccess,
            "VAULT_MEDIA_ACCESS" => EventType::VaultMediaAccess,
            "AUTH_DENIED_3X" => EventType::AuthDenied3x,
            "AUDIT_TAMPER_DETECTED" => EventType::AuditTamperDetected,
            "AUDIT_TAMPER_UNLOCKED" => EventType::AuditTamperUnlocked,
            _ => return Err(PassError::InvalidInput(format!("event {name}"))),
        })
    }

    pub fn is_audit(self) -> bool {
        matches!(
            self,
            EventType::AuditTamperDetected | EventType::AuditTamperUnlocked
        )
    }
}

/// The signed fields of one entry (plan §4(c)).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LogEvent {
    pub seq_no: u64,
    pub wall_time_ms: i64,
    pub monotonic_ms: i64,
    pub boot_count: i64,
    pub event_type: EventType,
    pub result: String,
    pub vault_name: String,
    pub item_id: String,
}

impl LogEvent {
    fn canonical(&self, prev_hash: &[u8; 64]) -> Vec<u8> {
        let mut w = ByteWriter::with_capacity(160);
        w.u64(self.seq_no)
            .i64(self.wall_time_ms)
            .i64(self.monotonic_ms)
            .i64(self.boot_count)
            .u8(self.event_type.code())
            .str16(&self.result)
            .str16(&self.vault_name)
            .str16(&self.item_id)
            .raw(prev_hash);
        w.into_vec()
    }

    fn parse_canonical(b: &[u8]) -> Result<(LogEvent, [u8; 64])> {
        let mut r = ByteReader::new(b);
        let ev = LogEvent {
            seq_no: r.u64()?,
            wall_time_ms: r.i64()?,
            monotonic_ms: r.i64()?,
            boot_count: r.i64()?,
            event_type: EventType::from_code(r.u8()?)?,
            result: r.str16()?,
            vault_name: r.str16()?,
            item_id: r.str16()?,
        };
        let prev: [u8; 64] = r.array()?;
        if !r.is_empty() {
            return Err(PassError::Format("trailing bytes in log entry".into()));
        }
        Ok((ev, prev))
    }
}

pub fn entry_hash(canonical: &[u8]) -> [u8; 64] {
    let mut h = Sha512::new();
    h.update(ENTRY_CTX);
    h.update(canonical);
    h.finalize().into()
}

fn checkpoint_hash(id: u64, first: u64, last: u64, prev: &[u8; 64], root: &[u8; 64]) -> [u8; 64] {
    let mut h = Sha512::new();
    h.update(CKP_CTX);
    h.update(id.to_be_bytes());
    h.update(first.to_be_bytes());
    h.update(last.to_be_bytes());
    h.update(prev);
    h.update(root);
    h.finalize().into()
}

/// RFC 6962 Merkle tree hash with SHA-512 (leaf prefix 0x00, node prefix 0x01).
pub fn merkle_root(leaves: &[[u8; 64]]) -> [u8; 64] {
    fn mth(l: &[[u8; 64]]) -> [u8; 64] {
        match l.len() {
            0 => Sha512::digest(b"").into(),
            1 => {
                let mut h = Sha512::new();
                h.update([0u8]);
                h.update(l[0]);
                h.finalize().into()
            }
            n => {
                // Largest power of two strictly smaller than n.
                let k = n.next_power_of_two() / 2;
                let left = mth(&l[..k]);
                let right = mth(&l[k..]);
                let mut h = Sha512::new();
                h.update([1u8]);
                h.update(left);
                h.update(right);
                h.finalize().into()
            }
        }
    }
    mth(leaves)
}

#[derive(Clone, Debug)]
pub struct StoredEntry {
    pub event: LogEvent,
    pub prev_hash: [u8; 64],
    pub entry_hash: [u8; 64],
    pub sig_ecdsa: [u8; ECDSA_SIG_LEN],
    pub sig_mldsa: Vec<u8>,
    canonical: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct Checkpoint {
    pub id: u64,
    pub first_seq: u64,
    pub last_seq: u64,
    pub prev_checkpoint_hash: [u8; 64],
    pub merkle_root: [u8; 64],
    pub checkpoint_hash: [u8; 64],
    pub sig_ecdsa: [u8; ECDSA_SIG_LEN],
    pub sig_mldsa: Vec<u8>,
}

/// Public keys recorded in the log header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogKeys {
    pub mldsa_pk: Vec<u8>,
    /// SEC1 uncompressed P-256 point (65 bytes).
    pub ecdsa_pk: Vec<u8>,
}

/// Hashes the Kotlin side must sign with the Keystore ECDSA key.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Prepared {
    pub seq_no: u64,
    pub entry_hash_hex: String,
    pub checkpoint_hash_hex: Option<String>,
    #[serde(skip)]
    entry: StoredEntry,
    #[serde(skip)]
    checkpoint: Option<Checkpoint>,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Head {
    pub seq_no: u64,
    pub last_hash_hex: String,
    pub checkpoints: u64,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Break {
    pub seq_no: u64,
    pub reason: String,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VerifyReport {
    pub ok: bool,
    pub entries: u64,
    pub checkpoints: u64,
    /// Entries whose signatures were checked in this run.
    pub signatures_checked: u64,
    /// True when every entry signature (not only the latest segment) was verified.
    pub full: bool,
    pub breaks: Vec<Break>,
    pub head: Head,
}

/// SEC1 point from a DER SubjectPublicKeyInfo of a P-256 key (Keystore `publicKey.encoded`).
pub fn p256_spki_to_sec1(spki: &[u8]) -> Result<Vec<u8>> {
    const PREFIX: [u8; 26] = [
        0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08,
        0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
    ];
    if spki.len() == 91 && spki[..26] == PREFIX && spki[26] == 0x04 {
        return Ok(spki[26..].to_vec());
    }
    if spki.len() == 65 && spki[0] == 0x04 {
        return Ok(spki.to_vec());
    }
    Err(PassError::InvalidInput("not a P-256 public key".into()))
}

fn ecdsa_verify(pk_sec1: &[u8], msg: &[u8], sig: &[u8; ECDSA_SIG_LEN]) -> bool {
    let Ok(vk) = p256::ecdsa::VerifyingKey::from_sec1_bytes(pk_sec1) else {
        return false;
    };
    let Ok(s) = p256::ecdsa::Signature::from_slice(sig) else {
        return false;
    };
    vk.verify(msg, &s).is_ok()
}

/// Identity tuple of a log file used to invalidate the in-memory tail cache even on
/// same-length external overwrites.
#[derive(Clone, Copy, PartialEq, Eq, Default)]
struct FileStamp {
    len: u64,
    dev: u64,
    ino: u64,
    mtime_ns: i128,
}

fn file_stamp(path: &Path) -> FileStamp {
    let Ok(m) = fs::symlink_metadata(path) else {
        return FileStamp::default();
    };
    let mtime_ns = m
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_nanos() as i128)
        .unwrap_or(0);
    #[cfg(unix)]
    let (dev, ino) = {
        use std::os::unix::fs::MetadataExt;
        (m.dev(), m.ino())
    };
    #[cfg(not(unix))]
    let (dev, ino) = (0u64, 0u64);
    FileStamp {
        len: m.len(),
        dev,
        ino,
        mtime_ns,
    }
}

fn keys_ct_eq(a: &LogKeys, b: &LogKeys) -> bool {
    crate::secure::ct_eq(&a.mldsa_pk, &b.mldsa_pk) && crate::secure::ct_eq(&a.ecdsa_pk, &b.ecdsa_pk)
}

/// What appending needs from the end of the chain, cached per directory and keyed by the
/// file stamps (only this process writes the files; `verify` always re-reads everything).
#[derive(Clone)]
struct TailState {
    log_stamp: FileStamp,
    ckp_stamp: FileStamp,
    keys: LogKeys,
    last_seq: u64,
    last_hash: [u8; 64],
    /// Entry hashes after the last 1,000 boundary (leaves of the next checkpoint).
    segment: Vec<[u8; 64]>,
    last_ckp_hash: [u8; 64],
    ckp_count: u64,
}

fn tail_cache() -> &'static Mutex<HashMap<PathBuf, TailState>> {
    static CACHE: OnceLock<Mutex<HashMap<PathBuf, TailState>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn commit_lock() -> &'static Mutex<()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
}

#[cfg(unix)]
struct LogFlock(std::os::unix::io::RawFd);

#[cfg(unix)]
impl LogFlock {
    fn lock(file: &File, op: libc::c_int) -> std::io::Result<Self> {
        use std::os::unix::io::AsRawFd;
        let fd = file.as_raw_fd();
        loop {
            // SAFETY: valid open file descriptor for advisory flock.
            let rc = unsafe { libc::flock(fd, op) };
            if rc == 0 {
                return Ok(Self(fd));
            }
            let err = std::io::Error::last_os_error();
            if err.kind() != std::io::ErrorKind::Interrupted {
                return Err(err);
            }
        }
    }
}

#[cfg(unix)]
impl Drop for LogFlock {
    fn drop(&mut self) {
        // SAFETY: fd stays open until the owning File is dropped after LogFlock.
        unsafe {
            libc::flock(self.0, libc::LOCK_UN);
        }
    }
}

/// Keys, entries, checkpoints and structural breaks of a parsed chain.
pub type LoadedChain = (LogKeys, Vec<StoredEntry>, Vec<Checkpoint>, Vec<Break>);

/// One log directory (the live chain, or an archived chain restored from a backup).
pub struct LogStore {
    dir: PathBuf,
}

impl LogStore {
    pub fn new(dir: &Path) -> Self {
        LogStore {
            dir: dir.to_path_buf(),
        }
    }

    fn log_path(&self) -> PathBuf {
        self.dir.join(LOG_FILE)
    }

    fn ckp_path(&self) -> PathBuf {
        self.dir.join(CKP_FILE)
    }

    pub fn exists(&self) -> bool {
        self.log_path().exists()
    }

    /// True if either the log file or the checkpoint file is present (catches orphan
    /// `log_checkpoints.db` when `log_chain.db` was deleted).
    pub fn has_any_files(&self) -> bool {
        fs::symlink_metadata(self.log_path()).is_ok()
            || fs::symlink_metadata(self.ckp_path()).is_ok()
    }

    fn read_capped_file(path: &Path, limit: u64, what: &str) -> Result<Vec<u8>> {
        let mut f = crate::util::open_regular_readonly(path)?;
        #[cfg(unix)]
        let _lk = LogFlock::lock(&f, libc::LOCK_SH)?;
        let len = f.metadata()?.len();
        if len > limit {
            return Err(PassError::Format(format!("{what} exceeds size limit")));
        }
        let mut data = Vec::new();
        let cap = usize::try_from(len)
            .map_err(|_| PassError::Format(format!("{what} exceeds size limit")))?;
        data.try_reserve_exact(cap)
            .map_err(|_| PassError::Format(format!("{what} allocation failed")))?;
        Read::take(&mut f, limit.saturating_add(1)).read_to_end(&mut data)?;
        if data.len() as u64 > limit {
            return Err(PassError::Format(format!("{what} exceeds size limit")));
        }
        Ok(data)
    }

    fn write_headers(&self, keys: &LogKeys) -> Result<()> {
        fs::create_dir_all(&self.dir)?;
        let mut w = ByteWriter::new();
        w.raw(LOG_MAGIC)
            .u16(1)
            .bytes32(&keys.mldsa_pk)
            .bytes32(&keys.ecdsa_pk);
        let mut log_opts = OpenOptions::new();
        log_opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            log_opts.mode(0o600);
        }
        let mut f = log_opts.open(self.log_path())?;
        if let Err(e) = f.write_all(&w.buf).and_then(|_| f.sync_all()) {
            drop(f);
            let _ = fs::remove_file(self.log_path());
            return Err(e.into());
        }
        drop(f);
        let mut cw = ByteWriter::new();
        cw.raw(CKP_MAGIC).u16(1);
        let mut ckp_opts = OpenOptions::new();
        ckp_opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            ckp_opts.mode(0o600);
        }
        let ckp_res = (|| -> std::io::Result<()> {
            let mut cf = ckp_opts.open(self.ckp_path())?;
            cf.write_all(&cw.buf)?;
            cf.sync_all()?;
            Ok(())
        })();
        if let Err(e) = ckp_res {
            let _ = fs::remove_file(self.log_path());
            return Err(e.into());
        }
        crate::util::sync_dir(&self.dir);
        Ok(())
    }

    /// Reads the whole chain. Parsing stops at the first structurally broken record, which
    /// is reported as a break (so a damaged file is still shown up to the damage).
    pub fn load(&self) -> Result<LoadedChain> {
        const MAX_LOG_FILE_BYTES: u64 = 128 * 1024 * 1024;
        let mut breaks = Vec::new();
        let data = Self::read_capped_file(&self.log_path(), MAX_LOG_FILE_BYTES, "log_chain.db")?;
        let mut r = ByteReader::new(&data);
        if r.raw(8)? != LOG_MAGIC || r.u16()? != 1 {
            return Err(PassError::Tampered("log header".into()));
        }
        let mldsa_pk = r.bytes32(MLDSA65_PK_LEN)?.to_vec();
        let ecdsa_pk = r.bytes32(65)?.to_vec();
        if mldsa_pk.len() != MLDSA65_PK_LEN || ecdsa_pk.len() != 65 {
            return Err(PassError::Tampered("log header key length".into()));
        }
        let keys = LogKeys { mldsa_pk, ecdsa_pk };
        let mut entries = Vec::new();
        while !r.is_empty() {
            let at = r.position();
            let parsed = (|| -> Result<StoredEntry> {
                let canonical = r.bytes32(MAX_RECORD)?.to_vec();
                let stored_hash: [u8; 64] = r.array()?;
                let sig_ecdsa: [u8; 64] = r.array()?;
                let sig_mldsa = r.raw(MLDSA65_SIG_LEN)?.to_vec();
                let (event, prev_hash) = LogEvent::parse_canonical(&canonical)?;
                Ok(StoredEntry {
                    event,
                    prev_hash,
                    entry_hash: stored_hash,
                    sig_ecdsa,
                    sig_mldsa,
                    canonical,
                })
            })();
            match parsed {
                Ok(e) => entries.push(e),
                Err(_) => {
                    breaks.push(Break {
                        seq_no: entries
                            .last()
                            .map(|e: &StoredEntry| e.event.seq_no.saturating_add(1))
                            .unwrap_or(1),
                        reason: format!("unreadable record at byte {at}"),
                    });
                    break;
                }
            }
        }
        let mut checkpoints = Vec::new();
        if fs::symlink_metadata(self.ckp_path()).is_ok() {
            match Self::read_capped_file(&self.ckp_path(), MAX_LOG_FILE_BYTES, "log_checkpoints.db")
            {
                Ok(cdata) => {
                    let mut r = ByteReader::new(&cdata);
                    if r.raw(8).map(|m| m == CKP_MAGIC).unwrap_or(false)
                        && r.u16().unwrap_or(0) == 1
                    {
                        while !r.is_empty() {
                            let parsed = (|| -> Result<Checkpoint> {
                                Ok(Checkpoint {
                                    id: r.u64()?,
                                    first_seq: r.u64()?,
                                    last_seq: r.u64()?,
                                    prev_checkpoint_hash: r.array()?,
                                    merkle_root: r.array()?,
                                    checkpoint_hash: r.array()?,
                                    sig_ecdsa: r.array()?,
                                    sig_mldsa: r.raw(MLDSA65_SIG_LEN)?.to_vec(),
                                })
                            })();
                            match parsed {
                                Ok(c) => checkpoints.push(c),
                                Err(_) => {
                                    breaks.push(Break {
                                        seq_no: 0,
                                        reason: "unreadable checkpoint record".into(),
                                    });
                                    break;
                                }
                            }
                        }
                    } else {
                        breaks.push(Break {
                            seq_no: 0,
                            reason: "checkpoint file header".into(),
                        });
                    }
                }
                Err(_) => {
                    breaks.push(Break {
                        seq_no: 0,
                        reason: "checkpoint file unreadable or oversized".into(),
                    });
                }
            }
        } else if !entries.is_empty() {
            breaks.push(Break {
                seq_no: 0,
                reason: "checkpoint file missing".into(),
            });
        }
        Ok((keys, entries, checkpoints, breaks))
    }

    fn stamps(&self) -> (FileStamp, FileStamp) {
        (file_stamp(&self.log_path()), file_stamp(&self.ckp_path()))
    }

    fn tail(&self) -> Result<TailState> {
        let (log_stamp, ckp_stamp) = self.stamps();
        if let Ok(cache) = tail_cache().lock() {
            if let Some(t) = cache.get(&self.dir) {
                if t.log_stamp == log_stamp && t.ckp_stamp == ckp_stamp {
                    return Ok(t.clone());
                }
            }
        }
        let (keys, entries, ckps, breaks) = self.load()?;
        if !breaks.is_empty() {
            self.forget_tail();
            return Err(PassError::Tampered(
                "log chain has structural breaks".into(),
            ));
        }
        let last_seq = entries.last().map(|e| e.event.seq_no).unwrap_or(0);
        if entries.len() as u64 != last_seq {
            self.forget_tail();
            return Err(PassError::Tampered(
                "log chain sequence does not match entry count".into(),
            ));
        }
        let seg_start_u64 = (last_seq / CHECKPOINT_INTERVAL) * CHECKPOINT_INTERVAL;
        let seg_start = usize::try_from(seg_start_u64)
            .map_err(|_| PassError::Format("log segment start overflow".into()))?;
        let state = TailState {
            log_stamp,
            ckp_stamp,
            keys,
            last_seq,
            last_hash: entries.last().map(|e| e.entry_hash).unwrap_or([0u8; 64]),
            segment: entries[seg_start.min(entries.len())..]
                .iter()
                .map(|e| e.entry_hash)
                .collect(),
            last_ckp_hash: ckps.last().map(|c| c.checkpoint_hash).unwrap_or([0u8; 64]),
            ckp_count: ckps.len() as u64,
        };
        if let Ok(mut cache) = tail_cache().lock() {
            cache.insert(self.dir.clone(), state.clone());
        }
        Ok(state)
    }

    fn forget_tail(&self) {
        if let Ok(mut cache) = tail_cache().lock() {
            cache.remove(&self.dir);
        }
    }

    pub fn head(&self) -> Result<Head> {
        if !self.exists() {
            if self.has_any_files() {
                return Err(PassError::Tampered(
                    "log_chain.db missing while checkpoint file exists".into(),
                ));
            }
            return Ok(Head {
                seq_no: 0,
                last_hash_hex: hex(&[0u8; 64]),
                checkpoints: 0,
            });
        }
        let t = self.tail()?;
        Ok(Head {
            seq_no: t.last_seq,
            last_hash_hex: hex(&t.last_hash),
            checkpoints: t.ckp_count,
        })
    }

    /// Phase 1: builds the next entry (and the checkpoint it completes, if any).
    pub fn prepare(&self, mut event: LogEvent, keys_if_new: &LogKeys) -> Result<Prepared> {
        if event.result.len() > 1024
            || event.vault_name.len() > 256
            || event.item_id.len() > 256
            || event.result.contains('\0')
            || event.vault_name.contains('\0')
            || event.item_id.contains('\0')
        {
            return Err(PassError::InvalidInput("invalid log event fields".into()));
        }
        let tail = if self.exists() {
            let t = self.tail()?;
            if !keys_ct_eq(&t.keys, keys_if_new) {
                // Keys rotated (Keystore reset): the chain cannot be continued safely.
                return Err(PassError::Tampered("log signing keys changed".into()));
            }
            Some(t)
        } else if self.has_any_files() {
            return Err(PassError::Tampered(
                "log_chain.db missing while checkpoint file exists".into(),
            ));
        } else {
            None
        };
        let prev_hash = tail.as_ref().map(|t| t.last_hash).unwrap_or([0u8; 64]);
        event.seq_no = match tail.as_ref() {
            Some(t) => t
                .last_seq
                .checked_add(1)
                .ok_or_else(|| PassError::Format("log sequence overflow".into()))?,
            None => 1,
        };
        let canonical = event.canonical(&prev_hash);
        let eh = entry_hash(&canonical);
        let entry = StoredEntry {
            event,
            prev_hash,
            entry_hash: eh,
            sig_ecdsa: [0; 64],
            sig_mldsa: Vec::new(),
            canonical,
        };
        let seq = entry.event.seq_no;
        let checkpoint = if seq % CHECKPOINT_INTERVAL == 0 {
            let first = seq - CHECKPOINT_INTERVAL + 1;
            let mut leaves: Vec<[u8; 64]> =
                tail.as_ref().map(|t| t.segment.clone()).unwrap_or_default();
            leaves.push(eh);
            if leaves.len() as u64 != CHECKPOINT_INTERVAL {
                return Err(PassError::Tampered("checkpoint segment incomplete".into()));
            }
            let root = merkle_root(&leaves);
            let prev_ckp = tail.as_ref().map(|t| t.last_ckp_hash).unwrap_or([0u8; 64]);
            let id = seq / CHECKPOINT_INTERVAL;
            Some(Checkpoint {
                id,
                first_seq: first,
                last_seq: seq,
                prev_checkpoint_hash: prev_ckp,
                merkle_root: root,
                checkpoint_hash: checkpoint_hash(id, first, seq, &prev_ckp, &root),
                sig_ecdsa: [0; 64],
                sig_mldsa: Vec::new(),
            })
        } else {
            None
        };
        Ok(Prepared {
            seq_no: seq,
            entry_hash_hex: hex(&eh),
            checkpoint_hash_hex: checkpoint.as_ref().map(|c| hex(&c.checkpoint_hash)),
            entry,
            checkpoint,
        })
    }

    /// Phase 2: appends the prepared entry with both signatures.
    pub fn commit(
        &self,
        prepared: Prepared,
        keys: &LogKeys,
        mldsa: &MlDsaKeypair,
        sig_ecdsa_entry: &[u8],
        sig_ecdsa_checkpoint: Option<&[u8]>,
    ) -> Result<Head> {
        if !crate::secure::ct_eq(&mldsa.public_key(), &keys.mldsa_pk) {
            return Err(PassError::InvalidInput(
                "ml-dsa key does not match the log".into(),
            ));
        }
        let to64 = |s: &[u8]| -> Result<[u8; 64]> {
            s.try_into().map_err(|_| {
                PassError::InvalidInput("ecdsa signature must be raw r||s (64 bytes)".into())
            })
        };
        let mut entry = prepared.entry;
        entry.sig_ecdsa = to64(sig_ecdsa_entry)?;
        if !ecdsa_verify(&keys.ecdsa_pk, &entry.entry_hash, &entry.sig_ecdsa) {
            return Err(PassError::InvalidInput(
                "ecdsa signature does not verify".into(),
            ));
        }
        // Validate and sign any completed checkpoint BEFORE writing the entry to disk so an
        // invalid or missing checkpoint signature cannot leave a half-committed boundary.
        let prepared_ckp = match prepared.checkpoint {
            Some(mut ckp) => {
                let sig = sig_ecdsa_checkpoint.ok_or_else(|| {
                    PassError::InvalidInput("checkpoint signature missing".into())
                })?;
                ckp.sig_ecdsa = to64(sig)?;
                if !ecdsa_verify(&keys.ecdsa_pk, &ckp.checkpoint_hash, &ckp.sig_ecdsa) {
                    return Err(PassError::InvalidInput(
                        "checkpoint ecdsa signature does not verify".into(),
                    ));
                }
                ckp.sig_mldsa = mldsa.sign(&ckp.checkpoint_hash, CKP_CTX)?;
                Some(ckp)
            }
            None => None,
        };
        entry.sig_mldsa = mldsa.sign(&entry.entry_hash, ENTRY_CTX)?;

        let _commit_guard = commit_lock().lock().unwrap_or_else(|p| p.into_inner());
        if !self.exists() {
            if self.has_any_files() {
                return Err(PassError::Tampered(
                    "log_chain.db missing while checkpoint file exists".into(),
                ));
            }
            if entry.event.seq_no != 1 || !crate::secure::ct_eq(&entry.prev_hash, &[0u8; 64]) {
                return Err(PassError::Busy);
            }
            self.write_headers(keys)?;
        } else {
            // Refuse a stale prepare or key mismatch (another entry was appended in between).
            let t = self.tail()?;
            if !keys_ct_eq(&t.keys, keys) {
                return Err(PassError::Tampered("log signing keys changed".into()));
            }
            if t.last_seq.checked_add(1) != Some(entry.event.seq_no)
                || !crate::secure::ct_eq(&t.last_hash, &entry.prev_hash)
            {
                return Err(PassError::Busy);
            }
        }

        let mut rec = ByteWriter::with_capacity(entry.canonical.len() + 3500);
        rec.bytes32(&entry.canonical)
            .raw(&entry.entry_hash)
            .raw(&entry.sig_ecdsa)
            .raw(&entry.sig_mldsa);
        let mut log_opts = OpenOptions::new();
        log_opts.append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            log_opts.custom_flags(libc::O_NOFOLLOW);
        }
        let mut f = log_opts.open(self.log_path())?;
        #[cfg(unix)]
        let _log_lk = LogFlock::lock(&f, libc::LOCK_EX)?;
        if !f.metadata()?.file_type().is_file() {
            return Err(PassError::Tampered("log file is not a regular file".into()));
        }
        let prev_log_len = f.metadata()?.len();
        if let Err(e) = f.write_all(&rec.buf).and_then(|_| f.sync_all()) {
            let _ = f.set_len(prev_log_len);
            let _ = f.sync_all();
            self.forget_tail();
            return Err(e.into());
        }

        if let Some(ckp) = prepared_ckp {
            let mut w = ByteWriter::with_capacity(3700);
            w.u64(ckp.id)
                .u64(ckp.first_seq)
                .u64(ckp.last_seq)
                .raw(&ckp.prev_checkpoint_hash)
                .raw(&ckp.merkle_root)
                .raw(&ckp.checkpoint_hash)
                .raw(&ckp.sig_ecdsa)
                .raw(&ckp.sig_mldsa);
            let mut ckp_opts = OpenOptions::new();
            ckp_opts.append(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                ckp_opts.custom_flags(libc::O_NOFOLLOW);
            }
            let ckp_res = (|| -> Result<()> {
                let mut cf = ckp_opts.open(self.ckp_path())?;
                #[cfg(unix)]
                let _ckp_lk = LogFlock::lock(&cf, libc::LOCK_EX)?;
                if !cf.metadata()?.file_type().is_file() {
                    return Err(PassError::Tampered(
                        "checkpoint file is not a regular file".into(),
                    ));
                }
                let prev_ckp_len = cf.metadata()?.len();
                if let Err(e) = cf.write_all(&w.buf).and_then(|_| cf.sync_all()) {
                    let _ = cf.set_len(prev_ckp_len);
                    let _ = cf.sync_all();
                    return Err(e.into());
                }
                Ok(())
            })();
            if let Err(e) = ckp_res {
                let _ = f.set_len(prev_log_len);
                let _ = f.sync_all();
                self.forget_tail();
                return Err(e);
            }
        }
        drop(f);
        self.advance_tail(&entry);
        self.head()
    }

    /// Updates the cached tail after an append without re-reading the files.
    fn advance_tail(&self, entry: &StoredEntry) {
        let (log_stamp, ckp_stamp) = self.stamps();
        let Ok(mut cache) = tail_cache().lock() else {
            return;
        };
        let Some(t) = cache.get_mut(&self.dir) else {
            return;
        };
        if t.last_seq.checked_add(1) != Some(entry.event.seq_no) {
            cache.remove(&self.dir);
            return;
        }
        t.log_stamp = log_stamp;
        t.last_seq = entry.event.seq_no;
        t.last_hash = entry.entry_hash;
        if entry.event.seq_no % CHECKPOINT_INTERVAL == 0 {
            // The checkpoint hash is re-read lazily: drop the entry so the next call reloads.
            cache.remove(&self.dir);
            return;
        }
        t.segment.push(entry.entry_hash);
        t.ckp_stamp = ckp_stamp;
    }

    /// Verifies the chain. `full = false`: whole hash chain + all checkpoints + signatures
    /// of the latest segment only (start-up). `full = true`: every signature, on
    /// `threads` worker threads (background).
    pub fn verify(&self, full: bool, threads: usize) -> Result<VerifyReport> {
        let (keys, entries, ckps, mut breaks) = self.load()?;
        verify_loaded(&keys, &entries, &ckps, &mut breaks, full, threads)
    }

    /// Page of entries, newest first, optionally filtered by event types.
    pub fn list(
        &self,
        offset: usize,
        limit: usize,
        filter: &[EventType],
        query: &str,
    ) -> Result<(Vec<LogEvent>, usize)> {
        if !self.exists() {
            return Ok((Vec::new(), 0));
        }
        let (_, entries, _, _) = self.load()?;
        let q = query.trim().to_lowercase();
        let matched: Vec<&StoredEntry> = entries
            .iter()
            .rev()
            .filter(|e| filter.is_empty() || filter.contains(&e.event.event_type))
            .filter(|e| {
                q.is_empty()
                    || e.event.result.to_lowercase().contains(&q)
                    || e.event.vault_name.to_lowercase().contains(&q)
                    || format!("{:?}", e.event.event_type)
                        .to_lowercase()
                        .contains(&q)
            })
            .collect();
        let total = matched.len();
        Ok((
            matched
                .into_iter()
                .skip(offset)
                .take(limit)
                .map(|e| e.event.clone())
                .collect(),
            total,
        ))
    }

    /// Raw files for backups (log + checkpoints).
    pub fn raw_files(&self) -> Result<(Vec<u8>, Vec<u8>)> {
        const MAX_LOG_FILE_BYTES: u64 = 128 * 1024 * 1024;
        let a = Self::read_capped_file(&self.log_path(), MAX_LOG_FILE_BYTES, "log_chain.db")?;
        let b = if self.ckp_path().exists() {
            Self::read_capped_file(&self.ckp_path(), MAX_LOG_FILE_BYTES, "log_checkpoints.db")?
        } else {
            Vec::new()
        };
        Ok((a, b))
    }

    /// Writes an archived chain (from a backup) into this (separate) directory.
    pub fn write_archive(&self, log: &[u8], ckp: &[u8]) -> Result<()> {
        fs::create_dir_all(&self.dir)?;
        crate::util::atomic_write(&self.log_path(), log)?;
        crate::util::atomic_write(&self.ckp_path(), ckp)?;
        self.forget_tail();
        Ok(())
    }

    /// Moves an unreadable chain aside so a new chain can start; the archive keeps the
    /// evidence. Returns the archive file name.
    pub fn quarantine(&self, tag: &str) -> Result<String> {
        let safe_tag: String = tag
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
            .take(64)
            .collect();
        if safe_tag.is_empty() {
            return Err(PassError::InvalidInput("invalid quarantine tag".into()));
        }
        let _commit_guard = commit_lock().lock().unwrap_or_else(|p| p.into_inner());
        let suffix = &crate::util::new_id()?[..8];
        let mut name = format!("log_chain.broken.{safe_tag}.db");
        let mut ckp_name = format!("log_checkpoints.broken.{safe_tag}.db");
        if fs::symlink_metadata(self.dir.join(&name)).is_ok()
            || fs::symlink_metadata(self.dir.join(&ckp_name)).is_ok()
        {
            name = format!("log_chain.broken.{safe_tag}.{suffix}.db");
            ckp_name = format!("log_checkpoints.broken.{safe_tag}.{suffix}.db");
        }
        if fs::symlink_metadata(self.log_path()).is_ok() {
            fs::rename(self.log_path(), self.dir.join(&name))?;
        }
        if fs::symlink_metadata(self.ckp_path()).is_ok() {
            fs::rename(self.ckp_path(), self.dir.join(&ckp_name))?;
        }
        crate::util::sync_dir(&self.dir);
        self.forget_tail();
        Ok(name)
    }

    /// Length of the log file (used by the hardware head seal).
    pub fn file_len(&self) -> u64 {
        fs::symlink_metadata(self.log_path())
            .ok()
            .filter(|m| m.file_type().is_file())
            .map(|m| m.len())
            .unwrap_or(0)
    }

    /// Truncates nothing and rewrites nothing: exposed for tests of tamper detection only.
    #[cfg(test)]
    fn corrupt_byte(&self, offset_from_end: u64) {
        use std::io::{Seek, SeekFrom};
        let mut f = OpenOptions::new()
            .read(true)
            .write(true)
            .open(self.log_path())
            .unwrap();
        let len = f.seek(SeekFrom::End(0)).unwrap();
        f.seek(SeekFrom::Start(len - offset_from_end)).unwrap();
        let mut b = [0u8; 1];
        f.read_exact(&mut b).unwrap();
        f.seek(SeekFrom::Start(len - offset_from_end)).unwrap();
        f.write_all(&[b[0] ^ 0x01]).unwrap();
    }
}

fn head_of(entries: &[StoredEntry], checkpoints: u64) -> Head {
    Head {
        seq_no: entries.last().map(|e| e.event.seq_no).unwrap_or(0),
        last_hash_hex: hex(&entries.last().map(|e| e.entry_hash).unwrap_or([0u8; 64])),
        checkpoints,
    }
}

fn verify_entry_sigs(keys: &LogKeys, e: &StoredEntry) -> Option<String> {
    if !ecdsa_verify(&keys.ecdsa_pk, &e.entry_hash, &e.sig_ecdsa) {
        return Some("ECDSA signature invalid".into());
    }
    if !mldsa_verify(&keys.mldsa_pk, &e.entry_hash, ENTRY_CTX, &e.sig_mldsa) {
        return Some("ML-DSA-65 signature invalid".into());
    }
    None
}

fn verify_loaded(
    keys: &LogKeys,
    entries: &[StoredEntry],
    ckps: &[Checkpoint],
    breaks: &mut Vec<Break>,
    full: bool,
    threads: usize,
) -> Result<VerifyReport> {
    // 1. Hash chain, sequence numbers and clock monotonicity inside one boot.
    let mut prev = [0u8; 64];
    let mut prev_ev: Option<&LogEvent> = None;
    for (i, e) in entries.iter().enumerate() {
        let expected_seq = i as u64 + 1;
        if e.event.seq_no != expected_seq {
            breaks.push(Break {
                seq_no: e.event.seq_no,
                reason: format!("sequence gap (expected {expected_seq})"),
            });
        }
        if !crate::secure::ct_eq(&e.prev_hash, &prev) {
            breaks.push(Break {
                seq_no: e.event.seq_no,
                reason: "prev_hash does not link".into(),
            });
        }
        if !crate::secure::ct_eq(&entry_hash(&e.canonical), &e.entry_hash) {
            breaks.push(Break {
                seq_no: e.event.seq_no,
                reason: "entry hash mismatch (modified)".into(),
            });
        }
        if let Some(p) = prev_ev {
            if e.event.boot_count < p.boot_count {
                breaks.push(Break {
                    seq_no: e.event.seq_no,
                    reason: "boot_count went backwards".into(),
                });
            } else if e.event.boot_count == p.boot_count && e.event.monotonic_ms < p.monotonic_ms {
                breaks.push(Break {
                    seq_no: e.event.seq_no,
                    reason: "monotonic clock went backwards".into(),
                });
            }
        }
        prev = e.entry_hash;
        prev_ev = Some(&e.event);
    }

    // 2. Checkpoints: linkage, Merkle roots, signatures.
    let mut prev_ckp = [0u8; 64];
    for (i, c) in ckps.iter().enumerate() {
        let id = i as u64 + 1;
        let ok_shape = c.id == id
            && c.first_seq == (id - 1) * CHECKPOINT_INTERVAL + 1
            && c.last_seq == id * CHECKPOINT_INTERVAL;
        if !ok_shape || !crate::secure::ct_eq(&c.prev_checkpoint_hash, &prev_ckp) {
            breaks.push(Break {
                seq_no: c.last_seq,
                reason: format!("checkpoint {} does not link", c.id),
            });
        }
        if !crate::secure::ct_eq(
            &checkpoint_hash(
                c.id,
                c.first_seq,
                c.last_seq,
                &c.prev_checkpoint_hash,
                &c.merkle_root,
            ),
            &c.checkpoint_hash,
        ) {
            breaks.push(Break {
                seq_no: c.last_seq,
                reason: format!("checkpoint {} hash mismatch", c.id),
            });
        }
        let start_opt = c
            .first_seq
            .checked_sub(1)
            .and_then(|v| usize::try_from(v).ok());
        let end_opt = usize::try_from(c.last_seq).ok();
        match (start_opt, end_opt) {
            (Some(start), Some(end)) if start <= end && end <= entries.len() => {
                let leaves: Vec<[u8; 64]> =
                    entries[start..end].iter().map(|e| e.entry_hash).collect();
                if !crate::secure::ct_eq(&merkle_root(&leaves), &c.merkle_root) {
                    breaks.push(Break {
                        seq_no: c.last_seq,
                        reason: format!("checkpoint {} Merkle root mismatch", c.id),
                    });
                }
            }
            _ => {
                breaks.push(Break {
                    seq_no: c.last_seq,
                    reason: format!("checkpoint {} covers missing entries (truncated)", c.id),
                });
            }
        }
        if !ecdsa_verify(&keys.ecdsa_pk, &c.checkpoint_hash, &c.sig_ecdsa)
            || !mldsa_verify(&keys.mldsa_pk, &c.checkpoint_hash, CKP_CTX, &c.sig_mldsa)
        {
            breaks.push(Break {
                seq_no: c.last_seq,
                reason: format!("checkpoint {} signature invalid", c.id),
            });
        }
        prev_ckp = c.checkpoint_hash;
    }
    let expected_ckps = entries.len() as u64 / CHECKPOINT_INTERVAL;
    if (ckps.len() as u64) < expected_ckps {
        breaks.push(Break {
            seq_no: expected_ckps * CHECKPOINT_INTERVAL,
            reason: "checkpoint missing".into(),
        });
    }

    // 3. Entry signatures: latest segment always, everything when `full`.
    let first_sig_idx = if full {
        0
    } else {
        ckps.len().saturating_mul(CHECKPOINT_INTERVAL as usize)
    };
    let to_check = &entries[first_sig_idx.min(entries.len())..];
    let threads = threads.clamp(1, 8);
    let chunk = to_check.len().div_ceil(threads).max(1);
    let mut sig_breaks: Vec<Break> = std::thread::scope(|s| {
        let handles: Vec<_> = to_check
            .chunks(chunk)
            .map(|part| {
                s.spawn(move || {
                    part.iter()
                        .filter_map(|e| {
                            verify_entry_sigs(keys, e).map(|r| Break {
                                seq_no: e.event.seq_no,
                                reason: r,
                            })
                        })
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        let mut out = Vec::new();
        for h in handles {
            match h.join() {
                Ok(part_breaks) => out.extend(part_breaks),
                Err(_) => out.push(Break {
                    seq_no: 0,
                    reason: "signature verification worker panicked".into(),
                }),
            }
        }
        out
    });
    sig_breaks.sort_by_key(|b| b.seq_no);
    breaks.extend(sig_breaks);

    Ok(VerifyReport {
        ok: breaks.is_empty(),
        entries: entries.len() as u64,
        checkpoints: ckps.len() as u64,
        signatures_checked: to_check.len() as u64,
        full,
        breaks: std::mem::take(breaks),
        head: head_of(entries, ckps.len() as u64),
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use p256::ecdsa::signature::Signer;

    #[test]
    fn event_type_wire_names_round_trip() {
        for t in [
            EventType::VaultPasswordAccess,
            EventType::VaultMediaAccess,
            EventType::AuthDenied3x,
            EventType::AuditTamperDetected,
            EventType::AuditTamperUnlocked,
        ] {
            let name = serde_json::to_value(t).unwrap();
            assert_eq!(EventType::parse(name.as_str().unwrap()).unwrap(), t);
        }
        assert_eq!(
            serde_json::to_value(EventType::AuthDenied3x).unwrap(),
            "AUTH_DENIED_3X"
        );
    }

    pub(crate) struct TestSigner {
        pub sk: p256::ecdsa::SigningKey,
        pub mldsa: MlDsaKeypair,
    }

    impl TestSigner {
        pub fn new() -> Self {
            let sk = p256::ecdsa::SigningKey::from_slice(&[7u8; 32]).unwrap();
            TestSigner {
                sk,
                mldsa: MlDsaKeypair::from_seed(&[9u8; 32]).unwrap(),
            }
        }

        pub fn keys(&self) -> LogKeys {
            let pk = self.sk.verifying_key().to_sec1_point(false);
            LogKeys {
                mldsa_pk: self.mldsa.public_key(),
                ecdsa_pk: pk.as_bytes().to_vec(),
            }
        }

        pub fn sign(&self, hash_hex: &str) -> Vec<u8> {
            let msg = crate::util::unhex(hash_hex).unwrap();
            let sig: p256::ecdsa::Signature = self.sk.sign(&msg);
            sig.to_bytes().to_vec()
        }

        pub fn append(&self, store: &LogStore, ev: EventType, mono: i64) -> Head {
            let event = LogEvent {
                seq_no: 0,
                wall_time_ms: 1_700_000_000_000 + mono,
                monotonic_ms: mono,
                boot_count: 3,
                event_type: ev,
                result: "SUCCESS".into(),
                vault_name: "パスワード格納".into(),
                item_id: "N/A".into(),
            };
            let p = store.prepare(event, &self.keys()).unwrap();
            let se = self.sign(&p.entry_hash_hex);
            let sc = p.checkpoint_hash_hex.as_ref().map(|h| self.sign(h));
            store
                .commit(p, &self.keys(), &self.mldsa, &se, sc.as_deref())
                .unwrap()
        }
    }

    fn tmpdir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "pass_core_log_{name}_{}",
            crate::util::new_id().unwrap()
        ));
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn append_verify_and_list() {
        let dir = tmpdir("basic");
        let store = LogStore::new(&dir);
        let s = TestSigner::new();
        for i in 0..5 {
            s.append(&store, EventType::VaultPasswordAccess, i * 10);
        }
        let head = s.append(&store, EventType::AuthDenied3x, 100);
        assert_eq!(head.seq_no, 6);
        let rep = store.verify(true, 2).unwrap();
        assert!(rep.ok, "{:?}", rep.breaks);
        assert_eq!(rep.entries, 6);
        let (page, total) = store.list(0, 10, &[EventType::AuthDenied3x], "").unwrap();
        assert_eq!(total, 1);
        assert_eq!(page[0].seq_no, 6);
        let (page, total) = store.list(0, 2, &[], "").unwrap();
        assert_eq!(total, 6);
        assert_eq!(page[0].seq_no, 6);
        assert_eq!(page[1].seq_no, 5);
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn checkpoints_every_1000_and_merkle() {
        let dir = tmpdir("ckp");
        let store = LogStore::new(&dir);
        let s = TestSigner::new();
        for i in 0..1003 {
            s.append(&store, EventType::VaultMediaAccess, i);
        }
        let quick = store.verify(false, 4).unwrap();
        assert!(quick.ok, "{:?}", quick.breaks);
        assert_eq!(quick.checkpoints, 1);
        assert_eq!(quick.signatures_checked, 3); // latest segment only
        let full = store.verify(true, 4).unwrap();
        assert!(full.ok);
        assert_eq!(full.signatures_checked, 1003);
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn one_bit_tamper_is_detected() {
        let dir = tmpdir("tamper");
        let store = LogStore::new(&dir);
        let s = TestSigner::new();
        for i in 0..4 {
            s.append(&store, EventType::VaultPasswordAccess, i);
        }
        // Flip one bit inside the last ML-DSA signature.
        store.corrupt_byte(100);
        let rep = store.verify(false, 1).unwrap();
        assert!(!rep.ok);
        assert_eq!(rep.breaks[0].seq_no, 4);
        fs::remove_dir_all(&dir).ok();

        // Modify an event field (result) in an earlier entry: hash mismatch + broken link.
        let dir = tmpdir("tamper2");
        let store = LogStore::new(&dir);
        for i in 0..3 {
            s.append(&store, EventType::VaultPasswordAccess, i);
        }
        let mut data = fs::read(dir.join(LOG_FILE)).unwrap();
        let pos = data.windows(7).position(|w| w == b"SUCCESS").unwrap();
        data[pos] = b'X';
        fs::write(dir.join(LOG_FILE), &data).unwrap();
        let rep = store.verify(false, 1).unwrap();
        assert!(!rep.ok);
        assert!(rep
            .breaks
            .iter()
            .any(|b| b.reason.contains("hash mismatch")));
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn truncation_and_clock_rollback_are_detected() {
        let dir = tmpdir("trunc");
        let store = LogStore::new(&dir);
        let s = TestSigner::new();
        s.append(&store, EventType::VaultPasswordAccess, 50);
        // Same boot, clock earlier than the previous entry.
        s.append(&store, EventType::VaultPasswordAccess, 10);
        let rep = store.verify(false, 1).unwrap();
        assert!(rep.breaks.iter().any(|b| b.reason.contains("monotonic")));
        // Cut the file in the middle of the last record.
        let data = fs::read(dir.join(LOG_FILE)).unwrap();
        fs::write(dir.join(LOG_FILE), &data[..data.len() - 10]).unwrap();
        let rep = store.verify(false, 1).unwrap();
        assert!(rep.breaks.iter().any(|b| b.reason.contains("unreadable")));
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn foreign_keys_and_stale_prepare_are_refused() {
        let dir = tmpdir("keys");
        let store = LogStore::new(&dir);
        let s = TestSigner::new();
        s.append(&store, EventType::VaultPasswordAccess, 1);
        let mut other = s.keys();
        other.mldsa_pk = MlDsaKeypair::from_seed(&[1u8; 32]).unwrap().public_key();
        let ev = LogEvent {
            seq_no: 0,
            wall_time_ms: 0,
            monotonic_ms: 2,
            boot_count: 3,
            event_type: EventType::VaultMediaAccess,
            result: "SUCCESS".into(),
            vault_name: "メディア格納".into(),
            item_id: "N/A".into(),
        };
        assert!(store.prepare(ev.clone(), &other).is_err());
        let p1 = store.prepare(ev.clone(), &s.keys()).unwrap();
        let p2 = store.prepare(ev, &s.keys()).unwrap();
        let sig1 = s.sign(&p1.entry_hash_hex);
        store.commit(p1, &s.keys(), &s.mldsa, &sig1, None).unwrap();
        let sig2 = s.sign(&p2.entry_hash_hex);
        assert!(matches!(
            store.commit(p2, &s.keys(), &s.mldsa, &sig2, None),
            Err(PassError::Busy)
        ));
        // A signature over something else is refused at commit time.
        let ev3 = LogEvent {
            seq_no: 0,
            wall_time_ms: 0,
            monotonic_ms: 3,
            boot_count: 3,
            event_type: EventType::VaultMediaAccess,
            result: "SUCCESS".into(),
            vault_name: "x".into(),
            item_id: "N/A".into(),
        };
        let p3 = store.prepare(ev3, &s.keys()).unwrap();
        assert!(store.commit(p3, &s.keys(), &s.mldsa, &sig1, None).is_err());
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn spki_conversion() {
        let s = TestSigner::new();
        let sec1 = s.keys().ecdsa_pk;
        let mut spki = vec![
            0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06,
            0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
        ];
        spki.extend_from_slice(&sec1);
        assert_eq!(p256_spki_to_sec1(&spki).unwrap(), sec1);
        assert!(p256_spki_to_sec1(&spki[1..]).is_err());
    }

    #[test]
    fn merkle_rfc6962_shapes() {
        let leaves: Vec<[u8; 64]> = (0u8..5).map(|i| [i; 64]).collect();
        let r5 = merkle_root(&leaves);
        let r4 = merkle_root(&leaves[..4]);
        assert_ne!(r5, r4);
        assert_eq!(merkle_root(&leaves), r5);
    }
}
