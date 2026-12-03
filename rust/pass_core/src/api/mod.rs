//! Process-wide PASS state and the operations exposed to Kotlin through JNI.
//!
//! - One vault session at most; [`lock`] wipes it immediately (or, when a long operation
//!   holds the state, raises a flag that the operation honours at its next step).
//! - Secrets arrive as byte arrays (never JVM strings) and are copied into `SecureBuf`s;
//!   the JNI layer overwrites the Java arrays right after.
//! - Results are JSON (UTF-8) or raw bytes; errors are `{"code","message"}`.

use std::collections::HashMap;
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::backup::{self, CapsuleKind, CreateRequest};
use crate::crypto::container::{self, ContainerReader};
use crate::error::{PassError, Result};
use crate::kdf::{self, KdfParams};
use crate::log_chain::{self, EventType, LogEvent, LogKeys, LogStore, Prepared};
use crate::media_job::{self, ImportRequest, ImportWork, JobShared};
use crate::media_sanitize::MediaKind;
use crate::password_judge::{self, BlockList};
use crate::pqc::MlDsaKeypair;
use crate::secure::SecureBuf;
use crate::util::{check_id, hex, new_id, now_ms, unhex};
use crate::vault::header::{self, NewVault, VaultHeader};
use crate::vault::session::{self, MediaRecord, SecretInput, Session};

struct Core {
    vault_dir: Option<PathBuf>,
    session: Option<Session>,
    pending_block: Option<BlockList>,
}

fn core() -> &'static Mutex<Core> {
    static CORE: OnceLock<Mutex<Core>> = OnceLock::new();
    CORE.get_or_init(|| {
        Mutex::new(Core {
            vault_dir: None,
            session: None,
            pending_block: None,
        })
    })
}

type Stream = Arc<Mutex<ContainerReader<File>>>;

fn streams() -> &'static Mutex<HashMap<u64, (u64, Stream)>> {
    static S: OnceLock<Mutex<HashMap<u64, (u64, Stream)>>> = OnceLock::new();
    S.get_or_init(|| Mutex::new(HashMap::new()))
}

struct PendingJob {
    epoch: u64,
    work: Option<ImportWork>,
    thumb: Option<Zeroizing<Vec<u8>>>,
}

type JobTable = Mutex<HashMap<String, (Arc<JobShared>, PendingJob)>>;

fn jobs() -> &'static JobTable {
    static J: OnceLock<JobTable> = OnceLock::new();
    J.get_or_init(|| Mutex::new(HashMap::new()))
}

fn pending_logs() -> &'static Mutex<HashMap<u64, (Prepared, LogKeys)>> {
    static P: OnceLock<Mutex<HashMap<u64, (Prepared, LogKeys)>>> = OnceLock::new();
    P.get_or_init(|| Mutex::new(HashMap::new()))
}

static LOCK_EPOCH: AtomicU64 = AtomicU64::new(0);
static LOCK_REQUESTED: AtomicBool = AtomicBool::new(false);
static NEXT_HANDLE: AtomicU64 = AtomicU64::new(1);

struct CoreGuard(MutexGuard<'static, Core>);

impl std::ops::Deref for CoreGuard {
    type Target = Core;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl std::ops::DerefMut for CoreGuard {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl Drop for CoreGuard {
    fn drop(&mut self) {
        if LOCK_REQUESTED.swap(false, Ordering::SeqCst) {
            self.0.session = None;
            self.0.pending_block = None;
        }
    }
}

fn guard() -> Result<CoreGuard> {
    let mut g = core().lock().unwrap_or_else(|p| p.into_inner());
    if LOCK_REQUESTED.swap(false, Ordering::SeqCst) {
        g.session = None;
        g.pending_block = None;
    }
    Ok(CoreGuard(g))
}

fn clear_aux_state() -> (usize, usize) {
    let mut cancelled = 0;
    {
        let mut j = jobs().lock().unwrap_or_else(|p| p.into_inner());
        for (shared, _) in j.values() {
            shared.cancel.store(true, Ordering::SeqCst);
            cancelled += 1;
        }
        // Immediately drop unstarted pending jobs (releasing meta_root keys and thumbnails).
        j.retain(|_, (_, pending)| pending.work.is_none());
    }
    let closed = {
        let mut s = streams().lock().unwrap_or_else(|p| p.into_inner());
        let n = s.len();
        s.clear();
        n
    };
    {
        let mut p = pending_logs().lock().unwrap_or_else(|p| p.into_inner());
        p.clear();
    }
    (cancelled, closed)
}

/// True once a lock was requested while a long operation was running.
pub fn lock_requested() -> bool {
    LOCK_REQUESTED.load(Ordering::SeqCst)
}

fn vault_dir(g: &Core) -> Result<PathBuf> {
    g.vault_dir
        .clone()
        .ok_or_else(|| PassError::InvalidInput("init() was not called".into()))
}

fn current_vault_dir() -> Result<PathBuf> {
    let g = guard()?;
    vault_dir(&g)
}

fn session(g: &mut Core) -> Result<&mut Session> {
    g.session.as_mut().ok_or(PassError::Locked)
}

/// Immediate lock: cancels jobs, closes media streams, wipes the Root DEK and the index.
pub fn lock() -> Value {
    LOCK_EPOCH.fetch_add(1, Ordering::SeqCst);
    let (wiped_now, cancelled, closed) = match core().try_lock() {
        Ok(mut g) => {
            g.session = None;
            g.pending_block = None;
            let (cancelled, closed) = clear_aux_state();
            (true, cancelled, closed)
        }
        Err(std::sync::TryLockError::Poisoned(p)) => {
            let mut g = p.into_inner();
            g.session = None;
            g.pending_block = None;
            let (cancelled, closed) = clear_aux_state();
            (true, cancelled, closed)
        }
        Err(std::sync::TryLockError::WouldBlock) => {
            LOCK_REQUESTED.store(true, Ordering::SeqCst);
            let (cancelled, closed) = clear_aux_state();
            (false, cancelled, closed)
        }
    };
    json!({"jobsCancelled": cancelled, "streamsClosed": closed, "wipedImmediately": wiped_now})
}

// ---------------------------------------------------------------------------------------
// argument helpers
// ---------------------------------------------------------------------------------------

fn args(json: &str) -> Result<Value> {
    if json.trim().is_empty() {
        return Ok(Value::Object(Default::default()));
    }
    serde_json::from_str(json).map_err(|_| PassError::InvalidInput("bad JSON arguments".into()))
}

fn s<'a>(v: &'a Value, k: &str) -> Result<&'a str> {
    v.get(k)
        .and_then(Value::as_str)
        .ok_or_else(|| PassError::InvalidInput(format!("missing {k}")))
}

fn opt_s<'a>(v: &'a Value, k: &str) -> Option<&'a str> {
    v.get(k).and_then(Value::as_str)
}

fn u(v: &Value, k: &str, default: u64) -> u64 {
    v.get(k).and_then(Value::as_u64).unwrap_or(default)
}

fn u32_sat(v: &Value, k: &str, default: u32) -> u32 {
    u(v, k, default as u64).min(u32::MAX as u64) as u32
}

fn usize_sat(v: &Value, k: &str, default: usize) -> usize {
    u(v, k, default as u64).min(usize::MAX as u64) as usize
}

fn b(v: &Value, k: &str, default: bool) -> bool {
    v.get(k).and_then(Value::as_bool).unwrap_or(default)
}

fn bin<'a>(bins: &'a [&'a [u8]], idx: usize, what: &str) -> Result<&'a [u8]> {
    bins.get(idx)
        .copied()
        .ok_or_else(|| PassError::InvalidInput(format!("missing {what}")))
}

fn arr32(bytes: &[u8], what: &str) -> Result<[u8; 32]> {
    bytes
        .try_into()
        .map_err(|_| PassError::InvalidInput(format!("{what} must be 32 bytes")))
}

fn kdf_of(v: &Value, k: &str, default: KdfParams) -> Result<KdfParams> {
    match v.get(k) {
        Some(x) if !x.is_null() => {
            let p: KdfParams = serde_json::from_value(x.clone())
                .map_err(|_| PassError::InvalidInput(format!("bad {k}")))?;
            p.validate()?;
            Ok(p)
        }
        _ => Ok(default),
    }
}

fn to_json<T: Serialize>(v: &T) -> Result<Vec<u8>> {
    serde_json::to_vec(v).map_err(|_| PassError::Crypto("json"))
}

fn ok() -> Result<Vec<u8>> {
    Ok(b"{\"ok\":true}".to_vec())
}

fn default_true() -> bool {
    true
}

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
struct BlockWordsArgs {
    #[serde(default)]
    words: Vec<String>,
    #[serde(default = "default_true")]
    append: bool,
}

#[derive(Serialize, Zeroize, ZeroizeOnDrop)]
#[serde(rename_all = "camelCase")]
struct RecoveryResponse {
    signed_header_hex: String,
    recovery_code: String,
}

// ---------------------------------------------------------------------------------------
// dispatcher
// ---------------------------------------------------------------------------------------

/// Runs `method` with JSON `json` and binary arguments `bins`; returns JSON or raw bytes.
pub fn call(method: &str, json: &str, bins: &[&[u8]]) -> Result<Vec<u8>> {
    // Parse block words into a zeroizing struct directly so plaintext words never sit in a Value tree.
    if method == "setBlockWords" {
        const MAX_BLOCK_WORDS_BATCH: usize = 512;
        let parsed: BlockWordsArgs = if json.trim().is_empty() {
            BlockWordsArgs {
                words: Vec::new(),
                append: true,
            }
        } else {
            serde_json::from_str(json)
                .map_err(|_| PassError::InvalidInput("bad JSON arguments".into()))?
        };
        if parsed.words.len() > MAX_BLOCK_WORDS_BATCH {
            return Err(PassError::InvalidInput("too many block words".into()));
        }
        let mut g = guard()?;
        let mut list = match g.session.as_ref().and_then(|s| s.block_list()) {
            Some(l) if parsed.append => l,
            _ => match &g.pending_block {
                Some(l) if parsed.append => l.clone(),
                _ => BlockList::new(crate::secure::random_array()?),
            },
        };
        let mut added = 0;
        for w in &parsed.words {
            if list.add_word(w).is_ok() {
                added += 1;
            }
        }
        let total = list.hashes.len();
        match g.session.as_mut() {
            Some(sess) => sess.set_block_list(&list)?,
            None => g.pending_block = Some(list),
        }
        return to_json(&json!({"added": added, "hashes": total}));
    }

    let a = args(json)?;
    match method {
        "init" => {
            let dir = PathBuf::from(s(&a, "vaultDir")?);
            fs::create_dir_all(&dir)?;
            {
                let mut g = guard()?;
                let switching = g.vault_dir.as_ref().is_some_and(|prev| prev != &dir);
                if switching {
                    LOCK_EPOCH.fetch_add(1, Ordering::SeqCst);
                    g.session = None;
                    g.pending_block = None;
                    let _ = clear_aux_state();
                }
                g.vault_dir = Some(dir);
            }
            to_json(
                &json!({"version": crate::VERSION, "directSyscalls": crate::anti_tamper::DIRECT_SYSCALLS}),
            )
        }
        "status" => {
            let g = guard()?;
            let running = jobs().lock().map(|j| j.len()).unwrap_or(0);
            to_json(&json!({
                "unlocked": g.session.is_some(),
                "viaRecovery": g.session.as_ref().map(|s| s.unlocked_via_recovery).unwrap_or(false),
                "jobs": running,
                "streams": streams().lock().map(|s| s.len()).unwrap_or(0),
            }))
        }
        "lock" => to_json(&lock()),

        // --- KDF / judge -------------------------------------------------------------
        "calibrate" => {
            let cal = kdf::calibrate(
                u(&a, "minMs", 2000),
                u(&a, "maxMs", 3500),
                u32_sat(&a, "maxMKib", 256 * 1024),
                u32_sat(&a, "lanes", 4),
            )?;
            to_json(&cal)
        }
        "benchmark" => {
            let mibs = crate::crypto::benchmark_throughput(usize_sat(&a, "mib", 16))?;
            to_json(&json!({"mibPerSec": mibs}))
        }
        "evaluatePassword" => {
            let pw = bin(bins, 0, "password")?;
            let g = guard()?;
            let list = g
                .session
                .as_ref()
                .and_then(|s| s.block_list())
                .or_else(|| g.pending_block.clone());
            drop(g);
            to_json(&password_judge::evaluate(pw, list.as_ref()))
        }
        "generatePassword" => {
            let g = guard()?;
            let list = g
                .session
                .as_ref()
                .and_then(|s| s.block_list())
                .or_else(|| g.pending_block.clone());
            drop(g);
            let mut pw =
                password_judge::generate_green(usize_sat(&a, "length", 20), list.as_ref())?;
            Ok(std::mem::take(&mut *pw).into_bytes())
        }

        // --- vault lifecycle ---------------------------------------------------------
        "vaultCreate" => vault_create(&a, bins),
        "vaultUnlock" => vault_unlock(&a, bins, false),
        "vaultUnlockRecovery" => vault_unlock(&a, bins, true),
        "vaultChangePassword" => vault_change_password(&a, bins),
        "vaultRotateRecovery" => vault_rotate_recovery(&a, bins),
        "vaultRebaselineGenesis" => {
            let mut g = guard()?;
            let sess = session(&mut g)?;
            let signer = MlDsaKeypair::from_seed(bin(bins, 0, "ml-dsa seed")?)?;
            let next_genesis = arr32(bin(bins, 1, "genesis")?, "genesis")?;
            if crate::secure::ct_eq(&next_genesis, &[0u8; 32]) {
                return Err(PassError::InvalidInput(
                    "attestation genesis cannot be all zeros".into(),
                ));
            }
            let mut next_hdr = sess.header.clone();
            next_hdr.attestation_genesis_hash = next_genesis;
            let signed = next_hdr.sign(&signer)?;
            sess.header = next_hdr;
            to_json(&json!({"signedHeaderHex": hex(&signed)}))
        }
        "headerInfo" => {
            let header = VaultHeader::parse_signed(bin(bins, 0, "header")?, None)?;
            to_json(&header.info())
        }

        // --- password entries --------------------------------------------------------
        "secretsList" => {
            let mut g = guard()?;
            to_json(&session(&mut g)?.list_secrets())
        }
        "secretReveal" => {
            let mut g = guard()?;
            let mut v = session(&mut g)?.reveal_secret(s(&a, "id")?)?;
            Ok(std::mem::take(&mut *v).into_bytes())
        }
        "secretUpsert" => {
            let input: SecretInput = serde_json::from_slice(bin(bins, 0, "record")?)
                .map_err(|_| PassError::InvalidInput("record".into()))?;
            let mut g = guard()?;
            let id = session(&mut g)?.upsert_secret(&input)?;
            to_json(&json!({"id": id}))
        }
        "secretDelete" => {
            let mut g = guard()?;
            session(&mut g)?.delete_secret(s(&a, "id")?)?;
            ok()
        }
        "secretsImport" => {
            let inputs: Vec<SecretInput> = serde_json::from_slice(bin(bins, 0, "records")?)
                .map_err(|_| PassError::InvalidInput("records".into()))?;
            let mut g = guard()?;
            let (imported, skipped) = session(&mut g)?.import_secrets(&inputs)?;
            to_json(&json!({"imported": imported, "skipped": skipped}))
        }

        // --- media -------------------------------------------------------------------
        "mediaList" => {
            let mut g = guard()?;
            to_json(&session(&mut g)?.index.media)
        }
        "mediaRead" => {
            let mut g = guard()?;
            let mut buf = session(&mut g)?.read_media(s(&a, "id")?)?;
            Ok(std::mem::take(&mut *buf))
        }
        "mediaThumb" => {
            let mut g = guard()?;
            let mut buf = session(&mut g)?.read_thumb(s(&a, "id")?)?;
            Ok(std::mem::take(&mut *buf))
        }
        "mediaAddText" => {
            let mut g = guard()?;
            let id = session(&mut g)?.add_inline_item(
                s(&a, "name")?,
                MediaKind::Text,
                bin(bins, 0, "text")?,
            )?;
            to_json(&json!({"id": id}))
        }
        "mediaSaveText" => {
            let mut g = guard()?;
            session(&mut g)?.save_text(s(&a, "id")?, bin(bins, 0, "text")?)?;
            ok()
        }
        "mediaRename" => {
            let mut g = guard()?;
            session(&mut g)?.rename_media(s(&a, "id")?, s(&a, "name")?)?;
            ok()
        }
        "mediaDelete" => {
            let mut g = guard()?;
            session(&mut g)?.delete_media(s(&a, "id")?)?;
            ok()
        }
        "mediaExport" => {
            let mut g = guard()?;
            let path = session(&mut g)?.export_media(s(&a, "id")?, Path::new(s(&a, "destDir")?))?;
            to_json(&json!({"path": path.to_string_lossy()}))
        }
        "streamOpen" => {
            const MAX_STREAMS: usize = 32;
            let epoch = LOCK_EPOCH.load(Ordering::SeqCst);
            let mut g = guard()?;
            let sess = session(&mut g)?;
            let id = s(&a, "id")?;
            let rec = sess.media(id)?.clone();
            let reader = sess.open_blob(id)?;
            let size = reader.plaintext_len();
            let mut st_map = streams().lock().map_err(|_| PassError::Busy)?;
            if LOCK_EPOCH.load(Ordering::SeqCst) != epoch || LOCK_REQUESTED.load(Ordering::SeqCst) {
                return Err(PassError::Locked);
            }
            if st_map.len() >= MAX_STREAMS {
                return Err(PassError::Busy);
            }
            let h = NEXT_HANDLE.fetch_add(1, Ordering::SeqCst);
            st_map.insert(h, (epoch, Arc::new(Mutex::new(reader))));
            to_json(&json!({"handle": h, "size": size, "mime": rec.mime}))
        }
        "streamClose" => {
            if let Ok(mut st) = streams().lock() {
                st.remove(&u(&a, "handle", 0));
            }
            ok()
        }

        // --- import jobs -------------------------------------------------------------
        "importPrepare" => import_prepare(&a, bins),
        "importRun" | "encryptMediaStream" => import_run(s(&a, "jobId")?),
        "jobPoll" => job_poll(s(&a, "jobId")?, u(&a, "knownSeq", 0)),
        "jobCancel" => {
            if let Ok(j) = jobs().lock() {
                if let Some((shared, _)) = j.get(s(&a, "jobId")?) {
                    shared.cancel.store(true, Ordering::SeqCst);
                }
            }
            ok()
        }
        "resumeInspect" => resume_inspect(bins),
        "resumePrepare" => resume_prepare(&a, bins),
        "resumeDiscard" | "discardResumeCheckpoint" => {
            let mut g = guard()?;
            let sess = session(&mut g)?;
            let freed = media_job::discard_partial(&sess.blobs_dir(), s(&a, "itemId")?)?;
            to_json(&json!({"freedBytes": freed}))
        }
        "estimateImport" => {
            const MAX_ESTIMATE_PATHS: usize = 4096;
            let paths: Vec<String> =
                serde_json::from_value(a.get("paths").cloned().unwrap_or(Value::Null))
                    .unwrap_or_default();
            if paths.len() > MAX_ESTIMATE_PATHS {
                return Err(PassError::InvalidInput("too many estimate paths".into()));
            }
            let mut total = 0u64;
            for p in &paths {
                total = total.saturating_add(fs::metadata(p).map(|m| m.len()).unwrap_or(0));
            }
            let mibs = throughput_estimate();
            let eta_f = (total as f64 / (1024.0 * 1024.0)) / mibs * 1000.0;
            let eta_ms = if eta_f.is_finite() && eta_f >= 0.0 {
                eta_f.min(u64::MAX as f64) as u64
            } else {
                0
            };
            to_json(&json!({"totalBytes": total, "mibPerSec": mibs, "etaMs": eta_ms}))
        }

        // --- engraved log ------------------------------------------------------------
        "logPrepare" => log_prepare(&a, bins),
        "logCommit" => log_commit(&a, bins),
        "logHead" => {
            let dir = current_vault_dir()?;
            to_json(&LogStore::new(&dir).head()?)
        }
        "logVerify" => {
            let dir = current_vault_dir()?;
            let store = LogStore::new(&dir);
            if !store.exists() {
                if store.has_any_files() {
                    return to_json(&log_chain::VerifyReport {
                        ok: false,
                        entries: 0,
                        checkpoints: 0,
                        signatures_checked: 0,
                        full: true,
                        breaks: vec![log_chain::Break {
                            seq_no: 0,
                            reason: "log_chain.db missing while checkpoint file exists".into(),
                        }],
                        head: log_chain::Head {
                            seq_no: 0,
                            last_hash_hex: hex(&[0u8; 64]),
                            checkpoints: 0,
                        },
                    });
                }
                return to_json(
                    &json!({"ok": true, "entries": 0, "checkpoints": 0, "signaturesChecked": 0, "full": true, "breaks": [], "head": store.head()?}),
                );
            }
            to_json(&store.verify(b(&a, "full", false), usize_sat(&a, "threads", 4))?)
        }
        "logList" => {
            let dir = match opt_s(&a, "archiveId") {
                Some(id) => {
                    let g = guard()?;
                    backup::archive_dir(&vault_dir(&g)?, id)?
                }
                None => current_vault_dir()?,
            };
            let filter: Vec<EventType> = a
                .get("types")
                .and_then(Value::as_array)
                .map(|v| {
                    v.iter()
                        .filter_map(|x| x.as_str())
                        .filter_map(|t| EventType::parse(t).ok())
                        .collect()
                })
                .unwrap_or_default();
            let (entries, total) = LogStore::new(&dir).list(
                usize_sat(&a, "offset", 0),
                usize_sat(&a, "limit", 100),
                &filter,
                opt_s(&a, "query").unwrap_or(""),
            )?;
            to_json(&json!({"entries": entries, "total": total}))
        }
        "logQuarantine" => {
            let dir = current_vault_dir()?;
            let name = LogStore::new(&dir).quarantine(&format!("{}", now_ms()))?;
            to_json(&json!({"archivedAs": name}))
        }
        "archiveList" => {
            let mut g = guard()?;
            to_json(&session(&mut g)?.index.archives)
        }
        "archiveVerify" => {
            let g = guard()?;
            let dir = backup::archive_dir(&vault_dir(&g)?, s(&a, "id")?)?;
            drop(g);
            to_json(&LogStore::new(&dir).verify(true, usize_sat(&a, "threads", 4))?)
        }

        // --- backup ------------------------------------------------------------------
        "backupCreate" => backup_create(&a, bins),
        "backupVerify" => {
            let m = backup::verify(
                Path::new(s(&a, "path")?),
                bin(bins, 0, "master password")?,
                bin(bins, 1, "passphrase")?,
            )?;
            to_json(&m)
        }
        "backupRestore" => {
            let mut g = guard()?;
            let sess = session(&mut g)?;
            let rep = backup::restore(
                sess,
                Path::new(s(&a, "path")?),
                bin(bins, 0, "master password")?,
                bin(bins, 1, "passphrase")?,
                opt_s(&a, "label").unwrap_or("復元"),
            )?;
            to_json(&rep)
        }

        // --- settings ----------------------------------------------------------------
        "settingsGet" => {
            let mut g = guard()?;
            to_json(&session(&mut g)?.index.settings)
        }
        "settingsSet" => {
            let mut g = guard()?;
            let sess = session(&mut g)?;
            let mut cur = serde_json::to_value(&sess.index.settings)
                .map_err(|_| PassError::Crypto("json"))?;
            if let (Some(obj), Some(patch)) = (cur.as_object_mut(), a.as_object()) {
                for (k, v) in patch {
                    obj.insert(k.clone(), v.clone());
                }
            }
            let next_settings: session::VaultSettings = serde_json::from_value(cur)
                .map_err(|_| PassError::InvalidInput("settings".into()))?;
            if !matches!(next_settings.resume_ttl.as_str(), "24h" | "7d" | "manual") {
                return Err(PassError::InvalidInput("invalid resumeTtl".into()));
            }
            let prev_settings = std::mem::replace(&mut sess.index.settings, next_settings);
            if let Err(e) = sess.save_index() {
                sess.index.settings = prev_settings;
                return Err(e);
            }
            to_json(&sess.index.settings)
        }

        // --- anti-tamper -------------------------------------------------------------
        "antiTamper" => {
            let apk = opt_s(&a, "apkPath")
                .map(str::trim)
                .filter(|p| !p.is_empty())
                .map(PathBuf::from);
            to_json(&crate::anti_tamper::run(
                apk.as_deref(),
                b(&a, "harden", false),
            ))
        }
        "logKeysFromSeed" => {
            let kp = MlDsaKeypair::from_seed(bin(bins, 0, "seed")?)?;
            to_json(&json!({"mldsaPublicKeyHex": hex(&kp.public_key())}))
        }
        other => Err(PassError::InvalidInput(format!("unknown method {other}"))),
    }
}

fn throughput_estimate() -> f64 {
    static CACHED: OnceLock<f64> = OnceLock::new();
    *CACHED.get_or_init(|| {
        crate::crypto::benchmark_throughput(8)
            .unwrap_or(100.0)
            .max(1.0)
    })
}

// ---------------------------------------------------------------------------------------
// vault lifecycle
// ---------------------------------------------------------------------------------------

/// bins: password, pepper(32), hw_salt(32), ml-dsa seed(32), genesis(32)
fn vault_create(a: &Value, bins: &[&[u8]]) -> Result<Vec<u8>> {
    let password = bin(bins, 0, "password")?;
    let judge = password_judge::evaluate(password, guard()?.pending_block.as_ref());
    if !judge.can_register {
        return Err(PassError::InvalidInput(
            "マスターパスワードが登録条件（青・緑）を満たしていません".into(),
        ));
    }
    let pepper = bin(bins, 1, "pepper")?;
    let hw_salt = arr32(bin(bins, 2, "hw salt")?, "hw salt")?;
    let signer = MlDsaKeypair::from_seed(bin(bins, 3, "ml-dsa seed")?)?;
    let genesis = arr32(bin(bins, 4, "genesis")?, "genesis")?;
    let allow_weak = cfg!(test) && b(a, "allowWeakKdfForTests", false);
    let kdf = kdf_of(a, "kdf", KdfParams::RECOMMENDED)?;
    if (kdf.m_kib < KdfParams::MIN_M_KIB || kdf.t_cost < KdfParams::MIN_T) && !allow_weak {
        return Err(PassError::InvalidInput(
            "Argon2id parameters below the security floor (64 MiB, t>=2)".into(),
        ));
    }
    let recovery_kdf = kdf_of(
        a,
        "recoveryKdf",
        KdfParams {
            m_kib: 64 * 1024,
            t_cost: 3,
            p_lanes: 4,
        },
    )?;
    if (recovery_kdf.m_kib < KdfParams::MIN_M_KIB || recovery_kdf.t_cost < KdfParams::MIN_T)
        && !allow_weak
    {
        return Err(PassError::InvalidInput(
            "Recovery Argon2id parameters below the security floor (64 MiB, t>=2)".into(),
        ));
    }
    let overwrite = b(a, "overwrite", false);
    let dir = current_vault_dir()?;
    if (dir.join(session::HEADER_FILE).exists() || dir.join(session::INDEX_FILE).exists())
        && !overwrite
    {
        return Err(PassError::InvalidInput("vault already exists".into()));
    }
    let epoch = LOCK_EPOCH.load(Ordering::SeqCst);
    let (hdr, dek, mut code) = header::create_header(&NewVault {
        password,
        pepper,
        hw_salt,
        kdf,
        recovery_kdf,
        attestation_genesis_hash: genesis,
        strongbox: b(a, "strongBox", false),
        header_signer: &signer,
        now_ms: now_ms(),
    })?;
    let signed = hdr.sign(&signer)?;
    let mut g = guard()?;
    if LOCK_EPOCH.load(Ordering::SeqCst) != epoch
        || LOCK_REQUESTED.load(Ordering::SeqCst)
        || g.vault_dir.as_deref() != Some(dir.as_path())
    {
        return Err(PassError::Cancelled);
    }
    if (dir.join(session::HEADER_FILE).exists() || dir.join(session::INDEX_FILE).exists())
        && !overwrite
    {
        return Err(PassError::InvalidInput("vault already exists".into()));
    }
    let block = g.pending_block.take();
    let sess = Session::create(&dir, hdr, dek, block.as_ref())?;
    g.session = Some(sess);
    let out = RecoveryResponse {
        signed_header_hex: hex(&signed),
        recovery_code: std::mem::take(&mut *code),
    };
    to_json(&out)
}

/// bins: signed header, password | recovery code, pepper, ml-dsa seed, current genesis(32)
fn vault_unlock(a: &Value, bins: &[&[u8]], recovery: bool) -> Result<Vec<u8>> {
    let signed = bin(bins, 0, "header")?;
    let secret = bin(bins, 1, "secret")?;
    let pepper = bin(bins, 2, "pepper")?;
    let signer = MlDsaKeypair::from_seed(bin(bins, 3, "ml-dsa seed")?)?;
    let current_genesis = bins.get(4).map(|g| arr32(g, "genesis")).transpose()?;
    let header = VaultHeader::parse_signed(signed, Some(&signer.public_key()))?;
    if !recovery && header.attestation_genesis_hash != [0u8; 32] {
        match current_genesis {
            Some(g) if g == [0u8; 32] => return Err(PassError::AttestationUnavailable),
            Some(g) if g != header.attestation_genesis_hash => {
                return Err(PassError::AttestationMismatch)
            }
            None => return Err(PassError::AttestationUnavailable),
            _ => {}
        }
    }
    let epoch = LOCK_EPOCH.load(Ordering::SeqCst);
    let dek = if recovery {
        let code = std::str::from_utf8(secret).map_err(|_| PassError::WrongRecoveryCode)?;
        header::open_recovery_slot(code, pepper, &header.recovery, &header.vault_id)?
    } else {
        header::unlock_with_password(&header, secret, pepper)?
    };
    let dir = current_vault_dir()?;
    let mut sess = Session::open(&dir, header, dek, recovery)?;
    let adopted = adopt_pending_records(&mut sess)?;
    let info = sess.header.info();
    let mut g = guard()?;
    if LOCK_EPOCH.load(Ordering::SeqCst) != epoch
        || LOCK_REQUESTED.load(Ordering::SeqCst)
        || g.vault_dir.as_deref() != Some(dir.as_path())
    {
        // The app left PASS while the key was being derived or before acquiring core():
        // do not keep the session.
        return Err(PassError::Cancelled);
    }
    g.session = Some(sess);
    g.pending_block = None;
    let _ = a;
    to_json(&json!({"ok": true, "viaRecovery": recovery, "header": info, "adoptedItems": adopted}))
}

/// bins: new password, pepper, ml-dsa seed
/// Re-authentication for settings changes that could lock the owner out (new master
/// password, new recovery code): the current master password is required, except right
/// after a recovery-code sign-in (the owner has just proven possession of the code and
/// must set a new password). Checked against the primary slot with the hardware pepper.
fn require_current_password(sess: &Session, current: Option<&[u8]>, pepper: &[u8]) -> Result<()> {
    if sess.unlocked_via_recovery {
        return Ok(());
    }
    match current {
        Some(pw) if !pw.is_empty() => {
            header::unlock_with_password(&sess.header, pw, pepper).map(drop)
        }
        _ => Err(PassError::InvalidInput("current_password_required".into())),
    }
}

/// bins: new password, pepper, ml-dsa seed, [current password]
fn vault_change_password(a: &Value, bins: &[&[u8]]) -> Result<Vec<u8>> {
    let new_pw = bin(bins, 0, "password")?;
    let pepper = bin(bins, 1, "pepper")?;
    let signer = MlDsaKeypair::from_seed(bin(bins, 2, "ml-dsa seed")?)?;
    let mut g = guard()?;
    let block = g.session.as_ref().and_then(|s| s.block_list());
    if !password_judge::evaluate(new_pw, block.as_ref()).can_register {
        return Err(PassError::InvalidInput(
            "新しいパスワードが登録条件（青・緑）を満たしていません".into(),
        ));
    }
    let sess = session(&mut g)?;
    require_current_password(sess, bins.get(3).copied(), pepper)?;
    let kdf = kdf_of(a, "kdf", sess.header.kdf)?;
    let allow_weak = cfg!(test) && b(a, "allowWeakKdfForTests", false);
    let min_m = KdfParams::MIN_M_KIB.min(sess.header.kdf.m_kib);
    let min_t = KdfParams::MIN_T.min(sess.header.kdf.t_cost);
    if (kdf.m_kib < min_m || kdf.t_cost < min_t) && !allow_weak {
        return Err(PassError::InvalidInput(
            "Argon2id parameters below the security floor (64 MiB, t>=2)".into(),
        ));
    }
    let dek = sess.root_dek().duplicate();
    let mut hdr = sess.header.clone();
    header::rewrap_password(&mut hdr, &dek, new_pw, pepper, kdf)?;
    let signed = hdr.sign(&signer)?;
    sess.header = hdr;
    sess.unlocked_via_recovery = false;
    to_json(&json!({"signedHeaderHex": hex(&signed)}))
}

/// bins: pepper, ml-dsa seed, [attestation genesis (empty = keep)], [current password]
fn vault_rotate_recovery(a: &Value, bins: &[&[u8]]) -> Result<Vec<u8>> {
    let pepper = bin(bins, 0, "pepper")?;
    let signer = MlDsaKeypair::from_seed(bin(bins, 1, "ml-dsa seed")?)?;
    let mut g = guard()?;
    let sess = session(&mut g)?;
    require_current_password(sess, bins.get(3).copied(), pepper)?;
    let kdf = kdf_of(a, "recoveryKdf", sess.header.recovery.kdf)?;
    let allow_weak = cfg!(test) && b(a, "allowWeakKdfForTests", false);
    let min_m = KdfParams::MIN_M_KIB.min(sess.header.recovery.kdf.m_kib);
    let min_t = KdfParams::MIN_T.min(sess.header.recovery.kdf.t_cost);
    if (kdf.m_kib < min_m || kdf.t_cost < min_t) && !allow_weak {
        return Err(PassError::InvalidInput(
            "Recovery Argon2id parameters below the security floor (64 MiB, t>=2)".into(),
        ));
    }
    let next_genesis = if let Some(g2) = bins.get(2).filter(|g2| !g2.is_empty()) {
        let parsed = arr32(g2, "genesis")?;
        if sess.header.attestation_genesis_hash != [0u8; 32]
            && crate::secure::ct_eq(&parsed, &[0u8; 32])
        {
            return Err(PassError::InvalidInput(
                "cannot clear active attestation genesis".into(),
            ));
        }
        Some(parsed)
    } else {
        None
    };
    let mut code = header::new_recovery_code()?;
    let dek = sess.root_dek().duplicate();
    let mut hdr = sess.header.clone();
    hdr.recovery = header::build_recovery_slot(&code, pepper, kdf, &dek, &hdr.vault_id)?;
    if let Some(g2) = next_genesis {
        hdr.attestation_genesis_hash = g2;
    }
    let signed = hdr.sign(&signer)?;
    sess.header = hdr;
    let out = RecoveryResponse {
        signed_header_hex: hex(&signed),
        recovery_code: std::mem::take(&mut *code),
    };
    to_json(&out)
}

// ---------------------------------------------------------------------------------------
// imports
// ---------------------------------------------------------------------------------------

const PENDING_SUFFIX: &str = ".pending";

/// Records of imports that finished while the vault got locked (sealed with the resume
/// key root): added to the index at the next unlock.
fn adopt_pending_records(sess: &mut Session) -> Result<usize> {
    const MAX_PENDING_RECORD_BYTES: u64 = 1024 * 1024;
    let dir = sess.blobs_dir();
    let Ok(rd) = fs::read_dir(&dir) else {
        return Ok(0);
    };
    let root = media_job::meta_root(sess.root_dek());
    let mut adopted = 0;
    let mut to_remove: Vec<PathBuf> = Vec::new();
    let prev_media_len = sess.index.media.len();
    for entry in rd.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let Some(id) = name.strip_suffix(PENDING_SUFFIX) else {
            continue;
        };
        let Ok(raw_id) = check_id(id) else {
            continue;
        };
        let entry_path = entry.path();
        let Ok(bytes) =
            session::read_bounded_file(&entry_path, MAX_PENDING_RECORD_BYTES, "pending record")
        else {
            continue;
        };
        let rec: Option<MediaRecord> = container::open_bytes(root.as_slice(), &bytes, Some(raw_id))
            .ok()
            .and_then(|plain| serde_json::from_slice(&plain).ok());
        if let Some(rec) = rec {
            if rec.id == id
                && sess.blob_path(id)?.exists()
                && !sess.index.media.iter().any(|m| m.id == rec.id)
            {
                sess.index.media.push(rec);
                adopted += 1;
            }
        }
        to_remove.push(entry_path);
    }
    if adopted > 0 {
        if let Err(e) = sess.save_index() {
            sess.index.media.truncate(prev_media_len);
            return Err(e);
        }
    }
    for path in to_remove {
        let _ = fs::remove_file(path);
    }
    Ok(adopted)
}

const MAX_ACTIVE_JOBS: usize = 32;
const MAX_PENDING_LOGS: usize = 64;

/// bins: [thumbnail jpeg (optional)]
fn import_prepare(a: &Value, bins: &[&[u8]]) -> Result<Vec<u8>> {
    let path = PathBuf::from(s(a, "path")?);
    let name = opt_s(a, "name").map(str::to_string).unwrap_or_else(|| {
        path.file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default()
    });
    if jobs().lock().map_err(|_| PassError::Busy)?.len() >= MAX_ACTIVE_JOBS {
        return Err(PassError::Busy);
    }
    let epoch = LOCK_EPOCH.load(Ordering::SeqCst);
    let mut g = guard()?;
    let sess = session(&mut g)?;
    let kind = media_job::probe_kind(&path, &name)?;
    let settings = sess.index.settings.clone();
    let strip_default = match kind {
        MediaKind::Jpeg => settings.strip_jpeg,
        MediaKind::Png => settings.strip_png,
        MediaKind::Mp4 | MediaKind::Mov => settings.strip_video,
        MediaKind::Text => false,
    };
    let item_id = new_id()?;
    let req = ImportRequest {
        source_path: &path,
        display_name: &name,
        strip: b(a, "strip", strip_default),
        keep_orientation: b(a, "keepOrientation", settings.keep_orientation),
        width: u32_sat(a, "width", 0),
        height: u32_sat(a, "height", 0),
        duration_ms: u(a, "durationMs", 0),
    };
    let work = media_job::prepare_new(&sess.blobs_dir(), sess.root_dek(), &req, &item_id)?;
    let total = work.meta.source_size;
    let job_id = new_id()?;
    let shared = Arc::new(JobShared::new(job_id.clone(), item_id.clone(), total));
    let thumb = bins
        .first()
        .filter(|t| !t.is_empty())
        .map(|t| Zeroizing::new(t.to_vec()));
    let mut j = jobs().lock().map_err(|_| PassError::Busy)?;
    if LOCK_EPOCH.load(Ordering::SeqCst) != epoch || LOCK_REQUESTED.load(Ordering::SeqCst) {
        let _ = fs::remove_file(&work.resume_path);
        return Err(PassError::Cancelled);
    }
    if j.len() >= MAX_ACTIVE_JOBS {
        let _ = fs::remove_file(&work.resume_path);
        return Err(PassError::Busy);
    }
    j.insert(
        job_id.clone(),
        (
            shared,
            PendingJob {
                epoch,
                work: Some(work),
                thumb,
            },
        ),
    );
    to_json(
        &json!({"jobId": job_id, "itemId": item_id, "kind": format!("{kind:?}").to_lowercase(), "totalBytes": total}),
    )
}

struct JobCleanupGuard<'a>(&'a str);

impl Drop for JobCleanupGuard<'_> {
    fn drop(&mut self) {
        if let Ok(mut j) = jobs().lock() {
            j.remove(self.0);
        }
    }
}

fn import_run(job_id: &str) -> Result<Vec<u8>> {
    let (shared, work, thumb) = {
        let mut j = jobs().lock().map_err(|_| PassError::Busy)?;
        let stale = {
            let (_, pending) = j
                .get(job_id)
                .ok_or_else(|| PassError::NotFound("job".into()))?;
            pending.epoch != LOCK_EPOCH.load(Ordering::SeqCst)
                || LOCK_REQUESTED.load(Ordering::SeqCst)
        };
        if stale {
            j.remove(job_id);
            return Err(PassError::Cancelled);
        }
        let (shared, pending) = j
            .get_mut(job_id)
            .ok_or_else(|| PassError::NotFound("job".into()))?;
        let work = pending.work.take().ok_or(PassError::Busy)?;
        (shared.clone(), work, pending.thumb.take())
    };
    let cleanup = JobCleanupGuard(job_id);
    let meta_root = work.meta_root.duplicate();
    let width = work.meta.width;
    let height = work.meta.height;
    let duration = work.meta.duration_ms;
    let name = work.meta.display_name.clone();
    let kind = MediaKind::parse(&work.meta.kind);
    let blobs_dir = work
        .final_path
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_default();
    let result = media_job::run(work, &shared);
    drop(cleanup);
    let outcome = result?;
    if outcome.status == "done" {
        let kind = kind.ok_or_else(|| PassError::Format("kind".into()))?;
        let mut rec = MediaRecord::basic(
            outcome.item_id.clone(),
            name,
            kind,
            outcome.plaintext_len,
            outcome.content_hash.clone(),
            now_ms(),
        );
        rec.width = width;
        rec.height = height;
        rec.duration_ms = duration;
        rec.stripped = outcome.report.stripped;
        rec.removed = outcome
            .report
            .removed
            .iter()
            .map(|r| r.kind.clone())
            .collect();
        rec.orientation = outcome.report.orientation_kept.unwrap_or(0);
        // Seal the record first so it survives a lock that happens right now.
        let raw_id = check_id(&outcome.item_id)?;
        let rec_json =
            Zeroizing::new(serde_json::to_vec(&rec).map_err(|_| PassError::Crypto("json"))?);
        let pending_path = blobs_dir.join(format!("{}{PENDING_SUFFIX}", outcome.item_id));
        crate::util::atomic_write(
            &pending_path,
            &container::seal_bytes(meta_root.as_slice(), raw_id, &rec_json)?,
        )?;
        let mut g = guard()?;
        if let Some(sess) = g.session.as_mut() {
            if sess.blobs_dir() == blobs_dir {
                if let Some(t) = &thumb {
                    if sess.write_thumb(&outcome.item_id, t).is_ok() {
                        rec.has_thumb = true;
                    }
                }
                sess.index.media.push(rec);
                if let Err(e) = sess.save_index() {
                    sess.index.media.pop();
                    return Err(e);
                }
                let _ = fs::remove_file(&pending_path);
            }
        }
    }
    to_json(&outcome)
}

fn job_poll(job_id: &str, known_seq: u64) -> Result<Vec<u8>> {
    let j = jobs().lock().map_err(|_| PassError::Busy)?;
    let Some((shared, _)) = j.get(job_id) else {
        return to_json(&json!({"jobId": job_id, "finished": true}));
    };
    let progress = shared.progress();
    let checkpoint = if progress.checkpoint_seq > known_seq {
        shared
            .checkpoint
            .lock()
            .ok()
            .and_then(|c| c.clone())
            .map(|b| hex(&b))
    } else {
        None
    };
    to_json(&json!({"finished": false, "progress": progress, "checkpointHex": checkpoint}))
}

/// bins: sealed checkpoint (already verified with the hardware HMAC by Kotlin)
fn resume_inspect(bins: &[&[u8]]) -> Result<Vec<u8>> {
    let mut g = guard()?;
    let sess = session(&mut g)?;
    let root = media_job::meta_root(sess.root_dek());
    let meta = media_job::open_meta(&root, bin(bins, 0, "checkpoint")?)?;
    let info = media_job::resume_info(
        &sess.blobs_dir(),
        &meta,
        sess.index.settings.resume_ttl_ms(),
        now_ms(),
    );
    to_json(&info)
}

fn resume_prepare(a: &Value, bins: &[&[u8]]) -> Result<Vec<u8>> {
    if jobs().lock().map_err(|_| PassError::Busy)?.len() >= MAX_ACTIVE_JOBS {
        return Err(PassError::Busy);
    }
    let epoch = LOCK_EPOCH.load(Ordering::SeqCst);
    let mut g = guard()?;
    let sess = session(&mut g)?;
    let root = media_job::meta_root(sess.root_dek());
    let meta = media_job::open_meta(&root, bin(bins, 0, "checkpoint")?)?;
    let item_id = meta.item_id.clone();
    if sess.index.media.iter().any(|m| m.id == item_id) {
        return Err(PassError::InvalidInput("item already imported".into()));
    }
    {
        let j = jobs().lock().map_err(|_| PassError::Busy)?;
        if j.values().any(|(sh, _)| sh.item_id == item_id) {
            return Err(PassError::Busy);
        }
    }
    let blobs = sess.blobs_dir();
    let work = match media_job::prepare_resume(&blobs, sess.root_dek(), meta) {
        Ok(w) => w,
        Err(e @ PassError::Tampered(_)) | Err(e @ PassError::NotFound(_)) => {
            // Changed / missing source or partial data: refuse and clean up (plan PQ6-B).
            let _ = media_job::discard_partial(&blobs, &item_id);
            return Err(e);
        }
        Err(e) => return Err(e),
    };
    let total = work.meta.source_size;
    let job_id = new_id()?;
    let shared = Arc::new(JobShared::new(job_id.clone(), item_id.clone(), total));
    let thumb = bins
        .get(1)
        .filter(|t| !t.is_empty())
        .map(|t| Zeroizing::new(t.to_vec()));
    let mut j = jobs().lock().map_err(|_| PassError::Busy)?;
    if LOCK_EPOCH.load(Ordering::SeqCst) != epoch || LOCK_REQUESTED.load(Ordering::SeqCst) {
        return Err(PassError::Cancelled);
    }
    if j.len() >= MAX_ACTIVE_JOBS || j.values().any(|(sh, _)| sh.item_id == item_id) {
        return Err(PassError::Busy);
    }
    j.insert(
        job_id.clone(),
        (
            shared,
            PendingJob {
                epoch,
                work: Some(work),
                thumb,
            },
        ),
    );
    let _ = a;
    to_json(&json!({"jobId": job_id, "itemId": item_id, "totalBytes": total}))
}

/// Media stream read for playback: copies plaintext at `pos` into `out`.
pub fn stream_read(handle: u64, pos: u64, out: &mut [u8]) -> Result<usize> {
    let (st_epoch, st) = streams()
        .lock()
        .map_err(|_| PassError::Busy)?
        .get(&handle)
        .cloned()
        .ok_or(PassError::Locked)?;
    if st_epoch != LOCK_EPOCH.load(Ordering::SeqCst) || LOCK_REQUESTED.load(Ordering::SeqCst) {
        return Err(PassError::Locked);
    }
    let mut reader = st.lock().map_err(|_| PassError::Busy)?;
    if st_epoch != LOCK_EPOCH.load(Ordering::SeqCst) || LOCK_REQUESTED.load(Ordering::SeqCst) {
        return Err(PassError::Locked);
    }
    reader.read_at(pos, out)
}

pub fn stream_size(handle: u64) -> Result<u64> {
    let (st_epoch, st) = streams()
        .lock()
        .map_err(|_| PassError::Busy)?
        .get(&handle)
        .cloned()
        .ok_or(PassError::Locked)?;
    if st_epoch != LOCK_EPOCH.load(Ordering::SeqCst) || LOCK_REQUESTED.load(Ordering::SeqCst) {
        return Err(PassError::Locked);
    }
    let r = st.lock().map_err(|_| PassError::Busy)?;
    Ok(r.plaintext_len())
}

// ---------------------------------------------------------------------------------------
// log
// ---------------------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct LogArgs {
    event_type: String,
    result: String,
    vault_name: String,
    wall_time_ms: i64,
    monotonic_ms: i64,
    boot_count: i64,
}

/// bins: ml-dsa seed, ECDSA SubjectPublicKeyInfo
fn log_prepare(a: &Value, bins: &[&[u8]]) -> Result<Vec<u8>> {
    let la: LogArgs = serde_json::from_value(a.clone())
        .map_err(|_| PassError::InvalidInput("log args".into()))?;
    let kp = MlDsaKeypair::from_seed(bin(bins, 0, "ml-dsa seed")?)?;
    let keys = LogKeys {
        mldsa_pk: kp.public_key(),
        ecdsa_pk: log_chain::p256_spki_to_sec1(bin(bins, 1, "ecdsa public key")?)?,
    };
    let dir = current_vault_dir()?;
    let event = LogEvent {
        seq_no: 0,
        wall_time_ms: la.wall_time_ms,
        monotonic_ms: la.monotonic_ms,
        boot_count: la.boot_count,
        event_type: EventType::parse(&la.event_type)?,
        result: la.result.chars().take(200).collect(),
        vault_name: la.vault_name.chars().take(64).collect(),
        item_id: "N/A".into(),
    };
    let prepared = LogStore::new(&dir).prepare(event, &keys)?;
    let mut p = pending_logs().lock().map_err(|_| PassError::Busy)?;
    if p.len() >= MAX_PENDING_LOGS {
        return Err(PassError::Busy);
    }
    let id = NEXT_HANDLE.fetch_add(1, Ordering::SeqCst);
    let out = json!({
        "pendingId": id,
        "seqNo": prepared.seq_no,
        "entryHashHex": prepared.entry_hash_hex,
        "checkpointHashHex": prepared.checkpoint_hash_hex,
    });
    p.insert(id, (prepared, keys));
    to_json(&out)
}

/// bins: ml-dsa seed, raw ECDSA signature of the entry hash, [raw signature of the checkpoint]
fn log_commit(a: &Value, bins: &[&[u8]]) -> Result<Vec<u8>> {
    let id = u(a, "pendingId", 0);
    let (prepared, keys) = pending_logs()
        .lock()
        .map_err(|_| PassError::Busy)?
        .remove(&id)
        .ok_or_else(|| PassError::NotFound("pending log entry".into()))?;
    let kp = MlDsaKeypair::from_seed(bin(bins, 0, "ml-dsa seed")?)?;
    let dir = current_vault_dir()?;
    let head = LogStore::new(&dir).commit(
        prepared,
        &keys,
        &kp,
        bin(bins, 1, "entry signature")?,
        bins.get(2).copied().filter(|b| !b.is_empty()),
    )?;
    to_json(&head)
}

// ---------------------------------------------------------------------------------------
// backup
// ---------------------------------------------------------------------------------------

/// bins: master pw, passphrase, master pw (re-typed), passphrase (re-typed), signed header, pepper
fn backup_create(a: &Value, bins: &[&[u8]]) -> Result<Vec<u8>> {
    let master = bin(bins, 0, "master password")?;
    let pass = bin(bins, 1, "passphrase")?;
    let master2 = bin(bins, 2, "master password (confirm)")?;
    let pass2 = bin(bins, 3, "passphrase (confirm)")?;
    let signed = bin(bins, 4, "header")?;
    let pepper = bin(bins, 5, "pepper")?;
    if !password_judge::evaluate(pass, None).can_register {
        return Err(PassError::InvalidInput(
            "バックアップ用パスフレーズが登録条件（青・緑）を満たしていません".into(),
        ));
    }
    let kind = if opt_s(a, "kind") == Some("share") {
        CapsuleKind::Share
    } else {
        CapsuleKind::Backup
    };
    let kdf = kdf_of(
        a,
        "kdf",
        KdfParams {
            m_kib: 512 * 1024,
            t_cost: 3,
            p_lanes: 4,
        },
    )?;
    let media_ids: Option<Vec<String>> = a
        .get("mediaIds")
        .and_then(|v| serde_json::from_value(v.clone()).ok());
    let dest = PathBuf::from(s(a, "dest")?);
    let mut g = guard()?;
    let dir = vault_dir(&g)?;
    let sess = session(&mut g)?;
    let allow_weak = cfg!(test) && b(a, "allowWeakKdfForTests", false);
    let min_m = KdfParams::MIN_M_KIB.min(sess.header.kdf.m_kib);
    let min_t = KdfParams::MIN_T.min(sess.header.kdf.t_cost);
    if (kdf.m_kib < min_m || kdf.t_cost < min_t) && !allow_weak {
        return Err(PassError::InvalidInput(
            "Backup Argon2id parameters below the security floor (64 MiB, t>=2)".into(),
        ));
    }
    // Bind the supplied signed header to the active unlocked vault so a foreign self-signed
    // header cannot bypass master-password re-authentication.
    let header = VaultHeader::parse_signed(signed, Some(&sess.header.mldsa_pk))?;
    if header.vault_id != sess.header.vault_id {
        return Err(PassError::Tampered(
            "backup header does not match active vault".into(),
        ));
    }
    header::unlock_with_password(&header, master, pepper)?;
    let req = CreateRequest {
        dest: &dest,
        kind,
        master_pw: master,
        passphrase: pass,
        master_pw_confirm: master2,
        passphrase_confirm: pass2,
        kdf,
        media_ids: media_ids.as_deref(),
        include_secrets: kind == CapsuleKind::Backup,
        log_dir: if kind == CapsuleKind::Backup {
            Some(&dir)
        } else {
            None
        },
    };
    let rep = backup::create(sess, &req)?;
    if lock_requested() {
        let _ = fs::remove_file(&dest);
        return Err(PassError::Cancelled);
    }
    to_json(&rep)
}

/// Error JSON for the boundary.
pub fn error_json(e: &PassError) -> Vec<u8> {
    serde_json::to_vec(&json!({"code": e.code(), "message": e.to_string()})).unwrap_or_default()
}

/// Wipes the hex-decoded helper buffers used by tests.
pub fn unhex_secure(s: &str) -> Result<SecureBuf> {
    let v = Zeroizing::new(unhex(s)?);
    Ok(SecureBuf::from_slice(&v))
}

#[cfg(test)]
mod tests;
