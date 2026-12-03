//! JNI entry points for `io.github.sc8z35a.daytool.rocintime.jni.RocinTimeNativeBridge`.
//!
//! Security & Android 16/17 boundary invariants:
//! - Strictly `#![forbid(unsafe_code)]` compatible (pure safe `jni` crate wrappers).
//! - Every input `ByteArray` secret (passphrase) is copied into `Zeroizing<Vec<u8>>` and
//!   immediately overwritten with zeros in the JVM heap.
//! - Panics NEVER cross JNI (`std::panic::catch_unwind`); framed as `[0][json]` on success
//!   or `[1][{"code","message"}]` on failure.
//! - Lock duration is compile-time fixed to `LockDuration::FixedTenYears` (cannot be shortened
//!   from Kotlin or Dart).
//! - Cooperative cancellation (`AtomicBool`) + lock-free Super-Stripe progress counters support
//!   Android 16/17 `mediaProcessing` Foreground Service `onTimeout()` & thermal throttling.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use jni::objects::{JByteArray, JClass, JString};
use jni::sys::{jboolean, jbyteArray, jint, jstring};
use jni::JNIEnv;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::archive::EntryType;
use crate::capsule::{hex_decode, SealSecret, UnlockSecret};
use crate::error::{Result, RocinError};
use crate::kdf::{verify_recovery_quiz, Argon2Config};
use crate::params::{checked_quicknet_round_to_unix, LockDuration, LOCK_ROUNDS_10Y};
use crate::streaming::{
    diagnose_file_2036_compatibility, inspect_file_summary_streaming, scrub_files_streaming,
    seal_files_streaming, unlock_files_streaming, StreamInputFile, StreamSealOptions,
};
use crate::tlock_ibe::verify_quorum_current_round;

const NATIVE_VERSION: &str = "rocintime_core/1.0.0";

/// Minimum Argon2id parameters enforced on Android JNI production seal calls.
const MIN_JNI_PROD_ARGON2_M_KIB: u32 = 64 * 1024;
const MIN_JNI_PROD_ARGON2_T_COST: u32 = 3;

static OP_IN_PROGRESS: AtomicBool = AtomicBool::new(false);
static CANCEL_REQUESTED: AtomicBool = AtomicBool::new(false);
static PROGRESS_DONE: AtomicU64 = AtomicU64::new(0);
static PROGRESS_TOTAL: AtomicU64 = AtomicU64::new(0);

/// RAII exclusivity guard preventing concurrent streaming operations from corrupting
/// shared global progress/cancellation state.
struct StreamingOpGuard;

impl Drop for StreamingOpGuard {
    fn drop(&mut self) {
        OP_IN_PROGRESS.store(false, Ordering::SeqCst);
    }
}

fn acquire_streaming_op_guard() -> Result<StreamingOpGuard> {
    OP_IN_PROGRESS
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .map_err(|_| {
            RocinError::InvalidInput(
                "another Rocin'Time streaming operation is already active".into(),
            )
        })?;
    reset_progress();
    Ok(StreamingOpGuard)
}

fn reset_progress() {
    CANCEL_REQUESTED.store(false, Ordering::SeqCst);
    PROGRESS_DONE.store(0, Ordering::SeqCst);
    PROGRESS_TOTAL.store(0, Ordering::SeqCst);
}

fn progress_callback(done: u64, total: u64) -> bool {
    PROGRESS_DONE.store(done, Ordering::Relaxed);
    PROGRESS_TOTAL.store(total, Ordering::Relaxed);
    !CANCEL_REQUESTED.load(Ordering::Relaxed)
}

fn error_code(e: &RocinError) -> &'static str {
    match e {
        RocinError::InvalidInput(_) => "invalid_input",
        RocinError::Format(_) => "format_error",
        RocinError::Crypto(_) => "crypto_error",
        RocinError::SignatureInvalid(_) => "signature_invalid",
        RocinError::BeaconMismatch(_) => "beacon_mismatch",
        RocinError::FecUnrecoverable { .. } => "bit_rot_unrecoverable",
        RocinError::Tampered(_) => "tampered",
        RocinError::BudgetExceeded { .. } => "size_budget_exceeded",
        RocinError::UnsupportedVersion(_) => "unsupported_version",
        RocinError::MalformedMedia(_) => "malformed_media",
        RocinError::Io(_) => "io_error",
    }
}

fn frame(res: std::thread::Result<Result<Zeroizing<Vec<u8>>>>) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::new());
    match res {
        Ok(Ok(v)) => {
            if let Some(cap) = v.len().checked_add(1) {
                if out.try_reserve_exact(cap).is_ok() {
                    out.push(0);
                    out.extend_from_slice(&v);
                    return out;
                }
            }
            out.push(1);
            out.extend_from_slice(
                br#"{"code":"format_error","message":"response buffer allocation failed"}"#,
            );
        }
        Ok(Err(e)) => {
            out.push(1);
            let err_json = serde_json::json!({
                "code": error_code(&e),
                "message": e.to_string(),
            })
            .to_string();
            out.extend_from_slice(err_json.as_bytes());
        }
        Err(_) => {
            out.push(1);
            out.extend_from_slice(br#"{"code":"panic","message":"internal native panic"}"#);
        }
    }
    out
}

/// Executes a JNI handler, framing its output and converting to `jbyteArray` strictly inside
/// `catch_unwind` so no Rust panic can ever cross the JNI FFI boundary.
fn run_framed<F>(env: &mut JNIEnv, body: F) -> jbyteArray
where
    F: FnOnce(&mut JNIEnv) -> Result<Zeroizing<Vec<u8>>>,
{
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let inner = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| body(env)));
        let framed = frame(inner);
        to_java(env, &framed)
    }))
    .unwrap_or_else(|_| {
        clear_exception(env);
        std::ptr::null_mut()
    })
}

const MAX_PASSPHRASE_BYTES: usize = 1024 * 1024;
const MAX_JNI_STRING_BYTES: usize = 4 * 1024 * 1024;
const MAX_QUIZ_SHEET_JSON_BYTES: usize = 2048;
const MAX_QUIZ_SMALL_JSON_BYTES: usize = 256;
const MAX_JNI_SEAL_ITEMS: usize = 1024;
const MAX_JNI_COPY_PATHS: usize = 16;
const MAX_JNI_WASM_BYTES: u64 = 4 * 1024 * 1024;
const MAX_WASM_SIG_JSON_BYTES: u64 = 256 * 1024;

struct ZeroizingStrings(Vec<String>);

impl Drop for ZeroizingStrings {
    fn drop(&mut self) {
        for s in &mut self.0 {
            s.zeroize();
        }
    }
}

struct ZeroizingSheet([String; 4]);

impl Drop for ZeroizingSheet {
    fn drop(&mut self) {
        for s in &mut self.0 {
            s.zeroize();
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SealRespDto {
    output_zip_bytes: u64,
    capsule_id_hex: String,
    protection_mode: String,
    created_round: u64,
    unlock_round: u64,
    unlock_utc_unix: u64,
    geometry_tier: String,
    recovery_sheet: Option<[String; 4]>,
    healthy_superblocks: u8,
    health_ratio: f64,
    embedded_wasm: bool,
}

impl Drop for SealRespDto {
    fn drop(&mut self) {
        if let Some(ref mut sheet) = self.recovery_sheet {
            for line in sheet.iter_mut() {
                line.zeroize();
            }
        }
    }
}

fn clear_exception(env: &mut JNIEnv) {
    if matches!(env.exception_check(), Ok(true)) {
        let _ = env.exception_clear();
    }
}

fn to_java(env: &mut JNIEnv, bytes: &[u8]) -> jbyteArray {
    clear_exception(env);
    match env.byte_array_from_slice(bytes) {
        Ok(a) => a.into_raw(),
        Err(_) => {
            clear_exception(env);
            std::ptr::null_mut()
        }
    }
}

fn jstr_bounded(env: &mut JNIEnv, s: &JString, max_bytes: usize) -> Result<String> {
    if s.is_null() {
        return Ok(String::new());
    }
    match env.get_string(s) {
        Ok(j) => {
            let owned: String = j.into();
            if owned.len() > max_bytes {
                return Err(RocinError::InvalidInput(
                    "JNI string input exceeds safety limit".into(),
                ));
            }
            Ok(owned)
        }
        Err(_) => {
            clear_exception(env);
            Err(RocinError::InvalidInput(
                "failed to read JNI string input".into(),
            ))
        }
    }
}

fn jstr_zeroizing_bounded(
    env: &mut JNIEnv,
    s: &JString,
    max_bytes: usize,
) -> Result<Zeroizing<String>> {
    if s.is_null() {
        return Ok(Zeroizing::new(String::new()));
    }
    match env.get_string(s) {
        Ok(j) => {
            let owned = Zeroizing::new(String::from(j));
            if owned.len() > max_bytes {
                return Err(RocinError::InvalidInput(
                    "JNI string input exceeds safety limit".into(),
                ));
            }
            Ok(owned)
        }
        Err(_) => {
            clear_exception(env);
            Err(RocinError::InvalidInput(
                "failed to read JNI string input".into(),
            ))
        }
    }
}

fn validate_jni_path(path: &str, label: &str) -> Result<()> {
    if path.trim().is_empty() || path.contains('\0') {
        return Err(RocinError::InvalidInput(format!("{label} path is invalid")));
    }
    Ok(())
}

fn read_regular_file_bounded(path: &str, max_bytes: u64, label: &str) -> Result<Vec<u8>> {
    use std::io::Read as _;

    validate_jni_path(path, label)?;
    let lmeta = std::fs::symlink_metadata(path)?;
    if !lmeta.file_type().is_file() {
        return Err(RocinError::InvalidInput(format!(
            "{label} must be a regular file"
        )));
    }
    if lmeta.len() > max_bytes {
        return Err(RocinError::InvalidInput(format!(
            "{label} exceeds safety limit"
        )));
    }
    let file = std::fs::File::open(path)?;
    let fmeta = file.metadata()?;
    if !fmeta.file_type().is_file() {
        return Err(RocinError::InvalidInput(format!(
            "{label} must be a regular file"
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if lmeta.dev() != fmeta.dev() || lmeta.ino() != fmeta.ino() {
            return Err(RocinError::Tampered(format!(
                "{label} changed concurrently while opening"
            )));
        }
    }
    if fmeta.len() > max_bytes {
        return Err(RocinError::InvalidInput(format!(
            "{label} exceeds safety limit"
        )));
    }
    let mut out = Vec::new();
    let mut limited = file.take(max_bytes.saturating_add(1));
    limited.read_to_end(&mut out)?;
    if (out.len() as u64) > max_bytes {
        return Err(RocinError::InvalidInput(format!(
            "{label} exceeds safety limit"
        )));
    }
    Ok(out)
}

fn wipe_java_byte_array(env: &mut JNIEnv, arr: &JByteArray, len: i32) {
    if len <= 0 {
        return;
    }
    let zeros = [0i8; 4096];
    let mut off = 0i32;
    while off < len {
        let n = (len - off).min(zeros.len() as i32) as usize;
        if env.set_byte_array_region(arr, off, &zeros[..n]).is_err() {
            clear_exception(env);
            break;
        }
        off += n as i32;
    }
}

/// Copies a Java byte array into zeroizing Rust memory and immediately wipes the Java array
/// in bounded 4 KiB chunks.
fn take_secret_bytes(env: &mut JNIEnv, arr: &JByteArray) -> Result<Zeroizing<Vec<u8>>> {
    if arr.is_null() {
        return Ok(Zeroizing::new(Vec::new()));
    }
    let len = match env.get_array_length(arr) {
        Ok(l) => l,
        Err(_) => {
            clear_exception(env);
            return Err(RocinError::InvalidInput(
                "failed to inspect passphrase byte array".into(),
            ));
        }
    };
    if len < 0 || (len as usize) > MAX_PASSPHRASE_BYTES {
        wipe_java_byte_array(env, arr, len);
        return Err(RocinError::InvalidInput(
            "passphrase exceeds safety limit".into(),
        ));
    }
    let res = env.convert_byte_array(arr);
    if res.is_err() {
        clear_exception(env);
    }
    wipe_java_byte_array(env, arr, len);
    match res {
        Ok(bytes) => Ok(Zeroizing::new(bytes)),
        Err(_) => Err(RocinError::InvalidInput(
            "failed to read passphrase byte array".into(),
        )),
    }
}

#[derive(Deserialize)]
struct QuorumObsDto {
    round: u64,
    #[serde(rename = "sigHex")]
    sig_hex: String,
}

#[derive(Deserialize)]
struct QuorumReqDto {
    observations: Vec<QuorumObsDto>,
}

#[derive(Deserialize)]
struct SealItemDto {
    path: String,
    name: String,
    #[serde(rename = "entryType")]
    entry_type: u8,
    #[serde(default)]
    mime: String,
}

#[derive(Deserialize)]
struct SealReqDto {
    items: Vec<SealItemDto>,
    #[serde(rename = "outZipPath")]
    out_zip_path: String,
    #[serde(rename = "currentRound")]
    current_round: u64,
    #[serde(rename = "timelockOnly", default)]
    timelock_only: bool,
    #[serde(rename = "acknowledgeTimelockOnly", default)]
    acknowledge_timelock_only: bool,
    #[serde(rename = "sanitizeMedia", default = "default_true")]
    sanitize_media: bool,
    #[serde(rename = "enforceSizeBudget", default = "default_true")]
    enforce_size_budget: bool,
    #[serde(rename = "argon2M")]
    argon2_m: Option<u32>,
    #[serde(rename = "argon2T")]
    argon2_t: Option<u32>,
    #[serde(rename = "argon2P")]
    argon2_p: Option<u32>,
    #[serde(rename = "wasmPath")]
    wasm_path: Option<String>,
    #[serde(rename = "wasmSigJsonPath")]
    wasm_sig_json_path: Option<String>,
}

fn default_true() -> bool {
    true
}

#[derive(Deserialize)]
struct UnlockReqDto {
    paths: Vec<String>,
    #[serde(rename = "sigHex")]
    sig_hex: String,
    #[serde(rename = "outDir")]
    out_dir: String,
    #[serde(rename = "recoveryLines")]
    recovery_lines: Option<Vec<String>>,
}

#[allow(unsafe_code)]
#[no_mangle]
pub extern "system" fn Java_io_github_sc8z35a_daytool_rocintime_jni_RocinTimeNativeBridge_nativeVersion<
    'l,
>(
    mut env: JNIEnv<'l>,
    _class: JClass<'l>,
) -> jstring {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        clear_exception(&mut env);
        match env.new_string(NATIVE_VERSION) {
            Ok(s) => s.into_raw(),
            Err(_) => {
                clear_exception(&mut env);
                std::ptr::null_mut()
            }
        }
    }))
    .unwrap_or(std::ptr::null_mut())
}

#[allow(unsafe_code)]
#[no_mangle]
pub extern "system" fn Java_io_github_sc8z35a_daytool_rocintime_jni_RocinTimeNativeBridge_nativeRequestCancel<
    'l,
>(
    _env: JNIEnv<'l>,
    _class: JClass<'l>,
) -> jboolean {
    CANCEL_REQUESTED.store(true, Ordering::SeqCst);
    1
}

#[allow(unsafe_code)]
#[no_mangle]
pub extern "system" fn Java_io_github_sc8z35a_daytool_rocintime_jni_RocinTimeNativeBridge_nativeGetProgress<
    'l,
>(
    mut env: JNIEnv<'l>,
    _class: JClass<'l>,
) -> jstring {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        clear_exception(&mut env);
        let payload = serde_json::json!({
            "done": PROGRESS_DONE.load(Ordering::Relaxed),
            "total": PROGRESS_TOTAL.load(Ordering::Relaxed),
            "cancelled": CANCEL_REQUESTED.load(Ordering::Relaxed),
        })
        .to_string();
        match env.new_string(payload) {
            Ok(s) => s.into_raw(),
            Err(_) => {
                clear_exception(&mut env);
                std::ptr::null_mut()
            }
        }
    }))
    .unwrap_or(std::ptr::null_mut())
}

#[allow(unsafe_code)]
#[no_mangle]
pub extern "system" fn Java_io_github_sc8z35a_daytool_rocintime_jni_RocinTimeNativeBridge_nativeVerifyQuorumRound<
    'l,
>(
    mut env: JNIEnv<'l>,
    _class: JClass<'l>,
    json: JString<'l>,
) -> jbyteArray {
    run_framed(&mut env, |env| {
        let raw = jstr_bounded(env, &json, MAX_JNI_STRING_BYTES)?;
        let req: QuorumReqDto = serde_json::from_str(&raw)
            .map_err(|e| RocinError::InvalidInput(format!("bad quorum json: {e}")))?;
        if req.observations.len() > 32 {
            return Err(RocinError::InvalidInput(
                "too many quorum observations".into(),
            ));
        }
        let mut obs: Vec<(u64, [u8; 48])> = Vec::with_capacity(req.observations.len());
        for o in req.observations {
            if o.sig_hex.len() != 96 {
                return Err(RocinError::InvalidInput(
                    "beacon sig hex must be exactly 96 chars".into(),
                ));
            }
            let bytes = hex_decode(&o.sig_hex)?;
            let sig: [u8; 48] = bytes
                .try_into()
                .map_err(|_| RocinError::InvalidInput("beacon sig must be 48 bytes".into()))?;
            obs.push((o.round, sig));
        }
        let current_round = verify_quorum_current_round(&obs)?;
        let unlock_round = LockDuration::FixedTenYears.compute_unlock_round(current_round)?;
        let unlock_utc_unix = checked_quicknet_round_to_unix(unlock_round)
            .ok_or_else(|| RocinError::InvalidInput("unlock timestamp overflow".into()))?;
        let resp = serde_json::json!({
            "currentRound": current_round,
            "unlockRound": unlock_round,
            "unlockUtcUnix": unlock_utc_unix,
            "lockRounds": LOCK_ROUNDS_10Y,
        });
        Ok(Zeroizing::new(resp.to_string().into_bytes()))
    })
}

#[allow(unsafe_code)]
#[no_mangle]
pub extern "system" fn Java_io_github_sc8z35a_daytool_rocintime_jni_RocinTimeNativeBridge_nativeDiagnoseCompat<
    'l,
>(
    mut env: JNIEnv<'l>,
    _class: JClass<'l>,
    file_path: JString<'l>,
    entry_type: jint,
) -> jbyteArray {
    run_framed(&mut env, |env| {
        let path = jstr_bounded(env, &file_path, MAX_JNI_STRING_BYTES)?;
        validate_jni_path(&path, "filePath")?;
        let et = EntryType::from_u8(u8::try_from(entry_type).unwrap_or(0))?;
        let rep = diagnose_file_2036_compatibility(Path::new(&path), et)?;
        let resp = serde_json::json!({
            "score": rep.score,
            "codecSummary": rep.codec_summary,
            "warnings": rep.warnings,
        });
        Ok(Zeroizing::new(resp.to_string().into_bytes()))
    })
}

#[allow(unsafe_code)]
#[no_mangle]
pub extern "system" fn Java_io_github_sc8z35a_daytool_rocintime_jni_RocinTimeNativeBridge_nativeVerifyRecoveryQuiz<
    'l,
>(
    mut env: JNIEnv<'l>,
    _class: JClass<'l>,
    sheet_json: JString<'l>,
    indices_json: JString<'l>,
    answers_json: JString<'l>,
) -> jboolean {
    let ok = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| -> bool {
        clear_exception(&mut env);
        let Ok(s_raw) = jstr_zeroizing_bounded(&mut env, &sheet_json, MAX_QUIZ_SHEET_JSON_BYTES)
        else {
            return false;
        };
        let Ok(i_raw) = jstr_bounded(&mut env, &indices_json, MAX_QUIZ_SMALL_JSON_BYTES) else {
            return false;
        };
        let Ok(a_raw) = jstr_zeroizing_bounded(&mut env, &answers_json, MAX_QUIZ_SMALL_JSON_BYTES)
        else {
            return false;
        };
        let sheet = match serde_json::from_str::<Vec<String>>(&s_raw) {
            Ok(v) => ZeroizingStrings(v),
            Err(_) => return false,
        };
        let indices: Vec<usize> = match serde_json::from_str(&i_raw) {
            Ok(v) => v,
            Err(_) => return false,
        };
        let answers = match serde_json::from_str::<Vec<String>>(&a_raw) {
            Ok(v) => ZeroizingStrings(v),
            Err(_) => return false,
        };
        if sheet.0.len() == 4 && indices.len() == 3 && answers.0.len() == 3 {
            let sheet_arr = ZeroizingSheet([
                sheet.0[0].clone(),
                sheet.0[1].clone(),
                sheet.0[2].clone(),
                sheet.0[3].clone(),
            ]);
            let idx_arr = [indices[0], indices[1], indices[2]];
            let ans_arr = [
                answers.0[0].as_str(),
                answers.0[1].as_str(),
                answers.0[2].as_str(),
            ];
            verify_recovery_quiz(&sheet_arr.0, idx_arr, ans_arr)
        } else {
            false
        }
    }))
    .unwrap_or_else(|_| {
        clear_exception(&mut env);
        false
    });
    clear_exception(&mut env);
    if ok {
        1
    } else {
        0
    }
}

#[allow(unsafe_code)]
#[no_mangle]
pub extern "system" fn Java_io_github_sc8z35a_daytool_rocintime_jni_RocinTimeNativeBridge_nativeSealStreaming<
    'l,
>(
    mut env: JNIEnv<'l>,
    _class: JClass<'l>,
    json: JString<'l>,
    passphrase: JByteArray<'l>,
) -> jbyteArray {
    run_framed(&mut env, |env| {
        let pw = take_secret_bytes(env, &passphrase)?;
        let raw = jstr_bounded(env, &json, MAX_JNI_STRING_BYTES)?;
        let _op_guard = acquire_streaming_op_guard()?;
        let req: SealReqDto = serde_json::from_str(&raw)
            .map_err(|e| RocinError::InvalidInput(format!("bad seal json: {e}")))?;
        validate_jni_path(&req.out_zip_path, "outZipPath")?;
        if req.items.is_empty() || req.items.len() > MAX_JNI_SEAL_ITEMS {
            return Err(RocinError::InvalidInput(
                "items count out of bounds (1..=1024)".into(),
            ));
        }
        let mut files = Vec::with_capacity(req.items.len());
        for it in req.items {
            validate_jni_path(&it.path, "item.path")?;
            let et = EntryType::from_u8(it.entry_type)?;
            files.push(StreamInputFile {
                entry_type: et,
                name: it.name,
                mime: if it.mime.is_empty() {
                    et.default_mime().into()
                } else {
                    it.mime
                },
                path: PathBuf::from(it.path),
            });
        }

        let secret = if req.timelock_only {
            if !pw.is_empty() {
                return Err(RocinError::InvalidInput(
                    "passphrase must not be supplied in timelock-only mode".into(),
                ));
            }
            SealSecret::TimelockOnly {
                acknowledge_non_pq_and_public_unlock: req.acknowledge_timelock_only,
            }
        } else {
            if pw.is_empty() {
                return Err(RocinError::InvalidInput(
                    "passphrase required in 2FA mode".into(),
                ));
            }
            let default_a2 = Argon2Config::production_default();
            let argon2 = Argon2Config {
                m_kib: req.argon2_m.unwrap_or(default_a2.m_kib),
                t_cost: req.argon2_t.unwrap_or(default_a2.t_cost),
                p_lanes: req.argon2_p.unwrap_or(default_a2.p_lanes),
            };
            argon2.validate()?;
            if argon2.m_kib < MIN_JNI_PROD_ARGON2_M_KIB
                || argon2.t_cost < MIN_JNI_PROD_ARGON2_T_COST
            {
                return Err(RocinError::InvalidInput(
                    "Argon2id parameters below production security floor (m >= 64 MiB, t >= 3)"
                        .into(),
                ));
            }
            SealSecret::TwoFactorPassphrase {
                passphrase: pw.as_slice(),
                argon2,
            }
        };

        let (wasm_bytes_opt, wasm_sig_opt) = if let Some(ref wp) = req.wasm_path {
            let bytes = read_regular_file_bounded(wp, MAX_JNI_WASM_BYTES, "decryptor.wasm")?;
            let sig_json = match req.wasm_sig_json_path {
                Some(ref sp) if !sp.is_empty() => {
                    let sig_bytes =
                        read_regular_file_bounded(sp, MAX_WASM_SIG_JSON_BYTES, "wasm sig json")?;
                    let text = String::from_utf8(sig_bytes).map_err(|_| {
                        RocinError::InvalidInput("wasm sig json must be UTF-8".into())
                    })?;
                    Some(text)
                }
                _ => None,
            };
            let pinned = crate::signing::pinned_release_public_key_checked()?;
            let verified_sig = crate::signing::verify_wasm_for_embed(
                &bytes,
                sig_json.as_deref(),
                pinned.as_ref(),
            )?;
            (Some(bytes), verified_sig)
        } else {
            (None, None)
        };

        let sealed = seal_files_streaming(
            &files,
            Path::new(&req.out_zip_path),
            StreamSealOptions {
                current_round: req.current_round,
                lock_duration: LockDuration::FixedTenYears,
                secret,
                beacon_pk_g2_override: None,
                sanitize_media: req.sanitize_media,
                enforce_size_budget: req.enforce_size_budget,
                optional_wasm: wasm_bytes_opt.as_deref(),
                optional_wasm_sig: wasm_sig_opt,
                auto_embed_wasm_within_budget: true,
            },
            Some(&progress_callback),
        )?;

        let resp = SealRespDto {
            output_zip_bytes: sealed.output_zip_bytes,
            capsule_id_hex: sealed.manifest.core.capsule_id_hex,
            protection_mode: sealed.manifest.core.protection_mode,
            created_round: sealed.manifest.core.created_round,
            unlock_round: sealed.manifest.core.unlock_round,
            unlock_utc_unix: sealed.manifest.core.unlock_utc_unix,
            geometry_tier: sealed.manifest.core.geometry_tier,
            recovery_sheet: sealed.recovery_sheet,
            healthy_superblocks: sealed.readback_health.healthy_superblock_copies,
            health_ratio: sealed.readback_health.health_ratio,
            embedded_wasm: sealed.manifest.core.embedded_wasm.is_some(),
        };
        let bytes = Zeroizing::new(
            serde_json::to_vec(&resp)
                .map_err(|e| RocinError::Format(format!("json encode error: {e}")))?,
        );
        Ok(bytes)
    })
}

#[allow(unsafe_code)]
#[no_mangle]
pub extern "system" fn Java_io_github_sc8z35a_daytool_rocintime_jni_RocinTimeNativeBridge_nativeInspectHealth<
    'l,
>(
    mut env: JNIEnv<'l>,
    _class: JClass<'l>,
    zip_path: JString<'l>,
) -> jbyteArray {
    run_framed(&mut env, |env| {
        let path = jstr_bounded(env, &zip_path, MAX_JNI_STRING_BYTES)?;
        validate_jni_path(&path, "zipPath")?;
        let summary = inspect_file_summary_streaming(Path::new(&path))?;
        let bytes = Zeroizing::new(
            serde_json::to_vec(&summary)
                .map_err(|e| RocinError::Format(format!("json encode error: {e}")))?,
        );
        Ok(bytes)
    })
}

#[allow(unsafe_code)]
#[no_mangle]
pub extern "system" fn Java_io_github_sc8z35a_daytool_rocintime_jni_RocinTimeNativeBridge_nativeScrubRepair<
    'l,
>(
    mut env: JNIEnv<'l>,
    _class: JClass<'l>,
    paths_json: JString<'l>,
    out_zip_path: JString<'l>,
) -> jbyteArray {
    run_framed(&mut env, |env| {
        let raw_paths = jstr_bounded(env, &paths_json, MAX_JNI_STRING_BYTES)?;
        let out_path = jstr_bounded(env, &out_zip_path, MAX_JNI_STRING_BYTES)?;
        let _op_guard = acquire_streaming_op_guard()?;
        validate_jni_path(&out_path, "outZipPath")?;
        let paths: Vec<String> = serde_json::from_str(&raw_paths)
            .map_err(|e| RocinError::InvalidInput(format!("bad paths json: {e}")))?;
        if paths.is_empty() || paths.len() > MAX_JNI_COPY_PATHS {
            return Err(RocinError::InvalidInput(
                "paths count out of bounds (1..=16)".into(),
            ));
        }
        for p in &paths {
            validate_jni_path(p, "paths[]")?;
        }
        let path_refs: Vec<&Path> = paths.iter().map(Path::new).collect();
        let res =
            scrub_files_streaming(&path_refs, Path::new(&out_path), Some(&progress_callback))?;
        let resp = serde_json::json!({
            "outputZipBytes": res.output_zip_bytes,
            "repairedShards": res.repaired_shards,
            "usedCarving": res.used_carving,
            "healthySuperblocks": res.health.healthy_superblock_copies,
            "healthRatio": res.health.health_ratio,
            "remainingBurstToleranceBytes": res.health.remaining_burst_tolerance_bytes,
        });
        Ok(Zeroizing::new(resp.to_string().into_bytes()))
    })
}

#[allow(unsafe_code)]
#[no_mangle]
pub extern "system" fn Java_io_github_sc8z35a_daytool_rocintime_jni_RocinTimeNativeBridge_nativeUnlockStreaming<
    'l,
>(
    mut env: JNIEnv<'l>,
    _class: JClass<'l>,
    json: JString<'l>,
    passphrase: JByteArray<'l>,
) -> jbyteArray {
    run_framed(&mut env, |env| {
        let pw = take_secret_bytes(env, &passphrase)?;
        let raw = jstr_zeroizing_bounded(env, &json, MAX_JNI_STRING_BYTES)?;
        let _op_guard = acquire_streaming_op_guard()?;
        let mut req: UnlockReqDto = serde_json::from_str(&raw)
            .map_err(|e| RocinError::InvalidInput(format!("bad unlock json: {e}")))?;
        let recovery_lines_guard = req.recovery_lines.take().map(ZeroizingStrings);
        validate_jni_path(&req.out_dir, "outDir")?;
        if req.paths.is_empty() || req.paths.len() > MAX_JNI_COPY_PATHS {
            return Err(RocinError::InvalidInput(
                "paths count out of bounds (1..=16)".into(),
            ));
        }
        for p in &req.paths {
            validate_jni_path(p, "paths[]")?;
        }
        if req.sig_hex.len() != 96 {
            return Err(RocinError::InvalidInput(
                "signature hex must be exactly 96 chars".into(),
            ));
        }
        let sig_bytes: [u8; 48] = hex_decode(&req.sig_hex)?
            .try_into()
            .map_err(|_| RocinError::InvalidInput("signature must decode to 48 bytes".into()))?;
        let path_refs: Vec<&Path> = req.paths.iter().map(Path::new).collect();

        let sheet_arr: Option<ZeroizingSheet> = match recovery_lines_guard {
            Some(lines) if !lines.0.is_empty() => {
                if lines.0.len() != 4 {
                    return Err(RocinError::InvalidInput(
                        "recoveryLines must have exactly 4 lines".into(),
                    ));
                }
                Some(ZeroizingSheet([
                    lines.0[0].clone(),
                    lines.0[1].clone(),
                    lines.0[2].clone(),
                    lines.0[3].clone(),
                ]))
            }
            _ => None,
        };

        if sheet_arr.is_some() && !pw.is_empty() {
            return Err(RocinError::InvalidInput(
                "cannot supply both recoveryLines and passphrase".into(),
            ));
        }

        let secret = if let Some(ref s) = sheet_arr {
            UnlockSecret::RecoverySheet(&s.0)
        } else if !pw.is_empty() {
            UnlockSecret::Passphrase(pw.as_slice())
        } else {
            UnlockSecret::TimelockOnly
        };

        let res = unlock_files_streaming(
            &path_refs,
            &sig_bytes,
            secret,
            LockDuration::FixedTenYears,
            None,
            Path::new(&req.out_dir),
            Some(&progress_callback),
        )?;

        let resp = serde_json::json!({
            "extractedFiles": res.extracted_files,
            "repairedShards": res.repaired_shards,
            "usedCarving": res.used_carving,
            "unlockRound": res.unlock_round,
            "unlockUtcUnix": res.unlock_utc_unix,
        });
        Ok(Zeroizing::new(resp.to_string().into_bytes()))
    })
}
