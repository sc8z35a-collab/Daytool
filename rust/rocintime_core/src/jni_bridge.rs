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
use serde::Deserialize;
use zeroize::Zeroizing;

use crate::archive::EntryType;
use crate::capsule::{hex_decode, SealSecret, UnlockSecret};
use crate::error::{Result, RocinError};
use crate::kdf::{verify_recovery_quiz, Argon2Config};
use crate::params::{quicknet_round_to_unix, LockDuration, LOCK_ROUNDS_10Y};
use crate::streaming::{
    diagnose_file_2036_compatibility, inspect_file_summary_streaming, scrub_files_streaming,
    seal_files_streaming, unlock_files_streaming, StreamInputFile, StreamSealOptions,
};
use crate::tlock_ibe::verify_quorum_current_round;

const NATIVE_VERSION: &str = "rocintime_core/1.0.0";

static CANCEL_REQUESTED: AtomicBool = AtomicBool::new(false);
static PROGRESS_DONE: AtomicU64 = AtomicU64::new(0);
static PROGRESS_TOTAL: AtomicU64 = AtomicU64::new(0);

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

fn frame(res: std::thread::Result<Result<Vec<u8>>>) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::new());
    match res {
        Ok(Ok(v)) => {
            let v = Zeroizing::new(v);
            out.reserve(v.len() + 1);
            out.push(0);
            out.extend_from_slice(&v);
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

fn to_java(env: &mut JNIEnv, bytes: &[u8]) -> jbyteArray {
    match env.byte_array_from_slice(bytes) {
        Ok(a) => a.into_raw(),
        Err(_) => std::ptr::null_mut(),
    }
}

fn jstr(env: &mut JNIEnv, s: &JString) -> String {
    if s.is_null() {
        return String::new();
    }
    env.get_string(s).map(|j| j.into()).unwrap_or_default()
}

/// Copies a Java byte array into zeroizing Rust memory and immediately wipes the Java array.
fn take_secret_bytes(env: &mut JNIEnv, arr: &JByteArray) -> Zeroizing<Vec<u8>> {
    if arr.is_null() {
        return Zeroizing::new(Vec::new());
    }
    let v = Zeroizing::new(env.convert_byte_array(arr).unwrap_or_default());
    if !v.is_empty() {
        let zeros = vec![0i8; v.len()];
        let _ = env.set_byte_array_region(arr, 0, &zeros);
    }
    v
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
    env: JNIEnv<'l>,
    _class: JClass<'l>,
) -> jstring {
    env.new_string(NATIVE_VERSION)
        .map(|s| s.into_raw())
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
    env: JNIEnv<'l>,
    _class: JClass<'l>,
) -> jstring {
    let payload = serde_json::json!({
        "done": PROGRESS_DONE.load(Ordering::Relaxed),
        "total": PROGRESS_TOTAL.load(Ordering::Relaxed),
        "cancelled": CANCEL_REQUESTED.load(Ordering::Relaxed),
    })
    .to_string();
    env.new_string(payload)
        .map(|s| s.into_raw())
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
    let raw = jstr(&mut env, &json);
    let out = frame(std::panic::catch_unwind(|| -> Result<Vec<u8>> {
        let req: QuorumReqDto = serde_json::from_str(&raw)
            .map_err(|e| RocinError::InvalidInput(format!("bad quorum json: {e}")))?;
        let mut obs: Vec<(u64, [u8; 48])> = Vec::with_capacity(req.observations.len());
        for o in req.observations {
            let bytes = hex_decode(&o.sig_hex)?;
            let sig: [u8; 48] = bytes
                .try_into()
                .map_err(|_| RocinError::InvalidInput("beacon sig must be 48 bytes".into()))?;
            obs.push((o.round, sig));
        }
        let current_round = verify_quorum_current_round(&obs)?;
        let unlock_round = LockDuration::FixedTenYears.compute_unlock_round(current_round)?;
        let unlock_utc_unix = quicknet_round_to_unix(unlock_round);
        let resp = serde_json::json!({
            "currentRound": current_round,
            "unlockRound": unlock_round,
            "unlockUtcUnix": unlock_utc_unix,
            "lockRounds": LOCK_ROUNDS_10Y,
        });
        Ok(resp.to_string().into_bytes())
    }));
    to_java(&mut env, &out)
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
    let path = jstr(&mut env, &file_path);
    let out = frame(std::panic::catch_unwind(|| -> Result<Vec<u8>> {
        let et = EntryType::from_u8(u8::try_from(entry_type).unwrap_or(0))?;
        let rep = diagnose_file_2036_compatibility(Path::new(&path), et)?;
        let resp = serde_json::json!({
            "score": rep.score,
            "codecSummary": rep.codec_summary,
            "warnings": rep.warnings,
        });
        Ok(resp.to_string().into_bytes())
    }));
    to_java(&mut env, &out)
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
    let s_raw = jstr(&mut env, &sheet_json);
    let i_raw = jstr(&mut env, &indices_json);
    let a_raw = jstr(&mut env, &answers_json);
    let ok = std::panic::catch_unwind(|| -> bool {
        let sheet: Vec<String> = match serde_json::from_str(&s_raw) {
            Ok(v) => v,
            Err(_) => return false,
        };
        let indices: Vec<usize> = match serde_json::from_str(&i_raw) {
            Ok(v) => v,
            Err(_) => return false,
        };
        let answers: Vec<String> = match serde_json::from_str(&a_raw) {
            Ok(v) => v,
            Err(_) => return false,
        };
        if sheet.len() != 4 || indices.len() != 3 || answers.len() != 3 {
            return false;
        }
        let sheet_arr: [String; 4] = [
            sheet[0].clone(),
            sheet[1].clone(),
            sheet[2].clone(),
            sheet[3].clone(),
        ];
        let idx_arr = [indices[0], indices[1], indices[2]];
        let ans_arr = [
            answers[0].as_str(),
            answers[1].as_str(),
            answers[2].as_str(),
        ];
        verify_recovery_quiz(&sheet_arr, idx_arr, ans_arr)
    })
    .unwrap_or(false);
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
    let raw = jstr(&mut env, &json);
    let pw = take_secret_bytes(&mut env, &passphrase);
    reset_progress();
    let out = frame(std::panic::catch_unwind(|| -> Result<Vec<u8>> {
        let req: SealReqDto = serde_json::from_str(&raw)
            .map_err(|e| RocinError::InvalidInput(format!("bad seal json: {e}")))?;
        let mut files = Vec::with_capacity(req.items.len());
        for it in req.items {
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
        let default_a2 = Argon2Config::production_default();
        let argon2 = Argon2Config {
            m_kib: req.argon2_m.unwrap_or(default_a2.m_kib),
            t_cost: req.argon2_t.unwrap_or(default_a2.t_cost),
            p_lanes: req.argon2_p.unwrap_or(default_a2.p_lanes),
        };
        argon2.validate()?;

        let secret = if req.timelock_only {
            SealSecret::TimelockOnly {
                acknowledge_non_pq_and_public_unlock: req.acknowledge_timelock_only,
            }
        } else {
            if pw.is_empty() {
                return Err(RocinError::InvalidInput(
                    "passphrase required in 2FA mode".into(),
                ));
            }
            SealSecret::TwoFactorPassphrase {
                passphrase: pw.as_slice(),
                argon2,
            }
        };

        let (wasm_bytes_opt, wasm_sig_opt) = if let Some(ref wp) = req.wasm_path {
            let meta = std::fs::metadata(wp)?;
            if meta.len() > 4 * 1024 * 1024 {
                return Err(RocinError::InvalidInput(
                    "bundled decryptor.wasm exceeds 4 MiB safety limit".into(),
                ));
            }
            let bytes = std::fs::read(wp)?;
            let sig_json = match req.wasm_sig_json_path {
                Some(ref sp) if !sp.is_empty() => Some(std::fs::read_to_string(sp)?),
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

        let resp = serde_json::json!({
            "outputZipBytes": sealed.output_zip_bytes,
            "capsuleIdHex": sealed.manifest.core.capsule_id_hex,
            "protectionMode": sealed.manifest.core.protection_mode,
            "createdRound": sealed.manifest.core.created_round,
            "unlockRound": sealed.manifest.core.unlock_round,
            "unlockUtcUnix": sealed.manifest.core.unlock_utc_unix,
            "geometryTier": sealed.manifest.core.geometry_tier,
            "recoverySheet": sealed.recovery_sheet,
            "healthySuperblocks": sealed.readback_health.healthy_superblock_copies,
            "healthRatio": sealed.readback_health.health_ratio,
            "embeddedWasm": sealed.manifest.core.embedded_wasm.is_some(),
        });
        Ok(resp.to_string().into_bytes())
    }));
    to_java(&mut env, &out)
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
    let path = jstr(&mut env, &zip_path);
    let out = frame(std::panic::catch_unwind(|| -> Result<Vec<u8>> {
        let summary = inspect_file_summary_streaming(Path::new(&path))?;
        let bytes = serde_json::to_vec(&summary)
            .map_err(|e| RocinError::Format(format!("json encode error: {e}")))?;
        Ok(bytes)
    }));
    to_java(&mut env, &out)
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
    let raw_paths = jstr(&mut env, &paths_json);
    let out_path = jstr(&mut env, &out_zip_path);
    reset_progress();
    let out = frame(std::panic::catch_unwind(|| -> Result<Vec<u8>> {
        let paths: Vec<String> = serde_json::from_str(&raw_paths)
            .map_err(|e| RocinError::InvalidInput(format!("bad paths json: {e}")))?;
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
        Ok(resp.to_string().into_bytes())
    }));
    to_java(&mut env, &out)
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
    let raw = jstr(&mut env, &json);
    let pw = take_secret_bytes(&mut env, &passphrase);
    reset_progress();
    let out = frame(std::panic::catch_unwind(|| -> Result<Vec<u8>> {
        let req: UnlockReqDto = serde_json::from_str(&raw)
            .map_err(|e| RocinError::InvalidInput(format!("bad unlock json: {e}")))?;
        let sig_bytes: [u8; 48] = hex_decode(&req.sig_hex)?
            .try_into()
            .map_err(|_| RocinError::InvalidInput("signature must decode to 48 bytes".into()))?;
        let path_refs: Vec<&Path> = req.paths.iter().map(Path::new).collect();

        let sheet_arr: Option<[String; 4]> = match req.recovery_lines {
            Some(lines) if !lines.is_empty() => {
                if lines.len() != 4 {
                    return Err(RocinError::InvalidInput(
                        "recoveryLines must have exactly 4 lines".into(),
                    ));
                }
                Some([
                    lines[0].clone(),
                    lines[1].clone(),
                    lines[2].clone(),
                    lines[3].clone(),
                ])
            }
            _ => None,
        };

        let secret = if let Some(ref s) = sheet_arr {
            UnlockSecret::RecoverySheet(s)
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
        Ok(resp.to_string().into_bytes())
    }));
    to_java(&mut env, &out)
}
