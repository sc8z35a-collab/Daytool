//! JNI entry points for `io.github.sc8z35a.daytool.pass.jni.PassNativeBridge`.
//!
//! Minimal boundary: byte arrays and strings only. Every input byte array is copied into
//! Rust memory and then overwritten with zeros in the JVM heap; key material stays here
//! (Kotlin only ever holds handles / ids). Panics never cross the boundary: they become
//! error results.
//!
//! Byte-array results are framed as `[status][payload]`: status 0 = success (payload is
//! JSON or raw bytes, per method), 1 = error (payload is `{"code","message"}` JSON).

use jni::objects::{JByteArray, JClass, JObject, JObjectArray, JString};
use jni::sys::{jboolean, jbyteArray, jint, jlong, jobjectArray, jstring};
use jni::JNIEnv;
use zeroize::Zeroizing;

use crate::api;
use crate::error::{PassError, Result};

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
            out.extend_from_slice(&api::error_json(&e));
        }
        Err(_) => {
            out.push(1);
            out.extend_from_slice(br#"{"code":"panic","message":"internal error"}"#);
        }
    }
    out
}

const MAX_JNI_BYTES: usize = 128 * 1024 * 1024 + 1024 * 1024;
const MAX_JNI_ARRAY_LEN: usize = 1024;
const MAX_MEDIA_RANGE_BYTES: usize = 16 * 1024 * 1024;

fn clear_exception(env: &mut JNIEnv) {
    if matches!(env.exception_check(), Ok(true)) {
        let _ = env.exception_clear();
    }
}

fn to_java(env: &mut JNIEnv, bytes: &[u8]) -> jbyteArray {
    match env.byte_array_from_slice(bytes) {
        Ok(a) => a.into_raw(),
        Err(_) => {
            clear_exception(env);
            std::ptr::null_mut()
        }
    }
}

fn to_jstring(env: &mut JNIEnv, s: &str) -> jstring {
    match env.new_string(s) {
        Ok(js) => js.into_raw(),
        Err(_) => {
            clear_exception(env);
            std::ptr::null_mut()
        }
    }
}

fn jstr(env: &mut JNIEnv, s: &JString) -> String {
    if s.is_null() {
        return String::new();
    }
    match env.get_string(s) {
        Ok(j) => j.into(),
        Err(_) => {
            clear_exception(env);
            String::new()
        }
    }
}

/// Copies a Java byte array and overwrites the Java copy with zeros in bounded chunks.
fn take_bytes(env: &mut JNIEnv, arr: &JByteArray) -> Zeroizing<Vec<u8>> {
    if arr.is_null() {
        return Zeroizing::new(Vec::new());
    }
    let len = match env.get_array_length(arr) {
        Ok(n) if n > 0 => n as usize,
        Ok(_) => return Zeroizing::new(Vec::new()),
        Err(_) => {
            clear_exception(env);
            return Zeroizing::new(Vec::new());
        }
    };
    if len > MAX_JNI_BYTES {
        return Zeroizing::new(Vec::new());
    }
    let v = match env.convert_byte_array(arr) {
        Ok(bytes) => Zeroizing::new(bytes),
        Err(_) => {
            clear_exception(env);
            return Zeroizing::new(Vec::new());
        }
    };
    let zeros = [0i8; 4096];
    let mut off = 0usize;
    while off < v.len() {
        let chunk = (v.len() - off).min(zeros.len());
        if env
            .set_byte_array_region(arr, off as jint, &zeros[..chunk])
            .is_err()
        {
            clear_exception(env);
            break;
        }
        off += chunk;
    }
    v
}

fn take_array(env: &mut JNIEnv, arr: &JObjectArray) -> Vec<Zeroizing<Vec<u8>>> {
    if arr.is_null() {
        return Vec::new();
    }
    let n = match env.get_array_length(arr) {
        Ok(len) if len > 0 => (len as usize).min(MAX_JNI_ARRAY_LEN),
        Ok(_) => return Vec::new(),
        Err(_) => {
            clear_exception(env);
            return Vec::new();
        }
    };
    let mut out = Vec::with_capacity(n);
    for i in 0..n {
        let obj = match env.get_object_array_element(arr, i as jint) {
            Ok(o) => o,
            Err(_) => {
                clear_exception(env);
                JObject::null()
            }
        };
        let ba = JByteArray::from(obj);
        out.push(take_bytes(env, &ba));
        if env.delete_local_ref(ba).is_err() {
            clear_exception(env);
        }
    }
    out
}

fn dispatch(
    method: &str,
    json: &str,
    bins: &[Zeroizing<Vec<u8>>],
) -> std::thread::Result<Result<Vec<u8>>> {
    std::panic::catch_unwind(|| {
        let refs: Vec<&[u8]> = bins.iter().map(|b| b.as_slice()).collect();
        api::call(method, json, &refs)
    })
}

#[no_mangle]
pub extern "system" fn Java_io_github_sc8z35a_daytool_pass_jni_PassNativeBridge_nativeVersion<
    'l,
>(
    mut env: JNIEnv<'l>,
    _class: JClass<'l>,
) -> jstring {
    to_jstring(&mut env, crate::VERSION)
}

/// Generic entry: `method`, JSON arguments, binary arguments (secrets go here).
#[no_mangle]
pub extern "system" fn Java_io_github_sc8z35a_daytool_pass_jni_PassNativeBridge_nativeCall<'l>(
    mut env: JNIEnv<'l>,
    _class: JClass<'l>,
    method: JString<'l>,
    json: JString<'l>,
    bins: JObjectArray<'l>,
) -> jbyteArray {
    let method = jstr(&mut env, &method);
    let json = Zeroizing::new(jstr(&mut env, &json));
    let bins = take_array(&mut env, &bins);
    let out = frame(dispatch(&method, &json, &bins));
    to_java(&mut env, &out)
}

/// Synchronous lock used by the instant-lock hooks (onPause, focus loss, screen off...).
#[no_mangle]
pub extern "system" fn Java_io_github_sc8z35a_daytool_pass_jni_PassNativeBridge_nativeLockAndZeroize<
    'l,
>(
    mut env: JNIEnv<'l>,
    _class: JClass<'l>,
) -> jstring {
    let res = std::panic::catch_unwind(api::lock)
        .map(|v| v.to_string())
        .unwrap_or_else(|_| "{}".into());
    to_jstring(&mut env, &res)
}

#[no_mangle]
pub extern "system" fn Java_io_github_sc8z35a_daytool_pass_jni_PassNativeBridge_nativeEvaluatePassword<
    'l,
>(
    mut env: JNIEnv<'l>,
    _class: JClass<'l>,
    password: JByteArray<'l>,
) -> jbyteArray {
    let pw = take_bytes(&mut env, &password);
    let out = frame(dispatch("evaluatePassword", "", &[pw]));
    to_java(&mut env, &out)
}

#[no_mangle]
pub extern "system" fn Java_io_github_sc8z35a_daytool_pass_jni_PassNativeBridge_nativeUnlockVault<
    'l,
>(
    mut env: JNIEnv<'l>,
    _class: JClass<'l>,
    bins: JObjectArray<'l>,
    recovery: jboolean,
) -> jbyteArray {
    let bins = take_array(&mut env, &bins);
    let method = if recovery != 0 {
        "vaultUnlockRecovery"
    } else {
        "vaultUnlock"
    };
    let out = frame(dispatch(method, "", &bins));
    to_java(&mut env, &out)
}

/// Runs a prepared import job to completion or interruption (blocking: call it on a
/// worker thread; progress comes from `jobPoll`).
#[no_mangle]
pub extern "system" fn Java_io_github_sc8z35a_daytool_pass_jni_PassNativeBridge_nativeEncryptMediaStream<
    'l,
>(
    mut env: JNIEnv<'l>,
    _class: JClass<'l>,
    job_id: JString<'l>,
) -> jbyteArray {
    let id = jstr(&mut env, &job_id);
    let args = serde_json::json!({ "jobId": id }).to_string();
    let out = frame(dispatch("importRun", &args, &[]));
    to_java(&mut env, &out)
}

/// Prepares the continuation of an interrupted import from its (hardware-verified)
/// checkpoint; run it with `nativeEncryptMediaStream`.
#[no_mangle]
pub extern "system" fn Java_io_github_sc8z35a_daytool_pass_jni_PassNativeBridge_nativeResumeEncryptMediaStream<
    'l,
>(
    mut env: JNIEnv<'l>,
    _class: JClass<'l>,
    checkpoint: JByteArray<'l>,
    thumb: JByteArray<'l>,
) -> jbyteArray {
    let ckp = take_bytes(&mut env, &checkpoint);
    let th = take_bytes(&mut env, &thumb);
    let out = frame(dispatch("resumePrepare", "", &[ckp, th]));
    to_java(&mut env, &out)
}

#[no_mangle]
pub extern "system" fn Java_io_github_sc8z35a_daytool_pass_jni_PassNativeBridge_nativeDiscardResumeCheckpoint<
    'l,
>(
    mut env: JNIEnv<'l>,
    _class: JClass<'l>,
    item_id: JString<'l>,
) -> jbyteArray {
    let id = jstr(&mut env, &item_id);
    let args = serde_json::json!({ "itemId": id }).to_string();
    let out = frame(dispatch("resumeDiscard", &args, &[]));
    to_java(&mut env, &out)
}

/// Inspects every checkpoint and deletes the partial data of the expired ones (TTL).
#[no_mangle]
pub extern "system" fn Java_io_github_sc8z35a_daytool_pass_jni_PassNativeBridge_nativePruneExpiredResumes<
    'l,
>(
    mut env: JNIEnv<'l>,
    _class: JClass<'l>,
    checkpoints: JObjectArray<'l>,
) -> jbyteArray {
    let ckps = take_array(&mut env, &checkpoints);
    let res = std::panic::catch_unwind(|| -> Result<Vec<u8>> {
        let mut report = Vec::new();
        for c in &ckps {
            let info: serde_json::Value = match api::call("resumeInspect", "", &[c.as_slice()]) {
                Ok(v) => serde_json::from_slice(&v).unwrap_or_default(),
                Err(e) => {
                    report.push(serde_json::json!({"error": e.code()}));
                    continue;
                }
            };
            let expired = info
                .get("expired")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let mut entry = info.clone();
            if expired {
                let id = info
                    .get("itemId")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default();
                let args = serde_json::json!({ "itemId": id }).to_string();
                let freed = api::call("resumeDiscard", &args, &[]).ok();
                entry["discarded"] = serde_json::Value::Bool(freed.is_some());
            }
            report.push(entry);
        }
        serde_json::to_vec(&report).map_err(|_| PassError::Crypto("json"))
    });
    let out = frame(res);
    to_java(&mut env, &out)
}

/// Media playback: decrypts up to `size` bytes at `position` into `buffer[offset..]`.
/// Returns the byte count, 0 at end of stream, -1 when the stream is closed / locked.
#[no_mangle]
pub extern "system" fn Java_io_github_sc8z35a_daytool_pass_jni_PassNativeBridge_nativeDecryptMediaRange<
    'l,
>(
    mut env: JNIEnv<'l>,
    _class: JClass<'l>,
    handle: jlong,
    position: jlong,
    buffer: JByteArray<'l>,
    offset: jint,
    size: jint,
) -> jint {
    if handle <= 0 || position < 0 || offset < 0 || size < 0 || buffer.is_null() {
        return -1;
    }
    if size == 0 {
        return 0;
    }
    let len = match env.get_array_length(&buffer) {
        Ok(n) => n,
        Err(_) => {
            clear_exception(&mut env);
            return -1;
        }
    };
    if offset.checked_add(size).is_none_or(|e| e > len) {
        return -1;
    }
    let read_size = (size as usize).min(MAX_MEDIA_RANGE_BYTES);
    let mut tmp = Zeroizing::new(vec![0u8; read_size]);
    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        api::stream_read(handle as u64, position as u64, &mut tmp)
    }));
    match res {
        Ok(Ok(n)) => {
            if n > read_size {
                return -1;
            }
            // SAFETY: u8 and i8 have the same size and alignment.
            let as_i8 = unsafe { std::slice::from_raw_parts(tmp.as_ptr() as *const i8, n) };
            if env.set_byte_array_region(&buffer, offset, as_i8).is_err() {
                clear_exception(&mut env);
                return -1;
            }
            n as jint
        }
        _ => -1,
    }
}

#[no_mangle]
pub extern "system" fn Java_io_github_sc8z35a_daytool_pass_jni_PassNativeBridge_nativeMediaStreamSize<
    'l,
>(
    _env: JNIEnv<'l>,
    _class: JClass<'l>,
    handle: jlong,
) -> jlong {
    if handle <= 0 {
        return -1;
    }
    std::panic::catch_unwind(|| api::stream_size(handle as u64))
        .ok()
        .and_then(|r| r.ok())
        .and_then(|v| jlong::try_from(v).ok())
        .unwrap_or(-1)
}

#[no_mangle]
pub extern "system" fn Java_io_github_sc8z35a_daytool_pass_jni_PassNativeBridge_nativeRunAntiTamper<
    'l,
>(
    mut env: JNIEnv<'l>,
    _class: JClass<'l>,
    apk_path: JString<'l>,
    harden: jboolean,
) -> jstring {
    let apk = jstr(&mut env, &apk_path);
    let args = serde_json::json!({ "apkPath": apk, "harden": harden != 0 }).to_string();
    let res = std::panic::catch_unwind(|| api::call("antiTamper", &args, &[]))
        .ok()
        .and_then(|r| r.ok())
        .map(|v| String::from_utf8_lossy(&v).into_owned())
        .unwrap_or_else(|| "{\"errors\":[\"native check failed\"]}".into());
    to_jstring(&mut env, &res)
}

/// Immediately sets PR_SET_DUMPABLE=0 at early Application startup (L4).
#[no_mangle]
pub extern "system" fn Java_io_github_sc8z35a_daytool_pass_jni_PassNativeBridge_nativeHardenProcess<
    'l,
>(
    _env: JNIEnv<'l>,
    _class: JClass<'l>,
) -> jboolean {
    let ok = std::panic::catch_unwind(crate::anti_tamper::set_non_dumpable).unwrap_or(false);
    if ok {
        1
    } else {
        0
    }
}

/// Novel Idea #1 (Tier 1): Derives a 32-byte persistent key coupled to update-invariant facts.
#[no_mangle]
pub extern "system" fn Java_io_github_sc8z35a_daytool_pass_jni_PassNativeBridge_nativeDerivePersistentKey<
    'l,
>(
    mut env: JNIEnv<'l>,
    _class: JClass<'l>,
    ikm: JByteArray<'l>,
    signing_pin: JString<'l>,
    device_locked: jboolean,
    boot_state: JString<'l>,
    domain: JString<'l>,
) -> jbyteArray {
    let ikm_bytes = take_bytes(&mut env, &ikm);
    let pin = jstr(&mut env, &signing_pin);
    let boot = jstr(&mut env, &boot_state);
    let dom = jstr(&mut env, &domain);
    let res = std::panic::catch_unwind(|| {
        let ctx = crate::integrity_kdf::PersistentIntegrityContext {
            signing_pin_hex: pin,
            device_locked: device_locked != 0,
            boot_state: boot,
        };
        crate::integrity_kdf::derive_persistent_key(&ikm_bytes, &ctx, &dom)
            .map(|buf| buf.as_slice().to_vec())
    });
    match res {
        Ok(Ok(bytes)) => {
            let z = Zeroizing::new(bytes);
            to_java(&mut env, &z)
        }
        _ => std::ptr::null_mut(),
    }
}

/// Novel Idea #1 (Tier 2): Computes an ephemeral runtime verdict MAC bound to live binary/boot hashes.
#[no_mangle]
pub extern "system" fn Java_io_github_sc8z35a_daytool_pass_jni_PassNativeBridge_nativeComputeRuntimeVerdictMac<
    'l,
>(
    mut env: JNIEnv<'l>,
    _class: JClass<'l>,
    ikm: JByteArray<'l>,
    apk_hash: JString<'l>,
    boot_hash: JString<'l>,
    nonce: JString<'l>,
    payload: JByteArray<'l>,
) -> jbyteArray {
    let ikm_bytes = take_bytes(&mut env, &ikm);
    let payload_bytes = take_bytes(&mut env, &payload);
    let apk = jstr(&mut env, &apk_hash);
    let boot = jstr(&mut env, &boot_hash);
    let n = jstr(&mut env, &nonce);
    let res = std::panic::catch_unwind(|| {
        let ctx = crate::integrity_kdf::RuntimeIntegrityContext {
            apk_binary_hash_hex: apk,
            verified_boot_hash_hex: boot,
            session_nonce_hex: n,
        };
        crate::integrity_kdf::compute_runtime_verdict_mac(&ikm_bytes, &ctx, &payload_bytes)
    });
    match res {
        Ok(Ok(mac)) => to_java(&mut env, &mac),
        _ => std::ptr::null_mut(),
    }
}

/// Novel Idea #1 (Tier 2): Constant-time verification of a runtime verdict MAC.
#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub extern "system" fn Java_io_github_sc8z35a_daytool_pass_jni_PassNativeBridge_nativeVerifyRuntimeVerdictMac<
    'l,
>(
    mut env: JNIEnv<'l>,
    _class: JClass<'l>,
    ikm: JByteArray<'l>,
    apk_hash: JString<'l>,
    boot_hash: JString<'l>,
    nonce: JString<'l>,
    payload: JByteArray<'l>,
    expected_mac: JByteArray<'l>,
) -> jboolean {
    let ikm_bytes = take_bytes(&mut env, &ikm);
    let payload_bytes = take_bytes(&mut env, &payload);
    let mac_bytes = take_bytes(&mut env, &expected_mac);
    let apk = jstr(&mut env, &apk_hash);
    let boot = jstr(&mut env, &boot_hash);
    let n = jstr(&mut env, &nonce);
    let ok = std::panic::catch_unwind(|| {
        let ctx = crate::integrity_kdf::RuntimeIntegrityContext {
            apk_binary_hash_hex: apk,
            verified_boot_hash_hex: boot,
            session_nonce_hex: n,
        };
        crate::integrity_kdf::verify_runtime_verdict_mac(
            &ikm_bytes,
            &ctx,
            &payload_bytes,
            &mac_bytes,
        )
    })
    .unwrap_or(false);
    if ok {
        1
    } else {
        0
    }
}

/// Novel Idea #3 (L22): Appends a zero-PII, hash-chained, HMAC-authenticated Secua Z2 audit entry.
#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub extern "system" fn Java_io_github_sc8z35a_daytool_pass_jni_PassNativeBridge_nativeSecuaAuditAppend<
    'l,
>(
    mut env: JNIEnv<'l>,
    _class: JClass<'l>,
    path: JString<'l>,
    hmac_key: JByteArray<'l>,
    wall_ms: jlong,
    mono_ms: jlong,
    event_code: JString<'l>,
    severity: JString<'l>,
    layer: JString<'l>,
    detail: JString<'l>,
    pass_anchor: JString<'l>,
) -> jstring {
    let p = jstr(&mut env, &path);
    let key = take_bytes(&mut env, &hmac_key);
    let code = jstr(&mut env, &event_code);
    let sev = jstr(&mut env, &severity);
    let lyr = jstr(&mut env, &layer);
    let det = jstr(&mut env, &detail);
    let anchor = jstr(&mut env, &pass_anchor);
    let json = std::panic::catch_unwind(|| {
        match crate::audit_log::append_entry(
            std::path::Path::new(&p),
            &key,
            wall_ms,
            mono_ms,
            &code,
            &sev,
            &lyr,
            &det,
            &anchor,
        ) {
            Ok(entry) => serde_json::to_string(&entry).unwrap_or_else(|_| "{}".into()),
            Err(e) => {
                serde_json::json!({ "error": e.code(), "message": e.to_string() }).to_string()
            }
        }
    })
    .unwrap_or_else(|_| "{\"error\":\"panic\"}".into());
    to_jstring(&mut env, &json)
}

/// Novel Idea #3 (L22): Verifies the Secua Z2 audit chain and optional PASS cross-anchor.
#[no_mangle]
pub extern "system" fn Java_io_github_sc8z35a_daytool_pass_jni_PassNativeBridge_nativeSecuaAuditVerify<
    'l,
>(
    mut env: JNIEnv<'l>,
    _class: JClass<'l>,
    path: JString<'l>,
    hmac_key: JByteArray<'l>,
    min_seq: jlong,
    expected_pass_anchor: JString<'l>,
) -> jstring {
    let p = jstr(&mut env, &path);
    let key = take_bytes(&mut env, &hmac_key);
    let anchor = jstr(&mut env, &expected_pass_anchor);
    let json = std::panic::catch_unwind(|| {
        let min_opt = if min_seq > 0 {
            Some(min_seq as u64)
        } else {
            None
        };
        let anchor_opt = if anchor.trim().is_empty() {
            None
        } else {
            Some(anchor.as_str())
        };
        let report =
            crate::audit_log::verify_chain(std::path::Path::new(&p), &key, min_opt, anchor_opt);
        serde_json::to_string(&report).unwrap_or_else(|_| "{\"ok\":false}".into())
    })
    .unwrap_or_else(|_| "{\"ok\":false,\"breakReason\":\"panic\"}".into());
    to_jstring(&mut env, &json)
}

/// Cash Drive APP (Q21:A / Q28:A): stateless Argon2id + Dual-AEAD `.cdsave` snapshot seal.
/// Completely independent of Bucket PASS vault keys and state.
#[no_mangle]
pub extern "system" fn Java_io_github_sc8z35a_daytool_pass_jni_PassNativeBridge_nativeCashDriveSealSnapshot<
    'l,
>(
    mut env: JNIEnv<'l>,
    _class: JClass<'l>,
    entry_id: JString<'l>,
    passphrase: JByteArray<'l>,
    plaintext: JByteArray<'l>,
) -> jbyteArray {
    let id = jstr(&mut env, &entry_id);
    let pw = take_bytes(&mut env, &passphrase);
    let pt = take_bytes(&mut env, &plaintext);
    let out = frame(std::panic::catch_unwind(|| {
        crate::cash_drive_snapshot::seal_snapshot(&id, &pw, &pt)
    }));
    to_java(&mut env, &out)
}

/// Cash Drive APP (Q21:A / Q28:A): stateless Argon2id + Dual-AEAD `.cdsave` snapshot open.
#[no_mangle]
pub extern "system" fn Java_io_github_sc8z35a_daytool_pass_jni_PassNativeBridge_nativeCashDriveOpenSnapshot<
    'l,
>(
    mut env: JNIEnv<'l>,
    _class: JClass<'l>,
    expected_entry_id: JString<'l>,
    passphrase: JByteArray<'l>,
    container: JByteArray<'l>,
) -> jbyteArray {
    let expected = jstr(&mut env, &expected_entry_id);
    let pw = take_bytes(&mut env, &passphrase);
    let raw = take_bytes(&mut env, &container);
    let out = frame(std::panic::catch_unwind(|| {
        crate::cash_drive_snapshot::open_snapshot(&expected, &pw, &raw).map(|(_id, bytes)| bytes)
    }));
    to_java(&mut env, &out)
}

/// Keeps `jobjectArray` referenced for signatures generated by tools.
#[allow(dead_code)]
type ObjectArray = jobjectArray;
