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
            let total = match v.len().checked_add(1) {
                Some(n) => n,
                None => {
                    out.push(1);
                    out.extend_from_slice(
                        br#"{"code":"invalid_input","message":"response too large"}"#,
                    );
                    return out;
                }
            };
            if out.try_reserve_exact(total).is_err() {
                out.push(1);
                out.extend_from_slice(br#"{"code":"oom","message":"allocation failed"}"#);
                return out;
            }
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
const MAX_JNI_STR_BYTES: usize = 4 * 1024 * 1024;
const MAX_JNI_ARRAY_LEN: usize = 1024;
const MAX_MEDIA_RANGE_BYTES: usize = 16 * 1024 * 1024;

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

fn to_jstring(env: &mut JNIEnv, s: &str) -> jstring {
    clear_exception(env);
    match env.new_string(s) {
        Ok(js) => js.into_raw(),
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
    // Bound JVM string length before allocating native memory (allow 2x slack for Modified UTF-8
    // surrogate pairs, then enforce exact UTF-8 byte length below).
    let raw_utf_len = unsafe {
        let raw_env = env.get_raw();
        let vtable = *raw_env;
        let Some(get_utf_len) = (*vtable).GetStringUTFLength else {
            return Err(PassError::InvalidInput(
                "jni string length unavailable".into(),
            ));
        };
        get_utf_len(raw_env, s.as_raw())
    };
    if raw_utf_len < 0 || (raw_utf_len as usize) > max_bytes.saturating_mul(2) {
        clear_exception(env);
        return Err(PassError::InvalidInput("jni string exceeds limit".into()));
    }
    match env.get_string(s) {
        Ok(j) => {
            let bytes = j.to_bytes();
            if bytes.len() > max_bytes {
                return Err(PassError::InvalidInput("jni string exceeds limit".into()));
            }
            let out: String = j.into();
            if out.len() > max_bytes {
                return Err(PassError::InvalidInput("jni string exceeds limit".into()));
            }
            Ok(out)
        }
        Err(_) => {
            clear_exception(env);
            Err(PassError::InvalidInput("jni string read failed".into()))
        }
    }
}

fn wipe_java_bytes(env: &mut JNIEnv, arr: &JByteArray, len: usize) {
    let zeros = [0i8; 4096];
    let mut off = 0usize;
    while off < len {
        let chunk = (len - off).min(zeros.len());
        let Ok(off_i32) = jint::try_from(off) else {
            break;
        };
        if env
            .set_byte_array_region(arr, off_i32, &zeros[..chunk])
            .is_err()
        {
            clear_exception(env);
            break;
        }
        off += chunk;
    }
}

/// Copies a Java byte array and ALWAYS overwrites the Java copy with zeros in bounded chunks,
/// even when the length exceeds [`MAX_JNI_BYTES`] or conversion fails.
fn take_bytes(env: &mut JNIEnv, arr: &JByteArray) -> Result<Zeroizing<Vec<u8>>> {
    if arr.is_null() {
        return Ok(Zeroizing::new(Vec::new()));
    }
    let len = match env.get_array_length(arr) {
        Ok(n) if n > 0 => n as usize,
        Ok(_) => return Ok(Zeroizing::new(Vec::new())),
        Err(_) => {
            clear_exception(env);
            return Err(PassError::InvalidInput("jni array length failed".into()));
        }
    };
    if len > MAX_JNI_BYTES {
        wipe_java_bytes(env, arr, len);
        return Err(PassError::InvalidInput(
            "jni byte array exceeds limit".into(),
        ));
    }
    let v = match env.convert_byte_array(arr) {
        Ok(bytes) => Zeroizing::new(bytes),
        Err(_) => {
            clear_exception(env);
            wipe_java_bytes(env, arr, len);
            return Err(PassError::InvalidInput("jni byte array read failed".into()));
        }
    };
    wipe_java_bytes(env, arr, v.len());
    Ok(v)
}

fn take_array(env: &mut JNIEnv, arr: &JObjectArray) -> Result<Vec<Zeroizing<Vec<u8>>>> {
    if arr.is_null() {
        return Ok(Vec::new());
    }
    let raw_len = match env.get_array_length(arr) {
        Ok(len) if len > 0 => len as usize,
        Ok(_) => return Ok(Vec::new()),
        Err(_) => {
            clear_exception(env);
            return Err(PassError::InvalidInput(
                "jni object array length failed".into(),
            ));
        }
    };
    let byte_arr_cls = match env.find_class("[B") {
        Ok(c) => c,
        Err(_) => {
            clear_exception(env);
            return Err(PassError::InvalidInput(
                "jni byte array class lookup failed".into(),
            ));
        }
    };
    let too_many = raw_len > MAX_JNI_ARRAY_LEN;
    let scan_len = raw_len.min(MAX_JNI_ARRAY_LEN);
    let mut out = if too_many {
        Vec::new()
    } else {
        Vec::with_capacity(scan_len)
    };
    let mut first_err: Option<PassError> = if too_many {
        Some(PassError::InvalidInput(
            "jni object array exceeds limit".into(),
        ))
    } else {
        None
    };

    for i in 0..scan_len {
        let Ok(idx) = jint::try_from(i) else {
            break;
        };
        let obj = match env.get_object_array_element(arr, idx) {
            Ok(o) => o,
            Err(_) => {
                clear_exception(env);
                if first_err.is_none() {
                    first_err = Some(PassError::InvalidInput(
                        "jni object array element failed".into(),
                    ));
                }
                JObject::null()
            }
        };
        if !obj.is_null() {
            match env.is_instance_of(&obj, &byte_arr_cls) {
                Ok(true) => {}
                Ok(false) | Err(_) => {
                    clear_exception(env);
                    if first_err.is_none() {
                        first_err = Some(PassError::InvalidInput(
                            "jni object array element is not byte[]".into(),
                        ));
                    }
                    if env.delete_local_ref(obj).is_err() {
                        clear_exception(env);
                    }
                    continue;
                }
            }
        }
        let ba = JByteArray::from(obj);
        if first_err.is_some() {
            if !ba.is_null() {
                if let Ok(blen) = env.get_array_length(&ba) {
                    if blen > 0 {
                        wipe_java_bytes(env, &ba, (blen as usize).min(MAX_JNI_BYTES));
                    }
                } else {
                    clear_exception(env);
                }
            }
        } else {
            match take_bytes(env, &ba) {
                Ok(bytes) => out.push(bytes),
                Err(e) => {
                    first_err = Some(e);
                }
            }
        }
        if env.delete_local_ref(ba).is_err() {
            clear_exception(env);
        }
    }
    if env.delete_local_ref(byte_arr_cls).is_err() {
        clear_exception(env);
    }
    if let Some(e) = first_err {
        return Err(e);
    }
    Ok(out)
}

fn dispatch(method: &str, json: &str, bins: &[Zeroizing<Vec<u8>>]) -> Result<Vec<u8>> {
    let refs: Vec<&[u8]> = bins.iter().map(|b| b.as_slice()).collect();
    api::call(method, json, &refs)
}

fn run_framed<'l, F>(env: &mut JNIEnv<'l>, f: F) -> jbyteArray
where
    F: FnOnce(&mut JNIEnv<'l>) -> Result<Vec<u8>>,
{
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(env)));
        if res.is_err() {
            clear_exception(env);
        }
        let out = frame(res);
        to_java(env, &out)
    }))
    .unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "system" fn Java_io_github_sc8z35a_daytool_pass_jni_PassNativeBridge_nativeVersion<
    'l,
>(
    mut env: JNIEnv<'l>,
    _class: JClass<'l>,
) -> jstring {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        to_jstring(&mut env, crate::VERSION)
    }))
    .unwrap_or(std::ptr::null_mut())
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
    run_framed(&mut env, |env| {
        let bins = take_array(env, &bins)?;
        let method = jstr_bounded(env, &method, 128)?;
        let json = Zeroizing::new(jstr_bounded(env, &json, MAX_JNI_STR_BYTES)?);
        dispatch(&method, &json, &bins)
    })
}

/// Synchronous lock used by the instant-lock hooks (onPause, focus loss, screen off...).
#[no_mangle]
pub extern "system" fn Java_io_github_sc8z35a_daytool_pass_jni_PassNativeBridge_nativeLockAndZeroize<
    'l,
>(
    mut env: JNIEnv<'l>,
    _class: JClass<'l>,
) -> jstring {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let res = std::panic::catch_unwind(api::lock)
            .map(|v| v.to_string())
            .unwrap_or_else(|_| "{}".into());
        to_jstring(&mut env, &res)
    }))
    .unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "system" fn Java_io_github_sc8z35a_daytool_pass_jni_PassNativeBridge_nativeEvaluatePassword<
    'l,
>(
    mut env: JNIEnv<'l>,
    _class: JClass<'l>,
    password: JByteArray<'l>,
) -> jbyteArray {
    run_framed(&mut env, |env| {
        let pw = take_bytes(env, &password)?;
        dispatch("evaluatePassword", "", &[pw])
    })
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
    run_framed(&mut env, |env| {
        let bins = take_array(env, &bins)?;
        let method = if recovery != 0 {
            "vaultUnlockRecovery"
        } else {
            "vaultUnlock"
        };
        dispatch(method, "", &bins)
    })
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
    run_framed(&mut env, |env| {
        let id = jstr_bounded(env, &job_id, 256)?;
        let args = serde_json::json!({ "jobId": id }).to_string();
        dispatch("importRun", &args, &[])
    })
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
    run_framed(&mut env, |env| {
        let ckp = take_bytes(env, &checkpoint);
        let th = take_bytes(env, &thumb);
        let ckp = ckp?;
        let th = th?;
        dispatch("resumePrepare", "", &[ckp, th])
    })
}

#[no_mangle]
pub extern "system" fn Java_io_github_sc8z35a_daytool_pass_jni_PassNativeBridge_nativeDiscardResumeCheckpoint<
    'l,
>(
    mut env: JNIEnv<'l>,
    _class: JClass<'l>,
    item_id: JString<'l>,
) -> jbyteArray {
    run_framed(&mut env, |env| {
        let id = jstr_bounded(env, &item_id, 256)?;
        let args = serde_json::json!({ "itemId": id }).to_string();
        dispatch("resumeDiscard", &args, &[])
    })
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
    run_framed(&mut env, |env| {
        let ckps = take_array(env, &checkpoints)?;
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
    })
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
    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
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
        let mut tmp_vec = Vec::new();
        if tmp_vec.try_reserve_exact(read_size).is_err() {
            return -1;
        }
        tmp_vec.resize(read_size, 0u8);
        let mut tmp = Zeroizing::new(tmp_vec);
        match api::stream_read(handle as u64, position as u64, &mut tmp) {
            Ok(n) => {
                if n > read_size {
                    return -1;
                }
                let Ok(n_i32) = jint::try_from(n) else {
                    return -1;
                };
                // SAFETY: u8 and i8 have the same size and alignment.
                let as_i8 = unsafe { std::slice::from_raw_parts(tmp.as_ptr() as *const i8, n) };
                if env.set_byte_array_region(&buffer, offset, as_i8).is_err() {
                    clear_exception(&mut env);
                    return -1;
                }
                n_i32
            }
            Err(_) => -1,
        }
    }));
    match res {
        Ok(v) => v,
        Err(_) => {
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                clear_exception(&mut env);
            }));
            -1
        }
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
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| -> Result<String> {
            let apk = jstr_bounded(&mut env, &apk_path, 4096)?;
            let apk_opt = (!apk.trim().is_empty()).then_some(apk.as_str());
            let args = serde_json::json!({ "apkPath": apk_opt, "harden": harden != 0 }).to_string();
            let v = api::call("antiTamper", &args, &[])?;
            Ok(String::from_utf8_lossy(&v).into_owned())
        }))
        .ok()
        .and_then(|r| r.ok())
        .unwrap_or_else(|| {
            clear_exception(&mut env);
            "{\"errors\":[\"native check failed\"]}".into()
        });
        to_jstring(&mut env, &res)
    }))
    .unwrap_or(std::ptr::null_mut())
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
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(
            || -> Result<Zeroizing<Vec<u8>>> {
                let ikm_bytes = take_bytes(&mut env, &ikm)?;
                let pin = jstr_bounded(&mut env, &signing_pin, 512)?;
                let boot = jstr_bounded(&mut env, &boot_state, 128)?;
                let dom = jstr_bounded(&mut env, &domain, 256)?;
                let ctx = crate::integrity_kdf::PersistentIntegrityContext {
                    signing_pin_hex: pin,
                    device_locked: device_locked != 0,
                    boot_state: boot,
                };
                crate::integrity_kdf::derive_persistent_key(&ikm_bytes, &ctx, &dom)
                    .map(|buf| Zeroizing::new(buf.as_slice().to_vec()))
            },
        ));
        match res {
            Ok(Ok(z)) => to_java(&mut env, &z),
            _ => {
                clear_exception(&mut env);
                std::ptr::null_mut()
            }
        }
    }))
    .unwrap_or(std::ptr::null_mut())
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
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| -> Result<[u8; 32]> {
            let ikm_res = take_bytes(&mut env, &ikm);
            let payload_res = take_bytes(&mut env, &payload);
            let ikm_bytes = ikm_res?;
            let payload_bytes = payload_res?;
            let apk = jstr_bounded(&mut env, &apk_hash, 512)?;
            let boot = jstr_bounded(&mut env, &boot_hash, 512)?;
            let n = jstr_bounded(&mut env, &nonce, 512)?;
            let ctx = crate::integrity_kdf::RuntimeIntegrityContext {
                apk_binary_hash_hex: apk,
                verified_boot_hash_hex: boot,
                session_nonce_hex: n,
            };
            crate::integrity_kdf::compute_runtime_verdict_mac(&ikm_bytes, &ctx, &payload_bytes)
        }));
        match res {
            Ok(Ok(mac)) => to_java(&mut env, &mac),
            _ => {
                clear_exception(&mut env);
                std::ptr::null_mut()
            }
        }
    }))
    .unwrap_or(std::ptr::null_mut())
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
    let ok = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| -> Result<bool> {
            let ikm_res = take_bytes(&mut env, &ikm);
            let payload_res = take_bytes(&mut env, &payload);
            let mac_res = take_bytes(&mut env, &expected_mac);
            let ikm_bytes = ikm_res?;
            let payload_bytes = payload_res?;
            let mac_bytes = mac_res?;
            let apk = jstr_bounded(&mut env, &apk_hash, 512)?;
            let boot = jstr_bounded(&mut env, &boot_hash, 512)?;
            let n = jstr_bounded(&mut env, &nonce, 512)?;
            let ctx = crate::integrity_kdf::RuntimeIntegrityContext {
                apk_binary_hash_hex: apk,
                verified_boot_hash_hex: boot,
                session_nonce_hex: n,
            };
            Ok(crate::integrity_kdf::verify_runtime_verdict_mac(
                &ikm_bytes,
                &ctx,
                &payload_bytes,
                &mac_bytes,
            ))
        }));
        match res {
            Ok(Ok(v)) => v,
            _ => {
                clear_exception(&mut env);
                false
            }
        }
    }))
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
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let json = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let res = (|| -> Result<crate::audit_log::SecuaAuditEntry> {
                let key = take_bytes(&mut env, &hmac_key)?;
                let p = jstr_bounded(&mut env, &path, 4096)?;
                let code = jstr_bounded(&mut env, &event_code, 128)?;
                let sev = jstr_bounded(&mut env, &severity, 128)?;
                let lyr = jstr_bounded(&mut env, &layer, 128)?;
                let det = Zeroizing::new(jstr_bounded(&mut env, &detail, 4096)?);
                let anchor = jstr_bounded(&mut env, &pass_anchor, 512)?;
                crate::audit_log::append_entry(
                    std::path::Path::new(&p),
                    &key,
                    wall_ms,
                    mono_ms,
                    &code,
                    &sev,
                    &lyr,
                    &det,
                    &anchor,
                )
            })();
            match res {
                Ok(entry) => serde_json::to_string(&entry).unwrap_or_else(|_| "{}".into()),
                Err(e) => {
                    serde_json::json!({ "error": e.code(), "message": e.to_string() }).to_string()
                }
            }
        }))
        .unwrap_or_else(|_| {
            clear_exception(&mut env);
            "{\"error\":\"panic\"}".into()
        });
        to_jstring(&mut env, &json)
    }))
    .unwrap_or(std::ptr::null_mut())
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
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let json = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let key = match take_bytes(&mut env, &hmac_key) {
                Ok(k) => k,
                Err(_) => {
                    return "{\"ok\":false,\"breakReason\":\"invalid_hmac_key\"}".to_string();
                }
            };
            let p = match jstr_bounded(&mut env, &path, 4096) {
                Ok(v) => v,
                Err(_) => return "{\"ok\":false,\"breakReason\":\"invalid_path\"}".to_string(),
            };
            let anchor = match jstr_bounded(&mut env, &expected_pass_anchor, 512) {
                Ok(v) => v,
                Err(_) => return "{\"ok\":false,\"breakReason\":\"invalid_anchor\"}".to_string(),
            };
            if min_seq < 0 {
                return "{\"ok\":false,\"breakReason\":\"invalid_min_seq\"}".to_string();
            }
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
        }))
        .unwrap_or_else(|_| {
            clear_exception(&mut env);
            "{\"ok\":false,\"breakReason\":\"panic\"}".into()
        });
        to_jstring(&mut env, &json)
    }))
    .unwrap_or(std::ptr::null_mut())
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
    run_framed(&mut env, |env| {
        let pw_res = take_bytes(env, &passphrase);
        let pt_res = take_bytes(env, &plaintext);
        let pw = pw_res?;
        let pt = pt_res?;
        let id = jstr_bounded(env, &entry_id, 256)?;
        crate::cash_drive_snapshot::seal_snapshot(&id, &pw, &pt)
    })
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
    run_framed(&mut env, |env| {
        let pw_res = take_bytes(env, &passphrase);
        let raw_res = take_bytes(env, &container);
        let pw = pw_res?;
        let raw = raw_res?;
        let expected = jstr_bounded(env, &expected_entry_id, 256)?;
        crate::cash_drive_snapshot::open_snapshot(&expected, &pw, &raw).map(|(_id, bytes)| bytes)
    })
}

/// Keeps `jobjectArray` referenced for signatures generated by tools.
#[allow(dead_code)]
type ObjectArray = jobjectArray;
