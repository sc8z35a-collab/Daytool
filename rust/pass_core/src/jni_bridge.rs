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

/// Copies a Java byte array and overwrites the Java copy with zeros.
fn take_bytes(env: &mut JNIEnv, arr: &JByteArray) -> Zeroizing<Vec<u8>> {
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

fn take_array(env: &mut JNIEnv, arr: &JObjectArray) -> Vec<Zeroizing<Vec<u8>>> {
    if arr.is_null() {
        return Vec::new();
    }
    let n = env.get_array_length(arr).unwrap_or(0);
    let mut out = Vec::with_capacity(n.max(0) as usize);
    for i in 0..n {
        let obj = env
            .get_object_array_element(arr, i)
            .unwrap_or(JObject::null());
        let ba = JByteArray::from(obj);
        out.push(take_bytes(env, &ba));
        let _ = env.delete_local_ref(ba);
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
    env: JNIEnv<'l>,
    _class: JClass<'l>,
) -> jstring {
    env.new_string(crate::VERSION)
        .map(|s| s.into_raw())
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
    let method = jstr(&mut env, &method);
    let json = jstr(&mut env, &json);
    let bins = take_array(&mut env, &bins);
    let out = frame(dispatch(&method, &json, &bins));
    to_java(&mut env, &out)
}

/// Synchronous lock used by the instant-lock hooks (onPause, focus loss, screen off...).
#[no_mangle]
pub extern "system" fn Java_io_github_sc8z35a_daytool_pass_jni_PassNativeBridge_nativeLockAndZeroize<
    'l,
>(
    env: JNIEnv<'l>,
    _class: JClass<'l>,
) -> jstring {
    let res = std::panic::catch_unwind(api::lock)
        .map(|v| v.to_string())
        .unwrap_or_else(|_| "{}".into());
    env.new_string(res)
        .map(|s| s.into_raw())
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

/// Media playback: decrypts `size` bytes at `position` into `buffer[offset..]`.
/// Returns the byte count, 0 at end of stream, -1 when the stream is closed / locked.
#[no_mangle]
pub extern "system" fn Java_io_github_sc8z35a_daytool_pass_jni_PassNativeBridge_nativeDecryptMediaRange<
    'l,
>(
    env: JNIEnv<'l>,
    _class: JClass<'l>,
    handle: jlong,
    position: jlong,
    buffer: JByteArray<'l>,
    offset: jint,
    size: jint,
) -> jint {
    if position < 0 || offset < 0 || size <= 0 {
        return if size == 0 { 0 } else { -1 };
    }
    let len = env.get_array_length(&buffer).unwrap_or(0);
    if offset.checked_add(size).map(|e| e > len).unwrap_or(true) {
        return -1;
    }
    let mut tmp = Zeroizing::new(vec![0u8; size as usize]);
    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        api::stream_read(handle as u64, position as u64, &mut tmp)
    }));
    match res {
        Ok(Ok(n)) => {
            // SAFETY: u8 and i8 have the same size and alignment.
            let as_i8 = unsafe { std::slice::from_raw_parts(tmp.as_ptr() as *const i8, n) };
            if env.set_byte_array_region(&buffer, offset, as_i8).is_err() {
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
    std::panic::catch_unwind(|| api::stream_size(handle as u64))
        .ok()
        .and_then(|r| r.ok())
        .map(|v| v as jlong)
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
    env.new_string(res)
        .map(|s| s.into_raw())
        .unwrap_or(std::ptr::null_mut())
}

/// Keeps `jobjectArray` referenced for signatures generated by tools.
#[allow(dead_code)]
type ObjectArray = jobjectArray;
