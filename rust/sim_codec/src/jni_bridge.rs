//! Panic-safe Android JNI bridge for `libsim_codec.so` (feature `android-jni`).

#[cfg(feature = "android-jni")]
mod android {
    use std::panic::{catch_unwind, AssertUnwindSafe};

    use jni::objects::{JByteArray, JClass, JString};
    use jni::sys::{jboolean, jint, JNI_FALSE, JNI_TRUE};
    use jni::JNIEnv;
    use zeroize::Zeroizing;

    use crate::export::{encode_png_rgba, MAX_EXPORT_DIM};
    use crate::schema::{quarantine_blueprint_json, MAX_BLUEPRINT_JSON_BYTES};
    use crate::signing::constant_time_sha256_hex_eq;
    use crate::vault::{seal_pipeline_cache, verify_pipeline_cache, MAX_PIPELINE_CACHE_BYTES};

    const MAX_IKM_BYTES: usize = 4_096;
    // magic(5) + ver(1) + uuid(16) + vid(4) + did(4) + drv(4) + len(4) + hmac(32)
    const PCACHE_ENVELOPE_OVERHEAD: usize = 70;

    fn clear_pending_exception(env: &mut JNIEnv<'_>) {
        if env.exception_check().unwrap_or(false) {
            let _ = env.exception_clear();
        }
    }

    fn checked_byte_array<'local>(
        env: &mut JNIEnv<'local>,
        arr: &JByteArray<'local>,
        min_len: usize,
        max_len: usize,
    ) -> Option<Vec<u8>> {
        if arr.is_null() {
            return None;
        }
        let len = env.get_array_length(arr).ok()?;
        let len_usize = usize::try_from(len).ok()?;
        if len_usize < min_len || len_usize > max_len {
            return None;
        }
        let mut raw_i8: Vec<i8> = Vec::new();
        raw_i8.try_reserve_exact(len_usize).ok()?;
        raw_i8.resize(len_usize, 0);
        if len_usize > 0 {
            env.get_byte_array_region(arr, 0, &mut raw_i8).ok()?;
        }
        let mut out: Vec<u8> = Vec::new();
        out.try_reserve_exact(len_usize).ok()?;
        out.extend(raw_i8.into_iter().map(|b| b as u8));
        Some(out)
    }

    fn checked_secret_byte_array<'local>(
        env: &mut JNIEnv<'local>,
        arr: &JByteArray<'local>,
        min_len: usize,
        max_len: usize,
    ) -> Option<Zeroizing<Vec<u8>>> {
        if arr.is_null() {
            return None;
        }
        let len = env.get_array_length(arr).ok()?;
        let len_usize = usize::try_from(len).ok()?;
        if len_usize < min_len || len_usize > max_len {
            return None;
        }
        let mut raw_i8 = Zeroizing::new(Vec::<i8>::new());
        raw_i8.try_reserve_exact(len_usize).ok()?;
        raw_i8.resize(len_usize, 0);
        if len_usize > 0 {
            env.get_byte_array_region(arr, 0, &mut raw_i8).ok()?;
        }
        let mut out = Zeroizing::new(Vec::<u8>::new());
        out.try_reserve_exact(len_usize).ok()?;
        out.extend(raw_i8.iter().map(|&b| b as u8));
        Some(out)
    }

    fn check_utf_string_len<'local>(
        env: &JNIEnv<'local>,
        s: &JString<'local>,
        min_len: usize,
        max_len: usize,
    ) -> bool {
        if s.is_null() {
            return false;
        }
        // SAFETY: `s` is verified non-null and `env` is a valid active JNIEnv pointer.
        let raw_env = env.get_raw();
        let len = unsafe {
            let vtable = *raw_env;
            let Some(get_utf_len) = (*vtable).GetStringUTFLength else {
                return false;
            };
            get_utf_len(raw_env, s.as_raw())
        };
        usize::try_from(len).is_ok_and(|n| (min_len..=max_len).contains(&n))
    }

    #[no_mangle]
    pub extern "system" fn Java_io_github_sc8z35a_daytool_simbench_SimNativeBridge_nativeQuarantineBlueprintJson<
        'local,
    >(
        mut env: JNIEnv<'local>,
        _class: JClass<'local>,
        raw_json: JByteArray<'local>,
    ) -> JByteArray<'local> {
        let res = catch_unwind(AssertUnwindSafe(|| -> Option<JByteArray<'local>> {
            if env.exception_check().unwrap_or(true) {
                return None;
            }
            let bytes = checked_byte_array(&mut env, &raw_json, 1, MAX_BLUEPRINT_JSON_BYTES)?;
            let report = quarantine_blueprint_json(&bytes).ok()?;
            if report.sha256_hex.len() != 64 {
                return None;
            }
            // Prefix: [signed_verified: u8][sha256_ascii: 64B][sbir_bytes...]
            let total = 1usize
                .checked_add(64)?
                .checked_add(report.sbir_bytes.len())?;
            let mut out = Vec::new();
            out.try_reserve_exact(total).ok()?;
            out.push(u8::from(report.signed_verified));
            out.extend_from_slice(report.sha256_hex.as_bytes());
            out.extend_from_slice(&report.sbir_bytes);
            env.byte_array_from_slice(&out).ok()
        }));
        match res {
            Ok(Some(arr)) => arr,
            _ => {
                clear_pending_exception(&mut env);
                JByteArray::default()
            }
        }
    }

    #[no_mangle]
    pub extern "system" fn Java_io_github_sc8z35a_daytool_simbench_SimNativeBridge_nativeConstantTimeSha256Eq<
        'local,
    >(
        mut env: JNIEnv<'local>,
        _class: JClass<'local>,
        a: JString<'local>,
        b: JString<'local>,
    ) -> jboolean {
        let res = catch_unwind(AssertUnwindSafe(|| -> bool {
            if env.exception_check().unwrap_or(true) {
                return false;
            }
            if !check_utf_string_len(&env, &a, 64, 128) || !check_utf_string_len(&env, &b, 64, 128)
            {
                return false;
            }
            let Ok(sa) = env.get_string(&a) else {
                return false;
            };
            let Ok(sb) = env.get_string(&b) else {
                return false;
            };
            let (Ok(str_a), Ok(str_b)) = (sa.to_str(), sb.to_str()) else {
                return false;
            };
            constant_time_sha256_hex_eq(str_a, str_b)
        }));
        match res {
            Ok(true) => JNI_TRUE,
            _ => {
                clear_pending_exception(&mut env);
                JNI_FALSE
            }
        }
    }

    #[no_mangle]
    pub extern "system" fn Java_io_github_sc8z35a_daytool_simbench_SimNativeBridge_nativeEncodePngRgba<
        'local,
    >(
        mut env: JNIEnv<'local>,
        _class: JClass<'local>,
        width: jint,
        height: jint,
        rgba: JByteArray<'local>,
    ) -> JByteArray<'local> {
        let res = catch_unwind(AssertUnwindSafe(|| -> Option<JByteArray<'local>> {
            if env.exception_check().unwrap_or(true) {
                return None;
            }
            let w = u32::try_from(width).ok()?;
            let h = u32::try_from(height).ok()?;
            if w == 0 || h == 0 || w > MAX_EXPORT_DIM || h > MAX_EXPORT_DIM {
                return None;
            }
            let expected = (w as usize).checked_mul(h as usize)?.checked_mul(4)?;
            let buf = checked_byte_array(&mut env, &rgba, expected, expected)?;
            let png = encode_png_rgba(w, h, &buf).ok()?;
            env.byte_array_from_slice(&png).ok()
        }));
        match res {
            Ok(Some(arr)) => arr,
            _ => {
                clear_pending_exception(&mut env);
                JByteArray::default()
            }
        }
    }

    #[no_mangle]
    pub extern "system" fn Java_io_github_sc8z35a_daytool_simbench_SimNativeBridge_nativeSealPipelineCache<
        'local,
    >(
        mut env: JNIEnv<'local>,
        _class: JClass<'local>,
        ikm: JByteArray<'local>,
        uuid: JByteArray<'local>,
        vendor_id: jint,
        device_id: jint,
        driver_version: jint,
        raw_cache: JByteArray<'local>,
    ) -> JByteArray<'local> {
        let res = catch_unwind(AssertUnwindSafe(|| -> Option<JByteArray<'local>> {
            if env.exception_check().unwrap_or(true) {
                return None;
            }
            let ikm_b = checked_secret_byte_array(&mut env, &ikm, 32, MAX_IKM_BYTES)?;
            let uuid_b = checked_byte_array(&mut env, &uuid, 16, 16)?;
            let raw_b = checked_byte_array(&mut env, &raw_cache, 1, MAX_PIPELINE_CACHE_BYTES)?;
            let uuid_arr: [u8; 16] = uuid_b.try_into().ok()?;
            let sealed = seal_pipeline_cache(
                &ikm_b,
                &uuid_arr,
                vendor_id as u32,
                device_id as u32,
                driver_version as u32,
                &raw_b,
            )
            .ok()?;
            env.byte_array_from_slice(&sealed).ok()
        }));
        match res {
            Ok(Some(arr)) => arr,
            _ => {
                clear_pending_exception(&mut env);
                JByteArray::default()
            }
        }
    }

    #[no_mangle]
    pub extern "system" fn Java_io_github_sc8z35a_daytool_simbench_SimNativeBridge_nativeVerifyPipelineCache<
        'local,
    >(
        mut env: JNIEnv<'local>,
        _class: JClass<'local>,
        ikm: JByteArray<'local>,
        uuid: JByteArray<'local>,
        vendor_id: jint,
        device_id: jint,
        driver_version: jint,
        sealed: JByteArray<'local>,
    ) -> JByteArray<'local> {
        let res = catch_unwind(AssertUnwindSafe(|| -> Option<JByteArray<'local>> {
            if env.exception_check().unwrap_or(true) {
                return None;
            }
            let ikm_b = checked_secret_byte_array(&mut env, &ikm, 32, MAX_IKM_BYTES)?;
            let uuid_b = checked_byte_array(&mut env, &uuid, 16, 16)?;
            let max_sealed = MAX_PIPELINE_CACHE_BYTES.checked_add(PCACHE_ENVELOPE_OVERHEAD)?;
            let sealed_b =
                checked_byte_array(&mut env, &sealed, PCACHE_ENVELOPE_OVERHEAD + 1, max_sealed)?;
            let uuid_arr: [u8; 16] = uuid_b.try_into().ok()?;
            let raw = verify_pipeline_cache(
                &ikm_b,
                &uuid_arr,
                vendor_id as u32,
                device_id as u32,
                driver_version as u32,
                &sealed_b,
            )
            .ok()?;
            env.byte_array_from_slice(&raw).ok()
        }));
        match res {
            Ok(Some(arr)) => arr,
            _ => {
                clear_pending_exception(&mut env);
                JByteArray::default()
            }
        }
    }
}
