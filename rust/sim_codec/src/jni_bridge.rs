//! Panic-safe Android JNI bridge for `libsim_codec.so` (feature `android-jni`).

#[cfg(feature = "android-jni")]
mod android {
    use std::panic::{catch_unwind, AssertUnwindSafe};

    use jni::objects::{JByteArray, JClass, JString};
    use jni::sys::{jboolean, jint, JNI_FALSE, JNI_TRUE};
    use jni::JNIEnv;

    use crate::export::encode_png_rgba;
    use crate::schema::quarantine_blueprint_json;
    use crate::signing::constant_time_sha256_hex_eq;
    use crate::vault::{seal_pipeline_cache, verify_pipeline_cache};

    #[no_mangle]
    pub extern "system" fn Java_io_github_sc8z35a_daytool_simbench_SimNativeBridge_nativeQuarantineBlueprintJson<
        'local,
    >(
        env: JNIEnv<'local>,
        _class: JClass<'local>,
        raw_json: JByteArray<'local>,
    ) -> JByteArray<'local> {
        let res = catch_unwind(AssertUnwindSafe(|| -> Option<JByteArray<'local>> {
            let bytes = env.convert_byte_array(raw_json).ok()?;
            let report = quarantine_blueprint_json(&bytes).ok()?;
            // Prefix: [signed_verified: u8][sha256_ascii: 64B][sbir_bytes...]
            let mut out = Vec::with_capacity(1 + 64 + report.sbir_bytes.len());
            out.push(u8::from(report.signed_verified));
            out.extend_from_slice(report.sha256_hex.as_bytes());
            out.extend_from_slice(&report.sbir_bytes);
            env.byte_array_from_slice(&out).ok()
        }));
        match res {
            Ok(Some(arr)) => arr,
            _ => JByteArray::default(),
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
            let Ok(sa) = env.get_string(&a) else {
                return false;
            };
            let Ok(sb) = env.get_string(&b) else {
                return false;
            };
            constant_time_sha256_hex_eq(sa.to_str().unwrap_or(""), sb.to_str().unwrap_or(""))
        }));
        match res {
            Ok(true) => JNI_TRUE,
            _ => JNI_FALSE,
        }
    }

    #[no_mangle]
    pub extern "system" fn Java_io_github_sc8z35a_daytool_simbench_SimNativeBridge_nativeEncodePngRgba<
        'local,
    >(
        env: JNIEnv<'local>,
        _class: JClass<'local>,
        width: jint,
        height: jint,
        rgba: JByteArray<'local>,
    ) -> JByteArray<'local> {
        let res = catch_unwind(AssertUnwindSafe(|| -> Option<JByteArray<'local>> {
            if width <= 0 || height <= 0 {
                return None;
            }
            let buf = env.convert_byte_array(rgba).ok()?;
            let png = encode_png_rgba(width as u32, height as u32, &buf).ok()?;
            env.byte_array_from_slice(&png).ok()
        }));
        match res {
            Ok(Some(arr)) => arr,
            _ => JByteArray::default(),
        }
    }

    #[no_mangle]
    pub extern "system" fn Java_io_github_sc8z35a_daytool_simbench_SimNativeBridge_nativeSealPipelineCache<
        'local,
    >(
        env: JNIEnv<'local>,
        _class: JClass<'local>,
        ikm: JByteArray<'local>,
        uuid: JByteArray<'local>,
        vendor_id: jint,
        device_id: jint,
        driver_version: jint,
        raw_cache: JByteArray<'local>,
    ) -> JByteArray<'local> {
        let res = catch_unwind(AssertUnwindSafe(|| -> Option<JByteArray<'local>> {
            let ikm_b = env.convert_byte_array(ikm).ok()?;
            let uuid_b = env.convert_byte_array(uuid).ok()?;
            let raw_b = env.convert_byte_array(raw_cache).ok()?;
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
            _ => JByteArray::default(),
        }
    }

    #[no_mangle]
    pub extern "system" fn Java_io_github_sc8z35a_daytool_simbench_SimNativeBridge_nativeVerifyPipelineCache<
        'local,
    >(
        env: JNIEnv<'local>,
        _class: JClass<'local>,
        ikm: JByteArray<'local>,
        uuid: JByteArray<'local>,
        vendor_id: jint,
        device_id: jint,
        driver_version: jint,
        sealed: JByteArray<'local>,
    ) -> JByteArray<'local> {
        let res = catch_unwind(AssertUnwindSafe(|| -> Option<JByteArray<'local>> {
            let ikm_b = env.convert_byte_array(ikm).ok()?;
            let uuid_b = env.convert_byte_array(uuid).ok()?;
            let sealed_b = env.convert_byte_array(sealed).ok()?;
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
            _ => JByteArray::default(),
        }
    }
}
