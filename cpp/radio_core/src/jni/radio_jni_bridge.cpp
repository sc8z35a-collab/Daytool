#if defined(__ANDROID__)

#include "../../include/radio_engine_c_api.h"

#include <jni.h>
#include <cstdio>
#include <string>

namespace {

RadioEngineHandle* fromHandle(jlong ptr) noexcept {
    return reinterpret_cast<RadioEngineHandle*>(ptr);
}

} // namespace

extern "C" {

JNIEXPORT jlong JNICALL
Java_io_github_sc8z35a_daytool_radio_jni_RadioNativeBridge_nativeCreate(
    JNIEnv* env,
    jobject /*thiz*/,
    jstring j_pack_root_dir,
    jint sample_rate_hz,
    jint max_anon_mb,
    jint max_mmap_ws_mb,
    jint initial_quality,
    jboolean prefer_pcm_offload) {
    const char* root_utf = j_pack_root_dir ? env->GetStringUTFChars(j_pack_root_dir, nullptr) : nullptr;

    RadioEngineConfig cfg{};
    cfg.pack_root_dir = root_utf;
    cfg.sample_rate_hz = static_cast<uint32_t>(sample_rate_hz > 0 ? sample_rate_hz : 48000);
    cfg.max_anon_mb = static_cast<uint32_t>(max_anon_mb > 0 ? max_anon_mb : 320);
    cfg.max_mmap_ws_mb = static_cast<uint32_t>(max_mmap_ws_mb > 0 ? max_mmap_ws_mb : 2048);
    cfg.initial_quality = (initial_quality == 1) ? RADIO_QUALITY_ULTRA : RADIO_QUALITY_STANDARD;
    cfg.deterministic_seed = 0; // Production is strictly CSPRNG ephemeral
    cfg.prefer_pcm_offload = prefer_pcm_offload ? 1U : 0U;
    cfg.headless_mode = 0;

    RadioEngineHandle* h = radio_engine_create(&cfg);
    if (j_pack_root_dir && root_utf) {
        env->ReleaseStringUTFChars(j_pack_root_dir, root_utf);
    }
    return reinterpret_cast<jlong>(h);
}

JNIEXPORT jint JNICALL
Java_io_github_sc8z35a_daytool_radio_jni_RadioNativeBridge_nativeSetQuality(
    JNIEnv*, jobject, jlong handle, jint tier) {
    return radio_engine_set_quality(
        fromHandle(handle),
        tier == 1 ? RADIO_QUALITY_ULTRA : RADIO_QUALITY_STANDARD);
}

JNIEXPORT jint JNICALL
Java_io_github_sc8z35a_daytool_radio_jni_RadioNativeBridge_nativeSelectStation(
    JNIEnv*, jobject, jlong handle, jint station_id) {
    return radio_engine_select_station(fromHandle(handle), static_cast<uint32_t>(station_id));
}

JNIEXPORT jint JNICALL
Java_io_github_sc8z35a_daytool_radio_jni_RadioNativeBridge_nativeStart(
    JNIEnv*, jobject, jlong handle) {
    return radio_engine_start(fromHandle(handle));
}

JNIEXPORT jint JNICALL
Java_io_github_sc8z35a_daytool_radio_jni_RadioNativeBridge_nativeStopAndPurge(
    JNIEnv*, jobject, jlong handle) {
    return radio_engine_stop_and_purge(fromHandle(handle));
}

JNIEXPORT jint JNICALL
Java_io_github_sc8z35a_daytool_radio_jni_RadioNativeBridge_nativeStartAircheckFd(
    JNIEnv* env, jobject, jlong handle, jint fd, jstring j_station_label) {
    const char* label = j_station_label ? env->GetStringUTFChars(j_station_label, nullptr) : nullptr;
    const jint rc = radio_engine_start_aircheck_fd(fromHandle(handle), fd, label);
    if (j_station_label && label) {
        env->ReleaseStringUTFChars(j_station_label, label);
    }
    return rc;
}

JNIEXPORT jint JNICALL
Java_io_github_sc8z35a_daytool_radio_jni_RadioNativeBridge_nativeStopAircheck(
    JNIEnv*, jobject, jlong handle) {
    return radio_engine_stop_aircheck(fromHandle(handle));
}

JNIEXPORT jint JNICALL
Java_io_github_sc8z35a_daytool_radio_jni_RadioNativeBridge_nativeNotifyPacksChanged(
    JNIEnv*, jobject, jlong handle) {
    return radio_engine_notify_packs_changed(fromHandle(handle));
}

JNIEXPORT void JNICALL
Java_io_github_sc8z35a_daytool_radio_jni_RadioNativeBridge_nativeSetThermalTier(
    JNIEnv*, jobject, jlong handle, jint tier) {
    const RadioThermalTier t = (tier <= 0) ? RADIO_THERMAL_NORMAL
                             : (tier == 1) ? RADIO_THERMAL_LIGHT
                             : (tier == 2) ? RADIO_THERMAL_MODERATE
                             : RADIO_THERMAL_SEVERE;
    radio_engine_set_thermal_tier(fromHandle(handle), t);
}

JNIEXPORT void JNICALL
Java_io_github_sc8z35a_daytool_radio_jni_RadioNativeBridge_nativeSetDucking(
    JNIEnv*, jobject, jlong handle, jfloat gain_linear) {
    radio_engine_set_ducking(fromHandle(handle), gain_linear);
}

JNIEXPORT void JNICALL
Java_io_github_sc8z35a_daytool_radio_jni_RadioNativeBridge_nativeSetTransientHold(
    JNIEnv*, jobject, jlong handle, jboolean hold_active) {
    radio_engine_set_transient_hold(fromHandle(handle), hold_active ? 1U : 0U);
}

JNIEXPORT jstring JNICALL
Java_io_github_sc8z35a_daytool_radio_jni_RadioNativeBridge_nativePollTelemetryJson(
    JNIEnv* env, jobject, jlong handle) {
    RadioTelemetrySnapshot s{};
    if (radio_engine_poll_telemetry(fromHandle(handle), &s) != 0) {
        return env->NewStringUTF("{}");
    }
    char inst_buf[96];
    int pos = 0;
    inst_buf[pos++] = '[';
    bool first = true;
    for (int i = 0; i < 12; ++i) {
        if (s.active_instrument_ids[i] == 0xFFU) continue;
        pos += std::snprintf(inst_buf + pos, sizeof(inst_buf) - static_cast<std::size_t>(pos),
                             "%s%u", first ? "" : ",", static_cast<unsigned>(s.active_instrument_ids[i]));
        first = false;
    }
    inst_buf[pos++] = ']';
    inst_buf[pos] = '\0';

    char json[768];
    std::snprintf(
        json,
        sizeof(json),
        "{\"xrunCount\":%llu,\"totalFrames\":%llu,\"activeVoices\":%u,"
        "\"bufferedScoreMs\":%u,\"lastInferMs\":%u,\"anonPoolKb\":%u,"
        "\"mmapActiveKb\":%u,\"pitReadyCount\":%u,\"recordedSeconds\":%u,"
        "\"recordedChapters\":%u,\"peakDbfs\":%.2f,\"shortTermLufs\":%.2f,"
        "\"outputMode\":%u,\"recordingActive\":%s,\"fallbackActive\":%s,"
        "\"thermalTier\":%u,\"qualityTier\":%u,\"onnxActive\":%s,"
        "\"stationId\":%u,\"bpmX10\":%d,\"keyPc\":%u,\"formSection\":%u,"
        "\"activeInstrumentIds\":%s}",
        static_cast<unsigned long long>(s.xrun_count),
        static_cast<unsigned long long>(s.total_frames_rendered),
        s.active_voices,
        s.buffered_score_ms,
        s.last_infer_ms,
        s.anon_pool_kb,
        s.mmap_active_kb,
        s.pit_ready_instrument_count,
        s.recorded_seconds,
        s.recorded_chapters,
        static_cast<double>(s.peak_dbfs),
        static_cast<double>(s.short_term_lufs),
        static_cast<unsigned>(s.output_mode),
        s.recording_active ? "true" : "false",
        s.fallback_active ? "true" : "false",
        static_cast<unsigned>(s.thermal_tier),
        static_cast<unsigned>(s.quality_tier),
        s.onnx_active ? "true" : "false",
        static_cast<unsigned>(s.current_station_id),
        static_cast<int>(s.current_bpm_x10),
        static_cast<unsigned>(s.current_key_pc),
        static_cast<unsigned>(s.current_form_section),
        inst_buf);
    return env->NewStringUTF(json);
}

JNIEXPORT void JNICALL
Java_io_github_sc8z35a_daytool_radio_jni_RadioNativeBridge_nativeDestroy(
    JNIEnv*, jobject, jlong handle) {
    radio_engine_destroy(fromHandle(handle));
}

} // extern "C"

#endif // __ANDROID__
