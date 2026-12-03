#if defined(__ANDROID__)

#include "../../include/radio_engine_c_api.h"

#include <jni.h>
#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <string>

namespace {

constexpr jsize kMaxPackRootUtfBytes = 4096;
constexpr jsize kMaxStationLabelUtfBytes = 256;

RadioEngineHandle* fromHandle(jlong ptr) noexcept {
    // Support ARM64 TBI / MTE tagged pointers where bit 63 may be non-zero (negative signed jlong).
    if (ptr == 0) return nullptr;
    return reinterpret_cast<RadioEngineHandle*>(static_cast<uintptr_t>(ptr));
}

void clearJniException(JNIEnv* env) noexcept {
    if (env != nullptr && env->ExceptionCheck()) {
        env->ExceptionClear();
    }
}

jstring newSafeUtfString(JNIEnv* env, const char* utf) noexcept {
    if (env == nullptr) return nullptr;
    clearJniException(env);
    jstring s = env->NewStringUTF(utf ? utf : "{}");
    clearJniException(env);
    return s;
}

double finiteOrDefault(float v, double fallback) noexcept {
    return std::isfinite(v) ? static_cast<double>(v) : fallback;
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
    if (env == nullptr) return 0;
    clearJniException(env);
    const char* root_utf = nullptr;
    if (j_pack_root_dir != nullptr) {
        const jsize utf_len = env->GetStringUTFLength(j_pack_root_dir);
        if (env->ExceptionCheck() || utf_len < 0 || utf_len > kMaxPackRootUtfBytes) {
            clearJniException(env);
            return 0;
        }
        root_utf = env->GetStringUTFChars(j_pack_root_dir, nullptr);
        if (env->ExceptionCheck() || root_utf == nullptr) {
            if (root_utf != nullptr) {
                env->ReleaseStringUTFChars(j_pack_root_dir, root_utf);
            }
            clearJniException(env);
            return 0;
        }
    }

    RadioEngineConfig cfg{};
    cfg.pack_root_dir = root_utf;
    cfg.sample_rate_hz = (sample_rate_hz > 0)
        ? static_cast<uint32_t>(std::clamp<jint>(sample_rate_hz, 8000, 384000))
        : 48000U;
    cfg.max_anon_mb = (max_anon_mb > 0)
        ? static_cast<uint32_t>(std::clamp<jint>(max_anon_mb, 64, 4096))
        : 320U;
    cfg.max_mmap_ws_mb = (max_mmap_ws_mb > 0)
        ? static_cast<uint32_t>(std::clamp<jint>(max_mmap_ws_mb, 64, 16384))
        : 2048U;
    cfg.initial_quality = (initial_quality == 1) ? RADIO_QUALITY_ULTRA : RADIO_QUALITY_STANDARD;
    cfg.deterministic_seed = 0; // Production is strictly CSPRNG ephemeral
    cfg.prefer_pcm_offload = prefer_pcm_offload ? 1U : 0U;
    cfg.headless_mode = 0;

    RadioEngineHandle* h = radio_engine_create(&cfg);
    if (j_pack_root_dir != nullptr && root_utf != nullptr) {
        env->ReleaseStringUTFChars(j_pack_root_dir, root_utf);
    }
    return static_cast<jlong>(reinterpret_cast<uintptr_t>(h));
}

JNIEXPORT jint JNICALL
Java_io_github_sc8z35a_daytool_radio_jni_RadioNativeBridge_nativeSetQuality(
    JNIEnv*, jobject, jlong handle, jint tier) {
    if (tier != 0 && tier != 1) return -1;
    return radio_engine_set_quality(
        fromHandle(handle),
        tier == 1 ? RADIO_QUALITY_ULTRA : RADIO_QUALITY_STANDARD);
}

JNIEXPORT jint JNICALL
Java_io_github_sc8z35a_daytool_radio_jni_RadioNativeBridge_nativeSelectStation(
    JNIEnv*, jobject, jlong handle, jint station_id) {
    if (station_id < 0) return -1;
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
    if (env == nullptr || fd < 0) return -1;
    clearJniException(env);
    const char* label = nullptr;
    if (j_station_label != nullptr) {
        const jsize utf_len = env->GetStringUTFLength(j_station_label);
        if (env->ExceptionCheck() || utf_len < 0 || utf_len > kMaxStationLabelUtfBytes) {
            clearJniException(env);
            return -1;
        }
        label = env->GetStringUTFChars(j_station_label, nullptr);
        if (env->ExceptionCheck() || label == nullptr) {
            if (label != nullptr) {
                env->ReleaseStringUTFChars(j_station_label, label);
            }
            clearJniException(env);
            return -1;
        }
    }
    const jint rc = radio_engine_start_aircheck_fd(fromHandle(handle), fd, label);
    if (j_station_label != nullptr && label != nullptr) {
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
    if (!std::isfinite(gain_linear)) return;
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
    if (env == nullptr) return nullptr;
    RadioTelemetrySnapshot s{};
    if (radio_engine_poll_telemetry(fromHandle(handle), &s) != 0) {
        return newSafeUtfString(env, "{}");
    }
    char inst_buf[96];
    std::size_t pos = 0;
    inst_buf[pos++] = '[';
    bool first = true;
    for (int i = 0; i < 12; ++i) {
        if (s.active_instrument_ids[i] == 0xFFU) continue;
        // Reserve 2 bytes for closing ']' and NUL terminator.
        const std::size_t avail = (sizeof(inst_buf) > pos + 2U) ? (sizeof(inst_buf) - pos - 1U) : 0U;
        if (avail == 0U) break;
        const int n = std::snprintf(inst_buf + pos, avail,
                                    "%s%u", first ? "" : ",", static_cast<unsigned>(s.active_instrument_ids[i]));
        if (n < 0 || static_cast<std::size_t>(n) >= avail) {
            break;
        }
        pos += static_cast<std::size_t>(n);
        first = false;
    }
    inst_buf[pos++] = ']';
    inst_buf[pos] = '\0';

    char json[768];
    const int n = std::snprintf(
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
        finiteOrDefault(s.peak_dbfs, -96.0),
        finiteOrDefault(s.short_term_lufs, -24.0),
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
    if (n < 0 || static_cast<std::size_t>(n) >= sizeof(json)) {
        return newSafeUtfString(env, "{}");
    }
    return newSafeUtfString(env, json);
}

JNIEXPORT void JNICALL
Java_io_github_sc8z35a_daytool_radio_jni_RadioNativeBridge_nativeDestroy(
    JNIEnv*, jobject, jlong handle) {
    radio_engine_destroy(fromHandle(handle));
}

} // extern "C"

#endif // __ANDROID__
