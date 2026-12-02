#include <jni.h>
#include <sys/prctl.h>

#include <algorithm>
#include <cstdint>
#include <string>
#include <vector>

#include "sim_engine_c_api.h"

namespace {

constexpr jsize kMaxSbir1JniBytes = 4 * 1024 * 1024;
constexpr jint kMaxCinemaSteps = 1200;

SimEngineHandle* FromHandle(jlong ptr) {
    if (ptr == 0) {
        return nullptr;
    }
    return reinterpret_cast<SimEngineHandle*>(static_cast<uintptr_t>(ptr));
}

bool ClearIfException(JNIEnv* env) {
    if (env != nullptr && env->ExceptionCheck() == JNI_TRUE) {
        env->ExceptionClear();
        return true;
    }
    return false;
}

}  // namespace

extern "C" {

JNIEXPORT jboolean JNICALL
Java_io_github_sc8z35a_daytool_simbench_SimNativeBridge_nativeEnforceNonDumpable(
    JNIEnv* /*env*/,
    jclass /*clazz*/
) {
#if defined(PR_SET_DUMPABLE)
    return prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) == 0 ? JNI_TRUE : JNI_FALSE;
#else
    return JNI_FALSE;
#endif
}

JNIEXPORT jlong JNICALL
Java_io_github_sc8z35a_daytool_simbench_SimNativeBridge_nativeCreateEngine(
    JNIEnv* /*env*/,
    jclass /*clazz*/,
    jint initialTier,
    jint sampleRateHz
) {
    try {
        const uint32_t safe_tier = (initialTier >= 0 && initialTier <= 3)
                                       ? static_cast<uint32_t>(initialTier)
                                       : 2u;
        const uint32_t safe_sr = (sampleRateHz > 0)
                                     ? std::clamp(static_cast<uint32_t>(sampleRateHz), 24000u, 96000u)
                                     : 48000u;
        SimEngineHandle* h = sim_engine_create(safe_tier, safe_sr);
        return static_cast<jlong>(reinterpret_cast<uintptr_t>(h));
    } catch (...) {
        return 0;
    }
}

JNIEXPORT void JNICALL
Java_io_github_sc8z35a_daytool_simbench_SimNativeBridge_nativeDestroyEngine(
    JNIEnv* /*env*/,
    jclass /*clazz*/,
    jlong handlePtr
) {
    try {
        sim_engine_destroy(FromHandle(handlePtr));
    } catch (...) {
    }
}

JNIEXPORT jboolean JNICALL
Java_io_github_sc8z35a_daytool_simbench_SimNativeBridge_nativeLoadPreset(
    JNIEnv* env,
    jclass /*clazz*/,
    jlong handlePtr,
    jstring presetId
) {
    if (env == nullptr || handlePtr == 0 || presetId == nullptr) {
        return JNI_FALSE;
    }
    try {
        const char* raw = env->GetStringUTFChars(presetId, nullptr);
        if (raw == nullptr || ClearIfException(env)) {
            if (raw != nullptr) {
                env->ReleaseStringUTFChars(presetId, raw);
            }
            return JNI_FALSE;
        }
        const int32_t rc = sim_engine_load_preset(FromHandle(handlePtr), raw);
        env->ReleaseStringUTFChars(presetId, raw);
        return rc == 0 ? JNI_TRUE : JNI_FALSE;
    } catch (...) {
        return JNI_FALSE;
    }
}

JNIEXPORT jboolean JNICALL
Java_io_github_sc8z35a_daytool_simbench_SimNativeBridge_nativeLoadSbir1(
    JNIEnv* env,
    jclass /*clazz*/,
    jlong handlePtr,
    jbyteArray sbirBytes
) {
    if (env == nullptr || handlePtr == 0 || sbirBytes == nullptr) {
        return JNI_FALSE;
    }
    try {
        const jsize len = env->GetArrayLength(sbirBytes);
        if (ClearIfException(env) || len < 52 || len > kMaxSbir1JniBytes) {
            return JNI_FALSE;
        }
        std::vector<uint8_t> buf(static_cast<size_t>(len));
        env->GetByteArrayRegion(sbirBytes, 0, len, reinterpret_cast<jbyte*>(buf.data()));
        if (ClearIfException(env)) {
            return JNI_FALSE;
        }
        const int32_t rc = sim_engine_load_sbir1(FromHandle(handlePtr), buf.data(), buf.size());
        return rc == 0 ? JNI_TRUE : JNI_FALSE;
    } catch (...) {
        return JNI_FALSE;
    }
}

JNIEXPORT jboolean JNICALL
Java_io_github_sc8z35a_daytool_simbench_SimNativeBridge_nativeSetQualityTier(
    JNIEnv* /*env*/,
    jclass /*clazz*/,
    jlong handlePtr,
    jint tier
) {
    if (handlePtr == 0 || tier < 0 || tier > 3) {
        return JNI_FALSE;
    }
    return sim_engine_set_quality_tier(FromHandle(handlePtr), static_cast<uint32_t>(tier)) == 0
               ? JNI_TRUE
               : JNI_FALSE;
}

JNIEXPORT jboolean JNICALL
Java_io_github_sc8z35a_daytool_simbench_SimNativeBridge_nativeSetThermalStatus(
    JNIEnv* /*env*/,
    jclass /*clazz*/,
    jlong handlePtr,
    jint status
) {
    if (handlePtr == 0 || status < 0 || status > 4) {
        return JNI_FALSE;
    }
    return sim_engine_set_thermal_status(FromHandle(handlePtr), static_cast<uint32_t>(status)) == 0
               ? JNI_TRUE
               : JNI_FALSE;
}

JNIEXPORT jboolean JNICALL
Java_io_github_sc8z35a_daytool_simbench_SimNativeBridge_nativeSetIdeasConfig(
    JNIEnv* /*env*/,
    jclass /*clazz*/,
    jlong handlePtr,
    jboolean optoThermal,
    jboolean modalAudio,
    jboolean lockAuthoredPhysics
) {
    if (handlePtr == 0) {
        return JNI_FALSE;
    }
    return sim_engine_set_ideas_config(
               FromHandle(handlePtr),
               optoThermal == JNI_TRUE ? 1 : 0,
               modalAudio == JNI_TRUE ? 1 : 0,
               lockAuthoredPhysics == JNI_TRUE ? 1 : 0
           ) == 0
               ? JNI_TRUE
               : JNI_FALSE;
}

JNIEXPORT jboolean JNICALL
Java_io_github_sc8z35a_daytool_simbench_SimNativeBridge_nativeStep(
    JNIEnv* /*env*/,
    jclass /*clazz*/,
    jlong handlePtr,
    jfloat dtSeconds
) {
    if (handlePtr == 0) {
        return JNI_FALSE;
    }
    return sim_engine_step(FromHandle(handlePtr), dtSeconds) == 0 ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT void JNICALL
Java_io_github_sc8z35a_daytool_simbench_SimNativeBridge_nativeApplyTouch(
    JNIEnv* /*env*/,
    jclass /*clazz*/,
    jlong handlePtr,
    jfloat nx,
    jfloat ny,
    jfloat vx,
    jfloat vy,
    jint toolMode
) {
    if (handlePtr == 0) {
        return;
    }
    sim_engine_apply_touch_impulse(FromHandle(handlePtr), nx, ny, vx, vy, toolMode);
}

JNIEXPORT jbyteArray JNICALL
Java_io_github_sc8z35a_daytool_simbench_SimNativeBridge_nativeRenderRgba(
    JNIEnv* env,
    jclass /*clazz*/,
    jlong handlePtr,
    jint width,
    jint height
) {
    if (env == nullptr || handlePtr == 0 || width <= 0 || height <= 0 || width > 2560 || height > 1440) {
        return nullptr;
    }
    try {
        const size_t bytes = static_cast<size_t>(width) * static_cast<size_t>(height) * 4u;
        std::vector<uint8_t> rgba(bytes);
        if (sim_engine_render_rgba(FromHandle(handlePtr), static_cast<uint32_t>(width), static_cast<uint32_t>(height),
                                   rgba.data(), rgba.size()) != 0) {
            return nullptr;
        }
        jbyteArray out = env->NewByteArray(static_cast<jsize>(bytes));
        if (out == nullptr || ClearIfException(env)) {
            return nullptr;
        }
        env->SetByteArrayRegion(out, 0, static_cast<jsize>(bytes), reinterpret_cast<const jbyte*>(rgba.data()));
        if (ClearIfException(env)) {
            env->DeleteLocalRef(out);
            return nullptr;
        }
        return out;
    } catch (...) {
        return nullptr;
    }
}

JNIEXPORT jbyteArray JNICALL
Java_io_github_sc8z35a_daytool_simbench_SimNativeBridge_nativeExportDualGearCinemaFrame(
    JNIEnv* env,
    jclass /*clazz*/,
    jlong handlePtr,
    jint width,
    jint height,
    jint stepsToAdvance,
    jboolean lockAuthoredPhysics
) {
    if (env == nullptr || handlePtr == 0 || width <= 0 || height <= 0 || width > 2560 || height > 1440) {
        return nullptr;
    }
    try {
        const uint32_t safe_steps = static_cast<uint32_t>(
            stepsToAdvance < 0 ? 24 : std::min(stepsToAdvance, kMaxCinemaSteps));
        const size_t bytes = static_cast<size_t>(width) * static_cast<size_t>(height) * 4u;
        std::vector<uint8_t> rgba(bytes);
        if (sim_engine_export_dual_gear_cinema_frame(
                FromHandle(handlePtr),
                static_cast<uint32_t>(width),
                static_cast<uint32_t>(height),
                safe_steps,
                lockAuthoredPhysics == JNI_TRUE ? 1 : 0,
                rgba.data(),
                rgba.size()
            ) != 0) {
            return nullptr;
        }
        jbyteArray out = env->NewByteArray(static_cast<jsize>(bytes));
        if (out == nullptr || ClearIfException(env)) {
            return nullptr;
        }
        env->SetByteArrayRegion(out, 0, static_cast<jsize>(bytes), reinterpret_cast<const jbyte*>(rgba.data()));
        if (ClearIfException(env)) {
            env->DeleteLocalRef(out);
            return nullptr;
        }
        return out;
    } catch (...) {
        return nullptr;
    }
}

JNIEXPORT jdoubleArray JNICALL
Java_io_github_sc8z35a_daytool_simbench_SimNativeBridge_nativeGetTelemetry(
    JNIEnv* env,
    jclass /*clazz*/,
    jlong handlePtr
) {
    if (env == nullptr || handlePtr == 0) {
        return nullptr;
    }
    try {
        SimTelemetry t{};
        if (sim_engine_get_telemetry(FromHandle(handlePtr), &t) != 0) {
            return nullptr;
        }
        const jdouble packed[14] = {
            static_cast<jdouble>(t.frame_index),
            static_cast<jdouble>(t.sim_time_s),
            static_cast<jdouble>(t.effective_tier),
            static_cast<jdouble>(t.thermal_downgraded),
            static_cast<jdouble>(t.active_bodies),
            static_cast<jdouble>(t.active_particles),
            static_cast<jdouble>(t.active_steam_particles),
            static_cast<jdouble>(t.kinetic_energy_j),
            static_cast<jdouble>(t.potential_energy_j),
            static_cast<jdouble>(t.thermal_energy_j),
            static_cast<jdouble>(t.optical_flux_w),
            static_cast<jdouble>(t.max_temperature_k),
            static_cast<jdouble>(t.last_step_ms),
            static_cast<jdouble>(t.memory_bytes_used),
        };
        jdoubleArray arr = env->NewDoubleArray(14);
        if (arr == nullptr || ClearIfException(env)) {
            return nullptr;
        }
        env->SetDoubleArrayRegion(arr, 0, 14, packed);
        if (ClearIfException(env)) {
            env->DeleteLocalRef(arr);
            return nullptr;
        }
        return arr;
    } catch (...) {
        return nullptr;
    }
}

}  // extern "C"
