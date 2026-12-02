#include <jni.h>
#include <sys/prctl.h>

#include <cstdint>
#include <string>
#include <vector>

#include "sim_engine_c_api.h"

namespace {

SimEngineHandle* FromHandle(jlong ptr) {
    return reinterpret_cast<SimEngineHandle*>(static_cast<uintptr_t>(ptr));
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
    SimEngineHandle* h = sim_engine_create(
        static_cast<uint32_t>(initialTier < 0 ? 2 : initialTier),
        static_cast<uint32_t>(sampleRateHz <= 0 ? 48000 : sampleRateHz)
    );
    return static_cast<jlong>(reinterpret_cast<uintptr_t>(h));
}

JNIEXPORT void JNICALL
Java_io_github_sc8z35a_daytool_simbench_SimNativeBridge_nativeDestroyEngine(
    JNIEnv* /*env*/,
    jclass /*clazz*/,
    jlong handlePtr
) {
    sim_engine_destroy(FromHandle(handlePtr));
}

JNIEXPORT jboolean JNICALL
Java_io_github_sc8z35a_daytool_simbench_SimNativeBridge_nativeLoadPreset(
    JNIEnv* env,
    jclass /*clazz*/,
    jlong handlePtr,
    jstring presetId
) {
    if (handlePtr == 0 || presetId == nullptr) {
        return JNI_FALSE;
    }
    const char* raw = env->GetStringUTFChars(presetId, nullptr);
    if (raw == nullptr) {
        return JNI_FALSE;
    }
    const int32_t rc = sim_engine_load_preset(FromHandle(handlePtr), raw);
    env->ReleaseStringUTFChars(presetId, raw);
    return rc == 0 ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT jboolean JNICALL
Java_io_github_sc8z35a_daytool_simbench_SimNativeBridge_nativeLoadSbir1(
    JNIEnv* env,
    jclass /*clazz*/,
    jlong handlePtr,
    jbyteArray sbirBytes
) {
    if (handlePtr == 0 || sbirBytes == nullptr) {
        return JNI_FALSE;
    }
    const jsize len = env->GetArrayLength(sbirBytes);
    if (len <= 0) {
        return JNI_FALSE;
    }
    std::vector<uint8_t> buf(static_cast<size_t>(len));
    env->GetByteArrayRegion(sbirBytes, 0, len, reinterpret_cast<jbyte*>(buf.data()));
    const int32_t rc = sim_engine_load_sbir1(FromHandle(handlePtr), buf.data(), buf.size());
    return rc == 0 ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT jboolean JNICALL
Java_io_github_sc8z35a_daytool_simbench_SimNativeBridge_nativeSetQualityTier(
    JNIEnv* /*env*/,
    jclass /*clazz*/,
    jlong handlePtr,
    jint tier
) {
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
    if (handlePtr == 0 || width <= 0 || height <= 0 || width > 2560 || height > 1440) {
        return nullptr;
    }
    const size_t bytes = static_cast<size_t>(width) * static_cast<size_t>(height) * 4u;
    std::vector<uint8_t> rgba(bytes);
    if (sim_engine_render_rgba(FromHandle(handlePtr), static_cast<uint32_t>(width), static_cast<uint32_t>(height),
                               rgba.data(), rgba.size()) != 0) {
        return nullptr;
    }
    jbyteArray out = env->NewByteArray(static_cast<jsize>(bytes));
    if (out != nullptr) {
        env->SetByteArrayRegion(out, 0, static_cast<jsize>(bytes), reinterpret_cast<const jbyte*>(rgba.data()));
    }
    return out;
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
    if (handlePtr == 0 || width <= 0 || height <= 0 || width > 2560 || height > 1440) {
        return nullptr;
    }
    const size_t bytes = static_cast<size_t>(width) * static_cast<size_t>(height) * 4u;
    std::vector<uint8_t> rgba(bytes);
    if (sim_engine_export_dual_gear_cinema_frame(
            FromHandle(handlePtr),
            static_cast<uint32_t>(width),
            static_cast<uint32_t>(height),
            static_cast<uint32_t>(stepsToAdvance < 0 ? 24 : stepsToAdvance),
            lockAuthoredPhysics == JNI_TRUE ? 1 : 0,
            rgba.data(),
            rgba.size()
        ) != 0) {
        return nullptr;
    }
    jbyteArray out = env->NewByteArray(static_cast<jsize>(bytes));
    if (out != nullptr) {
        env->SetByteArrayRegion(out, 0, static_cast<jsize>(bytes), reinterpret_cast<const jbyte*>(rgba.data()));
    }
    return out;
}

JNIEXPORT jdoubleArray JNICALL
Java_io_github_sc8z35a_daytool_simbench_SimNativeBridge_nativeGetTelemetry(
    JNIEnv* env,
    jclass /*clazz*/,
    jlong handlePtr
) {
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
    if (arr != nullptr) {
        env->SetDoubleArrayRegion(arr, 0, 14, packed);
    }
    return arr;
}

}  // extern "C"
