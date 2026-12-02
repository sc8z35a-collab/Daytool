#ifndef SIMBENCH_ENGINE_C_API_H
#define SIMBENCH_ENGINE_C_API_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct SimEngineHandle SimEngineHandle;

typedef enum SimQualityTier {
    SIM_TIER_CINEMA_ULTRA_24 = 0,
    SIM_TIER_STUDIO_HIGH_30 = 1,
    SIM_TIER_BALANCED_60 = 2,
    SIM_TIER_FLUID_120 = 3
} SimQualityTier;

typedef enum SimThermalStatus {
    SIM_THERMAL_NONE = 0,
    SIM_THERMAL_LIGHT = 1,
    SIM_THERMAL_MODERATE = 2,
    SIM_THERMAL_SEVERE = 3,
    SIM_THERMAL_CRITICAL = 4
} SimThermalStatus;

typedef struct SimTelemetry {
    uint64_t frame_index;
    double sim_time_s;
    uint32_t requested_tier;
    uint32_t effective_tier;
    uint32_t thermal_downgraded;
    uint32_t active_bodies;
    uint32_t active_joints;
    uint32_t broken_joints;
    uint32_t active_particles;
    uint32_t active_steam_particles;
    uint32_t active_rays;
    double kinetic_energy_j;
    double potential_energy_j;
    double thermal_energy_j;
    double optical_flux_w;
    double opto_thermal_injected_j;
    double max_temperature_k;
    double last_step_ms;
    float audio_peak_linear;
    uint64_t memory_bytes_used;
    uint32_t memory_soft_warn;
    uint32_t vulkan_device_lost_recoveries;
} SimTelemetry;

SimEngineHandle* sim_engine_create(uint32_t initial_tier, uint32_t sample_rate_hz);
void sim_engine_destroy(SimEngineHandle* handle);

int32_t sim_engine_load_preset(SimEngineHandle* handle, const char* preset_id);
int32_t sim_engine_load_sbir1(SimEngineHandle* handle, const uint8_t* sbir_data, size_t sbir_len);

int32_t sim_engine_set_quality_tier(SimEngineHandle* handle, uint32_t tier);
int32_t sim_engine_set_thermal_status(SimEngineHandle* handle, uint32_t thermal_status);
int32_t sim_engine_set_ideas_config(
    SimEngineHandle* handle,
    int32_t opto_thermal_enabled,
    int32_t modal_audio_enabled,
    int32_t lock_authored_physics
);
int32_t sim_engine_set_time_scale(SimEngineHandle* handle, float time_scale);

int32_t sim_engine_step(SimEngineHandle* handle, float dt_seconds);
int32_t sim_engine_apply_touch_impulse(
    SimEngineHandle* handle,
    float norm_x,
    float norm_y,
    float vx,
    float vy,
    int32_t tool_mode
);

int32_t sim_engine_render_rgba(
    SimEngineHandle* handle,
    uint32_t width,
    uint32_t height,
    uint8_t* out_rgba,
    size_t out_capacity
);

int32_t sim_engine_export_dual_gear_cinema_frame(
    SimEngineHandle* handle,
    uint32_t width,
    uint32_t height,
    uint32_t steps_to_advance,
    int32_t lock_authored_physics,
    uint8_t* out_rgba,
    size_t out_capacity
);

size_t sim_engine_pull_audio_pcm(
    SimEngineHandle* handle,
    float* out_stereo_interleaved,
    size_t frame_count
);

int32_t sim_engine_get_telemetry(const SimEngineHandle* handle, SimTelemetry* out_telemetry);

uint32_t sim_engine_get_preset_count(void);
const char* sim_engine_get_preset_id(uint32_t index);

#ifdef __cplusplus
}
#endif

#endif /* SIMBENCH_ENGINE_C_API_H */
