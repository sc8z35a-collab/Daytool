#pragma once

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct RadioEngineHandle RadioEngineHandle;

typedef enum RadioQualityTier {
    RADIO_QUALITY_STANDARD = 0, // Target 5-7%/h battery, 48-64v, 16-bit .rdpk, 6-8s offload
    RADIO_QUALITY_ULTRA    = 1  // Target 10-16%/h battery, 96-128v, 24-bit .rdpk, 4s offload
} RadioQualityTier;

typedef enum RadioThermalTier {
    RADIO_THERMAL_NORMAL   = 0, // headroom < 0.85
    RADIO_THERMAL_LIGHT    = 1, // headroom >= 0.85
    RADIO_THERMAL_MODERATE = 2, // headroom >= 0.95
    RADIO_THERMAL_SEVERE   = 3  // headroom >= 1.00 -> deterministic continuity fallback
} RadioThermalTier;

typedef enum RadioOutputMode {
    RADIO_OUTPUT_IDLE             = 0,
    RADIO_OUTPUT_OFFLOAD          = 1,
    RADIO_OUTPUT_DIRECT_RECORDING = 2,
    RADIO_OUTPUT_DIRECT_FALLBACK  = 3
} RadioOutputMode;

typedef struct RadioEngineConfig {
    const char*      pack_root_dir;       // Verified .rdpk & ONNX model directory (nullable for built-in test voice)
    uint32_t         sample_rate_hz;      // 48000 recommended
    uint32_t         max_anon_mb;         // Android 17 AnonSwap guardrail (Std: 320, Ultra: 850)
    uint32_t         max_mmap_ws_mb;      // Clean file-backed mmap working set cap (up to 2500)
    RadioQualityTier initial_quality;
    uint64_t         deterministic_seed;  // 0 = CSPRNG ephemeral (prod), non-0 = CI/audit reproducible only
    uint8_t          prefer_pcm_offload;  // 1 = prefer Oboe PowerSavingOffloaded when supported
    uint8_t          headless_mode;       // 1 = disable Oboe stream (host/CI offline rendering)
} RadioEngineConfig;

typedef struct RadioTelemetrySnapshot {
    uint64_t xrun_count;
    uint64_t total_frames_rendered;
    uint32_t active_voices;
    uint32_t buffered_score_ms;
    uint32_t last_infer_ms;
    uint32_t anon_pool_kb;
    uint32_t mmap_active_kb;
    uint32_t pit_ready_instrument_count;
    uint32_t recorded_seconds;
    uint32_t recorded_chapters;
    float    peak_dbfs;
    float    short_term_lufs;
    uint8_t  output_mode;          // RadioOutputMode
    uint8_t  recording_active;
    uint8_t  fallback_active;
    uint8_t  thermal_tier;         // RadioThermalTier
    uint8_t  quality_tier;         // RadioQualityTier
    uint8_t  onnx_active;          // 1 if ONNX Runtime session is active, 0 if built-in/fallback
    uint16_t current_station_id;
    int16_t  current_bpm_x10;
    uint8_t  current_key_pc;       // bits 0..3: pitch class 0..11, bit 4: 1=minor
    uint8_t  current_form_section; // 0=Intro, 1=ThemeA, 2=BridgeB, 3=Dev, 4=Coda
    uint8_t  active_instrument_ids[12];
} RadioTelemetrySnapshot;

RadioEngineHandle* radio_engine_create(const RadioEngineConfig* cfg);
int32_t radio_engine_set_quality(RadioEngineHandle* h, RadioQualityTier tier);
int32_t radio_engine_select_station(RadioEngineHandle* h, uint32_t station_id);
int32_t radio_engine_start(RadioEngineHandle* h);
int32_t radio_engine_stop_and_purge(RadioEngineHandle* h);

// Starts real-time aircheck FLAC recording to an already-open writable fd (takes ownership via dup).
int32_t radio_engine_start_aircheck_fd(RadioEngineHandle* h,
                                       int32_t media_store_fd,
                                       const char* station_label);
// Starts real-time aircheck FLAC recording to a filesystem path (host tests / CI).
int32_t radio_engine_start_aircheck_path(RadioEngineHandle* h,
                                         const char* output_flac_path,
                                         const char* station_label);
int32_t radio_engine_stop_aircheck(RadioEngineHandle* h);

int32_t radio_engine_notify_packs_changed(RadioEngineHandle* h);
void    radio_engine_set_thermal_tier(RadioEngineHandle* h, RadioThermalTier tier);
void    radio_engine_set_ducking(RadioEngineHandle* h, float gain_linear);
void    radio_engine_set_transient_hold(RadioEngineHandle* h, uint8_t hold_active);
int32_t radio_engine_poll_telemetry(RadioEngineHandle* h, RadioTelemetrySnapshot* out);

// Headless / CI deterministic render entry point (writes interleaved stereo float32 frames).
int32_t radio_engine_render_offline_block(RadioEngineHandle* h,
                                          float* interleaved_stereo_out,
                                          uint32_t num_frames);

void    radio_engine_destroy(RadioEngineHandle* h);

#ifdef __cplusplus
}
#endif
