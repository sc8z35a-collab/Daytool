#pragma once

#include "../../include/radio_engine_c_api.h"
#include "../audio/oboe_dual_path_output.hpp"
#include "../composer/ensemble_pit_controller.hpp"
#include "../composer/music_types.hpp"
#include "../composer/onnx_micro_runner.hpp"
#include "../core/entropy_source.hpp"
#include "../core/lock_free_ring.hpp"
#include "../dsp/auto_spatial_mixer.hpp"
#include "../rdpk/rdpk_loader.hpp"
#include "../recorder/aircheck_flac_recorder.hpp"
#include "../synth/radio_synth_core.hpp"

#include <array>
#include <atomic>
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace daytool::radio {

// Top-level native Radio engine backing `radio_engine_c_api.h`.
// Enforces strict separation between:
// - Background Composer / Prefetcher thread (AI inference, Idea #2 Ensemble Pit, Idea #A mmap madvise)
// - Hard Real-Time Audio Render path (zero allocation, zero mutexes, atomic snapshot read)
// - Background Aircheck FLAC Encoder thread (Idea #B 24-bit TPDF FLAC + chapters)
class RadioOrchestrator {
public:
    explicit RadioOrchestrator(const RadioEngineConfig& cfg);
    ~RadioOrchestrator();

    RadioOrchestrator(const RadioOrchestrator&) = delete;
    RadioOrchestrator& operator=(const RadioOrchestrator&) = delete;

    int32_t setQuality(RadioQualityTier tier);
    int32_t selectStation(uint32_t station_id);
    int32_t start();
    int32_t stopAndPurge();

    int32_t startAircheckFd(int32_t media_store_fd, const char* station_label);
    int32_t startAircheckPath(const char* output_flac_path, const char* station_label);
    int32_t stopAircheck();

    int32_t notifyPacksChanged();
    void    setThermalTier(RadioThermalTier tier) noexcept;
    void    setDucking(float gain_linear) noexcept;
    void    setTransientHold(bool hold_active) noexcept;

    int32_t pollTelemetry(RadioTelemetrySnapshot& out) const noexcept;

    // Offline / CI deterministic rendering entry point.
    int32_t renderOfflineBlock(float* interleaved_stereo_out, uint32_t num_frames);

    // Hard RT render routine (called by Oboe audio callback and renderOfflineBlock).
    // Guaranteed zero heap allocations, zero locks, zero syscalls.
    void renderAudioRt(float* interleaved_stereo_out, uint32_t num_frames) noexcept;

    // Ensures at least `min_lookahead_seconds` of score events are queued in SPSC rings (off-RT).
    void pumpComposerOffRt(double min_lookahead_seconds);

private:
    static void oboeRenderTrampoline(void* user_data,
                                     float* interleaved_stereo,
                                     uint32_t num_frames) noexcept;

    void composerThreadMain();
    void applyEffectiveVoiceBudget() noexcept;
    void publishBankOffRt(std::unique_ptr<RdpkBank> next_bank);
    void retireOldBanksOffRt();

    std::string pack_root_dir_;
    uint32_t    sample_rate_hz_{48000};
    uint32_t    max_anon_mb_{320};
    uint32_t    max_mmap_ws_mb_{2048};
    uint64_t    deterministic_seed_{0};
    bool        prefer_pcm_offload_{true};
    bool        headless_mode_{false};

    std::atomic<uint8_t>  quality_tier_{static_cast<uint8_t>(RADIO_QUALITY_STANDARD)};
    std::atomic<uint8_t>  thermal_tier_{static_cast<uint8_t>(RADIO_THERMAL_NORMAL)};
    std::atomic<uint32_t> station_id_{0};
    std::atomic<uint32_t> station_change_seq_{0};
    std::atomic<bool>     running_{false};
    std::atomic<bool>     composer_stop_{false};
    std::atomic<bool>     transient_hold_{false};
    std::atomic<float>    ducking_gain_{1.0f};
    std::atomic<uint64_t> rendered_frames_{0};
    std::atomic<uint64_t> queued_score_until_frame_{0};
    std::atomic<uint32_t> last_infer_ms_{0};

    // Wait-free epoch-protected bank pointer (zero locks & zero delete on RT thread)
    std::atomic<const RdpkBank*> active_bank_{nullptr};
    std::atomic<uint64_t>        rt_epoch_{0};
    struct RetiredBank {
        std::unique_ptr<RdpkBank> bank;
        uint64_t retire_after_epoch;
    };
    std::vector<RetiredBank> retired_banks_;
    std::unique_ptr<RdpkBank> owned_active_bank_;
    mutable std::mutex bank_mutex_;

    // Composer components (accessed strictly off-RT under composer_mutex_)
    DualEntropySource     rng_;
    OnnxMicroRunner       onnx_runner_;
    EnsemblePitController pit_controller_;
    GeneratedBarOutput    bar_scratch_;
    uint32_t              applied_station_seq_{0};
    std::thread           composer_thread_;
    std::mutex            lifecycle_mutex_;
    std::mutex            composer_mutex_;

    // Wait-free SPSC rings connecting Composer -> RT Audio thread
    LockFreeSpscRing<NoteEvent, 4096>           note_ring_;
    LockFreeSpscRing<BarMixCue, 64>             cue_ring_;
    LockFreeSpscRing<AircheckChapterEvent, 64>  chapter_queue_;

    // RT Audio state (accessed strictly on RT thread when running)
    RadioSynthCore   synth_;
    AutoSpatialMixer mixer_;
    const RdpkBank*  rt_active_bank_{nullptr};
    bool             has_pending_note_{false};
    NoteEvent        pending_note_{};
    bool             has_pending_cue_{false};
    BarMixCue        pending_cue_{};
    bool             has_pending_chapter_{false};
    AircheckChapterEvent pending_chapter_{};
    float            hold_gain_{1.0f};

    // Pre-allocated RT bus scratch buffers (ZERO RT heap allocation)
    static constexpr uint32_t kRtSubBlock = 256;
    std::array<std::array<float, kRtSubBlock * 2U>, RadioSynthCore::kBusCount> rt_bus_bufs_{};
    std::array<float, kRtSubBlock * 2U> rt_reverb_buf_{};

    // Telemetry mirror updated atomically from RT / off-RT threads (pollTelemetry is 100% lock-free)
    std::atomic<uint32_t> tel_active_voices_{0};
    std::atomic<uint32_t> tel_anon_pool_kb_{0};
    std::atomic<uint32_t> tel_mmap_active_kb_{0};
    std::atomic<uint32_t> tel_pit_ready_count_{0};
    std::atomic<float>    tel_peak_dbfs_{-96.0f};
    std::atomic<float>    tel_lufs_{-24.0f};
    std::atomic<int16_t>  tel_bpm_x10_{800};
    std::atomic<uint8_t>  tel_key_pc_{9};
    std::atomic<uint8_t>  tel_form_section_{0};
    std::array<std::atomic<uint8_t>, 12> tel_active_instruments_{};

    OboeDualPathOutput   audio_output_;
    AircheckFlacRecorder recorder_;
};

} // namespace daytool::radio
