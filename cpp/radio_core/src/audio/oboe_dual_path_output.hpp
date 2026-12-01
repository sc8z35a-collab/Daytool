#pragma once

#include "../../include/radio_engine_c_api.h"

#include <atomic>
#include <cstdint>
#include <functional>

namespace daytool::radio {

// Idea #1 + Q21:A Dual-Path Oboe 1.11.2 Output Engine:
// - Normal playback: prefers PerformanceMode::PowerSavingOffloaded (4-8s burst rendering)
//   allowing POCO F7 Snapdragon 8s Gen 4 AP cores to enter deep sleep between bursts.
// - Aircheck recording active: executes flushFromFrame() + 300 ms equal-power crossfade
//   into a 20-40 ms direct LowLatency/None PCM stream so live hearing and FLAC recording
//   remain synchronized with <40 ms latency.
// - Also supports headless_mode (host Linux / CI offline verification) cleanly.
class OboeDualPathOutput {
public:
    // Callback invoked on the audio thread to fill `num_frames` interleaved stereo float32 samples.
    // Must be strictly RT-safe (zero allocation, zero locks).
    using RenderCallbackFn = void (*)(void* user_data,
                                      float* interleaved_stereo,
                                      uint32_t num_frames) noexcept;

    OboeDualPathOutput();
    ~OboeDualPathOutput();

    OboeDualPathOutput(const OboeDualPathOutput&) = delete;
    OboeDualPathOutput& operator=(const OboeDualPathOutput&) = delete;

    bool start(uint32_t sample_rate_hz,
               bool prefer_pcm_offload,
               bool recording_active,
               RadioQualityTier quality,
               RenderCallbackFn render_cb,
               void* user_data);

    // Switches seamlessly between Offload and Direct-Recording path (Q21:A) with 300ms crossfade.
    bool reconfigureForRecording(bool recording_active, RadioQualityTier quality);

    void stop() noexcept;

    RadioOutputMode currentOutputMode() const noexcept {
        return static_cast<RadioOutputMode>(output_mode_.load(std::memory_order_acquire));
    }

    uint64_t xrunCount() const noexcept {
        return xrun_count_.load(std::memory_order_relaxed);
    }

    bool isRunning() const noexcept {
        return running_.load(std::memory_order_acquire);
    }

private:
    class Impl;
    Impl* impl_{nullptr};

    std::atomic<uint8_t>  output_mode_{static_cast<uint8_t>(RADIO_OUTPUT_IDLE)};
    std::atomic<uint64_t> xrun_count_{0};
    std::atomic<bool>     running_{false};
};

} // namespace daytool::radio
