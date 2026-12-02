#pragma once

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <vector>

#include "core/sim_types.hpp"

namespace simbench {

inline constexpr float kAudioHardLimiterPeak = 0.944f;  // -0.5 dBFS ceiling (Idea B guard)
inline constexpr uint32_t kMaxModalVoices = 16;
inline constexpr uint32_t kMaxModesPerVoice = 8;

class ModalAudioSynth {
public:
    explicit ModalAudioSynth(uint32_t sample_rate_hz = 48000);

    void Reset();
    void SetEnabled(bool enabled);
    bool IsEnabled() const { return enabled_; }
    void SetTierLimits(uint32_t max_voices, uint32_t modes_per_voice);

    /// Aggregates collision storms (keeps top-4 highest impulse events per frame) and triggers modal voices.
    void IngestFrameCollisions(
        const std::vector<CollisionImpulseEvent>& events,
        float world_width,
        float cavitation_level
    );

    /// Renders stereo interleaved float PCM (`frame_count * 2` floats), guaranteed finite and <= 0.944 peak.
    size_t RenderStereo(float* out_interleaved, size_t frame_count);

    float LastPeakLinear() const { return last_peak_.load(std::memory_order_acquire); }

private:
    struct ModeOsc {
        float y1 = 0.0f;
        float y2 = 0.0f;
        float a1 = 0.0f;
        float a2 = 0.0f;
        float gain = 0.0f;
        bool active = false;
    };

    struct ModalVoice {
        bool active = false;
        float energy = 0.0f;
        float pan_l = 0.707f;
        float pan_r = 0.707f;
        uint32_t active_modes = 0;
        std::array<ModeOsc, kMaxModesPerVoice> modes{};
    };

    void TriggerVoice(const CollisionImpulseEvent& ev, float world_width);
    float NextNoiseSample();

    uint32_t sample_rate_ = 48000;
    bool enabled_ = true;
    uint32_t max_voices_ = 16;
    uint32_t modes_per_voice_ = 8;
    float cavitation_level_ = 0.0f;
    std::atomic<float> last_peak_{0.0f};
    uint32_t noise_state_ = 0x12345678u;

    // DC blocker state (stereo)
    float dc_x1_l_ = 0.0f;
    float dc_y1_l_ = 0.0f;
    float dc_x1_r_ = 0.0f;
    float dc_y1_r_ = 0.0f;

    // Fluid cavitation 1-pole bandpass state
    float cav_lp_ = 0.0f;

    std::array<ModalVoice, kMaxModalVoices> voices_{};
};

}  // namespace simbench
