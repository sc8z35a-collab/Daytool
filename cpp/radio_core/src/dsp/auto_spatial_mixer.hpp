#pragma once

#include "../../include/radio_engine_c_api.h"
#include "../composer/music_types.hpp"
#include "../synth/radio_synth_core.hpp"

#include <array>
#include <cmath>
#include <cstdint>

namespace daytool::radio {

// Idea #3: Auto-Orchestration Spatial Mixer + Broadcast Mastering Chain.
// Hard real-time contract: ZERO heap allocations, ZERO mutexes, pre-allocated delay lines.
// Features:
// - Per-role HPF / dynamic sidechain presence pocket driven by 16-bar BarMixCue lookahead
// - Stereo Dattorro plate reverb (fixed-size delay lines, 4-tier thermal scaling)
// - Slow broadcast AGC targeting -16 LUFS + ITU-R BS.1770 K-weighted short-term LUFS meter
// - 4x oversampled lookahead true-peak limiter capped strictly at -1.0 dBTP (0.89125)
// - Ducking gain smoothing + NaN/Inf/denormal guard
class AutoSpatialMixer {
public:
    static constexpr uint32_t kMaxBlockFrames = 2048;

    explicit AutoSpatialMixer(uint32_t sample_rate_hz = 48000) noexcept;

    void setSampleRate(uint32_t sample_rate_hz) noexcept;
    void reset() noexcept;

    void applyBarMixCue(const BarMixCue& cue) noexcept;
    void setThermalTier(RadioThermalTier tier) noexcept;
    void setQualityTier(RadioQualityTier tier) noexcept;
    void setDuckingTarget(float gain_linear) noexcept;

    // Mixes 5 role buses + reverb send into `interleaved_out` (length = num_frames * 2).
    void processBlock(float* bus_interleaved_lr[RadioSynthCore::kBusCount],
                      const float* reverb_send_lr,
                      uint32_t num_frames,
                      float* interleaved_out) noexcept;

    float lastPeakDbfs() const noexcept { return last_peak_dbfs_; }
    float shortTermLufs() const noexcept { return short_term_lufs_; }

private:
    struct Biquad {
        float b0{1.0f}, b1{0.0f}, b2{0.0f}, a1{0.0f}, a2{0.0f};
        float z1_l{0.0f}, z2_l{0.0f}, z1_r{0.0f}, z2_r{0.0f};

        void reset() noexcept { z1_l = z2_l = z1_r = z2_r = 0.0f; }

        void setHighPass(float sr, float freq_hz, float q) noexcept;
        void setPeakingEq(float sr, float freq_hz, float q, float gain_db) noexcept;
        void setHighShelf(float sr, float freq_hz, float gain_db) noexcept;

        void processStereo(float& l, float& r) noexcept;
    };

    template <uint32_t MaxLen>
    struct FixedDelayLine {
        std::array<float, MaxLen> buf{};
        uint32_t write_idx{0};

        void reset() noexcept {
            buf.fill(0.0f);
            write_idx = 0;
        }

        void push(float x) noexcept {
            buf[write_idx] = std::isfinite(x) ? x : 0.0f;
            write_idx = (write_idx + 1U) % MaxLen;
        }

        float readTap(uint32_t delay_samples) const noexcept {
            const uint32_t d = (delay_samples == 0U)
                ? 1U
                : ((delay_samples >= MaxLen) ? (MaxLen - 1U) : delay_samples);
            const uint32_t idx = (write_idx + MaxLen - d) % MaxLen;
            return buf[idx];
        }
    };

    void processDattorroReverbSample(float in_l, float in_r, float& out_l, float& out_r) noexcept;

    uint32_t sample_rate_hz_{48000};
    RadioThermalTier thermal_tier_{RADIO_THERMAL_NORMAL};
    RadioQualityTier quality_tier_{RADIO_QUALITY_STANDARD};

    // Role EQ filters
    Biquad hpf_harmony_;
    Biquad hpf_pad_;
    Biquad hpf_lead_;
    Biquad sidechain_pocket_harmony_;
    Biquad sidechain_pocket_pad_;
    Biquad bass_low_shelf_;

    // K-weighting filters for ITU-R BS.1770 LUFS metering
    Biquad k_shelf_;
    Biquad k_hpf_;

    // Dattorro-inspired plate reverb (fixed pre-allocated buffers, zero heap alloc)
    FixedDelayLine<1024> predelay_;
    FixedDelayLine<256>  ap1_;
    FixedDelayLine<256>  ap2_;
    FixedDelayLine<512>  ap3_;
    FixedDelayLine<512>  ap4_;
    FixedDelayLine<4096> tank_d1_;
    FixedDelayLine<4096> tank_d2_;
    FixedDelayLine<4096> tank_d3_;
    FixedDelayLine<4096> tank_d4_;
    float tank_lp1_{0.0f};
    float tank_lp2_{0.0f};
    float reverb_decay_{0.62f};
    float reverb_wet_{0.24f};

    // Dynamic ducking, sidechain envelope, broadcast AGC, and 4x OS lookahead limiter
    float ducking_target_{1.0f};
    float ducking_current_{1.0f};
    float lead_env_{0.0f};
    float agc_gain_{1.15f};
    float limiter_gain_{1.0f};
    float prev_out_l_{0.0f};
    float prev_out_r_{0.0f};

    // Lookahead ring for click-free true-peak limiting (~2.5 ms @ 48 kHz = 120 frames)
    static constexpr uint32_t kLookaheadFrames = 128;
    std::array<float, kLookaheadFrames> la_l_{};
    std::array<float, kLookaheadFrames> la_r_{};
    uint32_t la_idx_{0};

    // Short-term LUFS sliding ring (30 blocks of 100 ms = 3.0 s)
    static constexpr uint32_t kLufsWindows = 30;
    std::array<float, kLufsWindows> lufs_power_ring_{};
    uint32_t lufs_ring_idx_{0};
    double   lufs_accum_sq_{0.0};
    uint32_t lufs_accum_frames_{0};

    float last_peak_dbfs_{-96.0f};
    float short_term_lufs_{-24.0f};
};

} // namespace daytool::radio
