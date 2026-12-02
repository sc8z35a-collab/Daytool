#include "audio/sim_modal_audio.hpp"

#include <algorithm>
#include <cmath>
#include <limits>

namespace simbench {

namespace {

constexpr float kTwoPi = 6.28318530717958647692f;
constexpr float kDenormalThreshold = 1e-18f;

inline float FlushDenormal(float x) {
    return (std::isfinite(x) && std::fabs(x) >= kDenormalThreshold) ? x : 0.0f;
}

struct MaterialAcousticSpec {
    float base_hz;
    float damping_sec;
    std::array<float, kMaxModesPerVoice> ratios;
};

const MaterialAcousticSpec& AcousticForMaterial(uint8_t mat_id) {
    static const MaterialAcousticSpec kSpecs[8] = {
        // 0: Steel (bright inharmonic metallic ringing)
        {380.0f, 0.55f, {1.0f, 2.756f, 5.404f, 8.933f, 11.42f, 14.11f, 17.8f, 21.3f}},
        // 1: Wood (warm damped marimba-like)
        {210.0f, 0.14f, {1.0f, 2.04f, 3.89f, 5.12f, 6.75f, 8.10f, 9.60f, 11.2f}},
        // 2: Rubber (low damped thud)
        {95.0f, 0.07f, {1.0f, 1.52f, 2.18f, 3.05f, 4.10f, 5.05f, 6.10f, 7.20f}},
        // 3: Glass (crystalline high bell partials)
        {690.0f, 0.65f, {1.0f, 2.32f, 4.19f, 6.08f, 8.41f, 10.72f, 13.1f, 15.8f}},
        // 4: Ice (crisp brittle crackle)
        {520.0f, 0.24f, {1.0f, 2.15f, 3.67f, 5.45f, 7.21f, 9.35f, 11.5f, 13.9f}},
        // 5: Mirror (glass-steel hybrid)
        {620.0f, 0.48f, {1.0f, 2.45f, 4.55f, 6.90f, 9.20f, 11.8f, 14.2f, 16.9f}},
        // 6: Stone (heavy dry impact)
        {170.0f, 0.11f, {1.0f, 1.78f, 2.91f, 4.12f, 5.33f, 6.80f, 8.15f, 9.50f}},
        // 7: Emitter
        {310.0f, 0.20f, {1.0f, 2.0f, 3.0f, 4.0f, 5.0f, 6.0f, 7.0f, 8.0f}},
    };
    return kSpecs[mat_id < 8u ? mat_id : 0u];
}

}  // namespace

ModalAudioSynth::ModalAudioSynth(uint32_t sample_rate_hz)
    : sample_rate_(std::clamp(sample_rate_hz, 24000u, 96000u)) {
    Reset();
}

void ModalAudioSynth::Reset() {
    for (auto& v : voices_) {
        v = ModalVoice{};
    }
    cavitation_level_ = 0.0f;
    last_peak_.store(0.0f, std::memory_order_release);
    dc_x1_l_ = dc_y1_l_ = dc_x1_r_ = dc_y1_r_ = 0.0f;
    cav_lp_ = 0.0f;
}

void ModalAudioSynth::SetEnabled(bool enabled) {
    if (enabled_ && !enabled) {
        Reset();
    }
    enabled_ = enabled;
}

void ModalAudioSynth::SetTierLimits(uint32_t max_voices, uint32_t modes_per_voice) {
    max_voices_ = std::clamp(max_voices, 2u, kMaxModalVoices);
    modes_per_voice_ = std::clamp(modes_per_voice, 2u, kMaxModesPerVoice);
    for (uint32_t i = max_voices_; i < kMaxModalVoices; ++i) {
        voices_[i] = ModalVoice{};
    }
}

float ModalAudioSynth::NextNoiseSample() {
    uint32_t x = noise_state_;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    noise_state_ = x == 0u ? 0x6D2B79F5u : x;
    return (static_cast<float>(noise_state_ & 0xFFFFu) / 32768.0f) - 1.0f;
}

void ModalAudioSynth::TriggerVoice(const CollisionImpulseEvent& ev, float world_width) {
    if (!std::isfinite(ev.impulse) || ev.impulse <= 0.25f) {
        return;
    }

    // Select either an inactive voice or the lowest-energy active voice inside current tier voice cap
    uint32_t slot = 0;
    float lowest_energy = 1e9f;
    for (uint32_t i = 0; i < max_voices_; ++i) {
        if (!voices_[i].active) {
            slot = i;
            break;
        }
        if (voices_[i].energy < lowest_energy) {
            lowest_energy = voices_[i].energy;
            slot = i;
        }
    }

    const auto& spec = AcousticForMaterial(ev.material_a);
    const float safe_mass = ClampFinite(ev.mass_kg, 0.2f, 50000.0f, 1.0f);
    const float mass_scale = std::clamp(std::pow(safe_mass, -0.22f), 0.45f, 1.9f);
    const float norm_impulse = ClampFinite(ev.impulse / 35.0f, 0.04f, 1.0f, 0.04f);
    const float safe_half_w = std::max(2.0f, ClampFinite(world_width, 4.0f, 500.0f, 32.0f) * 0.5f);
    const float safe_x = ClampFinite(ev.x, -safe_half_w, safe_half_w, 0.0f);
    const float pan = std::clamp(safe_x / safe_half_w, -1.0f, 1.0f);

    auto& v = voices_[slot];
    v = ModalVoice{};
    v.active = true;
    v.energy = norm_impulse;
    v.pan_l = std::sqrt(std::max(0.0f, 0.5f * (1.0f - pan)));
    v.pan_r = std::sqrt(std::max(0.0f, 0.5f * (1.0f + pan)));
    v.active_modes = modes_per_voice_;

    const float sr = static_cast<float>(sample_rate_);
    const float nyquist = 0.44f * sr;
    bool any_mode = false;

    for (uint32_t m = 0; m < modes_per_voice_; ++m) {
        auto& osc = v.modes[m];
        const float freq = spec.base_hz * mass_scale * spec.ratios[m];
        if (!std::isfinite(freq) || freq < 35.0f || freq >= nyquist) {
            osc.active = false;
            continue;
        }
        const float tau = std::max(0.015f, spec.damping_sec / (1.0f + 0.35f * static_cast<float>(m)));
        const float radius = std::exp(-1.0f / (tau * sr));
        const float w = kTwoPi * freq / sr;
        osc.a1 = 2.0f * radius * std::cos(w);
        osc.a2 = -(radius * radius);
        osc.gain = (norm_impulse * 0.32f) / (1.0f + 0.45f * static_cast<float>(m));
        // Impulse excitation of 2nd-order resonant filter
        osc.y2 = 0.0f;
        osc.y1 = osc.gain * std::sin(w);
        osc.active = true;
        any_mode = true;
    }
    if (!any_mode) {
        v.active = false;
    }
}

void ModalAudioSynth::IngestFrameCollisions(
    const std::vector<CollisionImpulseEvent>& events,
    float world_width,
    float cavitation_level
) {
    cavitation_level_ = ClampFinite(cavitation_level, 0.0f, 1.0f, 0.0f);
    if (!enabled_ || events.empty()) {
        return;
    }

    // Collision-storm aggregation (Idea B protection): heap-free, NaN-safe Top-4 selection
    constexpr size_t kMaxTop = 4u;
    std::array<size_t, kMaxTop> top_idx{};
    std::array<float, kMaxTop> top_imp{};
    size_t top_count = 0;

    for (size_t i = 0; i < events.size(); ++i) {
        const float imp = events[i].impulse;
        if (!std::isfinite(imp) || imp <= 0.25f) {
            continue;
        }
        size_t insert_at = top_count;
        while (insert_at > 0 && imp > top_imp[insert_at - 1]) {
            if (insert_at < kMaxTop) {
                top_imp[insert_at] = top_imp[insert_at - 1];
                top_idx[insert_at] = top_idx[insert_at - 1];
            }
            --insert_at;
        }
        if (insert_at < kMaxTop) {
            top_imp[insert_at] = imp;
            top_idx[insert_at] = i;
            if (top_count < kMaxTop) {
                ++top_count;
            }
        }
    }

    for (size_t k = 0; k < top_count; ++k) {
        TriggerVoice(events[top_idx[k]], world_width);
    }
}

size_t ModalAudioSynth::RenderStereo(float* out_interleaved, size_t frame_count) {
    if (out_interleaved == nullptr || frame_count == 0 ||
        frame_count > (std::numeric_limits<size_t>::max() / 2u)) {
        return 0;
    }
    if (!enabled_) {
        std::fill(out_interleaved, out_interleaved + frame_count * 2u, 0.0f);
        last_peak_.store(0.0f, std::memory_order_release);
        return frame_count;
    }

    float frame_peak = 0.0f;

    for (size_t n = 0; n < frame_count; ++n) {
        float mix_l = 0.0f;
        float mix_r = 0.0f;

        for (uint32_t vi = 0; vi < max_voices_; ++vi) {
            auto& v = voices_[vi];
            if (!v.active) {
                continue;
            }
            float sample = 0.0f;
            float max_env = 0.0f;
            const uint32_t mode_limit = std::min(v.active_modes, kMaxModesPerVoice);
            for (uint32_t mi = 0; mi < mode_limit; ++mi) {
                auto& osc = v.modes[mi];
                if (!osc.active) {
                    continue;
                }
                const float y0 = FlushDenormal(osc.a1 * osc.y1 + osc.a2 * osc.y2);
                osc.y2 = FlushDenormal(osc.y1);
                osc.y1 = y0;
                sample += osc.y1;
                // Check both y1 and y2 so a waveform zero-crossing does not prematurely kill the voice
                max_env = std::max(max_env, std::max(std::fabs(osc.y1), std::fabs(osc.y2)));
            }
            v.energy = max_env;
            if (max_env < 1e-4f) {
                v.active = false;
            }
            mix_l += sample * v.pan_l;
            mix_r += sample * v.pan_r;
        }

        // Subtle fluid cavitation bubble noise bed
        if (cavitation_level_ > 0.02f) {
            const float white = NextNoiseSample();
            cav_lp_ = FlushDenormal(cav_lp_ * 0.86f + white * 0.14f);
            const float cav = (white - cav_lp_) * cavitation_level_ * 0.06f;
            mix_l += cav;
            mix_r += cav;
        }

        // NaN/Inf guard
        if (!std::isfinite(mix_l)) mix_l = 0.0f;
        if (!std::isfinite(mix_r)) mix_r = 0.0f;

        // 1st-order DC blocker
        const float out_l = FlushDenormal(mix_l - dc_x1_l_ + 0.995f * dc_y1_l_);
        dc_x1_l_ = mix_l;
        dc_y1_l_ = out_l;

        const float out_r = FlushDenormal(mix_r - dc_x1_r_ + 0.995f * dc_y1_r_);
        dc_x1_r_ = mix_r;
        dc_y1_r_ = out_r;

        // Soft saturation + strict -0.5 dBFS (0.944) hard limiter
        const float sat_l = std::tanh(dc_y1_l_ * 1.15f) * kAudioHardLimiterPeak;
        const float sat_r = std::tanh(dc_y1_r_ * 1.15f) * kAudioHardLimiterPeak;
        const float lim_l = ClampFinite(sat_l, -kAudioHardLimiterPeak, kAudioHardLimiterPeak, 0.0f);
        const float lim_r = ClampFinite(sat_r, -kAudioHardLimiterPeak, kAudioHardLimiterPeak, 0.0f);

        out_interleaved[n * 2u] = lim_l;
        out_interleaved[n * 2u + 1u] = lim_r;
        frame_peak = std::max(frame_peak, std::max(std::fabs(lim_l), std::fabs(lim_r)));
    }

    last_peak_.store(frame_peak, std::memory_order_release);
    return frame_count;
}

}  // namespace simbench
