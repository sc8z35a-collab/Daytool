#include "audio/sim_modal_audio.hpp"

#include <algorithm>
#include <cmath>

namespace simbench {

namespace {

constexpr float kTwoPi = 6.28318530717958647692f;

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
    last_peak_ = 0.0f;
    dc_x1_l_ = dc_y1_l_ = dc_x1_r_ = dc_y1_r_ = 0.0f;
    cav_lp_ = 0.0f;
}

void ModalAudioSynth::SetTierLimits(uint32_t max_voices, uint32_t modes_per_voice) {
    max_voices_ = std::clamp(max_voices, 2u, kMaxModalVoices);
    modes_per_voice_ = std::clamp(modes_per_voice, 2u, kMaxModesPerVoice);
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
    const float mass_scale = std::clamp(std::pow(std::max(0.2f, ev.mass_kg), -0.22f), 0.45f, 1.9f);
    const float norm_impulse = std::clamp(ev.impulse / 35.0f, 0.04f, 1.0f);
    const float pan = std::clamp(ev.x / std::max(2.0f, world_width * 0.5f), -1.0f, 1.0f);

    auto& v = voices_[slot];
    v.active = true;
    v.energy = norm_impulse;
    v.pan_l = std::sqrt(0.5f * (1.0f - pan));
    v.pan_r = std::sqrt(0.5f * (1.0f + pan));
    v.active_modes = modes_per_voice_;

    const float sr = static_cast<float>(sample_rate_);
    const float nyquist = 0.44f * sr;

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

    // Collision-storm aggregation (Idea B protection): sort indices and trigger at most top 4 collisions per frame
    std::vector<size_t> order(events.size());
    for (size_t i = 0; i < events.size(); ++i) {
        order[i] = i;
    }
    const size_t kTopN = std::min<size_t>(4u, events.size());
    std::partial_sort(
        order.begin(),
        order.begin() + static_cast<std::ptrdiff_t>(kTopN),
        order.end(),
        [&](size_t a, size_t b) { return events[a].impulse > events[b].impulse; }
    );

    for (size_t k = 0; k < kTopN; ++k) {
        const auto& ev = events[order[k]];
        if (std::isfinite(ev.impulse) && ev.impulse > 0.25f) {
            TriggerVoice(ev, world_width);
        }
    }
}

size_t ModalAudioSynth::RenderStereo(float* out_interleaved, size_t frame_count) {
    if (out_interleaved == nullptr || frame_count == 0) {
        return 0;
    }
    if (!enabled_) {
        std::fill(out_interleaved, out_interleaved + frame_count * 2, 0.0f);
        last_peak_ = 0.0f;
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
            float max_abs = 0.0f;
            for (uint32_t mi = 0; mi < v.active_modes; ++mi) {
                auto& osc = v.modes[mi];
                if (!osc.active) {
                    continue;
                }
                const float y0 = osc.a1 * osc.y1 + osc.a2 * osc.y2;
                osc.y2 = osc.y1;
                osc.y1 = std::isfinite(y0) ? y0 : 0.0f;
                sample += osc.y1;
                max_abs = std::max(max_abs, std::fabs(osc.y1));
            }
            v.energy = max_abs;
            if (max_abs < 1e-4f) {
                v.active = false;
            }
            mix_l += sample * v.pan_l;
            mix_r += sample * v.pan_r;
        }

        // Subtle fluid cavitation bubble noise bed
        if (cavitation_level_ > 0.02f) {
            const float white = NextNoiseSample();
            cav_lp_ = cav_lp_ * 0.86f + white * 0.14f;
            const float cav = (white - cav_lp_) * cavitation_level_ * 0.06f;
            mix_l += cav;
            mix_r += cav;
        }

        // NaN/Inf guard
        if (!std::isfinite(mix_l)) mix_l = 0.0f;
        if (!std::isfinite(mix_r)) mix_r = 0.0f;

        // 1st-order DC blocker
        const float out_l = mix_l - dc_x1_l_ + 0.995f * dc_y1_l_;
        dc_x1_l_ = mix_l;
        dc_y1_l_ = std::isfinite(out_l) ? out_l : 0.0f;

        const float out_r = mix_r - dc_x1_r_ + 0.995f * dc_y1_r_;
        dc_x1_r_ = mix_r;
        dc_y1_r_ = std::isfinite(out_r) ? out_r : 0.0f;

        // Soft saturation + strict -0.5 dBFS (0.944) hard limiter
        const float sat_l = std::tanh(dc_y1_l_ * 1.15f) * kAudioHardLimiterPeak;
        const float sat_r = std::tanh(dc_y1_r_ * 1.15f) * kAudioHardLimiterPeak;
        const float lim_l = std::clamp(sat_l, -kAudioHardLimiterPeak, kAudioHardLimiterPeak);
        const float lim_r = std::clamp(sat_r, -kAudioHardLimiterPeak, kAudioHardLimiterPeak);

        out_interleaved[n * 2] = lim_l;
        out_interleaved[n * 2 + 1] = lim_r;
        frame_peak = std::max(frame_peak, std::max(std::fabs(lim_l), std::fabs(lim_r)));
    }

    last_peak_ = frame_peak;
    return frame_count;
}

}  // namespace simbench
