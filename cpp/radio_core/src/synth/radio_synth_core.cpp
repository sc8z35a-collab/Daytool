#include "radio_synth_core.hpp"

#include <algorithm>
#include <cmath>
#include <cstring>
#include <limits>

namespace daytool::radio {

namespace {

constexpr float kPi = 3.14159265358979323846f;
constexpr float kDenormalGuard = 1e-24f;

inline float sanitizeFloat(float x) noexcept {
    if (!std::isfinite(x)) return 0.0f;
    return (std::fabs(x) < 1e-20f) ? 0.0f : x;
}

inline float hermite4(float y0, float y1, float y2, float y3, float t) noexcept {
    const float c0 = y1;
    const float c1 = 0.5f * (y2 - y0);
    const float c2 = y0 - 2.5f * y1 + 2.0f * y2 - 0.5f * y3;
    const float c3 = 0.5f * (y3 - y0) + 1.5f * (y1 - y2);
    return ((c3 * t + c2) * t + c1) * t + c0;
}

} // namespace

RadioSynthCore::RadioSynthCore(uint32_t sample_rate_hz) noexcept {
    setSampleRate(sample_rate_hz);
}

void RadioSynthCore::setSampleRate(uint32_t sample_rate_hz) noexcept {
    const uint32_t clamped = (sample_rate_hz == 0)
        ? 48000U
        : std::clamp(sample_rate_hz, 8000U, 384000U);
    if (clamped != sample_rate_hz_) {
        sample_rate_hz_ = clamped;
        resetAllVoices();
    }
}

void RadioSynthCore::setVoiceBudget(uint32_t max_active_voices) noexcept {
    voice_budget_ = std::clamp(max_active_voices, 16U, kMaxVoices);
}

void RadioSynthCore::resetAllVoices() noexcept {
    for (auto& v : voices_) {
        v = Voice{};
    }
    active_voice_count_ = 0;
}

RadioSynthCore::Voice* RadioSynthCore::allocateVoiceSlot() noexcept {
    const uint32_t budget = std::clamp(voice_budget_, 1U, kMaxVoices);
    // 1. Prefer inactive slot within current voice budget.
    for (uint32_t i = 0; i < budget; ++i) {
        if (!voices_[i].active) {
            return &voices_[i];
        }
    }

    // 2. Steal already-fading (FastStealFade) voices first, then quietest Release, then oldest active voice.
    Voice* victim = &voices_[0];
    float lowest_score = 1e9f;
    uint64_t oldest_age = UINT64_MAX;
    for (uint32_t i = 0; i < budget; ++i) {
        Voice& v = voices_[i];
        const float env = std::isfinite(v.env_val) ? std::max(0.0f, v.env_val) : -1.0f;
        const float stage_bias = (v.stage == EnvStage::FastStealFade) ? -1.0f
                               : (v.stage == EnvStage::Release)       ? 0.0f
                                                                      : 1.5f;
        const float score = env + stage_bias +
                            (v.role == static_cast<uint8_t>(TrackRole::Lead) ? 2.0f : 0.0f);
        if (score < lowest_score || (score == lowest_score && v.age_counter < oldest_age)) {
            lowest_score = score;
            oldest_age = v.age_counter;
            victim = &v;
        }
    }
    return victim;
}

void RadioSynthCore::sampleHermite(const RuntimeRegion& region,
                                   double pos,
                                   float& out_l,
                                   float& out_r) noexcept {
    const uint32_t total = region.desc.total_frames;
    if (total == 0 || !std::isfinite(pos)) {
        out_l = 0.0f;
        out_r = 0.0f;
        return;
    }

    const uint32_t last = total - 1U;
    const double clamped_pos = std::clamp(pos, 0.0, static_cast<double>(last));
    const uint32_t i1 = std::min(static_cast<uint32_t>(clamped_pos), last);
    const float frac = std::clamp(static_cast<float>(clamped_pos - static_cast<double>(i1)), 0.0f, 1.0f);
    const uint32_t i0 = (i1 > 0U) ? (i1 - 1U) : 0U;
    const uint32_t i2 = (i1 < last) ? (i1 + 1U) : last;
    const uint32_t i3 = (i2 < last) ? (i2 + 1U) : last;

    float l0, r0, l1, r1, l2, r2, l3, r3;
    RdpkBank::readStereoFrame(region, i0, l0, r0);
    RdpkBank::readStereoFrame(region, i1, l1, r1);
    RdpkBank::readStereoFrame(region, i2, l2, r2);
    RdpkBank::readStereoFrame(region, i3, l3, r3);

    out_l = sanitizeFloat(hermite4(l0, l1, l2, l3, frac));
    out_r = sanitizeFloat(hermite4(r0, r1, r2, r3, frac));
}

void RadioSynthCore::triggerNote(const RdpkBank* bank, const NoteEvent& ev) noexcept {
    if (bank == nullptr) return;
    const uint8_t safe_midi = std::min<uint8_t>(ev.midi_note, 127U);
    const uint8_t safe_vel = std::min<uint8_t>(ev.velocity, 127U);
    const RuntimeRegion* region = bank->findRegion(
        ev.instrument_id, safe_midi, safe_vel, ev.articulation, rr_counter_++);
    if (region == nullptr || region->desc.total_frames == 0) return;

    Voice* v = allocateVoiceSlot();
    if (v == nullptr) return;

    const double sr = static_cast<double>(sample_rate_hz_);
    const uint32_t raw_bank_sr = bank->sampleRateHz();
    const double bank_sr = static_cast<double>(raw_bank_sr == 0U ? sample_rate_hz_ : raw_bank_sr);
    const int32_t safe_tune = std::clamp<int32_t>(region->desc.tune_cents, -2400, 2400);
    const int32_t safe_bend = std::clamp<int32_t>(ev.pitch_bend_cents, -2400, 2400);
    const double semitone_delta = static_cast<double>(safe_midi) -
                                  static_cast<double>(std::min<uint8_t>(region->desc.pitch_keycenter, 127U)) +
                                  static_cast<double>(safe_tune + safe_bend) / 100.0;

    v->active = true;
    v->region = region;
    v->age_counter = ++age_seq_;
    v->sample_pos = 0.0;
    const double ratio = (bank_sr / sr) * std::pow(2.0, semitone_delta / 12.0);
    v->pitch_ratio = std::isfinite(ratio) ? std::clamp(ratio, 0.125, 6.0) : 1.0;
    v->role = std::min<uint8_t>(ev.role, static_cast<uint8_t>(kBusCount - 1U));

    // Equal-power stereo panning + velocity + CC11 expression curve
    const float vel_norm = std::clamp(static_cast<float>(safe_vel) / 127.0f, 0.05f, 1.0f);
    const float expr_norm = std::clamp(static_cast<float>(ev.expression_cc11 == 0 ? 100 : ev.expression_cc11) / 127.0f,
                                       0.1f, 1.0f);
    const float reg_gain = std::isfinite(region->desc.region_gain_linear)
        ? std::clamp(region->desc.region_gain_linear, 0.0f, 8.0f)
        : 1.0f;
    const float amp = sanitizeFloat((vel_norm * vel_norm) * expr_norm * reg_gain * 0.42f);
    const float pan_rad = std::clamp(static_cast<float>(ev.pan) / 127.0f, 0.0f, 1.0f) * (kPi * 0.5f);
    v->gain_l = sanitizeFloat(amp * std::cos(pan_rad));
    v->gain_r = sanitizeFloat(amp * std::sin(pan_rad));
    v->reverb_send = std::clamp(static_cast<float>(ev.reverb_send) / 127.0f, 0.0f, 1.0f);

    // AHDSR parameters
    const float atk_sec = std::isfinite(region->desc.attack_sec)
        ? std::clamp(region->desc.attack_sec, 0.0f, 30.0f)
        : 0.005f;
    const float hold_sec = std::isfinite(region->desc.hold_sec)
        ? std::clamp(region->desc.hold_sec, 0.0f, 30.0f)
        : 0.0f;
    const float dec_sec = std::isfinite(region->desc.decay_sec)
        ? std::clamp(region->desc.decay_sec, 0.0f, 60.0f)
        : 0.2f;
    const float rel_base_sec = std::isfinite(region->desc.release_sec)
        ? std::clamp(region->desc.release_sec, 0.001f, 30.0f)
        : 0.1f;
    const float sus = std::isfinite(region->desc.sustain_level)
        ? std::clamp(region->desc.sustain_level, 0.02f, 1.0f)
        : 0.7f;

    const float atk_frames = std::max(16.0f, atk_sec * static_cast<float>(sample_rate_hz_));
    const float raw_atk_inc = 1.0f / atk_frames;
    v->attack_inc = std::isfinite(raw_atk_inc) ? std::clamp(raw_atk_inc, 1e-6f, 1.0f) : 0.01f;
    const double hold_frames_d = static_cast<double>(hold_sec) * sr;
    v->hold_remaining = static_cast<uint32_t>(
        std::clamp(hold_frames_d, 0.0, static_cast<double>(UINT32_MAX - 1U)));
    const float dec_frames = std::max(64.0f, dec_sec * static_cast<float>(sample_rate_hz_));
    const float raw_dec_mul = std::exp(-4.6f / dec_frames);
    v->decay_mul = std::isfinite(raw_dec_mul) ? std::clamp(raw_dec_mul, 0.0f, 0.999999f) : 0.999f;
    v->sustain_level = sus;
    const float rel_sec = rel_base_sec * (ev.sustain_cc64 >= 64 ? 1.65f : 1.0f);
    const float rel_frames = std::max(128.0f, rel_sec * static_cast<float>(sample_rate_hz_));
    const float raw_rel_mul = std::exp(-6.9f / rel_frames);
    v->release_mul = std::isfinite(raw_rel_mul) ? std::clamp(raw_rel_mul, 0.0f, 0.999999f) : 0.999f;
    const float raw_steal_dec = 1.0f / std::max(32.0f, 0.005f * static_cast<float>(sample_rate_hz_));
    v->steal_dec = std::isfinite(raw_steal_dec) ? std::clamp(raw_steal_dec, 1e-5f, 1.0f) : 0.005f;

    v->env_val = 0.0f;
    v->stage = EnvStage::Attack;
    const uint64_t dur = (ev.duration_frames > 0U)
        ? static_cast<uint64_t>(ev.duration_frames)
        : static_cast<uint64_t>(region->desc.total_frames);
    v->note_off_frame = (ev.start_frame > UINT64_MAX - dur) ? UINT64_MAX : (ev.start_frame + dur);

    // Velocity-scaled TPT-SVF 12 dB/oct lowpass cutoff
    const float max_cutoff = std::max(220.0f, 0.44f * static_cast<float>(sample_rate_hz_));
    const float raw_cutoff = std::isfinite(region->desc.filter_cutoff_hz)
        ? region->desc.filter_cutoff_hz
        : 12000.0f;
    const float cutoff = std::clamp(raw_cutoff * (0.45f + 0.55f * vel_norm), 220.0f, max_cutoff);
    const float raw_g = std::tan(kPi * cutoff / static_cast<float>(sample_rate_hz_));
    v->svf_g = std::isfinite(raw_g) ? std::clamp(raw_g, 1e-4f, 100.0f) : 0.5f;
    v->svf_k = 1.41421356f; // Butterworth Q = 0.707
    v->ic1_l = 0.0f;
    v->ic2_l = 0.0f;
    v->ic1_r = 0.0f;
    v->ic2_r = 0.0f;
}

uint32_t RadioSynthCore::renderBuses(const RdpkBank* bank,
                                     uint64_t block_start_frame,
                                     uint32_t num_frames,
                                     float* bus_interleaved_lr[kBusCount],
                                     float* reverb_send_lr) noexcept {
    if (num_frames == 0U ||
        static_cast<std::size_t>(num_frames) > (std::numeric_limits<std::size_t>::max() / (2U * sizeof(float)))) {
        return active_voice_count_;
    }

    const std::size_t bus_bytes = static_cast<std::size_t>(num_frames) * 2U * sizeof(float);
    if (bus_interleaved_lr != nullptr) {
        for (uint32_t b = 0; b < kBusCount; ++b) {
            if (bus_interleaved_lr[b] != nullptr) {
                std::memset(bus_interleaved_lr[b], 0, bus_bytes);
            }
        }
    }
    if (reverb_send_lr != nullptr) {
        std::memset(reverb_send_lr, 0, bus_bytes);
    }

    if (bank == nullptr || bus_interleaved_lr == nullptr) {
        active_voice_count_ = 0;
        return 0;
    }

    uint32_t active_now = 0;
    for (uint32_t vi = 0; vi < kMaxVoices; ++vi) {
        Voice& v = voices_[vi];
        if (!v.active || v.region == nullptr) continue;

        // If voice exceeds shrunk thermal budget, smoothly fade it out over 5 ms instead of cutting hard.
        if (vi >= voice_budget_ && v.stage != EnvStage::FastStealFade) {
            v.stage = EnvStage::FastStealFade;
        }

        const RuntimeRegion& reg = *v.region;
        if (reg.desc.total_frames == 0U) {
            v.active = false;
            v.stage = EnvStage::Off;
            continue;
        }
        const uint8_t safe_role = std::min<uint8_t>(v.role, static_cast<uint8_t>(kBusCount - 1U));
        float* bus = bus_interleaved_lr[safe_role];
        const float g = std::isfinite(v.svf_g) ? std::clamp(v.svf_g, 1e-4f, 100.0f) : 0.5f;
        const float k = std::isfinite(v.svf_k) ? std::clamp(v.svf_k, 0.1f, 10.0f) : 1.41421356f;
        const float denom = 1.0f + g * (g + k);
        const float a1 = (std::isfinite(denom) && denom > 1e-6f) ? (1.0f / denom) : 1.0f;
        const float a2 = g * a1;
        const float a3 = g * a2;

        const bool has_loop = (reg.desc.loop_mode != 0 &&
                               reg.desc.loop_end_frame <= reg.desc.total_frames &&
                               reg.desc.loop_end_frame > reg.desc.loop_start_frame + 4U);
        const double loop_start_d = static_cast<double>(reg.desc.loop_start_frame);
        const double loop_end_d = static_cast<double>(reg.desc.loop_end_frame);
        const double loop_len = has_loop ? (loop_end_d - loop_start_d) : 0.0;
        const double total_frames_d = static_cast<double>(reg.desc.total_frames);

        auto wrapLoopPos = [&](double pos) noexcept -> double {
            if (!has_loop || loop_len <= 0.0 || !std::isfinite(pos)) {
                return pos;
            }
            double rem = std::fmod(pos - loop_start_d, loop_len);
            if (!std::isfinite(rem)) return loop_start_d;
            if (rem < 0.0) rem += loop_len;
            return loop_start_d + rem;
        };

        for (uint32_t n = 0; n < num_frames; ++n) {
            const uint64_t cur_frame = (block_start_frame > UINT64_MAX - n)
                ? UINT64_MAX
                : (block_start_frame + n);
            if (cur_frame >= v.note_off_frame &&
                v.stage != EnvStage::Release &&
                v.stage != EnvStage::FastStealFade) {
                v.stage = EnvStage::Release;
            }

            if (!std::isfinite(v.sample_pos) || v.sample_pos < 0.0) {
                v.active = false;
                v.stage = EnvStage::Off;
                break;
            }
            if (v.sample_pos >= total_frames_d) {
                if (has_loop && loop_len > 0.0 && v.stage != EnvStage::FastStealFade) {
                    v.sample_pos = wrapLoopPos(v.sample_pos);
                    if (!std::isfinite(v.sample_pos) || v.sample_pos < 0.0 || v.sample_pos >= total_frames_d) {
                        v.active = false;
                        v.stage = EnvStage::Off;
                        break;
                    }
                } else {
                    v.active = false;
                    v.stage = EnvStage::Off;
                    break;
                }
            }

            // Envelope step
            switch (v.stage) {
                case EnvStage::Attack:
                    v.env_val += v.attack_inc;
                    if (v.env_val >= 1.0f) {
                        v.env_val = 1.0f;
                        v.stage = (v.hold_remaining > 0U) ? EnvStage::Hold : EnvStage::Decay;
                    }
                    break;
                case EnvStage::Hold:
                    if (v.hold_remaining > 0U) {
                        --v.hold_remaining;
                    } else {
                        v.stage = EnvStage::Decay;
                    }
                    break;
                case EnvStage::Decay:
                    v.env_val = v.sustain_level + (v.env_val - v.sustain_level) * v.decay_mul;
                    if (v.env_val <= v.sustain_level + 0.002f) {
                        v.env_val = v.sustain_level;
                        v.stage = EnvStage::Sustain;
                    }
                    break;
                case EnvStage::Sustain:
                    break;
                case EnvStage::Release:
                    v.env_val *= v.release_mul;
                    if (v.env_val < 0.00025f) {
                        v.active = false;
                        v.stage = EnvStage::Off;
                    }
                    break;
                case EnvStage::FastStealFade:
                    v.env_val -= v.steal_dec;
                    if (v.env_val <= 0.0f) {
                        v.active = false;
                        v.stage = EnvStage::Off;
                    }
                    break;
                case EnvStage::Off:
                    v.active = false;
                    break;
            }
            if (!v.active) break;

            float sl = 0.0f;
            float sr = 0.0f;
            sampleHermite(reg, v.sample_pos, sl, sr);

            // Advance playback cursor with seamless sustain loop wrap
            v.sample_pos += v.pitch_ratio;
            if (has_loop && loop_len > 0.0 && v.sample_pos >= loop_end_d) {
                v.sample_pos = wrapLoopPos(v.sample_pos);
            }

            // TPT-SVF 12 dB/oct lowpass (Cytomic formulation, unconditionally stable)
            const float v3_l = sl - v.ic2_l;
            const float v1_l = a1 * v.ic1_l + a2 * v3_l;
            const float v2_l = v.ic2_l + a2 * v.ic1_l + a3 * v3_l;
            v.ic1_l = sanitizeFloat(2.0f * v1_l - v.ic1_l + kDenormalGuard);
            v.ic2_l = sanitizeFloat(2.0f * v2_l - v.ic2_l + kDenormalGuard);

            const float v3_r = sr - v.ic2_r;
            const float v1_r = a1 * v.ic1_r + a2 * v3_r;
            const float v2_r = v.ic2_r + a2 * v.ic1_r + a3 * v3_r;
            v.ic1_r = sanitizeFloat(2.0f * v1_r - v.ic1_r + kDenormalGuard);
            v.ic2_r = sanitizeFloat(2.0f * v2_r - v.ic2_r + kDenormalGuard);

            const float out_l = sanitizeFloat(v2_l * v.env_val * v.gain_l);
            const float out_r = sanitizeFloat(v2_r * v.env_val * v.gain_r);
            const std::size_t idx = static_cast<std::size_t>(n) * 2U;

            if (bus != nullptr) {
                bus[idx]       += out_l;
                bus[idx + 1U]  += out_r;
            }
            if (reverb_send_lr != nullptr && v.reverb_send > 0.001f) {
                reverb_send_lr[idx]      += sanitizeFloat(out_l * v.reverb_send);
                reverb_send_lr[idx + 1U] += sanitizeFloat(out_r * v.reverb_send);
            }
        }

        if (v.active) {
            ++active_now;
        }
    }

    active_voice_count_ = active_now;
    return active_now;
}

} // namespace daytool::radio
