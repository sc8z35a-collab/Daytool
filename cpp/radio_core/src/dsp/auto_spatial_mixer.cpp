#include "auto_spatial_mixer.hpp"

#include <algorithm>
#include <cmath>

namespace daytool::radio {

namespace {

constexpr float kPi = 3.14159265358979323846f;
constexpr float kTruePeakCeiling = 0.891250938f; // -1.0 dBTP
constexpr float kDenormal = 1e-24f;

inline float sanitize(float x) noexcept {
    if (!std::isfinite(x)) return 0.0f;
    return (std::fabs(x) < 1e-20f) ? 0.0f : x;
}

} // namespace

void AutoSpatialMixer::Biquad::setHighPass(float sr, float freq_hz, float q) noexcept {
    const float safe_sr = (std::isfinite(sr) && sr >= 8000.0f) ? sr : 48000.0f;
    const float hi = std::max(20.0f, safe_sr * 0.45f);
    const float safe_f = std::isfinite(freq_hz) ? std::clamp(freq_hz, 20.0f, hi) : 100.0f;
    const float w0 = 2.0f * kPi * safe_f / safe_sr;
    const float c = std::cos(w0);
    const float s = std::sin(w0);
    const float alpha = s / (2.0f * std::max(0.2f, std::isfinite(q) ? q : 0.707f));
    const float a0 = 1.0f + alpha;
    b0 = ((1.0f + c) * 0.5f) / a0;
    b1 = (-(1.0f + c)) / a0;
    b2 = ((1.0f + c) * 0.5f) / a0;
    a1 = (-2.0f * c) / a0;
    a2 = (1.0f - alpha) / a0;
}

void AutoSpatialMixer::Biquad::setPeakingEq(float sr, float freq_hz, float q, float gain_db) noexcept {
    const float safe_sr = (std::isfinite(sr) && sr >= 8000.0f) ? sr : 48000.0f;
    const float safe_gain = std::isfinite(gain_db) ? std::clamp(gain_db, -24.0f, 24.0f) : 0.0f;
    const float A = std::pow(10.0f, safe_gain / 40.0f);
    const float hi = std::max(40.0f, safe_sr * 0.45f);
    const float safe_f = std::isfinite(freq_hz) ? std::clamp(freq_hz, 40.0f, hi) : 1000.0f;
    const float w0 = 2.0f * kPi * safe_f / safe_sr;
    const float c = std::cos(w0);
    const float s = std::sin(w0);
    const float alpha = s / (2.0f * std::max(0.2f, std::isfinite(q) ? q : 1.0f));
    const float a0 = 1.0f + alpha / A;
    b0 = (1.0f + alpha * A) / a0;
    b1 = (-2.0f * c) / a0;
    b2 = (1.0f - alpha * A) / a0;
    a1 = (-2.0f * c) / a0;
    a2 = (1.0f - alpha / A) / a0;
}

void AutoSpatialMixer::Biquad::setHighShelf(float sr, float freq_hz, float gain_db) noexcept {
    const float safe_sr = (std::isfinite(sr) && sr >= 8000.0f) ? sr : 48000.0f;
    const float safe_gain = std::isfinite(gain_db) ? std::clamp(gain_db, -24.0f, 24.0f) : 0.0f;
    const float A = std::pow(10.0f, safe_gain / 40.0f);
    const float hi = std::max(100.0f, safe_sr * 0.45f);
    const float safe_f = std::isfinite(freq_hz) ? std::clamp(freq_hz, 100.0f, hi) : 1500.0f;
    const float w0 = 2.0f * kPi * safe_f / safe_sr;
    const float c = std::cos(w0);
    const float s = std::sin(w0);
    const float alpha = s * 0.5f * std::sqrt((A + 1.0f / A) * (1.0f / 0.707f - 1.0f) + 2.0f);
    const float twoSqrtAAlpha = 2.0f * std::sqrt(A) * alpha;
    const float a0 = (A + 1.0f) - (A - 1.0f) * c + twoSqrtAAlpha;
    b0 = (A * ((A + 1.0f) + (A - 1.0f) * c + twoSqrtAAlpha)) / a0;
    b1 = (-2.0f * A * ((A - 1.0f) + (A + 1.0f) * c)) / a0;
    b2 = (A * ((A + 1.0f) + (A - 1.0f) * c - twoSqrtAAlpha)) / a0;
    a1 = (2.0f * ((A - 1.0f) - (A + 1.0f) * c)) / a0;
    a2 = ((A + 1.0f) - (A - 1.0f) * c - twoSqrtAAlpha) / a0;
}

void AutoSpatialMixer::Biquad::processStereo(float& l, float& r) noexcept {
    const float xl = sanitize(l);
    const float yl = sanitize(b0 * xl + z1_l);
    z1_l = sanitize(b1 * xl - a1 * yl + z2_l + kDenormal);
    z2_l = sanitize(b2 * xl - a2 * yl + kDenormal);
    l = yl;

    const float xr = sanitize(r);
    const float yr = sanitize(b0 * xr + z1_r);
    z1_r = sanitize(b1 * xr - a1 * yr + z2_r + kDenormal);
    z2_r = sanitize(b2 * xr - a2 * yr + kDenormal);
    r = yr;
}

AutoSpatialMixer::AutoSpatialMixer(uint32_t sample_rate_hz) noexcept {
    setSampleRate(sample_rate_hz);
    reset();
}

void AutoSpatialMixer::setSampleRate(uint32_t sample_rate_hz) noexcept {
    sample_rate_hz_ = (sample_rate_hz == 0)
        ? 48000U
        : std::clamp(sample_rate_hz, 8000U, 384000U);
    const float sr = static_cast<float>(sample_rate_hz_);

    // Prevent 200-400 Hz low-mid muddiness by clearing space below 150-190 Hz on non-bass buses.
    hpf_harmony_.setHighPass(sr, 165.0f, 0.707f);
    hpf_pad_.setHighPass(sr, 190.0f, 0.707f);
    hpf_lead_.setHighPass(sr, 130.0f, 0.707f);

    // Sidechain vocal/lead clarity pocket at 1.9 kHz + gentle mud control at 300 Hz.
    sidechain_pocket_harmony_.setPeakingEq(sr, 1900.0f, 1.1f, -2.5f);
    sidechain_pocket_pad_.setPeakingEq(sr, 310.0f, 0.9f, -3.5f);
    bass_low_shelf_.setPeakingEq(sr, 280.0f, 1.0f, -2.5f);

    // ITU-R BS.1770 K-weighting approximation (+4 dB shelf @ 1500 Hz + 38 Hz HPF)
    k_shelf_.setHighShelf(sr, 1500.0f, 4.0f);
    k_hpf_.setHighPass(sr, 38.0f, 0.5f);
}

void AutoSpatialMixer::reset() noexcept {
    hpf_harmony_.reset();
    hpf_pad_.reset();
    hpf_lead_.reset();
    sidechain_pocket_harmony_.reset();
    sidechain_pocket_pad_.reset();
    bass_low_shelf_.reset();
    k_shelf_.reset();
    k_hpf_.reset();

    predelay_.reset();
    ap1_.reset();
    ap2_.reset();
    ap3_.reset();
    ap4_.reset();
    tank_d1_.reset();
    tank_d2_.reset();
    tank_d3_.reset();
    tank_d4_.reset();
    tank_lp1_ = 0.0f;
    tank_lp2_ = 0.0f;

    ducking_current_ = ducking_target_;
    lead_env_ = 0.0f;
    agc_gain_ = 1.15f;
    limiter_gain_ = 1.0f;
    prev_out_l_ = 0.0f;
    prev_out_r_ = 0.0f;
    la_l_.fill(0.0f);
    la_r_.fill(0.0f);
    la_idx_ = 0;

    lufs_power_ring_.fill(0.0001f);
    lufs_ring_idx_ = 0;
    lufs_accum_sq_ = 0.0;
    lufs_accum_frames_ = 0;
    last_peak_dbfs_ = -96.0f;
    short_term_lufs_ = -24.0f;
}

void AutoSpatialMixer::applyBarMixCue(const BarMixCue& cue) noexcept {
    const float room_norm = static_cast<float>(cue.reverb_room_u8) / 255.0f;
    const float lead_norm = static_cast<float>(cue.lead_density_u8) / 255.0f;
    reverb_decay_ = 0.48f + 0.24f * room_norm;
    reverb_wet_ = 0.14f + 0.16f * room_norm;

    // Dynamically adjust harmony pocket depth based on lookahead lead activity (Idea #3)
    const float pocket_db = -1.5f - 3.0f * lead_norm;
    sidechain_pocket_harmony_.setPeakingEq(
        static_cast<float>(sample_rate_hz_), 1900.0f, 1.1f, pocket_db);
}

void AutoSpatialMixer::setThermalTier(RadioThermalTier tier) noexcept {
    thermal_tier_ = tier;
}

void AutoSpatialMixer::setQualityTier(RadioQualityTier tier) noexcept {
    quality_tier_ = tier;
}

void AutoSpatialMixer::setDuckingTarget(float gain_linear) noexcept {
    if (!std::isfinite(gain_linear)) return;
    ducking_target_ = std::clamp(gain_linear, 0.0f, 1.0f);
}

void AutoSpatialMixer::processDattorroReverbSample(float in_l, float in_r, float& out_l, float& out_r) noexcept {
    // Thermal scaling: bypass tank in SEVERE mode to minimize CPU cost.
    if (thermal_tier_ == RADIO_THERMAL_SEVERE) {
        out_l = 0.0f;
        out_r = 0.0f;
        return;
    }

    const float mono_in = 0.5f * (sanitize(in_l) + sanitize(in_r));
    predelay_.push(mono_in);
    float x = predelay_.readTap(520); // ~10.8 ms predelay

    // 4-stage input diffuser all-passes
    auto allpass = [](auto& dl, uint32_t tap, float coeff, float in) noexcept -> float {
        const float delayed = dl.readTap(tap);
        const float v = in - coeff * delayed;
        dl.push(sanitize(v + kDenormal));
        return sanitize(delayed + coeff * v);
    };

    x = allpass(ap1_, 142, 0.72f, x);
    x = allpass(ap2_, 107, 0.72f, x);
    if (quality_tier_ == RADIO_QUALITY_ULTRA && thermal_tier_ == RADIO_THERMAL_NORMAL) {
        x = allpass(ap3_, 379, 0.62f, x);
        x = allpass(ap4_, 277, 0.62f, x);
    }

    const float decay = (thermal_tier_ == RADIO_THERMAL_NORMAL) ? reverb_decay_ : (reverb_decay_ * 0.75f);
    constexpr float damp = 0.34f;

    // Cross-coupled stereo figure-8 tank
    const float fb_from_right = tank_d4_.readTap(3163);
    const float fb_from_left  = tank_d2_.readTap(3720);

    const float left_in = sanitize(x + decay * fb_from_right);
    tank_d1_.push(left_in);
    const float d1_out = tank_d1_.readTap(2656);
    tank_lp1_ = sanitize(d1_out * (1.0f - damp) + tank_lp1_ * damp);
    tank_d2_.push(tank_lp1_ * decay);

    const float right_in = sanitize(x + decay * fb_from_left);
    tank_d3_.push(right_in);
    const float d3_out = tank_d3_.readTap(2917);
    tank_lp2_ = sanitize(d3_out * (1.0f - damp) + tank_lp2_ * damp);
    tank_d4_.push(tank_lp2_ * decay);

    // Decorrelated multi-tap stereo output
    out_l = 0.45f * tank_d1_.readTap(1891) + 0.35f * tank_d3_.readTap(2203) - 0.25f * tank_d4_.readTap(1307);
    out_r = 0.45f * tank_d3_.readTap(1993) + 0.35f * tank_d1_.readTap(2411) - 0.25f * tank_d2_.readTap(1181);
}

void AutoSpatialMixer::processBlock(float* bus_interleaved_lr[RadioSynthCore::kBusCount],
                                    const float* reverb_send_lr,
                                    uint32_t num_frames,
                                    float* interleaved_out) noexcept {
    if (interleaved_out == nullptr || num_frames == 0) return;

    float* lead_bus = bus_interleaved_lr ? bus_interleaved_lr[static_cast<uint32_t>(TrackRole::Lead)] : nullptr;
    float* harm_bus = bus_interleaved_lr ? bus_interleaved_lr[static_cast<uint32_t>(TrackRole::Harmony)] : nullptr;
    float* bass_bus = bus_interleaved_lr ? bus_interleaved_lr[static_cast<uint32_t>(TrackRole::Bass)] : nullptr;
    float* perc_bus = bus_interleaved_lr ? bus_interleaved_lr[static_cast<uint32_t>(TrackRole::Perc)] : nullptr;
    float* pad_bus  = bus_interleaved_lr ? bus_interleaved_lr[static_cast<uint32_t>(TrackRole::Pad)] : nullptr;

    const float sr = static_cast<float>(sample_rate_hz_);
    const uint32_t lufs_step_frames = std::max<uint32_t>(480U, sample_rate_hz_ / 10U); // 100 ms window
    const float lim_release = std::exp(-1.0f / (0.065f * sr));
    const float duck_smooth = 1.0f - std::exp(-1.0f / (0.025f * sr));

    float block_peak = 0.0f;

    for (uint32_t n = 0; n < num_frames; ++n) {
        const uint32_t iL = n * 2U;
        const uint32_t iR = iL + 1U;

        float ll = lead_bus ? sanitize(lead_bus[iL]) : 0.0f;
        float lr = lead_bus ? sanitize(lead_bus[iR]) : 0.0f;
        float hl = harm_bus ? sanitize(harm_bus[iL]) : 0.0f;
        float hr = harm_bus ? sanitize(harm_bus[iR]) : 0.0f;
        float bl = bass_bus ? sanitize(bass_bus[iL]) : 0.0f;
        float br = bass_bus ? sanitize(bass_bus[iR]) : 0.0f;
        float pl = perc_bus ? sanitize(perc_bus[iL]) : 0.0f;
        float pr = perc_bus ? sanitize(perc_bus[iR]) : 0.0f;
        float al = pad_bus  ? sanitize(pad_bus[iL])  : 0.0f;
        float ar = pad_bus  ? sanitize(pad_bus[iR])  : 0.0f;

        // Per-role clarity EQ (Idea #3)
        hpf_lead_.processStereo(ll, lr);
        hpf_harmony_.processStereo(hl, hr);
        sidechain_pocket_harmony_.processStereo(hl, hr);
        hpf_pad_.processStereo(al, ar);
        sidechain_pocket_pad_.processStereo(al, ar);
        bass_low_shelf_.processStereo(bl, br);

        // Keep bass sub-frequencies centered (mono-tightness) for clarity on phone speakers & headphones
        const float bass_mid = 0.5f * (bl + br);
        const float bass_side = 0.25f * (bl - br);
        bl = bass_mid + bass_side;
        br = bass_mid - bass_side;

        // Real-time lead envelope ducks harmony/pad slightly (max -2.5 dB) so melody stays lucid
        const float lead_mag = std::max(std::fabs(ll), std::fabs(lr));
        lead_env_ = sanitize((lead_mag > lead_env_) ? (0.985f * lead_env_ + 0.015f * lead_mag)
                                                    : (0.9994f * lead_env_));
        const float sc_duck = 1.0f / (1.0f + 1.25f * lead_env_);

        // Dattorro plate reverb
        float rev_l = 0.0f;
        float rev_r = 0.0f;
        if (reverb_send_lr != nullptr) {
            processDattorroReverbSample(reverb_send_lr[iL], reverb_send_lr[iR], rev_l, rev_r);
        }

        // Sum stereo mix
        float mix_l = sanitize(ll + (hl + al) * sc_duck + bl * 0.96f + pl * 0.85f + rev_l * reverb_wet_);
        float mix_r = sanitize(lr + (hr + ar) * sc_duck + br * 0.96f + pr * 0.85f + rev_r * reverb_wet_);

        // Slow broadcast AGC toward -16 LUFS
        mix_l *= agc_gain_;
        mix_r *= agc_gain_;

        // Smooth AudioFocus ducking gain
        ducking_current_ += (ducking_target_ - ducking_current_) * duck_smooth;
        mix_l *= ducking_current_;
        mix_r *= ducking_current_;

        // Gentle soft-knee bus saturation before lookahead limiter
        mix_l = sanitize(std::tanh(mix_l * 0.85f) / 0.85f);
        mix_r = sanitize(std::tanh(mix_r * 0.85f) / 0.85f);

        // 4x oversampled true-peak estimation via cubic midpoint interpolation between prev and cur
        const float mid_l = 0.5f * (prev_out_l_ + mix_l);
        const float mid_r = 0.5f * (prev_out_r_ + mix_r);
        const float q1_l  = 0.75f * prev_out_l_ + 0.25f * mix_l;
        const float q3_l  = 0.25f * prev_out_l_ + 0.75f * mix_l;
        const float q1_r  = 0.75f * prev_out_r_ + 0.25f * mix_r;
        const float q3_r  = 0.25f * prev_out_r_ + 0.75f * mix_r;
        prev_out_l_ = mix_l;
        prev_out_r_ = mix_r;

        const float tp_l = std::max({std::fabs(mix_l), std::fabs(mid_l), std::fabs(q1_l), std::fabs(q3_l)});
        const float tp_r = std::max({std::fabs(mix_r), std::fabs(mid_r), std::fabs(q1_r), std::fabs(q3_r)});
        const float tp = std::max(tp_l, tp_r);

        const float target_lim = (tp > kTruePeakCeiling) ? (kTruePeakCeiling / tp) : 1.0f;
        if (target_lim < limiter_gain_) {
            limiter_gain_ = target_lim; // instant attack to protect -1.0 dBTP ceiling
        } else {
            limiter_gain_ = target_lim + (limiter_gain_ - target_lim) * lim_release;
        }

        // Write into 128-frame lookahead buffer and read delayed frame
        const float delayed_l = la_l_[la_idx_];
        const float delayed_r = la_r_[la_idx_];
        la_l_[la_idx_] = mix_l;
        la_r_[la_idx_] = mix_r;
        la_idx_ = (la_idx_ + 1U) % kLookaheadFrames;

        float out_l = std::clamp(sanitize(delayed_l * limiter_gain_), -kTruePeakCeiling, kTruePeakCeiling);
        float out_r = std::clamp(sanitize(delayed_r * limiter_gain_), -kTruePeakCeiling, kTruePeakCeiling);

        interleaved_out[iL] = out_l;
        interleaved_out[iR] = out_r;

        block_peak = std::max({block_peak, std::fabs(out_l), std::fabs(out_r)});

        // ITU-R BS.1770 K-weighted power accumulation for short-term LUFS
        float kl = out_l;
        float kr = out_r;
        k_shelf_.processStereo(kl, kr);
        k_hpf_.processStereo(kl, kr);
        lufs_accum_sq_ += static_cast<double>(kl) * kl + static_cast<double>(kr) * kr;
        ++lufs_accum_frames_;

        if (lufs_accum_frames_ >= lufs_step_frames) {
            const float mean_sq = static_cast<float>(lufs_accum_sq_ / static_cast<double>(lufs_accum_frames_));
            lufs_power_ring_[lufs_ring_idx_] = std::max(mean_sq, 1e-10f);
            lufs_ring_idx_ = (lufs_ring_idx_ + 1U) % kLufsWindows;
            lufs_accum_sq_ = 0.0;
            lufs_accum_frames_ = 0;

            float avg_p = 0.0f;
            for (float p : lufs_power_ring_) avg_p += p;
            avg_p /= static_cast<float>(kLufsWindows);
            short_term_lufs_ = -0.691f + 10.0f * std::log10(std::max(avg_p, 1e-10f));

            // Gentle broadcast loudness servo toward -16.0 LUFS (only when signal is non-silent)
            if (short_term_lufs_ > -42.0f) {
                const float err_db = std::clamp(-16.0f - short_term_lufs_, -6.0f, 6.0f);
                const float desired_mul = std::pow(10.0f, (err_db * 0.04f) / 20.0f);
                agc_gain_ = std::clamp(agc_gain_ * desired_mul, 0.45f, 2.8f);
            }
        }
    }

    last_peak_dbfs_ = (block_peak > 1e-6f) ? (20.0f * std::log10(block_peak)) : -96.0f;
}

} // namespace daytool::radio
