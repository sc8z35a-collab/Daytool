#include "ensemble_pit_controller.hpp"

#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <limits>

namespace daytool::radio {

namespace {

uint64_t satAddU64(uint64_t a, uint64_t b) noexcept {
    return (a > UINT64_MAX - b) ? UINT64_MAX : (a + b);
}

uint32_t mulClampU32(uint64_t a, uint64_t b) noexcept {
    if (a != 0ULL && b > UINT64_MAX / a) {
        return UINT32_MAX;
    }
    const uint64_t prod = a * b;
    return static_cast<uint32_t>(std::min<uint64_t>(prod, UINT32_MAX));
}

uint8_t clampToInstrumentRange(uint16_t inst_id, int midi_note) noexcept {
    const auto& spec = canonicalInstrument(inst_id);
    const int lo = std::clamp<int>(static_cast<int>(spec.min_note), 0, 127);
    const int hi = std::clamp<int>(static_cast<int>(spec.max_note), lo, 127);
    int safe = std::clamp(midi_note, -256, 512);
    while (safe < lo) safe += 12;
    while (safe > hi) safe -= 12;
    return static_cast<uint8_t>(std::clamp(safe, lo, hi));
}

uint8_t nearestPitchInRegister(uint8_t pitch_class, int target_midi, uint16_t inst_id) noexcept {
    const int safe_target = std::clamp(target_midi, 0, 127);
    int best = safe_target;
    int best_dist = 999;
    for (int oct = 1; oct <= 8; ++oct) {
        const int cand = oct * 12 + static_cast<int>(pitch_class % 12U);
        const int dist = std::abs(cand - safe_target);
        if (dist < best_dist) {
            best_dist = dist;
            best = cand;
        }
    }
    return clampToInstrumentRange(inst_id, best);
}

} // namespace

void EnsemblePitController::reset(uint32_t station_id,
                                  uint64_t start_frame,
                                  DualEntropySource& rng) noexcept {
    planner_.reset(station_id, rng);
    bar_cursor_frame_ = start_frame;
    prev_lead_note_ = 69;
    prev_bass_note_ = 45;
    prev_station_id_ = static_cast<uint8_t>(station_id % kStationCount);
    recent_bar_hashes_.fill(0);
    recent_hash_cursor_ = 0;
}

void EnsemblePitController::switchStation(uint32_t station_id, DualEntropySource& rng) noexcept {
    planner_.switchStation(station_id, rng);
    prev_station_id_ = static_cast<uint8_t>(station_id % kStationCount);
}

uint32_t EnsemblePitController::sampleCategoricalLogits(const float* logits,
                                                        std::size_t count,
                                                        DualEntropySource& rng,
                                                        float temperature) noexcept {
    if (logits == nullptr || count == 0) return 0;
    const std::size_t n = std::min<std::size_t>(count, 64);
    const float safe_temp = std::isfinite(temperature) ? std::max(0.15f, temperature) : 1.0f;
    const float inv_t = 1.0f / safe_temp;
    float max_l = -std::numeric_limits<float>::infinity();
    for (std::size_t i = 0; i < n; ++i) {
        if (std::isfinite(logits[i]) && logits[i] > max_l) max_l = logits[i];
    }
    if (!std::isfinite(max_l)) {
        return 0;
    }

    float probs[64]{};
    float sum = 0.0f;
    for (std::size_t i = 0; i < n; ++i) {
        if (!std::isfinite(logits[i])) {
            probs[i] = 0.0f;
            continue;
        }
        const float v = std::exp(std::clamp((logits[i] - max_l) * inv_t, -30.0f, 0.0f));
        probs[i] = std::isfinite(v) ? v : 0.0f;
        sum += probs[i];
    }
    if (!std::isfinite(sum) || sum <= 0.0f) return 0;

    // Nucleus / top-p style threshold (p = 0.90) by drawing uniformly and clamping tail.
    const float raw_u = std::clamp(rng.nextUnitFloat(), 0.0f, 1.0f) * sum;
    const float u = std::isfinite(raw_u) ? raw_u : 0.0f;
    float accum = 0.0f;
    uint32_t last_valid = 0;
    for (std::size_t i = 0; i < n; ++i) {
        if (probs[i] > 0.0f) {
            last_valid = static_cast<uint32_t>(i);
            accum += probs[i];
            if (accum >= u) {
                return static_cast<uint32_t>(i);
            }
        }
    }
    return last_valid;
}

uint16_t EnsemblePitController::sampleMaskedInstrument(const std::array<float, 64>& raw_logits,
                                                       uint64_t ready_instrument_mask,
                                                       DualEntropySource& rng,
                                                       float temperature) noexcept {
    if (ready_instrument_mask == 0ULL) {
        return 0;
    }
    std::array<float, 64> masked{};
    bool any_ready = false;
    for (uint32_t id = 0; id < 64U; ++id) {
        if ((ready_instrument_mask & (1ULL << id)) != 0ULL) {
            masked[id] = raw_logits[id];
            any_ready = true;
        } else {
            // Hard -inf logit mask (Idea #2 Ensemble Pit): unloaded instruments are impossible to sample.
            masked[id] = -std::numeric_limits<float>::infinity();
        }
    }
    if (!any_ready) return 0;
    const uint32_t picked = sampleCategoricalLogits(masked.data(), 64U, rng, temperature);
    if (picked >= 64U || (ready_instrument_mask & (1ULL << picked)) == 0ULL) {
        // Guaranteed fallback to lowest set bit
        for (uint16_t id = 0; id < 64U; ++id) {
            if ((ready_instrument_mask & (1ULL << id)) != 0ULL) return id;
        }
        return 0;
    }
    return static_cast<uint16_t>(picked);
}

uint64_t EnsemblePitController::computeMelodicHash(const std::vector<NoteEvent>& notes) const noexcept {
    uint64_t h = 1469598103934665603ULL;
    for (const auto& n : notes) {
        if (n.role == static_cast<uint8_t>(TrackRole::Lead)) {
            h ^= static_cast<uint64_t>(n.midi_note);
            h *= 1099511628211ULL;
            h ^= static_cast<uint64_t>(n.duration_frames >> 9U);
            h *= 1099511628211ULL;
        }
    }
    return h;
}

void EnsemblePitController::generateDeterministicFallbackBar(const BarPlan& plan,
                                                             uint64_t ready_instrument_mask,
                                                             uint32_t frames_per_bar,
                                                             uint16_t lead_inst,
                                                             uint16_t harm_inst,
                                                             uint16_t bass_inst,
                                                             std::vector<NoteEvent>& notes) {
    (void)ready_instrument_mask;
    const uint32_t safe_bar = std::max<uint32_t>(4U, frames_per_bar);
    const uint32_t beat = std::max<uint32_t>(1U, safe_bar / 4U);

    // Warm chorale bass + gentle arpeggio continuity under severe thermal throttling.
    NoteEvent bass{};
    bass.start_frame = bar_cursor_frame_;
    bass.duration_frames = std::max<uint32_t>(
        1U, (safe_bar > beat / 4U) ? (safe_bar - beat / 4U) : safe_bar);
    bass.instrument_id = bass_inst;
    bass.midi_note = nearestPitchInRegister(plan.chord.root_pc, 42, bass_inst);
    bass.velocity = 74;
    bass.role = static_cast<uint8_t>(TrackRole::Bass);
    bass.expression_cc11 = 96;
    bass.pan = 64;
    bass.reverb_send = 32;
    notes.push_back(bass);

    for (uint32_t b = 0; b < 4U; ++b) {
        NoteEvent arp{};
        arp.start_frame = satAddU64(bar_cursor_frame_, static_cast<uint64_t>(b) * beat);
        arp.duration_frames = static_cast<uint32_t>(
            std::min<uint64_t>(static_cast<uint64_t>(beat) + static_cast<uint64_t>(beat / 2U), UINT32_MAX));
        arp.instrument_id = (b % 2U == 0U) ? lead_inst : harm_inst;
        const uint8_t pc = plan.chord.tones[b % 4U];
        arp.midi_note = nearestPitchInRegister(pc, (b % 2U == 0U) ? 67 : 58, arp.instrument_id);
        arp.velocity = static_cast<uint8_t>(62 + (b == 0 ? 12 : 0));
        arp.role = static_cast<uint8_t>((b % 2U == 0U) ? TrackRole::Lead : TrackRole::Harmony);
        arp.expression_cc11 = 92;
        arp.pan = std::min<uint8_t>(canonicalInstrument(arp.instrument_id).default_pan, 127U);
        arp.reverb_send = std::min<uint8_t>(canonicalInstrument(arp.instrument_id).default_reverb_send, 127U);
        notes.push_back(arp);
    }
}

void EnsemblePitController::generateNextBar(ISymbolicModelRunner& runner,
                                            DualEntropySource& rng,
                                            uint64_t ready_instrument_mask,
                                            uint32_t sample_rate_hz,
                                            RadioQualityTier quality,
                                            RadioThermalTier thermal,
                                            GeneratedBarOutput& out) {
    const auto t0 = std::chrono::steady_clock::now();

    out.notes.clear();
    if (out.notes.capacity() < 64U) {
        out.notes.reserve(64U);
    }
    out.has_chapter = false;

    const uint32_t safe_sr = (sample_rate_hz == 0U)
        ? 48000U
        : std::clamp(sample_rate_hz, 8000U, 384000U);

    const BarPlan plan = planner_.advanceBar(rng);
    out.plan = plan;

    const float safe_bpm = std::isfinite(plan.bpm) ? std::clamp(plan.bpm, 40.0f, 240.0f) : 84.0f;
    const float safe_energy = std::isfinite(plan.energy) ? std::clamp(plan.energy, 0.0f, 1.0f) : 0.5f;
    const double sec_per_bar = (60.0 / static_cast<double>(safe_bpm)) * 4.0;
    const double raw_bar_frames = sec_per_bar * static_cast<double>(safe_sr);
    const uint32_t max_bar_frames = safe_sr * 16U;
    const uint32_t frames_per_bar = std::isfinite(raw_bar_frames)
        ? static_cast<uint32_t>(std::clamp(std::llround(raw_bar_frames),
                                           static_cast<long long>(safe_sr),
                                           static_cast<long long>(max_bar_frames)))
        : (safe_sr * 2U);
    const uint32_t step16 = std::max<uint32_t>(1U, frames_per_bar / 16U);

    // 16-bar anchor re-injection refreshes rhythmic motif to prevent long-horizon drift.
    if (plan.is_anchor_bar) {
        for (int i = 0; i < 8; ++i) {
            phrase_motif_steps_[i] = static_cast<uint8_t>(std::clamp(rng.nextRange(0, 6), 0, 6));
        }
    }

    // Select ensemble instruments strictly through Idea #2 ready_instrument_mask.
    SymbolicStepLogits role_logits{};
    runner.inferStepLogits(plan, 0, TrackRole::Lead, prev_lead_note_, role_logits);
    const uint16_t lead_inst = sampleMaskedInstrument(role_logits.instrument_logits, ready_instrument_mask, rng, 0.75f);

    runner.inferStepLogits(plan, 0, TrackRole::Harmony, 60, role_logits);
    const uint16_t harm_inst = sampleMaskedInstrument(role_logits.instrument_logits, ready_instrument_mask, rng, 0.85f);

    runner.inferStepLogits(plan, 0, TrackRole::Bass, prev_bass_note_, role_logits);
    const uint16_t bass_inst = sampleMaskedInstrument(role_logits.instrument_logits, ready_instrument_mask, rng, 0.65f);

    runner.inferStepLogits(plan, 0, TrackRole::Perc, 48, role_logits);
    const uint16_t perc_inst = sampleMaskedInstrument(role_logits.instrument_logits, ready_instrument_mask, rng, 0.70f);

    runner.inferStepLogits(plan, 0, TrackRole::Pad, 55, role_logits);
    const uint16_t pad_inst = sampleMaskedInstrument(role_logits.instrument_logits, ready_instrument_mask, rng, 0.70f);

    if (thermal == RADIO_THERMAL_SEVERE) {
        generateDeterministicFallbackBar(
            plan, ready_instrument_mask, frames_per_bar, lead_inst, harm_inst, bass_inst, out.notes);
        // 2 deterministic lead notes per fallback bar -> 64/255 density (never stale from prior bar).
        out.mix_cue.lead_density_u8 = 64U;
    } else {
        const bool is_ultra = (quality == RADIO_QUALITY_ULTRA && thermal == RADIO_THERMAL_NORMAL);

        // --- 1. Bass layer ---
        {
            const uint32_t bass_hits = (plan.section == FormSection::Intro || plan.section == FormSection::Coda)
                ? 1U
                : (plan.station_id == 2 ? 4U : 2U); // walking bass for Jazz
            const uint32_t stride = 16U / bass_hits;
            for (uint32_t h = 0; h < bass_hits; ++h) {
                const uint32_t s = h * stride;
                SymbolicStepLogits lg{};
                runner.inferStepLogits(plan, s, TrackRole::Bass, prev_bass_note_, lg);
                const uint8_t pc = (h == 0)
                    ? plan.chord.root_pc
                    : static_cast<uint8_t>(sampleCategoricalLogits(lg.pitch_class_logits.data(), 12, rng, 0.70f) % 12U);
                const uint8_t note = nearestPitchInRegister(pc, 42, bass_inst);
                prev_bass_note_ = note;

                NoteEvent ev{};
                ev.start_frame = satAddU64(bar_cursor_frame_, static_cast<uint64_t>(s) * step16);
                const double raw_dur = static_cast<double>(stride) * static_cast<double>(step16) * 0.92;
                ev.duration_frames = static_cast<uint32_t>(
                    std::clamp(raw_dur, 1.0, static_cast<double>(UINT32_MAX)));
                ev.instrument_id = bass_inst;
                ev.midi_note = note;
                ev.velocity = static_cast<uint8_t>(std::clamp(static_cast<int>(68 + safe_energy * 32.0f), 45, 112));
                ev.role = static_cast<uint8_t>(TrackRole::Bass);
                ev.expression_cc11 = 104;
                ev.pan = std::min<uint8_t>(canonicalInstrument(bass_inst).default_pan, 127U);
                ev.reverb_send = std::min<uint8_t>(canonicalInstrument(bass_inst).default_reverb_send, 127U);
                out.notes.push_back(ev);
            }
        }

        // --- 2. Harmony & Pad layers ---
        {
            const uint32_t voices = is_ultra ? 3U : 2U;
            const int harmony_center = 58;
            for (uint32_t v = 0; v < voices; ++v) {
                const uint8_t pc = plan.chord.tones[(v + 1U) % 4U];
                const uint8_t note = nearestPitchInRegister(pc, harmony_center + static_cast<int>(v) * 4 - 4, harm_inst);
                const uint32_t delay_steps = (plan.station_id == 2 && (v == 1U)) ? 2U : 0U;
                const uint32_t delay_frames = mulClampU32(delay_steps, step16);
                NoteEvent ev{};
                ev.start_frame = satAddU64(bar_cursor_frame_, static_cast<uint64_t>(delay_frames));
                ev.duration_frames = std::max<uint32_t>(
                    1U, (frames_per_bar > delay_frames) ? (frames_per_bar - delay_frames) : step16);
                ev.instrument_id = harm_inst;
                ev.midi_note = note;
                ev.velocity = static_cast<uint8_t>(std::clamp(static_cast<int>(48 + safe_energy * 30.0f), 36, 92));
                ev.role = static_cast<uint8_t>(TrackRole::Harmony);
                ev.expression_cc11 = static_cast<uint8_t>(
                    std::clamp(84 + static_cast<int>(safe_energy * 26.0f), 1, 127));
                ev.sustain_cc64 = (canonicalInstrument(harm_inst).category == InstrumentCategory::Keys) ? 127 : 0;
                ev.pan = static_cast<uint8_t>(std::clamp(
                    static_cast<int>(canonicalInstrument(harm_inst).default_pan) + (static_cast<int>(v) - 1) * 10,
                    16, 112));
                ev.reverb_send = std::min<uint8_t>(canonicalInstrument(harm_inst).default_reverb_send, 127U);
                out.notes.push_back(ev);
            }

            if (plan.section != FormSection::Intro || is_ultra) {
                NoteEvent pad{};
                pad.start_frame = bar_cursor_frame_;
                pad.duration_frames = std::max<uint32_t>(1U, frames_per_bar);
                pad.instrument_id = pad_inst;
                pad.midi_note = nearestPitchInRegister(plan.chord.tones[2], 54, pad_inst);
                pad.velocity = static_cast<uint8_t>(std::clamp(static_cast<int>(38 + safe_energy * 24.0f), 30, 74));
                pad.role = static_cast<uint8_t>(TrackRole::Pad);
                pad.expression_cc11 = 88;
                pad.pan = 64;
                pad.reverb_send = std::min<uint8_t>(canonicalInstrument(pad_inst).default_reverb_send, 127U);
                out.notes.push_back(pad);
            }
        }

        // --- 3. Expressive Lead Melody layer (AI-scored + anti-loop check) ---
        uint32_t lead_note_count = 0;
        {
            uint32_t s = 0;
            while (s < 16U) {
                const float density = (plan.section == FormSection::Intro || plan.section == FormSection::Coda)
                    ? 0.42f
                    : (0.58f + 0.25f * safe_energy);
                const bool on_strong = (s % 4U == 0U);
                if (!on_strong && rng.nextUnitFloat() > density) {
                    s += 2U;
                    continue;
                }

                SymbolicStepLogits lg{};
                runner.inferStepLogits(plan, s, TrackRole::Lead, prev_lead_note_, lg);

                // Subtle motif coherence bias on phrase beats (strictly mod 12 to prevent OOB write).
                const uint8_t motif_pc = static_cast<uint8_t>(
                    plan.scale_pcs[phrase_motif_steps_[(s / 2U) & 7U] % 7U] % 12U);
                lg.pitch_class_logits[motif_pc] += 0.35f;

                const uint8_t pc = static_cast<uint8_t>(
                    sampleCategoricalLogits(lg.pitch_class_logits.data(), 12, rng, 0.92f) % 12U);
                const uint32_t dur_cls = sampleCategoricalLogits(lg.duration_logits.data(), 4, rng, 0.85f) % 4U;
                const uint32_t vel_cls = sampleCategoricalLogits(lg.velocity_logits.data(), 4, rng, 0.80f) % 4U;

                static constexpr uint32_t kDurSteps[4] = {1U, 2U, 4U, 8U};
                static constexpr uint8_t  kVelVals[4]  = {52U, 72U, 92U, 108U};

                uint32_t dur_steps = kDurSteps[dur_cls];
                if (s + dur_steps > 16U) dur_steps = 16U - s;
                if (dur_steps == 0U) break;

                // Keep melody in expressive singing register and avoid wide jarring jumps.
                const int target_center = std::clamp(static_cast<int>(prev_lead_note_), 60, 78);
                uint8_t note = nearestPitchInRegister(pc, target_center, lead_inst);

                // Micro-humanization (+/- 14 ms timing feel, non-negative frame, overflow-safe)
                const int64_t jitter_frames = static_cast<int64_t>(
                    (std::clamp(rng.nextUnitFloat(), 0.0f, 1.0f) - 0.5f) * static_cast<float>(safe_sr) * 0.018f);
                const uint64_t raw_start = satAddU64(bar_cursor_frame_, static_cast<uint64_t>(s) * step16);
                uint64_t start_frame = raw_start;
                if (jitter_frames < 0) {
                    const uint64_t delta = static_cast<uint64_t>(-jitter_frames);
                    if (raw_start >= delta) {
                        start_frame = raw_start - delta;
                    }
                } else {
                    const uint64_t delta = static_cast<uint64_t>(jitter_frames);
                    start_frame = satAddU64(raw_start, delta);
                }

                NoteEvent ev{};
                ev.start_frame = start_frame;
                const double raw_dur = static_cast<double>(dur_steps) * static_cast<double>(step16) * 0.94;
                ev.duration_frames = static_cast<uint32_t>(
                    std::clamp(raw_dur, 1.0, static_cast<double>(UINT32_MAX)));
                ev.instrument_id = lead_inst;
                ev.midi_note = note;
                ev.velocity = static_cast<uint8_t>(std::clamp(
                    static_cast<int>(kVelVals[vel_cls]) + rng.nextRange(-6, 6), 38, 118));
                ev.role = static_cast<uint8_t>(TrackRole::Lead);
                ev.articulation = (dur_steps == 1U) ? 1U : 0U;
                ev.expression_cc11 = static_cast<uint8_t>(
                    std::clamp(92 + static_cast<int>(safe_energy * 30.0f), 1, 127));
                ev.pan = std::min<uint8_t>(canonicalInstrument(lead_inst).default_pan, 127U);
                ev.reverb_send = std::min<uint8_t>(canonicalInstrument(lead_inst).default_reverb_send, 127U);
                out.notes.push_back(ev);

                prev_lead_note_ = note;
                ++lead_note_count;
                s += dur_steps;
            }
        }

        // --- 4. Countermelody in Ultra tier during Development/BridgeB ---
        if (is_ultra && (plan.section == FormSection::Development || plan.section == FormSection::BridgeB)) {
            const uint16_t counter_inst = (harm_inst != lead_inst) ? harm_inst : lead_inst;
            const uint8_t lead_pan = std::min<uint8_t>(canonicalInstrument(lead_inst).default_pan, 127U);
            for (uint32_t beat = 0; beat < 2U; ++beat) {
                const uint8_t pc = plan.chord.tones[(beat * 2U + 1U) % 4U];
                NoteEvent ev{};
                ev.start_frame = satAddU64(bar_cursor_frame_, static_cast<uint64_t>(beat * 8U + 2U) * step16);
                ev.duration_frames = std::max<uint32_t>(1U, mulClampU32(6ULL, step16));
                ev.instrument_id = counter_inst;
                ev.midi_note = nearestPitchInRegister(pc, 64, counter_inst);
                ev.velocity = 64;
                ev.role = static_cast<uint8_t>(TrackRole::Harmony);
                ev.expression_cc11 = 86;
                ev.pan = static_cast<uint8_t>(127U - lead_pan);
                ev.reverb_send = std::min<uint8_t>(canonicalInstrument(counter_inst).default_reverb_send, 127U);
                out.notes.push_back(ev);
            }
        }

        // --- 5. Subtle Acoustic Percussion layer ---
        if (plan.section != FormSection::Intro && plan.section != FormSection::Coda) {
            for (uint32_t s = 0; s < 16U; s += 4U) {
                if (plan.station_id == 0 && s != 0U) continue; // Sparse timpani accent for Nocturne
                NoteEvent ev{};
                ev.start_frame = satAddU64(bar_cursor_frame_, static_cast<uint64_t>(s) * step16);
                ev.duration_frames = std::max<uint32_t>(1U, mulClampU32(2ULL, step16));
                ev.instrument_id = perc_inst;
                ev.midi_note = clampToInstrumentRange(
                    perc_inst, (s == 0U) ? 42 : ((s == 8U) ? 48 : 54));
                ev.velocity = static_cast<uint8_t>(std::clamp(
                    static_cast<int>((s == 0U ? 66 : 44) + safe_energy * 24.0f), 28, 96));
                ev.role = static_cast<uint8_t>(TrackRole::Perc);
                ev.expression_cc11 = 96;
                ev.pan = std::min<uint8_t>(canonicalInstrument(perc_inst).default_pan, 127U);
                ev.reverb_send = std::min<uint8_t>(canonicalInstrument(perc_inst).default_reverb_send, 127U);
                out.notes.push_back(ev);
            }
        }

        // Anti-loop check: if this bar's lead contour matches any of the last 32 bars,
        // perturb one lead note to another valid chord tone so infinite radio never locks into a loop.
        const uint64_t h = computeMelodicHash(out.notes);
        bool duplicated = false;
        if (h != 1469598103934665603ULL) {
            for (uint64_t prev_h : recent_bar_hashes_) {
                if (prev_h == h) {
                    duplicated = true;
                    break;
                }
            }
        }
        if (duplicated) {
            for (auto& n : out.notes) {
                if (n.role == static_cast<uint8_t>(TrackRole::Lead)) {
                    const std::size_t tone_idx = static_cast<std::size_t>(std::clamp(rng.nextRange(0, 3), 0, 3));
                    const uint8_t alt_pc = plan.chord.tones[tone_idx];
                    n.midi_note = nearestPitchInRegister(alt_pc, static_cast<int>(n.midi_note) + 3, n.instrument_id);
                    break;
                }
            }
        }
        recent_bar_hashes_[recent_hash_cursor_ & 31U] = computeMelodicHash(out.notes);
        ++recent_hash_cursor_;

        out.mix_cue.lead_density_u8 = static_cast<uint8_t>(std::min<uint32_t>(255U, lead_note_count * 32U));
    }

    // Sort events strictly by start_frame for wait-free linear consumption by RT synth.
    std::sort(out.notes.begin(), out.notes.end(), [](const NoteEvent& a, const NoteEvent& b) {
        return a.start_frame < b.start_frame;
    });

    // Populate Idea #3 BarMixCue
    out.mix_cue.start_frame = bar_cursor_frame_;
    out.mix_cue.station_id = static_cast<uint16_t>(plan.station_id % kStationCount);
    out.mix_cue.bpm_x10 = static_cast<int16_t>(
        std::clamp<long>(std::lrintf(safe_bpm * 10.0f), 400L, 2400L));
    const bool is_minor_like = (plan.mode == ScaleMode::Minor || plan.mode == ScaleMode::Dorian);
    out.mix_cue.key_pc = static_cast<uint8_t>(((plan.tonic_pc % 12U) & 0x0FU) | (is_minor_like ? 0x10U : 0x00U));
    out.mix_cue.form_section = static_cast<uint8_t>(plan.section);
    out.mix_cue.energy_u8 = static_cast<uint8_t>(std::clamp(static_cast<int>(safe_energy * 255.0f), 0, 255));
    out.mix_cue.reverb_room_u8 = static_cast<uint8_t>(
        (plan.station_id == 4 || plan.station_id == 1) ? 185 : (plan.station_id == 2 ? 105 : 145));

    // Unique active instrument list (max 12) for telemetry UI (guard < kRdpkMaxInstruments so 0xFF sentinel is safe)
    std::memset(out.mix_cue.active_instruments, 0xFF, sizeof(out.mix_cue.active_instruments));
    uint8_t active_n = 0;
    for (const auto& ev : out.notes) {
        if (ev.instrument_id >= kRdpkMaxInstruments) continue;
        const uint8_t id = static_cast<uint8_t>(ev.instrument_id);
        bool exists = false;
        for (uint8_t k = 0; k < active_n; ++k) {
            if (out.mix_cue.active_instruments[k] == id) {
                exists = true;
                break;
            }
        }
        if (!exists && active_n < 12U) {
            out.mix_cue.active_instruments[active_n++] = id;
        }
    }
    out.mix_cue.active_count = active_n;

    // Idea #B: Emit broadcast chapter marker on form section change or key modulation
    if (plan.section_changed || plan.key_modulated) {
        out.has_chapter = true;
        out.chapter.frame_position = bar_cursor_frame_;
        out.chapter.station_id = static_cast<uint16_t>(plan.station_id % kStationCount);
        out.chapter.bpm_x10 = out.mix_cue.bpm_x10;
        out.chapter.key_pc = out.mix_cue.key_pc;
        out.chapter.form_section = out.mix_cue.form_section;
        out.chapter.reason = plan.key_modulated ? 1 : 0;
        std::snprintf(out.chapter.title,
                      sizeof(out.chapter.title),
                      "%s - %s %s (%.0f BPM)",
                      formSectionName(plan.section),
                      pitchClassName(out.mix_cue.key_pc),
                      is_minor_like ? "Minor" : "Major",
                      static_cast<double>(safe_bpm));
    }

    bar_cursor_frame_ = satAddU64(bar_cursor_frame_, frames_per_bar);
    out.next_bar_start_frame = bar_cursor_frame_;

    const auto t1 = std::chrono::steady_clock::now();
    const int64_t elapsed_us = std::chrono::duration_cast<std::chrono::microseconds>(t1 - t0).count();
    out.infer_elapsed_us = static_cast<uint32_t>(
        std::clamp<int64_t>(elapsed_us, 0LL, static_cast<int64_t>(UINT32_MAX)));
}

} // namespace daytool::radio
