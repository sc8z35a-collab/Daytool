#include "macro_form_planner.hpp"

#include <algorithm>
#include <cmath>

namespace daytool::radio {

namespace {

constexpr uint8_t kMajorIntervals[7]  = {0, 2, 4, 5, 7, 9, 11};
constexpr uint8_t kMinorIntervals[7]  = {0, 2, 3, 5, 7, 8, 10};
constexpr uint8_t kDorianIntervals[7] = {0, 2, 3, 5, 7, 9, 10};
constexpr uint8_t kLydianIntervals[7] = {0, 2, 4, 6, 7, 9, 11};

// Cycle of fifths transitions for natural musical modulations between movements.
constexpr int8_t kModulationOffsets[6] = {7, 5, 3, 9, 2, 10};

// Varied 8-bar harmonic templates (0-based scale degrees) to avoid 2-chord stagnation.
constexpr std::array<std::array<uint8_t, 8>, 6> kMinorProgressions = {{
    {0, 5, 2, 6, 0, 3, 5, 4}, // i - VI - III - VII - i - iv - VI - V
    {0, 3, 6, 2, 5, 1, 4, 4}, // i - iv - VII - III - VI - ii° - V - V
    {0, 2, 3, 5, 0, 6, 3, 4}, // i - III - iv - VI - i - VII - iv - V
    {5, 6, 0, 0, 3, 2, 1, 4}, // VI - VII - i - i - iv - III - ii° - V
    {0, 4, 5, 2, 3, 0, 1, 4}, // i - v - VI - III - iv - i - ii° - V
    {3, 6, 2, 5, 1, 4, 0, 4}  // circle-of-fifths descent
}};

constexpr std::array<std::array<uint8_t, 8>, 6> kMajorProgressions = {{
    {0, 4, 5, 3, 0, 1, 4, 0}, // I - V - vi - IV - I - ii - V - I
    {0, 5, 1, 4, 2, 5, 1, 4}, // I - vi - ii - V - iii - vi - ii - V
    {3, 4, 2, 5, 1, 4, 0, 0}, // IV - V - iii - vi - ii - V - I - I
    {0, 2, 3, 4, 5, 3, 1, 4}, // I - iii - IV - V - vi - IV - ii - V
    {1, 4, 0, 5, 1, 4, 2, 4}, // ii - V - I - vi - ii - V - iii - V
    {0, 3, 1, 4, 5, 2, 3, 4}  // I - IV - ii - V - vi - iii - IV - V
}};

constexpr FormSection kFormCycle[6] = {
    FormSection::Intro,
    FormSection::ThemeA,
    FormSection::ThemeA,
    FormSection::BridgeB,
    FormSection::Development,
    FormSection::Coda
};

} // namespace

void MacroFormPlanner::fillScalePitchClasses(uint8_t tonic_pc, ScaleMode mode, uint8_t out_pcs[7]) noexcept {
    if (out_pcs == nullptr) return;
    const uint8_t root = static_cast<uint8_t>(tonic_pc % 12U);
    const uint8_t* iv = kMajorIntervals;
    switch (mode) {
        case ScaleMode::Major:  iv = kMajorIntervals; break;
        case ScaleMode::Minor:  iv = kMinorIntervals; break;
        case ScaleMode::Dorian: iv = kDorianIntervals; break;
        case ScaleMode::Lydian: iv = kLydianIntervals; break;
        default:                iv = kMajorIntervals; break;
    }
    for (int i = 0; i < 7; ++i) {
        out_pcs[i] = static_cast<uint8_t>((root + iv[i]) % 12U);
    }
}

ChordSpec MacroFormPlanner::buildChord(uint8_t tonic_pc, ScaleMode mode, uint8_t degree, bool jazz_extensions) noexcept {
    const uint8_t root = static_cast<uint8_t>(tonic_pc % 12U);
    uint8_t scale[7];
    fillScalePitchClasses(root, mode, scale);
    const uint8_t d = static_cast<uint8_t>(degree % 7U);
    ChordSpec c{};
    c.degree = d;
    c.root_pc = scale[d];
    c.tones[0] = scale[d];
    c.tones[1] = scale[(d + 2U) % 7U];
    c.tones[2] = scale[(d + 4U) % 7U];
    c.tones[3] = scale[(d + (jazz_extensions ? 6U : 0U)) % 7U];

    // Raise leading tone on dominant V in minor for strong cadential pull.
    if (mode == ScaleMode::Minor && d == 4U) {
        c.tones[1] = static_cast<uint8_t>((root + 11U) % 12U);
        c.tones[3] = static_cast<uint8_t>((c.root_pc + 10U) % 12U);
        c.quality = 3; // dom7
        return c;
    }

    const int third = (static_cast<int>(c.tones[1]) - static_cast<int>(c.root_pc) + 12) % 12;
    const int fifth = (static_cast<int>(c.tones[2]) - static_cast<int>(c.root_pc) + 12) % 12;
    const int seventh = (static_cast<int>(c.tones[3]) - static_cast<int>(c.root_pc) + 12) % 12;
    if (third == 3 && fifth == 6) {
        c.quality = 2; // dim
    } else if (third == 3) {
        c.quality = jazz_extensions ? 5 : 1; // min7 / min
    } else if (jazz_extensions && third == 4 && seventh == 10) {
        c.quality = 3; // dom7 (e.g., Major V7, Dorian IV7, Lydian II7)
    } else {
        c.quality = jazz_extensions ? 4 : 0; // maj7 / maj
    }
    return c;
}

void MacroFormPlanner::reset(uint32_t station_id, DualEntropySource& rng) noexcept {
    station_id_ = station_id % kStationCount;
    bar_index_ = 0;
    section_step_ = 0;
    bar_in_section_ = 0;
    section_ = FormSection::Intro;
    section_length_ = 8;

    const StationProfile& st = stationProfile(station_id_);
    mode_ = st.preferred_mode;
    tonic_pc_ = static_cast<uint8_t>(std::clamp(rng.nextRange(0, 11), 0, 11));
    const float u = std::clamp(rng.nextUnitFloat(), 0.0f, 1.0f);
    const float raw_bpm = st.min_bpm + u * std::max(0.0f, st.max_bpm - st.min_bpm);
    bpm_ = std::isfinite(raw_bpm) ? std::clamp(raw_bpm, 40.0f, 240.0f) : 84.0f;
    target_bpm_ = bpm_;
    pickProgressionForSection(rng);
}

void MacroFormPlanner::switchStation(uint32_t station_id, DualEntropySource& rng) noexcept {
    const uint32_t next_id = station_id % kStationCount;
    if (next_id == station_id_) return;
    reset(next_id, rng);
}

void MacroFormPlanner::pickProgressionForSection(DualEntropySource& rng) noexcept {
    const bool is_minor_like = (mode_ == ScaleMode::Minor || mode_ == ScaleMode::Dorian);
    const std::size_t idx = static_cast<std::size_t>(std::clamp(rng.nextRange(0, 5), 0, 5));
    progression_ = is_minor_like ? kMinorProgressions[idx] : kMajorProgressions[idx];
    progression_len_ = static_cast<uint32_t>(progression_.size());
}

void MacroFormPlanner::advanceSection(DualEntropySource& rng) noexcept {
    // Mix irreversible OS entropy at every phrase/section boundary in production mode (Idea #3).
    rng.mixPhraseBoundaryEntropy();

    section_step_ = (section_step_ + 1U) % 6U;
    section_ = kFormCycle[section_step_];
    bar_in_section_ = 0;

    switch (section_) {
        case FormSection::Intro:       section_length_ = 8;  break;
        case FormSection::ThemeA:      section_length_ = 16; break;
        case FormSection::BridgeB:     section_length_ = 16; break;
        case FormSection::Development: section_length_ = 16; break;
        case FormSection::Coda:        section_length_ = 8;  break;
        default:                       section_length_ = 8;  break;
    }

    const StationProfile& st = stationProfile(station_id_);
    const float u = std::clamp(rng.nextUnitFloat(), 0.0f, 1.0f);
    const float raw_target = st.min_bpm + u * std::max(0.0f, st.max_bpm - st.min_bpm);
    target_bpm_ = std::isfinite(raw_target) ? std::clamp(raw_target, 40.0f, 240.0f) : 84.0f;
    pickProgressionForSection(rng);
}

BarPlan MacroFormPlanner::advanceBar(DualEntropySource& rng) noexcept {
    BarPlan plan{};
    bool modulated = false;
    bool section_changed = (bar_index_ == 0);
    if (section_length_ == 0U) {
        section_length_ = 8U;
    }

    if (bar_index_ > 0 && bar_in_section_ >= section_length_) {
        advanceSection(rng);
        section_changed = true;

        // Modulate key smoothly at BridgeB or fresh Intro movement boundaries.
        if (section_ == FormSection::BridgeB || section_ == FormSection::Intro) {
            const std::size_t off_idx = static_cast<std::size_t>(std::clamp(rng.nextRange(0, 5), 0, 5));
            const int32_t offset = static_cast<int32_t>(kModulationOffsets[off_idx]);
            tonic_pc_ = static_cast<uint8_t>((static_cast<int32_t>(tonic_pc_ % 12U) + (offset % 12) + 12) % 12);
            if (section_ == FormSection::BridgeB && (rng.nextU32() & 1U)) {
                const ScaleMode prev_mode = mode_;
                mode_ = (mode_ == ScaleMode::Minor) ? ScaleMode::Major
                      : (mode_ == ScaleMode::Major) ? ScaleMode::Minor
                      : mode_;
                if (mode_ != prev_mode) {
                    pickProgressionForSection(rng);
                }
            }
            modulated = true;
        }
    }

    // Smooth BPM drift towards section target (never abrupt jump within phrase).
    const float safe_target = std::isfinite(target_bpm_) ? std::clamp(target_bpm_, 40.0f, 240.0f) : 84.0f;
    const float safe_bpm = std::isfinite(bpm_) ? std::clamp(bpm_, 40.0f, 240.0f) : safe_target;
    bpm_ = std::clamp(safe_bpm + (safe_target - safe_bpm) * 0.22f, 40.0f, 240.0f);

    plan.bar_index = bar_index_;
    plan.station_id = station_id_;
    plan.bpm = bpm_;
    plan.tonic_pc = static_cast<uint8_t>(tonic_pc_ % 12U);
    plan.mode = mode_;
    plan.section = section_;
    plan.bar_in_section = bar_in_section_;
    plan.section_length = section_length_;
    plan.section_changed = section_changed;
    plan.key_modulated = modulated;
    plan.is_cadence_bar = (bar_in_section_ + 1U == section_length_);
    plan.is_anchor_bar = ((bar_index_ % 16ULL) == 0ULL);

    // Musical energy arc across macro form.
    const float phase = std::clamp(
        static_cast<float>(bar_in_section_) /
            static_cast<float>(std::max<uint32_t>(1U, section_length_)),
        0.0f,
        1.0f);
    switch (section_) {
        case FormSection::Intro:       plan.energy = 0.28f + 0.22f * phase; break;
        case FormSection::ThemeA:      plan.energy = 0.52f + 0.16f * std::sin(3.14159f * phase); break;
        case FormSection::BridgeB:     plan.energy = 0.62f + 0.18f * phase; break;
        case FormSection::Development: plan.energy = 0.72f + 0.20f * std::sin(3.14159f * phase); break;
        case FormSection::Coda:        plan.energy = 0.55f - 0.30f * phase; break;
        default:                       plan.energy = 0.50f; break;
    }
    plan.energy = std::isfinite(plan.energy) ? std::clamp(plan.energy, 0.18f, 0.94f) : 0.50f;

    fillScalePitchClasses(plan.tonic_pc, mode_, plan.scale_pcs);
    const uint32_t prog_len = std::clamp<uint32_t>(
        progression_len_, 1U, static_cast<uint32_t>(progression_.size()));
    uint8_t degree = progression_[bar_in_section_ % prog_len];
    if (plan.is_cadence_bar && section_ != FormSection::Coda) {
        degree = 4U; // Dominant tension before section resolution
    } else if (plan.is_cadence_bar && section_ == FormSection::Coda) {
        degree = 0U; // Tonic resolution at Coda end
    }
    const bool jazz_ext = (station_id_ == 2 || station_id_ == 3);
    plan.chord = buildChord(plan.tonic_pc, mode_, degree, jazz_ext);

    ++bar_in_section_;
    if (bar_index_ < UINT64_MAX) {
        ++bar_index_;
    }
    return plan;
}

} // namespace daytool::radio
