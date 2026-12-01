#pragma once

#include "../core/entropy_source.hpp"
#include "music_types.hpp"

#include <array>
#include <cstdint>

namespace daytool::radio {

struct ChordSpec {
    uint8_t degree;        // 0..6 diatonic degree
    uint8_t root_pc;       // 0..11 pitch class
    uint8_t quality;       // 0=maj, 1=min, 2=dim, 3=dom7, 4=maj7, 5=min7, 6=sus4
    std::array<uint8_t, 4> tones; // 4 chord pitch classes (0..11)
};

struct BarPlan {
    uint64_t    bar_index{0};
    uint32_t    station_id{0};
    float       bpm{84.0f};
    uint8_t     tonic_pc{0};        // 0..11
    ScaleMode   mode{ScaleMode::Minor};
    FormSection section{FormSection::Intro};
    uint32_t    bar_in_section{0};
    uint32_t    section_length{8};
    float       energy{0.45f};      // 0.15..0.95
    ChordSpec   chord{};
    bool        section_changed{false};
    bool        key_modulated{false};
    bool        is_cadence_bar{false};
    bool        is_anchor_bar{false};
    uint8_t     scale_pcs[7]{0, 2, 3, 5, 7, 8, 10};
};

// Plans long-horizon 16-32 bar musical form, key modulations, harmonic progressions,
// and Idea #3 lookahead spatial cues so continuous radio streams avoid drift and looping.
class MacroFormPlanner {
public:
    MacroFormPlanner() = default;

    void reset(uint32_t station_id, DualEntropySource& rng) noexcept;
    void switchStation(uint32_t station_id, DualEntropySource& rng) noexcept;

    BarPlan advanceBar(DualEntropySource& rng) noexcept;

    uint32_t currentStationId() const noexcept { return station_id_; }
    uint8_t  currentTonicPc() const noexcept { return tonic_pc_; }
    ScaleMode currentMode() const noexcept { return mode_; }
    FormSection currentSection() const noexcept { return section_; }
    float    currentBpm() const noexcept { return bpm_; }
    uint64_t totalBarsPlanned() const noexcept { return bar_index_; }

    static void fillScalePitchClasses(uint8_t tonic_pc, ScaleMode mode, uint8_t out_pcs[7]) noexcept;
    static ChordSpec buildChord(uint8_t tonic_pc, ScaleMode mode, uint8_t degree, bool jazz_extensions) noexcept;

private:
    void advanceSection(DualEntropySource& rng) noexcept;
    void pickProgressionForSection(DualEntropySource& rng) noexcept;

    uint32_t    station_id_{0};
    uint64_t    bar_index_{0};
    uint8_t     tonic_pc_{9}; // A
    ScaleMode   mode_{ScaleMode::Minor};
    FormSection section_{FormSection::Intro};
    uint32_t    section_step_{0};
    uint32_t    bar_in_section_{0};
    uint32_t    section_length_{8};
    float       bpm_{78.0f};
    float       target_bpm_{78.0f};
    std::array<uint8_t, 8> progression_{0, 5, 3, 4, 0, 2, 5, 4};
    uint32_t    progression_len_{8};
};

} // namespace daytool::radio
