#pragma once

#include "../../include/radio_engine_c_api.h"
#include "../core/entropy_source.hpp"
#include "macro_form_planner.hpp"
#include "music_types.hpp"
#include "onnx_micro_runner.hpp"

#include <array>
#include <cstdint>
#include <vector>

namespace daytool::radio {

struct GeneratedBarOutput {
    BarPlan                      plan{};
    BarMixCue                    mix_cue{};
    bool                         has_chapter{false};
    AircheckChapterEvent         chapter{};
    std::vector<NoteEvent>       notes;
    uint64_t                     next_bar_start_frame{0};
    uint32_t                     infer_elapsed_us{0};
};

// Idea #2 (Ensemble Pit) + Music-Theory Constraint Decoder + Anti-Loop Guard +
// Severe-Thermal Deterministic Continuity Fallback.
class EnsemblePitController {
public:
    EnsemblePitController() = default;

    void reset(uint32_t station_id, uint64_t start_frame, DualEntropySource& rng) noexcept;
    void switchStation(uint32_t station_id, DualEntropySource& rng) noexcept;

    // Generates the next full bar of multi-instrument music using only instruments present
    // in `ready_instrument_mask` (Idea #2 reverse logit masking).
    void generateNextBar(ISymbolicModelRunner& runner,
                         DualEntropySource& rng,
                         uint64_t ready_instrument_mask,
                         uint32_t sample_rate_hz,
                         RadioQualityTier quality,
                         RadioThermalTier thermal,
                         GeneratedBarOutput& out);

    uint64_t currentCursorFrame() const noexcept { return bar_cursor_frame_; }

    // Exposed for unit tests: enforces Idea #2 mask on instrument logits and samples valid ID.
    static uint16_t sampleMaskedInstrument(const std::array<float, 64>& raw_logits,
                                           uint64_t ready_instrument_mask,
                                           DualEntropySource& rng,
                                           float temperature = 0.85f) noexcept;

private:
    static uint32_t sampleCategoricalLogits(const float* logits,
                                            std::size_t count,
                                            DualEntropySource& rng,
                                            float temperature) noexcept;

    void generateDeterministicFallbackBar(const BarPlan& plan,
                                          uint64_t ready_instrument_mask,
                                          uint32_t frames_per_bar,
                                          uint16_t lead_inst,
                                          uint16_t harm_inst,
                                          uint16_t bass_inst,
                                          std::vector<NoteEvent>& notes) noexcept;

    uint64_t computeMelodicHash(const std::vector<NoteEvent>& notes) const noexcept;

    MacroFormPlanner planner_;
    uint64_t         bar_cursor_frame_{0};
    uint8_t          prev_lead_note_{69};
    uint8_t          prev_bass_note_{45};
    uint8_t          prev_station_id_{0};
    uint8_t          phrase_motif_steps_[8]{0, 2, 4, 2, 5, 4, 2, 0};
    std::array<uint64_t, 32> recent_bar_hashes_{};
    uint32_t         recent_hash_cursor_{0};
};

} // namespace daytool::radio
