#pragma once

#include "../core/entropy_source.hpp"
#include "macro_form_planner.hpp"
#include "music_types.hpp"

#include <array>
#include <atomic>
#include <cstdint>
#include <mutex>
#include <string>

namespace daytool::radio {

// Output logits produced by the symbolic music AI runner for one musical step.
struct SymbolicStepLogits {
    std::array<float, 12> pitch_class_logits{};
    std::array<float, 5>  octave_logits{};      // -2..+2 relative to role register
    std::array<float, 4>  duration_logits{};    // 16th, 8th, quarter, half
    std::array<float, 4>  velocity_logits{};    // pp, mp, mf, f
    std::array<float, 64> instrument_logits{};  // Masked by Idea #2 Ensemble Pit
};

// Abstract symbolic model runner (CPU INT4/INT8 ONNX Runtime or future NPU backend).
class ISymbolicModelRunner {
public:
    virtual ~ISymbolicModelRunner() = default;

    virtual bool loadModelIfPresent(const std::string& pack_root_dir, bool ultra_tier) = 0;
    virtual bool isOnnxSessionActive() const noexcept = 0;
    virtual void resetContext() noexcept = 0;

    virtual void inferStepLogits(const BarPlan& bar,
                                 uint32_t step_in_bar_16th,
                                 TrackRole role,
                                 uint8_t prev_midi_note,
                                 SymbolicStepLogits& out_logits) = 0;
};

// Concrete runner: uses ONNX Runtime C API when compiled with RADIO_ENABLE_ONNXRUNTIME
// and a verified `.onnx` file exists in pack_root_dir; otherwise runs a structured
// lightweight neural-style polyphonic scorer with motif memory and harmonic priors.
class OnnxMicroRunner final : public ISymbolicModelRunner {
public:
    OnnxMicroRunner();
    ~OnnxMicroRunner() override;

    OnnxMicroRunner(const OnnxMicroRunner&) = delete;
    OnnxMicroRunner& operator=(const OnnxMicroRunner&) = delete;

    bool loadModelIfPresent(const std::string& pack_root_dir, bool ultra_tier) override;
    bool isOnnxSessionActive() const noexcept override;
    void resetContext() noexcept override;

    void inferStepLogits(const BarPlan& bar,
                         uint32_t step_in_bar_16th,
                         TrackRole role,
                         uint8_t prev_midi_note,
                         SymbolicStepLogits& out_logits) override;

private:
    struct Impl;
    mutable std::mutex runner_mutex_;
    std::atomic<bool> onnx_active_{false};
    Impl* impl_{nullptr};
    bool ultra_tier_{false};
    std::array<uint8_t, 16> recent_lead_pcs_{};
    uint32_t recent_cursor_{0};
    float hidden_contour_{0.0f};
};

} // namespace daytool::radio
