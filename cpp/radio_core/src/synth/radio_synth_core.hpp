#pragma once

#include "../composer/music_types.hpp"
#include "../rdpk/rdpk_loader.hpp"

#include <array>
#include <cstdint>

namespace daytool::radio {

// In-House C++20 Multi-Instrument Hybrid Sampler (Q23:A).
// Hard real-time contract: ZERO heap allocation, ZERO mutexes, ZERO syscalls during renderBlock().
// Supports up to 128 simultaneous stereo voices with:
// - Seamless Hot-Head (Anon) -> Body (clean mmap) sample streaming
// - 4-point cubic Hermite interpolation
// - AHDSR envelope + 5 ms clickless voice stealing
// - Topology-Preserving Transform State-Variable Filter (TPT-SVF 12 dB/oct)
// - Separate Lead / Harmony / Bass / Perc / Pad stereo buses for Idea #3 Spatial Mixer
class RadioSynthCore {
public:
    static constexpr uint32_t kMaxVoices = 128;
    static constexpr uint32_t kBusCount = 5; // Lead, Harmony, Bass, Perc, Pad

    explicit RadioSynthCore(uint32_t sample_rate_hz = 48000) noexcept;

    void setSampleRate(uint32_t sample_rate_hz) noexcept;
    void setVoiceBudget(uint32_t max_active_voices) noexcept;
    void resetAllVoices() noexcept;

    // Trigger a note using the currently active immutable RdpkBank snapshot (RT-safe, zero alloc).
    void triggerNote(const RdpkBank* bank, const NoteEvent& ev) noexcept;

    // Render `num_frames` stereo samples split by musical TrackRole bus into caller-supplied
    // pre-allocated float buffers (each of size >= num_frames * 2 interleaved L/R).
    // Returns number of currently active voices.
    uint32_t renderBuses(const RdpkBank* bank,
                         uint64_t block_start_frame,
                         uint32_t num_frames,
                         float* bus_interleaved_lr[kBusCount],
                         float* reverb_send_lr) noexcept;

    uint32_t activeVoiceCount() const noexcept { return active_voice_count_; }

private:
    enum class EnvStage : uint8_t {
        Off = 0,
        Attack,
        Hold,
        Decay,
        Sustain,
        Release,
        FastStealFade
    };

    struct Voice {
        bool                 active{false};
        const RuntimeRegion* region{nullptr};
        uint64_t             note_off_frame{0};
        uint64_t             age_counter{0};
        double               sample_pos{0.0};
        double               pitch_ratio{1.0};
        float                gain_l{0.0f};
        float                gain_r{0.0f};
        float                reverb_send{0.0f};
        float                env_val{0.0f};
        float                attack_inc{0.01f};
        uint32_t             hold_remaining{0};
        float                decay_mul{0.999f};
        float                sustain_level{0.7f};
        float                release_mul{0.999f};
        float                steal_dec{0.005f};
        EnvStage             stage{EnvStage::Off};
        uint8_t              role{0};
        // TPT-SVF 12 dB/oct lowpass state (stereo)
        float                svf_g{0.5f};
        float                svf_k{1.414f};
        float                ic1_l{0.0f};
        float                ic2_l{0.0f};
        float                ic1_r{0.0f};
        float                ic2_r{0.0f};
    };

    Voice* allocateVoiceSlot() noexcept;

    static void sampleHermite(const RuntimeRegion& region,
                              double pos,
                              float& out_l,
                              float& out_r) noexcept;

    uint32_t sample_rate_hz_{48000};
    uint32_t voice_budget_{64};
    uint32_t active_voice_count_{0};
    uint32_t rr_counter_{0};
    uint64_t age_seq_{0};
    std::array<Voice, kMaxVoices> voices_{};
};

} // namespace daytool::radio
