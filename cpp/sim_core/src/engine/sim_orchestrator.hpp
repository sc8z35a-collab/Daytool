#pragma once

#include <cstddef>
#include <cstdint>
#include <mutex>
#include <string>
#include <vector>

#include "audio/sim_modal_audio.hpp"
#include "audio/sim_oboe_output.hpp"
#include "core/sim_types.hpp"
#include "optics/sim_optics_gi.hpp"
#include "physics/sim_fluid_thermal.hpp"
#include "physics/sim_rigid_world.hpp"
#include "vulkan/sim_vulkan_renderer.hpp"

namespace simbench {

class SimOrchestrator {
public:
    SimOrchestrator(SimQualityTier initial_tier, uint32_t sample_rate_hz);
    ~SimOrchestrator();

    bool LoadPreset(const std::string& preset_id);
    bool LoadSbir1(const uint8_t* data, size_t len, std::string* out_error = nullptr);

    void SetQualityTier(SimQualityTier tier);
    void SetThermalStatus(SimThermalStatus status);
    void SetIdeasConfig(bool opto_thermal, bool modal_audio, bool lock_authored_physics);
    void SetTimeScale(float time_scale);

    bool Step(float dt_seconds);
    void ApplyTouchImpulse(float norm_x, float norm_y, float vx, float vy, int32_t tool_mode);

    bool RenderRgba(uint32_t width, uint32_t height, uint8_t* out_rgba, size_t out_capacity);

    /// Idea C (Dual-Gear Preview-to-Cinema Pipeline): clones active blueprint, promotes render to 24 Hz Cinema Ultra
    /// (6 RC cascades, RGB spectral dispersion, ACES HDR), advances deterministically, and renders an offscreen frame.
    bool ExportDualGearCinemaFrame(
        uint32_t width,
        uint32_t height,
        uint32_t steps_to_advance,
        bool lock_authored_physics,
        uint8_t* out_rgba,
        size_t out_capacity
    );

    size_t PullAudioPcm(float* out_stereo_interleaved, size_t frame_count);
    void GetTelemetry(SimTelemetry* out) const;

    bool LoadPipelineCache(const uint8_t* bytes, size_t len);
    std::vector<uint8_t> ExportPipelineCache() const;
    void NotifyVulkanDeviceLost();

    bool StartAudioOutput();
    void StopAudioOutput();

    MemoryBudgetTracker& MemoryBudget() { return mem_budget_; }

private:
    struct EmptyTag {};
    SimOrchestrator(EmptyTag, SimQualityTier initial_tier, uint32_t sample_rate_hz);

    void ApplyBlueprintLocked(const SceneBlueprint& bp);
    TierProfile EffectiveProfileLocked(bool* out_downgraded) const;
    void RefreshMemoryAccountingLocked();

    mutable std::mutex sim_mutex_;
    std::mutex audio_mutex_;

    SceneBlueprint active_blueprint_;
    SimQualityTier requested_tier_ = SIM_TIER_BALANCED_60;
    SimThermalStatus thermal_status_ = SIM_THERMAL_NONE;
    bool opto_thermal_enabled_ = false;
    bool modal_audio_enabled_ = true;
    bool lock_authored_physics_ = false;
    float time_scale_ = 1.0f;
    uint32_t sample_rate_hz_ = 48000;

    uint64_t frame_index_ = 0;
    double sim_time_s_ = 0.0;
    double last_step_ms_ = 0.0;

    RigidWorld rigid_world_;
    FluidThermalWorld fluid_world_;
    OpticsGiEngine optics_;
    ModalAudioSynth audio_synth_;
    OboeAudioOutput oboe_output_;
    SimVulkanRenderer renderer_;
    MemoryBudgetTracker mem_budget_;
    std::vector<CollisionImpulseEvent> frame_impulses_;
};

}  // namespace simbench
