#include "engine/sim_orchestrator.hpp"

#include <algorithm>
#include <chrono>
#include <cmath>
#include <limits>
#include <new>

#include "core/sim_sbir_reader.hpp"
#include "engine/sim_presets.hpp"

namespace simbench {

namespace {

inline uint32_t SafeTierIndex(SimQualityTier tier) {
    const uint32_t idx = static_cast<uint32_t>(tier);
    return idx <= 3u ? idx : 2u;
}

}  // namespace

SimOrchestrator::SimOrchestrator(SimQualityTier initial_tier, uint32_t sample_rate_hz)
    : requested_tier_(static_cast<uint32_t>(initial_tier) <= 3u ? initial_tier : SIM_TIER_BALANCED_60),
      sample_rate_hz_(std::clamp(sample_rate_hz, 24000u, 96000u)),
      audio_synth_(std::clamp(sample_rate_hz, 24000u, 96000u)) {
    LoadPreset("cpl_solar_steam_turbine");
}

SimOrchestrator::SimOrchestrator(EmptyTag, SimQualityTier initial_tier, uint32_t sample_rate_hz)
    : requested_tier_(static_cast<uint32_t>(initial_tier) <= 3u ? initial_tier : SIM_TIER_BALANCED_60),
      sample_rate_hz_(std::clamp(sample_rate_hz, 24000u, 96000u)),
      audio_synth_(std::clamp(sample_rate_hz, 24000u, 96000u)) {}

SimOrchestrator::~SimOrchestrator() {
    StopAudioOutput();
}

TierProfile SimOrchestrator::EffectiveProfileLocked(bool* out_downgraded) const {
    return ResolveEffectiveProfile(requested_tier_, thermal_status_, out_downgraded);
}

void SimOrchestrator::RefreshMemoryAccountingLocked() {
    const uint64_t rigid_bytes = rigid_world_.Bodies().capacity() * sizeof(RigidBodyState) +
                                 rigid_world_.Joints().capacity() * sizeof(JointState);
    const uint64_t fluid_bytes = fluid_world_.EstimatedMemoryBytes();
    const uint64_t optics_bytes = optics_.EstimatedMemoryBytes();
    const uint64_t cache_bytes = renderer_.EstimatedMemoryBytes();
    const uint64_t total = rigid_bytes + fluid_bytes + optics_bytes + cache_bytes + 4ULL * 1024ULL * 1024ULL;
    mem_budget_.Reset(total);
}

void SimOrchestrator::ApplyBlueprintLocked(const SceneBlueprint& bp) {
    active_blueprint_ = bp;
    opto_thermal_enabled_ = bp.opto_thermal_enabled;
    modal_audio_enabled_ = bp.modal_audio_enabled;
    lock_authored_physics_ = bp.lock_authored_physics;
    frame_index_ = 0;
    sim_time_s_ = 0.0;

    bool downgraded = false;
    const TierProfile effective = EffectiveProfileLocked(&downgraded);
    const TierProfile phys_profile = lock_authored_physics_
                                         ? kTierProfiles[SafeTierIndex(bp.authored_tier)]
                                         : effective;

    rigid_world_.LoadFromBlueprint(bp, phys_profile.max_bodies);
    fluid_world_.LoadFromBlueprint(bp, phys_profile);
    optics_.LoadFromBlueprint(bp);
    {
        std::lock_guard<std::mutex> alock(audio_mutex_);
        audio_synth_.Reset();
        audio_synth_.SetEnabled(modal_audio_enabled_);
        audio_synth_.SetTierLimits(effective.max_audio_voices, effective.modes_per_voice);
    }
    RefreshMemoryAccountingLocked();
}

bool SimOrchestrator::LoadPreset(const std::string& preset_id) {
    SceneBlueprint bp;
    if (!BuildBuiltinPresetBlueprint(preset_id, &bp)) {
        return false;
    }
    std::lock_guard<std::mutex> lock(sim_mutex_);
    ApplyBlueprintLocked(bp);
    return true;
}

bool SimOrchestrator::LoadSbir1(const uint8_t* data, size_t len, std::string* out_error) {
    SceneBlueprint bp;
    if (!ParseSbir1Buffer(data, len, &bp, out_error)) {
        return false;
    }
    std::lock_guard<std::mutex> lock(sim_mutex_);
    ApplyBlueprintLocked(bp);
    return true;
}

void SimOrchestrator::SetQualityTier(SimQualityTier tier) {
    std::lock_guard<std::mutex> lock(sim_mutex_);
    if (static_cast<uint32_t>(tier) <= 3u) {
        requested_tier_ = tier;
        bool downgraded = false;
        const TierProfile eff = EffectiveProfileLocked(&downgraded);
        if (!lock_authored_physics_) {
            fluid_world_.ReconfigureForTier(eff);
        }
        std::lock_guard<std::mutex> alock(audio_mutex_);
        audio_synth_.SetTierLimits(eff.max_audio_voices, eff.modes_per_voice);
        RefreshMemoryAccountingLocked();
    }
}

void SimOrchestrator::SetThermalStatus(SimThermalStatus status) {
    std::lock_guard<std::mutex> lock(sim_mutex_);
    if (static_cast<uint32_t>(status) > static_cast<uint32_t>(SIM_THERMAL_CRITICAL)) {
        return;
    }
    thermal_status_ = status;
    bool downgraded = false;
    const TierProfile eff = EffectiveProfileLocked(&downgraded);
    if (!lock_authored_physics_) {
        fluid_world_.ReconfigureForTier(eff);
    }
    std::lock_guard<std::mutex> alock(audio_mutex_);
    audio_synth_.SetTierLimits(eff.max_audio_voices, eff.modes_per_voice);
    RefreshMemoryAccountingLocked();
}

void SimOrchestrator::SetIdeasConfig(bool opto_thermal, bool modal_audio, bool lock_authored_physics) {
    std::lock_guard<std::mutex> lock(sim_mutex_);
    const bool lock_changed = (lock_authored_physics_ != lock_authored_physics);
    opto_thermal_enabled_ = opto_thermal;
    modal_audio_enabled_ = modal_audio;
    lock_authored_physics_ = lock_authored_physics;
    if (lock_changed) {
        bool downgraded = false;
        const TierProfile eff = EffectiveProfileLocked(&downgraded);
        const TierProfile phys = lock_authored_physics_
                                     ? kTierProfiles[SafeTierIndex(active_blueprint_.authored_tier)]
                                     : eff;
        fluid_world_.ReconfigureForTier(phys);
        RefreshMemoryAccountingLocked();
    }
    std::lock_guard<std::mutex> alock(audio_mutex_);
    audio_synth_.SetEnabled(modal_audio_enabled_);
}

void SimOrchestrator::SetTimeScale(float time_scale) {
    std::lock_guard<std::mutex> lock(sim_mutex_);
    time_scale_ = ClampFinite(time_scale, 0.0f, 4.0f, 1.0f);
}

bool SimOrchestrator::Step(float dt_seconds) {
    std::lock_guard<std::mutex> lock(sim_mutex_);
    const auto t0 = std::chrono::steady_clock::now();

    if (mem_budget_.UsedBytes() >= kHardRamLimitBytes) {
        return false;
    }

    bool downgraded = false;
    const TierProfile render_profile = EffectiveProfileLocked(&downgraded);
    const TierProfile phys_profile = lock_authored_physics_
                                         ? kTierProfiles[SafeTierIndex(active_blueprint_.authored_tier)]
                                         : render_profile;

    const float raw_dt = (std::isfinite(dt_seconds) && dt_seconds > 0.0f)
                             ? std::min(dt_seconds, 1.0f)
                             : (1.0f / static_cast<float>(render_profile.target_fps));
    const float eff_dt = ClampFinite(raw_dt * time_scale_, 0.0f, 1.0f / 15.0f, 0.0f);

    if (eff_dt > 0.0f) {
        frame_impulses_.clear();
        // 1. Optics + 2D Radiance Cascades -> Idea A optical heat injection into fluid/thermal grid
        optics_.Step(eff_dt, render_profile, opto_thermal_enabled_, rigid_world_, fluid_world_);
        // 2. Fluid + Thermal phase-change + two-way rigid coupling
        fluid_world_.Step(eff_dt, phys_profile, rigid_world_);
        // 3. Rigid body + joint + breakable solver
        rigid_world_.Step(eff_dt, phys_profile.physics_substeps, phys_profile.full_ccd, &frame_impulses_);
        // 4. Idea B Modal Audio synthesis ingestion
        {
            std::lock_guard<std::mutex> alock(audio_mutex_);
            audio_synth_.IngestFrameCollisions(
                frame_impulses_,
                rigid_world_.WorldWidth(),
                fluid_world_.CavitationLevel()
            );
        }
        ++frame_index_;
        sim_time_s_ += static_cast<double>(eff_dt);
    }

    RefreshMemoryAccountingLocked();
    const auto t1 = std::chrono::steady_clock::now();
    last_step_ms_ = std::chrono::duration<double, std::milli>(t1 - t0).count();
    return true;
}

void SimOrchestrator::ApplyTouchImpulse(float norm_x, float norm_y, float vx, float vy, int32_t tool_mode) {
    if (!std::isfinite(norm_x) || !std::isfinite(norm_y) || tool_mode < 0 || tool_mode > 3) {
        return;
    }
    std::lock_guard<std::mutex> lock(sim_mutex_);
    const float u = std::clamp(norm_x, 0.0f, 1.0f);
    const float v = std::clamp(norm_y, 0.0f, 1.0f);
    const float wx = (u - 0.5f) * rigid_world_.WorldWidth();
    const float wy = (0.5f - v) * rigid_world_.WorldHeight();
    const float safe_vx = ClampFinite(vx, -80.0f, 80.0f, 0.0f);
    const float safe_vy = ClampFinite(vy, -80.0f, 80.0f, 0.0f);

    if (tool_mode == 0) {
        // Grab / push rigid bodies
        rigid_world_.ApplyExternalImpulse(wx, wy, safe_vx, safe_vy, 3.5f);
    } else if (tool_mode == 1) {
        // Water brush
        fluid_world_.ApplyTouchFluidBrush(wx, wy, safe_vx, safe_vy, 0, 298.0f, 16);
    } else if (tool_mode == 2) {
        // Heat / Lava brush
        fluid_world_.ApplyTouchFluidBrush(wx, wy, safe_vx, safe_vy, 3, 1400.0f, 12);
    } else if (tool_mode == 3) {
        // Radial explosion
        rigid_world_.ApplyExplosion(wx, wy, 5.0f, 120.0f);
    }
}

bool SimOrchestrator::RenderRgba(uint32_t width, uint32_t height, uint8_t* out_rgba, size_t out_capacity) {
    std::lock_guard<std::mutex> lock(sim_mutex_);
    bool downgraded = false;
    const TierProfile profile = EffectiveProfileLocked(&downgraded);
    return renderer_.RenderOffscreenRgba(
        width,
        height,
        profile,
        rigid_world_,
        fluid_world_,
        optics_,
        out_rgba,
        out_capacity,
        &mem_budget_
    );
}

bool SimOrchestrator::ExportDualGearCinemaFrame(
    uint32_t width,
    uint32_t height,
    uint32_t steps_to_advance,
    bool lock_authored_physics,
    uint8_t* out_rgba,
    size_t out_capacity
) {
    if (out_rgba == nullptr || width == 0 || height == 0 || width > 4096u || height > 4096u) {
        return false;
    }
    const uint64_t required_out = static_cast<uint64_t>(width) * static_cast<uint64_t>(height) * 4ULL;
    if (required_out > static_cast<uint64_t>(std::numeric_limits<size_t>::max()) ||
        out_capacity < static_cast<size_t>(required_out)) {
        return false;
    }

    SceneBlueprint bp_copy;
    uint32_t sr_copy = 48000u;
    {
        std::lock_guard<std::mutex> lock(sim_mutex_);
        bp_copy = active_blueprint_;
        bp_copy.opto_thermal_enabled = opto_thermal_enabled_;
        bp_copy.modal_audio_enabled = false;
        bp_copy.lock_authored_physics = lock_authored_physics;
        sr_copy = sample_rate_hz_;
    }

    // Isolated headless Cinema Ultra 24 Hz pipeline instance (Idea C)
    SimOrchestrator cinema(EmptyTag{}, SIM_TIER_CINEMA_ULTRA_24, sr_copy);
    {
        std::lock_guard<std::mutex> clock(cinema.sim_mutex_);
        cinema.ApplyBlueprintLocked(bp_copy);
        cinema.requested_tier_ = SIM_TIER_CINEMA_ULTRA_24;
        cinema.lock_authored_physics_ = lock_authored_physics;
    }

    const uint32_t clamped_steps = std::min(steps_to_advance, 1200u);
    for (uint32_t s = 0; s < clamped_steps; ++s) {
        if (!cinema.Step(1.0f / 24.0f)) {
            return false;
        }
    }
    return cinema.RenderRgba(width, height, out_rgba, out_capacity);
}

size_t SimOrchestrator::PullAudioPcm(float* out_stereo_interleaved, size_t frame_count) {
    std::lock_guard<std::mutex> alock(audio_mutex_);
    return audio_synth_.RenderStereo(out_stereo_interleaved, frame_count);
}

void SimOrchestrator::GetTelemetry(SimTelemetry* out) const {
    if (out == nullptr) {
        return;
    }
    std::lock_guard<std::mutex> lock(sim_mutex_);
    bool downgraded = false;
    const TierProfile eff = EffectiveProfileLocked(&downgraded);

    out->frame_index = frame_index_;
    out->sim_time_s = sim_time_s_;
    out->requested_tier = static_cast<uint32_t>(requested_tier_);
    out->effective_tier = static_cast<uint32_t>(eff.tier);
    out->thermal_downgraded = downgraded ? 1u : 0u;
    out->active_bodies = rigid_world_.ActiveBodyCount();
    out->active_joints = rigid_world_.ActiveJointCount();
    out->broken_joints = rigid_world_.BrokenJointCount();
    out->active_particles = fluid_world_.ActiveParticleCount();
    out->active_steam_particles = fluid_world_.SteamParticleCount();
    out->active_rays = static_cast<uint32_t>(optics_.RaySegments().size());
    out->kinetic_energy_j = rigid_world_.ComputeKineticEnergyJ();
    out->potential_energy_j = rigid_world_.ComputePotentialEnergyJ();
    out->thermal_energy_j = fluid_world_.ComputeThermalEnergyJ();
    out->optical_flux_w = optics_.TotalOpticalFluxW();
    out->opto_thermal_injected_j = fluid_world_.OptoThermalInjectedJ();
    out->max_temperature_k = fluid_world_.MaxTemperatureK();
    out->last_step_ms = last_step_ms_;
    out->audio_peak_linear = audio_synth_.LastPeakLinear();
    out->memory_bytes_used = mem_budget_.UsedBytes();
    out->memory_soft_warn = mem_budget_.IsSoftWarn() ? 1u : 0u;
    out->vulkan_device_lost_recoveries = renderer_.DeviceLostRecoveries();
}

bool SimOrchestrator::LoadPipelineCache(const uint8_t* bytes, size_t len) {
    std::lock_guard<std::mutex> lock(sim_mutex_);
    const bool ok = renderer_.LoadPipelineCacheBytes(bytes, len);
    if (ok) {
        RefreshMemoryAccountingLocked();
    }
    return ok;
}

std::vector<uint8_t> SimOrchestrator::ExportPipelineCache() const {
    std::lock_guard<std::mutex> lock(sim_mutex_);
    return renderer_.ExportPipelineCacheBytes();
}

void SimOrchestrator::NotifyVulkanDeviceLost() {
    std::lock_guard<std::mutex> lock(sim_mutex_);
    renderer_.NotifyDeviceLostAndRecover();
    RefreshMemoryAccountingLocked();
}

bool SimOrchestrator::StartAudioOutput() {
    return oboe_output_.Start(&audio_synth_, &audio_mutex_, sample_rate_hz_);
}

void SimOrchestrator::StopAudioOutput() {
    oboe_output_.Stop();
}

}  // namespace simbench

// ======================== C ABI EXPORTS ========================

struct SimEngineHandle {
    simbench::SimOrchestrator impl;
    SimEngineHandle(SimQualityTier tier, uint32_t sr) : impl(tier, sr) {}
};

extern "C" {

SimEngineHandle* sim_engine_create(uint32_t initial_tier, uint32_t sample_rate_hz) {
    try {
        const auto tier = initial_tier <= 3u ? static_cast<SimQualityTier>(initial_tier) : SIM_TIER_BALANCED_60;
        return new (std::nothrow) SimEngineHandle(tier, sample_rate_hz);
    } catch (...) {
        return nullptr;
    }
}

void sim_engine_destroy(SimEngineHandle* handle) {
    try {
        delete handle;
    } catch (...) {
    }
}

int32_t sim_engine_load_preset(SimEngineHandle* handle, const char* preset_id) {
    if (handle == nullptr || preset_id == nullptr) {
        return -1;
    }
    try {
        return handle->impl.LoadPreset(preset_id) ? 0 : -2;
    } catch (...) {
        return -99;
    }
}

int32_t sim_engine_load_sbir1(SimEngineHandle* handle, const uint8_t* sbir_data, size_t sbir_len) {
    if (handle == nullptr || sbir_data == nullptr || sbir_len == 0) {
        return -1;
    }
    try {
        return handle->impl.LoadSbir1(sbir_data, sbir_len) ? 0 : -3;
    } catch (...) {
        return -99;
    }
}

int32_t sim_engine_set_quality_tier(SimEngineHandle* handle, uint32_t tier) {
    if (handle == nullptr || tier > 3u) {
        return -1;
    }
    try {
        handle->impl.SetQualityTier(static_cast<SimQualityTier>(tier));
        return 0;
    } catch (...) {
        return -99;
    }
}

int32_t sim_engine_set_thermal_status(SimEngineHandle* handle, uint32_t thermal_status) {
    if (handle == nullptr || thermal_status > 4u) {
        return -1;
    }
    try {
        handle->impl.SetThermalStatus(static_cast<SimThermalStatus>(thermal_status));
        return 0;
    } catch (...) {
        return -99;
    }
}

int32_t sim_engine_set_ideas_config(
    SimEngineHandle* handle,
    int32_t opto_thermal_enabled,
    int32_t modal_audio_enabled,
    int32_t lock_authored_physics
) {
    if (handle == nullptr) {
        return -1;
    }
    try {
        handle->impl.SetIdeasConfig(opto_thermal_enabled != 0, modal_audio_enabled != 0, lock_authored_physics != 0);
        return 0;
    } catch (...) {
        return -99;
    }
}

int32_t sim_engine_set_time_scale(SimEngineHandle* handle, float time_scale) {
    if (handle == nullptr) {
        return -1;
    }
    try {
        handle->impl.SetTimeScale(time_scale);
        return 0;
    } catch (...) {
        return -99;
    }
}

int32_t sim_engine_step(SimEngineHandle* handle, float dt_seconds) {
    if (handle == nullptr) {
        return -1;
    }
    try {
        return handle->impl.Step(dt_seconds) ? 0 : -4;
    } catch (...) {
        return -99;
    }
}

int32_t sim_engine_apply_touch_impulse(
    SimEngineHandle* handle,
    float norm_x,
    float norm_y,
    float vx,
    float vy,
    int32_t tool_mode
) {
    if (handle == nullptr || !std::isfinite(norm_x) || !std::isfinite(norm_y) ||
        !std::isfinite(vx) || !std::isfinite(vy) || tool_mode < 0 || tool_mode > 3) {
        return -1;
    }
    try {
        handle->impl.ApplyTouchImpulse(norm_x, norm_y, vx, vy, tool_mode);
        return 0;
    } catch (...) {
        return -99;
    }
}

int32_t sim_engine_render_rgba(
    SimEngineHandle* handle,
    uint32_t width,
    uint32_t height,
    uint8_t* out_rgba,
    size_t out_capacity
) {
    if (handle == nullptr) {
        return -1;
    }
    try {
        return handle->impl.RenderRgba(width, height, out_rgba, out_capacity) ? 0 : -5;
    } catch (...) {
        return -99;
    }
}

int32_t sim_engine_export_dual_gear_cinema_frame(
    SimEngineHandle* handle,
    uint32_t width,
    uint32_t height,
    uint32_t steps_to_advance,
    int32_t lock_authored_physics,
    uint8_t* out_rgba,
    size_t out_capacity
) {
    if (handle == nullptr) {
        return -1;
    }
    try {
        return handle->impl.ExportDualGearCinemaFrame(
                   width, height, steps_to_advance, lock_authored_physics != 0, out_rgba, out_capacity)
                   ? 0
                   : -6;
    } catch (...) {
        return -99;
    }
}

size_t sim_engine_pull_audio_pcm(
    SimEngineHandle* handle,
    float* out_stereo_interleaved,
    size_t frame_count
) {
    if (handle == nullptr) {
        return 0;
    }
    try {
        return handle->impl.PullAudioPcm(out_stereo_interleaved, frame_count);
    } catch (...) {
        return 0;
    }
}

int32_t sim_engine_get_telemetry(const SimEngineHandle* handle, SimTelemetry* out_telemetry) {
    if (handle == nullptr || out_telemetry == nullptr) {
        return -1;
    }
    try {
        handle->impl.GetTelemetry(out_telemetry);
        return 0;
    } catch (...) {
        return -99;
    }
}

uint32_t sim_engine_get_preset_count(void) {
    return simbench::GetBuiltinPresetCount();
}

const char* sim_engine_get_preset_id(uint32_t index) {
    return simbench::GetBuiltinPresetId(index);
}

}  // extern "C"
