#pragma once

#include <algorithm>
#include <array>
#include <atomic>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "sim_engine_c_api.h"

namespace simbench {

inline constexpr uint64_t kSoftRamLimitBytes = 448ULL * 1024ULL * 1024ULL;
inline constexpr uint64_t kHardRamLimitBytes = 512ULL * 1024ULL * 1024ULL;

inline constexpr uint8_t kFlagOptoThermal = 1u << 0;
inline constexpr uint8_t kFlagModalAudio = 1u << 1;
inline constexpr uint8_t kFlagLockAuthoredPhysics = 1u << 2;
inline constexpr uint8_t kFlagSignedVerified = 1u << 3;

struct TierProfile {
    SimQualityTier tier;
    const char* id;
    uint32_t target_fps;
    float render_scale;
    uint32_t msaa_samples;
    uint32_t max_bodies;
    uint32_t physics_substeps;
    bool full_ccd;
    uint32_t max_particles;
    uint32_t grid_w;
    uint32_t grid_h;
    uint32_t pbf_iterations;
    uint32_t rc_cascades;
    uint32_t max_ray_bounces;
    bool spectral_dispersion;
    bool hdr_bloom;
    uint32_t max_audio_voices;
    uint32_t modes_per_voice;
};

inline constexpr TierProfile kTierProfiles[4] = {
    // 0: 24 Hz Cinema Ultra (画質最優先)
    {SIM_TIER_CINEMA_ULTRA_24, "cinema_ultra_24", 24, 1.50f, 4, 2048, 8, true, 65536, 384, 256, 5, 6, 8, true, true, 16, 8},
    // 1: 30 Hz Studio High (画質優先)
    {SIM_TIER_STUDIO_HIGH_30, "studio_high_30", 30, 1.00f, 4, 1536, 6, true, 40960, 320, 216, 4, 5, 6, true, true, 12, 6},
    // 2: 60 Hz Balanced (フレームレート優先)
    {SIM_TIER_BALANCED_60, "balanced_60", 60, 0.85f, 1, 1024, 4, false, 16384, 224, 144, 3, 4, 4, false, true, 8, 4},
    // 3: 120 Hz Fluid (フレームレート最優先)
    {SIM_TIER_FLUID_120, "fluid_120", 120, 0.75f, 1, 512, 2, false, 8192, 160, 104, 2, 0, 2, false, false, 6, 4},
};

inline TierProfile ResolveEffectiveProfile(
    SimQualityTier requested,
    SimThermalStatus thermal,
    bool* out_downgraded
) {
    const uint32_t idx = static_cast<uint32_t>(requested) <= 3u ? static_cast<uint32_t>(requested) : 2u;
    const TierProfile base = kTierProfiles[idx];
    TierProfile p = base;
    bool downgraded = false;

    auto clamp_down_to = [](TierProfile& dst, const TierProfile& cap) {
        dst.render_scale = std::min(dst.render_scale, cap.render_scale);
        dst.msaa_samples = std::min(dst.msaa_samples, cap.msaa_samples);
        dst.max_bodies = std::min(dst.max_bodies, cap.max_bodies);
        dst.physics_substeps = std::min(dst.physics_substeps, cap.physics_substeps);
        dst.full_ccd = dst.full_ccd && cap.full_ccd;
        dst.max_particles = std::min(dst.max_particles, cap.max_particles);
        dst.grid_w = std::min(dst.grid_w, cap.grid_w);
        dst.grid_h = std::min(dst.grid_h, cap.grid_h);
        dst.pbf_iterations = std::min(dst.pbf_iterations, cap.pbf_iterations);
        dst.rc_cascades = std::min(dst.rc_cascades, cap.rc_cascades);
        dst.max_ray_bounces = std::min(dst.max_ray_bounces, cap.max_ray_bounces);
        dst.spectral_dispersion = dst.spectral_dispersion && cap.spectral_dispersion;
        dst.hdr_bloom = dst.hdr_bloom && cap.hdr_bloom;
        dst.max_audio_voices = std::min(dst.max_audio_voices, cap.max_audio_voices);
        dst.modes_per_voice = std::min(dst.modes_per_voice, cap.modes_per_voice);
    };

    if (thermal == SIM_THERMAL_MODERATE) {
        downgraded = true;
        p.render_scale = std::min(p.render_scale, 0.85f);
        if (p.rc_cascades > 0) {
            p.rc_cascades -= 1;
        }
        if (p.tier == SIM_TIER_FLUID_120) {
            const TierProfile balanced = kTierProfiles[SIM_TIER_BALANCED_60];
            p.tier = balanced.tier;
            p.id = balanced.id;
            p.target_fps = balanced.target_fps;
            clamp_down_to(p, balanced);
            p.rc_cascades = std::min<uint32_t>(p.rc_cascades, 3u);
        }
    } else if (static_cast<uint32_t>(thermal) >= static_cast<uint32_t>(SIM_THERMAL_SEVERE)) {
        downgraded = true;
        const TierProfile studio = kTierProfiles[SIM_TIER_STUDIO_HIGH_30];
        p.tier = studio.tier;
        p.id = studio.id;
        p.target_fps = std::min(p.target_fps, studio.target_fps);
        clamp_down_to(p, studio);
        p.render_scale = std::min(p.render_scale, 0.75f);
        p.msaa_samples = 1;
        p.max_particles = std::min(p.max_particles, studio.max_particles / 2u);
        p.rc_cascades = 0;
        p.hdr_bloom = false;
        p.spectral_dispersion = false;
        p.max_ray_bounces = std::min<uint32_t>(p.max_ray_bounces, 2u);

        if (static_cast<uint32_t>(thermal) >= static_cast<uint32_t>(SIM_THERMAL_CRITICAL)) {
            p.render_scale = std::min(p.render_scale, 0.65f);
            p.max_bodies = std::min<uint32_t>(p.max_bodies, 512u);
            p.physics_substeps = std::min<uint32_t>(p.physics_substeps, 2u);
            p.max_particles = std::min<uint32_t>(p.max_particles, 4096u);
            p.pbf_iterations = std::min<uint32_t>(p.pbf_iterations, 2u);
            p.max_ray_bounces = std::min<uint32_t>(p.max_ray_bounces, 1u);
            p.max_audio_voices = std::min<uint32_t>(p.max_audio_voices, 4u);
            p.modes_per_voice = std::min<uint32_t>(p.modes_per_voice, 4u);
        }
    }

    if (out_downgraded != nullptr) {
        *out_downgraded = downgraded;
    }
    return p;
}

class MemoryBudgetTracker {
public:
    bool TryReserve(uint64_t bytes) {
        uint64_t current = used_.load(std::memory_order_relaxed);
        while (true) {
            if (bytes > kHardRamLimitBytes || current > kHardRamLimitBytes - bytes) {
                return false;
            }
            if (used_.compare_exchange_weak(
                    current,
                    current + bytes,
                    std::memory_order_acq_rel,
                    std::memory_order_relaxed)) {
                return true;
            }
        }
    }

    void Release(uint64_t bytes) {
        uint64_t current = used_.load(std::memory_order_relaxed);
        while (true) {
            const uint64_t next = current > bytes ? (current - bytes) : 0ULL;
            if (used_.compare_exchange_weak(
                    current,
                    next,
                    std::memory_order_acq_rel,
                    std::memory_order_relaxed)) {
                return;
            }
        }
    }

    void Reset(uint64_t new_bytes = 0) {
        used_.store(std::min(new_bytes, kHardRamLimitBytes), std::memory_order_release);
    }

    uint64_t UsedBytes() const { return used_.load(std::memory_order_acquire); }
    bool IsSoftWarn() const { return UsedBytes() >= kSoftRamLimitBytes; }

private:
    std::atomic<uint64_t> used_{0};
};

struct RigidBodyRecord {
    uint32_t id = 0;
    uint8_t body_type = 1;    // 0=static, 1=dynamic, 2=kinematic
    uint8_t shape_kind = 0;   // 0=circle, 1=box, 2=capsule, 3=prism, 4=convex_lens
    uint8_t material_id = 0;  // 0=steel, 1=wood, 2=rubber, 3=glass, 4=ice, 5=mirror, 6=stone, 7=emitter
    uint8_t flags = 0;
    float x = 0.0f;
    float y = 0.0f;
    float angle = 0.0f;
    float vx = 0.0f;
    float vy = 0.0f;
    float omega = 0.0f;
    float half_w = 0.5f;
    float half_h = 0.5f;
    float density = 1000.0f;
    float friction = 0.4f;
    float restitution = 0.35f;
    float refractive_index = 1.0f;
    float temperature_k = 293.15f;
    float break_impulse = 0.0f;
};

struct JointRecord {
    uint32_t id = 0;
    uint8_t joint_kind = 0;  // 0=revolute, 1=distance/spring, 2=prismatic, 3=weld
    uint8_t breakable = 0;
    uint8_t motor_enabled = 0;
    uint8_t reserved = 0;
    uint32_t body_a = 0;
    uint32_t body_b = 0;
    float anchor_x = 0.0f;
    float anchor_y = 0.0f;
    float axis_x = 0.0f;
    float axis_y = 1.0f;
    float stiffness = 120.0f;
    float damping = 6.0f;
    float motor_speed = 0.0f;
    float max_motor_torque = 0.0f;
    float break_force = 0.0f;
    float break_torque = 0.0f;
};

struct FluidEmitterRecord {
    uint32_t id = 0;
    uint8_t fluid_kind = 0;  // 0=water, 1=oil, 2=mercury, 3=lava, 4=sand, 5=steam, 6=ice_crystal
    uint8_t enabled = 1;
    uint16_t reserved = 0;
    float x = 0.0f;
    float y = 0.0f;
    float dir_x = 1.0f;
    float dir_y = 0.0f;
    float speed = 4.0f;
    float spread_rad = 0.2f;
    float rate_per_sec = 120.0f;
    uint32_t initial_count = 256;
    float temperature_k = 295.0f;
    float viscosity = 0.3f;
};

struct OpticalLightRecord {
    uint32_t id = 0;
    uint8_t light_kind = 1;  // 0=point_gi, 1=laser_beam, 2=sun_directional
    uint8_t spectral_dispersion = 0;
    uint8_t opto_thermal_enabled = 0;
    uint8_t reserved = 0;
    float x = 0.0f;
    float y = 0.0f;
    float dir_x = 1.0f;
    float dir_y = 0.0f;
    float color_r = 1.0f;
    float color_g = 0.95f;
    float color_b = 0.85f;
    float intensity = 3.0f;
    float thermal_power_w = 0.0f;
    float beam_radius = 0.25f;
};

struct SceneBlueprint {
    std::string preset_id;
    SimQualityTier authored_tier = SIM_TIER_BALANCED_60;
    uint64_t seed = 0x51A8EC01ULL;
    float gravity_x = 0.0f;
    float gravity_y = -9.81f;
    float world_width = 32.0f;
    float world_height = 18.0f;
    bool opto_thermal_enabled = false;
    bool modal_audio_enabled = true;
    bool lock_authored_physics = false;
    bool signed_verified = false;
    std::vector<RigidBodyRecord> bodies;
    std::vector<JointRecord> joints;
    std::vector<FluidEmitterRecord> emitters;
    std::vector<OpticalLightRecord> lights;
};

struct CollisionImpulseEvent {
    float x = 0.0f;
    float y = 0.0f;
    float impulse = 0.0f;
    float mass_kg = 1.0f;
    uint8_t material_a = 0;
    uint8_t material_b = 0;
};

inline bool IsFiniteInRange(float v, float lo, float hi) {
    return std::isfinite(v) && v >= lo && v <= hi;
}

inline float ClampFinite(float v, float lo, float hi, float fallback = 0.0f) {
    if (!std::isfinite(lo) || !std::isfinite(hi) || lo > hi) {
        return std::isfinite(fallback) ? fallback : 0.0f;
    }
    if (!std::isfinite(v)) {
        return std::isfinite(fallback) ? std::clamp(fallback, lo, hi) : lo;
    }
    return std::clamp(v, lo, hi);
}

}  // namespace simbench
