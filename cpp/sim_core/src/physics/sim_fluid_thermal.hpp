#pragma once

#include <cstdint>
#include <vector>

#include "core/sim_types.hpp"
#include "physics/sim_rigid_world.hpp"

namespace simbench {

struct FluidParticle {
    float x = 0.0f;
    float y = 0.0f;
    float vx = 0.0f;
    float vy = 0.0f;
    float temperature_k = 295.0f;
    float viscosity = 0.3f;
    float density = 1000.0f;
    uint8_t kind = 0;  // 0=water, 1=oil, 2=mercury, 3=lava, 4=sand, 5=steam, 6=ice_crystal
};

class FluidThermalWorld {
public:
    void LoadFromBlueprint(const SceneBlueprint& bp, const TierProfile& profile);
    void ReconfigureForTier(const TierProfile& profile);

    /// Idea A (Opto-Thermal Coupled Radiance): injects clamped optical energy (Joules) into thermal cell.
    void InjectOpticalHeat(float world_x, float world_y, float power_watts, float dt_seconds);

    void ApplyTouchFluidBrush(
        float world_x,
        float world_y,
        float vx,
        float vy,
        uint8_t fluid_kind,
        float temperature_k,
        uint32_t count
    );

    void Step(
        float dt_seconds,
        const TierProfile& profile,
        RigidWorld& rigid_world
    );

    const std::vector<FluidParticle>& Particles() const { return particles_; }
    const std::vector<float>& ThermalGrid() const { return temp_grid_; }
    uint32_t GridWidth() const { return grid_w_; }
    uint32_t GridHeight() const { return grid_h_; }

    uint32_t ActiveParticleCount() const { return static_cast<uint32_t>(particles_.size()); }
    uint32_t SteamParticleCount() const;
    double ComputeThermalEnergyJ() const;
    double MaxTemperatureK() const;
    double OptoThermalInjectedJ() const { return opto_thermal_injected_j_; }
    float CavitationLevel() const { return cavitation_level_; }
    uint64_t EstimatedMemoryBytes() const;

private:
    float NextRandUnit();
    void SpawnFromEmitters(float dt_seconds);
    bool WorldToCell(float wx, float wy, uint32_t* out_gx, uint32_t* out_gy) const;

    float gravity_x_ = 0.0f;
    float gravity_y_ = -9.81f;
    float world_width_ = 32.0f;
    float world_height_ = 18.0f;
    uint32_t max_particles_ = 16384;
    uint32_t grid_w_ = 64;
    uint32_t grid_h_ = 36;
    uint64_t rng_state_ = 0x9E3779B97F4A7C15ULL;

    std::vector<FluidEmitterRecord> emitters_;
    std::vector<float> emit_accum_;
    std::vector<FluidParticle> particles_;
    std::vector<float> grid_mass_;
    std::vector<float> grid_vx_;
    std::vector<float> grid_vy_;
    std::vector<float> temp_grid_;
    std::vector<float> temp_scratch_;
    std::vector<float> optical_heat_grid_;

    double opto_thermal_injected_j_ = 0.0;
    float cavitation_level_ = 0.0f;
};

}  // namespace simbench
