#pragma once

#include <cstdint>
#include <vector>

#include "core/sim_types.hpp"
#include "physics/sim_fluid_thermal.hpp"
#include "physics/sim_rigid_world.hpp"

namespace simbench {

struct RaySegment {
    float x0 = 0.0f;
    float y0 = 0.0f;
    float x1 = 0.0f;
    float y1 = 0.0f;
    float r = 1.0f;
    float g = 1.0f;
    float b = 1.0f;
    float intensity = 1.0f;
};

struct RadianceRgb {
    float r = 0.0f;
    float g = 0.0f;
    float b = 0.0f;
};

class OpticsGiEngine {
public:
    void LoadFromBlueprint(const SceneBlueprint& bp);

    void Step(
        float dt_seconds,
        const TierProfile& profile,
        bool opto_thermal_enabled,
        RigidWorld& rigid_world,
        FluidThermalWorld& fluid_world
    );

    const std::vector<RaySegment>& RaySegments() const { return rays_; }
    const std::vector<RadianceRgb>& RadianceField() const { return radiance_grid_; }
    uint32_t RadianceWidth() const { return rc_w_; }
    uint32_t RadianceHeight() const { return rc_h_; }
    double TotalOpticalFluxW() const { return total_optical_flux_w_; }
    uint64_t EstimatedMemoryBytes() const;

private:
    void TraceLaserRay(
        float ox,
        float oy,
        float dx,
        float dy,
        float r,
        float g,
        float b,
        float intensity,
        float thermal_power_w,
        float ior_offset,
        uint32_t max_bounces,
        bool opto_thermal_enabled,
        float dt_seconds,
        RigidWorld& rigid_world,
        FluidThermalWorld& fluid_world
    );

    void ComputeRadianceCascades(
        const TierProfile& profile,
        bool opto_thermal_enabled,
        float dt_seconds,
        const RigidWorld& rigid_world,
        FluidThermalWorld& fluid_world
    );

    float world_width_ = 32.0f;
    float world_height_ = 18.0f;
    uint32_t rc_w_ = 64;
    uint32_t rc_h_ = 36;
    std::vector<OpticalLightRecord> lights_;
    std::vector<RaySegment> rays_;
    std::vector<RadianceRgb> radiance_grid_;
    double total_optical_flux_w_ = 0.0;
};

}  // namespace simbench
