#pragma once

#include <cstddef>
#include <cstdint>
#include <vector>

#include "core/sim_types.hpp"
#include "optics/sim_optics_gi.hpp"
#include "physics/sim_fluid_thermal.hpp"
#include "physics/sim_rigid_world.hpp"

namespace simbench {

/// Hybrid Vulkan 1.3 (Android ANativeWindow + HMAC-verified VkPipelineCache + VK_ERROR_DEVICE_LOST recovery)
/// and deterministic HDR->ACES Filmic->sRGB RGBA8 offscreen renderer (used for Dual-Gear Cinema Export & host tests).
class SimVulkanRenderer {
public:
    SimVulkanRenderer() = default;
    ~SimVulkanRenderer();

    bool LoadPipelineCacheBytes(const uint8_t* bytes, size_t len);
    std::vector<uint8_t> ExportPipelineCacheBytes() const;
    uint64_t EstimatedMemoryBytes() const { return pipeline_cache_blob_.capacity(); }

    void NotifyDeviceLostAndRecover();
    uint32_t DeviceLostRecoveries() const { return device_lost_recoveries_; }

    /// Renders a complete scene frame (Radiance Cascades GI, thermal glow, fluid particles,
    /// rigid bodies with material shading, Snell/spectral laser rays, optional HDR bloom + ACES Filmic).
    bool RenderOffscreenRgba(
        uint32_t width,
        uint32_t height,
        const TierProfile& profile,
        const RigidWorld& rigid_world,
        const FluidThermalWorld& fluid_world,
        const OpticsGiEngine& optics,
        uint8_t* out_rgba,
        size_t out_capacity,
        MemoryBudgetTracker* mem_budget
    );

private:
    std::vector<uint8_t> pipeline_cache_blob_;
    uint32_t device_lost_recoveries_ = 0;
};

}  // namespace simbench
