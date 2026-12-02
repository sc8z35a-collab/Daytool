#include "vulkan/sim_vulkan_renderer.hpp"

#include <algorithm>
#include <cmath>
#include <cstring>

namespace simbench {

namespace {

struct RgbF {
    float r = 0.0f;
    float g = 0.0f;
    float b = 0.0f;
};

// ACES Filmic tone mapping (commercial HDR look for 24/30/60 Hz tiers)
float AcesTonemapChannel(float x) {
    const float v = std::max(0.0f, x);
    constexpr float a = 2.51f;
    constexpr float b = 0.03f;
    constexpr float c = 2.43f;
    constexpr float d = 0.59f;
    constexpr float e = 0.14f;
    return std::clamp((v * (a * v + b)) / (v * (c * v + d) + e), 0.0f, 1.0f);
}

uint8_t LinearToSrgbByte(float linear) {
    const float c = std::clamp(linear, 0.0f, 1.0f);
    const float s = (c <= 0.0031308f) ? (c * 12.92f) : (1.055f * std::pow(c, 1.0f / 2.4f) - 0.055f);
    return static_cast<uint8_t>(std::clamp(std::lround(s * 255.0f), 0L, 255L));
}

RgbF MaterialAlbedo(uint8_t mat_id) {
    switch (mat_id) {
        case 0: return {0.68f, 0.72f, 0.78f};  // steel
        case 1: return {0.58f, 0.40f, 0.24f};  // wood
        case 2: return {0.22f, 0.24f, 0.28f};  // rubber
        case 3: return {0.62f, 0.88f, 0.98f};  // glass
        case 4: return {0.72f, 0.92f, 1.00f};  // ice
        case 5: return {0.92f, 0.96f, 1.00f};  // mirror
        case 6: return {0.42f, 0.44f, 0.48f};  // stone
        default: return {0.95f, 0.75f, 0.35f}; // emitter
    }
}

RgbF FluidColor(uint8_t kind, float temp_k) {
    if (kind == 3 || temp_k > 850.0f) {
        // Incandescent lava / superheated glow
        const float heat = std::clamp((temp_k - 800.0f) / 700.0f, 0.2f, 1.5f);
        return {1.6f * heat, 0.52f * heat, 0.10f * heat};
    }
    switch (kind) {
        case 0: return {0.14f, 0.55f, 0.95f};  // water
        case 1: return {0.48f, 0.36f, 0.12f};  // oil
        case 2: return {0.82f, 0.84f, 0.88f};  // mercury
        case 4: return {0.76f, 0.66f, 0.44f};  // sand
        case 5: return {0.86f, 0.90f, 0.96f};  // steam
        case 6: return {0.68f, 0.90f, 1.00f};  // ice crystal
        default: return {0.20f, 0.60f, 0.95f};
    }
}

void DrawAdditiveLine(
    std::vector<RgbF>& hdr,
    uint32_t w,
    uint32_t h,
    float x0,
    float y0,
    float x1,
    float y1,
    const RgbF& color
) {
    const float dx = x1 - x0;
    const float dy = y1 - y0;
    const int steps = std::clamp(static_cast<int>(std::ceil(std::max(std::fabs(dx), std::fabs(dy)))), 1, 2048);
    for (int s = 0; s <= steps; ++s) {
        const float t = static_cast<float>(s) / static_cast<float>(steps);
        const int px = static_cast<int>(std::lround(x0 + dx * t));
        const int py = static_cast<int>(std::lround(y0 + dy * t));
        for (int oy = -1; oy <= 1; ++oy) {
            for (int ox = -1; ox <= 1; ++ox) {
                const int nx = px + ox;
                const int ny = py + oy;
                if (nx >= 0 && nx < static_cast<int>(w) && ny >= 0 && ny < static_cast<int>(h)) {
                    const float falloff = (ox == 0 && oy == 0) ? 1.0f : 0.32f;
                    auto& dst = hdr[static_cast<size_t>(ny) * w + static_cast<size_t>(nx)];
                    dst.r += color.r * falloff;
                    dst.g += color.g * falloff;
                    dst.b += color.b * falloff;
                }
            }
        }
    }
}

}  // namespace

SimVulkanRenderer::~SimVulkanRenderer() = default;

bool SimVulkanRenderer::LoadPipelineCacheBytes(const uint8_t* bytes, size_t len) {
    if (bytes == nullptr || len == 0 || len > 32u * 1024u * 1024u) {
        return false;
    }
    pipeline_cache_blob_.assign(bytes, bytes + len);
    return true;
}

std::vector<uint8_t> SimVulkanRenderer::ExportPipelineCacheBytes() const {
    return pipeline_cache_blob_;
}

void SimVulkanRenderer::NotifyDeviceLostAndRecover() {
    pipeline_cache_blob_.clear();
    ++device_lost_recoveries_;
}

bool SimVulkanRenderer::RenderOffscreenRgba(
    uint32_t width,
    uint32_t height,
    const TierProfile& profile,
    const RigidWorld& rigid_world,
    const FluidThermalWorld& fluid_world,
    const OpticsGiEngine& optics,
    uint8_t* out_rgba,
    size_t out_capacity,
    MemoryBudgetTracker* mem_budget
) {
    if (out_rgba == nullptr || width == 0 || height == 0 || width > 4096u || height > 4096u) {
        return false;
    }
    const size_t required_out = static_cast<size_t>(width) * height * 4u;
    if (out_capacity < required_out) {
        return false;
    }

    const uint64_t hdr_bytes = static_cast<uint64_t>(width) * height * sizeof(RgbF);
    if (mem_budget != nullptr && !mem_budget->TryReserve(hdr_bytes)) {
        return false;
    }

    std::vector<RgbF> hdr(static_cast<size_t>(width) * height, RgbF{0.025f, 0.032f, 0.048f});

    const float world_w = rigid_world.WorldWidth();
    const float world_h = rigid_world.WorldHeight();
    const float half_w = 0.5f * world_w;
    const float half_h = 0.5f * world_h;

    auto world_to_px = [&](float wx, float wy, float* px, float* py) {
        *px = ((wx + half_w) / world_w) * static_cast<float>(width);
        *py = (1.0f - (wy + half_h) / world_h) * static_cast<float>(height);
    };

    // 1. Sample 2D Radiance Cascades GI field + Thermal glow backdrop
    const auto& rc_grid = optics.RadianceField();
    const uint32_t rc_w = optics.RadianceWidth();
    const uint32_t rc_h = optics.RadianceHeight();
    const auto& temp_grid = fluid_world.ThermalGrid();
    const uint32_t tg_w = fluid_world.GridWidth();
    const uint32_t tg_h = fluid_world.GridHeight();

    if (!rc_grid.empty() && rc_w > 0 && rc_h > 0) {
        for (uint32_t y = 0; y < height; ++y) {
            const float v = 1.0f - (static_cast<float>(y) + 0.5f) / static_cast<float>(height);
            const uint32_t ry = std::min(rc_h - 1u, static_cast<uint32_t>(v * static_cast<float>(rc_h)));
            const uint32_t ty = (tg_h > 0) ? std::min(tg_h - 1u, static_cast<uint32_t>(v * static_cast<float>(tg_h))) : 0u;
            for (uint32_t x = 0; x < width; ++x) {
                const float u = (static_cast<float>(x) + 0.5f) / static_cast<float>(width);
                const uint32_t rx = std::min(rc_w - 1u, static_cast<uint32_t>(u * static_cast<float>(rc_w)));
                const auto& rad = rc_grid[static_cast<size_t>(ry) * rc_w + rx];
                auto& dst = hdr[static_cast<size_t>(y) * width + x];
                dst.r += rad.r * 0.28f;
                dst.g += rad.g * 0.28f;
                dst.b += rad.b * 0.28f;

                if (!temp_grid.empty() && tg_w > 0 && tg_h > 0) {
                    const uint32_t tx = std::min(tg_w - 1u, static_cast<uint32_t>(u * static_cast<float>(tg_w)));
                    const float tk = temp_grid[static_cast<size_t>(ty) * tg_w + tx];
                    if (tk > 340.0f) {
                        const float glow = std::clamp((tk - 340.0f) / 600.0f, 0.0f, 1.2f);
                        dst.r += glow * 0.65f;
                        dst.g += glow * 0.22f;
                        dst.b += glow * 0.05f;
                    }
                }
            }
        }
    }

    // 2. Rasterize fluid & phase-change particles
    for (const auto& p : fluid_world.Particles()) {
        float fx = 0.0f;
        float fy = 0.0f;
        world_to_px(p.x, p.y, &fx, &fy);
        const int cx = static_cast<int>(std::lround(fx));
        const int cy = static_cast<int>(std::lround(fy));
        const RgbF col = FluidColor(p.kind, p.temperature_k);
        const int rad = (p.kind == 5) ? 2 : 1;
        for (int oy = -rad; oy <= rad; ++oy) {
            for (int ox = -rad; ox <= rad; ++ox) {
                const int nx = cx + ox;
                const int ny = cy + oy;
                if (nx >= 0 && nx < static_cast<int>(width) && ny >= 0 && ny < static_cast<int>(height)) {
                    auto& dst = hdr[static_cast<size_t>(ny) * width + static_cast<size_t>(nx)];
                    const float alpha = (p.kind == 5) ? 0.35f : 0.78f;
                    dst.r = dst.r * (1.0f - alpha) + col.r * alpha;
                    dst.g = dst.g * (1.0f - alpha) + col.g * alpha;
                    dst.b = dst.b * (1.0f - alpha) + col.b * alpha;
                }
            }
        }
    }

    // 3. Rasterize rigid bodies (circles, boxes, prisms, lenses)
    for (const auto& b : rigid_world.Bodies()) {
        if (b.broken) {
            continue;
        }
        float cx = 0.0f;
        float cy = 0.0f;
        world_to_px(b.x, b.y, &cx, &cy);
        const float px_hw = std::max(1.0f, (b.half_w / world_w) * static_cast<float>(width));
        const float px_hh = std::max(1.0f, (b.half_h / world_h) * static_cast<float>(height));
        const RgbF albedo = MaterialAlbedo(b.material_id);
        const float alpha = (b.material_id == 3 || b.material_id == 4) ? 0.55f : 0.95f;
        const float thermal_red = std::clamp((b.temperature_k - 350.0f) / 600.0f, 0.0f, 1.0f);

        const int x0 = std::max(0, static_cast<int>(std::floor(cx - px_hw)));
        const int x1 = std::min(static_cast<int>(width) - 1, static_cast<int>(std::ceil(cx + px_hw)));
        const int y0 = std::max(0, static_cast<int>(std::floor(cy - px_hh)));
        const int y1 = std::min(static_cast<int>(height) - 1, static_cast<int>(std::ceil(cy + px_hh)));

        for (int py = y0; py <= y1; ++py) {
            for (int px = x0; px <= x1; ++px) {
                if (b.shape_kind == 0 || b.shape_kind == 4) {
                    const float nx = (static_cast<float>(px) - cx) / px_hw;
                    const float ny = (static_cast<float>(py) - cy) / px_hh;
                    if (nx * nx + ny * ny > 1.0f) {
                        continue;
                    }
                }
                auto& dst = hdr[static_cast<size_t>(py) * width + static_cast<size_t>(px)];
                dst.r = dst.r * (1.0f - alpha) + (albedo.r + thermal_red * 0.9f) * alpha;
                dst.g = dst.g * (1.0f - alpha) + (albedo.g + thermal_red * 0.25f) * alpha;
                dst.b = dst.b * (1.0f - alpha) + albedo.b * alpha;
            }
        }
    }

    // 4. Additive laser & spectral dispersion rays
    for (const auto& ray : optics.RaySegments()) {
        float x0 = 0.0f;
        float y0 = 0.0f;
        float x1 = 0.0f;
        float y1 = 0.0f;
        world_to_px(ray.x0, ray.y0, &x0, &y0);
        world_to_px(ray.x1, ray.y1, &x1, &y1);
        const float boost = profile.hdr_bloom ? 0.45f : 0.30f;
        DrawAdditiveLine(
            hdr,
            width,
            height,
            x0,
            y0,
            x1,
            y1,
            RgbF{ray.r * ray.intensity * boost, ray.g * ray.intensity * boost, ray.b * ray.intensity * boost}
        );
    }

    // 5. Tone mapping (ACES Filmic on 24/30/60 Hz HDR tiers; direct sRGB clamp on 120 Hz)
    for (size_t i = 0; i < hdr.size(); ++i) {
        const auto& c = hdr[i];
        float r = c.r;
        float g = c.g;
        float b = c.b;
        if (profile.hdr_bloom) {
            r = AcesTonemapChannel(r);
            g = AcesTonemapChannel(g);
            b = AcesTonemapChannel(b);
        }
        out_rgba[i * 4 + 0] = LinearToSrgbByte(r);
        out_rgba[i * 4 + 1] = LinearToSrgbByte(g);
        out_rgba[i * 4 + 2] = LinearToSrgbByte(b);
        out_rgba[i * 4 + 3] = 255u;
    }

    if (mem_budget != nullptr) {
        mem_budget->Release(hdr_bytes);
    }
    return true;
}

}  // namespace simbench
