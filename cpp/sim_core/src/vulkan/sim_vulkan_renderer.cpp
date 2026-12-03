#include "vulkan/sim_vulkan_renderer.hpp"

#include <algorithm>
#include <cmath>
#include <cstring>
#include <limits>

namespace simbench {

namespace {

struct RgbF {
    float r = 0.0f;
    float g = 0.0f;
    float b = 0.0f;
};

struct MemoryBudgetGuard {
    MemoryBudgetTracker* tracker = nullptr;
    uint64_t reserved = 0;

    ~MemoryBudgetGuard() {
        if (tracker != nullptr && reserved > 0) {
            tracker->Release(reserved);
        }
    }
};

// ACES Filmic tone mapping (commercial HDR look for 24/30/60 Hz tiers)
float AcesTonemapChannel(float x) {
    if (!std::isfinite(x)) {
        return (x > 0.0f) ? 1.0f : 0.0f;
    }
    const float v = std::max(0.0f, x);
    constexpr float a = 2.51f;
    constexpr float b = 0.03f;
    constexpr float c = 2.43f;
    constexpr float d = 0.59f;
    constexpr float e = 0.14f;
    const float denom = v * (c * v + d) + e;
    if (!std::isfinite(denom) || denom <= 0.0f) {
        return 1.0f;
    }
    return ClampFinite((v * (a * v + b)) / denom, 0.0f, 1.0f, 0.0f);
}

uint8_t LinearToSrgbByte(float linear) {
    if (!std::isfinite(linear)) {
        return (linear > 0.0f) ? 255u : 0u;
    }
    const float c = std::clamp(linear, 0.0f, 1.0f);
    const float s = (c <= 0.0031308f) ? (c * 12.92f) : (1.055f * std::pow(c, 1.0f / 2.4f) - 0.055f);
    return static_cast<uint8_t>(std::clamp(std::lround(ClampFinite(s, 0.0f, 1.0f, 0.0f) * 255.0f), 0L, 255L));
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
    const float safe_temp = ClampFinite(temp_k, 50.0f, 3500.0f, 293.15f);
    if (kind == 3 || safe_temp > 850.0f) {
        // Incandescent lava / superheated glow
        const float heat = std::clamp((safe_temp - 800.0f) / 700.0f, 0.2f, 1.5f);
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
    if (!std::isfinite(x0) || !std::isfinite(y0) ||
        !std::isfinite(x1) || !std::isfinite(y1) ||
        !std::isfinite(color.r) || !std::isfinite(color.g) || !std::isfinite(color.b)) {
        return;
    }
    const float min_x = -8.0f;
    const float max_x = static_cast<float>(w) + 8.0f;
    const float min_y = -8.0f;
    const float max_y = static_cast<float>(h) + 8.0f;
    const float cx0 = std::clamp(x0, min_x, max_x);
    const float cy0 = std::clamp(y0, min_y, max_y);
    const float cx1 = std::clamp(x1, min_x, max_x);
    const float cy1 = std::clamp(y1, min_y, max_y);
    const float dx = cx1 - cx0;
    const float dy = cy1 - cy0;
    const float max_span = std::max(std::fabs(dx), std::fabs(dy));
    const int steps = std::clamp(static_cast<int>(std::ceil(max_span)), 1, 2048);
    const RgbF safe_col{
        ClampFinite(color.r, 0.0f, 64.0f, 0.0f),
        ClampFinite(color.g, 0.0f, 64.0f, 0.0f),
        ClampFinite(color.b, 0.0f, 64.0f, 0.0f),
    };
    for (int s = 0; s <= steps; ++s) {
        const float t = static_cast<float>(s) / static_cast<float>(steps);
        const int px = static_cast<int>(std::lround(cx0 + dx * t));
        const int py = static_cast<int>(std::lround(cy0 + dy * t));
        for (int oy = -1; oy <= 1; ++oy) {
            for (int ox = -1; ox <= 1; ++ox) {
                const int nx = px + ox;
                const int ny = py + oy;
                if (nx >= 0 && nx < static_cast<int>(w) && ny >= 0 && ny < static_cast<int>(h)) {
                    const float falloff = (ox == 0 && oy == 0) ? 1.0f : 0.32f;
                    auto& dst = hdr[static_cast<size_t>(ny) * w + static_cast<size_t>(nx)];
                    dst.r += safe_col.r * falloff;
                    dst.g += safe_col.g * falloff;
                    dst.b += safe_col.b * falloff;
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
    pipeline_cache_blob_.shrink_to_fit();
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
    const uint64_t pixel_count_u64 = static_cast<uint64_t>(width) * static_cast<uint64_t>(height);
    const uint64_t required_out_u64 = pixel_count_u64 * 4ULL;
    if (required_out_u64 > static_cast<uint64_t>(std::numeric_limits<size_t>::max()) ||
        out_capacity < static_cast<size_t>(required_out_u64)) {
        return false;
    }

    const float world_w = rigid_world.WorldWidth();
    const float world_h = rigid_world.WorldHeight();
    if (!std::isfinite(world_w) || !std::isfinite(world_h) || world_w <= 0.0f || world_h <= 0.0f) {
        return false;
    }

    const uint64_t hdr_bytes = pixel_count_u64 * static_cast<uint64_t>(sizeof(RgbF));
    if (mem_budget != nullptr && !mem_budget->TryReserve(hdr_bytes)) {
        return false;
    }
    MemoryBudgetGuard budget_guard{mem_budget, hdr_bytes};

    std::vector<RgbF> hdr(static_cast<size_t>(pixel_count_u64), RgbF{0.025f, 0.032f, 0.048f});

    const float half_w = 0.5f * world_w;
    const float half_h = 0.5f * world_h;

    auto world_to_px = [&](float wx, float wy, float* px, float* py) -> bool {
        if (!std::isfinite(wx) || !std::isfinite(wy)) {
            return false;
        }
        *px = ((wx + half_w) / world_w) * static_cast<float>(width);
        *py = (1.0f - (wy + half_h) / world_h) * static_cast<float>(height);
        return std::isfinite(*px) && std::isfinite(*py);
    };

    // 1. Sample 2D Radiance Cascades GI field + Thermal glow backdrop (independently validated)
    const auto& rc_grid = optics.RadianceField();
    const uint32_t rc_w = optics.RadianceWidth();
    const uint32_t rc_h = optics.RadianceHeight();
    const bool has_rc = rc_w > 0 && rc_h > 0 &&
                        rc_grid.size() >= static_cast<size_t>(rc_w) * static_cast<size_t>(rc_h);
    const auto& temp_grid = fluid_world.ThermalGrid();
    const uint32_t tg_w = fluid_world.GridWidth();
    const uint32_t tg_h = fluid_world.GridHeight();
    const bool has_temp = tg_w > 0 && tg_h > 0 &&
                          temp_grid.size() >= static_cast<size_t>(tg_w) * static_cast<size_t>(tg_h);

    if (has_rc || has_temp) {
        for (uint32_t y = 0; y < height; ++y) {
            const float v = std::clamp(1.0f - (static_cast<float>(y) + 0.5f) / static_cast<float>(height), 0.0f, 1.0f);
            const uint32_t ry = has_rc ? std::min(rc_h - 1u, static_cast<uint32_t>(v * static_cast<float>(rc_h))) : 0u;
            const uint32_t ty = has_temp ? std::min(tg_h - 1u, static_cast<uint32_t>(v * static_cast<float>(tg_h))) : 0u;
            for (uint32_t x = 0; x < width; ++x) {
                const float u = std::clamp((static_cast<float>(x) + 0.5f) / static_cast<float>(width), 0.0f, 1.0f);
                auto& dst = hdr[static_cast<size_t>(y) * width + x];
                if (has_rc) {
                    const uint32_t rx = std::min(rc_w - 1u, static_cast<uint32_t>(u * static_cast<float>(rc_w)));
                    const auto& rad = rc_grid[static_cast<size_t>(ry) * rc_w + rx];
                    dst.r += ClampFinite(rad.r, 0.0f, 16.0f, 0.0f) * 0.28f;
                    dst.g += ClampFinite(rad.g, 0.0f, 16.0f, 0.0f) * 0.28f;
                    dst.b += ClampFinite(rad.b, 0.0f, 16.0f, 0.0f) * 0.28f;
                }
                if (has_temp) {
                    const uint32_t tx = std::min(tg_w - 1u, static_cast<uint32_t>(u * static_cast<float>(tg_w)));
                    const float tk = temp_grid[static_cast<size_t>(ty) * tg_w + tx];
                    if (std::isfinite(tk) && tk > 340.0f) {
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
        if (!world_to_px(p.x, p.y, &fx, &fy)) {
            continue;
        }
        if (fx < -4.0f || fx > static_cast<float>(width) + 4.0f ||
            fy < -4.0f || fy > static_cast<float>(height) + 4.0f) {
            continue;
        }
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

    // 3. Rasterize rigid bodies (rotation-aware circles, boxes, prisms, lenses)
    const float sx = static_cast<float>(width) / world_w;
    const float sy = static_cast<float>(height) / world_h;
    for (const auto& b : rigid_world.Bodies()) {
        if (b.broken) {
            continue;
        }
        float cx = 0.0f;
        float cy = 0.0f;
        if (!world_to_px(b.x, b.y, &cx, &cy)) {
            continue;
        }
        const float safe_hw = std::max(0.04f, ClampFinite(b.half_w, 0.04f, world_w, 0.5f));
        const float safe_hh = std::max(0.04f, ClampFinite(b.half_h, 0.04f, world_h, 0.5f));
        const float angle = std::isfinite(b.angle) ? b.angle : 0.0f;
        const float ca = std::cos(-angle);
        const float sa = std::sin(-angle);
        const float world_ex = (b.shape_kind == 0) ? safe_hw : (safe_hw * std::fabs(ca) + safe_hh * std::fabs(sa));
        const float world_ey = (b.shape_kind == 0) ? safe_hw : (safe_hw * std::fabs(sa) + safe_hh * std::fabs(ca));
        const float px_ex = std::max(1.0f, world_ex * sx);
        const float px_ey = std::max(1.0f, world_ey * sy);
        const RgbF albedo = MaterialAlbedo(b.material_id);
        const float alpha = (b.material_id == 3 || b.material_id == 4) ? 0.55f : 0.95f;
        const float safe_t = ClampFinite(b.temperature_k, 10.0f, 5000.0f, 293.15f);
        const float thermal_red = std::clamp((safe_t - 350.0f) / 600.0f, 0.0f, 1.0f);

        const int x0 = std::max(0, static_cast<int>(std::floor(std::clamp(cx - px_ex, -1.0f, static_cast<float>(width)))));
        const int x1 = std::min(static_cast<int>(width) - 1, static_cast<int>(std::ceil(std::clamp(cx + px_ex, -1.0f, static_cast<float>(width)))));
        const int y0 = std::max(0, static_cast<int>(std::floor(std::clamp(cy - px_ey, -1.0f, static_cast<float>(height)))));
        const int y1 = std::min(static_cast<int>(height) - 1, static_cast<int>(std::ceil(std::clamp(cy + px_ey, -1.0f, static_cast<float>(height)))));

        for (int py = y0; py <= y1; ++py) {
            const float wy_rel = (cy - static_cast<float>(py)) / sy;
            for (int px = x0; px <= x1; ++px) {
                const float wx_rel = (static_cast<float>(px) - cx) / sx;
                const float lx = wx_rel * ca - wy_rel * sa;
                const float ly = wx_rel * sa + wy_rel * ca;
                if (b.shape_kind == 0 || b.shape_kind == 4) {
                    const float nx = lx / safe_hw;
                    const float ny = ly / safe_hh;
                    if (nx * nx + ny * ny > 1.0f) {
                        continue;
                    }
                } else if (b.shape_kind == 3) {
                    // Isosceles optical prism triangle inside [-safe_hw, safe_hw] x [-safe_hh, safe_hh]
                    const float v_norm = (ly + safe_hh) / (2.0f * safe_hh);
                    if (v_norm < 0.0f || v_norm > 1.0f || std::fabs(lx) > safe_hw * (1.0f - v_norm)) {
                        continue;
                    }
                } else {
                    if (std::fabs(lx) > safe_hw || std::fabs(ly) > safe_hh) {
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
        if (!world_to_px(ray.x0, ray.y0, &x0, &y0) || !world_to_px(ray.x1, ray.y1, &x1, &y1)) {
            continue;
        }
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
        out_rgba[i * 4u + 0u] = LinearToSrgbByte(r);
        out_rgba[i * 4u + 1u] = LinearToSrgbByte(g);
        out_rgba[i * 4u + 2u] = LinearToSrgbByte(b);
        out_rgba[i * 4u + 3u] = 255u;
    }

    return true;
}

}  // namespace simbench
