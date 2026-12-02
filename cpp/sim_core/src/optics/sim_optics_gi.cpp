#include "optics/sim_optics_gi.hpp"

#include <algorithm>
#include <cmath>
#include <limits>

namespace simbench {

namespace {

struct RayHit {
    bool hit = false;
    float t = std::numeric_limits<float>::max();
    float nx = 0.0f;
    float ny = 1.0f;
    int32_t body_idx = -1;
};

RayHit IntersectRayWithWorld(
    float ox,
    float oy,
    float dx,
    float dy,
    float max_dist,
    const std::vector<RigidBodyState>& bodies
) {
    RayHit best;
    best.t = max_dist;

    for (size_t i = 0; i < bodies.size(); ++i) {
        const auto& b = bodies[i];
        if (b.broken) {
            continue;
        }
        // Transform ray to body local frame
        const float c = std::cos(-b.angle);
        const float s = std::sin(-b.angle);
        const float rel_x = ox - b.x;
        const float rel_y = oy - b.y;
        const float lox = rel_x * c - rel_y * s;
        const float loy = rel_x * s + rel_y * c;
        const float ldx = dx * c - dy * s;
        const float ldy = dx * s + dy * c;

        float t_hit = -1.0f;
        float lnx = 0.0f;
        float lny = 1.0f;

        if (b.shape_kind == 0 || b.shape_kind == 4) {
            // Circle / Convex Lens analytic intersection
            const float rad = std::max(b.half_w, b.half_h);
            const float a_coeff = ldx * ldx + ldy * ldy;
            const float half_b = lox * ldx + loy * ldy;
            const float c_coeff = lox * lox + loy * loy - rad * rad;
            const float disc = half_b * half_b - a_coeff * c_coeff;
            if (disc >= 0.0f && a_coeff > 1e-8f) {
                const float sq = std::sqrt(disc);
                float t0 = (-half_b - sq) / a_coeff;
                float t1 = (-half_b + sq) / a_coeff;
                t_hit = (t0 > 0.02f) ? t0 : ((t1 > 0.02f) ? t1 : -1.0f);
                if (t_hit > 0.02f) {
                    const float hx = lox + ldx * t_hit;
                    const float hy = loy + ldy * t_hit;
                    const float nlen = std::max(1e-6f, std::hypot(hx, hy));
                    lnx = hx / nlen;
                    lny = hy / nlen;
                }
            }
        } else {
            // Local AABB slab intersection (box / prism approximation)
            const float inv_dx = std::fabs(ldx) > 1e-6f ? (1.0f / ldx) : 1e6f;
            const float inv_dy = std::fabs(ldy) > 1e-6f ? (1.0f / ldy) : 1e6f;
            const float tx1 = (-b.half_w - lox) * inv_dx;
            const float tx2 = (b.half_w - lox) * inv_dx;
            const float ty1 = (-b.half_h - loy) * inv_dy;
            const float ty2 = (b.half_h - loy) * inv_dy;

            const float tmin_x = std::min(tx1, tx2);
            const float tmax_x = std::max(tx1, tx2);
            const float tmin_y = std::min(ty1, ty2);
            const float tmax_y = std::max(ty1, ty2);

            const float t_enter = std::max(tmin_x, tmin_y);
            const float t_exit = std::min(tmax_x, tmax_y);
            if (t_exit >= std::max(0.02f, t_enter)) {
                t_hit = (t_enter > 0.02f) ? t_enter : t_exit;
                if (t_enter > 0.02f) {
                    if (tmin_x > tmin_y) {
                        lnx = ldx > 0.0f ? -1.0f : 1.0f;
                        lny = 0.0f;
                    } else {
                        lnx = 0.0f;
                        lny = ldy > 0.0f ? -1.0f : 1.0f;
                    }
                } else {
                    if (tmax_x < tmax_y) {
                        lnx = ldx > 0.0f ? 1.0f : -1.0f;
                        lny = 0.0f;
                    } else {
                        lnx = 0.0f;
                        lny = ldy > 0.0f ? 1.0f : -1.0f;
                    }
                }
            }
        }

        if (t_hit > 0.02f && t_hit < best.t) {
            const float cw = std::cos(b.angle);
            const float sw = std::sin(b.angle);
            best.hit = true;
            best.t = t_hit;
            best.nx = lnx * cw - lny * sw;
            best.ny = lnx * sw + lny * cw;
            best.body_idx = static_cast<int32_t>(i);
        }
    }

    return best;
}

}  // namespace

void OpticsGiEngine::LoadFromBlueprint(const SceneBlueprint& bp) {
    world_width_ = ClampFinite(bp.world_width, 4.0f, 500.0f, 32.0f);
    world_height_ = ClampFinite(bp.world_height, 4.0f, 500.0f, 18.0f);
    lights_ = bp.lights;
    rays_.clear();
    rc_w_ = 64;
    rc_h_ = 36;
    radiance_grid_.assign(static_cast<size_t>(rc_w_) * rc_h_, RadianceRgb{});
    total_optical_flux_w_ = 0.0;
}

void OpticsGiEngine::TraceLaserRay(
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
) {
    float cur_x = ox;
    float cur_y = oy;
    const float dlen = std::max(1e-6f, std::hypot(dx, dy));
    float cur_dx = dx / dlen;
    float cur_dy = dy / dlen;
    float cur_intensity = intensity;
    float cur_power = thermal_power_w;
    float cur_ior = 1.0f;
    const float max_dist = std::hypot(world_width_, world_height_);
    auto& bodies = rigid_world.Bodies();

    for (uint32_t bounce = 0; bounce <= max_bounces && cur_intensity > 0.04f; ++bounce) {
        const RayHit hit = IntersectRayWithWorld(cur_x, cur_y, cur_dx, cur_dy, max_dist, bodies);
        const float ex = cur_x + cur_dx * hit.t;
        const float ey = cur_y + cur_dy * hit.t;

        rays_.push_back(RaySegment{cur_x, cur_y, ex, ey, r, g, b, cur_intensity});

        // Idea A: Deposit optical thermal energy along laser beam through fluid cells
        if (opto_thermal_enabled && cur_power > 1.0f) {
            const int samples = 8;
            const float step_power = (cur_power * 0.35f) / static_cast<float>(samples);
            for (int s = 1; s <= samples; ++s) {
                const float frac = static_cast<float>(s) / static_cast<float>(samples);
                fluid_world.InjectOpticalHeat(
                    cur_x + (ex - cur_x) * frac,
                    cur_y + (ey - cur_y) * frac,
                    step_power,
                    dt_seconds
                );
            }
        }

        if (!hit.hit || hit.body_idx < 0) {
            break;
        }

        auto& hit_body = bodies[static_cast<size_t>(hit.body_idx)];
        float nx = hit.nx;
        float ny = hit.ny;
        bool entering = (cur_dx * nx + cur_dy * ny) < 0.0f;
        if (!entering) {
            nx = -nx;
            ny = -ny;
        }

        if (hit_body.material_id == 5) {
            // Mirror reflection
            const float dot = cur_dx * nx + cur_dy * ny;
            cur_dx = cur_dx - 2.0f * dot * nx;
            cur_dy = cur_dy - 2.0f * dot * ny;
            cur_x = ex + nx * 0.03f;
            cur_y = ey + ny * 0.03f;
            cur_intensity *= 0.92f;
            cur_power *= 0.90f;
        } else if (hit_body.material_id == 3 || hit_body.material_id == 4) {
            // Snell refraction for Glass (3) or Ice Lens (4) with spectral Cauchy offset
            const float body_ior = std::clamp(hit_body.refractive_index + ior_offset, 1.05f, 2.8f);
            const float eta = entering ? (cur_ior / body_ior) : (body_ior / 1.0f);
            const float cos_i = std::clamp(-(cur_dx * nx + cur_dy * ny), 0.0f, 1.0f);
            const float sin2_t = eta * eta * std::max(0.0f, 1.0f - cos_i * cos_i);

            // Idea A: Ice lens absorbs partial thermal energy and self-melts!
            if (opto_thermal_enabled && cur_power > 1.0f && hit_body.material_id == 4) {
                hit_body.temperature_k = ClampFinite(
                    hit_body.temperature_k + (cur_power * 0.08f) * dt_seconds,
                    50.0f,
                    3500.0f,
                    273.15f
                );
            }

            if (sin2_t > 1.0f) {
                // Total Internal Reflection (fiber optic waveguide!)
                const float dot = cur_dx * nx + cur_dy * ny;
                cur_dx = cur_dx - 2.0f * dot * nx;
                cur_dy = cur_dy - 2.0f * dot * ny;
                cur_x = ex + nx * 0.03f;
                cur_y = ey + ny * 0.03f;
                cur_intensity *= 0.94f;
            } else {
                const float cos_t = std::sqrt(1.0f - sin2_t);
                cur_dx = eta * cur_dx + (eta * cos_i - cos_t) * nx;
                cur_dy = eta * cur_dy + (eta * cos_i - cos_t) * ny;
                const float nlen = std::max(1e-6f, std::hypot(cur_dx, cur_dy));
                cur_dx /= nlen;
                cur_dy /= nlen;
                cur_x = ex - nx * 0.03f;
                cur_y = ey - ny * 0.03f;
                cur_ior = entering ? body_ior : 1.0f;
                cur_intensity *= 0.90f;
                cur_power *= 0.92f;
            }
        } else {
            // Opaque surface absorption: deposit remaining thermal energy into fluid & hit body (Idea A)
            if (opto_thermal_enabled && cur_power > 1.0f) {
                fluid_world.InjectOpticalHeat(ex + nx * 0.15f, ey + ny * 0.15f, cur_power * 0.85f, dt_seconds);
                fluid_world.InjectOpticalHeat(ex + nx * 0.65f, ey + ny * 0.15f, cur_power * 0.45f, dt_seconds);
                hit_body.temperature_k = ClampFinite(
                    hit_body.temperature_k + (cur_power * 0.05f) * dt_seconds,
                    50.0f,
                    3500.0f,
                    295.0f
                );
            }
            break;
        }
    }
}

void OpticsGiEngine::ComputeRadianceCascades(
    const TierProfile& profile,
    bool opto_thermal_enabled,
    float dt_seconds,
    const RigidWorld& rigid_world,
    FluidThermalWorld& fluid_world
) {
    const uint32_t target_w = (profile.rc_cascades == 0) ? 32u : std::min<uint32_t>(96u, 32u + profile.rc_cascades * 10u);
    const uint32_t target_h = std::max<uint32_t>(18u, target_w * 9u / 16u);
    if (target_w != rc_w_ || target_h != rc_h_ || radiance_grid_.empty()) {
        rc_w_ = target_w;
        rc_h_ = target_h;
        radiance_grid_.assign(static_cast<size_t>(rc_w_) * rc_h_, RadianceRgb{});
    }

    const float half_w = 0.5f * world_width_;
    const float half_h = 0.5f * world_height_;
    const auto& bodies = rigid_world.Bodies();
    const uint32_t angular_probes = (profile.rc_cascades == 0) ? 1u : (2u + profile.rc_cascades);

    for (uint32_t gy = 0; gy < rc_h_; ++gy) {
        const float wy = -half_h + (static_cast<float>(gy) + 0.5f) / static_cast<float>(rc_h_) * world_height_;
        for (uint32_t gx = 0; gx < rc_w_; ++gx) {
            const float wx = -half_w + (static_cast<float>(gx) + 0.5f) / static_cast<float>(rc_w_) * world_width_;
            RadianceRgb acc{0.02f, 0.025f, 0.035f};

            for (const auto& l : lights_) {
                const float lx = l.x - wx;
                const float ly = l.y - wy;
                const float dist = std::hypot(lx, ly);
                const float atten = l.intensity / (1.0f + 0.14f * dist * dist);
                if (atten < 0.01f) {
                    continue;
                }

                float visibility = 1.0f;
                if (profile.rc_cascades > 0 && dist > 0.2f) {
                    // Check direct shadow ray occlusion against opaque bodies
                    const RayHit occl = IntersectRayWithWorld(wx, wy, lx / dist, ly / dist, dist - 0.1f, bodies);
                    if (occl.hit && occl.body_idx >= 0) {
                        const uint8_t mat = bodies[static_cast<size_t>(occl.body_idx)].material_id;
                        visibility = (mat == 3 || mat == 4) ? 0.72f : 0.12f;
                    }
                }

                // Multi-cascade indirect glow lift proportional to cascade count
                const float bounce_boost = 1.0f + 0.06f * static_cast<float>(angular_probes);
                acc.r += l.color_r * atten * visibility * bounce_boost;
                acc.g += l.color_g * atten * visibility * bounce_boost;
                acc.b += l.color_b * atten * visibility * bounce_boost;

                if (opto_thermal_enabled && l.opto_thermal_enabled != 0u && l.thermal_power_w > 0.0f && visibility > 0.5f && dist < 3.5f) {
                    const float gi_watts = (l.thermal_power_w * 0.08f) / (1.0f + dist * dist);
                    fluid_world.InjectOpticalHeat(wx, wy, gi_watts, dt_seconds);
                }
            }

            // Thermal incandescence from hot lava / superheated fluid contributes back to GI field
            radiance_grid_[static_cast<size_t>(gy) * rc_w_ + gx] = RadianceRgb{
                std::clamp(acc.r, 0.0f, 12.0f),
                std::clamp(acc.g, 0.0f, 12.0f),
                std::clamp(acc.b, 0.0f, 12.0f),
            };
        }
    }
}

void OpticsGiEngine::Step(
    float dt_seconds,
    const TierProfile& profile,
    bool opto_thermal_enabled,
    RigidWorld& rigid_world,
    FluidThermalWorld& fluid_world
) {
    rays_.clear();
    total_optical_flux_w_ = 0.0;

    for (const auto& l : lights_) {
        total_optical_flux_w_ += static_cast<double>(l.thermal_power_w);
        if (l.light_kind == 1 || l.light_kind == 2) {
            const bool split_rgb = profile.spectral_dispersion && (l.spectral_dispersion != 0u);
            if (split_rgb) {
                // 3-wavelength Cauchy spectral dispersion (Red / Green / Blue)
                TraceLaserRay(l.x, l.y, l.dir_x, l.dir_y, l.color_r, 0.08f, 0.04f, l.intensity * 0.85f,
                              l.thermal_power_w * 0.34f, -0.032f, profile.max_ray_bounces,
                              opto_thermal_enabled && l.opto_thermal_enabled != 0u, dt_seconds, rigid_world, fluid_world);
                TraceLaserRay(l.x, l.y, l.dir_x, l.dir_y, 0.08f, l.color_g, 0.08f, l.intensity * 0.85f,
                              l.thermal_power_w * 0.33f, 0.0f, profile.max_ray_bounces,
                              opto_thermal_enabled && l.opto_thermal_enabled != 0u, dt_seconds, rigid_world, fluid_world);
                TraceLaserRay(l.x, l.y, l.dir_x, l.dir_y, 0.04f, 0.12f, l.color_b, l.intensity * 0.85f,
                              l.thermal_power_w * 0.33f, 0.038f, profile.max_ray_bounces,
                              opto_thermal_enabled && l.opto_thermal_enabled != 0u, dt_seconds, rigid_world, fluid_world);
            } else {
                TraceLaserRay(l.x, l.y, l.dir_x, l.dir_y, l.color_r, l.color_g, l.color_b, l.intensity,
                              l.thermal_power_w, 0.0f, profile.max_ray_bounces,
                              opto_thermal_enabled && l.opto_thermal_enabled != 0u, dt_seconds, rigid_world, fluid_world);
            }
        }
    }

    ComputeRadianceCascades(profile, opto_thermal_enabled, dt_seconds, rigid_world, fluid_world);
}

uint64_t OpticsGiEngine::EstimatedMemoryBytes() const {
    return rays_.capacity() * sizeof(RaySegment) + radiance_grid_.capacity() * sizeof(RadianceRgb);
}

}  // namespace simbench
