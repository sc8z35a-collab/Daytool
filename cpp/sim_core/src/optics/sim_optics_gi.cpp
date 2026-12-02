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
    if (!std::isfinite(ox) || !std::isfinite(oy) ||
        !std::isfinite(dx) || !std::isfinite(dy) ||
        !std::isfinite(max_dist) || max_dist <= 0.02f) {
        best.t = 0.0f;
        return best;
    }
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
            // Exact axis-aligned local slab intersection (handles axis-parallel rays without false hits)
            float tmin_x = -std::numeric_limits<float>::infinity();
            float tmax_x = std::numeric_limits<float>::infinity();
            if (std::fabs(ldx) <= 1e-6f) {
                if (lox < -b.half_w || lox > b.half_w) {
                    continue;
                }
            } else {
                const float inv_dx = 1.0f / ldx;
                const float tx1 = (-b.half_w - lox) * inv_dx;
                const float tx2 = (b.half_w - lox) * inv_dx;
                tmin_x = std::min(tx1, tx2);
                tmax_x = std::max(tx1, tx2);
            }

            float tmin_y = -std::numeric_limits<float>::infinity();
            float tmax_y = std::numeric_limits<float>::infinity();
            if (std::fabs(ldy) <= 1e-6f) {
                if (loy < -b.half_h || loy > b.half_h) {
                    continue;
                }
            } else {
                const float inv_dy = 1.0f / ldy;
                const float ty1 = (-b.half_h - loy) * inv_dy;
                const float ty2 = (b.half_h - loy) * inv_dy;
                tmin_y = std::min(ty1, ty2);
                tmax_y = std::max(ty1, ty2);
            }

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
            const float wnx = lnx * cw - lny * sw;
            const float wny = lnx * sw + lny * cw;
            const float wnlen = std::hypot(wnx, wny);
            best.hit = true;
            best.t = t_hit;
            best.nx = wnlen > 1e-6f ? (wnx / wnlen) : 0.0f;
            best.ny = wnlen > 1e-6f ? (wny / wnlen) : 1.0f;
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
    if (!std::isfinite(ox) || !std::isfinite(oy) ||
        !std::isfinite(dx) || !std::isfinite(dy) ||
        !std::isfinite(intensity) || intensity <= 0.04f ||
        !std::isfinite(dt_seconds) || dt_seconds <= 0.0f) {
        return;
    }
    const float raw_dlen = std::hypot(dx, dy);
    if (raw_dlen < 1e-5f) {
        return;
    }

    float cur_x = ox;
    float cur_y = oy;
    float cur_dx = dx / raw_dlen;
    float cur_dy = dy / raw_dlen;
    const float safe_r = ClampFinite(r, 0.0f, 10.0f, 0.0f);
    const float safe_g = ClampFinite(g, 0.0f, 10.0f, 0.0f);
    const float safe_b = ClampFinite(b, 0.0f, 10.0f, 0.0f);
    float cur_intensity = ClampFinite(intensity, 0.0f, 100.0f, 0.0f);
    float cur_power = ClampFinite(thermal_power_w, 0.0f, 5000.0f, 0.0f);
    float cur_ior = 1.0f;
    const uint32_t clamped_bounces = std::min<uint32_t>(max_bounces, 16u);
    const float max_dist = std::hypot(world_width_, world_height_);
    auto& bodies = rigid_world.Bodies();

    for (uint32_t bounce = 0; bounce <= clamped_bounces && cur_intensity > 0.04f; ++bounce) {
        const RayHit hit = IntersectRayWithWorld(cur_x, cur_y, cur_dx, cur_dy, max_dist, bodies);
        const float ex = cur_x + cur_dx * hit.t;
        const float ey = cur_y + cur_dy * hit.t;

        rays_.push_back(RaySegment{cur_x, cur_y, ex, ey, safe_r, safe_g, safe_b, cur_intensity});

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

        if (!hit.hit || hit.body_idx < 0 || static_cast<size_t>(hit.body_idx) >= bodies.size()) {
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
            // Mirror reflection (renormalized to prevent floating-point drift)
            const float dot = cur_dx * nx + cur_dy * ny;
            cur_dx = cur_dx - 2.0f * dot * nx;
            cur_dy = cur_dy - 2.0f * dot * ny;
            const float rlen = std::hypot(cur_dx, cur_dy);
            if (rlen < 1e-6f) {
                break;
            }
            cur_dx /= rlen;
            cur_dy /= rlen;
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
                // Total Internal Reflection (fiber optic waveguide!) with energy decay & renormalization
                const float dot = cur_dx * nx + cur_dy * ny;
                cur_dx = cur_dx - 2.0f * dot * nx;
                cur_dy = cur_dy - 2.0f * dot * ny;
                const float rlen = std::hypot(cur_dx, cur_dy);
                if (rlen < 1e-6f) {
                    break;
                }
                cur_dx /= rlen;
                cur_dy /= rlen;
                cur_x = ex + nx * 0.03f;
                cur_y = ey + ny * 0.03f;
                cur_intensity *= 0.94f;
                cur_power *= 0.92f;
            } else {
                const float cos_t = std::sqrt(std::max(0.0f, 1.0f - sin2_t));
                cur_dx = eta * cur_dx + (eta * cos_i - cos_t) * nx;
                cur_dy = eta * cur_dy + (eta * cos_i - cos_t) * ny;
                const float nlen = std::hypot(cur_dx, cur_dy);
                if (nlen < 1e-6f) {
                    break;
                }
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
                fluid_world.InjectOpticalHeat(ex + nx * 0.15f, ey + ny * 0.15f, cur_power * 0.60f, dt_seconds);
                fluid_world.InjectOpticalHeat(ex + nx * 0.65f, ey + ny * 0.65f, cur_power * 0.35f, dt_seconds);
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
    const size_t target_n = static_cast<size_t>(target_w) * target_h;
    if (target_w != rc_w_ || target_h != rc_h_ || radiance_grid_.size() != target_n) {
        rc_w_ = target_w;
        rc_h_ = target_h;
        radiance_grid_.assign(target_n, RadianceRgb{});
    }

    const float half_w = 0.5f * world_width_;
    const float half_h = 0.5f * world_height_;
    const float sun_max_dist = std::hypot(world_width_, world_height_);
    const auto& bodies = rigid_world.Bodies();
    const uint32_t angular_probes = (profile.rc_cascades == 0) ? 1u : (2u + profile.rc_cascades);
    const auto& thermal_grid = fluid_world.ThermalGrid();
    const uint32_t tg_w = fluid_world.GridWidth();
    const uint32_t tg_h = fluid_world.GridHeight();
    const bool has_thermal = tg_w > 0 && tg_h > 0 && thermal_grid.size() == static_cast<size_t>(tg_w) * tg_h;
    const bool safe_dt = std::isfinite(dt_seconds) && dt_seconds > 0.0f;

    for (uint32_t gy = 0; gy < rc_h_; ++gy) {
        const float v = (static_cast<float>(gy) + 0.5f) / static_cast<float>(rc_h_);
        const float wy = -half_h + v * world_height_;
        const uint32_t ty = has_thermal ? std::min(tg_h - 1u, static_cast<uint32_t>(v * static_cast<float>(tg_h))) : 0u;
        for (uint32_t gx = 0; gx < rc_w_; ++gx) {
            const float u = (static_cast<float>(gx) + 0.5f) / static_cast<float>(rc_w_);
            const float wx = -half_w + u * world_width_;
            RadianceRgb acc{0.02f, 0.025f, 0.035f};

            for (const auto& l : lights_) {
                const float l_int = ClampFinite(l.intensity, 0.0f, 100.0f, 0.0f);
                const float l_r = ClampFinite(l.color_r, 0.0f, 10.0f, 0.0f);
                const float l_g = ClampFinite(l.color_g, 0.0f, 10.0f, 0.0f);
                const float l_b = ClampFinite(l.color_b, 0.0f, 10.0f, 0.0f);
                const float l_power = ClampFinite(l.thermal_power_w, 0.0f, 5000.0f, 0.0f);
                if (l_int <= 0.0f) {
                    continue;
                }

                float atten = 0.0f;
                float visibility = 1.0f;
                float dist = 0.0f;

                if (l.light_kind == 2u) {
                    // Directional sun light: parallel rays along -dir with no distance falloff
                    const float dlen = std::hypot(l.dir_x, l.dir_y);
                    if (!std::isfinite(dlen) || dlen < 1e-4f) {
                        continue;
                    }
                    atten = l_int * 0.35f;
                    if (profile.rc_cascades > 0) {
                        const RayHit occl = IntersectRayWithWorld(
                            wx, wy, -l.dir_x / dlen, -l.dir_y / dlen, sun_max_dist, bodies);
                        if (occl.hit && occl.body_idx >= 0) {
                            const uint8_t mat = bodies[static_cast<size_t>(occl.body_idx)].material_id;
                            visibility = (mat == 3 || mat == 4) ? 0.72f : 0.12f;
                        }
                    }
                } else {
                    if (!std::isfinite(l.x) || !std::isfinite(l.y)) {
                        continue;
                    }
                    const float lx = l.x - wx;
                    const float ly = l.y - wy;
                    dist = std::hypot(lx, ly);
                    atten = l_int / (1.0f + 0.14f * dist * dist);
                    if (atten < 0.01f) {
                        continue;
                    }
                    if (profile.rc_cascades > 0 && dist > 0.2f) {
                        // Check direct shadow ray occlusion against opaque bodies
                        const RayHit occl = IntersectRayWithWorld(wx, wy, lx / dist, ly / dist, dist - 0.1f, bodies);
                        if (occl.hit && occl.body_idx >= 0) {
                            const uint8_t mat = bodies[static_cast<size_t>(occl.body_idx)].material_id;
                            visibility = (mat == 3 || mat == 4) ? 0.72f : 0.12f;
                        }
                    }
                }

                // Multi-cascade indirect glow lift proportional to cascade count
                const float bounce_boost = 1.0f + 0.06f * static_cast<float>(angular_probes);
                acc.r += l_r * atten * visibility * bounce_boost;
                acc.g += l_g * atten * visibility * bounce_boost;
                acc.b += l_b * atten * visibility * bounce_boost;

                if (safe_dt && opto_thermal_enabled && l.opto_thermal_enabled != 0u &&
                    l_power > 0.0f && visibility > 0.5f && (l.light_kind == 2u || dist < 3.5f)) {
                    const float gi_watts = (l.light_kind == 2u)
                                               ? (l_power * 0.02f)
                                               : ((l_power * 0.08f) / (1.0f + dist * dist));
                    fluid_world.InjectOpticalHeat(wx, wy, gi_watts, dt_seconds);
                }
            }

            // Thermal incandescence from hot lava / superheated fluid contributes back to GI field
            if (has_thermal) {
                const uint32_t tx = std::min(tg_w - 1u, static_cast<uint32_t>(u * static_cast<float>(tg_w)));
                const float tk = thermal_grid[static_cast<size_t>(ty) * tg_w + tx];
                if (std::isfinite(tk) && tk > 800.0f) {
                    const float heat = std::clamp((tk - 800.0f) / 700.0f, 0.0f, 2.0f);
                    acc.r += heat * 1.4f;
                    acc.g += heat * 0.48f;
                    acc.b += heat * 0.10f;
                }
            }

            radiance_grid_[static_cast<size_t>(gy) * rc_w_ + gx] = RadianceRgb{
                ClampFinite(acc.r, 0.0f, 12.0f, 0.0f),
                ClampFinite(acc.g, 0.0f, 12.0f, 0.0f),
                ClampFinite(acc.b, 0.0f, 12.0f, 0.0f),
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
    if (!std::isfinite(dt_seconds) || dt_seconds <= 0.0f) {
        return;
    }

    const uint32_t bounces = std::min<uint32_t>(profile.max_ray_bounces, 16u);
    for (const auto& l : lights_) {
        const float safe_power = ClampFinite(l.thermal_power_w, 0.0f, 5000.0f, 0.0f);
        total_optical_flux_w_ += static_cast<double>(safe_power);
        if (l.light_kind == 1 || l.light_kind == 2) {
            const bool split_rgb = profile.spectral_dispersion && (l.spectral_dispersion != 0u);
            if (split_rgb) {
                // 3-wavelength Cauchy spectral dispersion (Red / Green / Blue)
                TraceLaserRay(l.x, l.y, l.dir_x, l.dir_y, l.color_r, 0.08f, 0.04f, l.intensity * 0.85f,
                              safe_power * 0.34f, -0.032f, bounces,
                              opto_thermal_enabled && l.opto_thermal_enabled != 0u, dt_seconds, rigid_world, fluid_world);
                TraceLaserRay(l.x, l.y, l.dir_x, l.dir_y, 0.08f, l.color_g, 0.08f, l.intensity * 0.85f,
                              safe_power * 0.33f, 0.0f, bounces,
                              opto_thermal_enabled && l.opto_thermal_enabled != 0u, dt_seconds, rigid_world, fluid_world);
                TraceLaserRay(l.x, l.y, l.dir_x, l.dir_y, 0.04f, 0.12f, l.color_b, l.intensity * 0.85f,
                              safe_power * 0.33f, 0.038f, bounces,
                              opto_thermal_enabled && l.opto_thermal_enabled != 0u, dt_seconds, rigid_world, fluid_world);
            } else {
                TraceLaserRay(l.x, l.y, l.dir_x, l.dir_y, l.color_r, l.color_g, l.color_b, l.intensity,
                              safe_power, 0.0f, bounces,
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
