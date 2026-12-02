#include "physics/sim_fluid_thermal.hpp"

#include <algorithm>
#include <cmath>

namespace simbench {

namespace {

constexpr float kAmbientTempK = 293.15f;
constexpr float kMaxSafeTempK = 3500.0f;
constexpr float kMinSafeTempK = 50.0f;
constexpr float kMaxCellOpticalWatts = 1200.0f;  // Prevents mirror-cavity thermal runaway (Idea A guard)
constexpr float kMaxParticleSpeed = 45.0f;

float DensityForKind(uint8_t kind) {
    switch (kind) {
        case 0: return 1000.0f;  // water
        case 1: return 820.0f;   // oil
        case 2: return 13546.0f; // mercury
        case 3: return 2800.0f;  // lava
        case 4: return 1600.0f;  // sand
        case 5: return 1.2f;     // steam
        case 6: return 917.0f;   // ice crystal
        default: return 1000.0f;
    }
}

}  // namespace

float FluidThermalWorld::NextRandUnit() {
    uint64_t x = rng_state_;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    rng_state_ = x == 0 ? 0x2545F4914F6CDD1DULL : x;
    return static_cast<float>((rng_state_ >> 40) & 0xFFFFFFu) / static_cast<float>(0x1000000u);
}

bool FluidThermalWorld::WorldToCell(float wx, float wy, uint32_t* out_gx, uint32_t* out_gy) const {
    if (!std::isfinite(wx) || !std::isfinite(wy) || grid_w_ == 0 || grid_h_ == 0) {
        return false;
    }
    const float u = (wx + 0.5f * world_width_) / world_width_;
    const float v = (wy + 0.5f * world_height_) / world_height_;
    if (u < 0.0f || u >= 1.0f || v < 0.0f || v >= 1.0f) {
        return false;
    }
    *out_gx = std::min(grid_w_ - 1u, static_cast<uint32_t>(u * static_cast<float>(grid_w_)));
    *out_gy = std::min(grid_h_ - 1u, static_cast<uint32_t>(v * static_cast<float>(grid_h_)));
    return true;
}

void FluidThermalWorld::ReconfigureForTier(const TierProfile& profile) {
    max_particles_ = std::max<uint32_t>(256u, profile.max_particles);
    // Use compact host/compute grid proportional to tier profile (keeps CPU stepping ultra-fast & cache-local)
    const uint32_t target_w = std::clamp(profile.grid_w / 4u, 32u, 128u);
    const uint32_t target_h = std::clamp(profile.grid_h / 4u, 20u, 80u);
    if (target_w != grid_w_ || target_h != grid_h_ || temp_grid_.empty()) {
        grid_w_ = target_w;
        grid_h_ = target_h;
        const size_t n = static_cast<size_t>(grid_w_) * grid_h_;
        grid_mass_.assign(n, 0.0f);
        grid_vx_.assign(n, 0.0f);
        grid_vy_.assign(n, 0.0f);
        temp_grid_.assign(n, kAmbientTempK);
        temp_scratch_.assign(n, kAmbientTempK);
        optical_heat_grid_.assign(n, 0.0f);
    }
    if (particles_.size() > max_particles_) {
        particles_.resize(max_particles_);
    }
}

void FluidThermalWorld::LoadFromBlueprint(const SceneBlueprint& bp, const TierProfile& profile) {
    gravity_x_ = ClampFinite(bp.gravity_x, -100.0f, 100.0f, 0.0f);
    gravity_y_ = ClampFinite(bp.gravity_y, -100.0f, 100.0f, -9.81f);
    world_width_ = ClampFinite(bp.world_width, 4.0f, 500.0f, 32.0f);
    world_height_ = ClampFinite(bp.world_height, 4.0f, 500.0f, 18.0f);
    rng_state_ = bp.seed != 0 ? bp.seed : 0x51A8EC01ULL;
    opto_thermal_injected_j_ = 0.0;
    cavitation_level_ = 0.0f;

    ReconfigureForTier(profile);
    std::fill(temp_grid_.begin(), temp_grid_.end(), kAmbientTempK);
    std::fill(optical_heat_grid_.begin(), optical_heat_grid_.end(), 0.0f);

    emitters_ = bp.emitters;
    emit_accum_.assign(emitters_.size(), 0.0f);
    particles_.clear();
    particles_.reserve(std::min<size_t>(max_particles_, 4096u));

    // Pre-seed initial particles from emitters, scaled safely by tier capacity
    const float tier_scale = static_cast<float>(max_particles_) / 65536.0f;
    for (const auto& e : emitters_) {
        const uint32_t scaled_count = std::max<uint32_t>(
            e.initial_count > 0 ? 16u : 0u,
            static_cast<uint32_t>(static_cast<float>(e.initial_count) * std::clamp(tier_scale * 2.0f, 0.25f, 1.0f))
        );
        const float dlen = std::max(0.001f, std::hypot(e.dir_x, e.dir_y));
        const float dx = e.dir_x / dlen;
        const float dy = e.dir_y / dlen;
        for (uint32_t i = 0; i < scaled_count && particles_.size() < max_particles_; ++i) {
            FluidParticle p;
            const float jitter_x = (NextRandUnit() - 0.5f) * 2.2f;
            const float jitter_y = (NextRandUnit() - 0.5f) * 1.4f;
            p.x = ClampFinite(e.x + jitter_x, -0.48f * world_width_, 0.48f * world_width_);
            p.y = ClampFinite(e.y + jitter_y, -0.48f * world_height_, 0.48f * world_height_);
            p.vx = ClampFinite(dx * e.speed * 0.4f + (NextRandUnit() - 0.5f) * 0.6f, -kMaxParticleSpeed, kMaxParticleSpeed);
            p.vy = ClampFinite(dy * e.speed * 0.4f + (NextRandUnit() - 0.5f) * 0.6f, -kMaxParticleSpeed, kMaxParticleSpeed);
            p.kind = e.fluid_kind;
            p.temperature_k = ClampFinite(e.temperature_k, kMinSafeTempK, kMaxSafeTempK, kAmbientTempK);
            p.viscosity = ClampFinite(e.viscosity, 0.0f, 100.0f, 0.3f);
            p.density = DensityForKind(p.kind);
            particles_.push_back(p);
        }
    }
}

void FluidThermalWorld::InjectOpticalHeat(float world_x, float world_y, float power_watts, float dt_seconds) {
    if (!std::isfinite(power_watts) || power_watts <= 0.0f || dt_seconds <= 0.0f) {
        return;
    }
    uint32_t gx = 0;
    uint32_t gy = 0;
    if (!WorldToCell(world_x, world_y, &gx, &gy)) {
        return;
    }
    const size_t idx = static_cast<size_t>(gy) * grid_w_ + gx;
    const float clamped_w = std::min(power_watts, kMaxCellOpticalWatts);
    optical_heat_grid_[idx] = std::min(kMaxCellOpticalWatts, optical_heat_grid_[idx] + clamped_w);
    opto_thermal_injected_j_ += static_cast<double>(clamped_w) * static_cast<double>(dt_seconds);
}

void FluidThermalWorld::ApplyTouchFluidBrush(
    float world_x,
    float world_y,
    float vx,
    float vy,
    uint8_t fluid_kind,
    float temperature_k,
    uint32_t count
) {
    const uint32_t n = std::min(count, 64u);
    for (uint32_t i = 0; i < n && particles_.size() < max_particles_; ++i) {
        FluidParticle p;
        p.x = ClampFinite(world_x + (NextRandUnit() - 0.5f) * 0.8f, -0.48f * world_width_, 0.48f * world_width_);
        p.y = ClampFinite(world_y + (NextRandUnit() - 0.5f) * 0.8f, -0.48f * world_height_, 0.48f * world_height_);
        p.vx = ClampFinite(vx + (NextRandUnit() - 0.5f) * 1.0f, -kMaxParticleSpeed, kMaxParticleSpeed);
        p.vy = ClampFinite(vy + (NextRandUnit() - 0.5f) * 1.0f, -kMaxParticleSpeed, kMaxParticleSpeed);
        p.kind = fluid_kind <= 6u ? fluid_kind : 0u;
        p.temperature_k = ClampFinite(temperature_k, kMinSafeTempK, kMaxSafeTempK, kAmbientTempK);
        p.viscosity = (p.kind == 1u) ? 4.0f : 0.35f;
        p.density = DensityForKind(p.kind);
        particles_.push_back(p);
    }
}

void FluidThermalWorld::SpawnFromEmitters(float dt_seconds) {
    for (size_t i = 0; i < emitters_.size(); ++i) {
        const auto& e = emitters_[i];
        if (e.enabled == 0u || e.rate_per_sec <= 0.0f || particles_.size() >= max_particles_) {
            continue;
        }
        emit_accum_[i] += std::min(e.rate_per_sec, 600.0f) * dt_seconds;
        const uint32_t to_spawn = std::min<uint32_t>(static_cast<uint32_t>(emit_accum_[i]), 32u);
        emit_accum_[i] -= static_cast<float>(to_spawn);

        const float base_ang = std::atan2(e.dir_y, e.dir_x);
        for (uint32_t k = 0; k < to_spawn && particles_.size() < max_particles_; ++k) {
            const float ang = base_ang + (NextRandUnit() - 0.5f) * e.spread_rad;
            FluidParticle p;
            p.x = ClampFinite(e.x, -0.48f * world_width_, 0.48f * world_width_);
            p.y = ClampFinite(e.y, -0.48f * world_height_, 0.48f * world_height_);
            p.vx = ClampFinite(std::cos(ang) * e.speed, -kMaxParticleSpeed, kMaxParticleSpeed);
            p.vy = ClampFinite(std::sin(ang) * e.speed, -kMaxParticleSpeed, kMaxParticleSpeed);
            p.kind = e.fluid_kind;
            p.temperature_k = ClampFinite(e.temperature_k, kMinSafeTempK, kMaxSafeTempK, kAmbientTempK);
            p.viscosity = ClampFinite(e.viscosity, 0.0f, 100.0f, 0.3f);
            p.density = DensityForKind(p.kind);
            particles_.push_back(p);
        }
    }
}

void FluidThermalWorld::Step(
    float dt_seconds,
    const TierProfile& profile,
    RigidWorld& rigid_world
) {
    if (!std::isfinite(dt_seconds) || dt_seconds <= 0.0f) {
        return;
    }
    const float dt = std::clamp(dt_seconds, 1.0f / 480.0f, 1.0f / 15.0f);
    SpawnFromEmitters(dt);

    const size_t grid_n = static_cast<size_t>(grid_w_) * grid_h_;
    std::fill(grid_mass_.begin(), grid_mass_.end(), 0.0f);
    std::fill(grid_vx_.begin(), grid_vx_.end(), 0.0f);
    std::fill(grid_vy_.begin(), grid_vy_.end(), 0.0f);

    // 1. P2G (Particle-to-Grid) momentum & temperature transfer
    for (const auto& p : particles_) {
        uint32_t gx = 0;
        uint32_t gy = 0;
        if (!WorldToCell(p.x, p.y, &gx, &gy)) {
            continue;
        }
        const size_t idx = static_cast<size_t>(gy) * grid_w_ + gx;
        const float w = std::max(0.1f, p.density * 0.001f);
        grid_mass_[idx] += w;
        grid_vx_[idx] += p.vx * w;
        grid_vy_[idx] += p.vy * w;
        temp_grid_[idx] = ClampFinite(
            temp_grid_[idx] + (p.temperature_k - temp_grid_[idx]) * 0.25f,
            kMinSafeTempK,
            kMaxSafeTempK,
            kAmbientTempK
        );
    }

    // 2. Apply Idea A Opto-Thermal energy injection + realistic 2D heat diffusion
    const float heat_capacity_cell = 2.5f;  // J/K effective 2D thin-film focal volume
    for (size_t i = 0; i < grid_n; ++i) {
        if (optical_heat_grid_[i] > 0.0f) {
            const float delta_t = (optical_heat_grid_[i] * dt) / heat_capacity_cell;
            temp_grid_[i] = ClampFinite(temp_grid_[i] + delta_t, kMinSafeTempK, kMaxSafeTempK, kAmbientTempK);
            optical_heat_grid_[i] = 0.0f;
        }
    }

    const float diff_alpha = std::clamp(0.18f * dt, 0.001f, 0.025f);
    for (uint32_t y = 0; y < grid_h_; ++y) {
        for (uint32_t x = 0; x < grid_w_; ++x) {
            const size_t idx = static_cast<size_t>(y) * grid_w_ + x;
            const float c = temp_grid_[idx];
            const float l = temp_grid_[static_cast<size_t>(y) * grid_w_ + (x > 0 ? x - 1 : x)];
            const float r = temp_grid_[static_cast<size_t>(y) * grid_w_ + (x + 1 < grid_w_ ? x + 1 : x)];
            const float d = temp_grid_[static_cast<size_t>(y > 0 ? y - 1 : y) * grid_w_ + x];
            const float u = temp_grid_[static_cast<size_t>(y + 1 < grid_h_ ? y + 1 : y) * grid_w_ + x];
            const float lap = (l + r + d + u - 4.0f * c);
            // Gentle ambient cooling toward 293.15 K
            const float next_t = c + diff_alpha * lap + (kAmbientTempK - c) * (0.004f * dt);
            temp_scratch_[idx] = ClampFinite(next_t, kMinSafeTempK, kMaxSafeTempK, kAmbientTempK);
        }
    }
    temp_grid_.swap(temp_scratch_);

    // Normalize grid velocities
    for (size_t i = 0; i < grid_n; ++i) {
        if (grid_mass_[i] > 1e-4f) {
            grid_vx_[i] /= grid_mass_[i];
            grid_vy_[i] /= grid_mass_[i];
        }
    }

    // 3. G2P (Grid-to-Particle) pressure gradient, thermal buoyancy, phase transitions & two-way rigid coupling
    const float half_w = 0.5f * world_width_;
    const float half_h = 0.5f * world_height_;
    const float pressure_stiffness = 1.4f + 0.35f * static_cast<float>(profile.pbf_iterations);
    auto& bodies = rigid_world.Bodies();

    float speed_energy_accum = 0.0f;

    for (auto& p : particles_) {
        uint32_t gx = 0;
        uint32_t gy = 0;
        if (WorldToCell(p.x, p.y, &gx, &gy)) {
            const size_t idx = static_cast<size_t>(gy) * grid_w_ + gx;
            // Pressure repulsion from neighbor cell density gradient
            const float ml = grid_mass_[static_cast<size_t>(gy) * grid_w_ + (gx > 0 ? gx - 1 : gx)];
            const float mr = grid_mass_[static_cast<size_t>(gy) * grid_w_ + (gx + 1 < grid_w_ ? gx + 1 : gx)];
            const float md = grid_mass_[static_cast<size_t>(gy > 0 ? gy - 1 : gy) * grid_w_ + gx];
            const float mu = grid_mass_[static_cast<size_t>(gy + 1 < grid_h_ ? gy + 1 : gy) * grid_w_ + gx];
            const float grad_x = (mr - ml) * pressure_stiffness;
            const float grad_y = (mu - md) * pressure_stiffness;

            p.vx -= grad_x * dt;
            p.vy -= grad_y * dt;

            // Viscosity blend with grid velocity
            const float visc_blend = std::clamp(p.viscosity * dt * 2.0f, 0.0f, 0.55f);
            p.vx += (grid_vx_[idx] - p.vx) * visc_blend;
            p.vy += (grid_vy_[idx] - p.vy) * visc_blend;

            // Exchange heat with thermal grid
            p.temperature_k = ClampFinite(
                p.temperature_k + (temp_grid_[idx] - p.temperature_k) * 0.45f,
                kMinSafeTempK,
                kMaxSafeTempK,
                kAmbientTempK
            );
        }

        // Phase transitions (Ice <-> Water <-> Steam, Lava -> Stone/Sand)
        if (p.kind == 6 && p.temperature_k >= 273.15f) {
            p.kind = 0;  // Ice melts to Water
            p.density = DensityForKind(0);
            p.viscosity = 0.3f;
        } else if (p.kind == 0 && p.temperature_k <= 271.0f) {
            p.kind = 6;  // Water freezes to Ice
            p.density = DensityForKind(6);
            p.viscosity = 12.0f;
        } else if (p.kind == 0 && p.temperature_k >= 373.15f) {
            p.kind = 5;  // Water boils to Steam (Idea A closed-loop!)
            p.density = DensityForKind(5);
            p.viscosity = 0.08f;
            p.vy += 4.5f;  // Phase-expansion upward burst
        } else if (p.kind == 5 && p.temperature_k <= 365.0f) {
            p.kind = 0;  // Steam condenses back to Water
            p.density = DensityForKind(0);
            p.viscosity = 0.3f;
        } else if (p.kind == 3 && p.temperature_k <= 950.0f) {
            p.kind = 4;  // Lava cools into granular rock/sand
            p.density = DensityForKind(4);
            p.viscosity = 15.0f;
        }

        // Gravity / Steam thermal buoyancy
        if (p.kind == 5) {
            const float buoy = std::clamp((p.temperature_k - kAmbientTempK) * 0.06f, 3.0f, 18.0f);
            p.vy += buoy * dt;
            p.vx += (NextRandUnit() - 0.5f) * 0.8f * dt;
        } else {
            // Density-stratified gravity (Oil floats over Water, Mercury sinks under Water)
            const float g_scale = (p.kind == 1) ? 0.82f : (p.kind == 2 ? 1.35f : 1.0f);
            p.vx += gravity_x_ * g_scale * dt;
            p.vy += gravity_y_ * g_scale * dt;
        }

        // Integrate particle position
        p.vx = ClampFinite(p.vx * 0.996f, -kMaxParticleSpeed, kMaxParticleSpeed);
        p.vy = ClampFinite(p.vy * 0.996f, -kMaxParticleSpeed, kMaxParticleSpeed);
        p.x = ClampFinite(p.x + p.vx * dt, -half_w + 0.05f, half_w - 0.05f);
        p.y = ClampFinite(p.y + p.vy * dt, -half_h + 0.05f, half_h - 0.05f);

        // World walls bounce
        if (p.x <= -half_w + 0.06f && p.vx < 0.0f) p.vx = -p.vx * 0.35f;
        if (p.x >= half_w - 0.06f && p.vx > 0.0f) p.vx = -p.vx * 0.35f;
        if (p.y <= -half_h + 0.06f && p.vy < 0.0f) {
            p.vy = -p.vy * 0.25f;
            p.vx *= 0.88f;
        }
        if (p.y >= half_h - 0.06f && p.vy > 0.0f) p.vy = -p.vy * 0.35f;

        // Two-way fluid <-> rigid body coupling (turbine blades, pistons, walls)
        for (size_t bi = 0; bi < bodies.size(); ++bi) {
            auto& b = bodies[bi];
            if (b.broken) {
                continue;
            }
            const float dx = p.x - b.x;
            const float dy = p.y - b.y;
            const float rx = b.half_w + 0.08f;
            const float ry = b.half_h + 0.08f;
            if (std::fabs(dx) < rx && std::fabs(dy) < ry) {
                // Push particle out and impart momentum to dynamic body
                const float ox = rx - std::fabs(dx);
                const float oy = ry - std::fabs(dy);
                float nx = 0.0f;
                float ny = 0.0f;
                if (ox < oy) {
                    nx = dx >= 0.0f ? 1.0f : -1.0f;
                    p.x += nx * ox;
                } else {
                    ny = dy >= 0.0f ? 1.0f : -1.0f;
                    p.y += ny * oy;
                }
                const float rvx = p.vx - b.vx;
                const float rvy = p.vy - b.vy;
                const float vn = rvx * nx + rvy * ny;
                if (vn < 0.0f) {
                    const float p_mass = (p.kind == 5) ? 0.35f : 0.12f;
                    const float imp = -1.25f * vn * p_mass;
                    p.vx += (-1.25f * vn) * nx;
                    p.vy += (-1.25f * vn) * ny;
                    if (b.body_type == 1) {
                        rigid_world.ApplyBodyForceAt(bi, -imp * nx / dt, -imp * ny / dt, p.x, p.y, dt);
                    }
                    // Thermal coupling between fluid particle & rigid body
                    const float t_mid = 0.5f * (p.temperature_k + b.temperature_k);
                    b.temperature_k = ClampFinite(b.temperature_k + (t_mid - b.temperature_k) * 0.05f, kMinSafeTempK, kMaxSafeTempK, kAmbientTempK);
                    p.temperature_k = ClampFinite(p.temperature_k + (t_mid - p.temperature_k) * 0.05f, kMinSafeTempK, kMaxSafeTempK, kAmbientTempK);
                }
            }
        }

        speed_energy_accum += std::hypot(p.vx, p.vy);
    }

    if (!particles_.empty()) {
        const float avg_speed = speed_energy_accum / static_cast<float>(particles_.size());
        cavitation_level_ = std::clamp((avg_speed - 1.5f) / 14.0f, 0.0f, 1.0f);
    } else {
        cavitation_level_ = 0.0f;
    }
}

uint32_t FluidThermalWorld::SteamParticleCount() const {
    uint32_t c = 0;
    for (const auto& p : particles_) {
        if (p.kind == 5) {
            ++c;
        }
    }
    return c;
}

double FluidThermalWorld::ComputeThermalEnergyJ() const {
    double total = 0.0;
    for (float t : temp_grid_) {
        total += std::max(0.0, static_cast<double>(t) - 273.15) * 12.0;
    }
    return std::isfinite(total) ? total : 0.0;
}

double FluidThermalWorld::MaxTemperatureK() const {
    double max_t = kAmbientTempK;
    for (float t : temp_grid_) {
        if (std::isfinite(t) && static_cast<double>(t) > max_t) {
            max_t = static_cast<double>(t);
        }
    }
    for (const auto& p : particles_) {
        if (std::isfinite(p.temperature_k) && static_cast<double>(p.temperature_k) > max_t) {
            max_t = static_cast<double>(p.temperature_k);
        }
    }
    return max_t;
}

uint64_t FluidThermalWorld::EstimatedMemoryBytes() const {
    const uint64_t particles_bytes = particles_.capacity() * sizeof(FluidParticle);
    const uint64_t grid_bytes = (grid_mass_.capacity() + grid_vx_.capacity() + grid_vy_.capacity() +
                                 temp_grid_.capacity() + temp_scratch_.capacity() + optical_heat_grid_.capacity()) *
                                sizeof(float);
    return particles_bytes + grid_bytes;
}

}  // namespace simbench
