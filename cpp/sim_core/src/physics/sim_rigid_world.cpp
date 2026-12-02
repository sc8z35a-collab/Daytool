#include "physics/sim_rigid_world.hpp"

#include <algorithm>
#include <cmath>
#include <unordered_map>

namespace simbench {

namespace {

constexpr float kPi = 3.14159265358979323846f;
constexpr float kMaxLinearSpeed = 80.0f;
constexpr float kMaxAngularSpeed = 40.0f;
constexpr float kAirDragCoeff = 0.015f;

float BodyBoundingRadius(const RigidBodyState& b) {
    if (b.shape_kind == 0) {
        return std::max(b.half_w, 0.05f);
    }
    return std::hypot(b.half_w, b.half_h);
}

void ComputeMassProperties(RigidBodyState& b, float density) {
    if (b.body_type != 1 || density <= 0.0f) {
        b.mass = 0.0f;
        b.inv_mass = 0.0f;
        b.inv_inertia = 0.0f;
        return;
    }
    float area = 4.0f * b.half_w * b.half_h;
    if (b.shape_kind == 0) {
        area = kPi * b.half_w * b.half_w;
    } else if (b.shape_kind == 3) {
        area = 2.0f * b.half_w * b.half_h;
    }
    // Scale 2D area-density into practical kg units (thickness = 0.05 m)
    const float mass = std::clamp(area * density * 0.05f, 0.1f, 50000.0f);
    const float inertia = std::max(
        0.05f,
        (b.shape_kind == 0)
            ? (0.5f * mass * b.half_w * b.half_w)
            : (mass * (b.half_w * b.half_w + b.half_h * b.half_h) / 3.0f)
    );
    b.mass = mass;
    b.inv_mass = 1.0f / mass;
    b.inv_inertia = 1.0f / inertia;
}

}  // namespace

void RigidWorld::LoadFromBlueprint(const SceneBlueprint& bp, uint32_t max_bodies) {
    gravity_x_ = ClampFinite(bp.gravity_x, -100.0f, 100.0f, 0.0f);
    gravity_y_ = ClampFinite(bp.gravity_y, -100.0f, 100.0f, -9.81f);
    world_width_ = ClampFinite(bp.world_width, 4.0f, 500.0f, 32.0f);
    world_height_ = ClampFinite(bp.world_height, 4.0f, 500.0f, 18.0f);
    max_bodies_ = std::max<uint32_t>(32u, max_bodies);

    bodies_.clear();
    joints_.clear();

    std::unordered_map<uint32_t, int32_t> id_to_index;
    const size_t body_limit = std::min<size_t>(bp.bodies.size(), max_bodies_);
    bodies_.reserve(body_limit);
    next_body_id_ = 10000;

    for (size_t i = 0; i < body_limit; ++i) {
        const auto& src = bp.bodies[i];
        RigidBodyState b;
        b.id = src.id;
        b.body_type = src.body_type;
        b.shape_kind = src.shape_kind;
        b.material_id = src.material_id;
        b.flags = src.flags;
        b.x = ClampFinite(src.x, -world_width_, world_width_);
        b.y = ClampFinite(src.y, -world_height_, world_height_);
        b.angle = ClampFinite(src.angle, -1000.0f, 1000.0f);
        b.vx = ClampFinite(src.vx, -kMaxLinearSpeed, kMaxLinearSpeed);
        b.vy = ClampFinite(src.vy, -kMaxLinearSpeed, kMaxLinearSpeed);
        b.omega = ClampFinite(src.omega, -kMaxAngularSpeed, kMaxAngularSpeed);
        b.half_w = ClampFinite(src.half_w, 0.04f, world_width_ * 0.5f, 0.5f);
        b.half_h = ClampFinite(src.half_h, 0.04f, world_height_ * 0.5f, 0.5f);
        b.friction = ClampFinite(src.friction, 0.0f, 2.0f, 0.4f);
        b.restitution = ClampFinite(src.restitution, 0.0f, 1.0f, 0.3f);
        b.refractive_index = ClampFinite(src.refractive_index, 1.0f, 3.0f, 1.0f);
        b.temperature_k = ClampFinite(src.temperature_k, 10.0f, 5000.0f, 293.15f);
        b.break_impulse = ClampFinite(src.break_impulse, 0.0f, 1000000.0f, 0.0f);
        ComputeMassProperties(b, ClampFinite(src.density, 0.0f, 25000.0f, 1000.0f));
        id_to_index[b.id] = static_cast<int32_t>(bodies_.size());
        next_body_id_ = std::max(next_body_id_, b.id + 1u);
        bodies_.push_back(b);
    }

    joints_.reserve(bp.joints.size());
    for (const auto& jspec : bp.joints) {
        auto it_a = id_to_index.find(jspec.body_a);
        auto it_b = id_to_index.find(jspec.body_b);
        if (it_a == id_to_index.end() || it_b == id_to_index.end()) {
            continue;
        }
        JointState js;
        js.spec = jspec;
        js.idx_a = it_a->second;
        js.idx_b = it_b->second;
        const auto& ba = bodies_[static_cast<size_t>(js.idx_a)];
        const auto& bb = bodies_[static_cast<size_t>(js.idx_b)];
        js.local_ax = jspec.anchor_x - ba.x;
        js.local_ay = jspec.anchor_y - ba.y;
        js.local_bx = jspec.anchor_x - bb.x;
        js.local_by = jspec.anchor_y - bb.y;
        js.rest_length = std::max(0.05f, std::hypot(bb.x - ba.x, bb.y - ba.y));
        joints_.push_back(js);
    }
}

void RigidWorld::Step(
    float dt_seconds,
    uint32_t substeps,
    bool full_ccd,
    std::vector<CollisionImpulseEvent>* out_impulses
) {
    if (!std::isfinite(dt_seconds) || dt_seconds <= 0.0f) {
        return;
    }
    const float clamped_dt = std::clamp(dt_seconds, 1.0f / 480.0f, 1.0f / 15.0f);
    const uint32_t steps = std::clamp(substeps, 1u, 16u);
    const float sub_dt = clamped_dt / static_cast<float>(steps);

    for (uint32_t s = 0; s < steps; ++s) {
        // 1. Symplectic velocity integration with aerodynamic drag
        for (auto& b : bodies_) {
            if (b.broken) {
                continue;
            }
            if (b.body_type == 1) {
                const float speed = std::hypot(b.vx, b.vy);
                const float drag = std::min(0.4f, kAirDragCoeff * speed * sub_dt);
                b.vx = b.vx * (1.0f - drag) + gravity_x_ * sub_dt;
                b.vy = b.vy * (1.0f - drag) + gravity_y_ * sub_dt;
                b.omega *= (1.0f - 0.005f * sub_dt);

                // Ice melting ablation (Idea A: melting ice lens loses thickness & weakens!)
                if (b.material_id == 4 && b.temperature_k > 273.15f) {
                    const float melt_rate = std::min(0.15f, (b.temperature_k - 273.15f) * 0.0008f) * sub_dt;
                    b.half_w = std::max(0.08f, b.half_w * (1.0f - melt_rate));
                    b.half_h = std::max(0.08f, b.half_h * (1.0f - melt_rate));
                }
            }
            // Clamp speeds (CCD safety)
            const float max_v = full_ccd ? kMaxLinearSpeed : (kMaxLinearSpeed * 0.75f);
            b.vx = ClampFinite(b.vx, -max_v, max_v);
            b.vy = ClampFinite(b.vy, -max_v, max_v);
            b.omega = ClampFinite(b.omega, -kMaxAngularSpeed, kMaxAngularSpeed);
        }

        // 2. Solve joints & motors
        SolveJoints(sub_dt);

        // 3. Integrate positions
        for (auto& b : bodies_) {
            if (b.broken || b.body_type == 0) {
                continue;
            }
            b.x = ClampFinite(b.x + b.vx * sub_dt, -world_width_, world_width_);
            b.y = ClampFinite(b.y + b.vy * sub_dt, -world_height_, world_height_);
            b.angle = std::fmod(b.angle + b.omega * sub_dt, 2.0f * kPi);
        }

        // 4. Solve body-body & world-boundary collisions
        SolveCollisions(sub_dt, out_impulses);
        SolveWorldBounds(out_impulses);
    }
}

void RigidWorld::SolveJoints(float sub_dt) {
    for (auto& j : joints_) {
        if (j.broken) {
            continue;
        }
        auto& ba = bodies_[static_cast<size_t>(j.idx_a)];
        auto& bb = bodies_[static_cast<size_t>(j.idx_b)];
        if (ba.broken || bb.broken) {
            j.broken = true;
            continue;
        }
        const float inv_mass_sum = ba.inv_mass + bb.inv_mass;
        if (inv_mass_sum <= 0.0f) {
            continue;
        }

        float constraint_force = 0.0f;

        if (j.spec.joint_kind == 0) {
            // Revolute / hinge joint with optional motor
            const float ax = ba.x + j.local_ax;
            const float ay = ba.y + j.local_ay;
            const float bx = bb.x + j.local_bx;
            const float by = bb.y + j.local_by;
            const float dx = bx - ax;
            const float dy = by - ay;
            const float k = std::clamp(j.spec.stiffness, 20.0f, 5000.0f);
            const float c = std::clamp(j.spec.damping, 0.5f, 200.0f);
            const float rvx = bb.vx - ba.vx;
            const float rvy = bb.vy - ba.vy;
            const float fx = -k * dx - c * rvx;
            const float fy = -k * dy - c * rvy;
            constraint_force = std::hypot(fx, fy);

            const float jx = fx * sub_dt;
            const float jy = fy * sub_dt;
            ba.vx -= jx * ba.inv_mass;
            ba.vy -= jy * ba.inv_mass;
            bb.vx += jx * bb.inv_mass;
            bb.vy += jy * bb.inv_mass;

            // Positional Baumgarte correction
            const float corr = 0.35f / inv_mass_sum;
            ba.x += dx * corr * ba.inv_mass;
            ba.y += dy * corr * ba.inv_mass;
            bb.x -= dx * corr * bb.inv_mass;
            bb.y -= dy * corr * bb.inv_mass;

            if (j.spec.motor_enabled != 0u) {
                const float err_w = j.spec.motor_speed - (bb.omega - ba.omega);
                const float torque = std::clamp(err_w * 40.0f, -j.spec.max_motor_torque, j.spec.max_motor_torque);
                ba.omega -= torque * ba.inv_inertia * sub_dt;
                bb.omega += torque * bb.inv_inertia * sub_dt;
            }
        } else if (j.spec.joint_kind == 1) {
            // Distance / Spring joint
            const float dx = bb.x - ba.x;
            const float dy = bb.y - ba.y;
            const float dist = std::max(0.001f, std::hypot(dx, dy));
            const float nx = dx / dist;
            const float ny = dy / dist;
            const float stretch = dist - j.rest_length;
            const float rel_v = (bb.vx - ba.vx) * nx + (bb.vy - ba.vy) * ny;
            const float f = -(j.spec.stiffness * stretch + j.spec.damping * rel_v);
            constraint_force = std::fabs(f);

            const float imp = f * sub_dt;
            ba.vx -= imp * nx * ba.inv_mass;
            ba.vy -= imp * ny * ba.inv_mass;
            bb.vx += imp * nx * bb.inv_mass;
            bb.vy += imp * ny * bb.inv_mass;
        } else if (j.spec.joint_kind == 2) {
            // Prismatic / Piston joint along (axis_x, axis_y)
            const float ax_len = std::max(0.001f, std::hypot(j.spec.axis_x, j.spec.axis_y));
            const float tx = j.spec.axis_x / ax_len;
            const float ty = j.spec.axis_y / ax_len;
            const float px = -ty;
            const float py = tx;
            const float dx = bb.x - ba.x;
            const float dy = bb.y - ba.y;
            const float perp = dx * px + dy * py;
            const float perp_v = (bb.vx - ba.vx) * px + (bb.vy - ba.vy) * py;
            const float f_perp = -(400.0f * perp + 20.0f * perp_v);
            constraint_force = std::fabs(f_perp);

            const float imp = f_perp * sub_dt;
            ba.vx -= imp * px * ba.inv_mass;
            ba.vy -= imp * py * ba.inv_mass;
            bb.vx += imp * px * bb.inv_mass;
            bb.vy += imp * py * bb.inv_mass;

            if (j.spec.motor_enabled != 0u) {
                const float cur_v = (bb.vx - ba.vx) * tx + (bb.vy - ba.vy) * ty;
                const float motor_f = std::clamp((j.spec.motor_speed - cur_v) * 60.0f, -j.spec.max_motor_torque, j.spec.max_motor_torque);
                bb.vx += motor_f * tx * bb.inv_mass * sub_dt;
                bb.vy += motor_f * ty * bb.inv_mass * sub_dt;
            }
        } else {
            // Weld joint
            const float dx = (bb.x - ba.x) - (j.local_ax - j.local_bx);
            const float dy = (bb.y - ba.y) - (j.local_ay - j.local_by);
            const float fx = -(600.0f * dx + 25.0f * (bb.vx - ba.vx));
            const float fy = -(600.0f * dy + 25.0f * (bb.vy - ba.vy));
            constraint_force = std::hypot(fx, fy);
            ba.vx -= fx * sub_dt * ba.inv_mass;
            ba.vy -= fy * sub_dt * ba.inv_mass;
            bb.vx += fx * sub_dt * bb.inv_mass;
            bb.vy += fy * sub_dt * bb.inv_mass;
        }

        if (j.spec.breakable != 0u && j.spec.break_force > 0.0f && constraint_force > j.spec.break_force) {
            j.broken = true;
        }
    }
}

void RigidWorld::SolveCollisions(float /*sub_dt*/, std::vector<CollisionImpulseEvent>* out_impulses) {
    const size_t count = bodies_.size();
    std::vector<std::pair<size_t, float>> pending_shatters;

    for (size_t i = 0; i < count; ++i) {
        auto& a = bodies_[i];
        if (a.broken) {
            continue;
        }
        for (size_t j = i + 1; j < count; ++j) {
            auto& b = bodies_[j];
            if (b.broken || (a.inv_mass == 0.0f && b.inv_mass == 0.0f)) {
                continue;
            }

            // Fast broadphase bounding circle
            const float ra = BodyBoundingRadius(a);
            const float rb = BodyBoundingRadius(b);
            const float dx = b.x - a.x;
            const float dy = b.y - a.y;
            const float dist_sq = dx * dx + dy * dy;
            const float max_r = ra + rb;
            if (dist_sq >= max_r * max_r) {
                continue;
            }

            float nx = 0.0f;
            float ny = 1.0f;
            float penetration = 0.0f;

            if (a.shape_kind == 0 && b.shape_kind == 0) {
                // Circle - Circle
                const float dist = std::sqrt(std::max(dist_sq, 1e-8f));
                nx = dx / dist;
                ny = dy / dist;
                penetration = (a.half_w + b.half_w) - dist;
            } else {
                // Oriented-aware AABB overlap narrowphase
                const float ca = std::fabs(std::cos(a.angle));
                const float sa = std::fabs(std::sin(a.angle));
                const float cb = std::fabs(std::cos(b.angle));
                const float sb = std::fabs(std::sin(b.angle));
                const float ex_a = (a.shape_kind == 0) ? a.half_w : (a.half_w * ca + a.half_h * sa);
                const float ey_a = (a.shape_kind == 0) ? a.half_w : (a.half_w * sa + a.half_h * ca);
                const float ex_b = (b.shape_kind == 0) ? b.half_w : (b.half_w * cb + b.half_h * sb);
                const float ey_b = (b.shape_kind == 0) ? b.half_w : (b.half_w * sb + b.half_h * cb);

                const float ox = (ex_a + ex_b) - std::fabs(dx);
                const float oy = (ey_a + ey_b) - std::fabs(dy);
                if (ox <= 0.0f || oy <= 0.0f) {
                    continue;
                }
                if (ox < oy) {
                    penetration = ox;
                    nx = dx >= 0.0f ? 1.0f : -1.0f;
                    ny = 0.0f;
                } else {
                    penetration = oy;
                    nx = 0.0f;
                    ny = dy >= 0.0f ? 1.0f : -1.0f;
                }
            }

            if (penetration <= 0.0f) {
                continue;
            }

            const float inv_mass_sum = a.inv_mass + b.inv_mass;
            if (inv_mass_sum <= 0.0f) {
                continue;
            }

            // Positional correction
            const float slop = 0.004f;
            const float percent = 0.72f;
            const float corr = std::max(penetration - slop, 0.0f) / inv_mass_sum * percent;
            a.x -= corr * a.inv_mass * nx;
            a.y -= corr * a.inv_mass * ny;
            b.x += corr * b.inv_mass * nx;
            b.y += corr * b.inv_mass * ny;

            // Relative velocity along normal
            const float rvx = b.vx - a.vx;
            const float rvy = b.vy - a.vy;
            const float vel_along_normal = rvx * nx + rvy * ny;
            if (vel_along_normal > 0.0f) {
                continue;
            }

            const float e = std::min(a.restitution, b.restitution);
            const float j_imp = -(1.0f + e) * vel_along_normal / inv_mass_sum;
            const float ix = j_imp * nx;
            const float iy = j_imp * ny;
            a.vx -= ix * a.inv_mass;
            a.vy -= iy * a.inv_mass;
            b.vx += ix * b.inv_mass;
            b.vy += iy * b.inv_mass;

            // Tangential Coulomb friction + angular spin kick
            const float tx = -ny;
            const float ty = nx;
            const float vt = rvx * tx + rvy * ty;
            const float mu = std::sqrt(a.friction * b.friction);
            const float jt = std::clamp(-vt / inv_mass_sum, -j_imp * mu, j_imp * mu);
            a.vx -= jt * tx * a.inv_mass;
            a.vy -= jt * ty * a.inv_mass;
            b.vx += jt * tx * b.inv_mass;
            b.vy += jt * ty * b.inv_mass;
            a.omega -= jt * a.half_h * a.inv_inertia * 0.35f;
            b.omega += jt * b.half_h * b.inv_inertia * 0.35f;

            // Contact thermal conduction between touching solids
            const float avg_t = 0.5f * (a.temperature_k + b.temperature_k);
            a.temperature_k += (avg_t - a.temperature_k) * 0.02f;
            b.temperature_k += (avg_t - b.temperature_k) * 0.02f;

            if (out_impulses != nullptr && j_imp > 0.25f) {
                CollisionImpulseEvent ev;
                ev.x = 0.5f * (a.x + b.x);
                ev.y = 0.5f * (a.y + b.y);
                ev.impulse = j_imp;
                ev.mass_kg = std::max(0.2f, std::min(
                    a.mass > 0.0f ? a.mass : b.mass,
                    b.mass > 0.0f ? b.mass : a.mass
                ));
                ev.material_a = a.material_id;
                ev.material_b = b.material_id;
                out_impulses->push_back(ev);
            }

            if (a.break_impulse > 0.0f && j_imp >= a.break_impulse) {
                pending_shatters.emplace_back(i, j_imp);
            }
            if (b.break_impulse > 0.0f && j_imp >= b.break_impulse) {
                pending_shatters.emplace_back(j, j_imp);
            }
        }
    }

    for (const auto& [idx, imp] : pending_shatters) {
        HandleBodyShatter(idx, imp);
    }
}

void RigidWorld::SolveWorldBounds(std::vector<CollisionImpulseEvent>* out_impulses) {
    const float half_w = world_width_ * 0.5f;
    const float half_h = world_height_ * 0.5f;

    for (auto& b : bodies_) {
        if (b.broken || b.body_type != 1) {
            continue;
        }
        const float r = std::max(b.half_w, b.half_h);
        float wall_impulse = 0.0f;

        if (b.x - r < -half_w) {
            b.x = -half_w + r;
            if (b.vx < 0.0f) {
                wall_impulse += std::fabs(b.vx) * b.mass;
                b.vx = -b.vx * b.restitution;
            }
        } else if (b.x + r > half_w) {
            b.x = half_w - r;
            if (b.vx > 0.0f) {
                wall_impulse += std::fabs(b.vx) * b.mass;
                b.vx = -b.vx * b.restitution;
            }
        }

        if (b.y - r < -half_h) {
            b.y = -half_h + r;
            if (b.vy < 0.0f) {
                wall_impulse += std::fabs(b.vy) * b.mass;
                b.vy = -b.vy * b.restitution;
                b.vx *= (1.0f - std::min(0.3f, b.friction * 0.15f));
            }
        } else if (b.y + r > half_h) {
            b.y = half_h - r;
            if (b.vy > 0.0f) {
                wall_impulse += std::fabs(b.vy) * b.mass;
                b.vy = -b.vy * b.restitution;
            }
        }

        if (out_impulses != nullptr && wall_impulse > 0.4f) {
            CollisionImpulseEvent ev;
            ev.x = b.x;
            ev.y = b.y;
            ev.impulse = wall_impulse;
            ev.mass_kg = std::max(0.2f, b.mass);
            ev.material_a = b.material_id;
            ev.material_b = 6;  // stone wall
            out_impulses->push_back(ev);
        }
    }
}

void RigidWorld::HandleBodyShatter(size_t idx, float impact_impulse) {
    if (idx >= bodies_.size()) {
        return;
    }
    auto& b = bodies_[idx];
    if (b.broken || b.break_impulse <= 0.0f || impact_impulse < b.break_impulse) {
        return;
    }
    if (b.half_w < 0.18f || bodies_.size() + 3 >= max_bodies_) {
        return;
    }
    b.broken = true;

    // Spawn 3 smaller shards inheriting velocity
    const RigidBodyState parent = b;
    for (int k = 0; k < 3; ++k) {
        RigidBodyState shard = parent;
        shard.id = next_body_id_++;
        shard.body_type = 1;
        shard.broken = false;
        shard.half_w = std::max(0.08f, parent.half_w * 0.48f);
        shard.half_h = std::max(0.08f, parent.half_h * 0.48f);
        const float ang = static_cast<float>(k) * (2.0f * kPi / 3.0f);
        shard.x = parent.x + std::cos(ang) * shard.half_w;
        shard.y = parent.y + std::sin(ang) * shard.half_h;
        shard.vx = ClampFinite(parent.vx + std::cos(ang) * 2.5f, -kMaxLinearSpeed, kMaxLinearSpeed);
        shard.vy = ClampFinite(parent.vy + std::sin(ang) * 2.5f, -kMaxLinearSpeed, kMaxLinearSpeed);
        shard.omega = ClampFinite(parent.omega + (k - 1) * 3.0f, -kMaxAngularSpeed, kMaxAngularSpeed);
        shard.break_impulse = 0.0f;  // prevent unbounded recursive shatter
        ComputeMassProperties(shard, 2200.0f);
        bodies_.push_back(shard);
    }
}

void RigidWorld::ApplyExternalImpulse(
    float world_x,
    float world_y,
    float ix,
    float iy,
    float radius
) {
    const float r2 = std::max(0.25f, radius * radius);
    for (auto& b : bodies_) {
        if (b.broken || b.body_type != 1) {
            continue;
        }
        const float dx = b.x - world_x;
        const float dy = b.y - world_y;
        const float d2 = dx * dx + dy * dy;
        if (d2 <= r2) {
            const float falloff = 1.0f - std::sqrt(d2 / r2);
            b.vx = ClampFinite(b.vx + ix * falloff * b.inv_mass, -kMaxLinearSpeed, kMaxLinearSpeed);
            b.vy = ClampFinite(b.vy + iy * falloff * b.inv_mass, -kMaxLinearSpeed, kMaxLinearSpeed);
        }
    }
}

void RigidWorld::ApplyExplosion(
    float world_x,
    float world_y,
    float radius,
    float impulse_strength
) {
    const float r = std::max(0.5f, radius);
    const size_t count = bodies_.size();
    std::vector<std::pair<size_t, float>> pending_shatters;
    for (size_t i = 0; i < count; ++i) {
        auto& b = bodies_[i];
        if (b.broken || b.body_type != 1) {
            continue;
        }
        const float dx = b.x - world_x;
        const float dy = b.y - world_y;
        const float dist = std::hypot(dx, dy);
        if (dist < r && dist > 1e-4f) {
            const float mag = impulse_strength * (1.0f - dist / r);
            b.vx = ClampFinite(b.vx + (dx / dist) * mag * b.inv_mass, -kMaxLinearSpeed, kMaxLinearSpeed);
            b.vy = ClampFinite(b.vy + (dy / dist) * mag * b.inv_mass, -kMaxLinearSpeed, kMaxLinearSpeed);
            if (b.break_impulse > 0.0f && mag >= b.break_impulse) {
                pending_shatters.emplace_back(i, mag);
            }
        }
    }
    for (const auto& [idx, mag] : pending_shatters) {
        HandleBodyShatter(idx, mag);
    }
}

void RigidWorld::ApplyBodyForceAt(
    size_t body_index,
    float fx,
    float fy,
    float contact_x,
    float contact_y,
    float dt
) {
    if (body_index >= bodies_.size()) {
        return;
    }
    auto& b = bodies_[body_index];
    if (b.broken || b.body_type != 1) {
        return;
    }
    b.vx = ClampFinite(b.vx + fx * dt * b.inv_mass, -kMaxLinearSpeed, kMaxLinearSpeed);
    b.vy = ClampFinite(b.vy + fy * dt * b.inv_mass, -kMaxLinearSpeed, kMaxLinearSpeed);
    const float rx = contact_x - b.x;
    const float ry = contact_y - b.y;
    const float torque = rx * fy - ry * fx;
    b.omega = ClampFinite(b.omega + torque * dt * b.inv_inertia, -kMaxAngularSpeed, kMaxAngularSpeed);
}

uint32_t RigidWorld::ActiveBodyCount() const {
    uint32_t c = 0;
    for (const auto& b : bodies_) {
        if (!b.broken) {
            ++c;
        }
    }
    return c;
}

uint32_t RigidWorld::ActiveJointCount() const {
    uint32_t c = 0;
    for (const auto& j : joints_) {
        if (!j.broken) {
            ++c;
        }
    }
    return c;
}

uint32_t RigidWorld::BrokenJointCount() const {
    uint32_t c = 0;
    for (const auto& j : joints_) {
        if (j.broken) {
            ++c;
        }
    }
    return c;
}

double RigidWorld::ComputeKineticEnergyJ() const {
    double ke = 0.0;
    for (const auto& b : bodies_) {
        if (b.broken || b.body_type != 1 || b.mass <= 0.0f) {
            continue;
        }
        const double v2 = static_cast<double>(b.vx) * b.vx + static_cast<double>(b.vy) * b.vy;
        const double inertia = b.inv_inertia > 0.0f ? (1.0 / static_cast<double>(b.inv_inertia)) : 0.0;
        ke += 0.5 * static_cast<double>(b.mass) * v2 + 0.5 * inertia * static_cast<double>(b.omega) * b.omega;
    }
    return std::isfinite(ke) ? ke : 0.0;
}

double RigidWorld::ComputePotentialEnergyJ() const {
    double pe = 0.0;
    const double base_y = -0.5 * static_cast<double>(world_height_);
    const double g = std::fabs(static_cast<double>(gravity_y_));
    for (const auto& b : bodies_) {
        if (b.broken || b.body_type != 1 || b.mass <= 0.0f) {
            continue;
        }
        const double h = std::max(0.0, static_cast<double>(b.y) - base_y);
        pe += static_cast<double>(b.mass) * g * h;
    }
    return std::isfinite(pe) ? pe : 0.0;
}

}  // namespace simbench
