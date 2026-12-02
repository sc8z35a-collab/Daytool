#pragma once

#include <cstdint>
#include <vector>

#include "core/sim_types.hpp"

namespace simbench {

struct RigidBodyState {
    uint32_t id = 0;
    uint8_t body_type = 1;  // 0=static, 1=dynamic, 2=kinematic
    uint8_t shape_kind = 0;
    uint8_t material_id = 0;
    uint8_t flags = 0;
    float x = 0.0f;
    float y = 0.0f;
    float angle = 0.0f;
    float vx = 0.0f;
    float vy = 0.0f;
    float omega = 0.0f;
    float half_w = 0.5f;
    float half_h = 0.5f;
    float inv_mass = 0.0f;
    float inv_inertia = 0.0f;
    float mass = 0.0f;
    float density = 1000.0f;
    float friction = 0.4f;
    float restitution = 0.35f;
    float refractive_index = 1.0f;
    float temperature_k = 293.15f;
    float break_impulse = 0.0f;
    bool broken = false;
};

struct JointState {
    JointRecord spec;
    int32_t idx_a = -1;
    int32_t idx_b = -1;
    float rest_length = 0.0f;
    float rest_angle = 0.0f;
    float local_ax = 0.0f;
    float local_ay = 0.0f;
    float local_bx = 0.0f;
    float local_by = 0.0f;
    bool broken = false;
};

class RigidWorld {
public:
    void LoadFromBlueprint(const SceneBlueprint& bp, uint32_t max_bodies);

    void Step(
        float dt_seconds,
        uint32_t substeps,
        bool full_ccd,
        std::vector<CollisionImpulseEvent>* out_impulses
    );

    void ApplyExternalImpulse(float world_x, float world_y, float ix, float iy, float radius);
    void ApplyExplosion(float world_x, float world_y, float radius, float impulse_strength);
    void ApplyBodyForceAt(size_t body_index, float fx, float fy, float contact_x, float contact_y, float dt);

    std::vector<RigidBodyState>& Bodies() { return bodies_; }
    const std::vector<RigidBodyState>& Bodies() const { return bodies_; }
    const std::vector<JointState>& Joints() const { return joints_; }

    uint32_t ActiveBodyCount() const;
    uint32_t ActiveJointCount() const;
    uint32_t BrokenJointCount() const;
    double ComputeKineticEnergyJ() const;
    double ComputePotentialEnergyJ() const;

    float WorldWidth() const { return world_width_; }
    float WorldHeight() const { return world_height_; }

private:
    void SolveJoints(float sub_dt);
    void SolveCollisions(float sub_dt, std::vector<CollisionImpulseEvent>* out_impulses);
    void SolveWorldBounds(std::vector<CollisionImpulseEvent>* out_impulses);
    void HandleBodyShatter(size_t idx, float impact_impulse);

    float gravity_x_ = 0.0f;
    float gravity_y_ = -9.81f;
    float world_width_ = 32.0f;
    float world_height_ = 18.0f;
    uint32_t max_bodies_ = 2048;
    uint32_t next_body_id_ = 10000;
    std::vector<RigidBodyState> bodies_;
    std::vector<JointState> joints_;
};

}  // namespace simbench
