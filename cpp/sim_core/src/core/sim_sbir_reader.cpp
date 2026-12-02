#include "core/sim_sbir_reader.hpp"

#include <cmath>
#include <cstring>
#include <unordered_set>

namespace simbench {

namespace {

constexpr uint32_t kMaxBodiesFull = 2048;
constexpr uint32_t kMaxJointsFull = 4096;
constexpr uint32_t kMaxEmittersFull = 256;
constexpr uint32_t kMaxLightsFull = 128;
constexpr uint64_t kMaxParticlesFull = 65536;
constexpr uint8_t kKnownHeaderFlagsMask =
    kFlagOptoThermal | kFlagModalAudio | kFlagLockAuthoredPhysics | kFlagSignedVerified;

uint16_t ReadU16Le(const uint8_t* p) {
    return static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8);
}

uint32_t ReadU32Le(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

uint64_t ReadU64Le(const uint8_t* p) {
    return static_cast<uint64_t>(ReadU32Le(p)) |
           (static_cast<uint64_t>(ReadU32Le(p + 4)) << 32);
}

float ReadF32Le(const uint8_t* p) {
    const uint32_t bits = ReadU32Le(p);
    float val = 0.0f;
    std::memcpy(&val, &bits, sizeof(float));
    return val;
}

bool Fail(std::string* out_error, const char* msg) {
    if (out_error != nullptr) {
        *out_error = msg;
    }
    return false;
}

}  // namespace

uint32_t ComputeCrc32Ieee(const uint8_t* data, size_t len) {
    if (data == nullptr || len == 0) {
        return 0u;
    }
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; ++i) {
        crc ^= static_cast<uint32_t>(data[i]);
        for (int b = 0; b < 8; ++b) {
            const uint32_t mask = -(crc & 1u);
            crc = (crc >> 1) ^ (0xEDB88320u & mask);
        }
    }
    return ~crc;
}

bool ParseSbir1Buffer(
    const uint8_t* data,
    size_t len,
    SceneBlueprint* out_blueprint,
    std::string* out_error
) {
    if (data == nullptr || out_blueprint == nullptr) {
        return Fail(out_error, "null pointer");
    }
    if (len < 52 || len > 4u * 1024u * 1024u) {
        return Fail(out_error, "SBIR1 size out of bounds");
    }
    if (std::memcmp(data, "SBIR1", 5) != 0 || data[5] != 1u) {
        return Fail(out_error, "invalid SBIR1 magic or version");
    }

    const size_t payload_len = len - 4;
    const uint32_t expected_crc = ReadU32Le(data + payload_len);
    const uint32_t actual_crc = ComputeCrc32Ieee(data, payload_len);
    if (expected_crc != actual_crc) {
        return Fail(out_error, "SBIR1 CRC32 mismatch");
    }

    const uint8_t tier_raw = data[6];
    if (tier_raw > 3u) {
        return Fail(out_error, "invalid authored_tier");
    }
    const uint8_t flags = data[7];
    if ((flags & ~kKnownHeaderFlagsMask) != 0u) {
        return Fail(out_error, "unknown SBIR1 header flags");
    }
    const bool signed_verified = (flags & kFlagSignedVerified) != 0u;
    const uint32_t quota_div = signed_verified ? 1u : 2u;

    SceneBlueprint bp;
    bp.preset_id = "quarantined_sbir1";
    bp.authored_tier = static_cast<SimQualityTier>(tier_raw);
    bp.opto_thermal_enabled = (flags & kFlagOptoThermal) != 0u;
    bp.modal_audio_enabled = (flags & kFlagModalAudio) != 0u;
    bp.lock_authored_physics = (flags & kFlagLockAuthoredPhysics) != 0u;
    bp.signed_verified = signed_verified;
    bp.seed = ReadU64Le(data + 8);
    bp.gravity_x = ReadF32Le(data + 16);
    bp.gravity_y = ReadF32Le(data + 20);
    bp.world_width = ReadF32Le(data + 24);
    bp.world_height = ReadF32Le(data + 28);

    if (!IsFiniteInRange(bp.gravity_x, -100.0f, 100.0f) ||
        !IsFiniteInRange(bp.gravity_y, -100.0f, 100.0f) ||
        !IsFiniteInRange(bp.world_width, 4.0f, 500.0f) ||
        !IsFiniteInRange(bp.world_height, 4.0f, 500.0f)) {
        return Fail(out_error, "world parameters out of finite bounds");
    }

    const uint32_t body_count = ReadU32Le(data + 32);
    const uint32_t joint_count = ReadU32Le(data + 36);
    const uint32_t emitter_count = ReadU32Le(data + 40);
    const uint32_t light_count = ReadU32Le(data + 44);

    if (body_count > kMaxBodiesFull / quota_div ||
        joint_count > kMaxJointsFull / quota_div ||
        emitter_count > kMaxEmittersFull / quota_div ||
        light_count > kMaxLightsFull / quota_div) {
        return Fail(out_error, "SBIR1 entity quota exceeded");
    }

    const uint64_t expected_len = 48ULL +
                                  static_cast<uint64_t>(body_count) * 64ULL +
                                  static_cast<uint64_t>(joint_count) * 56ULL +
                                  static_cast<uint64_t>(emitter_count) * 48ULL +
                                  static_cast<uint64_t>(light_count) * 48ULL;
    if (expected_len != static_cast<uint64_t>(payload_len)) {
        return Fail(out_error, "SBIR1 payload length mismatch");
    }

    size_t cur = 48;
    std::unordered_set<uint32_t> body_ids;
    body_ids.reserve(body_count);
    bp.bodies.reserve(body_count);
    for (uint32_t i = 0; i < body_count; ++i) {
        RigidBodyRecord b;
        b.id = ReadU32Le(data + cur);
        b.body_type = data[cur + 4];
        b.shape_kind = data[cur + 5];
        b.material_id = data[cur + 6];
        b.flags = data[cur + 7];
        cur += 8;
        b.x = ReadF32Le(data + cur); cur += 4;
        b.y = ReadF32Le(data + cur); cur += 4;
        b.angle = ReadF32Le(data + cur); cur += 4;
        b.vx = ReadF32Le(data + cur); cur += 4;
        b.vy = ReadF32Le(data + cur); cur += 4;
        b.omega = ReadF32Le(data + cur); cur += 4;
        b.half_w = ReadF32Le(data + cur); cur += 4;
        b.half_h = ReadF32Le(data + cur); cur += 4;
        b.density = ReadF32Le(data + cur); cur += 4;
        b.friction = ReadF32Le(data + cur); cur += 4;
        b.restitution = ReadF32Le(data + cur); cur += 4;
        b.refractive_index = ReadF32Le(data + cur); cur += 4;
        b.temperature_k = ReadF32Le(data + cur); cur += 4;
        b.break_impulse = ReadF32Le(data + cur); cur += 4;

        if (b.body_type > 2u || b.shape_kind > 4u || b.material_id > 7u || b.flags != 0u ||
            (b.body_type == 1u && b.density <= 0.0f) ||
            !IsFiniteInRange(b.x, -1000.0f, 1000.0f) ||
            !IsFiniteInRange(b.y, -1000.0f, 1000.0f) ||
            !IsFiniteInRange(b.angle, -1000.0f, 1000.0f) ||
            !IsFiniteInRange(b.vx, -500.0f, 500.0f) ||
            !IsFiniteInRange(b.vy, -500.0f, 500.0f) ||
            !IsFiniteInRange(b.omega, -200.0f, 200.0f) ||
            !IsFiniteInRange(b.half_w, 0.02f, 200.0f) ||
            !IsFiniteInRange(b.half_h, 0.02f, 200.0f) ||
            !IsFiniteInRange(b.density, 0.0f, 25000.0f) ||
            !IsFiniteInRange(b.friction, 0.0f, 5.0f) ||
            !IsFiniteInRange(b.restitution, 0.0f, 1.2f) ||
            !IsFiniteInRange(b.refractive_index, 1.0f, 3.0f) ||
            !IsFiniteInRange(b.temperature_k, 10.0f, 6000.0f) ||
            !IsFiniteInRange(b.break_impulse, 0.0f, 1000000.0f)) {
            return Fail(out_error, "rigid body record out of bounds");
        }
        if (!body_ids.insert(b.id).second) {
            return Fail(out_error, "duplicate rigid body id");
        }
        bp.bodies.push_back(b);
    }

    std::unordered_set<uint32_t> joint_ids;
    joint_ids.reserve(joint_count);
    bp.joints.reserve(joint_count);
    for (uint32_t i = 0; i < joint_count; ++i) {
        JointRecord j;
        j.id = ReadU32Le(data + cur);
        j.joint_kind = data[cur + 4];
        j.breakable = data[cur + 5];
        j.motor_enabled = data[cur + 6];
        j.reserved = data[cur + 7];
        cur += 8;
        j.body_a = ReadU32Le(data + cur); cur += 4;
        j.body_b = ReadU32Le(data + cur); cur += 4;
        j.anchor_x = ReadF32Le(data + cur); cur += 4;
        j.anchor_y = ReadF32Le(data + cur); cur += 4;
        j.axis_x = ReadF32Le(data + cur); cur += 4;
        j.axis_y = ReadF32Le(data + cur); cur += 4;
        j.stiffness = ReadF32Le(data + cur); cur += 4;
        j.damping = ReadF32Le(data + cur); cur += 4;
        j.motor_speed = ReadF32Le(data + cur); cur += 4;
        j.max_motor_torque = ReadF32Le(data + cur); cur += 4;
        j.break_force = ReadF32Le(data + cur); cur += 4;
        j.break_torque = ReadF32Le(data + cur); cur += 4;

        if (j.joint_kind > 3u || j.breakable > 1u || j.motor_enabled > 1u || j.reserved != 0u ||
            j.body_a == j.body_b ||
            body_ids.find(j.body_a) == body_ids.end() ||
            body_ids.find(j.body_b) == body_ids.end() ||
            !IsFiniteInRange(j.anchor_x, -1000.0f, 1000.0f) ||
            !IsFiniteInRange(j.anchor_y, -1000.0f, 1000.0f) ||
            !IsFiniteInRange(j.axis_x, -10.0f, 10.0f) ||
            !IsFiniteInRange(j.axis_y, -10.0f, 10.0f) ||
            (j.joint_kind == 2u && std::hypot(j.axis_x, j.axis_y) < 1e-4f) ||
            !IsFiniteInRange(j.stiffness, 0.0f, 1000000.0f) ||
            !IsFiniteInRange(j.damping, 0.0f, 100000.0f) ||
            !IsFiniteInRange(j.motor_speed, -500.0f, 500.0f) ||
            !IsFiniteInRange(j.max_motor_torque, 0.0f, 1000000.0f) ||
            !IsFiniteInRange(j.break_force, 0.0f, 1000000.0f) ||
            !IsFiniteInRange(j.break_torque, 0.0f, 1000000.0f)) {
            return Fail(out_error, "joint record out of bounds");
        }
        if (!joint_ids.insert(j.id).second) {
            return Fail(out_error, "duplicate joint id");
        }
        bp.joints.push_back(j);
    }

    uint64_t initial_particles = 0;
    std::unordered_set<uint32_t> emitter_ids;
    emitter_ids.reserve(emitter_count);
    bp.emitters.reserve(emitter_count);
    for (uint32_t i = 0; i < emitter_count; ++i) {
        FluidEmitterRecord e;
        e.id = ReadU32Le(data + cur);
        e.fluid_kind = data[cur + 4];
        e.enabled = data[cur + 5];
        e.reserved = ReadU16Le(data + cur + 6);
        cur += 8;
        e.x = ReadF32Le(data + cur); cur += 4;
        e.y = ReadF32Le(data + cur); cur += 4;
        e.dir_x = ReadF32Le(data + cur); cur += 4;
        e.dir_y = ReadF32Le(data + cur); cur += 4;
        e.speed = ReadF32Le(data + cur); cur += 4;
        e.spread_rad = ReadF32Le(data + cur); cur += 4;
        e.rate_per_sec = ReadF32Le(data + cur); cur += 4;
        e.initial_count = ReadU32Le(data + cur); cur += 4;
        e.temperature_k = ReadF32Le(data + cur); cur += 4;
        e.viscosity = ReadF32Le(data + cur); cur += 4;

        initial_particles += static_cast<uint64_t>(e.initial_count);
        if (e.fluid_kind > 6u || e.enabled > 1u || e.reserved != 0u ||
            initial_particles > kMaxParticlesFull / quota_div ||
            !IsFiniteInRange(e.x, -1000.0f, 1000.0f) ||
            !IsFiniteInRange(e.y, -1000.0f, 1000.0f) ||
            !IsFiniteInRange(e.dir_x, -10.0f, 10.0f) ||
            !IsFiniteInRange(e.dir_y, -10.0f, 10.0f) ||
            !IsFiniteInRange(e.speed, 0.0f, 500.0f) ||
            (e.speed > 0.0f && std::hypot(e.dir_x, e.dir_y) < 1e-4f) ||
            !IsFiniteInRange(e.spread_rad, 0.0f, 6.29f) ||
            !IsFiniteInRange(e.rate_per_sec, 0.0f, 20000.0f) ||
            !IsFiniteInRange(e.temperature_k, 10.0f, 6000.0f) ||
            !IsFiniteInRange(e.viscosity, 0.0f, 100.0f)) {
            return Fail(out_error, "emitter record out of bounds");
        }
        if (!emitter_ids.insert(e.id).second) {
            return Fail(out_error, "duplicate emitter id");
        }
        bp.emitters.push_back(e);
    }

    std::unordered_set<uint32_t> light_ids;
    light_ids.reserve(light_count);
    bp.lights.reserve(light_count);
    for (uint32_t i = 0; i < light_count; ++i) {
        OpticalLightRecord l;
        l.id = ReadU32Le(data + cur);
        l.light_kind = data[cur + 4];
        l.spectral_dispersion = data[cur + 5];
        l.opto_thermal_enabled = data[cur + 6];
        l.reserved = data[cur + 7];
        cur += 8;
        l.x = ReadF32Le(data + cur); cur += 4;
        l.y = ReadF32Le(data + cur); cur += 4;
        l.dir_x = ReadF32Le(data + cur); cur += 4;
        l.dir_y = ReadF32Le(data + cur); cur += 4;
        l.color_r = ReadF32Le(data + cur); cur += 4;
        l.color_g = ReadF32Le(data + cur); cur += 4;
        l.color_b = ReadF32Le(data + cur); cur += 4;
        l.intensity = ReadF32Le(data + cur); cur += 4;
        l.thermal_power_w = ReadF32Le(data + cur); cur += 4;
        l.beam_radius = ReadF32Le(data + cur); cur += 4;

        if (l.light_kind > 2u || l.spectral_dispersion > 1u ||
            l.opto_thermal_enabled > 1u || l.reserved != 0u ||
            !IsFiniteInRange(l.x, -1000.0f, 1000.0f) ||
            !IsFiniteInRange(l.y, -1000.0f, 1000.0f) ||
            !IsFiniteInRange(l.dir_x, -10.0f, 10.0f) ||
            !IsFiniteInRange(l.dir_y, -10.0f, 10.0f) ||
            ((l.light_kind == 1u || l.light_kind == 2u) && std::hypot(l.dir_x, l.dir_y) < 1e-4f) ||
            !IsFiniteInRange(l.color_r, 0.0f, 10.0f) ||
            !IsFiniteInRange(l.color_g, 0.0f, 10.0f) ||
            !IsFiniteInRange(l.color_b, 0.0f, 10.0f) ||
            !IsFiniteInRange(l.intensity, 0.0f, 100.0f) ||
            !IsFiniteInRange(l.thermal_power_w, 0.0f, 5000.0f) ||
            !IsFiniteInRange(l.beam_radius, 0.01f, 50.0f)) {
            return Fail(out_error, "light record out of bounds");
        }
        if (!light_ids.insert(l.id).second) {
            return Fail(out_error, "duplicate light id");
        }
        bp.lights.push_back(l);
    }

    *out_blueprint = std::move(bp);
    return true;
}

}  // namespace simbench
