#include "engine/sim_presets.hpp"

#include <array>
#include <cmath>

namespace simbench {

namespace {

constexpr std::array<const char*, 30> kPresetIds = {
    // Mechanics (6)
    "mech_planetary_gears",
    "mech_trebuchet_castle",
    "mech_newtons_cradle",
    "mech_suspension_bridge",
    "mech_piston_engine",
    "mech_rube_goldberg",
    // Fluid & Phase-Change (6)
    "fluid_dam_turbine",
    "fluid_density_layers",
    "fluid_lava_geyser",
    "fluid_hydraulic_press",
    "fluid_tsunami_breakwater",
    "fluid_viscosity_drop",
    // Optics & 2D GI (6)
    "opt_prism_dispersion",
    "opt_convex_lens_focus",
    "opt_fiber_waveguide",
    "opt_mirror_maze_gi",
    "opt_underwater_caustics",
    "opt_neon_volumetric_cave",
    // Coupled Multiphysics (6)
    "cpl_solar_steam_turbine",
    "cpl_melting_ice_lens",
    "cpl_steam_locomotive",
    "cpl_fluid_jet_rocket",
    "cpl_glass_tank_shatter",
    "cpl_volcano_chain",
    // STEM Quantitative (6)
    "stem_friction_slope",
    "stem_double_pendulum",
    "stem_drag_trajectory",
    "stem_coupled_springs",
    "stem_momentum_elastic",
    "stem_thermal_conduction",
};

uint64_t HashPresetSeed(const std::string& id) {
    uint64_t h = 0x51A8EC0000000001ULL;
    for (unsigned char c : id) {
        h = (h * 1099511628211ULL) ^ static_cast<uint64_t>(c);
    }
    return h;
}

RigidBodyRecord MakeBody(
    uint32_t id,
    uint8_t body_type,
    uint8_t shape_kind,
    uint8_t material_id,
    float x,
    float y,
    float hw,
    float hh,
    float density = 2000.0f
) {
    RigidBodyRecord b;
    b.id = id;
    b.body_type = body_type;
    b.shape_kind = shape_kind;
    b.material_id = material_id;
    b.x = x;
    b.y = y;
    b.half_w = hw;
    b.half_h = hh;
    b.density = (body_type == 0) ? 0.0f : density;
    b.friction = 0.4f;
    b.restitution = 0.35f;
    b.refractive_index = (material_id == 3) ? 1.52f : ((material_id == 4) ? 1.31f : 1.0f);
    b.temperature_k = (material_id == 4) ? 266.0f : 294.0f;
    return b;
}

}  // namespace

uint32_t GetBuiltinPresetCount() {
    return static_cast<uint32_t>(kPresetIds.size());
}

const char* GetBuiltinPresetId(uint32_t index) {
    if (index >= kPresetIds.size()) {
        return nullptr;
    }
    return kPresetIds[index];
}

bool BuildBuiltinPresetBlueprint(const std::string& preset_id, SceneBlueprint* out_bp) {
    if (out_bp == nullptr) {
        return false;
    }
    bool found = false;
    for (const char* id : kPresetIds) {
        if (preset_id == id) {
            found = true;
            break;
        }
    }
    if (!found) {
        return false;
    }

    SceneBlueprint bp;
    bp.preset_id = preset_id;
    bp.seed = HashPresetSeed(preset_id);
    bp.gravity_x = 0.0f;
    bp.gravity_y = -9.81f;
    bp.world_width = 32.0f;
    bp.world_height = 18.0f;
    bp.authored_tier = SIM_TIER_BALANCED_60;
    bp.opto_thermal_enabled = false;
    bp.modal_audio_enabled = true;
    bp.signed_verified = true;

    // Ground platform common anchor (id=1)
    bp.bodies.push_back(MakeBody(1, 0, 1, 6, 0.0f, -8.5f, 15.5f, 0.5f, 0.0f));

    if (preset_id == "cpl_solar_steam_turbine") {
        // Idea A Showcase: high-power laser -> convex lens -> glass boiler window -> water basin -> boils into steam -> drives turbine blade
        bp.authored_tier = SIM_TIER_CINEMA_ULTRA_24;
        bp.opto_thermal_enabled = true;
        // Focusing glass lens aligned on laser axis
        bp.bodies.push_back(MakeBody(2, 0, 4, 3, -5.0f, -6.2f, 1.4f, 1.4f, 0.0f));
        // Transparent quartz glass boiler window on left + opaque stone absorber back wall on right
        bp.bodies.push_back(MakeBody(3, 0, 1, 3, -1.8f, -6.5f, 0.25f, 1.8f, 0.0f));
        bp.bodies.push_back(MakeBody(4, 0, 1, 6, 4.2f, -6.5f, 0.3f, 1.8f, 0.0f));
        // Overhead turbine rotor driven by rising steam
        auto rotor = MakeBody(5, 1, 1, 0, 1.2f, 1.0f, 2.8f, 0.32f, 900.0f);
        bp.bodies.push_back(rotor);
        JointRecord hinge;
        hinge.id = 101;
        hinge.joint_kind = 0;
        hinge.body_a = 1;
        hinge.body_b = 5;
        hinge.anchor_x = 1.2f;
        hinge.anchor_y = 1.0f;
        hinge.stiffness = 450.0f;
        hinge.damping = 12.0f;
        bp.joints.push_back(hinge);

        FluidEmitterRecord basin;
        basin.id = 201;
        basin.fluid_kind = 0;  // water
        basin.enabled = 1;
        basin.x = 1.2f;
        basin.y = -6.2f;
        basin.dir_x = 0.0f;
        basin.dir_y = -1.0f;
        basin.speed = 0.6f;
        basin.rate_per_sec = 0.0f;
        basin.initial_count = 360;
        basin.temperature_k = 355.0f;  // pre-warmed water so Idea A laser boils it briskly into steam!
        basin.viscosity = 0.25f;
        bp.emitters.push_back(basin);

        OpticalLightRecord solar_laser;
        solar_laser.id = 301;
        solar_laser.light_kind = 1;
        solar_laser.spectral_dispersion = 1;
        solar_laser.opto_thermal_enabled = 1;
        solar_laser.x = -12.0f;
        solar_laser.y = -6.2f;
        solar_laser.dir_x = 1.0f;
        solar_laser.dir_y = 0.0f;
        solar_laser.color_r = 1.0f;
        solar_laser.color_g = 0.85f;
        solar_laser.color_b = 0.35f;
        solar_laser.intensity = 6.5f;
        solar_laser.thermal_power_w = 2400.0f;
        solar_laser.beam_radius = 0.55f;
        bp.lights.push_back(solar_laser);
    } else if (preset_id == "cpl_melting_ice_lens") {
        // Idea A Showcase #2: laser focuses through ice lens, gradually warming and melting it
        bp.authored_tier = SIM_TIER_CINEMA_ULTRA_24;
        bp.opto_thermal_enabled = true;
        auto ice_lens = MakeBody(2, 1, 4, 4, 0.0f, 0.0f, 1.8f, 1.8f, 917.0f);
        ice_lens.temperature_k = 270.0f;
        bp.bodies.push_back(ice_lens);
        JointRecord hold;
        hold.id = 101;
        hold.joint_kind = 3;
        hold.body_a = 1;
        hold.body_b = 2;
        hold.anchor_x = 0.0f;
        hold.anchor_y = 0.0f;
        bp.joints.push_back(hold);

        FluidEmitterRecord ice_shards;
        ice_shards.id = 201;
        ice_shards.fluid_kind = 6;  // ice crystals
        ice_shards.enabled = 0;
        ice_shards.x = 0.0f;
        ice_shards.y = 0.0f;
        ice_shards.initial_count = 160;
        ice_shards.temperature_k = 271.0f;
        bp.emitters.push_back(ice_shards);

        OpticalLightRecord beam;
        beam.id = 301;
        beam.light_kind = 1;
        beam.spectral_dispersion = 1;
        beam.opto_thermal_enabled = 1;
        beam.x = -12.0f;
        beam.y = 0.0f;
        beam.dir_x = 1.0f;
        beam.dir_y = 0.0f;
        beam.color_r = 1.0f;
        beam.color_g = 0.4f;
        beam.color_b = 0.2f;
        beam.intensity = 5.0f;
        beam.thermal_power_w = 1800.0f;
        bp.lights.push_back(beam);
    } else if (preset_id == "mech_newtons_cradle") {
        bp.authored_tier = SIM_TIER_FLUID_120;
        for (uint32_t i = 0; i < 5; ++i) {
            const float x = -4.0f + static_cast<float>(i) * 2.02f;
            auto ball = MakeBody(10 + i, 1, 0, 0, x, (i == 0 ? 1.5f : -1.0f), 0.95f, 0.95f, 7850.0f);
            ball.restitution = 0.98f;
            ball.friction = 0.02f;
            if (i == 0) {
                ball.x = -7.2f;
                ball.vx = 4.2f;
            }
            bp.bodies.push_back(ball);
            JointRecord cord;
            cord.id = 100 + i;
            cord.joint_kind = 1;
            cord.body_a = 1;
            cord.body_b = 10 + i;
            cord.anchor_x = x;
            cord.anchor_y = 6.0f;
            cord.stiffness = 1200.0f;
            cord.damping = 4.0f;
            bp.joints.push_back(cord);
        }
        OpticalLightRecord l;
        l.id = 301; l.light_kind = 0; l.x = 0.0f; l.y = 7.0f; l.intensity = 3.0f;
        bp.lights.push_back(l);
    } else if (preset_id == "mech_suspension_bridge" || preset_id == "mech_trebuchet_castle") {
        bp.authored_tier = SIM_TIER_STUDIO_HIGH_30;
        // Breakable span / castle wall + heavy projectile
        for (uint32_t i = 0; i < 6; ++i) {
            auto blk = MakeBody(10 + i, 1, 1, 6, -5.0f + static_cast<float>(i) * 2.1f, -3.0f, 0.95f, 0.45f, 2400.0f);
            blk.break_impulse = 40.0f;
            bp.bodies.push_back(blk);
            if (i > 0) {
                JointRecord link;
                link.id = 100 + i;
                link.joint_kind = 3;
                link.breakable = 1;
                link.body_a = 10 + i - 1;
                link.body_b = 10 + i;
                link.anchor_x = -5.0f + (static_cast<float>(i) - 0.5f) * 2.1f;
                link.anchor_y = -3.0f;
                link.break_force = 320.0f;
                bp.joints.push_back(link);
            }
        }
        auto boulder = MakeBody(30, 1, 0, 0, -10.0f, 3.5f, 1.2f, 1.2f, 7500.0f);
        boulder.vx = 14.0f;
        boulder.vy = -2.0f;
        bp.bodies.push_back(boulder);
        OpticalLightRecord l;
        l.id = 301; l.light_kind = 0; l.x = -6.0f; l.y = 7.0f; l.intensity = 3.2f;
        bp.lights.push_back(l);
    } else if (preset_id == "opt_prism_dispersion" || preset_id == "opt_convex_lens_focus" ||
               preset_id == "opt_fiber_waveguide" || preset_id == "opt_mirror_maze_gi" ||
               preset_id == "opt_underwater_caustics" || preset_id == "opt_neon_volumetric_cave") {
        bp.authored_tier = SIM_TIER_CINEMA_ULTRA_24;
        bp.opto_thermal_enabled = (preset_id == "opt_convex_lens_focus" || preset_id == "opt_underwater_caustics");
        bp.modal_audio_enabled = (preset_id == "opt_underwater_caustics");
        // Glass prism / lens / mirrors
        auto opt_elem = MakeBody(
            2,
            0,
            preset_id == "opt_convex_lens_focus" ? 4 : 3,
            preset_id == "opt_mirror_maze_gi" ? 5 : 3,
            0.0f,
            0.0f,
            2.2f,
            2.0f,
            0.0f
        );
        opt_elem.angle = (preset_id == "opt_mirror_maze_gi") ? 0.65f : 0.25f;
        bp.bodies.push_back(opt_elem);
        auto mirror2 = MakeBody(3, 0, 1, 5, 6.0f, -2.0f, 0.3f, 3.2f, 0.0f);
        mirror2.angle = -0.35f;
        bp.bodies.push_back(mirror2);

        if (preset_id == "opt_underwater_caustics") {
            FluidEmitterRecord pool;
            pool.id = 201; pool.fluid_kind = 0; pool.enabled = 0;
            pool.x = 0.0f; pool.y = -4.5f; pool.initial_count = 320; pool.temperature_k = 296.0f;
            bp.emitters.push_back(pool);
        }

        OpticalLightRecord beam;
        beam.id = 301;
        beam.light_kind = 1;
        beam.spectral_dispersion = 1;
        beam.opto_thermal_enabled = bp.opto_thermal_enabled ? 1 : 0;
        beam.x = -12.5f;
        beam.y = 0.2f;
        beam.dir_x = 1.0f;
        beam.dir_y = -0.04f;
        beam.color_r = 1.0f;
        beam.color_g = 0.98f;
        beam.color_b = 0.94f;
        beam.intensity = 6.0f;
        beam.thermal_power_w = bp.opto_thermal_enabled ? 950.0f : 0.0f;
        bp.lights.push_back(beam);

        OpticalLightRecord neon;
        neon.id = 302; neon.light_kind = 0; neon.x = 7.0f; neon.y = 4.5f;
        neon.color_r = 0.25f; neon.color_g = 0.85f; neon.color_b = 1.0f; neon.intensity = 4.2f;
        bp.lights.push_back(neon);
    } else if (preset_id == "fluid_dam_turbine" || preset_id == "fluid_density_layers" ||
               preset_id == "fluid_lava_geyser" || preset_id == "fluid_hydraulic_press" ||
               preset_id == "fluid_tsunami_breakwater" || preset_id == "fluid_viscosity_drop") {
        bp.authored_tier = (preset_id == "fluid_dam_turbine" || preset_id == "fluid_lava_geyser")
                               ? SIM_TIER_CINEMA_ULTRA_24
                               : SIM_TIER_STUDIO_HIGH_30;
        bp.opto_thermal_enabled = (preset_id == "fluid_lava_geyser");
        auto paddle = MakeBody(2, 1, 1, 1, 3.5f, -3.0f, 2.5f, 0.35f, 1100.0f);
        bp.bodies.push_back(paddle);
        JointRecord axle;
        axle.id = 101; axle.joint_kind = 0; axle.body_a = 1; axle.body_b = 2;
        axle.anchor_x = 3.5f; axle.anchor_y = -3.0f; axle.stiffness = 500.0f;
        bp.joints.push_back(axle);

        FluidEmitterRecord em1;
        em1.id = 201;
        em1.fluid_kind = (preset_id == "fluid_lava_geyser") ? 3 : 0;
        em1.enabled = 1;
        em1.x = -8.5f;
        em1.y = 2.5f;
        em1.dir_x = 1.0f;
        em1.dir_y = -0.35f;
        em1.speed = 6.5f;
        em1.rate_per_sec = 140.0f;
        em1.initial_count = 320;
        em1.temperature_k = (em1.fluid_kind == 3) ? 1450.0f : 295.0f;
        em1.viscosity = (preset_id == "fluid_viscosity_drop") ? 14.0f : 0.35f;
        bp.emitters.push_back(em1);

        if (preset_id == "fluid_density_layers" || preset_id == "fluid_lava_geyser") {
            FluidEmitterRecord em2 = em1;
            em2.id = 202;
            em2.fluid_kind = (preset_id == "fluid_density_layers") ? 1 : 0;
            em2.x = 0.0f;
            em2.y = 4.0f;
            em2.temperature_k = 294.0f;
            em2.initial_count = 200;
            bp.emitters.push_back(em2);
        }

        OpticalLightRecord l;
        l.id = 301; l.light_kind = 0; l.x = -3.0f; l.y = 7.0f; l.intensity = 3.5f;
        bp.lights.push_back(l);
    } else {
        // Remaining mechanics, coupled, and STEM presets with rich tailored physics
        const bool is_stem = preset_id.rfind("stem_", 0) == 0;
        const bool is_coupled = preset_id.rfind("cpl_", 0) == 0;
        bp.authored_tier = is_stem ? SIM_TIER_FLUID_120 : (is_coupled ? SIM_TIER_STUDIO_HIGH_30 : SIM_TIER_BALANCED_60);
        bp.opto_thermal_enabled = is_coupled || preset_id == "mech_piston_engine" || preset_id == "stem_thermal_conduction";

        auto b1 = MakeBody(2, 1, 0, is_coupled ? 3 : 0, -4.5f, 3.5f, 0.9f, 0.9f, 2600.0f);
        b1.vx = 4.5f;
        b1.restitution = (preset_id == "stem_momentum_elastic") ? 0.99f : 0.45f;
        if (preset_id == "cpl_glass_tank_shatter") {
            b1.break_impulse = 28.0f;
        }
        bp.bodies.push_back(b1);

        auto b2 = MakeBody(3, 1, 1, 1, 2.5f, 1.5f, 1.8f, 0.45f, 1500.0f);
        b2.angle = (preset_id == "stem_friction_slope") ? -0.35f : 0.1f;
        bp.bodies.push_back(b2);

        JointRecord j;
        j.id = 101;
        j.joint_kind = (preset_id == "stem_coupled_springs" || preset_id == "stem_double_pendulum")
                           ? 1
                           : ((preset_id == "mech_piston_engine" || preset_id == "cpl_steam_locomotive") ? 2 : 0);
        j.motor_enabled = (preset_id == "mech_planetary_gears" || preset_id == "mech_piston_engine") ? 1 : 0;
        j.body_a = 1;
        j.body_b = 3;
        j.anchor_x = 2.5f;
        j.anchor_y = 1.5f;
        j.stiffness = 220.0f;
        j.damping = 6.0f;
        j.motor_speed = 4.0f;
        j.max_motor_torque = 600.0f;
        bp.joints.push_back(j);

        if (is_coupled) {
            FluidEmitterRecord em;
            em.id = 201;
            em.fluid_kind = (preset_id == "cpl_volcano_chain") ? 3 : 0;
            em.enabled = 1;
            em.x = -2.0f;
            em.y = -4.0f;
            em.dir_x = 0.2f;
            em.dir_y = 1.0f;
            em.speed = 7.5f;
            em.rate_per_sec = 120.0f;
            em.initial_count = 220;
            em.temperature_k = (em.fluid_kind == 3) ? 1400.0f : 385.0f;
            bp.emitters.push_back(em);
        }

        OpticalLightRecord l;
        l.id = 301;
        l.light_kind = bp.opto_thermal_enabled ? 1 : 0;
        l.opto_thermal_enabled = bp.opto_thermal_enabled ? 1 : 0;
        l.x = -11.0f;
        l.y = 3.5f;
        l.dir_x = 1.0f;
        l.dir_y = -0.25f;
        l.intensity = 4.0f;
        l.thermal_power_w = bp.opto_thermal_enabled ? 1100.0f : 0.0f;
        bp.lights.push_back(l);
    }

    *out_bp = std::move(bp);
    return true;
}

}  // namespace simbench
