//! Canonical 30 built-in commercial presets catalog (5 categories x 6 presets) matching `docs/SIMBENCH_SPEC_V1_JA.md`.

use crate::error::{Result, SimCodecError};
use crate::schema::{
    FluidEmitterSpec, JointSpec, OpticalLightSpec, QualityTier, RigidBodySpec, SimBlueprint,
    SBIR_VERSION,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PresetCatalogEntry {
    pub id: &'static str,
    pub category: &'static str,
    pub title_ja: &'static str,
    pub default_tier: QualityTier,
    pub opto_thermal: bool,
    pub modal_audio: bool,
}

pub const BUILTIN_PRESETS: [PresetCatalogEntry; 30] = [
    // 1. Mechanics (6)
    PresetCatalogEntry {
        id: "mech_planetary_gears",
        category: "mechanics",
        title_ja: "遊星歯車機構",
        default_tier: QualityTier::Balanced60,
        opto_thermal: false,
        modal_audio: true,
    },
    PresetCatalogEntry {
        id: "mech_trebuchet_castle",
        category: "mechanics",
        title_ja: "投石機と城壁破壊",
        default_tier: QualityTier::StudioHigh30,
        opto_thermal: false,
        modal_audio: true,
    },
    PresetCatalogEntry {
        id: "mech_newtons_cradle",
        category: "mechanics",
        title_ja: "ニュートンのゆりかご",
        default_tier: QualityTier::Fluid120,
        opto_thermal: false,
        modal_audio: true,
    },
    PresetCatalogEntry {
        id: "mech_suspension_bridge",
        category: "mechanics",
        title_ja: "懸垂橋の荷重破断",
        default_tier: QualityTier::StudioHigh30,
        opto_thermal: false,
        modal_audio: true,
    },
    PresetCatalogEntry {
        id: "mech_piston_engine",
        category: "mechanics",
        title_ja: "ピストン内燃機関",
        default_tier: QualityTier::Balanced60,
        opto_thermal: true,
        modal_audio: true,
    },
    PresetCatalogEntry {
        id: "mech_rube_goldberg",
        category: "mechanics",
        title_ja: "連鎖ピタゴラ装置",
        default_tier: QualityTier::Balanced60,
        opto_thermal: false,
        modal_audio: true,
    },
    // 2. Fluid & Phase-Change (6)
    PresetCatalogEntry {
        id: "fluid_dam_turbine",
        category: "fluid",
        title_ja: "ダム決壊と水車",
        default_tier: QualityTier::CinemaUltra24,
        opto_thermal: false,
        modal_audio: true,
    },
    PresetCatalogEntry {
        id: "fluid_density_layers",
        category: "fluid",
        title_ja: "油・水・水銀の密度層",
        default_tier: QualityTier::StudioHigh30,
        opto_thermal: false,
        modal_audio: true,
    },
    PresetCatalogEntry {
        id: "fluid_lava_geyser",
        category: "fluid",
        title_ja: "溶岩冷却と蒸気間欠泉",
        default_tier: QualityTier::CinemaUltra24,
        opto_thermal: true,
        modal_audio: true,
    },
    PresetCatalogEntry {
        id: "fluid_hydraulic_press",
        category: "fluid",
        title_ja: "パスカルの油圧プレス",
        default_tier: QualityTier::Balanced60,
        opto_thermal: false,
        modal_audio: true,
    },
    PresetCatalogEntry {
        id: "fluid_tsunami_breakwater",
        category: "fluid",
        title_ja: "津波防波堤試験",
        default_tier: QualityTier::StudioHigh30,
        opto_thermal: false,
        modal_audio: true,
    },
    PresetCatalogEntry {
        id: "fluid_viscosity_drop",
        category: "fluid",
        title_ja: "高粘性液 vs 水の落下",
        default_tier: QualityTier::Balanced60,
        opto_thermal: false,
        modal_audio: true,
    },
    // 3. 2D Optics & GI (6)
    PresetCatalogEntry {
        id: "opt_prism_dispersion",
        category: "optics",
        title_ja: "プリズム白色光分光",
        default_tier: QualityTier::CinemaUltra24,
        opto_thermal: false,
        modal_audio: false,
    },
    PresetCatalogEntry {
        id: "opt_convex_lens_focus",
        category: "optics",
        title_ja: "凸レンズ焦点と結像",
        default_tier: QualityTier::CinemaUltra24,
        opto_thermal: true,
        modal_audio: false,
    },
    PresetCatalogEntry {
        id: "opt_fiber_waveguide",
        category: "optics",
        title_ja: "光ファイバー全反射",
        default_tier: QualityTier::StudioHigh30,
        opto_thermal: false,
        modal_audio: false,
    },
    PresetCatalogEntry {
        id: "opt_mirror_maze_gi",
        category: "optics",
        title_ja: "鏡面迷路と 2D GI",
        default_tier: QualityTier::CinemaUltra24,
        opto_thermal: false,
        modal_audio: false,
    },
    PresetCatalogEntry {
        id: "opt_underwater_caustics",
        category: "optics",
        title_ja: "水中レンズ屈折と集光",
        default_tier: QualityTier::CinemaUltra24,
        opto_thermal: true,
        modal_audio: true,
    },
    PresetCatalogEntry {
        id: "opt_neon_volumetric_cave",
        category: "optics",
        title_ja: "ネオン洞窟ボリューム光",
        default_tier: QualityTier::CinemaUltra24,
        opto_thermal: false,
        modal_audio: false,
    },
    // 4. Coupled Multiphysics (6)
    PresetCatalogEntry {
        id: "cpl_solar_steam_turbine",
        category: "coupled",
        title_ja: "案A：集光炉＋蒸気タービン",
        default_tier: QualityTier::CinemaUltra24,
        opto_thermal: true,
        modal_audio: true,
    },
    PresetCatalogEntry {
        id: "cpl_melting_ice_lens",
        category: "coupled",
        title_ja: "案A：氷レンズの自己融解",
        default_tier: QualityTier::CinemaUltra24,
        opto_thermal: true,
        modal_audio: true,
    },
    PresetCatalogEntry {
        id: "cpl_steam_locomotive",
        category: "coupled",
        title_ja: "蒸気ボイラーとピストン",
        default_tier: QualityTier::StudioHigh30,
        opto_thermal: true,
        modal_audio: true,
    },
    PresetCatalogEntry {
        id: "cpl_fluid_jet_rocket",
        category: "coupled",
        title_ja: "流体ジェット推進",
        default_tier: QualityTier::Balanced60,
        opto_thermal: true,
        modal_audio: true,
    },
    PresetCatalogEntry {
        id: "cpl_glass_tank_shatter",
        category: "coupled",
        title_ja: "破壊ガラス水槽と光屈折",
        default_tier: QualityTier::CinemaUltra24,
        opto_thermal: true,
        modal_audio: true,
    },
    PresetCatalogEntry {
        id: "cpl_volcano_chain",
        category: "coupled",
        title_ja: "火山噴火と落石・溶岩連鎖",
        default_tier: QualityTier::CinemaUltra24,
        opto_thermal: true,
        modal_audio: true,
    },
    // 5. STEM Quantitative (6)
    PresetCatalogEntry {
        id: "stem_friction_slope",
        category: "stem",
        title_ja: "斜面摩擦とエネルギー保存",
        default_tier: QualityTier::Fluid120,
        opto_thermal: false,
        modal_audio: true,
    },
    PresetCatalogEntry {
        id: "stem_double_pendulum",
        category: "stem",
        title_ja: "単振り子 vs 二重振り子カオス",
        default_tier: QualityTier::Fluid120,
        opto_thermal: false,
        modal_audio: true,
    },
    PresetCatalogEntry {
        id: "stem_drag_trajectory",
        category: "stem",
        title_ja: "空気抗力と放物運動",
        default_tier: QualityTier::Fluid120,
        opto_thermal: false,
        modal_audio: true,
    },
    PresetCatalogEntry {
        id: "stem_coupled_springs",
        category: "stem",
        title_ja: "連成ばね共振",
        default_tier: QualityTier::Fluid120,
        opto_thermal: false,
        modal_audio: true,
    },
    PresetCatalogEntry {
        id: "stem_momentum_elastic",
        category: "stem",
        title_ja: "運動量保存と反発係数",
        default_tier: QualityTier::Fluid120,
        opto_thermal: false,
        modal_audio: true,
    },
    PresetCatalogEntry {
        id: "stem_thermal_conduction",
        category: "stem",
        title_ja: "材質別熱伝導比較バー",
        default_tier: QualityTier::Balanced60,
        opto_thermal: true,
        modal_audio: false,
    },
];

pub fn find_preset(preset_id: &str) -> Option<PresetCatalogEntry> {
    BUILTIN_PRESETS.iter().copied().find(|p| p.id == preset_id)
}

/// Generates a deterministic, schema-valid canonical [`SimBlueprint`] for any of the 30 built-in presets.
pub fn build_preset_blueprint(preset_id: &str) -> Result<SimBlueprint> {
    let entry = find_preset(preset_id)
        .ok_or_else(|| SimCodecError::InvalidInput(format!("unknown preset_id: {preset_id}")))?;

    let mut seed: u64 = 0x51A8_EC00_0000_0001;
    for b in preset_id.bytes() {
        seed = seed.wrapping_mul(1_099_511_628_211) ^ (b as u64);
    }

    let is_static_primary = entry.category == "optics";
    let primary_material = if entry.id.contains("ice") {
        4
    } else if entry.category == "optics" || entry.id.contains("glass") {
        3
    } else {
        0
    };
    let mut bodies = vec![
        // Ground floor
        RigidBodySpec {
            id: 1,
            body_type: 0,
            shape_kind: 1,
            material_id: 6,
            flags: 0,
            x: 0.0,
            y: -9.5,
            angle: 0.0,
            vx: 0.0,
            vy: 0.0,
            omega: 0.0,
            half_w: 16.0,
            half_h: 0.5,
            density: 0.0,
            friction: 0.6,
            restitution: 0.25,
            refractive_index: 1.0,
            temperature_k: 293.15,
            break_impulse: 0.0,
        },
        // Dynamic primary body (or optical prism/lens)
        RigidBodySpec {
            id: 2,
            body_type: if is_static_primary { 0 } else { 1 },
            shape_kind: if entry.id.contains("prism") {
                3
            } else if entry.id.contains("lens") {
                4
            } else {
                0
            },
            material_id: primary_material,
            flags: 0,
            x: -2.0,
            y: 2.0,
            angle: 0.0,
            vx: if is_static_primary { 0.0 } else { 1.2 },
            vy: 0.0,
            omega: if is_static_primary { 0.0 } else { 0.5 },
            half_w: 1.0,
            half_h: 1.0,
            density: if is_static_primary {
                0.0
            } else if entry.id.contains("ice") {
                917.0
            } else {
                2500.0
            },
            friction: 0.35,
            restitution: 0.65,
            refractive_index: if primary_material == 4 {
                1.31
            } else if primary_material == 3 {
                1.52
            } else {
                1.0
            },
            temperature_k: if entry.id.contains("ice") {
                268.0
            } else {
                295.0
            },
            break_impulse: if entry.id.contains("shatter") || entry.id.contains("castle") {
                45.0
            } else {
                0.0
            },
        },
        // Secondary coupled/rotor body
        RigidBodySpec {
            id: 3,
            body_type: 1,
            shape_kind: 1,
            material_id: 1,
            flags: 0,
            x: 3.5,
            y: 0.5,
            angle: 0.15,
            vx: 0.0,
            vy: 0.0,
            omega: 0.0,
            half_w: 2.0,
            half_h: 0.35,
            density: 1200.0,
            friction: 0.4,
            restitution: 0.3,
            refractive_index: 1.0,
            temperature_k: 295.0,
            break_impulse: 120.0,
        },
    ];

    let mut joints = Vec::new();
    if entry.category == "mechanics" || entry.category == "coupled" || entry.category == "stem" {
        let joint_kind = if entry.id.contains("piston") || entry.id.contains("locomotive") {
            2
        } else if entry.id.contains("spring") {
            1
        } else {
            0
        };
        joints.push(JointSpec {
            id: 101,
            joint_kind,
            breakable: u8::from(entry.id.contains("bridge") || entry.id.contains("castle")),
            motor_enabled: u8::from(entry.id.contains("gear") || entry.id.contains("piston")),
            reserved: 0,
            body_a: 1,
            body_b: 3,
            anchor_x: 3.5,
            anchor_y: 0.5,
            axis_x: 0.0,
            axis_y: 1.0,
            stiffness: 180.0,
            damping: 8.0,
            motor_speed: 3.0,
            max_motor_torque: 500.0,
            break_force: 950.0,
            break_torque: 450.0,
        });
    }

    let mut emitters = Vec::new();
    if entry.category == "fluid" || entry.category == "coupled" || entry.id.contains("underwater") {
        let fluid_kind = if entry.id.contains("lava") || entry.id.contains("volcano") {
            3
        } else if entry.id.contains("ice") {
            6
        } else if entry.id.contains("viscosity") {
            1
        } else {
            0
        };
        let raw_dx = 0.9f32;
        let raw_dy = -0.35f32;
        let dir_norm = raw_dx.hypot(raw_dy);
        emitters.push(FluidEmitterSpec {
            id: 201,
            fluid_kind,
            enabled: 1,
            reserved: 0,
            x: -5.5,
            y: 5.0,
            dir_x: raw_dx / dir_norm,
            dir_y: raw_dy / dir_norm,
            speed: 6.0,
            spread_rad: 0.25,
            rate_per_sec: 180.0,
            initial_count: 512,
            temperature_k: if fluid_kind == 3 {
                1350.0
            } else if fluid_kind == 6 {
                265.0
            } else {
                298.0
            },
            viscosity: if fluid_kind == 1 { 8.0 } else { 0.35 },
        });
    }

    let mut lights = Vec::new();
    if entry.category == "optics" || entry.opto_thermal {
        lights.push(OpticalLightSpec {
            id: 301,
            light_kind: 1, // laser beam
            spectral_dispersion: u8::from(entry.id.contains("prism") || entry.category == "optics"),
            opto_thermal_enabled: u8::from(entry.opto_thermal),
            reserved: 0,
            x: -11.0,
            y: 2.0,
            dir_x: 1.0,
            dir_y: 0.0,
            color_r: 1.0,
            color_g: 0.95,
            color_b: 0.85,
            intensity: 4.5,
            thermal_power_w: if entry.opto_thermal { 850.0 } else { 0.0 },
            beam_radius: 0.35,
        });
    } else {
        lights.push(OpticalLightSpec {
            id: 302,
            light_kind: 0, // GI ambient point light
            spectral_dispersion: 0,
            opto_thermal_enabled: 0,
            reserved: 0,
            x: 0.0,
            y: 8.5,
            dir_x: 0.0,
            dir_y: -1.0,
            color_r: 1.0,
            color_g: 0.98,
            color_b: 0.94,
            intensity: 2.2,
            thermal_power_w: 0.0,
            beam_radius: 1.0,
        });
    }

    // Add a mirror reflector for opt_mirror_maze_gi or cpl_solar_steam_turbine
    if entry.id == "opt_mirror_maze_gi" || entry.id == "cpl_solar_steam_turbine" {
        bodies.push(RigidBodySpec {
            id: 4,
            body_type: 0,
            shape_kind: 1,
            material_id: 5, // mirror
            flags: 0,
            x: 0.5,
            y: 5.5,
            angle: -0.65,
            vx: 0.0,
            vy: 0.0,
            omega: 0.0,
            half_w: 2.5,
            half_h: 0.18,
            density: 0.0,
            friction: 0.1,
            restitution: 0.5,
            refractive_index: 1.0,
            temperature_k: 295.0,
            break_impulse: 0.0,
        });
    }

    Ok(SimBlueprint {
        schema_version: SBIR_VERSION,
        preset_id: entry.id.to_string(),
        authored_tier: entry.default_tier,
        seed,
        gravity_x: 0.0,
        gravity_y: -9.81,
        world_width: 32.0,
        world_height: 18.0,
        opto_thermal_enabled: entry.opto_thermal,
        modal_audio_enabled: entry.modal_audio,
        lock_authored_physics: false,
        bodies,
        joints,
        emitters,
        lights,
        author_mldsa65_sig_hex: None,
        author_mldsa65_pk_hex: None,
    })
}
