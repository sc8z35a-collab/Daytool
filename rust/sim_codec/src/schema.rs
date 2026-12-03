//! SimBench v1.0 schema validation, strict DoS quarantine (Q22:A), and `SBIR1` binary IR codec.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::{Result, SimCodecError};

pub const SBIR_MAGIC: &[u8; 5] = b"SBIR1";
pub const SBIR_VERSION: u8 = 1;

pub const MAX_BLUEPRINT_JSON_BYTES: usize = 2 * 1024 * 1024; // 2 MiB
pub const MAX_JSON_NESTING_DEPTH: usize = 24;

pub const MAX_BODIES_FULL: usize = 2_048;
pub const MAX_JOINTS_FULL: usize = 4_096;
pub const MAX_EMITTERS_FULL: usize = 256;
pub const MAX_LIGHTS_FULL: usize = 128;
pub const MAX_PARTICLES_FULL: usize = 65_536;

pub const WORLD_COORD_MIN: f32 = -1_000.0;
pub const WORLD_COORD_MAX: f32 = 1_000.0;
pub const MAX_SPEED_BOUND: f32 = 500.0;
pub const MAX_DENSITY: f32 = 25_000.0;
pub const MAX_TEMPERATURE_K: f32 = 6_000.0;

pub const FLAG_OPTO_THERMAL: u8 = 1 << 0;
pub const FLAG_MODAL_AUDIO: u8 = 1 << 1;
pub const FLAG_LOCK_AUTHORED_PHYSICS: u8 = 1 << 2;
pub const FLAG_SIGNED_VERIFIED: u8 = 1 << 3;

/// 4-tier Quality / Refresh-Rate profile (24 Hz Ultra -> 30 Hz High -> 60 Hz Balanced -> 120 Hz Fluid).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QualityTier {
    CinemaUltra24 = 0,
    StudioHigh30 = 1,
    Balanced60 = 2,
    Fluid120 = 3,
}

impl QualityTier {
    pub fn from_u8(v: u8) -> Result<Self> {
        match v {
            0 => Ok(Self::CinemaUltra24),
            1 => Ok(Self::StudioHigh30),
            2 => Ok(Self::Balanced60),
            3 => Ok(Self::Fluid120),
            _ => Err(SimCodecError::InvalidInput(format!(
                "unknown quality tier {v}"
            ))),
        }
    }

    pub fn target_fps(self) -> u32 {
        match self {
            Self::CinemaUltra24 => 24,
            Self::StudioHigh30 => 30,
            Self::Balanced60 => 60,
            Self::Fluid120 => 120,
        }
    }

    pub fn max_bodies(self) -> usize {
        match self {
            Self::CinemaUltra24 => 2_048,
            Self::StudioHigh30 => 1_536,
            Self::Balanced60 => 1_024,
            Self::Fluid120 => 512,
        }
    }

    pub fn max_particles(self) -> usize {
        match self {
            Self::CinemaUltra24 => 65_536,
            Self::StudioHigh30 => 40_960,
            Self::Balanced60 => 16_384,
            Self::Fluid120 => 8_192,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct RigidBodySpec {
    pub id: u32,
    /// 0 = static, 1 = dynamic, 2 = kinematic
    pub body_type: u8,
    /// 0 = circle, 1 = box, 2 = capsule, 3 = prism_triangle, 4 = lens_convex
    pub shape_kind: u8,
    /// 0 = steel, 1 = wood, 2 = rubber, 3 = glass, 4 = ice, 5 = mirror, 6 = stone, 7 = emitter
    pub material_id: u8,
    pub flags: u8,
    pub x: f32,
    pub y: f32,
    pub angle: f32,
    pub vx: f32,
    pub vy: f32,
    pub omega: f32,
    pub half_w: f32,
    pub half_h: f32,
    pub density: f32,
    pub friction: f32,
    pub restitution: f32,
    pub refractive_index: f32,
    pub temperature_k: f32,
    pub break_impulse: f32,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct JointSpec {
    pub id: u32,
    /// 0 = revolute/hinge, 1 = distance/spring, 2 = prismatic/piston, 3 = weld
    pub joint_kind: u8,
    pub breakable: u8,
    pub motor_enabled: u8,
    pub reserved: u8,
    pub body_a: u32,
    pub body_b: u32,
    pub anchor_x: f32,
    pub anchor_y: f32,
    pub axis_x: f32,
    pub axis_y: f32,
    pub stiffness: f32,
    pub damping: f32,
    pub motor_speed: f32,
    pub max_motor_torque: f32,
    pub break_force: f32,
    pub break_torque: f32,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct FluidEmitterSpec {
    pub id: u32,
    /// 0 = water, 1 = oil, 2 = mercury, 3 = lava, 4 = sand, 5 = steam, 6 = ice_crystal
    pub fluid_kind: u8,
    pub enabled: u8,
    pub reserved: u16,
    pub x: f32,
    pub y: f32,
    pub dir_x: f32,
    pub dir_y: f32,
    pub speed: f32,
    pub spread_rad: f32,
    pub rate_per_sec: f32,
    pub initial_count: u32,
    pub temperature_k: f32,
    pub viscosity: f32,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct OpticalLightSpec {
    pub id: u32,
    /// 0 = point_gi, 1 = laser_beam, 2 = sun_directional
    pub light_kind: u8,
    pub spectral_dispersion: u8,
    pub opto_thermal_enabled: u8,
    pub reserved: u8,
    pub x: f32,
    pub y: f32,
    pub dir_x: f32,
    pub dir_y: f32,
    pub color_r: f32,
    pub color_g: f32,
    pub color_b: f32,
    pub intensity: f32,
    pub thermal_power_w: f32,
    pub beam_radius: f32,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct SimBlueprint {
    pub schema_version: u8,
    pub preset_id: String,
    pub authored_tier: QualityTier,
    pub seed: u64,
    pub gravity_x: f32,
    pub gravity_y: f32,
    pub world_width: f32,
    pub world_height: f32,
    pub opto_thermal_enabled: bool,
    pub modal_audio_enabled: bool,
    pub lock_authored_physics: bool,
    #[serde(default)]
    pub bodies: Vec<RigidBodySpec>,
    #[serde(default)]
    pub joints: Vec<JointSpec>,
    #[serde(default)]
    pub emitters: Vec<FluidEmitterSpec>,
    #[serde(default)]
    pub lights: Vec<OpticalLightSpec>,
    /// Optional hex-encoded ML-DSA-65 signature over canonical SBIR1 payload (Q22:A).
    #[serde(default)]
    pub author_mldsa65_sig_hex: Option<String>,
    /// Optional hex-encoded ML-DSA-65 public key (1952 B).
    #[serde(default)]
    pub author_mldsa65_pk_hex: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuarantineReport {
    pub sha256_hex: String,
    pub size_bytes: usize,
    pub signed_verified: bool,
    pub safe_quota_applied: bool,
    pub sbir_bytes: Vec<u8>,
}

/// Inspects raw JSON bytes strictly for size, NUL absence, and balanced JSON nesting depth.
pub fn precheck_json_bytes(raw: &[u8]) -> Result<String> {
    if raw.is_empty() {
        return Err(SimCodecError::InvalidInput("empty payload".into()));
    }
    if raw.len() > MAX_BLUEPRINT_JSON_BYTES {
        return Err(SimCodecError::QuotaExceeded(format!(
            "blueprint size {} exceeds 2 MiB ceiling",
            raw.len()
        )));
    }
    if raw.contains(&0u8) {
        return Err(SimCodecError::InvalidInput("NUL byte rejected".into()));
    }
    let text = std::str::from_utf8(raw)
        .map_err(|_| SimCodecError::InvalidInput("invalid UTF-8".into()))?;

    let mut stack: Vec<u8> = Vec::with_capacity(MAX_JSON_NESTING_DEPTH);
    let mut in_string = false;
    let mut escaped = false;
    let mut seen_root = false;
    let mut root_closed = false;
    for b in text.bytes() {
        if in_string {
            if escaped {
                if !matches!(
                    b,
                    b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' | b'u'
                ) {
                    return Err(SimCodecError::InvalidInput(
                        "invalid JSON escape sequence".into(),
                    ));
                }
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            } else if b < 0x20 || b == 0x7F {
                return Err(SimCodecError::InvalidInput(
                    "unescaped control character in JSON string".into(),
                ));
            }
            continue;
        }
        if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
            continue;
        }
        if b < 0x20 || b == 0x7F {
            return Err(SimCodecError::InvalidInput(
                "control character outside JSON string".into(),
            ));
        }
        if root_closed {
            return Err(SimCodecError::InvalidInput(
                "trailing tokens after root JSON container".into(),
            ));
        }
        match b {
            b'"' => {
                if !seen_root {
                    return Err(SimCodecError::InvalidInput(
                        "JSON root must be an object or array container".into(),
                    ));
                }
                in_string = true;
            }
            b'{' => {
                seen_root = true;
                if stack.len() >= MAX_JSON_NESTING_DEPTH {
                    return Err(SimCodecError::QuotaExceeded(format!(
                        "JSON nesting depth exceeded {}",
                        MAX_JSON_NESTING_DEPTH
                    )));
                }
                stack.push(b'}');
            }
            b'[' => {
                seen_root = true;
                if stack.len() >= MAX_JSON_NESTING_DEPTH {
                    return Err(SimCodecError::QuotaExceeded(format!(
                        "JSON nesting depth exceeded {}",
                        MAX_JSON_NESTING_DEPTH
                    )));
                }
                stack.push(b']');
            }
            b'}' | b']' => match stack.pop() {
                Some(expected) if expected == b => {
                    if stack.is_empty() {
                        root_closed = true;
                    }
                }
                _ => {
                    return Err(SimCodecError::InvalidInput(
                        "unbalanced or mismatched JSON delimiter".into(),
                    ));
                }
            },
            _ => {
                if !seen_root {
                    return Err(SimCodecError::InvalidInput(
                        "JSON root must be an object or array container".into(),
                    ));
                }
            }
        }
    }
    if in_string || !seen_root || !root_closed || !stack.is_empty() {
        return Err(SimCodecError::InvalidInput(
            "unterminated or empty JSON container".into(),
        ));
    }
    Ok(sha256_hex(raw))
}

pub fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn require_finite_range(name: &str, v: f32, min: f32, max: f32) -> Result<()> {
    if !v.is_finite() || v < min || v > max {
        return Err(SimCodecError::InvalidInput(format!(
            "field `{name}` out of finite bounds [{min}, {max}]: {v}"
        )));
    }
    Ok(())
}

#[inline]
fn canonical_f32(v: f32) -> f32 {
    if v == 0.0 {
        0.0
    } else {
        v
    }
}

/// Validates blueprint quotas & finite numerical bounds.
/// Q22:A: unsigned external blueprints run under a 50% safe quota sandbox.
pub fn validate_blueprint(bp: &SimBlueprint, signed_verified: bool) -> Result<()> {
    use std::collections::{HashMap, HashSet};

    if bp.schema_version != SBIR_VERSION {
        return Err(SimCodecError::InvalidInput(format!(
            "unsupported schema_version {}",
            bp.schema_version
        )));
    }
    if bp.preset_id.len() > 96
        || bp
            .preset_id
            .bytes()
            .any(|b| !(b.is_ascii_alphanumeric() || b == b'_' || b == b'-'))
    {
        return Err(SimCodecError::InvalidInput(
            "preset_id must be <= 96 ASCII [A-Za-z0-9_-]".into(),
        ));
    }

    let quota_div = if signed_verified { 1 } else { 2 };
    let max_bodies = MAX_BODIES_FULL / quota_div;
    let max_joints = MAX_JOINTS_FULL / quota_div;
    let max_emitters = MAX_EMITTERS_FULL / quota_div;
    let max_lights = MAX_LIGHTS_FULL / quota_div;
    let max_particles = MAX_PARTICLES_FULL / quota_div;
    let max_aggregate_rate = 40_000.0f64 / (quota_div as f64);

    if bp.bodies.len() > max_bodies {
        return Err(SimCodecError::QuotaExceeded(format!(
            "bodies {} > limit {}",
            bp.bodies.len(),
            max_bodies
        )));
    }
    if bp.joints.len() > max_joints {
        return Err(SimCodecError::QuotaExceeded(format!(
            "joints {} > limit {}",
            bp.joints.len(),
            max_joints
        )));
    }
    if bp.emitters.len() > max_emitters {
        return Err(SimCodecError::QuotaExceeded(format!(
            "emitters {} > limit {}",
            bp.emitters.len(),
            max_emitters
        )));
    }
    if bp.lights.len() > max_lights {
        return Err(SimCodecError::QuotaExceeded(format!(
            "lights {} > limit {}",
            bp.lights.len(),
            max_lights
        )));
    }

    require_finite_range("gravity_x", bp.gravity_x, -100.0, 100.0)?;
    require_finite_range("gravity_y", bp.gravity_y, -100.0, 100.0)?;
    require_finite_range("world_width", bp.world_width, 4.0, 500.0)?;
    require_finite_range("world_height", bp.world_height, 4.0, 500.0)?;

    let mut body_types: HashMap<u32, u8> = HashMap::new();
    body_types
        .try_reserve(bp.bodies.len())
        .map_err(|_| SimCodecError::QuotaExceeded("body map allocation failed".into()))?;
    for b in &bp.bodies {
        if b.body_type > 2 || b.shape_kind > 4 || b.material_id > 7 || b.flags != 0 {
            return Err(SimCodecError::InvalidInput(
                "invalid body enum or flags field".into(),
            ));
        }
        if body_types.insert(b.id, b.body_type).is_some() {
            return Err(SimCodecError::InvalidInput(format!(
                "duplicate rigid body id {}",
                b.id
            )));
        }
        require_finite_range("body.x", b.x, WORLD_COORD_MIN, WORLD_COORD_MAX)?;
        require_finite_range("body.y", b.y, WORLD_COORD_MIN, WORLD_COORD_MAX)?;
        require_finite_range("body.angle", b.angle, -1000.0, 1000.0)?;
        require_finite_range("body.vx", b.vx, -MAX_SPEED_BOUND, MAX_SPEED_BOUND)?;
        require_finite_range("body.vy", b.vy, -MAX_SPEED_BOUND, MAX_SPEED_BOUND)?;
        require_finite_range("body.omega", b.omega, -200.0, 200.0)?;
        require_finite_range("body.half_w", b.half_w, 0.02, 200.0)?;
        require_finite_range("body.half_h", b.half_h, 0.02, 200.0)?;
        require_finite_range("body.density", b.density, 0.0, MAX_DENSITY)?;
        if b.body_type == 0 && (b.vx != 0.0 || b.vy != 0.0 || b.omega != 0.0) {
            return Err(SimCodecError::InvalidInput(
                "static body must have zero velocity and angular velocity".into(),
            ));
        }
        if b.body_type == 1 && b.density <= 0.0 {
            return Err(SimCodecError::InvalidInput(
                "dynamic body must have positive density".into(),
            ));
        }
        require_finite_range("body.friction", b.friction, 0.0, 5.0)?;
        require_finite_range("body.restitution", b.restitution, 0.0, 1.2)?;
        require_finite_range("body.refractive_index", b.refractive_index, 1.0, 3.0)?;
        require_finite_range(
            "body.temperature_k",
            b.temperature_k,
            10.0,
            MAX_TEMPERATURE_K,
        )?;
        require_finite_range("body.break_impulse", b.break_impulse, 0.0, 1_000_000.0)?;
    }

    let mut joint_ids = HashSet::new();
    joint_ids
        .try_reserve(bp.joints.len())
        .map_err(|_| SimCodecError::QuotaExceeded("joint set allocation failed".into()))?;
    for j in &bp.joints {
        if j.joint_kind > 3 || j.breakable > 1 || j.motor_enabled > 1 || j.reserved != 0 {
            return Err(SimCodecError::InvalidInput(
                "invalid joint enum or reserved field".into(),
            ));
        }
        if !joint_ids.insert(j.id) {
            return Err(SimCodecError::InvalidInput(format!(
                "duplicate joint id {}",
                j.id
            )));
        }
        if j.body_a == j.body_b
            || !body_types.contains_key(&j.body_a)
            || !body_types.contains_key(&j.body_b)
        {
            return Err(SimCodecError::InvalidInput(
                "joint references missing or identical body ids".into(),
            ));
        }
        require_finite_range(
            "joint.anchor_x",
            j.anchor_x,
            WORLD_COORD_MIN,
            WORLD_COORD_MAX,
        )?;
        require_finite_range(
            "joint.anchor_y",
            j.anchor_y,
            WORLD_COORD_MIN,
            WORLD_COORD_MAX,
        )?;
        require_finite_range("joint.axis_x", j.axis_x, -10.0, 10.0)?;
        require_finite_range("joint.axis_y", j.axis_y, -10.0, 10.0)?;
        if j.joint_kind == 2 && j.axis_x.hypot(j.axis_y) < 1e-4 {
            return Err(SimCodecError::InvalidInput(
                "prismatic joint axis must be non-zero".into(),
            ));
        }
        require_finite_range("joint.stiffness", j.stiffness, 0.0, 1_000_000.0)?;
        require_finite_range("joint.damping", j.damping, 0.0, 100_000.0)?;
        require_finite_range("joint.motor_speed", j.motor_speed, -500.0, 500.0)?;
        require_finite_range(
            "joint.max_motor_torque",
            j.max_motor_torque,
            0.0,
            1_000_000.0,
        )?;
        require_finite_range("joint.break_force", j.break_force, 0.0, 1_000_000.0)?;
        require_finite_range("joint.break_torque", j.break_torque, 0.0, 1_000_000.0)?;
    }

    let mut total_initial_particles: usize = 0;
    let mut total_rate_per_sec: f64 = 0.0;
    let mut emitter_ids = HashSet::new();
    emitter_ids
        .try_reserve(bp.emitters.len())
        .map_err(|_| SimCodecError::QuotaExceeded("emitter set allocation failed".into()))?;
    for e in &bp.emitters {
        if e.fluid_kind > 6 || e.enabled > 1 || e.reserved != 0 {
            return Err(SimCodecError::InvalidInput(
                "invalid emitter enum or reserved field".into(),
            ));
        }
        if !emitter_ids.insert(e.id) {
            return Err(SimCodecError::InvalidInput(format!(
                "duplicate emitter id {}",
                e.id
            )));
        }
        require_finite_range("emitter.x", e.x, WORLD_COORD_MIN, WORLD_COORD_MAX)?;
        require_finite_range("emitter.y", e.y, WORLD_COORD_MIN, WORLD_COORD_MAX)?;
        require_finite_range("emitter.dir_x", e.dir_x, -10.0, 10.0)?;
        require_finite_range("emitter.dir_y", e.dir_y, -10.0, 10.0)?;
        require_finite_range("emitter.speed", e.speed, 0.0, MAX_SPEED_BOUND)?;
        if e.speed > 0.0 && e.dir_x.hypot(e.dir_y) < 1e-4 {
            return Err(SimCodecError::InvalidInput(
                "emitter direction must be non-zero when speed > 0".into(),
            ));
        }
        require_finite_range("emitter.spread_rad", e.spread_rad, 0.0, 6.29)?;
        require_finite_range("emitter.rate_per_sec", e.rate_per_sec, 0.0, 20_000.0)?;
        if e.enabled == 1 {
            total_rate_per_sec += e.rate_per_sec as f64;
            if total_rate_per_sec > max_aggregate_rate {
                return Err(SimCodecError::QuotaExceeded(format!(
                    "aggregate emitter rate {total_rate_per_sec} > limit {max_aggregate_rate}"
                )));
            }
        }
        require_finite_range(
            "emitter.temperature_k",
            e.temperature_k,
            10.0,
            MAX_TEMPERATURE_K,
        )?;
        require_finite_range("emitter.viscosity", e.viscosity, 0.0, 100.0)?;
        total_initial_particles = total_initial_particles.saturating_add(e.initial_count as usize);
        if total_initial_particles > max_particles {
            return Err(SimCodecError::QuotaExceeded(format!(
                "initial particles {total_initial_particles} > limit {max_particles}"
            )));
        }
    }

    let mut light_ids = HashSet::new();
    light_ids
        .try_reserve(bp.lights.len())
        .map_err(|_| SimCodecError::QuotaExceeded("light set allocation failed".into()))?;
    for l in &bp.lights {
        if l.light_kind > 2
            || l.spectral_dispersion > 1
            || l.opto_thermal_enabled > 1
            || l.reserved != 0
        {
            return Err(SimCodecError::InvalidInput(
                "invalid light enum or reserved field".into(),
            ));
        }
        if !light_ids.insert(l.id) {
            return Err(SimCodecError::InvalidInput(format!(
                "duplicate light id {}",
                l.id
            )));
        }
        require_finite_range("light.x", l.x, WORLD_COORD_MIN, WORLD_COORD_MAX)?;
        require_finite_range("light.y", l.y, WORLD_COORD_MIN, WORLD_COORD_MAX)?;
        require_finite_range("light.dir_x", l.dir_x, -10.0, 10.0)?;
        require_finite_range("light.dir_y", l.dir_y, -10.0, 10.0)?;
        if (l.light_kind == 1 || l.light_kind == 2) && l.dir_x.hypot(l.dir_y) < 1e-4 {
            return Err(SimCodecError::InvalidInput(
                "directional/laser light direction must be non-zero".into(),
            ));
        }
        require_finite_range("light.color_r", l.color_r, 0.0, 10.0)?;
        require_finite_range("light.color_g", l.color_g, 0.0, 10.0)?;
        require_finite_range("light.color_b", l.color_b, 0.0, 10.0)?;
        require_finite_range("light.intensity", l.intensity, 0.0, 100.0)?;
        require_finite_range("light.thermal_power_w", l.thermal_power_w, 0.0, 5_000.0)?;
        if l.opto_thermal_enabled == 0 && l.thermal_power_w > 0.0 {
            return Err(SimCodecError::InvalidInput(
                "light thermal_power_w must be 0 when light opto_thermal_enabled is 0".into(),
            ));
        }
        if !bp.opto_thermal_enabled && (l.opto_thermal_enabled != 0 || l.thermal_power_w > 0.0) {
            return Err(SimCodecError::InvalidInput(
                "light enables opto-thermal heating while blueprint opto_thermal_enabled is false"
                    .into(),
            ));
        }
        require_finite_range("light.beam_radius", l.beam_radius, 0.01, 50.0)?;
    }

    Ok(())
}

/// Encodes a validated [`SimBlueprint`] into canonical `SBIR1` little-endian binary IR + CRC32.
pub fn encode_sbir1(bp: &SimBlueprint, signed_verified: bool) -> Result<Vec<u8>> {
    validate_blueprint(bp, signed_verified)?;

    let mut flags: u8 = 0;
    if bp.opto_thermal_enabled {
        flags |= FLAG_OPTO_THERMAL;
    }
    if bp.modal_audio_enabled {
        flags |= FLAG_MODAL_AUDIO;
    }
    if bp.lock_authored_physics {
        flags |= FLAG_LOCK_AUTHORED_PHYSICS;
    }
    if signed_verified {
        flags |= FLAG_SIGNED_VERIFIED;
    }

    let body_count_u32 = u32::try_from(bp.bodies.len())
        .map_err(|_| SimCodecError::QuotaExceeded("body count overflow".into()))?;
    let joint_count_u32 = u32::try_from(bp.joints.len())
        .map_err(|_| SimCodecError::QuotaExceeded("joint count overflow".into()))?;
    let emitter_count_u32 = u32::try_from(bp.emitters.len())
        .map_err(|_| SimCodecError::QuotaExceeded("emitter count overflow".into()))?;
    let light_count_u32 = u32::try_from(bp.lights.len())
        .map_err(|_| SimCodecError::QuotaExceeded("light count overflow".into()))?;

    let capacity = 48usize
        .checked_add(
            bp.bodies
                .len()
                .checked_mul(64)
                .ok_or_else(|| SimCodecError::QuotaExceeded("SBIR1 capacity overflow".into()))?,
        )
        .and_then(|v| v.checked_add(bp.joints.len().checked_mul(56)?))
        .and_then(|v| v.checked_add(bp.emitters.len().checked_mul(48)?))
        .and_then(|v| v.checked_add(bp.lights.len().checked_mul(48)?))
        .and_then(|v| v.checked_add(4))
        .ok_or_else(|| SimCodecError::QuotaExceeded("SBIR1 capacity overflow".into()))?;
    let mut out = Vec::new();
    out.try_reserve_exact(capacity)
        .map_err(|_| SimCodecError::QuotaExceeded("SBIR1 buffer allocation failed".into()))?;

    // 48-byte fixed header
    out.extend_from_slice(SBIR_MAGIC); // 0..5
    out.push(SBIR_VERSION); // 5
    out.push(bp.authored_tier as u8); // 6
    out.push(flags); // 7
    out.extend_from_slice(&bp.seed.to_le_bytes()); // 8..16
    out.extend_from_slice(&canonical_f32(bp.gravity_x).to_le_bytes()); // 16..20
    out.extend_from_slice(&canonical_f32(bp.gravity_y).to_le_bytes()); // 20..24
    out.extend_from_slice(&canonical_f32(bp.world_width).to_le_bytes()); // 24..28
    out.extend_from_slice(&canonical_f32(bp.world_height).to_le_bytes()); // 28..32
    out.extend_from_slice(&body_count_u32.to_le_bytes()); // 32..36
    out.extend_from_slice(&joint_count_u32.to_le_bytes()); // 36..40
    out.extend_from_slice(&emitter_count_u32.to_le_bytes()); // 40..44
    out.extend_from_slice(&light_count_u32.to_le_bytes()); // 44..48
    debug_assert_eq!(out.len(), 48);

    // Bodies (64 B each)
    for b in &bp.bodies {
        out.extend_from_slice(&b.id.to_le_bytes());
        out.push(b.body_type);
        out.push(b.shape_kind);
        out.push(b.material_id);
        out.push(b.flags);
        for f in [
            b.x,
            b.y,
            b.angle,
            b.vx,
            b.vy,
            b.omega,
            b.half_w,
            b.half_h,
            b.density,
            b.friction,
            b.restitution,
            b.refractive_index,
            b.temperature_k,
            b.break_impulse,
        ] {
            out.extend_from_slice(&canonical_f32(f).to_le_bytes());
        }
    }

    // Joints (56 B each)
    for j in &bp.joints {
        out.extend_from_slice(&j.id.to_le_bytes());
        out.push(j.joint_kind);
        out.push(j.breakable);
        out.push(j.motor_enabled);
        out.push(j.reserved);
        out.extend_from_slice(&j.body_a.to_le_bytes());
        out.extend_from_slice(&j.body_b.to_le_bytes());
        for f in [
            j.anchor_x,
            j.anchor_y,
            j.axis_x,
            j.axis_y,
            j.stiffness,
            j.damping,
            j.motor_speed,
            j.max_motor_torque,
            j.break_force,
            j.break_torque,
        ] {
            out.extend_from_slice(&canonical_f32(f).to_le_bytes());
        }
    }

    // Emitters (48 B each)
    for e in &bp.emitters {
        out.extend_from_slice(&e.id.to_le_bytes());
        out.push(e.fluid_kind);
        out.push(e.enabled);
        out.extend_from_slice(&e.reserved.to_le_bytes());
        out.extend_from_slice(&canonical_f32(e.x).to_le_bytes());
        out.extend_from_slice(&canonical_f32(e.y).to_le_bytes());
        out.extend_from_slice(&canonical_f32(e.dir_x).to_le_bytes());
        out.extend_from_slice(&canonical_f32(e.dir_y).to_le_bytes());
        out.extend_from_slice(&canonical_f32(e.speed).to_le_bytes());
        out.extend_from_slice(&canonical_f32(e.spread_rad).to_le_bytes());
        out.extend_from_slice(&canonical_f32(e.rate_per_sec).to_le_bytes());
        out.extend_from_slice(&e.initial_count.to_le_bytes());
        out.extend_from_slice(&canonical_f32(e.temperature_k).to_le_bytes());
        out.extend_from_slice(&canonical_f32(e.viscosity).to_le_bytes());
    }

    // Lights (48 B each)
    for l in &bp.lights {
        out.extend_from_slice(&l.id.to_le_bytes());
        out.push(l.light_kind);
        out.push(l.spectral_dispersion);
        out.push(l.opto_thermal_enabled);
        out.push(l.reserved);
        for f in [
            l.x,
            l.y,
            l.dir_x,
            l.dir_y,
            l.color_r,
            l.color_g,
            l.color_b,
            l.intensity,
            l.thermal_power_w,
            l.beam_radius,
        ] {
            out.extend_from_slice(&canonical_f32(f).to_le_bytes());
        }
    }

    let crc = crc32fast::hash(&out);
    out.extend_from_slice(&crc.to_le_bytes());
    Ok(out)
}

/// Maximum accepted `SBIR1` binary payload size (matches C++ parser 4 MiB ceiling).
pub const MAX_SBIR1_BYTES: usize = 4 * 1024 * 1024;
const KNOWN_SBIR_FLAGS_MASK: u8 =
    FLAG_OPTO_THERMAL | FLAG_MODAL_AUDIO | FLAG_LOCK_AUTHORED_PHYSICS | FLAG_SIGNED_VERIFIED;

/// Decodes and strictly verifies an `SBIR1` binary buffer (CRC32 + finite bounds + quotas).
/// Callers handling unauthenticated `SBIR1` bytes should use
/// [`decode_sbir1_with_quota_policy`] with `trust_signed_flag = false`.
pub fn decode_sbir1(bytes: &[u8]) -> Result<SimBlueprint> {
    decode_sbir1_with_quota_policy(bytes, true)
}

/// Decodes and strictly verifies an `SBIR1` binary buffer with explicit control over whether
/// the CRC32-only `FLAG_SIGNED_VERIFIED` header bit may elevate entity quotas above 50%.
pub fn decode_sbir1_with_quota_policy(
    bytes: &[u8],
    trust_signed_flag: bool,
) -> Result<SimBlueprint> {
    if bytes.len() < 52 {
        return Err(SimCodecError::InvalidInput("SBIR1 buffer too short".into()));
    }
    if bytes.len() > MAX_SBIR1_BYTES {
        return Err(SimCodecError::QuotaExceeded(
            "SBIR1 buffer exceeds 4 MiB ceiling".into(),
        ));
    }
    if &bytes[0..5] != SBIR_MAGIC || bytes[5] != SBIR_VERSION {
        return Err(SimCodecError::InvalidInput(
            "bad SBIR1 magic/version".into(),
        ));
    }
    let payload_len = bytes.len() - 4;
    let expected_crc = u32::from_le_bytes(bytes[payload_len..].try_into().unwrap());
    let actual_crc = crc32fast::hash(&bytes[..payload_len]);
    if expected_crc != actual_crc {
        return Err(SimCodecError::Tampered("SBIR1 CRC32 mismatch".into()));
    }

    let authored_tier = QualityTier::from_u8(bytes[6])?;
    let flags = bytes[7];
    if (flags & !KNOWN_SBIR_FLAGS_MASK) != 0 {
        return Err(SimCodecError::InvalidInput(
            "unknown SBIR1 header flags".into(),
        ));
    }
    let signed_verified = trust_signed_flag && (flags & FLAG_SIGNED_VERIFIED) != 0;
    let quota_div = if signed_verified { 1 } else { 2 };
    let seed = u64::from_le_bytes(bytes[8..16].try_into().unwrap());
    let gravity_x = canonical_f32(f32::from_le_bytes(bytes[16..20].try_into().unwrap()));
    let gravity_y = canonical_f32(f32::from_le_bytes(bytes[20..24].try_into().unwrap()));
    let world_width = canonical_f32(f32::from_le_bytes(bytes[24..28].try_into().unwrap()));
    let world_height = canonical_f32(f32::from_le_bytes(bytes[28..32].try_into().unwrap()));
    let body_count = u32::from_le_bytes(bytes[32..36].try_into().unwrap()) as usize;
    let joint_count = u32::from_le_bytes(bytes[36..40].try_into().unwrap()) as usize;
    let emitter_count = u32::from_le_bytes(bytes[40..44].try_into().unwrap()) as usize;
    let light_count = u32::from_le_bytes(bytes[44..48].try_into().unwrap()) as usize;

    // Enforce quotas BEFORE allocating any Vecs to block pre-validation OOM DoS
    if body_count > MAX_BODIES_FULL / quota_div
        || joint_count > MAX_JOINTS_FULL / quota_div
        || emitter_count > MAX_EMITTERS_FULL / quota_div
        || light_count > MAX_LIGHTS_FULL / quota_div
    {
        return Err(SimCodecError::QuotaExceeded(
            "SBIR1 entity quota exceeded".into(),
        ));
    }

    let expected_len = 48usize
        .checked_add(
            body_count
                .checked_mul(64)
                .ok_or_else(|| SimCodecError::QuotaExceeded("SBIR1 length overflow".into()))?,
        )
        .and_then(|v| v.checked_add(joint_count.checked_mul(56)?))
        .and_then(|v| v.checked_add(emitter_count.checked_mul(48)?))
        .and_then(|v| v.checked_add(light_count.checked_mul(48)?))
        .ok_or_else(|| SimCodecError::QuotaExceeded("SBIR1 length overflow".into()))?;
    if expected_len != payload_len {
        return Err(SimCodecError::InvalidInput(
            "SBIR1 payload length mismatch".into(),
        ));
    }

    let mut cur = 48usize;
    let read_u32 = |c: &mut usize| -> u32 {
        let v = u32::from_le_bytes(bytes[*c..*c + 4].try_into().unwrap());
        *c += 4;
        v
    };
    let read_f32 = |c: &mut usize| -> f32 {
        let v = f32::from_le_bytes(bytes[*c..*c + 4].try_into().unwrap());
        *c += 4;
        canonical_f32(v)
    };

    let mut bodies = Vec::new();
    bodies
        .try_reserve_exact(body_count)
        .map_err(|_| SimCodecError::QuotaExceeded("SBIR1 body allocation failed".into()))?;
    for _ in 0..body_count {
        let id = read_u32(&mut cur);
        let body_type = bytes[cur];
        let shape_kind = bytes[cur + 1];
        let material_id = bytes[cur + 2];
        let bflags = bytes[cur + 3];
        cur += 4;
        bodies.push(RigidBodySpec {
            id,
            body_type,
            shape_kind,
            material_id,
            flags: bflags,
            x: read_f32(&mut cur),
            y: read_f32(&mut cur),
            angle: read_f32(&mut cur),
            vx: read_f32(&mut cur),
            vy: read_f32(&mut cur),
            omega: read_f32(&mut cur),
            half_w: read_f32(&mut cur),
            half_h: read_f32(&mut cur),
            density: read_f32(&mut cur),
            friction: read_f32(&mut cur),
            restitution: read_f32(&mut cur),
            refractive_index: read_f32(&mut cur),
            temperature_k: read_f32(&mut cur),
            break_impulse: read_f32(&mut cur),
        });
    }

    let mut joints = Vec::new();
    joints
        .try_reserve_exact(joint_count)
        .map_err(|_| SimCodecError::QuotaExceeded("SBIR1 joint allocation failed".into()))?;
    for _ in 0..joint_count {
        let id = read_u32(&mut cur);
        let joint_kind = bytes[cur];
        let breakable = bytes[cur + 1];
        let motor_enabled = bytes[cur + 2];
        let reserved = bytes[cur + 3];
        cur += 4;
        joints.push(JointSpec {
            id,
            joint_kind,
            breakable,
            motor_enabled,
            reserved,
            body_a: read_u32(&mut cur),
            body_b: read_u32(&mut cur),
            anchor_x: read_f32(&mut cur),
            anchor_y: read_f32(&mut cur),
            axis_x: read_f32(&mut cur),
            axis_y: read_f32(&mut cur),
            stiffness: read_f32(&mut cur),
            damping: read_f32(&mut cur),
            motor_speed: read_f32(&mut cur),
            max_motor_torque: read_f32(&mut cur),
            break_force: read_f32(&mut cur),
            break_torque: read_f32(&mut cur),
        });
    }

    let mut emitters = Vec::new();
    emitters
        .try_reserve_exact(emitter_count)
        .map_err(|_| SimCodecError::QuotaExceeded("SBIR1 emitter allocation failed".into()))?;
    for _ in 0..emitter_count {
        let id = read_u32(&mut cur);
        let fluid_kind = bytes[cur];
        let enabled = bytes[cur + 1];
        let reserved = u16::from_le_bytes(bytes[cur + 2..cur + 4].try_into().unwrap());
        cur += 4;
        emitters.push(FluidEmitterSpec {
            id,
            fluid_kind,
            enabled,
            reserved,
            x: read_f32(&mut cur),
            y: read_f32(&mut cur),
            dir_x: read_f32(&mut cur),
            dir_y: read_f32(&mut cur),
            speed: read_f32(&mut cur),
            spread_rad: read_f32(&mut cur),
            rate_per_sec: read_f32(&mut cur),
            initial_count: read_u32(&mut cur),
            temperature_k: read_f32(&mut cur),
            viscosity: read_f32(&mut cur),
        });
    }

    let mut lights = Vec::new();
    lights
        .try_reserve_exact(light_count)
        .map_err(|_| SimCodecError::QuotaExceeded("SBIR1 light allocation failed".into()))?;
    for _ in 0..light_count {
        let id = read_u32(&mut cur);
        let light_kind = bytes[cur];
        let spectral_dispersion = bytes[cur + 1];
        let opto_thermal_enabled = bytes[cur + 2];
        let reserved = bytes[cur + 3];
        cur += 4;
        lights.push(OpticalLightSpec {
            id,
            light_kind,
            spectral_dispersion,
            opto_thermal_enabled,
            reserved,
            x: read_f32(&mut cur),
            y: read_f32(&mut cur),
            dir_x: read_f32(&mut cur),
            dir_y: read_f32(&mut cur),
            color_r: read_f32(&mut cur),
            color_g: read_f32(&mut cur),
            color_b: read_f32(&mut cur),
            intensity: read_f32(&mut cur),
            thermal_power_w: read_f32(&mut cur),
            beam_radius: read_f32(&mut cur),
        });
    }

    let bp = SimBlueprint {
        schema_version: SBIR_VERSION,
        preset_id: String::new(),
        authored_tier,
        seed,
        gravity_x,
        gravity_y,
        world_width,
        world_height,
        opto_thermal_enabled: (flags & FLAG_OPTO_THERMAL) != 0,
        modal_audio_enabled: (flags & FLAG_MODAL_AUDIO) != 0,
        lock_authored_physics: (flags & FLAG_LOCK_AUTHORED_PHYSICS) != 0,
        bodies,
        joints,
        emitters,
        lights,
        author_mldsa65_sig_hex: None,
        author_mldsa65_pk_hex: None,
    };
    validate_blueprint(&bp, signed_verified)?;
    Ok(bp)
}

fn quarantine_blueprint_json_inner(
    raw: &[u8],
    trusted_pks: Option<&[&str]>,
) -> Result<QuarantineReport> {
    let sha256_hex = precheck_json_bytes(raw)?;
    let bp: SimBlueprint = serde_json::from_slice(raw)
        .map_err(|e| SimCodecError::InvalidInput(format!("malformed blueprint JSON: {e}")))?;

    // Check optional ML-DSA-65 signature (Q22:A) fail-closed: partial/malformed pairs are rejected
    let mut signed_verified = false;
    let mut signed_sbir: Option<Vec<u8>> = None;
    match (&bp.author_mldsa65_sig_hex, &bp.author_mldsa65_pk_hex) {
        (None, None) => {}
        (Some(sig_hex), Some(pk_hex)) => {
            let sig_clean = sig_hex.trim_ascii();
            let pk_clean = pk_hex.trim_ascii();
            if sig_clean.is_empty() && pk_clean.is_empty() {
                // Explicitly empty pair treated as unsigned
            } else {
                if pk_clean.len() != crate::signing::MLDSA65_PK_LEN * 2
                    || sig_clean.len() != crate::signing::MLDSA65_SIG_LEN * 2
                {
                    return Err(SimCodecError::Tampered(
                        "ML-DSA-65 blueprint signature/key length invalid".into(),
                    ));
                }
                let pk_trusted = match trusted_pks {
                    None => true,
                    Some(allowlist) => {
                        let pk_bytes = crate::signing::hex_decode(pk_clean).map_err(|_| {
                            SimCodecError::Tampered("ML-DSA-65 public key invalid hex".into())
                        })?;
                        allowlist.iter().any(|allowed| {
                            crate::signing::hex_decode(allowed.trim_ascii())
                                .ok()
                                .is_some_and(|ab| {
                                    daytool_crypto_common::secure::ct_eq(&pk_bytes, &ab)
                                })
                        })
                    }
                };
                if !pk_trusted {
                    return Err(SimCodecError::Tampered(
                        "ML-DSA-65 blueprint public key is not in trusted allowlist".into(),
                    ));
                }
                // Canonical SBIR payload signed by the author
                let canonical = encode_sbir1(&bp, true)?;
                if crate::signing::verify_blueprint_mldsa65_hex(&canonical, pk_clean, sig_clean) {
                    signed_verified = true;
                    signed_sbir = Some(canonical);
                } else {
                    return Err(SimCodecError::Tampered(
                        "ML-DSA-65 blueprint signature verification failed".into(),
                    ));
                }
            }
        }
        _ => {
            return Err(SimCodecError::Tampered(
                "incomplete ML-DSA-65 signature/public key pair".into(),
            ));
        }
    }

    let sbir_bytes = match signed_sbir {
        Some(buf) => buf,
        None => encode_sbir1(&bp, false)?,
    };
    Ok(QuarantineReport {
        sha256_hex,
        size_bytes: raw.len(),
        signed_verified,
        safe_quota_applied: !signed_verified,
        sbir_bytes,
    })
}

/// Runs the full `isolatedProcess` quarantine pipeline on raw untrusted `.simbench.json` bytes.
pub fn quarantine_blueprint_json(raw: &[u8]) -> Result<QuarantineReport> {
    quarantine_blueprint_json_inner(raw, None)
}

/// Runs the quarantine pipeline requiring any signed blueprint's ML-DSA-65 public key to match
/// a caller-pinned allowlist before elevating quotas above the 50% unsigned sandbox.
pub fn quarantine_blueprint_json_with_trusted_pks(
    raw: &[u8],
    trusted_pks: &[&str],
) -> Result<QuarantineReport> {
    quarantine_blueprint_json_inner(raw, Some(trusted_pks))
}
