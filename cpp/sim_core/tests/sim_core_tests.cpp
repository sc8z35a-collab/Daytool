#include <cassert>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <string>
#include <vector>

#include "audio/sim_modal_audio.hpp"
#include "core/sim_sbir_reader.hpp"
#include "core/sim_types.hpp"
#include "optics/sim_optics_gi.hpp"
#include "physics/sim_fluid_thermal.hpp"
#include "physics/sim_rigid_world.hpp"
#include "sim_engine_c_api.h"

namespace {

void Require(bool cond, const char* msg) {
    if (!cond) {
        std::cerr << "[FAIL] " << msg << "\n";
        std::abort();
    }
}

void WriteU32Le(std::vector<uint8_t>& out, uint32_t v) {
    out.push_back(static_cast<uint8_t>(v & 0xFFu));
    out.push_back(static_cast<uint8_t>((v >> 8) & 0xFFu));
    out.push_back(static_cast<uint8_t>((v >> 16) & 0xFFu));
    out.push_back(static_cast<uint8_t>((v >> 24) & 0xFFu));
}

void WriteU64Le(std::vector<uint8_t>& out, uint64_t v) {
    WriteU32Le(out, static_cast<uint32_t>(v & 0xFFFFFFFFu));
    WriteU32Le(out, static_cast<uint32_t>((v >> 32) & 0xFFFFFFFFu));
}

void WriteF32Le(std::vector<uint8_t>& out, float v) {
    uint32_t bits = 0;
    std::memcpy(&bits, &v, sizeof(bits));
    WriteU32Le(out, bits);
}

std::vector<uint8_t> BuildMinimalValidSbir1(uint8_t flags, float gravity_y) {
    std::vector<uint8_t> buf;
    const char magic[5] = {'S', 'B', 'I', 'R', '1'};
    buf.insert(buf.end(), magic, magic + 5);
    buf.push_back(1u);  // version
    buf.push_back(2u);  // Balanced60
    buf.push_back(flags);
    WriteU64Le(buf, 0x12345678ULL);
    WriteF32Le(buf, 0.0f);
    WriteF32Le(buf, gravity_y);
    WriteF32Le(buf, 32.0f);
    WriteF32Le(buf, 18.0f);
    WriteU32Le(buf, 1u);  // 1 body
    WriteU32Le(buf, 0u);
    WriteU32Le(buf, 0u);
    WriteU32Le(buf, 0u);

    // 1 RigidBody (64 B)
    WriteU32Le(buf, 1u);
    buf.push_back(1u);  // dynamic
    buf.push_back(0u);  // circle
    buf.push_back(0u);  // steel
    buf.push_back(0u);  // flags
    const float floats[14] = {0.0f, 2.0f, 0.0f, 1.0f, 0.0f, 0.0f, 0.8f, 0.8f, 2000.0f, 0.3f, 0.7f, 1.0f, 295.0f, 0.0f};
    for (float f : floats) {
        WriteF32Le(buf, f);
    }
    const uint32_t crc = simbench::ComputeCrc32Ieee(buf.data(), buf.size());
    WriteU32Le(buf, crc);
    return buf;
}

void TestAll30Presets600FrameStability() {
    const uint32_t count = sim_engine_get_preset_count();
    Require(count == 30u, "must expose exactly 30 built-in commercial presets");

    SimEngineHandle* h = sim_engine_create(SIM_TIER_BALANCED_60, 48000);
    Require(h != nullptr, "engine creation failed");

    for (uint32_t i = 0; i < count; ++i) {
        const char* id = sim_engine_get_preset_id(i);
        Require(id != nullptr, "preset id non-null");
        Require(sim_engine_load_preset(h, id) == 0, "load preset succeeded");

        // Switch across all 4 quality tiers across presets
        const uint32_t tier = i % 4u;
        Require(sim_engine_set_quality_tier(h, tier) == 0, "set quality tier");
        const float dt = 1.0f / static_cast<float>(simbench::kTierProfiles[tier].target_fps);

        for (int f = 0; f < 600; ++f) {
            Require(sim_engine_step(h, dt) == 0, "600-frame stability step succeeded");
        }

        SimTelemetry t{};
        Require(sim_engine_get_telemetry(h, &t) == 0, "telemetry read succeeded");
        Require(t.frame_index == 600u, "600 frames stepped");
        Require(std::isfinite(t.kinetic_energy_j), "finite kinetic energy");
        Require(std::isfinite(t.potential_energy_j), "finite potential energy");
        Require(std::isfinite(t.thermal_energy_j), "finite thermal energy");
        Require(std::isfinite(t.max_temperature_k) && t.max_temperature_k <= 3500.0, "bounded temperature");
        Require(t.memory_bytes_used < simbench::kHardRamLimitBytes, "below 512 MiB hard RAM cap");
    }

    sim_engine_destroy(h);
    std::cout << "[PASS] All 30 built-in presets passed 600-frame zero-NaN/zero-Inf stability (18,000 frames total).\n";
}

void TestIdeaAOptoThermalClosedLoop() {
    SimEngineHandle* h = sim_engine_create(SIM_TIER_CINEMA_ULTRA_24, 48000);
    Require(sim_engine_load_preset(h, "cpl_solar_steam_turbine") == 0, "load solar steam turbine");

    SimTelemetry before{};
    sim_engine_get_telemetry(h, &before);

    for (int f = 0; f < 160; ++f) {
        Require(sim_engine_step(h, 1.0f / 24.0f) == 0, "step solar turbine");
    }

    SimTelemetry after{};
    sim_engine_get_telemetry(h, &after);
    Require(after.opto_thermal_injected_j > 50.0, "Idea A injected measurable optical thermal energy");
    Require(after.max_temperature_k >= 373.15, "Idea A heated water past boiling point (373.15 K)");
    Require(after.active_steam_particles > 0u, "Idea A generated rising steam phase-change particles");
    Require(after.max_temperature_k <= 3500.0, "Idea A temperature strictly clamped against runaway");

    sim_engine_destroy(h);
    std::cout << "[PASS] Idea A (Opto-Thermal Coupled Radiance) boiled water into "
              << after.active_steam_particles << " steam particles (maxT="
              << after.max_temperature_k << " K, Q=" << after.opto_thermal_injected_j << " J).\n";
}

void TestIdeaBModalAudioLimiterAndStormProtection() {
    simbench::ModalAudioSynth synth(48000);
    synth.SetTierLimits(16, 8);

    // Inject extreme 500-event collision storm including NaN and absurd impulses
    std::vector<simbench::CollisionImpulseEvent> storm;
    for (int i = 0; i < 500; ++i) {
        simbench::CollisionImpulseEvent ev;
        ev.x = static_cast<float>((i % 30) - 15);
        ev.y = 0.0f;
        ev.impulse = (i == 0) ? std::numeric_limits<float>::quiet_NaN() : 99999.0f;
        ev.mass_kg = 2.0f;
        ev.material_a = static_cast<uint8_t>(i % 7);
        storm.push_back(ev);
    }
    synth.IngestFrameCollisions(storm, 32.0f, 1.0f);

    std::vector<float> pcm(2048 * 2, 0.0f);
    const size_t rendered = synth.RenderStereo(pcm.data(), 2048);
    Require(rendered == 2048, "rendered 2048 stereo frames");

    float peak = 0.0f;
    for (float s : pcm) {
        Require(std::isfinite(s), "PCM sample must be finite");
        peak = std::max(peak, std::fabs(s));
    }
    Require(peak > 0.05f, "modal synth generated real acoustic signal");
    Require(peak <= simbench::kAudioHardLimiterPeak + 1e-5f, "PCM peak strictly <= -0.5 dBFS (0.944)");

    std::cout << "[PASS] Idea B (Modal-Acoustic Physics Synth) survived 500-collision storm + NaN input with peak="
              << peak << " <= " << simbench::kAudioHardLimiterPeak << ".\n";
}

void TestIdeaCDualGearAndThermalAndMemoryCap() {
    // 1. Dual-Gear 120 Hz Preview -> 24 Hz Cinema Ultra headless offscreen frame export
    SimEngineHandle* h = sim_engine_create(SIM_TIER_FLUID_120, 48000);
    Require(sim_engine_load_preset(h, "opt_prism_dispersion") == 0, "load prism preset");
    Require(sim_engine_step(h, 1.0f / 120.0f) == 0, "preview step at 120 Hz");

    const uint32_t w = 320;
    const uint32_t ht = 180;
    std::vector<uint8_t> rgba(static_cast<size_t>(w) * ht * 4u, 0u);
    Require(
        sim_engine_export_dual_gear_cinema_frame(h, w, ht, 12, 0, rgba.data(), rgba.size()) == 0,
        "Idea C Dual-Gear 24 Hz Cinema export succeeded"
    );
    uint64_t non_zero_rgb = 0;
    for (size_t i = 0; i < rgba.size(); i += 4) {
        if (rgba[i] > 10 || rgba[i + 1] > 10 || rgba[i + 2] > 10) {
            ++non_zero_rgb;
        }
        Require(rgba[i + 3] == 255u, "opaque alpha channel");
    }
    Require(non_zero_rgb > 1000u, "exported cinema frame contains rendered scene pixels");

    // 2. Thermal Headroom automatic downgrade (Q26:A)
    Require(sim_engine_set_quality_tier(h, SIM_TIER_FLUID_120) == 0, "set 120 Hz");
    Require(sim_engine_set_thermal_status(h, SIM_THERMAL_MODERATE) == 0, "set moderate thermal");
    SimTelemetry tm{};
    sim_engine_get_telemetry(h, &tm);
    Require(tm.thermal_downgraded == 1u, "thermal downgrade flag active");
    Require(tm.effective_tier == SIM_TIER_BALANCED_60, "120 Hz downgraded to 60 Hz at MODERATE");

    Require(sim_engine_set_thermal_status(h, SIM_THERMAL_SEVERE) == 0, "set severe thermal");
    sim_engine_get_telemetry(h, &tm);
    Require(tm.effective_tier == SIM_TIER_STUDIO_HIGH_30, "forced 30 Hz light profile at SEVERE");

    // 3. 512 MiB MemoryBudgetTracker Fail-Close guard (Q28:A)
    simbench::MemoryBudgetTracker tracker;
    Require(tracker.TryReserve(450ULL * 1024ULL * 1024ULL), "reserve 450 MiB ok");
    Require(tracker.IsSoftWarn(), "450 MiB triggers 448 MiB soft warning");
    Require(!tracker.TryReserve(100ULL * 1024ULL * 1024ULL), "exceeding 512 MiB hard cap MUST fail-close");
    tracker.Release(450ULL * 1024ULL * 1024ULL);
    Require(!tracker.IsSoftWarn(), "soft warning clears after release");

    sim_engine_destroy(h);
    std::cout << "[PASS] Idea C (Dual-Gear 24 Hz export), Thermal Headroom downgrade, and 512 MiB RAM Fail-Close verified.\n";
}

void TestSbir1ParserSecurityAndTamperRejection() {
    auto valid = BuildMinimalValidSbir1(simbench::kFlagSignedVerified | simbench::kFlagModalAudio, -9.81f);
    SimEngineHandle* h = sim_engine_create(SIM_TIER_BALANCED_60, 48000);
    Require(sim_engine_load_sbir1(h, valid.data(), valid.size()) == 0, "valid SBIR1 loads");

    // Corrupt CRC32
    auto bad_crc = valid;
    bad_crc.back() ^= 0x55u;
    Require(sim_engine_load_sbir1(h, bad_crc.data(), bad_crc.size()) != 0, "corrupt CRC32 rejected");

    // NaN gravity with recomputed CRC32 must still be rejected by finite bounds check
    auto nan_grav = BuildMinimalValidSbir1(simbench::kFlagSignedVerified, std::numeric_limits<float>::quiet_NaN());
    Require(sim_engine_load_sbir1(h, nan_grav.data(), nan_grav.size()) != 0, "NaN gravity rejected");

    // Out-of-bounds gravity > 100
    auto big_grav = BuildMinimalValidSbir1(simbench::kFlagSignedVerified, -9999.0f);
    Require(sim_engine_load_sbir1(h, big_grav.data(), big_grav.size()) != 0, "out-of-bounds gravity rejected");

    // Truncated buffer
    Require(sim_engine_load_sbir1(h, valid.data(), 16) != 0, "truncated SBIR1 rejected");

    sim_engine_destroy(h);
    std::cout << "[PASS] SBIR1 binary IR security validation (CRC32, NaN, range bounds, truncation) passed.\n";
}

void TestFix1200AgentACycle01Regressions() {
    // 1. Monotonic thermal downgrade & ClampFinite inverted/non-finite bounds [A-002..A-005]
    {
        bool downgraded = false;
        const auto cinema_base = simbench::ResolveEffectiveProfile(
            SIM_TIER_CINEMA_ULTRA_24, SIM_THERMAL_NONE, &downgraded);
        const auto cinema_sev = simbench::ResolveEffectiveProfile(
            SIM_TIER_CINEMA_ULTRA_24, SIM_THERMAL_SEVERE, &downgraded);
        Require(cinema_sev.max_particles <= cinema_base.max_particles,
                "SEVERE downgrade must not raise max_particles above requested tier");
        Require(cinema_sev.rc_cascades <= cinema_base.rc_cascades,
                "SEVERE downgrade must not raise rc_cascades above requested tier");

        const auto fluid_base = simbench::ResolveEffectiveProfile(
            SIM_TIER_FLUID_120, SIM_THERMAL_NONE, nullptr);
        const auto fluid_mod = simbench::ResolveEffectiveProfile(
            SIM_TIER_FLUID_120, SIM_THERMAL_MODERATE, &downgraded);
        Require(fluid_mod.max_particles <= fluid_base.max_particles,
                "MODERATE downgrade must not raise FLUID_120 max_particles");
        Require(fluid_mod.max_bodies <= fluid_base.max_bodies,
                "MODERATE downgrade must not raise FLUID_120 max_bodies");

        const float clamped_inv = simbench::ClampFinite(5.0f, 10.0f, 2.0f, 0.0f);
        Require(clamped_inv == 0.0f, "ClampFinite returns safe fallback on inverted lo > hi");
        const float clamped_nan = simbench::ClampFinite(std::numeric_limits<float>::quiet_NaN(), 0.0f, 1.0f, 0.5f);
        Require(clamped_nan == 0.5f, "ClampFinite returns fallback on NaN");
    }

    // 2. CRC32 null guard + SBIR1 unknown flags / duplicate ID / zero-density dynamic [A-006..A-013]
    {
        Require(simbench::ComputeCrc32Ieee(nullptr, 16) == 0u, "CRC32 null guard");

        // Unknown header flag bit (0x80) rejected
        auto bad_flag = BuildMinimalValidSbir1(0x80u, -9.81f);
        simbench::SceneBlueprint parsed;
        std::string err;
        Require(!simbench::ParseSbir1Buffer(bad_flag.data(), bad_flag.size(), &parsed, &err),
                "unknown SBIR1 header flag bit must be rejected");

        // Dynamic body with density == 0 rejected
        auto zero_dens = BuildMinimalValidSbir1(simbench::kFlagSignedVerified, -9.81f);
        // Body floats start at header(40) + 8 = 48; density is float index 8 -> offset 48 + 32 = 80
        float zero_f = 0.0f;
        std::memcpy(zero_dens.data() + 80, &zero_f, sizeof(float));
        const uint32_t new_crc = simbench::ComputeCrc32Ieee(zero_dens.data(), zero_dens.size() - 4);
        std::memcpy(zero_dens.data() + zero_dens.size() - 4, &new_crc, sizeof(uint32_t));
        Require(!simbench::ParseSbir1Buffer(zero_dens.data(), zero_dens.size(), &parsed, &err),
                "dynamic body with zero density must be rejected");
    }

    // 3. RigidWorld ice melting mass update, break_torque, and NaN/coincident explosion guards [A-014..A-028]
    {
        simbench::SceneBlueprint bp;
        bp.world_width = 32.0f;
        bp.world_height = 18.0f;
        bp.gravity_y = -9.81f;

        simbench::RigidBodyRecord ice;
        ice.id = 1;
        ice.body_type = 1;
        ice.shape_kind = 1;
        ice.material_id = 4;  // ice
        ice.x = 0.0f;
        ice.y = 0.0f;
        ice.half_w = 1.0f;
        ice.half_h = 1.0f;
        ice.density = 917.0f;
        ice.temperature_k = 320.0f;  // above melting point
        bp.bodies.push_back(ice);

        simbench::RigidBodyRecord arm;
        arm.id = 2;
        arm.body_type = 1;
        arm.shape_kind = 1;
        arm.material_id = 0;
        arm.x = 4.0f;
        arm.y = 0.0f;
        arm.omega = 25.0f;
        arm.half_w = 1.0f;
        arm.half_h = 0.3f;
        arm.density = 2000.0f;
        bp.bodies.push_back(arm);

        simbench::JointRecord weld;
        weld.id = 1;
        weld.joint_kind = 3;  // Weld
        weld.body_a = 1;
        weld.body_b = 2;
        weld.anchor_x = 2.0f;
        weld.anchor_y = 0.0f;
        weld.stiffness = 1.0f;
        weld.breakable = 1;
        weld.break_torque = 1.0f;  // tiny torque threshold -> must break under omega diff
        bp.joints.push_back(weld);

        simbench::RigidWorld rw;
        rw.LoadFromBlueprint(bp, 64);
        const float initial_mass = rw.Bodies()[0].mass;
        rw.Step(1.0f / 60.0f, 4, true, nullptr);
        Require(rw.Bodies()[0].mass < initial_mass, "melting ice must recompute reduced mass");
        Require(rw.BrokenJointCount() == 1u, "weld joint must break when torque exceeds break_torque");

        // NaN and coincident explosion must not corrupt body velocities
        rw.ApplyExplosion(std::numeric_limits<float>::quiet_NaN(), 0.0f, 5.0f, 100.0f);
        rw.ApplyExplosion(rw.Bodies()[0].x, rw.Bodies()[0].y, 5.0f, 50.0f);
        Require(std::isfinite(rw.Bodies()[0].vx) && std::isfinite(rw.Bodies()[0].vy),
                "body velocity must remain finite after NaN/coincident explosion");
    }

    // 4. OpticsGiEngine axis-parallel AABB non-intersection + directional sun + thermal incandescence [A-040..A-047]
    {
        simbench::SceneBlueprint bp;
        bp.world_width = 32.0f;
        bp.world_height = 18.0f;
        // Static opaque box sitting above y=4..6, x=-2..2
        simbench::RigidBodyRecord box;
        box.id = 1;
        box.body_type = 0;
        box.shape_kind = 1;
        box.material_id = 0;  // opaque steel
        box.x = 0.0f;
        box.y = 5.0f;
        box.half_w = 2.0f;
        box.half_h = 1.0f;
        bp.bodies.push_back(box);

        // Horizontal laser at y = 0 pointing +X (strictly misses box at y=4..6!)
        simbench::OpticalLightRecord laser;
        laser.id = 1;
        laser.light_kind = 1;
        laser.x = -10.0f;
        laser.y = 0.0f;
        laser.dir_x = 1.0f;
        laser.dir_y = 0.0f;
        laser.intensity = 10.0f;
        laser.thermal_power_w = 100.0f;
        bp.lights.push_back(laser);

        // Directional sun light
        simbench::OpticalLightRecord sun;
        sun.id = 2;
        sun.light_kind = 2;
        sun.x = 0.0f;
        sun.y = 8.0f;
        sun.dir_x = 0.0f;
        sun.dir_y = -1.0f;
        sun.intensity = 3.0f;
        bp.lights.push_back(sun);

        simbench::RigidWorld rw;
        rw.LoadFromBlueprint(bp, 64);
        simbench::FluidThermalWorld fw;
        const auto prof = simbench::ResolveEffectiveProfile(
            SIM_TIER_BALANCED_60, SIM_THERMAL_NONE, nullptr);
        fw.LoadFromBlueprint(bp, prof);
        // Inject intense heat at (6.0, -3.0) to trigger thermal incandescence GI feedback
        fw.InjectOpticalHeat(6.0f, -3.0f, 8000.0f, 0.5f);
        fw.Step(1.0f / 60.0f, prof, rw);

        simbench::OpticsGiEngine optics;
        optics.LoadFromBlueprint(bp);
        optics.Step(1.0f / 60.0f, prof, true, rw, fw);

        Require(!optics.RaySegments().empty(), "horizontal laser emitted at least one ray segment");
        Require(optics.RaySegments()[0].x1 > 10.0f,
                "axis-parallel laser at y=0 must NOT falsely hit box at y=4..6");
        float max_rad = 0.0f;
        for (const auto& cell : optics.RadianceField()) {
            Require(std::isfinite(cell.r) && std::isfinite(cell.g) && std::isfinite(cell.b),
                    "radiance field finite");
            max_rad = std::max(max_rad, cell.r);
        }
        Require(max_rad > 0.01f, "directional sun + incandescence produced positive GI radiance");
    }

    // 5. ModalAudioSynth zero-crossing voice persistence & disable reset [A-048..A-053]
    {
        simbench::ModalAudioSynth synth(48000);
        synth.SetTierLimits(8, 4);
        simbench::CollisionImpulseEvent ev;
        ev.x = 0.0f;
        ev.y = 0.0f;
        ev.impulse = 40.0f;
        ev.mass_kg = 2.0f;
        ev.material_a = 4;  // Glass chime
        synth.IngestFrameCollisions({ev}, 32.0f, 1.0f);
        std::vector<float> pcm(512 * 2, 0.0f);
        synth.RenderStereo(pcm.data(), 512);
        // Render a second buffer to confirm voice survives past zero-crossings
        std::fill(pcm.begin(), pcm.end(), 0.0f);
        synth.RenderStereo(pcm.data(), 512);
        float second_peak = 0.0f;
        for (float s : pcm) {
            second_peak = std::max(second_peak, std::fabs(s));
        }
        Require(second_peak > 1e-4f,
                "ringing glass voice must survive zero crossings instead of dying prematurely");
        synth.SetEnabled(false);
        synth.RenderStereo(pcm.data(), 512);
        Require(synth.LastPeakLinear() == 0.0f, "disabling synth clears LastPeakLinear");
    }

    // 6. C ABI input validation guards [A-067..A-074]
    {
        SimEngineHandle* h = sim_engine_create(SIM_TIER_BALANCED_60, 48000);
        Require(h != nullptr, "engine create");
        Require(sim_engine_set_thermal_status(h, 99u) != 0, "out-of-range thermal status rejected");
        Require(sim_engine_apply_touch_impulse(h, std::numeric_limits<float>::quiet_NaN(), 0.0f, 1.0f, 1.0f, 0u) != 0,
                "NaN touch impulse rejected");
        Require(sim_engine_apply_touch_impulse(h, 0.0f, 0.0f, 1.0f, 1.0f, 99u) != 0,
                "invalid tool mode rejected");
        std::vector<uint8_t> small_buf(16, 0u);
        Require(sim_engine_export_dual_gear_cinema_frame(h, 64, 64, 1, 0, small_buf.data(), small_buf.size()) != 0,
                "undersized RGBA export buffer rejected");
        Require(sim_engine_export_dual_gear_cinema_frame(h, 8192, 8192, 1, 0, small_buf.data(), small_buf.size()) != 0,
                "oversized export dimensions rejected");
        sim_engine_destroy(h);
    }

    std::cout << "[PASS] 1200 FIX Agent A Cycle 01 regression tests passed.\n";
}

}  // namespace

int main() {
    TestAll30Presets600FrameStability();
    TestIdeaAOptoThermalClosedLoop();
    TestIdeaBModalAudioLimiterAndStormProtection();
    TestIdeaCDualGearAndThermalAndMemoryCap();
    TestSbir1ParserSecurityAndTamperRejection();
    TestFix1200AgentACycle01Regressions();
    std::cout << "ALL SIM_CORE HOST TESTS PASSED.\n";
    return 0;
}
