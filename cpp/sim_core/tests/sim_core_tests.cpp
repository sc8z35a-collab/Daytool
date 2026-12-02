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

}  // namespace

int main() {
    TestAll30Presets600FrameStability();
    TestIdeaAOptoThermalClosedLoop();
    TestIdeaBModalAudioLimiterAndStormProtection();
    TestIdeaCDualGearAndThermalAndMemoryCap();
    TestSbir1ParserSecurityAndTamperRejection();
    std::cout << "ALL SIM_CORE HOST TESTS PASSED.\n";
    return 0;
}
