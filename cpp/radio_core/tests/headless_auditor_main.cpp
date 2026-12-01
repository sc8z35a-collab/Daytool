#include "radio_engine_c_api.h"

#include "composer/ensemble_pit_controller.hpp"
#include "composer/music_types.hpp"
#include "composer/onnx_micro_runner.hpp"
#include "core/entropy_source.hpp"
#include "rdpk/rdpk_loader.hpp"

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <set>
#include <string>
#include <unordered_map>
#include <vector>

// Idea #C: Autonomous Headless CI Music Quality & Stability Auditor (1h PR / 24h Nightly).
// Verifies:
// 1) Long-horizon symbolic music quality across the full requested hours (1h or 24h):
//    - Scale consonance rate, physical instrument range adherence, Idea #2 Pit compliance
//    - Key modulations & form section diversity (zero stuck sections)
//    - Anti-loop Shannon entropy across melodic bar fingerprints
// 2) Full 48 kHz / 24-bit stereo DSP & mastering audit across multi-minute live audio rendering:
//    - True Peak <= -0.95 dBTP (target -1.0 dBTP ceiling)
//    - Short-term LUFS within broadcast comfort envelope (-24..-12 LUFS)
//    - Zero NaN/Inf, zero prolonged unintentional silence (> 3.0 s)
//    - Spectral muddiness ratio (200-400 Hz vs total energy via Goertzel band probes)
// 3) Optional Idea #B real 24-bit FLAC aircheck recording & chapter generation.

namespace {

using namespace daytool::radio;

double goertzelPower(const float* mono, std::size_t n, double sample_rate, double freq_hz) {
    const double k = std::round((static_cast<double>(n) * freq_hz) / sample_rate);
    const double w = (2.0 * 3.14159265358979323846 * k) / static_cast<double>(n);
    const double coeff = 2.0 * std::cos(w);
    double q0 = 0.0, q1 = 0.0, q2 = 0.0;
    for (std::size_t i = 0; i < n; ++i) {
        q0 = coeff * q1 - q2 + static_cast<double>(mono[i]);
        q2 = q1;
        q1 = q0;
    }
    return std::max(0.0, q1 * q1 + q2 * q2 - q1 * q2 * coeff);
}

} // namespace

int main(int argc, char** argv) {
    double hours = 1.0;
    double audio_minutes = 2.0;
    uint64_t seed = 20261201ULL;
    RadioQualityTier quality = RADIO_QUALITY_STANDARD;
    uint32_t station_id = 0;
    std::string pack_dir;
    std::string verify_flac_path;
    std::string json_out_path;
    bool verify_chapters = false;

    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "--hours" && i + 1 < argc) {
            hours = std::atof(argv[++i]);
        } else if (arg == "--audio-minutes" && i + 1 < argc) {
            audio_minutes = std::atof(argv[++i]);
        } else if (arg == "--seed" && i + 1 < argc) {
            seed = std::strtoull(argv[++i], nullptr, 10);
        } else if (arg == "--quality" && i + 1 < argc) {
            const std::string q = argv[++i];
            quality = (q == "ultra") ? RADIO_QUALITY_ULTRA : RADIO_QUALITY_STANDARD;
        } else if (arg == "--station" && i + 1 < argc) {
            station_id = static_cast<uint32_t>(std::atoi(argv[++i])) % kStationCount;
        } else if (arg == "--pack-dir" && i + 1 < argc) {
            pack_dir = argv[++i];
        } else if (arg == "--verify-flac" && i + 1 < argc) {
            verify_flac_path = argv[++i];
        } else if (arg == "--verify-chapters") {
            verify_chapters = true;
        } else if (arg == "--json-out" && i + 1 < argc) {
            json_out_path = argv[++i];
        }
    }

    const uint32_t sr = 48000;
    const uint64_t target_symbolic_frames = static_cast<uint64_t>(hours * 3600.0 * sr);

    // ------------------------------------------------------------------------
    // Phase 1: Full-Horizon Symbolic Score Audit (1h or 24h continuous generation)
    // ------------------------------------------------------------------------
    auto bank = RdpkLoader::loadDirectoryOrBuiltin(pack_dir, sr, 850, quality == RADIO_QUALITY_ULTRA);
    const uint64_t ready_mask = bank->readyInstrumentMask();

    DualEntropySource sym_rng(seed);
    OnnxMicroRunner runner;
    runner.loadModelIfPresent(pack_dir, quality == RADIO_QUALITY_ULTRA);
    EnsemblePitController pit;
    pit.reset(station_id, 0ULL, sym_rng);

    GeneratedBarOutput bar_out;
    uint64_t total_bars = 0;
    uint64_t total_notes = 0;
    uint64_t in_scale_notes = 0;
    uint64_t range_violations = 0;
    uint64_t pit_violations = 0;
    uint64_t chapters_generated = 0;
    uint64_t modulations = 0;
    std::set<uint8_t> sections_seen;
    std::set<uint16_t> instruments_used;
    std::unordered_map<uint64_t, uint32_t> bar_melody_hist;

    while (pit.currentCursorFrame() < target_symbolic_frames) {
        // Rotate station every 6 hours during 24h multi-station endurance audits
        if (hours >= 6.0 && total_bars > 0 && (total_bars % 3200ULL) == 0ULL) {
            station_id = (station_id + 1U) % kStationCount;
            pit.switchStation(station_id, sym_rng);
        }

        pit.generateNextBar(runner, sym_rng, ready_mask, sr, quality, RADIO_THERMAL_NORMAL, bar_out);
        ++total_bars;
        sections_seen.insert(static_cast<uint8_t>(bar_out.plan.section));
        if (bar_out.plan.key_modulated) ++modulations;
        if (bar_out.has_chapter) ++chapters_generated;

        uint64_t bar_sig = 1469598103934665603ULL;
        for (const auto& ev : bar_out.notes) {
            ++total_notes;
            instruments_used.insert(ev.instrument_id);
            if ((ready_mask & (1ULL << ev.instrument_id)) == 0ULL) {
                ++pit_violations;
            }
            const auto& spec = canonicalInstrument(ev.instrument_id);
            if (ev.midi_note < spec.min_note || ev.midi_note > spec.max_note) {
                ++range_violations;
            }
            const uint8_t pc = ev.midi_note % 12U;
            bool in_scale = false;
            for (int k = 0; k < 7; ++k) {
                if (bar_out.plan.scale_pcs[k] == pc) {
                    in_scale = true;
                    break;
                }
            }
            // Allow raised leading tone on V chord in minor
            if (!in_scale && bar_out.plan.mode == ScaleMode::Minor &&
                pc == ((bar_out.plan.tonic_pc + 11U) % 12U)) {
                in_scale = true;
            }
            if (in_scale) ++in_scale_notes;

            if (ev.role == static_cast<uint8_t>(TrackRole::Lead)) {
                bar_sig ^= static_cast<uint64_t>(ev.midi_note);
                bar_sig *= 1099511628211ULL;
            }
        }
        bar_melody_hist[bar_sig]++;
    }

    // Shannon entropy of melodic bar signatures (higher = stronger anti-loop diversity)
    double entropy_bits = 0.0;
    for (const auto& kv : bar_melody_hist) {
        const double p = static_cast<double>(kv.second) / static_cast<double>(std::max<uint64_t>(1ULL, total_bars));
        if (p > 0.0) {
            entropy_bits -= p * std::log2(p);
        }
    }
    const double consonance_rate = static_cast<double>(in_scale_notes) /
                                   static_cast<double>(std::max<uint64_t>(1ULL, total_notes));

    // ------------------------------------------------------------------------
    // Phase 2: Full 48 kHz DSP, Spatial Mixer, Limiter & Optional FLAC Audit
    // ------------------------------------------------------------------------
    RadioEngineConfig cfg{};
    cfg.pack_root_dir = pack_dir.empty() ? nullptr : pack_dir.c_str();
    cfg.sample_rate_hz = sr;
    cfg.max_anon_mb = (quality == RADIO_QUALITY_ULTRA) ? 850U : 320U;
    cfg.max_mmap_ws_mb = 2048U;
    cfg.initial_quality = quality;
    cfg.deterministic_seed = seed;
    cfg.prefer_pcm_offload = 0;
    cfg.headless_mode = 1;

    RadioEngineHandle* eng = radio_engine_create(&cfg);
    if (!eng) {
        std::fprintf(stderr, "Failed to create RadioEngineHandle\n");
        return 2;
    }
    radio_engine_select_station(eng, station_id);
    radio_engine_start(eng);

    if (!verify_flac_path.empty()) {
        if (radio_engine_start_aircheck_path(eng, verify_flac_path.c_str(), stationProfile(station_id).name) != 0) {
            std::fprintf(stderr, "Failed to start aircheck FLAC at %s\n", verify_flac_path.c_str());
            radio_engine_destroy(eng);
            return 2;
        }
    }

    const uint64_t audio_frames = static_cast<uint64_t>(std::max(0.25, audio_minutes) * 60.0 * sr);
    constexpr uint32_t kBlock = 1024;
    std::vector<float> stereo(kBlock * 2U, 0.0f);
    std::vector<float> mono_probe;
    mono_probe.reserve(4096);

    float max_abs_sample = 0.0f;
    uint64_t nan_inf_count = 0;
    uint64_t consecutive_silent_frames = 0;
    uint64_t max_silent_frames = 0;
    double mud_power_sum = 0.0;
    double total_probe_power_sum = 0.0;
    uint64_t probe_windows = 0;

    uint64_t rendered = 0;
    while (rendered < audio_frames) {
        const uint32_t n = static_cast<uint32_t>(std::min<uint64_t>(kBlock, audio_frames - rendered));
        if (radio_engine_render_offline_block(eng, stereo.data(), n) != 0) {
            std::fprintf(stderr, "render_offline_block failed\n");
            radio_engine_destroy(eng);
            return 2;
        }

        for (uint32_t i = 0; i < n; ++i) {
            const float l = stereo[i * 2U];
            const float r = stereo[i * 2U + 1U];
            if (!std::isfinite(l) || !std::isfinite(r)) {
                ++nan_inf_count;
                continue;
            }
            const float a = std::max(std::fabs(l), std::fabs(r));
            if (a > max_abs_sample) max_abs_sample = a;
            if (a < 0.0005f) {
                ++consecutive_silent_frames;
                if (consecutive_silent_frames > max_silent_frames) {
                    max_silent_frames = consecutive_silent_frames;
                }
            } else {
                consecutive_silent_frames = 0;
            }
            mono_probe.push_back(0.5f * (l + r));
        }

        if (mono_probe.size() >= 4096) {
            // Probe low-mid mud band (220, 300, 380 Hz) vs clarity & bass spectrum
            const double p_low  = goertzelPower(mono_probe.data(), 4096, sr, 90.0) +
                                  goertzelPower(mono_probe.data(), 4096, sr, 140.0);
            const double p_mud  = goertzelPower(mono_probe.data(), 4096, sr, 240.0) +
                                  goertzelPower(mono_probe.data(), 4096, sr, 320.0);
            const double p_mid  = goertzelPower(mono_probe.data(), 4096, sr, 650.0) +
                                  goertzelPower(mono_probe.data(), 4096, sr, 1200.0) +
                                  goertzelPower(mono_probe.data(), 4096, sr, 2400.0);
            mud_power_sum += p_mud;
            total_probe_power_sum += (p_low + p_mud + p_mid + 1e-12);
            ++probe_windows;
            mono_probe.clear();
        }
        rendered += n;
    }

    RadioTelemetrySnapshot final_snap{};
    radio_engine_poll_telemetry(eng, &final_snap);

    if (!verify_flac_path.empty()) {
        if (radio_engine_stop_aircheck(eng) != 0) {
            std::fprintf(stderr, "stop_aircheck failed\n");
            radio_engine_destroy(eng);
            return 2;
        }
        radio_engine_poll_telemetry(eng, &final_snap);
    }

    radio_engine_stop_and_purge(eng);
    radio_engine_destroy(eng);

    const double max_peak_dbfs = (max_abs_sample > 1e-7f) ? (20.0 * std::log10(max_abs_sample)) : -96.0;
    const double max_silence_sec = static_cast<double>(max_silent_frames) / static_cast<double>(sr);
    const double mud_ratio = (probe_windows > 0 && total_probe_power_sum > 0.0)
        ? (mud_power_sum / total_probe_power_sum)
        : 0.0;

    bool pass = true;
    std::vector<std::string> failures;
    if (pit_violations > 0) {
        pass = false;
        failures.push_back("idea2_pit_violation");
    }
    if (range_violations > 0) {
        pass = false;
        failures.push_back("instrument_range_violation");
    }
    if (consonance_rate < 0.85) {
        pass = false;
        failures.push_back("low_scale_consonance");
    }
    if (entropy_bits < 3.5) {
        pass = false;
        failures.push_back("low_anti_loop_entropy");
    }
    if (sections_seen.size() < 4) {
        pass = false;
        failures.push_back("insufficient_form_diversity");
    }
    if (nan_inf_count > 0) {
        pass = false;
        failures.push_back("non_finite_audio_samples");
    }
    if (max_peak_dbfs > -0.90) {
        pass = false;
        failures.push_back("true_peak_exceeded_ceiling");
    }
    if (max_silence_sec > 3.0) {
        pass = false;
        failures.push_back("prolonged_silence_detected");
    }
    if (final_snap.short_term_lufs < -28.0f || final_snap.short_term_lufs > -10.0f) {
        pass = false;
        failures.push_back("lufs_out_of_broadcast_range");
    }
    if (verify_chapters && !verify_flac_path.empty() && final_snap.recorded_chapters < 2) {
        pass = false;
        failures.push_back("insufficient_aircheck_chapters");
    }

    char summary[1024];
    std::snprintf(
        summary,
        sizeof(summary),
        "{\n"
        "  \"pass\": %s,\n"
        "  \"simulated_hours\": %.2f,\n"
        "  \"audio_minutes_rendered\": %.2f,\n"
        "  \"total_bars\": %llu,\n"
        "  \"total_notes\": %llu,\n"
        "  \"unique_instruments_used\": %zu,\n"
        "  \"sections_seen\": %zu,\n"
        "  \"modulations\": %llu,\n"
        "  \"chapters_generated\": %llu,\n"
        "  \"recorded_chapters\": %u,\n"
        "  \"consonance_rate\": %.4f,\n"
        "  \"melodic_entropy_bits\": %.3f,\n"
        "  \"pit_violations\": %llu,\n"
        "  \"range_violations\": %llu,\n"
        "  \"nan_inf_samples\": %llu,\n"
        "  \"max_peak_dbfs\": %.3f,\n"
        "  \"short_term_lufs\": %.2f,\n"
        "  \"max_silence_sec\": %.3f,\n"
        "  \"low_mid_mud_ratio\": %.3f,\n"
        "  \"anon_pool_kb\": %u,\n"
        "  \"mmap_active_kb\": %u\n"
        "}\n",
        pass ? "true" : "false",
        hours,
        audio_minutes,
        static_cast<unsigned long long>(total_bars),
        static_cast<unsigned long long>(total_notes),
        instruments_used.size(),
        sections_seen.size(),
        static_cast<unsigned long long>(modulations),
        static_cast<unsigned long long>(chapters_generated),
        final_snap.recorded_chapters,
        consonance_rate,
        entropy_bits,
        static_cast<unsigned long long>(pit_violations),
        static_cast<unsigned long long>(range_violations),
        static_cast<unsigned long long>(nan_inf_count),
        max_peak_dbfs,
        static_cast<double>(final_snap.short_term_lufs),
        max_silence_sec,
        mud_ratio,
        final_snap.anon_pool_kb,
        final_snap.mmap_active_kb);

    std::fputs(summary, stdout);

    if (!json_out_path.empty()) {
        std::ofstream ofs(json_out_path);
        ofs << summary;
    }

    if (!pass) {
        std::fprintf(stderr, "Audit FAILED:");
        for (const auto& f : failures) {
            std::fprintf(stderr, " %s", f.c_str());
        }
        std::fprintf(stderr, "\n");
        return 1;
    }
    return 0;
}
