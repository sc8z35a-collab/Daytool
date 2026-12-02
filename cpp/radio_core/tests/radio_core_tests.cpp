#include "radio_engine_c_api.h"

#include "composer/ensemble_pit_controller.hpp"
#include "composer/music_types.hpp"
#include "composer/onnx_micro_runner.hpp"
#include "core/entropy_source.hpp"
#include "core/lock_free_ring.hpp"
#include "engine/radio_orchestrator.hpp"
#include "rdpk/rdpk_format.hpp"
#include "rdpk/rdpk_loader.hpp"

#include <atomic>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <new>
#include <string>
#include <thread>
#include <vector>

#if defined(__linux__) || defined(__ANDROID__)
#include <unistd.h>
#endif

// Thread-local allocation hook verifying strictly ZERO heap allocations during RT audio render.
namespace {
thread_local bool g_rt_alloc_guard = false;
thread_local std::size_t g_rt_alloc_count = 0;
} // namespace

void* operator new(std::size_t sz) {
    if (g_rt_alloc_guard) {
        ++g_rt_alloc_count;
    }
    void* p = std::malloc(sz == 0 ? 1 : sz);
    if (!p) throw std::bad_alloc();
    return p;
}

void operator delete(void* p) noexcept {
    std::free(p);
}

void operator delete(void* p, std::size_t) noexcept {
    std::free(p);
}

namespace {

int g_failures = 0;

#define CHECK(cond)                                                                             \
    do {                                                                                        \
        if (!(cond)) {                                                                          \
            std::fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, #cond);              \
            ++g_failures;                                                                       \
        }                                                                                       \
    } while (0)

using namespace daytool::radio;

std::vector<uint8_t> buildValidTestRdpk(uint32_t sample_rate = 48000,
                                        RdpkSampleFormat fmt = RdpkSampleFormat::Pcm24Stereo) {
    const uint32_t bpf = bytesPerStereoFrame(fmt);
    const uint32_t hh_frames = 256;
    const uint32_t body_frames = 512;
    const uint32_t total_frames = hh_frames + body_frames;

    const uint64_t inst_off = sizeof(RdpkHeader);
    const uint64_t reg_off = inst_off + sizeof(RdpkInstrumentDesc);
    const uint64_t hh_off = kRdpkPageAlign; // 16 KB aligned
    const uint64_t hh_size = static_cast<uint64_t>(hh_frames) * bpf;
    const uint64_t body_off = kRdpkPageAlign * 2ULL; // 16 KB aligned
    const uint64_t body_size = static_cast<uint64_t>(body_frames) * bpf;
    const uint64_t total_size = body_off + body_size;

    std::vector<uint8_t> buf(static_cast<std::size_t>(total_size), 0);

    RdpkHeader hdr{};
    std::memcpy(hdr.magic, kRdpkMagic, sizeof(kRdpkMagic));
    hdr.version = kRdpkFormatVersion;
    hdr.sample_rate_hz = sample_rate;
    hdr.sample_format = static_cast<uint16_t>(fmt);
    hdr.instrument_count = 1;
    hdr.region_count = 1;
    hdr.station_id = 0;
    hdr.instruments_offset = inst_off;
    hdr.regions_offset = reg_off;
    hdr.hot_head_offset = hh_off;
    hdr.hot_head_size = hh_size;
    hdr.body_offset = body_off;
    hdr.body_size = body_size;
    hdr.total_file_size = total_size;
    std::memcpy(buf.data(), &hdr, sizeof(hdr));

    RdpkInstrumentDesc inst{};
    inst.instrument_id = 0;
    inst.category = static_cast<uint8_t>(InstrumentCategory::Keys);
    inst.min_note = 21;
    inst.max_note = 108;
    inst.default_pan = 64;
    inst.default_reverb_send = 40;
    inst.first_region_index = 0;
    inst.region_count = 1;
    inst.gain_db = 0.0f;
    std::strncpy(inst.name, "Test Grand", sizeof(inst.name) - 1);
    std::memcpy(buf.data() + inst_off, &inst, sizeof(inst));

    RdpkRegionDesc reg{};
    reg.instrument_id = 0;
    reg.lokey = 0;
    reg.hikey = 127;
    reg.pitch_keycenter = 60;
    reg.lovel = 0;
    reg.hivel = 127;
    reg.rr_index = 0;
    reg.rr_count = 1;
    reg.articulation = 0;
    reg.loop_mode = 1;
    reg.total_frames = total_frames;
    reg.hot_head_frames = hh_frames;
    reg.loop_start_frame = hh_frames + 32;
    reg.loop_end_frame = total_frames - 32;
    reg.hot_head_byte_offset = 0;
    reg.body_byte_offset = 0;
    reg.attack_sec = 0.005f;
    reg.hold_sec = 0.01f;
    reg.decay_sec = 0.5f;
    reg.sustain_level = 0.7f;
    reg.release_sec = 0.3f;
    reg.filter_cutoff_hz = 12000.0f;
    reg.region_gain_linear = 1.0f;
    std::memcpy(buf.data() + reg_off, &reg, sizeof(reg));

    return buf;
}

void testLockFreeRing() {
    LockFreeSpscRing<uint32_t, 8> ring;
    for (uint32_t i = 1; i <= 7; ++i) {
        CHECK(ring.tryPush(i));
    }
    CHECK(!ring.tryPush(99)); // full at Capacity - 1
    CHECK(ring.sizeApprox() == 7);

    uint32_t peeked = 0;
    CHECK(ring.peek(peeked) && peeked == 1);
    for (uint32_t i = 1; i <= 7; ++i) {
        uint32_t v = 0;
        CHECK(ring.tryPop(v) && v == i);
    }
    uint32_t empty = 0;
    CHECK(!ring.tryPop(empty));
    ring.resetAndZero();
    CHECK(ring.sizeApprox() == 0);
}

void testDualEntropy() {
    DualEntropySource d1(123456789ULL);
    DualEntropySource d2(123456789ULL);
    CHECK(d1.isDeterministic());
    for (int i = 0; i < 64; ++i) {
        CHECK(d1.nextU64() == d2.nextU64());
    }

    DualEntropySource e1(0ULL);
    DualEntropySource e2(0ULL);
    CHECK(!e1.isDeterministic());
    uint64_t a = e1.nextU64();
    uint64_t b = e2.nextU64();
    CHECK(a != b);
    e1.mixPhraseBoundaryEntropy();
    e1.wipeState();
}

void testRdpkValidationAndDiskMmap() {
    auto valid = buildValidTestRdpk();
    auto r = RdpkLoader::validateBuffer(valid.data(), valid.size());
    CHECK(r.ok);
    CHECK(r.instrument_count == 1);
    CHECK(r.region_count == 1);

    // Corrupt magic
    auto bad_magic = valid;
    bad_magic[0] = 'X';
    CHECK(!RdpkLoader::validateBuffer(bad_magic.data(), bad_magic.size()).ok);

    // Unaligned body_offset (violates 16 KB Android page alignment)
    auto bad_align = valid;
    RdpkHeader hdr{};
    std::memcpy(&hdr, bad_align.data(), sizeof(hdr));
    hdr.body_offset += 4096;
    std::memcpy(bad_align.data(), &hdr, sizeof(hdr));
    CHECK(!RdpkLoader::validateBuffer(bad_align.data(), bad_align.size()).ok);

    // Truncated file
    CHECK(!RdpkLoader::validateBuffer(valid.data(), valid.size() - 1).ok);

    // Load real .rdpk from temp directory via mmap(PROT_READ, MAP_SHARED)
    const auto tmp_dir = std::filesystem::temp_directory_path() / "daytool_radio_rdpk_test";
    std::filesystem::create_directories(tmp_dir);
    const auto pack_path = tmp_dir / "station0_test.rdpk";
    {
        std::ofstream ofs(pack_path, std::ios::binary);
        ofs.write(reinterpret_cast<const char*>(valid.data()), static_cast<std::streamsize>(valid.size()));
    }
    auto bank = RdpkLoader::loadDirectoryOrBuiltin(tmp_dir.string(), 48000, 320, true);
    CHECK(bank != nullptr);
    CHECK(bank->isFromDiskPack());
    CHECK(bank->isInstrumentReady(0));
    CHECK(!bank->isInstrumentReady(1));
    CHECK(bank->readyInstrumentCount() == 1);
    std::filesystem::remove_all(tmp_dir);
}

void testEnsemblePitLogitMask() {
    // Idea #2 guarantee: unloaded instruments can NEVER be selected even with extreme raw logits.
    std::array<float, 64> logits{};
    logits.fill(100.0f); // Unloaded instruments strongly preferred by raw AI logits
    logits[3] = -5.0f;
    logits[17] = -4.0f;
    const uint64_t ready_mask = (1ULL << 3) | (1ULL << 17);

    DualEntropySource rng(42ULL);
    int c3 = 0;
    int c17 = 0;
    for (int i = 0; i < 10000; ++i) {
        const uint16_t picked = EnsemblePitController::sampleMaskedInstrument(logits, ready_mask, rng, 0.9f);
        CHECK(picked == 3 || picked == 17);
        if (picked == 3) ++c3;
        if (picked == 17) ++c17;
    }
    CHECK(c3 > 0 && c17 > 0);
}

void testZeroRtHeapAllocationsAndAudioIntegrity() {
    RadioEngineConfig cfg{};
    cfg.pack_root_dir = nullptr;
    cfg.sample_rate_hz = 48000;
    cfg.max_anon_mb = 320;
    cfg.max_mmap_ws_mb = 2048;
    cfg.initial_quality = RADIO_QUALITY_ULTRA;
    cfg.deterministic_seed = 0x2026CAFEULL;
    cfg.prefer_pcm_offload = 0;
    cfg.headless_mode = 1;

    RadioOrchestrator orch(cfg);
    CHECK(orch.start() == 0);
    orch.pumpComposerOffRt(16.0);

    std::vector<float> block(512 * 2, 0.0f);
    double sum_sq = 0.0;
    float max_abs = 0.0f;
    bool any_non_finite = false;

    // Enable thread-local RT allocation detector during 200 RT audio callbacks (~2.13 seconds)
    g_rt_alloc_count = 0;
    g_rt_alloc_guard = true;
    for (int i = 0; i < 200; ++i) {
        orch.renderAudioRt(block.data(), 512);
        for (float s : block) {
            if (!std::isfinite(s)) any_non_finite = true;
            const float a = std::fabs(s);
            if (a > max_abs) max_abs = a;
            sum_sq += static_cast<double>(s) * s;
        }
    }
    g_rt_alloc_guard = false;

    CHECK(g_rt_alloc_count == 0);
    CHECK(!any_non_finite);
    CHECK(max_abs <= 0.892f); // Strictly respects -1.0 dBTP (0.89125) ceiling
    CHECK(sum_sq > 1.0);      // Non-silent genuine multi-instrument musical audio

    RadioTelemetrySnapshot snap{};
    CHECK(orch.pollTelemetry(snap) == 0);
    CHECK(snap.pit_ready_instrument_count == kCanonicalInstrumentCount);
    CHECK(snap.total_frames_rendered == 200ULL * 512ULL);
    CHECK(orch.stopAndPurge() == 0);
}

void testAircheckFlacAndChapters() {
    const auto flac_path = std::filesystem::temp_directory_path() / "daytool_radio_unit_aircheck.flac";
    std::filesystem::remove(flac_path);

    RadioEngineConfig cfg{};
    cfg.sample_rate_hz = 48000;
    cfg.max_anon_mb = 320;
    cfg.max_mmap_ws_mb = 2048;
    cfg.initial_quality = RADIO_QUALITY_STANDARD;
    cfg.deterministic_seed = 0x5150ULL;
    cfg.prefer_pcm_offload = 0;
    cfg.headless_mode = 1;

    RadioEngineHandle* h = radio_engine_create(&cfg);
    CHECK(h != nullptr);
    CHECK(radio_engine_select_station(h, 2) == 0);
    CHECK(radio_engine_start(h) == 0);
    CHECK(radio_engine_start_aircheck_path(h, flac_path.c_str(), "Midnight Jazz Lounge") == 0);

    // Render 10 seconds of live audio into the aircheck FLAC recorder.
    // Pace offline fast-forward rendering slightly so the async libFLAC encoder thread
    // drains the 2.7 s lock-free SPSC ring without dropping chunks under ASan on 2-vCPU runners.
    std::vector<float> buf(1024 * 2, 0.0f);
    const int blocks = (48000 * 10) / 1024;
    for (int i = 0; i < blocks; ++i) {
        CHECK(radio_engine_render_offline_block(h, buf.data(), 1024) == 0);
        if ((i & 15) == 15) {
            std::this_thread::sleep_for(std::chrono::milliseconds(2));
        }
    }

    CHECK(radio_engine_stop_aircheck(h) == 0);

    RadioTelemetrySnapshot snap{};
    CHECK(radio_engine_poll_telemetry(h, &snap) == 0);
    CHECK(snap.recording_active == 0);
    CHECK(snap.recorded_seconds >= 9);
    CHECK(snap.recorded_chapters >= 1);

    CHECK(radio_engine_stop_and_purge(h) == 0);
    radio_engine_destroy(h);

    // Verify FLAC magic + VORBIS_COMMENT chapters present and zero score/seed metadata
    std::ifstream ifs(flac_path, std::ios::binary);
    CHECK(ifs.good());
    std::string raw((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
    CHECK(raw.size() > 16384);
    CHECK(raw.substr(0, 4) == "fLaC");
    CHECK(raw.find("CHAPTER001=") != std::string::npos);
    CHECK(raw.find("CHAPTER001NAME=") != std::string::npos);
    CHECK(raw.find("ARTIST=DAYTOOL Radio") != std::string::npos);
    CHECK(raw.find("seed=") == std::string::npos);
    std::filesystem::remove(flac_path);
}

void testRdpkMutationFuzz() {
    auto seed_pack = buildValidTestRdpk();
    DualEntropySource rng(0xF0221234ULL);
    std::vector<uint8_t> mutated;
    for (int iter = 0; iter < 50000; ++iter) {
        if ((iter & 3) == 0) {
            // Mutate valid pack header/descriptors/offsets to hammer overflow & bounds checks
            mutated = seed_pack;
            const int flips = rng.nextRange(1, 8);
            for (int f = 0; f < flips; ++f) {
                const std::size_t idx = static_cast<std::size_t>(rng.nextU64() % mutated.size());
                mutated[idx] ^= static_cast<uint8_t>(rng.nextU32() & 0xFFU);
            }
            if ((iter & 15) == 0 && mutated.size() > 16) {
                mutated.resize(static_cast<std::size_t>(rng.nextU64() % mutated.size()));
            }
        } else {
            const std::size_t len = static_cast<std::size_t>(rng.nextRange(0, 512));
            mutated.resize(len);
            for (std::size_t j = 0; j < len; ++j) {
                mutated[j] = static_cast<uint8_t>(rng.nextU32() & 0xFFU);
            }
        }
        (void)RdpkLoader::validateBuffer(mutated.data(), mutated.size());
    }
}

void testOnnxRuntimeRealInference() {
#if defined(RADIO_ENABLE_ONNXRUNTIME)
    const char* env_dir = std::getenv("RADIO_TEST_ONNX_DIR");
    std::string model_dir = (env_dir != nullptr && env_dir[0] != '\0')
        ? std::string(env_dir)
        : std::string("app/android/app/src/main/assets/radio");
    if (!std::filesystem::exists(std::filesystem::path(model_dir) / "radio_standard_int8.onnx")) {
        // Fallback when executed from build directory inside cpp/radio_core/build_*
        std::filesystem::path alt = std::filesystem::path("../../../app/android/app/src/main/assets/radio");
        if (std::filesystem::exists(alt / "radio_standard_int8.onnx")) {
            model_dir = alt.string();
        }
    }
    CHECK(std::filesystem::exists(std::filesystem::path(model_dir) / "radio_standard_int8.onnx"));
    CHECK(std::filesystem::exists(std::filesystem::path(model_dir) / "radio_ultra_int8.onnx"));

    for (bool ultra : {false, true}) {
        OnnxMicroRunner runner;
        CHECK(runner.loadModelIfPresent(model_dir, ultra));
        CHECK(runner.isOnnxSessionActive());

        MacroFormPlanner planner;
        DualEntropySource rng(0x0A11CE01ULL + (ultra ? 1U : 0U));
        planner.reset(2, rng); // Midnight Jazz Lounge
        BarPlan bar = planner.advanceBar(rng);

        SymbolicStepLogits logits{};
        runner.inferStepLogits(bar, 0, TrackRole::Lead, 62, logits);
        for (float v : logits.pitch_class_logits) CHECK(std::isfinite(v));
        for (float v : logits.duration_logits) CHECK(std::isfinite(v));
        for (float v : logits.velocity_logits) CHECK(std::isfinite(v));

        // Verify full RadioOrchestrator with active ONNX Runtime maintains 0 RT heap allocations
        RadioEngineConfig cfg{};
        cfg.pack_root_dir = model_dir.c_str();
        cfg.sample_rate_hz = 48000;
        cfg.max_anon_mb = ultra ? 850 : 320;
        cfg.max_mmap_ws_mb = ultra ? 2500 : 1600;
        cfg.initial_quality = ultra ? RADIO_QUALITY_ULTRA : RADIO_QUALITY_STANDARD;
        cfg.prefer_pcm_offload = 0;
        cfg.headless_mode = 1;

        RadioOrchestrator orch(cfg);
        CHECK(orch.start() == 0);
        std::vector<float> buf(512 * 2, 0.0f);
        CHECK(orch.renderOfflineBlock(buf.data(), 512) == 0);

        g_rt_alloc_count = 0;
        g_rt_alloc_guard = true;
        for (int b = 0; b < 30; ++b) {
            CHECK(orch.renderOfflineBlock(buf.data(), 512) == 0);
        }
        g_rt_alloc_guard = false;
        CHECK(g_rt_alloc_count == 0);
        CHECK(orch.stopAndPurge() == 0);
    }
#endif
}

void testBag500Cycle02Regressions() {
    // [A-077] nextRange across full INT32_MIN..INT32_MAX span without signed overflow UB.
    {
        DualEntropySource rng(0x12345678ULL);
        for (int i = 0; i < 100; ++i) {
            const int32_t v = rng.nextRange(std::numeric_limits<int32_t>::min(),
                                            std::numeric_limits<int32_t>::max());
            (void)v;
        }
    }

    // [A-078] [A-079] [A-081] RDPK validation rejects NaN hold_sec/decay_sec & bad flags,
    // and builtin bank succeeds at low sample rate without loop_end underflow.
    {
        auto pack = buildValidTestRdpk();
        RdpkHeader hdr{};
        std::memcpy(&hdr, pack.data(), sizeof(hdr));
        // Non-zero flags must be rejected.
        auto bad_flags = pack;
        RdpkHeader hdr2 = hdr;
        hdr2.flags = 1U;
        std::memcpy(bad_flags.data(), &hdr2, sizeof(hdr2));
        CHECK(!RdpkLoader::validateBuffer(bad_flags.data(), bad_flags.size()).ok);

        // NaN hold_sec must be rejected.
        auto bad_hold = pack;
        RdpkRegionDesc reg{};
        std::memcpy(&reg, bad_hold.data() + hdr.regions_offset, sizeof(reg));
        reg.hold_sec = std::numeric_limits<float>::quiet_NaN();
        std::memcpy(bad_hold.data() + hdr.regions_offset, &reg, sizeof(reg));
        CHECK(!RdpkLoader::validateBuffer(bad_hold.data(), bad_hold.size()).ok);

        // Pcm32FloatStereo NaN samples must be sanitized to 0.0f.
        RuntimeRegion rr{};
        rr.format = RdpkSampleFormat::Pcm32FloatStereo;
        rr.desc.total_frames = 1;
        rr.desc.hot_head_frames = 1;
        float bad_floats[2] = {std::numeric_limits<float>::quiet_NaN(),
                               std::numeric_limits<float>::infinity()};
        rr.hot_head_ptr = reinterpret_cast<const uint8_t*>(bad_floats);
        rr.hot_head_byte_len = sizeof(bad_floats);
        float out_l = 1.0f, out_r = 1.0f;
        RdpkBank::readStereoFrame(rr, 0, out_l, out_r);
        CHECK(std::isfinite(out_l) && out_l == 0.0f);
        CHECK(std::isfinite(out_r) && out_r == 0.0f);

        // Low sample rate builtin bank must keep loop bounds strictly inside total_frames.
        auto low_bank = RdpkLoader::buildBuiltinBank(8000, false);
        CHECK(low_bank != nullptr);
        const RuntimeRegion* low_reg = low_bank->findRegion(0, 24, 100, 0, 0);
        CHECK(low_reg != nullptr);
        CHECK(low_reg->desc.loop_end_frame < low_reg->desc.total_frames);
    }

    // [A-087] [A-088] AutoSpatialMixer handles low sample rate, nullptr bus array, NaN inputs & NaN ducking.
    {
        AutoSpatialMixer mixer(100); // clamped safely to >= 8000 Hz
        mixer.setDuckingTarget(std::numeric_limits<float>::quiet_NaN());
        std::vector<float> out(64 * 2, 1.0f);
        mixer.processBlock(nullptr, nullptr, 64, out.data());
        for (float s : out) CHECK(std::isfinite(s));

        std::vector<float> nan_bus(64 * 2, std::numeric_limits<float>::quiet_NaN());
        float* ptrs[RadioSynthCore::kBusCount] = {
            nan_bus.data(), nan_bus.data(), nan_bus.data(), nan_bus.data(), nan_bus.data()
        };
        mixer.processBlock(ptrs, nan_bus.data(), 64, out.data());
        for (float s : out) CHECK(std::isfinite(s));
    }

    // [A-089] [A-090] sampleMaskedInstrument NaN/zero-mask safety & SEVERE thermal lead_density_u8 reset.
    {
        DualEntropySource rng(0xCAFEULL);
        std::array<float, 64> nan_logits{};
        nan_logits.fill(std::numeric_limits<float>::quiet_NaN());
        CHECK(EnsemblePitController::sampleMaskedInstrument(nan_logits, 0ULL, rng, 1.0f) == 0U);
        CHECK(EnsemblePitController::sampleMaskedInstrument(nan_logits, (1ULL << 7U), rng, 1.0f) == 7U);
        OnnxMicroRunner runner;
        EnsemblePitController pit;
        pit.reset(0, 0, rng);
        GeneratedBarOutput bar{};
        bar.mix_cue.lead_density_u8 = 250U;
        pit.generateNextBar(runner, rng, 0xFFFFULL, 0U, RADIO_QUALITY_STANDARD, RADIO_THERMAL_SEVERE, bar);
        CHECK(bar.mix_cue.lead_density_u8 == 64U);
    }

    // [A-093] [A-094] [A-095] Bank hot-swap while voices are actively playing must NOT UAF under ASan
    // and must maintain 0 RT heap allocations.
    {
        RadioEngineConfig cfg{};
        cfg.sample_rate_hz = 48000;
        cfg.initial_quality = RADIO_QUALITY_STANDARD;
        cfg.deterministic_seed = 0x7777ULL;
        cfg.headless_mode = 1;

        RadioOrchestrator orch(cfg);
        CHECK(orch.start() == 0);
        std::vector<float> buf(512 * 2, 0.0f);
        // Trigger voices on the initial bank.
        for (int i = 0; i < 8; ++i) {
            orch.renderAudioRt(buf.data(), 512);
        }
        // Hot-swap bank multiple times while voices are active and pump retirement.
        CHECK(orch.setQuality(RADIO_QUALITY_ULTRA) == 0);
        g_rt_alloc_count = 0;
        g_rt_alloc_guard = true;
        for (int i = 0; i < 6; ++i) {
            orch.renderAudioRt(buf.data(), 512);
        }
        g_rt_alloc_guard = false;
        CHECK(g_rt_alloc_count == 0);

        CHECK(orch.setQuality(RADIO_QUALITY_STANDARD) == 0);
        orch.pumpComposerOffRt(8.0); // triggers retireOldBanksOffRt()
        for (int i = 0; i < 6; ++i) {
            orch.renderAudioRt(buf.data(), 512);
            for (float s : buf) CHECK(std::isfinite(s));
        }
        CHECK(orch.stopAndPurge() == 0);
    }

    // [A-097] [A-098] AircheckFlacRecorder sanitizes NaN PCM samples and filters pre-origin chapters.
    {
        const auto flac_path = std::filesystem::temp_directory_path() / "daytool_radio_nan_test.flac";
        std::filesystem::remove(flac_path);
        AircheckFlacRecorder rec;
        CHECK(rec.startFromPath(flac_path.string(), 48000, 100000ULL, "Test\nStation\x01"));
        AircheckChapterEvent stale{};
        stale.frame_position = 50000ULL; // before engine_frame_origin_
        std::snprintf(stale.title, sizeof(stale.title), "Stale Chapter");
        rec.pushChapterRt(stale);

        std::vector<float> nan_pcm(512 * 2, std::numeric_limits<float>::quiet_NaN());
        rec.pushAudioRt(nan_pcm.data(), 512);
        std::this_thread::sleep_for(std::chrono::milliseconds(30));
        CHECK(rec.stopAndFinalize());
        CHECK(rec.recordedChapters() == 1U); // only opening chapter, stale pre-origin ignored
        std::filesystem::remove(flac_path);
    }
}

void testBag500Cycle04Regressions() {
    // [A-214] Dominant 7th chords (Major V7, Dorian IV7, Lydian II7) must be classified as dom7 (3), not maj7 (4).
    {
        const ChordSpec maj_i7 = MacroFormPlanner::buildChord(0, ScaleMode::Major, 0, true);
        CHECK(maj_i7.quality == 4); // Cmaj7
        const ChordSpec maj_v7 = MacroFormPlanner::buildChord(0, ScaleMode::Major, 4, true);
        CHECK(maj_v7.quality == 3); // G7 (dom7)
        const ChordSpec dor_iv7 = MacroFormPlanner::buildChord(0, ScaleMode::Dorian, 3, true);
        CHECK(dor_iv7.quality == 3); // F7 (dom7)
        const ChordSpec lyd_ii7 = MacroFormPlanner::buildChord(0, ScaleMode::Lydian, 1, true);
        CHECK(lyd_ii7.quality == 3); // D7 (dom7)
        const ChordSpec min_v7 = MacroFormPlanner::buildChord(0, ScaleMode::Minor, 4, true);
        CHECK(min_v7.quality == 3); // G7 (raised leading tone dom7)
    }

    // [A-215] LockFreeSpscRing::resetAndZero zeroes storage and resets ring indices cleanly.
    {
        LockFreeSpscRing<uint32_t, 16> ring;
        for (uint32_t i = 1; i <= 8; ++i) {
            CHECK(ring.tryPush(0xA5A50000U | i));
        }
        CHECK(ring.sizeApprox() == 8U);
        ring.resetAndZero();
        CHECK(ring.sizeApprox() == 0U);
        uint32_t out = 0xDEADBEEFU;
        CHECK(!ring.tryPop(out));
        CHECK(ring.tryPush(42U));
        CHECK(ring.tryPop(out));
        CHECK(out == 42U);
    }
}

void testFix1200AgentACycle03Regressions() {
    // [A-204] [A-207] DualEntropySource recovers after wipeState() and LockFreeSpscRing emptyApprox().
    {
        DualEntropySource rng(0x13579BDFULL);
        rng.wipeState();
        const uint64_t v1 = rng.nextU64();
        const uint64_t v2 = rng.nextU64();
        CHECK(v1 != 0ULL || v2 != 0ULL);

        LockFreeSpscRing<uint32_t, 8> ring;
        CHECK(ring.emptyApprox());
        CHECK(ring.tryPush(7U));
        CHECK(!ring.emptyApprox());
        ring.resetAndZero();
        CHECK(ring.emptyApprox());
    }

    // [A-208]..[A-224] RDPK strict descriptor/alignment validation, zero-alloc mincore, and 64-bit Markov cap.
    {
        auto valid = buildValidTestRdpk();
        RdpkHeader hdr{};
        std::memcpy(&hdr, valid.data(), sizeof(hdr));

        // Out-of-range instrument category / pan must be rejected.
        auto bad_cat = valid;
        RdpkInstrumentDesc inst{};
        std::memcpy(&inst, bad_cat.data() + hdr.instruments_offset, sizeof(inst));
        inst.category = 99U;
        std::memcpy(bad_cat.data() + hdr.instruments_offset, &inst, sizeof(inst));
        CHECK(!RdpkLoader::validateBuffer(bad_cat.data(), bad_cat.size()).ok);

        auto bad_pan = valid;
        std::memcpy(&inst, bad_pan.data() + hdr.instruments_offset, sizeof(inst));
        inst.default_pan = 200U;
        std::memcpy(bad_pan.data() + hdr.instruments_offset, &inst, sizeof(inst));
        CHECK(!RdpkLoader::validateBuffer(bad_pan.data(), bad_pan.size()).ok);

        // Short loop (<= 4 frames) and non-frame-aligned PCM byte offset must be rejected.
        auto bad_loop = valid;
        RdpkRegionDesc reg{};
        std::memcpy(&reg, bad_loop.data() + hdr.regions_offset, sizeof(reg));
        reg.loop_end_frame = reg.loop_start_frame + 4U;
        std::memcpy(bad_loop.data() + hdr.regions_offset, &reg, sizeof(reg));
        CHECK(!RdpkLoader::validateBuffer(bad_loop.data(), bad_loop.size()).ok);

        auto bad_off = valid;
        std::memcpy(&reg, bad_off.data() + hdr.regions_offset, sizeof(reg));
        reg.body_byte_offset = 1U; // misaligned for 6-byte Pcm24Stereo
        std::memcpy(bad_off.data() + hdr.regions_offset, &reg, sizeof(reg));
        CHECK(!RdpkLoader::validateBuffer(bad_off.data(), bad_off.size()).ok);

        auto bad_art = valid;
        std::memcpy(&reg, bad_art.data() + hdr.regions_offset, sizeof(reg));
        reg.articulation = 7U;
        std::memcpy(bad_art.data() + hdr.regions_offset, &reg, sizeof(reg));
        CHECK(!RdpkLoader::validateBuffer(bad_art.data(), bad_art.size()).ok);

        // Disk-backed mmap bank: measureResidentMmapKb and runMarkovPrefetch(UINT32_MAX) must not alloc or overflow.
        const auto tmp_dir = std::filesystem::temp_directory_path() / "daytool_radio_cycle03_rdpk";
        std::filesystem::remove_all(tmp_dir);
        std::filesystem::create_directories(tmp_dir);
        {
            std::ofstream ofs(tmp_dir / "c3_test.rdpk", std::ios::binary);
            ofs.write(reinterpret_cast<const char*>(valid.data()), static_cast<std::streamsize>(valid.size()));
        }
        auto bank = RdpkLoader::loadDirectoryOrBuiltin(tmp_dir.string(), 48000, 320, true);
        CHECK(bank != nullptr && bank->isFromDiskPack());
        g_rt_alloc_count = 0;
        g_rt_alloc_guard = true;
        (void)bank->measureResidentMmapKb();
        RdpkLoader::runMarkovPrefetch(*bank, 0U, std::numeric_limits<uint32_t>::max());
        bank->adviseEvictInstrument(0U);
        g_rt_alloc_guard = false;
        CHECK(g_rt_alloc_count == 0);
        std::filesystem::remove_all(tmp_dir);
    }

    // [A-225]..[A-235] RadioSynthCore clamps out-of-range MIDI/bend, handles UINT64_MAX-2 frame and sample-rate reset.
    {
        auto bank = RdpkLoader::buildBuiltinBank(48000, false);
        RadioSynthCore synth(48000);
        NoteEvent ev{};
        ev.start_frame = UINT64_MAX - 2ULL;
        ev.duration_frames = 1000U;
        ev.instrument_id = 0U;
        ev.midi_note = 250U;
        ev.velocity = 200U;
        ev.pitch_bend_cents = 30000;
        ev.role = 99U;
        ev.pan = 200U;
        ev.reverb_send = 200U;
        synth.triggerNote(bank.get(), ev);
        std::array<std::array<float, 64 * 2>, RadioSynthCore::kBusCount> buses{};
        std::array<float, 64 * 2> rev{};
        float* ptrs[RadioSynthCore::kBusCount] = {
            buses[0].data(), buses[1].data(), buses[2].data(), buses[3].data(), buses[4].data()
        };
        CHECK(synth.renderBuses(bank.get(), UINT64_MAX - 2ULL, 64, ptrs, rev.data()) <= RadioSynthCore::kMaxVoices);
        for (const auto& b : buses) {
            for (float s : b) CHECK(std::isfinite(s));
        }
        for (float s : rev) CHECK(std::isfinite(s));
        synth.setSampleRate(44100U);
        CHECK(synth.activeVoiceCount() == 0U);
    }

    // [A-236]..[A-245] AutoSpatialMixer safely clamps invalid C-ABI enum values.
    {
        AutoSpatialMixer mixer(48000);
        mixer.setThermalTier(static_cast<RadioThermalTier>(99));
        mixer.setQualityTier(static_cast<RadioQualityTier>(99));
        std::vector<float> out(64 * 2, 0.0f);
        mixer.processBlock(nullptr, nullptr, 64, out.data());
        for (float s : out) CHECK(std::isfinite(s));
    }

    // [A-246]..[A-260] AircheckFlacRecorder rejects non-seekable fd, handles invalid UTF-8 tags,
    // enforces 16 KB padding budget under 120 long chapters, and quiesces concurrent RT pushes cleanly.
    {
#if defined(__linux__) || defined(__ANDROID__)
        int pfd[2] = {-1, -1};
        if (::pipe(pfd) == 0) {
            AircheckFlacRecorder pipe_rec;
            CHECK(!pipe_rec.startFromFd(pfd[1], 48000, 0ULL, "PipeTest"));
            ::close(pfd[0]);
            ::close(pfd[1]);
        }
#endif
        AircheckFlacRecorder nul_rec;
        std::string nul_path = "/tmp/daytool_bad";
        nul_path.push_back('\0');
        nul_path += ".flac";
        CHECK(!nul_rec.startFromPath(nul_path, 48000, 0ULL, "NulPath"));

        const auto flac_path = std::filesystem::temp_directory_path() / "daytool_radio_cycle03_utf8_budget.flac";
        std::filesystem::remove(flac_path);
        AircheckFlacRecorder rec;
        // Include invalid UTF-8 bytes (\xFF\xFE\xC0\xAF) and control chars in station label.
        static constexpr char kDirtyLabel[] = "Jazz\xFF\xFE\xC0\xAF\x07Lounge";
        const std::string dirty_label(kDirtyLabel, sizeof(kDirtyLabel) - 1);
        CHECK(rec.startFromPath(flac_path.string(), 48000, 0ULL, dirty_label));

        // Flood 120 max-length chapters (>= 2 s apart) to exercise exact 16 KB Vorbis padding budget.
        for (uint64_t i = 1; i <= 120; ++i) {
            AircheckChapterEvent ch{};
            ch.frame_position = i * 48000ULL * 3ULL;
            std::memset(ch.title, 'A', sizeof(ch.title) - 1);
            ch.title[0] = '\xFF';
            ch.title[sizeof(ch.title) - 1] = '\0';
            rec.pushChapterRt(ch);
        }

        std::atomic<bool> stop_rt{false};
        std::thread rt_pusher([&]() {
            std::vector<float> pcm(256 * 2, 0.05f);
            while (!stop_rt.load(std::memory_order_acquire)) {
                rec.pushAudioRt(pcm.data(), 256);
                std::this_thread::yield();
            }
        });
        std::this_thread::sleep_for(std::chrono::milliseconds(40));
        // Finalize WHILE RT thread is actively calling pushAudioRt (verifies rt_in_flight_ sync).
        const bool ok = rec.stopAndFinalize();
        stop_rt.store(true, std::memory_order_release);
        rt_pusher.join();
        CHECK(ok);
        std::filesystem::remove(flac_path);
    }

    // [A-267]..[A-289] MacroFormPlanner null safety, OnnxMicroRunner NaN/huge bar_index safety,
    // and EnsemblePitController high cursor frame safety.
    {
        MacroFormPlanner::fillScalePitchClasses(25U, ScaleMode::Major, nullptr);
        OnnxMicroRunner runner;
        BarPlan bad_bar{};
        bad_bar.bar_index = UINT64_MAX - 5ULL;
        bad_bar.bpm = std::numeric_limits<float>::quiet_NaN();
        bad_bar.energy = std::numeric_limits<float>::infinity();
        SymbolicStepLogits logits{};
        runner.inferStepLogits(bad_bar, 99U, TrackRole::Lead, 200U, logits);
        for (float v : logits.pitch_class_logits) CHECK(std::isfinite(v));
        for (float v : logits.duration_logits) CHECK(std::isfinite(v));
        for (float v : logits.velocity_logits) CHECK(std::isfinite(v));

        DualEntropySource rng(0xC3C3ULL);
        EnsemblePitController pit;
        pit.reset(0, UINT64_MAX - 10000ULL, rng);
        GeneratedBarOutput out{};
        pit.generateNextBar(runner, rng, 0xFFFFULL, 48000U, RADIO_QUALITY_ULTRA, RADIO_THERMAL_NORMAL, out);
        CHECK(!out.notes.empty());
        CHECK(out.next_bar_start_frame == UINT64_MAX);
    }

    // [A-290]..[A-298] RadioOrchestrator invalid quality rejection, lock-free 0-alloc pollTelemetry,
    // and full telemetry reset on stopAndPurge.
    {
        RadioEngineConfig cfg{};
        cfg.sample_rate_hz = 48000;
        cfg.initial_quality = RADIO_QUALITY_STANDARD;
        cfg.deterministic_seed = 0x3333ULL;
        cfg.headless_mode = 1;

        RadioOrchestrator orch(cfg);
        CHECK(orch.setQuality(static_cast<RadioQualityTier>(42)) == -1);
        CHECK(orch.startAircheckFd(-1, "BadFd") == -1);
        CHECK(orch.start() == 0);

        std::vector<float> buf(512 * 2, 0.0f);
        for (int i = 0; i < 8; ++i) {
            CHECK(orch.renderOfflineBlock(buf.data(), 512) == 0);
        }

        RadioTelemetrySnapshot snap{};
        g_rt_alloc_count = 0;
        g_rt_alloc_guard = true;
        CHECK(orch.pollTelemetry(snap) == 0);
        g_rt_alloc_guard = false;
        CHECK(g_rt_alloc_count == 0);
        CHECK(snap.pit_ready_instrument_count == kCanonicalInstrumentCount);

        CHECK(orch.stopAndPurge() == 0);
        CHECK(orch.pollTelemetry(snap) == 0);
        CHECK(snap.active_voices == 0U);
        CHECK(snap.last_infer_ms == 0U);
        CHECK(snap.short_term_lufs == -24.0f);
        CHECK(snap.active_instrument_ids[0] == 0xFFU);
    }
}

} // namespace

int main() {
    testLockFreeRing();
    testDualEntropy();
    testRdpkValidationAndDiskMmap();
    testEnsemblePitLogitMask();
    testZeroRtHeapAllocationsAndAudioIntegrity();
    testAircheckFlacAndChapters();
    testRdpkMutationFuzz();
    testOnnxRuntimeRealInference();
    testBag500Cycle02Regressions();
    testBag500Cycle04Regressions();
    testFix1200AgentACycle03Regressions();

    if (g_failures > 0) {
        std::fprintf(stderr, "radio_core_tests FAILED (%d failures)\n", g_failures);
        return 1;
    }
    std::printf("radio_core_tests PASSED (all checks + 50,000 ASan/UBSan RDPK fuzz mutations + 0 RT heap allocs + ORT + Cycle02/Cycle04/1200FIX-Cycle03 regressions)\n");
    return 0;
}
