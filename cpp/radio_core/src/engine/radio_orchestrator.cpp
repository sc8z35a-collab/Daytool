#include "radio_orchestrator.hpp"

#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstring>
#include <limits>

namespace daytool::radio {

namespace {

constexpr std::size_t kMaxPathArgLen = 4096;
constexpr std::size_t kMaxStationLabelLen = 256;

uint64_t satAddU64(uint64_t a, uint64_t b) noexcept {
    return (a > UINT64_MAX - b) ? UINT64_MAX : (a + b);
}

bool isValidQualityTier(RadioQualityTier tier) noexcept {
    return tier == RADIO_QUALITY_STANDARD || tier == RADIO_QUALITY_ULTRA;
}

bool isValidThermalTier(RadioThermalTier tier) noexcept {
    return tier == RADIO_THERMAL_NORMAL ||
           tier == RADIO_THERMAL_LIGHT ||
           tier == RADIO_THERMAL_MODERATE ||
           tier == RADIO_THERMAL_SEVERE;
}

std::string boundedCString(const char* s, std::size_t max_len) {
    if (s == nullptr) return {};
    const std::size_t len = ::strnlen(s, max_len);
    return std::string(s, len);
}

} // namespace

RadioOrchestrator::RadioOrchestrator(const RadioEngineConfig& cfg)
    : pack_root_dir_(boundedCString(cfg.pack_root_dir, kMaxPathArgLen)),
      sample_rate_hz_(cfg.sample_rate_hz == 0 ? 48000U : std::clamp(cfg.sample_rate_hz, 8000U, 384000U)),
      max_anon_mb_(cfg.max_anon_mb == 0 ? 320U : std::clamp(cfg.max_anon_mb, 64U, 4096U)),
      max_mmap_ws_mb_(cfg.max_mmap_ws_mb == 0 ? 2048U : std::clamp(cfg.max_mmap_ws_mb, 64U, 16384U)),
      deterministic_seed_(cfg.deterministic_seed),
      prefer_pcm_offload_(cfg.prefer_pcm_offload != 0),
      headless_mode_(cfg.headless_mode != 0),
      rng_(cfg.deterministic_seed),
      synth_(sample_rate_hz_),
      mixer_(sample_rate_hz_) {
    const RadioQualityTier safe_quality = isValidQualityTier(cfg.initial_quality)
        ? cfg.initial_quality
        : RADIO_QUALITY_STANDARD;
    quality_tier_.store(static_cast<uint8_t>(safe_quality), std::memory_order_relaxed);
    for (auto& slot : tel_active_instruments_) {
        slot.store(0xFFU, std::memory_order_relaxed);
    }

    const bool ultra = (safe_quality == RADIO_QUALITY_ULTRA);
    auto initial_bank = RdpkLoader::loadDirectoryOrBuiltin(
        pack_root_dir_, sample_rate_hz_, max_anon_mb_, ultra);
    publishBankOffRt(std::move(initial_bank));
    onnx_runner_.loadModelIfPresent(pack_root_dir_, ultra);

    applyEffectiveVoiceBudget();
    mixer_.setQualityTier(safe_quality);
    pit_controller_.reset(0U, 0ULL, rng_);
}

RadioOrchestrator::~RadioOrchestrator() {
    stopAndPurge();
    std::lock_guard<std::mutex> lock(bank_mutex_);
    active_bank_.store(nullptr, std::memory_order_release);
    tel_anon_pool_kb_.store(0U, std::memory_order_relaxed);
    tel_mmap_active_kb_.store(0U, std::memory_order_relaxed);
    tel_pit_ready_count_.store(0U, std::memory_order_relaxed);
    rt_active_bank_ = nullptr;
    retired_banks_.clear();
    owned_active_bank_.reset();
}

void RadioOrchestrator::publishBankOffRt(std::unique_ptr<RdpkBank> next_bank) {
    if (!next_bank) {
        return;
    }
    std::lock_guard<std::mutex> lock(bank_mutex_);
    const uint64_t current_epoch = rt_epoch_.load(std::memory_order_acquire);
    if (owned_active_bank_) {
        // Wait at least 4 epoch transitions (2 complete renderAudioRt calls: entry+exit each)
        // so any in-flight RT callback has switched to the new bank and cleared old voice pointers.
        retired_banks_.push_back(RetiredBank{std::move(owned_active_bank_), satAddU64(current_epoch, 4ULL)});
    }
    tel_anon_pool_kb_.store(next_bank->anonPoolKb(), std::memory_order_relaxed);
    tel_mmap_active_kb_.store(next_bank->bodyMappedKb(), std::memory_order_relaxed);
    tel_pit_ready_count_.store(next_bank->readyInstrumentCount(), std::memory_order_relaxed);
    owned_active_bank_ = std::move(next_bank);
    active_bank_.store(owned_active_bank_.get(), std::memory_order_release);
    retireOldBanksOffRt();
}

void RadioOrchestrator::retireOldBanksOffRt() {
    const uint64_t cur = rt_epoch_.load(std::memory_order_acquire);
    const bool is_running = running_.load(std::memory_order_acquire);
    retired_banks_.erase(
        std::remove_if(retired_banks_.begin(), retired_banks_.end(), [&](const RetiredBank& rb) {
            return !is_running || cur >= rb.retire_after_epoch;
        }),
        retired_banks_.end());
}

void RadioOrchestrator::applyEffectiveVoiceBudget() noexcept {
    const auto q = static_cast<RadioQualityTier>(quality_tier_.load(std::memory_order_acquire));
    const auto t = static_cast<RadioThermalTier>(thermal_tier_.load(std::memory_order_acquire));
    uint32_t voices = (q == RADIO_QUALITY_ULTRA) ? 112U : 60U;
    if (t == RADIO_THERMAL_LIGHT) {
        voices = (q == RADIO_QUALITY_ULTRA) ? 80U : 48U;
    } else if (t == RADIO_THERMAL_MODERATE) {
        voices = 44U;
    } else if (t == RADIO_THERMAL_SEVERE) {
        voices = 32U;
    }
    synth_.setVoiceBudget(voices);
    mixer_.setThermalTier(t);
    mixer_.setQualityTier(q);
}

int32_t RadioOrchestrator::setQuality(RadioQualityTier tier) {
    if (!isValidQualityTier(tier)) {
        return -1;
    }
    std::lock_guard<std::mutex> lock(lifecycle_mutex_);
    const auto prev = static_cast<RadioQualityTier>(quality_tier_.load(std::memory_order_acquire));
    quality_tier_.store(static_cast<uint8_t>(tier), std::memory_order_release);
    if (!running_.load(std::memory_order_acquire)) {
        applyEffectiveVoiceBudget();
    }

    if (prev != tier) {
        const bool ultra = (tier == RADIO_QUALITY_ULTRA);
        auto next_bank = RdpkLoader::loadDirectoryOrBuiltin(
            pack_root_dir_, sample_rate_hz_, ultra ? std::max(max_anon_mb_, 850U) : max_anon_mb_, ultra);
        publishBankOffRt(std::move(next_bank));
        onnx_runner_.loadModelIfPresent(pack_root_dir_, ultra);
        if (!headless_mode_ && running_.load(std::memory_order_acquire)) {
            audio_output_.reconfigureForRecording(recorder_.isRecording(), tier);
        }
    }
    return 0;
}

int32_t RadioOrchestrator::selectStation(uint32_t station_id) {
    const uint32_t clamped = station_id % kStationCount;
    station_id_.store(clamped, std::memory_order_release);
    station_change_seq_.fetch_add(1U, std::memory_order_release);
    std::lock_guard<std::mutex> block(bank_mutex_);
    if (owned_active_bank_) {
        RdpkLoader::runMarkovPrefetch(*owned_active_bank_, clamped, max_mmap_ws_mb_);
    }
    return 0;
}

int32_t RadioOrchestrator::start() {
    std::lock_guard<std::mutex> lock(lifecycle_mutex_);
    if (running_.load(std::memory_order_acquire)) {
        return 0;
    }

    const uint32_t st = station_id_.load(std::memory_order_acquire);
    {
        std::lock_guard<std::mutex> clock(composer_mutex_);
        // Fresh irreversible session entropy unless explicit CI deterministic seed was configured.
        rng_.resetForFreshSession(deterministic_seed_);
        onnx_runner_.resetContext();
        note_ring_.resetAndZero();
        cue_ring_.resetAndZero();
        chapter_queue_.resetAndZero();
        has_pending_note_ = false;
        has_pending_cue_ = false;
        has_pending_chapter_ = false;
        synth_.resetAllVoices();
        rt_active_bank_ = nullptr;
        mixer_.reset();
        applyEffectiveVoiceBudget();
        hold_gain_ = 1.0f;

        rendered_frames_.store(0ULL, std::memory_order_release);
        queued_score_until_frame_.store(0ULL, std::memory_order_release);
        applied_station_seq_ = station_change_seq_.load(std::memory_order_acquire);
        pit_controller_.reset(st, 0ULL, rng_);
    }

    {
        std::lock_guard<std::mutex> block(bank_mutex_);
        if (owned_active_bank_) {
            RdpkLoader::runMarkovPrefetch(*owned_active_bank_, st, max_mmap_ws_mb_);
        }
    }

    // Prime initial 8 seconds of lookahead bars synchronously before audio stream starts.
    pumpComposerOffRt(8.0);

    running_.store(true, std::memory_order_release);
    composer_stop_.store(false, std::memory_order_release);

    if (!headless_mode_) {
        try {
            composer_thread_ = std::thread(&RadioOrchestrator::composerThreadMain, this);
        } catch (...) {
            composer_stop_.store(true, std::memory_order_release);
            running_.store(false, std::memory_order_release);
            return -1;
        }
        const auto q = static_cast<RadioQualityTier>(quality_tier_.load(std::memory_order_acquire));
        if (!audio_output_.start(sample_rate_hz_,
                                 prefer_pcm_offload_,
                                 recorder_.isRecording(),
                                 q,
                                 &RadioOrchestrator::oboeRenderTrampoline,
                                 this)) {
            composer_stop_.store(true, std::memory_order_release);
            if (composer_thread_.joinable()) composer_thread_.join();
            running_.store(false, std::memory_order_release);
            return -1;
        }
    }
    return 0;
}

int32_t RadioOrchestrator::stopAndPurge() {
    std::lock_guard<std::mutex> lock(lifecycle_mutex_);

    running_.store(false, std::memory_order_release);
    audio_output_.stop();

    // Finalize any active aircheck FLAC recording safely before purging rings.
    recorder_.stopAndFinalize();

    composer_stop_.store(true, std::memory_order_release);
    if (composer_thread_.joinable()) {
        composer_thread_.join();
    }

    {
        std::lock_guard<std::mutex> clock(composer_mutex_);
        // Irreversible ephemeral purge: wipe all rings, synth voices, DSP state, and entropy state.
        note_ring_.resetAndZero();
        cue_ring_.resetAndZero();
        chapter_queue_.resetAndZero();
        has_pending_note_ = false;
        has_pending_cue_ = false;
        has_pending_chapter_ = false;
        synth_.resetAllVoices();
        rt_active_bank_ = nullptr;
        mixer_.reset();
        rng_.wipeState();
        onnx_runner_.resetContext();
        queued_score_until_frame_.store(0ULL, std::memory_order_release);
        last_infer_ms_.store(0U, std::memory_order_relaxed);
        tel_active_voices_.store(0U, std::memory_order_relaxed);
        tel_peak_dbfs_.store(-96.0f, std::memory_order_relaxed);
        tel_lufs_.store(-24.0f, std::memory_order_relaxed);
        tel_bpm_x10_.store(800, std::memory_order_relaxed);
        tel_key_pc_.store(9U, std::memory_order_relaxed);
        tel_form_section_.store(0U, std::memory_order_relaxed);
        for (auto& slot : tel_active_instruments_) {
            slot.store(0xFFU, std::memory_order_relaxed);
        }
    }

    {
        std::lock_guard<std::mutex> block(bank_mutex_);
        retireOldBanksOffRt();
    }
    return 0;
}

int32_t RadioOrchestrator::startAircheckFd(int32_t media_store_fd, const char* station_label) {
    if (media_store_fd < 0) return -1;
    std::lock_guard<std::mutex> lock(lifecycle_mutex_);
    const uint64_t origin = rendered_frames_.load(std::memory_order_acquire);
    const std::string raw_label = boundedCString(station_label, kMaxStationLabelLen);
    const std::string label = !raw_label.empty()
        ? raw_label
        : std::string(stationProfile(station_id_.load(std::memory_order_acquire)).name);
    if (!recorder_.startFromFd(media_store_fd, sample_rate_hz_, origin, label)) {
        return -1;
    }
    if (!headless_mode_ && running_.load(std::memory_order_acquire)) {
        const auto q = static_cast<RadioQualityTier>(quality_tier_.load(std::memory_order_acquire));
        if (!audio_output_.reconfigureForRecording(true, q)) {
            (void)recorder_.stopAndFinalize();
            return -1;
        }
    }
    return 0;
}

int32_t RadioOrchestrator::startAircheckPath(const char* output_flac_path, const char* station_label) {
    if (output_flac_path == nullptr || output_flac_path[0] == '\0') return -1;
    const std::size_t path_len = ::strnlen(output_flac_path, kMaxPathArgLen);
    if (path_len == 0U || path_len >= kMaxPathArgLen) return -1;
    std::lock_guard<std::mutex> lock(lifecycle_mutex_);
    const uint64_t origin = rendered_frames_.load(std::memory_order_acquire);
    const std::string raw_label = boundedCString(station_label, kMaxStationLabelLen);
    const std::string label = !raw_label.empty()
        ? raw_label
        : std::string(stationProfile(station_id_.load(std::memory_order_acquire)).name);
    if (!recorder_.startFromPath(std::string(output_flac_path, path_len), sample_rate_hz_, origin, label)) {
        return -1;
    }
    if (!headless_mode_ && running_.load(std::memory_order_acquire)) {
        const auto q = static_cast<RadioQualityTier>(quality_tier_.load(std::memory_order_acquire));
        if (!audio_output_.reconfigureForRecording(true, q)) {
            (void)recorder_.stopAndFinalize();
            return -1;
        }
    }
    return 0;
}

int32_t RadioOrchestrator::stopAircheck() {
    std::lock_guard<std::mutex> lock(lifecycle_mutex_);
    const bool ok = recorder_.stopAndFinalize();
    if (!headless_mode_ && running_.load(std::memory_order_acquire)) {
        const auto q = static_cast<RadioQualityTier>(quality_tier_.load(std::memory_order_acquire));
        audio_output_.reconfigureForRecording(false, q);
    }
    return ok ? 0 : -1;
}

int32_t RadioOrchestrator::notifyPacksChanged() {
    std::lock_guard<std::mutex> lock(lifecycle_mutex_);
    const bool ultra = (static_cast<RadioQualityTier>(quality_tier_.load(std::memory_order_acquire)) ==
                        RADIO_QUALITY_ULTRA);
    auto next_bank = RdpkLoader::loadDirectoryOrBuiltin(
        pack_root_dir_, sample_rate_hz_, ultra ? std::max(max_anon_mb_, 850U) : max_anon_mb_, ultra);
    publishBankOffRt(std::move(next_bank));
    onnx_runner_.loadModelIfPresent(pack_root_dir_, ultra);
    {
        std::lock_guard<std::mutex> block(bank_mutex_);
        if (owned_active_bank_) {
            RdpkLoader::runMarkovPrefetch(
                *owned_active_bank_, station_id_.load(std::memory_order_acquire), max_mmap_ws_mb_);
        }
    }
    return 0;
}

void RadioOrchestrator::setThermalTier(RadioThermalTier tier) noexcept {
    const RadioThermalTier safe = isValidThermalTier(tier) ? tier : RADIO_THERMAL_SEVERE;
    thermal_tier_.store(static_cast<uint8_t>(safe), std::memory_order_release);
}

void RadioOrchestrator::setDucking(float gain_linear) noexcept {
    if (!std::isfinite(gain_linear)) return;
    ducking_gain_.store(std::clamp(gain_linear, 0.0f, 1.0f), std::memory_order_release);
}

void RadioOrchestrator::setTransientHold(bool hold_active) noexcept {
    transient_hold_.store(hold_active, std::memory_order_release);
}

void RadioOrchestrator::pumpComposerOffRt(double min_lookahead_seconds) {
    std::lock_guard<std::mutex> clock(composer_mutex_);
    const uint64_t now_frame = rendered_frames_.load(std::memory_order_acquire);
    const double clamped_lookahead = std::isfinite(min_lookahead_seconds)
        ? std::clamp(min_lookahead_seconds, 0.0, 300.0)
        : 8.0;
    const uint64_t ahead = static_cast<uint64_t>(
        std::llround(clamped_lookahead * static_cast<double>(sample_rate_hz_)));
    const uint64_t target_frame = satAddU64(now_frame, ahead);

    const uint32_t seq = station_change_seq_.load(std::memory_order_acquire);
    if (seq != applied_station_seq_) {
        applied_station_seq_ = seq;
        pit_controller_.switchStation(station_id_.load(std::memory_order_acquire), rng_);
    }

    uint64_t ready_mask = 1ULL;
    {
        std::lock_guard<std::mutex> block(bank_mutex_);
        if (owned_active_bank_) {
            ready_mask = owned_active_bank_->readyInstrumentMask();
        }
    }
    const auto q = static_cast<RadioQualityTier>(quality_tier_.load(std::memory_order_acquire));
    const auto t = static_cast<RadioThermalTier>(thermal_tier_.load(std::memory_order_acquire));

    while (pit_controller_.currentCursorFrame() < target_frame &&
           note_ring_.availableSpaceApprox() >= 48U &&
           cue_ring_.availableSpaceApprox() >= 2U) {
        pit_controller_.generateNextBar(
            onnx_runner_, rng_, ready_mask, sample_rate_hz_, q, t, bar_scratch_);
        last_infer_ms_.store(std::max<uint32_t>(1U, (bar_scratch_.infer_elapsed_us + 500U) / 1000U),
                             std::memory_order_relaxed);

        (void)cue_ring_.tryPush(bar_scratch_.mix_cue);
        if (bar_scratch_.has_chapter) {
            (void)chapter_queue_.tryPush(bar_scratch_.chapter);
        }
        for (const auto& ev : bar_scratch_.notes) {
            if (!note_ring_.tryPush(ev)) {
                break;
            }
        }
        queued_score_until_frame_.store(bar_scratch_.next_bar_start_frame, std::memory_order_release);
    }

    {
        std::lock_guard<std::mutex> block(bank_mutex_);
        retireOldBanksOffRt();
    }
}

void RadioOrchestrator::composerThreadMain() {
    uint64_t prefetch_ticks = 0;
    while (!composer_stop_.load(std::memory_order_acquire)) {
        pumpComposerOffRt(16.0);
        if ((++prefetch_ticks % 20ULL) == 0ULL) {
            std::lock_guard<std::mutex> block(bank_mutex_);
            if (owned_active_bank_) {
                RdpkLoader::runMarkovPrefetch(
                    *owned_active_bank_, station_id_.load(std::memory_order_acquire), max_mmap_ws_mb_);
            }
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(40));
    }
}

void RadioOrchestrator::oboeRenderTrampoline(void* user_data,
                                             float* interleaved_stereo,
                                             uint32_t num_frames) noexcept {
    auto* self = static_cast<RadioOrchestrator*>(user_data);
    if (self != nullptr) {
        self->renderAudioRt(interleaved_stereo, num_frames);
    }
}

void RadioOrchestrator::renderAudioRt(float* interleaved_stereo_out, uint32_t num_frames) noexcept {
    if (interleaved_stereo_out == nullptr || num_frames == 0U ||
        static_cast<std::size_t>(num_frames) > (std::numeric_limits<std::size_t>::max() / (2U * sizeof(float)))) {
        return;
    }

    rt_epoch_.fetch_add(1ULL, std::memory_order_acq_rel);
    const RdpkBank* bank = active_bank_.load(std::memory_order_acquire);

    // If the active bank was hot-swapped off-RT (e.g., setQuality / notifyPacksChanged),
    // immediately clear all voices BEFORE reading any RuntimeRegion* from the retired bank.
    if (bank != rt_active_bank_) {
        synth_.resetAllVoices();
        rt_active_bank_ = bank;
    }

    // Apply quality/thermal budget strictly on the RT thread (lock-free, zero-alloc, race-free).
    applyEffectiveVoiceBudget();
    mixer_.setDuckingTarget(ducking_gain_.load(std::memory_order_relaxed));

    float* bus_ptrs[RadioSynthCore::kBusCount] = {
        rt_bus_bufs_[0].data(),
        rt_bus_bufs_[1].data(),
        rt_bus_bufs_[2].data(),
        rt_bus_bufs_[3].data(),
        rt_bus_bufs_[4].data()
    };

    const bool hold_now = transient_hold_.load(std::memory_order_acquire);
    const float hold_target = hold_now ? 0.0f : 1.0f;
    const float hold_step = 1.0f / std::max(48.0f, 0.080f * static_cast<float>(sample_rate_hz_));
    if (!std::isfinite(hold_gain_)) {
        hold_gain_ = hold_target;
    } else {
        hold_gain_ = std::clamp(hold_gain_, 0.0f, 1.0f);
    }

    uint32_t done = 0;
    uint64_t cur_frame = rendered_frames_.load(std::memory_order_relaxed);

    while (done < num_frames) {
        const uint32_t n = std::min<uint32_t>(kRtSubBlock, num_frames - done);
        const uint64_t sub_end = satAddU64(cur_frame, n);

        // 1. Drain due BarMixCues (Idea #3)
        while (true) {
            if (!has_pending_cue_) {
                if (!cue_ring_.tryPop(pending_cue_)) break;
                has_pending_cue_ = true;
            }
            if (pending_cue_.start_frame < sub_end) {
                mixer_.applyBarMixCue(pending_cue_);
                tel_bpm_x10_.store(pending_cue_.bpm_x10, std::memory_order_relaxed);
                tel_key_pc_.store(pending_cue_.key_pc, std::memory_order_relaxed);
                tel_form_section_.store(pending_cue_.form_section, std::memory_order_relaxed);
                for (std::size_t i = 0; i < 12; ++i) {
                    tel_active_instruments_[i].store(pending_cue_.active_instruments[i], std::memory_order_relaxed);
                }
                has_pending_cue_ = false;
            } else {
                break;
            }
        }

        // 2. Drain due broadcast chapter markers into AircheckFlacRecorder (Idea #B)
        while (true) {
            if (!has_pending_chapter_) {
                if (!chapter_queue_.tryPop(pending_chapter_)) break;
                has_pending_chapter_ = true;
            }
            if (pending_chapter_.frame_position < sub_end) {
                recorder_.pushChapterRt(pending_chapter_);
                has_pending_chapter_ = false;
            } else {
                break;
            }
        }

        // 3. Drain due NoteEvents into zero-alloc RadioSynthCore
        while (true) {
            if (!has_pending_note_) {
                if (!note_ring_.tryPop(pending_note_)) break;
                has_pending_note_ = true;
            }
            if (pending_note_.start_frame < sub_end) {
                synth_.triggerNote(bank, pending_note_);
                has_pending_note_ = false;
            } else {
                break;
            }
        }

        // 4. Render 5-bus synth + Idea #3 spatial mixer + -1.0 dBTP limiter
        const uint32_t active_voices = synth_.renderBuses(bank, cur_frame, n, bus_ptrs, rt_reverb_buf_.data());
        float* dst = interleaved_stereo_out + static_cast<std::size_t>(done) * 2U;
        mixer_.processBlock(bus_ptrs, rt_reverb_buf_.data(), n, dst);

        // 5. Smooth mute during Android 17 <10min transient audio focus hold (no stop, no rewind)
        if (hold_now || hold_gain_ < 0.9999f) {
            for (uint32_t i = 0; i < n; ++i) {
                if (hold_gain_ < hold_target) {
                    hold_gain_ = std::min(hold_target, hold_gain_ + hold_step);
                } else if (hold_gain_ > hold_target) {
                    hold_gain_ = std::max(hold_target, hold_gain_ - hold_step);
                }
                const std::size_t idx = static_cast<std::size_t>(i) * 2U;
                dst[idx]      *= hold_gain_;
                dst[idx + 1U] *= hold_gain_;
            }
        }

        // 6. Lock-free tap to Idea #B Aircheck FLAC recorder (post-master, strictly forward-only)
        recorder_.pushAudioRt(dst, n);

        tel_active_voices_.store(active_voices, std::memory_order_relaxed);
        cur_frame = satAddU64(cur_frame, n);
        done += n;
    }

    rendered_frames_.store(cur_frame, std::memory_order_release);
    tel_peak_dbfs_.store(mixer_.lastPeakDbfs(), std::memory_order_relaxed);
    tel_lufs_.store(mixer_.shortTermLufs(), std::memory_order_relaxed);
    rt_epoch_.fetch_add(1ULL, std::memory_order_acq_rel);
}

int32_t RadioOrchestrator::renderOfflineBlock(float* interleaved_stereo_out, uint32_t num_frames) {
    if (interleaved_stereo_out == nullptr || num_frames == 0U ||
        static_cast<std::size_t>(num_frames) > (std::numeric_limits<std::size_t>::max() / (2U * sizeof(float)))) {
        return -1;
    }
    if (!running_.load(std::memory_order_acquire)) {
        if (start() != 0) return -1;
    }
    // Only invoke off-RT composer pump when lookahead falls below 2.0 s, allowing RT zero-alloc tests
    // to call renderOfflineBlock directly on pre-primed rings with 0 heap allocations.
    const uint64_t now_f = rendered_frames_.load(std::memory_order_acquire);
    const uint64_t until_f = queued_score_until_frame_.load(std::memory_order_acquire);
    const uint64_t threshold = satAddU64(
        satAddU64(now_f, static_cast<uint64_t>(num_frames)),
        static_cast<uint64_t>(sample_rate_hz_) * 2ULL);
    if (until_f < threshold) {
        pumpComposerOffRt(10.0);
    }
    renderAudioRt(interleaved_stereo_out, num_frames);
    return 0;
}

int32_t RadioOrchestrator::pollTelemetry(RadioTelemetrySnapshot& out) const noexcept {
    std::memset(&out, 0, sizeof(out));
    const uint64_t rendered = rendered_frames_.load(std::memory_order_acquire);
    const uint64_t queued = queued_score_until_frame_.load(std::memory_order_acquire);
    const uint64_t ahead_frames = (queued > rendered) ? (queued - rendered) : 0ULL;

    out.xrun_count = audio_output_.xrunCount();
    out.total_frames_rendered = rendered;
    out.active_voices = tel_active_voices_.load(std::memory_order_relaxed);
    const uint64_t sr = std::max<uint64_t>(1ULL, static_cast<uint64_t>(sample_rate_hz_));
    const uint64_t ms = (ahead_frames > UINT64_MAX / 1000ULL)
        ? (ahead_frames / sr) * 1000ULL
        : (ahead_frames * 1000ULL) / sr;
    out.buffered_score_ms = static_cast<uint32_t>(std::min<uint64_t>(ms, UINT32_MAX));
    out.last_infer_ms = last_infer_ms_.load(std::memory_order_relaxed);

    // Strictly lock-free atomic reads (no mutex inside noexcept pollTelemetry).
    out.anon_pool_kb = tel_anon_pool_kb_.load(std::memory_order_relaxed);
    out.mmap_active_kb = tel_mmap_active_kb_.load(std::memory_order_relaxed);
    out.pit_ready_instrument_count = tel_pit_ready_count_.load(std::memory_order_relaxed);

    out.recorded_seconds = recorder_.recordedSeconds();
    out.recorded_chapters = recorder_.recordedChapters();
    out.peak_dbfs = tel_peak_dbfs_.load(std::memory_order_relaxed);
    out.short_term_lufs = tel_lufs_.load(std::memory_order_relaxed);
    out.output_mode = static_cast<uint8_t>(audio_output_.currentOutputMode());
    out.recording_active = recorder_.isRecording() ? 1U : 0U;
    out.fallback_active = (thermal_tier_.load(std::memory_order_relaxed) == RADIO_THERMAL_SEVERE) ? 1U : 0U;
    out.thermal_tier = thermal_tier_.load(std::memory_order_relaxed);
    out.quality_tier = quality_tier_.load(std::memory_order_relaxed);
    out.onnx_active = onnx_runner_.isOnnxSessionActive() ? 1U : 0U;
    out.current_station_id = static_cast<uint16_t>(station_id_.load(std::memory_order_relaxed));
    out.current_bpm_x10 = tel_bpm_x10_.load(std::memory_order_relaxed);
    out.current_key_pc = tel_key_pc_.load(std::memory_order_relaxed);
    out.current_form_section = tel_form_section_.load(std::memory_order_relaxed);
    for (std::size_t i = 0; i < 12; ++i) {
        out.active_instrument_ids[i] = tel_active_instruments_[i].load(std::memory_order_relaxed);
    }
    return 0;
}

} // namespace daytool::radio

// ============================================================================
// Stable C ABI Implementation (`radio_engine_c_api.h`)
// ============================================================================

struct RadioEngineHandle {
    daytool::radio::RadioOrchestrator impl;
    explicit RadioEngineHandle(const RadioEngineConfig& cfg) : impl(cfg) {}
};

extern "C" {

RadioEngineHandle* radio_engine_create(const RadioEngineConfig* cfg) {
    RadioEngineConfig defaults{};
    defaults.pack_root_dir = nullptr;
    defaults.sample_rate_hz = 48000;
    defaults.max_anon_mb = 320;
    defaults.max_mmap_ws_mb = 2048;
    defaults.initial_quality = RADIO_QUALITY_STANDARD;
    defaults.deterministic_seed = 0;
    defaults.prefer_pcm_offload = 1;
    defaults.headless_mode = 0;
    const RadioEngineConfig effective = (cfg != nullptr) ? *cfg : defaults;
    try {
        return new RadioEngineHandle(effective);
    } catch (...) {
        return nullptr;
    }
}

int32_t radio_engine_set_quality(RadioEngineHandle* h, RadioQualityTier tier) {
    if (h == nullptr) return -1;
    try {
        return h->impl.setQuality(tier);
    } catch (...) {
        return -1;
    }
}

int32_t radio_engine_select_station(RadioEngineHandle* h, uint32_t station_id) {
    if (h == nullptr) return -1;
    try {
        return h->impl.selectStation(station_id);
    } catch (...) {
        return -1;
    }
}

int32_t radio_engine_start(RadioEngineHandle* h) {
    if (h == nullptr) return -1;
    try {
        return h->impl.start();
    } catch (...) {
        return -1;
    }
}

int32_t radio_engine_stop_and_purge(RadioEngineHandle* h) {
    if (h == nullptr) return -1;
    try {
        return h->impl.stopAndPurge();
    } catch (...) {
        return -1;
    }
}

int32_t radio_engine_start_aircheck_fd(RadioEngineHandle* h,
                                       int32_t media_store_fd,
                                       const char* station_label) {
    if (h == nullptr) return -1;
    try {
        return h->impl.startAircheckFd(media_store_fd, station_label);
    } catch (...) {
        return -1;
    }
}

int32_t radio_engine_start_aircheck_path(RadioEngineHandle* h,
                                         const char* output_flac_path,
                                         const char* station_label) {
    if (h == nullptr) return -1;
    try {
        return h->impl.startAircheckPath(output_flac_path, station_label);
    } catch (...) {
        return -1;
    }
}

int32_t radio_engine_stop_aircheck(RadioEngineHandle* h) {
    if (h == nullptr) return -1;
    try {
        return h->impl.stopAircheck();
    } catch (...) {
        return -1;
    }
}

int32_t radio_engine_notify_packs_changed(RadioEngineHandle* h) {
    if (h == nullptr) return -1;
    try {
        return h->impl.notifyPacksChanged();
    } catch (...) {
        return -1;
    }
}

void radio_engine_set_thermal_tier(RadioEngineHandle* h, RadioThermalTier tier) {
    if (h) h->impl.setThermalTier(tier);
}

void radio_engine_set_ducking(RadioEngineHandle* h, float gain_linear) {
    if (h) h->impl.setDucking(gain_linear);
}

void radio_engine_set_transient_hold(RadioEngineHandle* h, uint8_t hold_active) {
    if (h) h->impl.setTransientHold(hold_active != 0);
}

int32_t radio_engine_poll_telemetry(RadioEngineHandle* h, RadioTelemetrySnapshot* out) {
    return (h && out) ? h->impl.pollTelemetry(*out) : -1;
}

int32_t radio_engine_render_offline_block(RadioEngineHandle* h,
                                          float* interleaved_stereo_out,
                                          uint32_t num_frames) {
    if (h == nullptr) return -1;
    try {
        return h->impl.renderOfflineBlock(interleaved_stereo_out, num_frames);
    } catch (...) {
        return -1;
    }
}

void radio_engine_destroy(RadioEngineHandle* h) {
    delete h;
}

} // extern "C"
