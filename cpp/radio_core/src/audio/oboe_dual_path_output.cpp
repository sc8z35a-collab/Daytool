#include "oboe_dual_path_output.hpp"

#include <algorithm>
#include <cmath>
#include <cstring>
#include <limits>
#include <mutex>

#if defined(__ANDROID__) && defined(RADIO_ENABLE_OBOE)
#include <oboe/Oboe.h>
#endif

namespace daytool::radio {

#if defined(__ANDROID__) && defined(RADIO_ENABLE_OBOE)
namespace {
constexpr float kHalfPi = 1.5707963267948966f;
constexpr uint32_t kCrossfadeMs = 300;
constexpr uint32_t kMaxAutoRecoveries = 8;
} // namespace
#endif

#if defined(__ANDROID__) && defined(RADIO_ENABLE_OBOE)

class OboeDualPathOutput::Impl final : public oboe::AudioStreamDataCallback,
                                       public oboe::AudioStreamErrorCallback {
public:
    explicit Impl(OboeDualPathOutput* owner) : owner_(owner) {}

    ~Impl() override { closeStream(); }

    bool openAndStart(uint32_t sample_rate_hz,
                      bool prefer_offload,
                      bool recording_active,
                      RadioQualityTier quality,
                      RenderCallbackFn cb,
                      void* user_data) {
        std::lock_guard<std::mutex> lock(stream_mutex_);
        // Stop & close any active stream BEFORE mutating callback/config fields read on RT thread.
        closeStreamLocked();

        sample_rate_hz_ = (sample_rate_hz == 0)
            ? 48000U
            : std::clamp(sample_rate_hz, 8000U, 384000U);
        prefer_offload_ = prefer_offload;
        recording_active_ = recording_active;
        quality_ = (quality == RADIO_QUALITY_ULTRA) ? RADIO_QUALITY_ULTRA : RADIO_QUALITY_STANDARD;
        render_cb_ = cb;
        user_data_ = user_data;
        fade_in_total_frames_.store(0U, std::memory_order_relaxed);
        fade_in_cursor_.store(0U, std::memory_order_release);

        const bool want_offload = prefer_offload_ && !recording_active_;
        if (want_offload && tryOpenStreamLocked(true)) {
            owner_->output_mode_.store(static_cast<uint8_t>(RADIO_OUTPUT_OFFLOAD), std::memory_order_release);
            owner_->running_.store(true, std::memory_order_release);
            return true;
        }

        if (tryOpenStreamLocked(false)) {
            const RadioOutputMode mode = recording_active_
                ? RADIO_OUTPUT_DIRECT_RECORDING
                : RADIO_OUTPUT_DIRECT_FALLBACK;
            owner_->output_mode_.store(static_cast<uint8_t>(mode), std::memory_order_release);
            owner_->running_.store(true, std::memory_order_release);
            return true;
        }

        owner_->output_mode_.store(static_cast<uint8_t>(RADIO_OUTPUT_IDLE), std::memory_order_release);
        owner_->running_.store(false, std::memory_order_release);
        return false;
    }

    // Q21:A: Seamless transition between Offload burst path and 20-40ms Direct Recording path
    // using Oboe 1.11.2 flushFromFrame() + 300 ms equal-power crossfade envelope.
    bool reconfigureForRecording(bool recording_active, RadioQualityTier quality) {
        std::lock_guard<std::mutex> lock(stream_mutex_);
        const RadioQualityTier safe_quality = (quality == RADIO_QUALITY_ULTRA)
            ? RADIO_QUALITY_ULTRA
            : RADIO_QUALITY_STANDARD;
        if (!stream_ || !owner_->running_.load(std::memory_order_acquire)) {
            recording_active_ = recording_active;
            quality_ = safe_quality;
            return true;
        }

        const bool was_offload = (owner_->currentOutputMode() == RADIO_OUTPUT_OFFLOAD);
        const bool want_offload = prefer_offload_ && !recording_active;
        recording_active_ = recording_active;
        quality_ = safe_quality;

        if (was_offload == want_offload) {
            const RadioOutputMode mode = want_offload
                ? RADIO_OUTPUT_OFFLOAD
                : (recording_active ? RADIO_OUTPUT_DIRECT_RECORDING : RADIO_OUTPUT_DIRECT_FALLBACK);
            owner_->output_mode_.store(static_cast<uint8_t>(mode), std::memory_order_release);
            return true;
        }

        // Trigger smooth fade-in on reopened stream and flush offload tail cleanly.
        const uint64_t fade_frames = (static_cast<uint64_t>(sample_rate_hz_) * kCrossfadeMs) / 1000ULL;
        fade_in_total_frames_.store(
            static_cast<uint32_t>(std::min<uint64_t>(fade_frames, std::numeric_limits<uint32_t>::max())),
            std::memory_order_relaxed);
        fade_in_cursor_.store(0U, std::memory_order_release);

        if (was_offload && stream_) {
            // Request immediate flush of already-buffered offload frames before switching to direct stream.
            const int64_t cur_pos = stream_->getFramesRead();
            if (cur_pos >= 0) {
                (void)stream_->flushFromFrame(oboe::FlushFromAccuracy::Undefined, cur_pos);
            }
        }

        closeStreamLocked();
        if (want_offload && tryOpenStreamLocked(true)) {
            owner_->output_mode_.store(static_cast<uint8_t>(RADIO_OUTPUT_OFFLOAD), std::memory_order_release);
            return true;
        }
        if (tryOpenStreamLocked(false)) {
            const RadioOutputMode mode = recording_active
                ? RADIO_OUTPUT_DIRECT_RECORDING
                : RADIO_OUTPUT_DIRECT_FALLBACK;
            owner_->output_mode_.store(static_cast<uint8_t>(mode), std::memory_order_release);
            return true;
        }
        owner_->output_mode_.store(static_cast<uint8_t>(RADIO_OUTPUT_IDLE), std::memory_order_release);
        owner_->running_.store(false, std::memory_order_release);
        return false;
    }

    void closeStream() {
        std::lock_guard<std::mutex> lock(stream_mutex_);
        closeStreamLocked();
        consecutive_recoveries_.store(0U, std::memory_order_relaxed);
        owner_->output_mode_.store(static_cast<uint8_t>(RADIO_OUTPUT_IDLE), std::memory_order_release);
        owner_->running_.store(false, std::memory_order_release);
    }

    oboe::DataCallbackResult onAudioReady(oboe::AudioStream* stream,
                                          void* audio_data,
                                          int32_t num_frames) override {
        if (audio_data == nullptr || num_frames <= 0) {
            return oboe::DataCallbackResult::Continue;
        }
        const uint32_t uframes = static_cast<uint32_t>(num_frames);
        if (static_cast<std::size_t>(uframes) > (std::numeric_limits<std::size_t>::max() / (2U * sizeof(float)))) {
            return oboe::DataCallbackResult::Stop;
        }
        auto* out = static_cast<float*>(audio_data);
        if (render_cb_ != nullptr) {
            render_cb_(user_data_, out, uframes);
        } else {
            std::memset(out, 0, static_cast<std::size_t>(uframes) * 2U * sizeof(float));
        }
        consecutive_recoveries_.store(0U, std::memory_order_relaxed);

        // Apply 300ms equal-power sin(t * pi/2) fade-in after path switch (zero clicks).
        const uint32_t total_fade = fade_in_total_frames_.load(std::memory_order_relaxed);
        uint32_t cursor = fade_in_cursor_.load(std::memory_order_relaxed);
        if (total_fade > 0 && cursor < total_fade) {
            const float inv = 1.0f / static_cast<float>(total_fade);
            for (uint32_t i = 0; i < uframes && cursor < total_fade; ++i, ++cursor) {
                const float g = std::sin(static_cast<float>(cursor) * inv * kHalfPi);
                const std::size_t idx = static_cast<std::size_t>(i) * 2U;
                out[idx]      *= g;
                out[idx + 1U] *= g;
            }
            fade_in_cursor_.store(cursor, std::memory_order_relaxed);
        }

        if (stream != nullptr) {
            auto xr = stream->getXRunCount();
            if (xr) {
                owner_->xrun_count_.store(static_cast<uint64_t>(std::max<int32_t>(0, xr.value())),
                                          std::memory_order_relaxed);
            }
        }
        return oboe::DataCallbackResult::Continue;
    }

    void onErrorAfterClose(oboe::AudioStream*, oboe::Result) override {
        // Auto-recover seamlessly on Bluetooth / USB-DAC route changes with bounded retry cap.
        const uint32_t attempts = consecutive_recoveries_.fetch_add(1U, std::memory_order_acq_rel);
        if (attempts >= kMaxAutoRecoveries) {
            owner_->output_mode_.store(static_cast<uint8_t>(RADIO_OUTPUT_IDLE), std::memory_order_release);
            owner_->running_.store(false, std::memory_order_release);
            return;
        }

        uint32_t sr = 48000U;
        bool prefer_offload = true;
        bool rec = false;
        RadioQualityTier quality = RADIO_QUALITY_STANDARD;
        RenderCallbackFn cb = nullptr;
        void* user_data = nullptr;
        {
            std::lock_guard<std::mutex> lock(stream_mutex_);
            if (!owner_->running_.load(std::memory_order_acquire)) {
                return;
            }
            sr = sample_rate_hz_;
            prefer_offload = prefer_offload_;
            rec = recording_active_;
            quality = quality_;
            cb = render_cb_;
            user_data = user_data_;
        }
        (void)openAndStart(sr, prefer_offload, rec, quality, cb, user_data);
    }

private:
    bool tryOpenStreamLocked(bool offload) {
        oboe::AudioStreamBuilder builder;
        builder.setDirection(oboe::Direction::Output)
            ->setAudioApi(oboe::AudioApi::AAudio)
            ->setFormat(oboe::AudioFormat::Float)
            ->setChannelCount(oboe::ChannelCount::Stereo)
            ->setSampleRate(static_cast<int32_t>(sample_rate_hz_))
            ->setUsage(oboe::Usage::Media)
            ->setContentType(oboe::ContentType::Music)
            ->setSharingMode(oboe::SharingMode::Shared)
            ->setAllowedCapturePolicy(oboe::AllowedCapturePolicy::None)
            ->setDataCallback(this)
            ->setErrorCallback(this);

        if (offload) {
            builder.setPerformanceMode(oboe::PerformanceMode::PowerSavingOffloaded);
        } else {
            builder.setPerformanceMode(oboe::PerformanceMode::None);
        }

        std::shared_ptr<oboe::AudioStream> candidate;
        const oboe::Result open_res = builder.openStream(candidate);
        if (open_res != oboe::Result::OK || !candidate) {
            return false;
        }

        const int32_t capacity = candidate->getBufferCapacityInFrames();
        if (!offload) {
            // ADPF CPU performance hint on Android 16/17+ (Oboe 1.11.2 AudioStream API)
            candidate->setPerformanceHintEnabled(true);
            // Direct path: target ~30 ms buffer (1440 frames @ 48 kHz) for zero-glitch stability
            const int64_t burst = std::max<int64_t>(0, candidate->getFramesPerBurst());
            const int64_t ms30 = (static_cast<int64_t>(sample_rate_hz_) * 30LL) / 1000LL;
            const int64_t target_frames = std::max<int64_t>(burst * 4LL, ms30);
            if (capacity > 0 && target_frames > 0) {
                const int32_t clamped = static_cast<int32_t>(
                    std::min<int64_t>(target_frames, static_cast<int64_t>(capacity)));
                (void)candidate->setBufferSizeInFrames(clamped);
            }
        } else {
            // Offload path: burst 4s (Ultra) or 6s (Standard) into DSP offload buffer
            const int64_t secs = (quality_ == RADIO_QUALITY_ULTRA) ? 4LL : 6LL;
            const int64_t desired = static_cast<int64_t>(sample_rate_hz_) * secs;
            if (capacity > 0 && desired > 0) {
                const int32_t clamped = static_cast<int32_t>(
                    std::min<int64_t>(desired, static_cast<int64_t>(capacity)));
                (void)candidate->setBufferSizeInFrames(clamped);
            }
        }

        const oboe::Result start_res = candidate->requestStart();
        if (start_res != oboe::Result::OK) {
            candidate->close();
            return false;
        }
        stream_ = std::move(candidate);
        return true;
    }

    void closeStreamLocked() {
        if (stream_) {
            stream_->requestStop();
            stream_->close();
            stream_.reset();
        }
    }

    OboeDualPathOutput* owner_{nullptr};
    std::mutex stream_mutex_;
    std::shared_ptr<oboe::AudioStream> stream_;
    uint32_t sample_rate_hz_{48000};
    bool prefer_offload_{true};
    bool recording_active_{false};
    RadioQualityTier quality_{RADIO_QUALITY_STANDARD};
    RenderCallbackFn render_cb_{nullptr};
    void* user_data_{nullptr};
    std::atomic<uint32_t> fade_in_total_frames_{0};
    std::atomic<uint32_t> fade_in_cursor_{0};
    std::atomic<uint32_t> consecutive_recoveries_{0};
};

#else

class OboeDualPathOutput::Impl {
public:
    explicit Impl(OboeDualPathOutput* owner) : owner_(owner) {}

    bool openAndStart(uint32_t,
                      bool prefer_offload,
                      bool recording_active,
                      RadioQualityTier,
                      RenderCallbackFn,
                      void*) {
        if (owner_ == nullptr) return false;
        std::lock_guard<std::mutex> lock(state_mutex_);
        prefer_offload_ = prefer_offload;
        const RadioOutputMode mode = recording_active
            ? RADIO_OUTPUT_DIRECT_RECORDING
            : (prefer_offload_ ? RADIO_OUTPUT_OFFLOAD : RADIO_OUTPUT_DIRECT_FALLBACK);
        owner_->output_mode_.store(static_cast<uint8_t>(mode), std::memory_order_release);
        owner_->running_.store(true, std::memory_order_release);
        return true;
    }

    bool reconfigureForRecording(bool recording_active, RadioQualityTier) {
        if (owner_ == nullptr) return false;
        std::lock_guard<std::mutex> lock(state_mutex_);
        if (!owner_->running_.load(std::memory_order_acquire)) return true;
        const RadioOutputMode mode = recording_active
            ? RADIO_OUTPUT_DIRECT_RECORDING
            : (prefer_offload_ ? RADIO_OUTPUT_OFFLOAD : RADIO_OUTPUT_DIRECT_FALLBACK);
        owner_->output_mode_.store(static_cast<uint8_t>(mode), std::memory_order_release);
        return true;
    }

    void closeStream() {
        if (owner_ == nullptr) return;
        std::lock_guard<std::mutex> lock(state_mutex_);
        owner_->output_mode_.store(static_cast<uint8_t>(RADIO_OUTPUT_IDLE), std::memory_order_release);
        owner_->running_.store(false, std::memory_order_release);
    }

private:
    OboeDualPathOutput* owner_{nullptr};
    std::mutex state_mutex_;
    bool prefer_offload_{true};
};

#endif

OboeDualPathOutput::OboeDualPathOutput()
    : impl_(new Impl(this)) {}

OboeDualPathOutput::~OboeDualPathOutput() {
    stop();
    delete impl_;
    impl_ = nullptr;
}

bool OboeDualPathOutput::start(uint32_t sample_rate_hz,
                               bool prefer_pcm_offload,
                               bool recording_active,
                               RadioQualityTier quality,
                               RenderCallbackFn render_cb,
                               void* user_data) {
    if (impl_ == nullptr) return false;
    return impl_->openAndStart(sample_rate_hz, prefer_pcm_offload, recording_active, quality, render_cb, user_data);
}

bool OboeDualPathOutput::reconfigureForRecording(bool recording_active, RadioQualityTier quality) {
    if (impl_ == nullptr) return false;
    return impl_->reconfigureForRecording(recording_active, quality);
}

void OboeDualPathOutput::stop() noexcept {
    if (impl_ != nullptr) {
        impl_->closeStream();
    }
}

} // namespace daytool::radio
