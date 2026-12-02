#include "oboe_dual_path_output.hpp"

#include <algorithm>
#include <cmath>
#include <mutex>

#if defined(__ANDROID__) && defined(RADIO_ENABLE_OBOE)
#include <oboe/Oboe.h>
#endif

namespace daytool::radio {

#if defined(__ANDROID__) && defined(RADIO_ENABLE_OBOE)
namespace {
constexpr float kHalfPi = 1.5707963267948966f;
constexpr uint32_t kCrossfadeMs = 300;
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
        sample_rate_hz_ = (sample_rate_hz == 0) ? 48000U : sample_rate_hz;
        prefer_offload_ = prefer_offload;
        recording_active_ = recording_active;
        quality_ = quality;
        render_cb_ = cb;
        user_data_ = user_data;

        closeStreamLocked();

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
        if (!stream_ || !owner_->running_.load(std::memory_order_acquire)) {
            recording_active_ = recording_active;
            quality_ = quality;
            return true;
        }

        const bool was_offload = (owner_->currentOutputMode() == RADIO_OUTPUT_OFFLOAD);
        const bool want_offload = prefer_offload_ && !recording_active;
        recording_active_ = recording_active;
        quality_ = quality;

        if (was_offload == want_offload) {
            const RadioOutputMode mode = want_offload
                ? RADIO_OUTPUT_OFFLOAD
                : (recording_active ? RADIO_OUTPUT_DIRECT_RECORDING : RADIO_OUTPUT_DIRECT_FALLBACK);
            owner_->output_mode_.store(static_cast<uint8_t>(mode), std::memory_order_release);
            return true;
        }

        // Trigger smooth fade-in on reopened stream and flush offload tail cleanly.
        fade_in_total_frames_.store((sample_rate_hz_ * kCrossfadeMs) / 1000U, std::memory_order_relaxed);
        fade_in_cursor_.store(0U, std::memory_order_release);

        if (was_offload && stream_) {
            // Request immediate flush of already-buffered offload frames before switching to direct stream.
            const int64_t cur_pos = stream_->getFramesRead();
            (void)stream_->flushFromFrame(oboe::FlushFromAccuracy::Undefined, cur_pos);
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
        owner_->output_mode_.store(static_cast<uint8_t>(RADIO_OUTPUT_IDLE), std::memory_order_release);
        owner_->running_.store(false, std::memory_order_release);
    }

    oboe::DataCallbackResult onAudioReady(oboe::AudioStream* stream,
                                          void* audio_data,
                                          int32_t num_frames) override {
        if (audio_data == nullptr || num_frames <= 0) {
            return oboe::DataCallbackResult::Continue;
        }
        auto* out = static_cast<float*>(audio_data);
        if (render_cb_ != nullptr) {
            render_cb_(user_data_, out, static_cast<uint32_t>(num_frames));
        }

        // Apply 300ms equal-power sin(t * pi/2) fade-in after path switch (zero clicks).
        const uint32_t total_fade = fade_in_total_frames_.load(std::memory_order_relaxed);
        uint32_t cursor = fade_in_cursor_.load(std::memory_order_relaxed);
        if (total_fade > 0 && cursor < total_fade) {
            const float inv = 1.0f / static_cast<float>(total_fade);
            for (int32_t i = 0; i < num_frames && cursor < total_fade; ++i, ++cursor) {
                const float g = std::sin(static_cast<float>(cursor) * inv * kHalfPi);
                out[i * 2]     *= g;
                out[i * 2 + 1] *= g;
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
        // Auto-recover seamlessly on Bluetooth / USB-DAC route changes under stream_mutex_.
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
        std::lock_guard<std::mutex> lock(state_mutex_);
        if (!owner_->running_.load(std::memory_order_acquire)) return true;
        const RadioOutputMode mode = recording_active
            ? RADIO_OUTPUT_DIRECT_RECORDING
            : (prefer_offload_ ? RADIO_OUTPUT_OFFLOAD : RADIO_OUTPUT_DIRECT_FALLBACK);
        owner_->output_mode_.store(static_cast<uint8_t>(mode), std::memory_order_release);
        return true;
    }

    void closeStream() {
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
    return impl_->openAndStart(sample_rate_hz, prefer_pcm_offload, recording_active, quality, render_cb, user_data);
}

bool OboeDualPathOutput::reconfigureForRecording(bool recording_active, RadioQualityTier quality) {
    return impl_->reconfigureForRecording(recording_active, quality);
}

void OboeDualPathOutput::stop() noexcept {
    if (impl_ != nullptr) {
        impl_->closeStream();
    }
}

} // namespace daytool::radio
