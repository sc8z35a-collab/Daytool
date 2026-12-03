#include "audio/sim_oboe_output.hpp"

#include <algorithm>

#if defined(SIM_HAS_OBOE)
#include <oboe/Oboe.h>
#endif

namespace simbench {

#if defined(SIM_HAS_OBOE)
struct OboeAudioOutput::Impl : public oboe::AudioStreamDataCallback {
    ModalAudioSynth* synth = nullptr;
    std::mutex* synth_mutex = nullptr;
    std::shared_ptr<oboe::AudioStream> stream;

    oboe::DataCallbackResult onAudioReady(
        oboe::AudioStream* /*audioStream*/,
        void* audioData,
        int32_t numFrames
    ) override {
        if (audioData == nullptr || numFrames <= 0) {
            return oboe::DataCallbackResult::Continue;
        }
        auto* out = static_cast<float*>(audioData);
        if (synth == nullptr || synth_mutex == nullptr) {
            std::fill(out, out + static_cast<size_t>(numFrames) * 2u, 0.0f);
            return oboe::DataCallbackResult::Continue;
        }
        std::unique_lock<std::mutex> lock(*synth_mutex, std::try_to_lock);
        if (lock.owns_lock()) {
            synth->RenderStereo(out, static_cast<size_t>(numFrames));
        } else {
            std::fill(out, out + static_cast<size_t>(numFrames) * 2u, 0.0f);
        }
        return oboe::DataCallbackResult::Continue;
    }
};
#endif

OboeAudioOutput::~OboeAudioOutput() {
    Stop();
}

bool OboeAudioOutput::Start(ModalAudioSynth* synth, std::mutex* synth_mutex, uint32_t sample_rate_hz) {
    std::lock_guard<std::mutex> lock(lifecycle_mutex_);
    StopLocked();
    if (synth == nullptr || synth_mutex == nullptr) {
        return false;
    }
    const uint32_t clamped_sr = std::clamp(sample_rate_hz, 24000u, 96000u);
#if defined(SIM_HAS_OBOE)
    impl_ = new Impl();
    impl_->synth = synth;
    impl_->synth_mutex = synth_mutex;

    oboe::AudioStreamBuilder builder;
    builder.setDirection(oboe::Direction::Output)
        ->setPerformanceMode(oboe::PerformanceMode::LowLatency)
        ->setSharingMode(oboe::SharingMode::Shared)
        ->setFormat(oboe::AudioFormat::Float)
        ->setChannelCount(oboe::ChannelCount::Stereo)
        ->setSampleRate(static_cast<int32_t>(clamped_sr))
        ->setUsage(oboe::Usage::Game)
        ->setContentType(oboe::ContentType::Sonification)
        ->setDataCallback(impl_);

    const oboe::Result open_res = builder.openStream(impl_->stream);
    if (open_res != oboe::Result::OK || !impl_->stream) {
        delete impl_;
        impl_ = nullptr;
        return false;
    }
    if (impl_->stream->requestStart() != oboe::Result::OK) {
        impl_->stream->close();
        delete impl_;
        impl_ = nullptr;
        return false;
    }
    running_.store(true, std::memory_order_release);
    return true;
#else
    (void)clamped_sr;
    running_.store(true, std::memory_order_release);
    return true;
#endif
}

void OboeAudioOutput::StopLocked() {
#if defined(SIM_HAS_OBOE)
    if (impl_ != nullptr) {
        if (impl_->stream) {
            impl_->stream->requestStop();
            impl_->stream->close();
        }
        delete impl_;
        impl_ = nullptr;
    }
#endif
    running_.store(false, std::memory_order_release);
}

void OboeAudioOutput::Stop() {
    std::lock_guard<std::mutex> lock(lifecycle_mutex_);
    StopLocked();
}

}  // namespace simbench
