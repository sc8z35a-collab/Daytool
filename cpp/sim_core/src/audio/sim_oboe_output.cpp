#include "audio/sim_oboe_output.hpp"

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
        auto* out = static_cast<float*>(audioData);
        if (synth == nullptr || synth_mutex == nullptr || numFrames <= 0) {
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
    Stop();
#if defined(SIM_HAS_OBOE)
    if (synth == nullptr || synth_mutex == nullptr) {
        return false;
    }
    impl_ = new Impl();
    impl_->synth = synth;
    impl_->synth_mutex = synth_mutex;

    oboe::AudioStreamBuilder builder;
    builder.setDirection(oboe::Direction::Output)
        ->setPerformanceMode(oboe::PerformanceMode::LowLatency)
        ->setSharingMode(oboe::SharingMode::Shared)
        ->setFormat(oboe::AudioFormat::Float)
        ->setChannelCount(oboe::ChannelCount::Stereo)
        ->setSampleRate(static_cast<int32_t>(sample_rate_hz))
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
    running_ = true;
    return true;
#else
    (void)synth;
    (void)synth_mutex;
    (void)sample_rate_hz;
    running_ = true;
    return true;
#endif
}

void OboeAudioOutput::Stop() {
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
    running_ = false;
}

}  // namespace simbench
