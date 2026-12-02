#pragma once

#include <cstdint>
#include <mutex>

#include "audio/sim_modal_audio.hpp"

namespace simbench {

/// Output-only Oboe 1.11.2 stream wrapper on Android (ZERO RECORD_AUDIO permission).
/// On non-Android hosts, exposes a safe no-op lifecycle while ModalAudioSynth remains directly testable.
class OboeAudioOutput {
public:
    OboeAudioOutput() = default;
    ~OboeAudioOutput();

    bool Start(ModalAudioSynth* synth, std::mutex* synth_mutex, uint32_t sample_rate_hz);
    void Stop();
    bool IsRunning() const { return running_; }

private:
    bool running_ = false;
#if defined(SIM_HAS_OBOE)
    struct Impl;
    Impl* impl_ = nullptr;
#endif
};

}  // namespace simbench
