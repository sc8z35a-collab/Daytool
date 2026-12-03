#pragma once

#include "../composer/music_types.hpp"
#include "../core/lock_free_ring.hpp"

#include <array>
#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace daytool::radio {

// Idea #B: Real-Time Aircheck Lossless FLAC Recorder (48 kHz / 24-bit TPDF dither).
// - Strictly forward-only from Record Start until Stop (no rewind / no past history).
// - Decoupled from RT audio thread via lock-free SPSC ring (zero allocation / zero I/O on RT).
// - Supports Android MediaStore ParcelFileDescriptor (via dup()) and host filesystem paths.
// - Periodic 2-second flush for crash resilience + SEEKTABLE + VORBIS_COMMENT chapter markers
//   at form/modulation/ensemble transitions (zero MIDI score / zero RNG seed stored).
class AircheckFlacRecorder {
public:
    static constexpr uint32_t kChunkFrames = 512;

    struct PcmChunk {
        uint32_t num_frames;
        std::array<float, kChunkFrames * 2U> samples;
    };

    AircheckFlacRecorder() = default;
    ~AircheckFlacRecorder();

    AircheckFlacRecorder(const AircheckFlacRecorder&) = delete;
    AircheckFlacRecorder& operator=(const AircheckFlacRecorder&) = delete;

    // Start recording to a writable POSIX file descriptor (duplicated via dup()).
    bool startFromFd(int writable_fd,
                     uint32_t sample_rate_hz,
                     uint64_t engine_frame_origin,
                     const std::string& station_label);

    // Start recording to a filesystem path (creates/truncates O_RDWR | O_CREAT | O_TRUNC).
    bool startFromPath(const std::string& output_path,
                       uint32_t sample_rate_hz,
                       uint64_t engine_frame_origin,
                       const std::string& station_label);

    // RT-safe: enqueue stereo float32 frames (zero alloc, zero lock, non-blocking).
    void pushAudioRt(const float* interleaved_stereo, uint32_t num_frames) noexcept;

    // RT-safe: enqueue a broadcast chapter marker (zero alloc, zero lock).
    void pushChapterRt(const AircheckChapterEvent& chapter) noexcept;

    // Drains ring, finalizes FLAC stream, writes SEEKTABLE & VORBIS_COMMENT chapter tags, closes fd.
    bool stopAndFinalize();

    bool isRecording() const noexcept { return active_.load(std::memory_order_acquire); }
    uint32_t recordedSeconds() const noexcept { return recorded_seconds_.load(std::memory_order_relaxed); }
    uint32_t recordedChapters() const noexcept { return recorded_chapters_.load(std::memory_order_relaxed); }
    uint64_t droppedChunks() const noexcept { return dropped_chunks_.load(std::memory_order_relaxed); }

private:
    void encoderThreadMain();
    bool writeMetadataChaptersInPlace(int fd);

    std::atomic<bool> active_{false};
    std::atomic<bool> stop_requested_{false};
    std::atomic<bool> encode_error_{false};
    std::atomic<uint32_t> rt_in_flight_{0};
    std::atomic<uint32_t> recorded_seconds_{0};
    std::atomic<uint32_t> recorded_chapters_{0};
    std::atomic<uint64_t> dropped_chunks_{0};

    int fd_{-1};
    uint32_t sample_rate_hz_{48000};
    uint64_t engine_frame_origin_{0};
    uint64_t total_encoded_frames_{0};
    std::string station_label_;

    // Recorded chapter events (collected off-RT on encoder thread, written at finalize).
    struct StoredChapter {
        uint64_t relative_frame;
        std::string title;
    };
    std::vector<StoredChapter> chapters_;

    // ~2.7 seconds of lock-free buffering at 48 kHz (256 * 512 frames = 131,072 frames)
    LockFreeSpscRing<PcmChunk, 256> pcm_ring_;
    LockFreeSpscRing<AircheckChapterEvent, 64> chapter_ring_;

    std::thread encoder_thread_;
    std::mutex start_stop_mutex_;
};

} // namespace daytool::radio
