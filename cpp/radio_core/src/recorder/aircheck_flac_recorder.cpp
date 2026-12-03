#include "aircheck_flac_recorder.hpp"

#include <FLAC/metadata.h>
#include <FLAC/stream_encoder.h>

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <limits>
#include <sys/stat.h>
#include <unistd.h>

namespace daytool::radio {

namespace {

constexpr uint32_t kPaddingReserveBytes = 16384; // 16 KB reserved for chapters + SEEKTABLE in-place update
constexpr std::size_t kVorbisBudgetBytes = kPaddingReserveBytes - 1024U; // Safe headroom inside 16 KB padding
constexpr uint32_t kFlushIntervalSeconds = 2;
constexpr std::size_t kMaxTagTextLen = 96;

struct RtInFlightGuard {
    std::atomic<uint32_t>& counter;
    explicit RtInFlightGuard(std::atomic<uint32_t>& c) noexcept : counter(c) {
        counter.fetch_add(1U, std::memory_order_acq_rel);
    }
    ~RtInFlightGuard() noexcept {
        counter.fetch_sub(1U, std::memory_order_release);
    }
};

// Strictly validates UTF-8 and strips C0/DEL control bytes so libFLAC never rejects a Vorbis comment entry.
std::string sanitizeTagText(const std::string& raw, const char* fallback) {
    std::string out;
    out.reserve(std::min(raw.size(), kMaxTagTextLen));
    std::size_t i = 0;
    while (i < raw.size() && out.size() < kMaxTagTextLen) {
        const unsigned char b0 = static_cast<unsigned char>(raw[i]);
        if (b0 < 0x80U) {
            ++i;
            if (b0 < 0x20U || b0 == 0x7FU) {
                continue;
            }
            out.push_back(static_cast<char>(b0));
            continue;
        }
        std::size_t seq_len = 0;
        uint32_t cp = 0;
        if ((b0 & 0xE0U) == 0xC0U) {
            seq_len = 2;
            cp = b0 & 0x1FU;
        } else if ((b0 & 0xF0U) == 0xE0U) {
            seq_len = 3;
            cp = b0 & 0x0FU;
        } else if ((b0 & 0xF8U) == 0xF0U) {
            seq_len = 4;
            cp = b0 & 0x07U;
        } else {
            ++i;
            continue;
        }
        if (i + seq_len > raw.size()) {
            break;
        }
        bool valid = true;
        for (std::size_t k = 1; k < seq_len; ++k) {
            const unsigned char bk = static_cast<unsigned char>(raw[i + k]);
            if ((bk & 0xC0U) != 0x80U) {
                valid = false;
                break;
            }
            cp = (cp << 6U) | (bk & 0x3FU);
        }
        if (!valid ||
            (seq_len == 2 && cp < 0x80U) ||
            (seq_len == 3 && (cp < 0x800U || (cp >= 0xD800U && cp <= 0xDFFFU))) ||
            (seq_len == 4 && (cp < 0x10000U || cp > 0x10FFFFU))) {
            ++i;
            continue;
        }
        if (out.size() + seq_len > kMaxTagTextLen) {
            break;
        }
        // Skip C1 control range (U+0080..U+009F)
        if (cp >= 0x80U && cp <= 0x9FU) {
            i += seq_len;
            continue;
        }
        out.append(raw, i, seq_len);
        i += seq_len;
    }
    return out.empty() ? std::string(fallback) : out;
}

std::size_t vorbisEntrySerializedBytes(std::size_t name_len, std::size_t value_len) noexcept {
    // 4-byte Vorbis comment length prefix + NAME + '=' + VALUE
    return 4U + name_len + 1U + value_len;
}

struct FdStreamContext {
    int fd{-1};
    bool write_error{false};
};

FLAC__StreamEncoderWriteStatus fdWriteCallback(const FLAC__StreamEncoder*,
                                               const FLAC__byte buffer[],
                                               size_t bytes,
                                               uint32_t /*samples*/,
                                               uint32_t /*current_frame*/,
                                               void* client_data) {
    auto* ctx = static_cast<FdStreamContext*>(client_data);
    if (ctx == nullptr || ctx->fd < 0) {
        return FLAC__STREAM_ENCODER_WRITE_STATUS_FATAL_ERROR;
    }
    const uint8_t* ptr = buffer;
    size_t remaining = bytes;
    while (remaining > 0) {
        const ssize_t n = ::write(ctx->fd, ptr, remaining);
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n <= 0) {
            ctx->write_error = true;
            return FLAC__STREAM_ENCODER_WRITE_STATUS_FATAL_ERROR;
        }
        ptr += n;
        remaining -= static_cast<size_t>(n);
    }
    return FLAC__STREAM_ENCODER_WRITE_STATUS_OK;
}

FLAC__StreamEncoderSeekStatus fdSeekCallback(const FLAC__StreamEncoder*,
                                             FLAC__uint64 absolute_byte_offset,
                                             void* client_data) {
    auto* ctx = static_cast<FdStreamContext*>(client_data);
    if (ctx == nullptr || ctx->fd < 0) {
        return FLAC__STREAM_ENCODER_SEEK_STATUS_UNSUPPORTED;
    }
    if (absolute_byte_offset > static_cast<FLAC__uint64>(std::numeric_limits<off_t>::max())) {
        return FLAC__STREAM_ENCODER_SEEK_STATUS_ERROR;
    }
    const off_t pos = ::lseek(ctx->fd, static_cast<off_t>(absolute_byte_offset), SEEK_SET);
    return (pos < 0) ? FLAC__STREAM_ENCODER_SEEK_STATUS_ERROR
                     : FLAC__STREAM_ENCODER_SEEK_STATUS_OK;
}

FLAC__StreamEncoderTellStatus fdTellCallback(const FLAC__StreamEncoder*,
                                             FLAC__uint64* absolute_byte_offset,
                                             void* client_data) {
    auto* ctx = static_cast<FdStreamContext*>(client_data);
    if (ctx == nullptr || ctx->fd < 0 || absolute_byte_offset == nullptr) {
        return FLAC__STREAM_ENCODER_TELL_STATUS_UNSUPPORTED;
    }
    const off_t pos = ::lseek(ctx->fd, 0, SEEK_CUR);
    if (pos < 0) {
        return FLAC__STREAM_ENCODER_TELL_STATUS_ERROR;
    }
    *absolute_byte_offset = static_cast<FLAC__uint64>(pos);
    return FLAC__STREAM_ENCODER_TELL_STATUS_OK;
}

// libFLAC metadata chain I/O callbacks operating directly on an open seekable POSIX fd.
struct MetadataFdHandle {
    int fd{-1};
    bool eof_flag{false};
};

size_t metaReadCb(void* ptr, size_t size, size_t nmemb, FLAC__IOHandle handle) {
    auto* h = static_cast<MetadataFdHandle*>(handle);
    if (h == nullptr || h->fd < 0 || ptr == nullptr || size == 0 || nmemb == 0) return 0;
    if (nmemb > std::numeric_limits<size_t>::max() / size) return 0;
    const size_t total = size * nmemb;
    uint8_t* dst = static_cast<uint8_t*>(ptr);
    size_t got = 0;
    while (got < total) {
        const ssize_t n = ::read(h->fd, dst + got, total - got);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) return 0;
        if (n == 0) {
            h->eof_flag = true;
            break;
        }
        got += static_cast<size_t>(n);
    }
    return got / size;
}

size_t metaWriteCb(const void* ptr, size_t size, size_t nmemb, FLAC__IOHandle handle) {
    auto* h = static_cast<MetadataFdHandle*>(handle);
    if (h == nullptr || h->fd < 0 || ptr == nullptr || size == 0 || nmemb == 0) return 0;
    if (nmemb > std::numeric_limits<size_t>::max() / size) return 0;
    const size_t total = size * nmemb;
    const uint8_t* src = static_cast<const uint8_t*>(ptr);
    size_t written = 0;
    while (written < total) {
        const ssize_t n = ::write(h->fd, src + written, total - written);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return 0;
        written += static_cast<size_t>(n);
    }
    return written / size;
}

int metaSeekCb(FLAC__IOHandle handle, FLAC__int64 offset, int whence) {
    auto* h = static_cast<MetadataFdHandle*>(handle);
    if (h == nullptr || h->fd < 0) return -1;
    if (whence != SEEK_SET && whence != SEEK_CUR && whence != SEEK_END) return -1;
    if (offset < static_cast<FLAC__int64>(std::numeric_limits<off_t>::min()) ||
        offset > static_cast<FLAC__int64>(std::numeric_limits<off_t>::max())) {
        return -1;
    }
    h->eof_flag = false;
    return (::lseek(h->fd, static_cast<off_t>(offset), whence) < 0) ? -1 : 0;
}

FLAC__int64 metaTellCb(FLAC__IOHandle handle) {
    auto* h = static_cast<MetadataFdHandle*>(handle);
    if (h == nullptr || h->fd < 0) return -1;
    return static_cast<FLAC__int64>(::lseek(h->fd, 0, SEEK_CUR));
}

int metaEofCb(FLAC__IOHandle handle) {
    auto* h = static_cast<MetadataFdHandle*>(handle);
    if (h == nullptr) return 1;
    return h->eof_flag ? 1 : 0;
}

std::string formatChapterTimestamp(uint64_t frame_offset, uint32_t sample_rate_hz) {
    const uint64_t sr = static_cast<uint64_t>(std::max<uint32_t>(1U, sample_rate_hz));
    const uint64_t whole_sec = frame_offset / sr;
    const uint64_t rem_frames = frame_offset % sr;
    const uint64_t rem_ms = (rem_frames * 1000ULL + (sr / 2ULL)) / sr;
    const uint64_t carry_sec = rem_ms / 1000ULL;
    const uint64_t ms = rem_ms % 1000ULL;
    const uint64_t total_sec = (whole_sec > UINT64_MAX - carry_sec) ? UINT64_MAX : (whole_sec + carry_sec);

    const uint64_t hours = std::min<uint64_t>(total_sec / 3600ULL, 999999ULL);
    const uint64_t mins = (total_sec / 60ULL) % 60ULL;
    const uint64_t secs = total_sec % 60ULL;
    char buf[32];
    std::snprintf(buf, sizeof(buf), "%02llu:%02llu:%02llu.%03llu",
                  static_cast<unsigned long long>(hours),
                  static_cast<unsigned long long>(mins),
                  static_cast<unsigned long long>(secs),
                  static_cast<unsigned long long>(ms));
    return std::string(buf);
}

// Fast TPDF (Triangular Probability Density Function) dither PRNG for 24-bit FLAC quantization.
inline float nextTpdfDither(uint32_t& state) noexcept {
    state = state * 1664525U + 1013904223U;
    const float r1 = static_cast<float>(state >> 8U) * (1.0f / 16777216.0f);
    state = state * 1664525U + 1013904223U;
    const float r2 = static_cast<float>(state >> 8U) * (1.0f / 16777216.0f);
    return (r1 - r2); // [-1, +1] triangular LSB
}

} // namespace

AircheckFlacRecorder::~AircheckFlacRecorder() {
    stopAndFinalize();
}

bool AircheckFlacRecorder::startFromFd(int writable_fd,
                                       uint32_t sample_rate_hz,
                                       uint64_t engine_frame_origin,
                                       const std::string& station_label) {
    std::lock_guard<std::mutex> lock(start_stop_mutex_);
    if (active_.load(std::memory_order_acquire) || encoder_thread_.joinable()) {
        return false;
    }
    if (writable_fd < 0) {
        return false;
    }
    const int dup_fd = ::fcntl(writable_fd, F_DUPFD_CLOEXEC, 0);
    if (dup_fd < 0) {
        return false;
    }

    // Require a seekable descriptor so FLAC header/SEEKTABLE/chapter finalization can succeed.
    if (::lseek(dup_fd, 0, SEEK_SET) < 0) {
        ::close(dup_fd);
        return false;
    }
    while (::ftruncate(dup_fd, 0) < 0) {
        if (errno == EINTR) continue;
        // Non-fatal on non-truncatable streams; encoder seek/tell still governs layout.
        break;
    }

    fd_ = dup_fd;
    sample_rate_hz_ = (sample_rate_hz == 0)
        ? 48000U
        : std::clamp(sample_rate_hz, 8000U, 384000U);
    engine_frame_origin_ = engine_frame_origin;
    total_encoded_frames_ = 0;
    station_label_ = sanitizeTagText(station_label, "DAYTOOL Radio");
    chapters_.clear();

    pcm_ring_.resetAndZero();
    chapter_ring_.resetAndZero();
    recorded_seconds_.store(0, std::memory_order_relaxed);
    recorded_chapters_.store(0, std::memory_order_relaxed);
    dropped_chunks_.store(0, std::memory_order_relaxed);
    encode_error_.store(false, std::memory_order_release);
    stop_requested_.store(false, std::memory_order_release);
    active_.store(true, std::memory_order_release);

    try {
        encoder_thread_ = std::thread(&AircheckFlacRecorder::encoderThreadMain, this);
    } catch (...) {
        active_.store(false, std::memory_order_seq_cst);
        while (rt_in_flight_.load(std::memory_order_acquire) != 0U) {
            std::this_thread::yield();
        }
        ::close(fd_);
        fd_ = -1;
        return false;
    }
    return true;
}

bool AircheckFlacRecorder::startFromPath(const std::string& output_path,
                                         uint32_t sample_rate_hz,
                                         uint64_t engine_frame_origin,
                                         const std::string& station_label) {
    if (output_path.empty() || output_path.find('\0') != std::string::npos) return false;
    int raw_fd = -1;
    do {
        raw_fd = ::open(output_path.c_str(),
                        O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC | O_NOFOLLOW,
                        0600);
    } while (raw_fd < 0 && errno == EINTR);
    if (raw_fd < 0) {
        return false;
    }
    struct stat st{};
    if (::fstat(raw_fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        ::close(raw_fd);
        return false;
    }
    const bool ok = startFromFd(raw_fd, sample_rate_hz, engine_frame_origin, station_label);
    ::close(raw_fd);
    return ok;
}

void AircheckFlacRecorder::pushAudioRt(const float* interleaved_stereo, uint32_t num_frames) noexcept {
    if (!active_.load(std::memory_order_acquire) || interleaved_stereo == nullptr || num_frames == 0) {
        return;
    }
    RtInFlightGuard guard(rt_in_flight_);
    if (!active_.load(std::memory_order_acquire)) {
        return;
    }

    uint32_t offset = 0;
    while (offset < num_frames) {
        const uint32_t n = std::min<uint32_t>(kChunkFrames, num_frames - offset);
        PcmChunk chunk{};
        chunk.num_frames = n;
        std::memcpy(chunk.samples.data(),
                    interleaved_stereo + static_cast<std::size_t>(offset) * 2U,
                    static_cast<std::size_t>(n) * 2U * sizeof(float));
        if (!pcm_ring_.tryPush(chunk)) {
            dropped_chunks_.fetch_add(1, std::memory_order_relaxed);
            break;
        }
        offset += n;
    }
}

void AircheckFlacRecorder::pushChapterRt(const AircheckChapterEvent& chapter) noexcept {
    if (!active_.load(std::memory_order_acquire)) {
        return;
    }
    RtInFlightGuard guard(rt_in_flight_);
    if (!active_.load(std::memory_order_acquire)) {
        return;
    }
    (void)chapter_ring_.tryPush(chapter);
}

bool AircheckFlacRecorder::stopAndFinalize() {
    std::lock_guard<std::mutex> lock(start_stop_mutex_);
    if (!active_.load(std::memory_order_acquire) && !encoder_thread_.joinable()) {
        return true;
    }

    // Quiesce any in-flight RT producer before draining/joining/zeroing the SPSC rings.
    active_.store(false, std::memory_order_seq_cst);
    while (rt_in_flight_.load(std::memory_order_acquire) != 0U) {
        std::this_thread::yield();
    }
    stop_requested_.store(true, std::memory_order_release);

    if (encoder_thread_.joinable()) {
        encoder_thread_.join();
    }

    bool ok = !encode_error_.load(std::memory_order_acquire);
    if (fd_ >= 0) {
        if (ok) {
            ok = writeMetadataChaptersInPlace(fd_);
        }
        int fsync_rc = 0;
        do {
            fsync_rc = ::fsync(fd_);
        } while (fsync_rc < 0 && errno == EINTR);
        if (fsync_rc < 0 && errno != EINVAL && errno != EROFS && errno != EBADF) {
            ok = false;
        }
        ::close(fd_);
        fd_ = -1;
    }

    pcm_ring_.resetAndZero();
    chapter_ring_.resetAndZero();
    return ok;
}

void AircheckFlacRecorder::encoderThreadMain() {
    FLAC__StreamEncoder* enc = FLAC__stream_encoder_new();
    if (enc == nullptr) {
        encode_error_.store(true, std::memory_order_release);
        active_.store(false, std::memory_order_release);
        return;
    }

    bool config_ok =
        FLAC__stream_encoder_set_verify(enc, false) &&
        FLAC__stream_encoder_set_compression_level(enc, 5) &&
        FLAC__stream_encoder_set_channels(enc, 2) &&
        FLAC__stream_encoder_set_bits_per_sample(enc, 24) &&
        FLAC__stream_encoder_set_sample_rate(enc, sample_rate_hz_) &&
        FLAC__stream_encoder_set_blocksize(enc, 4096);

    // Reserve SEEKTABLE template + initial VORBIS_COMMENT + 16 KB PADDING block so
    // stopAndFinalize() can patch exact broadcast chapters in-place without re-writing audio.
    FLAC__StreamMetadata* meta_blocks[3]{};
    meta_blocks[0] = FLAC__metadata_object_new(FLAC__METADATA_TYPE_SEEKTABLE);
    meta_blocks[1] = FLAC__metadata_object_new(FLAC__METADATA_TYPE_VORBIS_COMMENT);
    meta_blocks[2] = FLAC__metadata_object_new(FLAC__METADATA_TYPE_PADDING);

    if (config_ok && meta_blocks[0] != nullptr && meta_blocks[1] != nullptr && meta_blocks[2] != nullptr) {
        config_ok = (FLAC__metadata_object_seektable_template_append_placeholders(meta_blocks[0], 64) != 0);
        auto appendInitComment = [&](const char* name, const char* value) -> bool {
            FLAC__StreamMetadata_VorbisComment_Entry entry{};
            if (!FLAC__metadata_object_vorbiscomment_entry_from_name_value_pair(&entry, name, value)) {
                return false;
            }
            if (!FLAC__metadata_object_vorbiscomment_append_comment(meta_blocks[1], entry, false)) {
                std::free(entry.entry);
                return false;
            }
            return true;
        };
        const std::string title_val = sanitizeTagText(station_label_ + " Aircheck", "DAYTOOL Radio Aircheck");
        config_ok = config_ok &&
                    appendInitComment("ARTIST", "DAYTOOL Radio") &&
                    appendInitComment("TITLE", title_val.c_str());
        meta_blocks[2]->length = kPaddingReserveBytes;
        config_ok = config_ok && (FLAC__stream_encoder_set_metadata(enc, meta_blocks, 3) != 0);
    } else {
        config_ok = false;
    }

    if (!config_ok) {
        for (auto* m : meta_blocks) {
            if (m != nullptr) FLAC__metadata_object_delete(m);
        }
        FLAC__stream_encoder_delete(enc);
        encode_error_.store(true, std::memory_order_release);
        active_.store(false, std::memory_order_release);
        return;
    }

    FdStreamContext fd_ctx{fd_, false};
    const FLAC__StreamEncoderInitStatus init_st = FLAC__stream_encoder_init_stream(
        enc, fdWriteCallback, fdSeekCallback, fdTellCallback, nullptr, &fd_ctx);

    if (init_st != FLAC__STREAM_ENCODER_INIT_STATUS_OK) {
        for (auto* m : meta_blocks) {
            if (m != nullptr) FLAC__metadata_object_delete(m);
        }
        FLAC__stream_encoder_delete(enc);
        encode_error_.store(true, std::memory_order_release);
        active_.store(false, std::memory_order_release);
        return;
    }

    // Track exact Vorbis comment byte budget so finalize never exceeds kPaddingReserveBytes.
    std::size_t vorbis_bytes_used =
        vorbisEntrySerializedBytes(7U, station_label_.size()) +
        vorbisEntrySerializedBytes(7U, 42U) +
        vorbisEntrySerializedBytes(7U, 61U);

    // Seed initial opening chapter at 00:00:00.000
    const std::string open_title = sanitizeTagText("Broadcast Aircheck Start - " + station_label_, "Aircheck Start");
    vorbis_bytes_used += vorbisEntrySerializedBytes(10U, 12U) + vorbisEntrySerializedBytes(14U, open_title.size());
    chapters_.push_back(StoredChapter{0ULL, open_title});
    recorded_chapters_.store(1U, std::memory_order_relaxed);

    std::array<FLAC__int32, kChunkFrames * 2U> pcm24{};
    uint32_t dither_rng = 0x5A17C3E9U;
    uint64_t frames_since_sync = 0;
    const uint64_t sync_period_frames = static_cast<uint64_t>(sample_rate_hz_) * kFlushIntervalSeconds;
    const uint64_t min_chapter_gap = static_cast<uint64_t>(sample_rate_hz_) * 2ULL;

    auto drainChapters = [&]() {
        AircheckChapterEvent ch{};
        while (chapter_ring_.tryPop(ch)) {
            if (chapters_.size() >= 120) continue; // keep well inside 16 KB padding
            // Ignore stale chapters scheduled before aircheck recording started.
            if (ch.frame_position < engine_frame_origin_) {
                continue;
            }
            const uint64_t rel = ch.frame_position - engine_frame_origin_;
            // Avoid duplicate chapter markers less than 2 seconds apart (overflow-safe).
            if (!chapters_.empty()) {
                const uint64_t prev = chapters_.back().relative_frame;
                if (rel <= prev || (rel - prev) < min_chapter_gap) {
                    continue;
                }
            }
            ch.title[sizeof(ch.title) - 1] = '\0';
            const std::string clean_title = sanitizeTagText(std::string(ch.title), "Chapter");
            const std::size_t needed =
                vorbisEntrySerializedBytes(10U, 16U) + vorbisEntrySerializedBytes(14U, clean_title.size());
            if (vorbis_bytes_used + needed > kVorbisBudgetBytes) {
                continue;
            }
            vorbis_bytes_used += needed;
            chapters_.push_back(StoredChapter{rel, clean_title});
            recorded_chapters_.store(static_cast<uint32_t>(chapters_.size()), std::memory_order_relaxed);
        }
    };

    PcmChunk chunk{};
    while (true) {
        bool did_work = false;
        drainChapters();

        while (pcm_ring_.tryPop(chunk)) {
            did_work = true;
            const uint32_t n = std::min<uint32_t>(chunk.num_frames, kChunkFrames);
            for (uint32_t i = 0; i < n * 2U; ++i) {
                const float raw_s = chunk.samples[i];
                const float finite_s = std::isfinite(raw_s) ? raw_s : 0.0f;
                const float clamped = std::clamp(finite_s, -1.0f, 1.0f);
                // 24-bit TPDF dithered quantization ([-8388607, +8388607])
                const float dithered = clamped * 8388606.0f + nextTpdfDither(dither_rng);
                pcm24[i] = static_cast<FLAC__int32>(
                    std::clamp(std::lrintf(dithered), -8388607L, 8388607L));
            }

            if (!FLAC__stream_encoder_process_interleaved(enc, pcm24.data(), n)) {
                fd_ctx.write_error = true;
                break;
            }
            total_encoded_frames_ = (total_encoded_frames_ > UINT64_MAX - n)
                ? UINT64_MAX
                : (total_encoded_frames_ + n);
            frames_since_sync += n;
            const uint64_t secs = total_encoded_frames_ / std::max<uint32_t>(1U, sample_rate_hz_);
            recorded_seconds_.store(
                static_cast<uint32_t>(std::min<uint64_t>(secs, std::numeric_limits<uint32_t>::max())),
                std::memory_order_relaxed);

            if (frames_since_sync >= sync_period_frames) {
                while (::fdatasync(fd_) < 0 && errno == EINTR) {}
                frames_since_sync = 0;
            }
        }

        if (fd_ctx.write_error) {
            break;
        }
        if (stop_requested_.load(std::memory_order_acquire) && pcm_ring_.emptyApprox()) {
            drainChapters();
            break;
        }
        if (!did_work) {
            std::this_thread::sleep_for(std::chrono::milliseconds(4));
        }
    }

    const FLAC__bool finish_ok = FLAC__stream_encoder_finish(enc);
    if (fd_ctx.write_error || !finish_ok) {
        encode_error_.store(true, std::memory_order_release);
    }
    for (auto* m : meta_blocks) {
        if (m != nullptr) FLAC__metadata_object_delete(m);
    }
    FLAC__stream_encoder_delete(enc);
}

bool AircheckFlacRecorder::writeMetadataChaptersInPlace(int fd) {
    if (fd < 0 || total_encoded_frames_ == 0) return false;
    if (::lseek(fd, 0, SEEK_SET) < 0) return false;

    MetadataFdHandle handle{fd, false};
    FLAC__IOCallbacks cbs{};
    cbs.read = metaReadCb;
    cbs.write = metaWriteCb;
    cbs.seek = metaSeekCb;
    cbs.tell = metaTellCb;
    cbs.eof = metaEofCb;
    cbs.close = nullptr;

    FLAC__Metadata_Chain* chain = FLAC__metadata_chain_new();
    if (chain == nullptr) return false;

    if (!FLAC__metadata_chain_read_with_callbacks(chain, &handle, cbs)) {
        FLAC__metadata_chain_delete(chain);
        return false;
    }

    FLAC__Metadata_Iterator* it = FLAC__metadata_iterator_new();
    if (it == nullptr) {
        FLAC__metadata_chain_delete(chain);
        return false;
    }
    FLAC__metadata_iterator_init(it, chain);

    bool found_vc = false;
    // Locate the VORBIS_COMMENT block and populate Idea #B chapter markers (zero score/seed!).
    do {
        if (FLAC__metadata_iterator_get_block_type(it) == FLAC__METADATA_TYPE_VORBIS_COMMENT) {
            FLAC__StreamMetadata* vc = FLAC__metadata_iterator_get_block(it);
            if (vc != nullptr) {
                found_vc = true;
                std::size_t added_bytes = 0;
                auto appendTag = [&](const char* name, const std::string& value) -> bool {
                    const std::size_t entry_bytes =
                        vorbisEntrySerializedBytes(std::strlen(name), value.size());
                    if (added_bytes + entry_bytes > kVorbisBudgetBytes) {
                        return false;
                    }
                    FLAC__StreamMetadata_VorbisComment_Entry entry{};
                    if (!FLAC__metadata_object_vorbiscomment_entry_from_name_value_pair(
                            &entry, name, value.c_str())) {
                        return false;
                    }
                    if (!FLAC__metadata_object_vorbiscomment_append_comment(vc, entry, false)) {
                        std::free(entry.entry);
                        return false;
                    }
                    added_bytes += entry_bytes;
                    return true;
                };

                (void)appendTag("STATION", station_label_);
                (void)appendTag("ENCODER", "DAYTOOL Radio Aircheck (24-bit TPDF FLAC)");
                (void)appendTag("COMMENT", "Live ephemeral broadcast aircheck (no score or seed recorded)");

                for (std::size_t i = 0; i < chapters_.size(); ++i) {
                    char key_time[32];
                    char key_name[32];
                    std::snprintf(key_time, sizeof(key_time), "CHAPTER%03zu", i + 1);
                    std::snprintf(key_name, sizeof(key_name), "CHAPTER%03zuNAME", i + 1);
                    const std::string ts = formatChapterTimestamp(chapters_[i].relative_frame, sample_rate_hz_);
                    const std::size_t pair_bytes =
                        vorbisEntrySerializedBytes(std::strlen(key_time), ts.size()) +
                        vorbisEntrySerializedBytes(std::strlen(key_name), chapters_[i].title.size());
                    if (added_bytes + pair_bytes > kVorbisBudgetBytes) {
                        break;
                    }
                    if (!appendTag(key_time, ts)) break;
                    if (!appendTag(key_name, chapters_[i].title)) break;
                }
            }
            break;
        }
    } while (FLAC__metadata_iterator_next(it));

    FLAC__metadata_iterator_delete(it);
    if (!found_vc) {
        FLAC__metadata_chain_delete(chain);
        return false;
    }
    FLAC__metadata_chain_sort_padding(chain);

    // Only write in-place if it fits inside our 16 KB reserved padding (zero file rewrite).
    bool ok = false;
    if (!FLAC__metadata_chain_check_if_tempfile_needed(chain, true)) {
        if (::lseek(fd, 0, SEEK_SET) >= 0) {
            handle.eof_flag = false;
            ok = FLAC__metadata_chain_write_with_callbacks(chain, true, &handle, cbs) != 0;
        }
    }

    FLAC__metadata_chain_delete(chain);
    return ok;
}

} // namespace daytool::radio
