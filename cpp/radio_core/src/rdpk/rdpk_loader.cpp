#include "rdpk_loader.hpp"
#include "../composer/music_types.hpp"

#include <algorithm>
#include <cerrno>
#include <cmath>
#include <cstring>
#include <filesystem>
#include <limits>

#if defined(__linux__) || defined(__ANDROID__)
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace daytool::radio {

namespace {

constexpr double kTwoPi = 6.28318530717958647692;
constexpr std::size_t kMaxPackFiles = 256;

bool addOverflowU64(uint64_t a, uint64_t b, uint64_t& out) noexcept {
    if (a > std::numeric_limits<uint64_t>::max() - b) return true;
    out = a + b;
    return false;
}

bool mulOverflowU64(uint64_t a, uint64_t b, uint64_t& out) noexcept {
    if (a != 0 && b > std::numeric_limits<uint64_t>::max() / a) return true;
    out = a * b;
    return false;
}

uint32_t clampKbU32(uint64_t bytes) noexcept {
    const uint64_t kb = bytes / 1024ULL;
    return static_cast<uint32_t>(std::min<uint64_t>(kb, std::numeric_limits<uint32_t>::max()));
}

bool isValidPathComponent(const std::filesystem::path& p) {
    const std::string s = p.filename().string();
    if (s.empty() || s == "." || s == "..") return false;
    if (s.find("..") != std::string::npos) return false;
    return true;
}

inline int32_t unpackSigned24LE(const uint8_t* p) noexcept {
    const uint32_t u = static_cast<uint32_t>(p[0]) |
                       (static_cast<uint32_t>(p[1]) << 8U) |
                       (static_cast<uint32_t>(p[2]) << 16U);
    return (u & 0x00800000U) ? static_cast<int32_t>(u | 0xFF000000U)
                             : static_cast<int32_t>(u);
}

inline void packSigned24LE(uint8_t* p, float sample) noexcept {
    const float safe = std::isfinite(sample) ? sample : 0.0f;
    const float clamped = std::clamp(safe, -1.0f, 1.0f);
    const int32_t v = static_cast<int32_t>(std::lrintf(clamped * 8388607.0f));
    p[0] = static_cast<uint8_t>(v & 0xFF);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xFF);
    p[2] = static_cast<uint8_t>((v >> 16) & 0xFF);
}

// Synthesizes realistic, harmonically rich stereo acoustic calibration waveforms for
// each of the 40 canonical instruments so DAYTOOL Radio sounds musical out-of-the-box
// even before external multi-GB CC0 .rdpk station packs are downloaded.
void synthesizeInstrumentWave(const CanonicalInstrumentSpec& spec,
                              uint8_t root_midi_note,
                              uint32_t sample_rate_hz,
                              uint32_t total_frames,
                              RdpkSampleFormat fmt,
                              uint8_t* out_bytes) {
    const uint32_t bpf = bytesPerStereoFrame(fmt);
    if (out_bytes == nullptr || total_frames == 0U || sample_rate_hz == 0U || bpf == 0U) {
        return;
    }
    const double base_freq = 440.0 * std::pow(2.0, (static_cast<double>(root_midi_note) - 69.0) / 12.0);
    const double inv_sr = 1.0 / static_cast<double>(sample_rate_hz);

    // Deterministic slight stereo detuning / harmonic decay per instrument category
    const int max_harmonics = (spec.category == InstrumentCategory::Bass) ? 7
                            : (spec.category == InstrumentCategory::PadTexture) ? 8
                            : (spec.category == InstrumentCategory::Percussion) ? 10
                            : 12;

    uint32_t noise_state = 0x9E3779B9U ^ (static_cast<uint32_t>(spec.id) * 2654435761U) ^ root_midi_note;
    auto nextNoise = [&noise_state]() noexcept -> double {
        noise_state = noise_state * 1664525U + 1013904223U;
        return (static_cast<double>(static_cast<int32_t>(noise_state)) / 2147483648.0);
    };

    for (uint32_t n = 0; n < total_frames; ++n) {
        const double t = static_cast<double>(n) * inv_sr;
        double left = 0.0;
        double right = 0.0;

        if (spec.category == InstrumentCategory::Percussion) {
            const double env_body = std::exp(-t * ((spec.id == 35) ? 4.2 : 12.0));
            const double env_hit  = std::exp(-t * 42.0);
            const double pitch_drop = base_freq * (1.0 + 0.55 * std::exp(-t * 28.0));
            const double tone = std::sin(kTwoPi * pitch_drop * t);
            const double overtone = 0.35 * std::sin(kTwoPi * pitch_drop * 1.58 * t);
            const double noise = nextNoise() * ((spec.id == 34) ? 0.55 : 0.22);
            const double s = (tone + overtone) * env_body * 0.72 + noise * env_hit;
            left = s;
            right = s * 0.96 + nextNoise() * env_hit * 0.08;
        } else {
            double norm = 0.0;
            const double vib_rate = (spec.category == InstrumentCategory::Strings ||
                                     spec.category == InstrumentCategory::Woodwinds) ? 5.1 : 0.0;
            const double vib_depth = (vib_rate > 0.0) ? (0.0028 * std::min(1.0, t * 2.5)) : 0.0;
            const double vib = std::sin(kTwoPi * vib_rate * t) * vib_depth;

            for (int h = 1; h <= max_harmonics; ++h) {
                const double hf = base_freq * static_cast<double>(h) * (1.0 + vib);
                if (hf >= 0.44 * static_cast<double>(sample_rate_hz)) break;

                double amp = 1.0 / std::pow(static_cast<double>(h), 1.25);
                double decay_k = 0.25 * static_cast<double>(h);

                switch (spec.category) {
                    case InstrumentCategory::Keys:
                        amp = (spec.id == 2 || spec.id == 3 || spec.id == 4)
                            ? ((h == 1) ? 1.0 : (h == 2 ? 0.32 : 0.14 / h))
                            : (1.0 / std::pow(static_cast<double>(h), 1.15));
                        decay_k = 0.45 * static_cast<double>(h);
                        break;
                    case InstrumentCategory::Strings:
                        amp = 1.0 / std::pow(static_cast<double>(h), 1.05);
                        decay_k = 0.06 * static_cast<double>(h);
                        break;
                    case InstrumentCategory::Woodwinds:
                        // Emphasize odd harmonics for clarinet-like warmth, mellow highs for flutes
                        amp = ((spec.id == 17 && (h % 2 == 0)) ? 0.22 : 1.0) /
                              std::pow(static_cast<double>(h), 1.35);
                        decay_k = 0.05 * static_cast<double>(h);
                        break;
                    case InstrumentCategory::Brass:
                        amp = (h <= 4 ? (0.8 + 0.15 * h) : 1.0) /
                              std::pow(static_cast<double>(h), 1.10);
                        decay_k = 0.08 * static_cast<double>(h);
                        break;
                    case InstrumentCategory::Bass:
                        amp = 1.0 / std::pow(static_cast<double>(h), 1.45);
                        decay_k = 0.50 * static_cast<double>(h);
                        break;
                    case InstrumentCategory::GuitarPluck:
                        amp = 1.0 / std::pow(static_cast<double>(h), 1.18);
                        decay_k = 0.75 * static_cast<double>(h);
                        break;
                    case InstrumentCategory::PadTexture:
                        amp = 1.0 / std::pow(static_cast<double>(h), 1.50);
                        decay_k = 0.03 * static_cast<double>(h);
                        break;
                    case InstrumentCategory::Percussion:
                        break;
                }

                // Subtle acoustic body resonance & chorus spread between L and R
                const double env = std::exp(-t * decay_k);
                const double phase_l = kTwoPi * hf * t + 0.17 * static_cast<double>(h);
                const double detune_r = 1.0 + 0.00055 * ((h & 1) ? 1.0 : -1.0);
                const double phase_r = kTwoPi * (hf * detune_r) * t + 0.53 * static_cast<double>(h);
                left  += amp * env * std::sin(phase_l);
                right += amp * env * std::sin(phase_r);
                norm  += amp;
            }

            if (norm > 0.0) {
                left /= norm;
                right /= norm;
            }

            // Gentle acoustic breath / hammer / bow transient noise in first 25 ms
            if (t < 0.025) {
                const double atk_env = std::sin(3.14159265 * (t / 0.025));
                const double breath_amt = (spec.category == InstrumentCategory::Woodwinds) ? 0.07
                                        : (spec.category == InstrumentCategory::Keys ||
                                           spec.category == InstrumentCategory::GuitarPluck) ? 0.05
                                        : 0.02;
                left  += nextNoise() * atk_env * breath_amt;
                right += nextNoise() * atk_env * breath_amt;
            }
        }

        // Smooth edge fade-in (1 ms) to guarantee zero DC click
        if (n < 48) {
            const double fade = static_cast<double>(n) / 48.0;
            left *= fade;
            right *= fade;
        }

        const float lf = static_cast<float>(std::clamp(left * 0.85, -0.98, 0.98));
        const float rf = static_cast<float>(std::clamp(right * 0.85, -0.98, 0.98));
        uint8_t* dst = out_bytes + static_cast<std::size_t>(n) * bpf;
        if (fmt == RdpkSampleFormat::Pcm16Stereo) {
            const int16_t l16 = static_cast<int16_t>(std::lrintf(lf * 32767.0f));
            const int16_t r16 = static_cast<int16_t>(std::lrintf(rf * 32767.0f));
            std::memcpy(dst, &l16, 2);
            std::memcpy(dst + 2, &r16, 2);
        } else if (fmt == RdpkSampleFormat::Pcm24Stereo) {
            packSigned24LE(dst, lf);
            packSigned24LE(dst + 3, rf);
        } else {
            std::memcpy(dst, &lf, 4);
            std::memcpy(dst + 4, &rf, 4);
        }
    }
}

} // namespace

MappedPackFile::MappedPackFile(MappedPackFile&& other) noexcept
    : fd(other.fd),
      mmap_base(other.mmap_base),
      mmap_length(other.mmap_length),
      body_offset(other.body_offset),
      body_size(other.body_size),
      station_id(other.station_id),
      format(other.format) {
    other.fd = -1;
    other.mmap_base = nullptr;
    other.mmap_length = 0;
    other.body_offset = 0;
    other.body_size = 0;
    other.station_id = 0;
    other.format = RdpkSampleFormat::Pcm16Stereo;
}

MappedPackFile& MappedPackFile::operator=(MappedPackFile&& other) noexcept {
    if (this != &other) {
        closeMapping();
        fd = other.fd;
        mmap_base = other.mmap_base;
        mmap_length = other.mmap_length;
        body_offset = other.body_offset;
        body_size = other.body_size;
        station_id = other.station_id;
        format = other.format;
        other.fd = -1;
        other.mmap_base = nullptr;
        other.mmap_length = 0;
        other.body_offset = 0;
        other.body_size = 0;
        other.station_id = 0;
        other.format = RdpkSampleFormat::Pcm16Stereo;
    }
    return *this;
}

MappedPackFile::~MappedPackFile() {
    closeMapping();
}

void MappedPackFile::closeMapping() noexcept {
#if defined(__linux__) || defined(__ANDROID__)
    if (mmap_base != nullptr && mmap_length > 0) {
        ::munmap(mmap_base, mmap_length);
    }
    if (fd >= 0) {
        ::close(fd);
    }
#endif
    mmap_base = nullptr;
    mmap_length = 0;
    body_offset = 0;
    body_size = 0;
    station_id = 0;
    format = RdpkSampleFormat::Pcm16Stereo;
    fd = -1;
}

const RuntimeRegion* RdpkBank::findRegion(uint16_t instrument_id,
                                          uint8_t midi_note,
                                          uint8_t velocity,
                                          uint8_t articulation,
                                          uint32_t rr_counter) const noexcept {
    if (instrument_id >= kRdpkMaxInstruments) return nullptr;
    const RuntimeInstrument& inst = instruments_[instrument_id];
    if (!inst.ready || inst.region_count == 0) return nullptr;

    const uint64_t begin64 = inst.first_region;
    const uint64_t end64 = begin64 + static_cast<uint64_t>(inst.region_count);
    if (end64 > static_cast<uint64_t>(regions_.size())) return nullptr;
    const uint32_t begin = inst.first_region;
    const uint32_t end = static_cast<uint32_t>(end64);

    // 1st pass: prefer exact key + velocity + articulation match, with articulation==0 fallback
    // kept separate so fallback regions never crowd out exact articulation matches.
    const RuntimeRegion* best = nullptr;
    uint32_t exact_count = 0;
    uint32_t fallback_count = 0;
    const RuntimeRegion* exact_matches[8]{};
    const RuntimeRegion* fallback_matches[8]{};

    for (uint32_t i = begin; i < end; ++i) {
        const RuntimeRegion& r = regions_[i];
        if (midi_note >= r.desc.lokey && midi_note <= r.desc.hikey &&
            velocity >= r.desc.lovel && velocity <= r.desc.hivel) {
            if (r.desc.articulation == articulation) {
                if (exact_count < 8U) {
                    exact_matches[exact_count] = &r;
                }
                ++exact_count;
            } else if (r.desc.articulation == 0U) {
                if (fallback_count < 8U) {
                    fallback_matches[fallback_count] = &r;
                }
                ++fallback_count;
            }
        }
    }

    if (exact_count > 0U) {
        const uint32_t capped = std::min<uint32_t>(exact_count, 8U);
        return exact_matches[rr_counter % capped];
    }
    if (fallback_count > 0U) {
        const uint32_t capped = std::min<uint32_t>(fallback_count, 8U);
        return fallback_matches[rr_counter % capped];
    }

    // 2nd pass: nearest pitch_keycenter fallback so notes never drop silently.
    int32_t best_dist = 1000;
    for (uint32_t i = begin; i < end; ++i) {
        const RuntimeRegion& r = regions_[i];
        const int32_t dist = std::abs(static_cast<int32_t>(midi_note) -
                                      static_cast<int32_t>(r.desc.pitch_keycenter));
        if (dist < best_dist) {
            best_dist = dist;
            best = &r;
        }
    }
    return best;
}

void RdpkBank::readStereoFrame(const RuntimeRegion& region,
                               uint32_t frame_index,
                               float& out_left,
                               float& out_right) noexcept {
    if (frame_index >= region.desc.total_frames) {
        out_left = 0.0f;
        out_right = 0.0f;
        return;
    }

    const uint32_t bpf = bytesPerStereoFrame(region.format);
    if (bpf == 0) {
        out_left = 0.0f;
        out_right = 0.0f;
        return;
    }
    const uint8_t* ptr = nullptr;

    if (frame_index < region.desc.hot_head_frames) {
        const uint64_t off64 = static_cast<uint64_t>(frame_index) * static_cast<uint64_t>(bpf);
        if (region.hot_head_ptr == nullptr ||
            off64 > UINT64_MAX - bpf ||
            off64 + bpf > static_cast<uint64_t>(region.hot_head_byte_len)) {
            out_left = 0.0f;
            out_right = 0.0f;
            return;
        }
        ptr = region.hot_head_ptr + static_cast<std::size_t>(off64);
    } else {
        const uint32_t body_frame = frame_index - region.desc.hot_head_frames;
        const uint64_t off64 = static_cast<uint64_t>(body_frame) * static_cast<uint64_t>(bpf);
        if (region.body_ptr == nullptr ||
            off64 > UINT64_MAX - bpf ||
            off64 + bpf > static_cast<uint64_t>(region.body_byte_len)) {
            out_left = 0.0f;
            out_right = 0.0f;
            return;
        }
        ptr = region.body_ptr + static_cast<std::size_t>(off64);
    }

    switch (region.format) {
        case RdpkSampleFormat::Pcm16Stereo: {
            int16_t l16 = 0;
            int16_t r16 = 0;
            std::memcpy(&l16, ptr, 2);
            std::memcpy(&r16, ptr + 2, 2);
            constexpr float kInv16 = 1.0f / 32768.0f;
            out_left  = static_cast<float>(l16) * kInv16;
            out_right = static_cast<float>(r16) * kInv16;
            return;
        }
        case RdpkSampleFormat::Pcm24Stereo: {
            constexpr float kInv24 = 1.0f / 8388608.0f;
            out_left  = static_cast<float>(unpackSigned24LE(ptr)) * kInv24;
            out_right = static_cast<float>(unpackSigned24LE(ptr + 3)) * kInv24;
            return;
        }
        case RdpkSampleFormat::Pcm32FloatStereo: {
            float l = 0.0f;
            float r = 0.0f;
            std::memcpy(&l, ptr, 4);
            std::memcpy(&r, ptr + 4, 4);
            out_left  = std::isfinite(l) ? std::clamp(l, -4.0f, 4.0f) : 0.0f;
            out_right = std::isfinite(r) ? std::clamp(r, -4.0f, 4.0f) : 0.0f;
            return;
        }
    }
    out_left = 0.0f;
    out_right = 0.0f;
}

void RdpkBank::advisePrefetchInstrument(uint16_t instrument_id) const noexcept {
#if defined(__linux__) || defined(__ANDROID__)
    if (!from_disk_pack_ || instrument_id >= kRdpkMaxInstruments) return;
    const RuntimeInstrument& inst = instruments_[instrument_id];
    if (!inst.ready || inst.body_start_addr == 0 || inst.body_byte_span == 0) return;
    if (inst.mapped_file_index < 0 ||
        static_cast<std::size_t>(inst.mapped_file_index) >= mapped_files_.size()) {
        return;
    }
    const MappedPackFile& mf = mapped_files_[static_cast<std::size_t>(inst.mapped_file_index)];
    if (mf.mmap_base == nullptr || mf.mmap_length == 0) return;

    const long page_size_l = ::sysconf(_SC_PAGESIZE);
    if (page_size_l <= 0) return;
    const uintptr_t page_size = static_cast<uintptr_t>(page_size_l);
    if ((page_size & (page_size - 1U)) != 0U) return;

    const uintptr_t map_start = reinterpret_cast<uintptr_t>(mf.mmap_base);
    if (map_start > std::numeric_limits<uintptr_t>::max() - mf.mmap_length) return;
    const uintptr_t map_end = map_start + mf.mmap_length;

    const uintptr_t raw_start = static_cast<uintptr_t>(inst.body_start_addr);
    if (raw_start < map_start || raw_start >= map_end) return;
    if (inst.body_byte_span > static_cast<uint64_t>(map_end - raw_start)) return;
    const uintptr_t raw_end = raw_start + static_cast<std::size_t>(inst.body_byte_span);

    uintptr_t aligned_addr = raw_start & ~(page_size - 1U);
    if (aligned_addr < map_start) {
        aligned_addr = map_start;
    }
    if (aligned_addr >= raw_end || (aligned_addr & (page_size - 1U)) != 0U) return;
    const std::size_t len = static_cast<std::size_t>(std::min(raw_end, map_end) - aligned_addr);
    if (len > 0U) {
        ::madvise(reinterpret_cast<void*>(aligned_addr), len, MADV_WILLNEED);
    }
#else
    (void)instrument_id;
#endif
}

void RdpkBank::adviseEvictInstrument(uint16_t instrument_id) const noexcept {
#if defined(__linux__) || defined(__ANDROID__)
    if (!from_disk_pack_ || instrument_id >= kRdpkMaxInstruments) return;
    const RuntimeInstrument& inst = instruments_[instrument_id];
    if (!inst.ready || inst.body_start_addr == 0 || inst.body_byte_span == 0) return;
    if (inst.mapped_file_index < 0 ||
        static_cast<std::size_t>(inst.mapped_file_index) >= mapped_files_.size()) {
        return;
    }
    const MappedPackFile& mf = mapped_files_[static_cast<std::size_t>(inst.mapped_file_index)];
    if (mf.mmap_base == nullptr || mf.mmap_length == 0) return;

    const long page_size_l = ::sysconf(_SC_PAGESIZE);
    if (page_size_l <= 0) return;
    const uintptr_t page_size = static_cast<uintptr_t>(page_size_l);
    if ((page_size & (page_size - 1U)) != 0U) return;

    const uintptr_t map_start = reinterpret_cast<uintptr_t>(mf.mmap_base);
    if (map_start > std::numeric_limits<uintptr_t>::max() - mf.mmap_length) return;
    const uintptr_t map_end = map_start + mf.mmap_length;

    const uintptr_t raw_start = static_cast<uintptr_t>(inst.body_start_addr);
    if (raw_start < map_start || raw_start >= map_end) return;
    if (inst.body_byte_span > static_cast<uint64_t>(map_end - raw_start)) return;
    const uintptr_t raw_end = raw_start + static_cast<std::size_t>(inst.body_byte_span);

    // Round start UP to page boundary so MADV_DONTNEED never evicts adjacent hot headers or another instrument.
    const uintptr_t mask = page_size - 1U;
    if (raw_start > std::numeric_limits<uintptr_t>::max() - mask) return;
    const uintptr_t aligned_addr = (raw_start + mask) & ~mask;
    const uintptr_t clamped_end = std::min(raw_end, map_end) & ~mask;
    if (aligned_addr < map_start || aligned_addr >= clamped_end) return;
    const std::size_t len = static_cast<std::size_t>(clamped_end - aligned_addr);
    if (len > 0U) {
        ::madvise(reinterpret_cast<void*>(aligned_addr), len, MADV_DONTNEED);
    }
#else
    (void)instrument_id;
#endif
}

uint32_t RdpkBank::measureResidentMmapKb() const noexcept {
#if defined(__linux__) || defined(__ANDROID__)
    if (!from_disk_pack_ || mapped_files_.empty()) {
        return body_mapped_kb_;
    }
    const long page_size_l = ::sysconf(_SC_PAGESIZE);
    if (page_size_l <= 0) return body_mapped_kb_;
    const std::size_t page_size = static_cast<std::size_t>(page_size_l);

    constexpr std::size_t kChunkPages = 4096U;
    unsigned char vec[kChunkPages];
    uint64_t resident_bytes = 0;

    for (const auto& mf : mapped_files_) {
        if (mf.mmap_base == nullptr || mf.mmap_length == 0) continue;
        std::size_t offset = 0;
        bool failed = false;
        while (offset < mf.mmap_length) {
            const std::size_t remaining = mf.mmap_length - offset;
            const std::size_t max_chunk_bytes =
                (kChunkPages <= std::numeric_limits<std::size_t>::max() / page_size)
                    ? (kChunkPages * page_size)
                    : remaining;
            const std::size_t chunk_bytes = std::min(remaining, max_chunk_bytes);
            const std::size_t num_pages = (chunk_bytes / page_size) + ((chunk_bytes % page_size) != 0U ? 1U : 0U);
            if (num_pages == 0U || num_pages > kChunkPages) {
                failed = true;
                break;
            }
            if (::mincore(mf.mmap_base + offset, chunk_bytes, vec) == 0) {
                for (std::size_t p = 0; p < num_pages; ++p) {
                    if (vec[p] & 1U) {
                        uint64_t next_res = 0;
                        resident_bytes = addOverflowU64(resident_bytes, page_size, next_res)
                            ? std::numeric_limits<uint64_t>::max()
                            : next_res;
                    }
                }
            } else {
                failed = true;
                break;
            }
            offset += chunk_bytes;
        }
        if (failed) {
            uint64_t next_res = 0;
            resident_bytes = addOverflowU64(resident_bytes, mf.body_size, next_res)
                ? std::numeric_limits<uint64_t>::max()
                : next_res;
        }
    }
    return clampKbU32(resident_bytes);
#else
    return body_mapped_kb_;
#endif
}

RdpkValidationResult RdpkLoader::validateBuffer(const uint8_t* data, std::size_t size) noexcept {
    RdpkValidationResult res;
    try {
        if (data == nullptr || size < sizeof(RdpkHeader)) {
            res.error = "file_too_small_for_header";
            return res;
        }

        RdpkHeader hdr{};
        std::memcpy(&hdr, data, sizeof(RdpkHeader));

        if (std::memcmp(hdr.magic, kRdpkMagic, sizeof(kRdpkMagic)) != 0) {
            res.error = "invalid_magic";
            return res;
        }
        if (hdr.version != kRdpkFormatVersion) {
            res.error = "unsupported_version";
            return res;
        }
        if (hdr.flags != 0U) {
            res.error = "unsupported_flags";
            return res;
        }
        if (hdr.sample_rate_hz != 48000U) {
            res.error = "unsupported_sample_rate";
            return res;
        }
        const auto fmt = static_cast<RdpkSampleFormat>(hdr.sample_format);
        const uint32_t bpf = bytesPerStereoFrame(fmt);
        if (bpf == 0) {
            res.error = "invalid_sample_format";
            return res;
        }
        if (hdr.instrument_count == 0 || hdr.instrument_count > kRdpkMaxInstruments) {
            res.error = "invalid_instrument_count";
            return res;
        }
        if (hdr.region_count == 0 || hdr.region_count > kRdpkMaxRegions) {
            res.error = "invalid_region_count";
            return res;
        }
        if (hdr.total_file_size != static_cast<uint64_t>(size)) {
            res.error = "total_file_size_mismatch";
            return res;
        }
        if ((hdr.hot_head_offset % kRdpkPageAlign) != 0 || (hdr.body_offset % kRdpkPageAlign) != 0) {
            res.error = "section_not_16kb_aligned";
            return res;
        }
        if ((hdr.hot_head_size % bpf) != 0 || (hdr.body_size % bpf) != 0) {
            res.error = "section_size_not_frame_aligned";
            return res;
        }

        uint64_t inst_bytes = 0;
        uint64_t inst_end = 0;
        if (mulOverflowU64(hdr.instrument_count, sizeof(RdpkInstrumentDesc), inst_bytes) ||
            addOverflowU64(hdr.instruments_offset, inst_bytes, inst_end) ||
            hdr.instruments_offset < sizeof(RdpkHeader) ||
            inst_end > hdr.total_file_size) {
            res.error = "instrument_table_out_of_bounds";
            return res;
        }

        uint64_t reg_bytes = 0;
        uint64_t reg_end = 0;
        if (mulOverflowU64(hdr.region_count, sizeof(RdpkRegionDesc), reg_bytes) ||
            addOverflowU64(hdr.regions_offset, reg_bytes, reg_end) ||
            hdr.regions_offset < inst_end ||
            reg_end > hdr.total_file_size) {
            res.error = "region_table_out_of_bounds";
            return res;
        }

        uint64_t hot_end = 0;
        if (addOverflowU64(hdr.hot_head_offset, hdr.hot_head_size, hot_end) ||
            hdr.hot_head_offset < reg_end ||
            hot_end > hdr.total_file_size) {
            res.error = "hot_head_out_of_bounds";
            return res;
        }

        uint64_t body_end = 0;
        if (addOverflowU64(hdr.body_offset, hdr.body_size, body_end) ||
            hdr.body_offset < hot_end ||
            body_end > hdr.total_file_size) {
            res.error = "body_out_of_bounds";
            return res;
        }

        std::array<bool, kRdpkMaxInstruments> seen_inst{};
        std::vector<uint8_t> region_claimed(hdr.region_count, 0U);
        for (uint16_t i = 0; i < hdr.instrument_count; ++i) {
            RdpkInstrumentDesc inst{};
            std::memcpy(&inst, data + hdr.instruments_offset + static_cast<std::size_t>(i) * sizeof(inst), sizeof(inst));
            if (inst.instrument_id >= kRdpkMaxInstruments) {
                res.error = "instrument_id_out_of_range";
                return res;
            }
            if (seen_inst[inst.instrument_id]) {
                res.error = "duplicate_instrument_id";
                return res;
            }
            seen_inst[inst.instrument_id] = true;
            if (inst.category > static_cast<uint8_t>(InstrumentCategory::PadTexture) ||
                inst.gm_program > 127U ||
                inst.default_pan > 127U ||
                inst.default_reverb_send > 127U) {
                res.error = "instrument_metadata_out_of_range";
                return res;
            }
            if (inst.min_note > inst.max_note || inst.max_note > 127) {
                res.error = "instrument_note_range_invalid";
                return res;
            }
            if (!std::isfinite(inst.gain_db) || inst.gain_db < -60.0f || inst.gain_db > 24.0f) {
                res.error = "instrument_gain_invalid";
                return res;
            }
            if (inst.region_count == 0U) {
                res.error = "instrument_empty_region_slice";
                return res;
            }
            uint64_t r_end = 0;
            if (addOverflowU64(inst.first_region_index, inst.region_count, r_end) ||
                r_end > hdr.region_count) {
                res.error = "instrument_region_slice_out_of_bounds";
                return res;
            }
            for (uint32_t r = 0; r < inst.region_count; ++r) {
                const uint32_t reg_idx = inst.first_region_index + r;
                if (region_claimed[reg_idx] != 0U) {
                    res.error = "overlapping_instrument_region_slice";
                    return res;
                }
                region_claimed[reg_idx] = 1U;
                RdpkRegionDesc reg{};
                std::memcpy(
                    &reg,
                    data + hdr.regions_offset +
                        static_cast<std::size_t>(reg_idx) * sizeof(reg),
                    sizeof(reg));
                if (reg.instrument_id != inst.instrument_id) {
                    res.error = "region_instrument_id_mismatch";
                    return res;
                }
            }
        }

        for (uint32_t i = 0; i < hdr.region_count; ++i) {
            RdpkRegionDesc reg{};
            std::memcpy(&reg, data + hdr.regions_offset + static_cast<std::size_t>(i) * sizeof(reg), sizeof(reg));
            if (reg.instrument_id >= kRdpkMaxInstruments ||
                !seen_inst[reg.instrument_id] ||
                reg.lokey > reg.hikey || reg.hikey > 127 ||
                reg.lovel > reg.hivel || reg.hivel > 127 ||
                reg.pitch_keycenter > 127 ||
                reg.rr_count == 0 || reg.rr_index >= reg.rr_count ||
                reg.articulation > 3U ||
                reg.loop_mode > 1U ||
                reg.reserved0 != 0U ||
                reg.reserved1 != 0U ||
                reg.tune_cents < -2400 || reg.tune_cents > 2400) {
                res.error = "region_midi_or_rr_invalid";
                return res;
            }
            if (reg.total_frames == 0 || reg.hot_head_frames > reg.total_frames) {
                res.error = "region_frame_counts_invalid";
                return res;
            }
            if (reg.loop_mode != 0 &&
                (reg.loop_end_frame > reg.total_frames ||
                 reg.loop_start_frame >= reg.loop_end_frame ||
                 (reg.loop_end_frame - reg.loop_start_frame) <= 4U)) {
                res.error = "region_loop_bounds_invalid";
                return res;
            }
            if ((reg.hot_head_byte_offset % bpf) != 0 || (reg.body_byte_offset % bpf) != 0) {
                res.error = "region_pcm_offset_not_frame_aligned";
                return res;
            }
            uint64_t hh_bytes = 0;
            uint64_t hh_end = 0;
            if (mulOverflowU64(reg.hot_head_frames, bpf, hh_bytes) ||
                hh_bytes > std::numeric_limits<uint32_t>::max() ||
                addOverflowU64(reg.hot_head_byte_offset, hh_bytes, hh_end) ||
                hh_end > hdr.hot_head_size) {
                res.error = "region_hot_head_slice_out_of_bounds";
                return res;
            }
            const uint32_t body_frames = reg.total_frames - reg.hot_head_frames;
            uint64_t b_bytes = 0;
            uint64_t b_end = 0;
            if (mulOverflowU64(body_frames, bpf, b_bytes) ||
                b_bytes > std::numeric_limits<uint32_t>::max() ||
                addOverflowU64(reg.body_byte_offset, b_bytes, b_end) ||
                b_end > hdr.body_size) {
                res.error = "region_body_slice_out_of_bounds";
                return res;
            }
            if (!std::isfinite(reg.attack_sec) || reg.attack_sec < 0.0f || reg.attack_sec > 30.0f ||
                !std::isfinite(reg.hold_sec) || reg.hold_sec < 0.0f || reg.hold_sec > 30.0f ||
                !std::isfinite(reg.decay_sec) || reg.decay_sec < 0.0f || reg.decay_sec > 60.0f ||
                !std::isfinite(reg.release_sec) || reg.release_sec < 0.001f || reg.release_sec > 30.0f ||
                !std::isfinite(reg.sustain_level) || reg.sustain_level < 0.0f || reg.sustain_level > 1.0f ||
                !std::isfinite(reg.filter_cutoff_hz) || reg.filter_cutoff_hz < 80.0f || reg.filter_cutoff_hz > 24000.0f ||
                !std::isfinite(reg.region_gain_linear) || reg.region_gain_linear <= 0.0f || reg.region_gain_linear > 8.0f) {
                res.error = "region_dsp_params_invalid";
                return res;
            }
        }

        res.ok = true;
        res.instrument_count = hdr.instrument_count;
        res.region_count = hdr.region_count;
        res.hot_head_bytes = hdr.hot_head_size;
        res.body_bytes = hdr.body_size;
        return res;
    } catch (...) {
        res.ok = false;
        return res;
    }
}

std::unique_ptr<RdpkBank> RdpkLoader::buildBuiltinBank(uint32_t sample_rate_hz,
                                                       bool high_quality_24bit) {
    auto bank = std::make_unique<RdpkBank>();
    bank->sample_rate_hz_ = (sample_rate_hz == 0)
        ? 48000U
        : std::clamp(sample_rate_hz, 8000U, 384000U);
    bank->from_disk_pack_ = false;

    const RdpkSampleFormat fmt = high_quality_24bit
        ? RdpkSampleFormat::Pcm24Stereo
        : RdpkSampleFormat::Pcm16Stereo;
    const uint32_t bpf = bytesPerStereoFrame(fmt);

    // Compact, rich multi-zone layout (3 pitch zones per instrument across 40 instruments = 120 regions)
    // Total memory footprint ~11-16 MB Anon so startup is <40 ms even on host CI and low RAM.
    const uint32_t hot_head_frames = std::min<uint32_t>(
        static_cast<uint32_t>((static_cast<uint64_t>(bank->sample_rate_hz_) * 40ULL) / 1000ULL),
        2048U); // 40 ms Hot-Head
    const uint32_t body_frames = std::max<uint32_t>(
        256U,
        static_cast<uint32_t>((static_cast<uint64_t>(bank->sample_rate_hz_) * 280ULL) / 1000ULL)); // 280 ms loopable Body
    const uint32_t total_frames = hot_head_frames + body_frames;

    constexpr uint32_t kZonesPerInst = 3;
    const std::size_t total_regions = kCanonicalInstrumentCount * kZonesPerInst;
    bank->regions_.reserve(total_regions);
    bank->hot_head_pool_.resize(total_regions * hot_head_frames * bpf);
    bank->builtin_body_.resize(total_regions * body_frames * bpf);

    std::vector<uint8_t> scratch_wave(static_cast<std::size_t>(total_frames) * bpf);

    std::size_t hot_cursor = 0;
    std::size_t body_cursor = 0;

    for (uint16_t id = 0; id < kCanonicalInstrumentCount; ++id) {
        const auto& spec = kCanonicalInstruments[id];
        RuntimeInstrument& rinst = bank->instruments_[id];
        rinst.desc.instrument_id = spec.id;
        rinst.desc.category = static_cast<uint8_t>(spec.category);
        rinst.desc.gm_program = spec.gm_program;
        rinst.desc.min_note = spec.min_note;
        rinst.desc.max_note = spec.max_note;
        rinst.desc.default_pan = spec.default_pan;
        rinst.desc.default_reverb_send = spec.default_reverb_send;
        rinst.desc.first_region_index = static_cast<uint32_t>(bank->regions_.size());
        rinst.desc.region_count = kZonesPerInst;
        rinst.desc.gain_db = spec.gain_db;
        std::strncpy(rinst.desc.name, spec.name, sizeof(rinst.desc.name) - 1);
        rinst.desc.name[sizeof(rinst.desc.name) - 1] = '\0';

        rinst.first_region = rinst.desc.first_region_index;
        rinst.region_count = kZonesPerInst;
        rinst.ready = true;
        bank->ready_mask_ |= (1ULL << id);
        ++bank->ready_count_;

        const int span = std::max(3, static_cast<int>(spec.max_note) - static_cast<int>(spec.min_note));
        const int step = std::max(1, span / static_cast<int>(kZonesPerInst));

        for (uint32_t z = 0; z < kZonesPerInst; ++z) {
            const uint8_t lo = (z == 0)
                ? 0
                : static_cast<uint8_t>(std::min(127, static_cast<int>(spec.min_note) + static_cast<int>(z) * step));
            const uint8_t raw_hi = (z + 1 == kZonesPerInst)
                ? 127
                : static_cast<uint8_t>(std::min(127, static_cast<int>(spec.min_note) + static_cast<int>(z + 1) * step - 1));
            const uint8_t hi = std::max(lo, raw_hi);
            const uint8_t root = static_cast<uint8_t>(std::clamp(
                static_cast<int>(spec.min_note) + static_cast<int>(z) * step + step / 2,
                static_cast<int>(spec.min_note),
                static_cast<int>(spec.max_note)));

            synthesizeInstrumentWave(spec, root, bank->sample_rate_hz_, total_frames, fmt, scratch_wave.data());

            const std::size_t hh_bytes = static_cast<std::size_t>(hot_head_frames) * bpf;
            const std::size_t b_bytes  = static_cast<std::size_t>(body_frames) * bpf;

            std::memcpy(bank->hot_head_pool_.data() + hot_cursor, scratch_wave.data(), hh_bytes);
            std::memcpy(bank->builtin_body_.data() + body_cursor, scratch_wave.data() + hh_bytes, b_bytes);

            RuntimeRegion rr{};
            rr.format = fmt;
            rr.desc.instrument_id = spec.id;
            rr.desc.lokey = lo;
            rr.desc.hikey = hi;
            rr.desc.pitch_keycenter = root;
            rr.desc.lovel = 0;
            rr.desc.hivel = 127;
            rr.desc.rr_index = 0;
            rr.desc.rr_count = 1;
            rr.desc.articulation = 0;
            const bool sustained = (spec.category == InstrumentCategory::Strings ||
                                    spec.category == InstrumentCategory::Woodwinds ||
                                    spec.category == InstrumentCategory::Brass ||
                                    spec.category == InstrumentCategory::PadTexture ||
                                    spec.id == 5);
            rr.desc.loop_mode = sustained ? 1 : 0;
            rr.desc.total_frames = total_frames;
            rr.desc.hot_head_frames = hot_head_frames;
            // Align loop length to an integer number of root cycles for clickless looping.
            const double root_hz = 440.0 * std::pow(2.0, (static_cast<double>(root) - 69.0) / 12.0);
            const uint32_t max_period = std::max<uint32_t>(32U, body_frames / 3U);
            const uint32_t period = std::clamp<uint32_t>(
                static_cast<uint32_t>(std::lrint(static_cast<double>(bank->sample_rate_hz_) / root_hz)),
                32U,
                max_period);
            const uint32_t loop_start = std::min<uint32_t>(hot_head_frames + period, total_frames - 32U);
            const uint32_t avail = (total_frames > loop_start + period)
                ? (total_frames - loop_start - period)
                : 0U;
            const uint32_t loop_cycles = std::max<uint32_t>(1U, avail / period);
            uint32_t loop_end = loop_start + std::min<uint32_t>(
                loop_cycles * period,
                total_frames - 1U - loop_start);
            if (loop_end <= loop_start + 16U) {
                loop_end = std::min<uint32_t>(total_frames - 1U, loop_start + 16U);
            }
            rr.desc.loop_start_frame = loop_start;
            rr.desc.loop_end_frame = loop_end;
            rr.desc.hot_head_byte_offset = hot_cursor;
            rr.desc.body_byte_offset = body_cursor;
            rr.desc.attack_sec = spec.attack_sec;
            rr.desc.hold_sec = 0.01f;
            rr.desc.decay_sec = spec.decay_sec;
            rr.desc.sustain_level = spec.sustain_level;
            rr.desc.release_sec = spec.release_sec;
            rr.desc.filter_cutoff_hz = spec.cutoff_hz;
            rr.desc.region_gain_linear = std::pow(10.0f, spec.gain_db / 20.0f);

            rr.hot_head_ptr = bank->hot_head_pool_.data() + hot_cursor;
            rr.hot_head_byte_len = static_cast<uint32_t>(hh_bytes);
            rr.body_ptr = bank->builtin_body_.data() + body_cursor;
            rr.body_byte_len = static_cast<uint32_t>(b_bytes);

            bank->regions_.push_back(rr);
            hot_cursor += hh_bytes;
            body_cursor += b_bytes;
        }
    }

    uint64_t anon_bytes = 0;
    if (addOverflowU64(bank->hot_head_pool_.size(), bank->builtin_body_.size(), anon_bytes)) {
        anon_bytes = std::numeric_limits<uint64_t>::max();
    }
    bank->anon_pool_kb_ = clampKbU32(anon_bytes);
    bank->body_mapped_kb_ = 0;
    return bank;
}

std::unique_ptr<RdpkBank> RdpkLoader::loadDirectoryOrBuiltin(const std::string& pack_root_dir,
                                                             uint32_t sample_rate_hz,
                                                             uint32_t max_anon_mb,
                                                             bool high_quality_24bit) {
    if (pack_root_dir.empty() || pack_root_dir.find('\0') != std::string::npos) {
        return buildBuiltinBank(sample_rate_hz, high_quality_24bit);
    }

#if defined(__linux__) || defined(__ANDROID__)
    std::error_code ec;
    const std::filesystem::path root(pack_root_dir);
    if (!std::filesystem::exists(root, ec) || !std::filesystem::is_directory(root, ec)) {
        return buildBuiltinBank(sample_rate_hz, high_quality_24bit);
    }

    std::vector<std::filesystem::path> pack_files;
    for (const auto& entry : std::filesystem::directory_iterator(root, ec)) {
        if (ec) break;
        if (pack_files.size() >= kMaxPackFiles) break;
        if (!entry.is_regular_file(ec) || entry.is_symlink(ec)) continue;
        if (entry.path().extension() == ".rdpk" && isValidPathComponent(entry.path())) {
            pack_files.push_back(entry.path());
        }
    }
    if (pack_files.empty()) {
        return buildBuiltinBank(sample_rate_hz, high_quality_24bit);
    }
    auto packRank = [high_quality_24bit](const std::filesystem::path& p) -> int {
        const std::string name = p.filename().string();
        const bool is_starter = (name.find("starter") != std::string::npos);
        const bool is_ultra   = (name.find("ultra") != std::string::npos || name.find("24bit") != std::string::npos);
        const bool is_std     = (name.find("standard") != std::string::npos);
        if (high_quality_24bit) {
            if (is_ultra && !is_starter) return 0;
            if (is_std && !is_starter)   return 1;
            if (!is_starter)             return 2;
            return 3;
        } else {
            if (is_std && !is_starter)   return 0;
            if (!is_starter && !is_ultra) return 1;
            if (is_ultra && !is_starter) return 2;
            return 3;
        }
    };
    std::sort(pack_files.begin(), pack_files.end(),
              [&](const std::filesystem::path& a, const std::filesystem::path& b) {
                  const int ra = packRank(a);
                  const int rb = packRank(b);
                  if (ra != rb) return ra < rb;
                  return a.filename().string() < b.filename().string();
              });

    auto bank = std::make_unique<RdpkBank>();
    bank->sample_rate_hz_ = 48000U;
    bank->from_disk_pack_ = true;

    const uint64_t max_hot_head_bytes = static_cast<uint64_t>(std::max<uint32_t>(16U, max_anon_mb / 4U)) * 1024ULL * 1024ULL;
    uint64_t total_hot_bytes = 0;
    uint64_t total_body_bytes = 0;
    uint64_t planned_mask = 0;

    // 1st pass: open, mmap read-only, validate every .rdpk file safely (O_NOFOLLOW).
    struct PendingPack {
        MappedPackFile mf;
        RdpkHeader hdr;
    };
    std::vector<PendingPack> valid_packs;

    for (const auto& path : pack_files) {
        int fd = -1;
        do {
            fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
        } while (fd < 0 && errno == EINTR);
        if (fd < 0) continue;
        struct stat st{};
        if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) ||
            st.st_size < static_cast<off_t>(sizeof(RdpkHeader)) ||
            static_cast<uint64_t>(st.st_size) > static_cast<uint64_t>(std::numeric_limits<std::size_t>::max())) {
            ::close(fd);
            continue;
        }
        const std::size_t file_size = static_cast<std::size_t>(st.st_size);
        void* mapped = ::mmap(nullptr, file_size, PROT_READ, MAP_SHARED, fd, 0);
        if (mapped == MAP_FAILED) {
            ::close(fd);
            continue;
        }
        const auto* base = static_cast<const uint8_t*>(mapped);
        const RdpkValidationResult val = validateBuffer(base, file_size);
        if (!val.ok) {
            ::munmap(mapped, file_size);
            ::close(fd);
            continue;
        }

        RdpkHeader hdr{};
        std::memcpy(&hdr, base, sizeof(RdpkHeader));

        // Skip packs that contribute zero new instruments (e.g. starter superseded by full studio pack).
        uint64_t pack_mask = 0;
        for (uint16_t i = 0; i < hdr.instrument_count; ++i) {
            RdpkInstrumentDesc idesc{};
            std::memcpy(&idesc,
                        base + hdr.instruments_offset + static_cast<std::size_t>(i) * sizeof(idesc),
                        sizeof(idesc));
            if (idesc.instrument_id < kRdpkMaxInstruments && idesc.region_count > 0) {
                pack_mask |= (1ULL << idesc.instrument_id);
            }
        }
        if ((pack_mask & ~planned_mask) == 0ULL) {
            ::munmap(mapped, file_size);
            ::close(fd);
            continue;
        }
        uint64_t next_hot_bytes = 0;
        uint64_t next_body_bytes = 0;
        if (addOverflowU64(total_hot_bytes, val.hot_head_bytes, next_hot_bytes) ||
            next_hot_bytes > max_hot_head_bytes ||
            next_hot_bytes > static_cast<uint64_t>(std::numeric_limits<std::size_t>::max()) ||
            addOverflowU64(total_body_bytes, hdr.body_size, next_body_bytes)) {
            ::munmap(mapped, file_size);
            ::close(fd);
            continue;
        }

        MappedPackFile mf;
        mf.fd = fd;
        mf.mmap_base = const_cast<uint8_t*>(base);
        mf.mmap_length = file_size;
        mf.body_offset = hdr.body_offset;
        mf.body_size = hdr.body_size;
        mf.station_id = hdr.station_id;
        mf.format = static_cast<RdpkSampleFormat>(hdr.sample_format);

        total_hot_bytes = next_hot_bytes;
        total_body_bytes = next_body_bytes;
        planned_mask |= pack_mask;
        valid_packs.push_back(PendingPack{std::move(mf), hdr});
    }

    if (valid_packs.empty()) {
        return buildBuiltinBank(sample_rate_hz, high_quality_24bit);
    }

    bank->hot_head_pool_.resize(static_cast<std::size_t>(total_hot_bytes));
    std::size_t hot_cursor = 0;
    const long page_size_l = ::sysconf(_SC_PAGESIZE);
    const uintptr_t page_size = (page_size_l > 0) ? static_cast<uintptr_t>(page_size_l) : 0U;

    for (auto& vp : valid_packs) {
        const uint8_t* base = vp.mf.mmap_base;
        const std::size_t file_size = vp.mf.mmap_length;
        const RdpkHeader& hdr = vp.hdr;
        const auto fmt = static_cast<RdpkSampleFormat>(hdr.sample_format);
        const uint32_t bpf = bytesPerStereoFrame(fmt);
        const int32_t mf_index = static_cast<int32_t>(bank->mapped_files_.size());

        // Pin Hot-Head attack frames into Anon pool so note-on never page-faults on flash.
        uint8_t* pack_hot_base = bank->hot_head_pool_.data() + hot_cursor;
        if (hdr.hot_head_size > 0) {
            std::memcpy(pack_hot_base, base + hdr.hot_head_offset, static_cast<std::size_t>(hdr.hot_head_size));
        }
        const uint8_t* pack_body_base = base + hdr.body_offset;

        for (uint16_t i = 0; i < hdr.instrument_count; ++i) {
            RdpkInstrumentDesc idesc{};
            std::memcpy(&idesc,
                        base + hdr.instruments_offset + static_cast<std::size_t>(i) * sizeof(idesc),
                        sizeof(idesc));
            if (idesc.instrument_id >= kRdpkMaxInstruments) continue;
            // Keep first loaded pack per instrument ID (deterministic sort order).
            if (bank->instruments_[idesc.instrument_id].ready) continue;

            RuntimeInstrument& rinst = bank->instruments_[idesc.instrument_id];
            rinst.desc = idesc;
            rinst.desc.name[sizeof(rinst.desc.name) - 1] = '\0';
            rinst.mapped_file_index = mf_index;
            rinst.first_region = static_cast<uint32_t>(bank->regions_.size());
            rinst.region_count = idesc.region_count;

            uintptr_t min_body = std::numeric_limits<uintptr_t>::max();
            uintptr_t max_body = 0;

            for (uint32_t r = 0; r < idesc.region_count; ++r) {
                const uint32_t reg_idx = idesc.first_region_index + r;
                RdpkRegionDesc rdesc{};
                std::memcpy(&rdesc,
                            base + hdr.regions_offset + static_cast<std::size_t>(reg_idx) * sizeof(rdesc),
                            sizeof(rdesc));

                RuntimeRegion rr{};
                rr.desc = rdesc;
                rr.format = fmt;
                rr.hot_head_ptr = pack_hot_base + rdesc.hot_head_byte_offset;
                rr.hot_head_byte_len = static_cast<uint32_t>(
                    static_cast<uint64_t>(rdesc.hot_head_frames) * static_cast<uint64_t>(bpf));
                const uint32_t b_frames = rdesc.total_frames - rdesc.hot_head_frames;
                rr.body_ptr = pack_body_base + rdesc.body_byte_offset;
                rr.body_byte_len = static_cast<uint32_t>(
                    static_cast<uint64_t>(b_frames) * static_cast<uint64_t>(bpf));

                if (rr.body_byte_len > 0) {
                    const uintptr_t s = reinterpret_cast<uintptr_t>(rr.body_ptr);
                    const uintptr_t e = s + rr.body_byte_len;
                    min_body = std::min(min_body, s);
                    max_body = std::max(max_body, e);
                }
                bank->regions_.push_back(rr);
            }

            if (min_body < max_body) {
                rinst.body_start_addr = static_cast<uint64_t>(min_body);
                rinst.body_byte_span = static_cast<uint64_t>(max_body - min_body);
            }
            rinst.ready = (rinst.region_count > 0);
            if (rinst.ready) {
                bank->ready_mask_ |= (1ULL << idesc.instrument_id);
                ++bank->ready_count_;
            }
        }

        // Release initial sequential read-ahead pages strictly inside the page-aligned Hot-Head slice.
        if (hdr.hot_head_size > 0 && page_size > 0U && (page_size & (page_size - 1U)) == 0U) {
            const uintptr_t map_start = reinterpret_cast<uintptr_t>(base);
            const uintptr_t map_end = map_start + file_size;
            const uintptr_t hh_start = map_start + static_cast<std::size_t>(hdr.hot_head_offset);
            const uintptr_t hh_end = hh_start + static_cast<std::size_t>(hdr.hot_head_size);
            const uintptr_t mask = page_size - 1U;
            if (hh_start <= std::numeric_limits<uintptr_t>::max() - mask) {
                const uintptr_t aligned_start = (hh_start + mask) & ~mask;
                const uintptr_t aligned_end = std::min(hh_end, map_end) & ~mask;
                if (aligned_start >= map_start && aligned_start < aligned_end) {
                    ::madvise(reinterpret_cast<void*>(aligned_start),
                              static_cast<std::size_t>(aligned_end - aligned_start),
                              MADV_DONTNEED);
                }
            }
        }

        hot_cursor += static_cast<std::size_t>(hdr.hot_head_size);
        bank->mapped_files_.push_back(std::move(vp.mf));
    }

    bank->anon_pool_kb_ = clampKbU32(total_hot_bytes);
    bank->body_mapped_kb_ = clampKbU32(total_body_bytes);

    if (bank->ready_count_ == 0) {
        return buildBuiltinBank(sample_rate_hz, high_quality_24bit);
    }
    return bank;
#else
    (void)max_anon_mb;
    return buildBuiltinBank(sample_rate_hz, high_quality_24bit);
#endif
}

void RdpkLoader::runMarkovPrefetch(const RdpkBank& bank,
                                   uint32_t station_id,
                                   uint32_t max_mmap_ws_mb) noexcept {
    if (!bank.isFromDiskPack()) return;

    const StationProfile& st = stationProfile(station_id);
    std::array<bool, kRdpkMaxInstruments> keep{};

    auto mark = [&](uint8_t id) {
        if (id < kRdpkMaxInstruments && bank.isInstrumentReady(id)) {
            keep[id] = true;
            bank.advisePrefetchInstrument(id);
        }
    };

    for (uint8_t id : st.lead_instruments)    mark(id);
    for (uint8_t id : st.harmony_instruments) mark(id);
    for (uint8_t id : st.bass_instruments)    mark(id);
    for (uint8_t id : st.perc_instruments)    mark(id);
    for (uint8_t id : st.pad_instruments)     mark(id);

    // If resident mmap working set exceeds cap, advise kernel to reclaim cold instruments.
    const uint64_t resident_kb = static_cast<uint64_t>(bank.measureResidentMmapKb());
    const uint64_t cap_kb = static_cast<uint64_t>(std::max<uint32_t>(64U, max_mmap_ws_mb)) * 1024ULL;
    if (resident_kb > cap_kb) {
        for (uint16_t id = 0; id < kRdpkMaxInstruments; ++id) {
            if (!keep[id] && bank.isInstrumentReady(id)) {
                bank.adviseEvictInstrument(id);
            }
        }
    }
}

} // namespace daytool::radio
