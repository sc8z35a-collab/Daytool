#pragma once

#include "rdpk_format.hpp"

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

namespace daytool::radio {

struct MappedPackFile {
    int         fd{-1};
    uint8_t*    mmap_base{nullptr};
    std::size_t mmap_length{0};
    uint64_t    body_offset{0};
    uint64_t    body_size{0};
    uint32_t    station_id{0};
    RdpkSampleFormat format{RdpkSampleFormat::Pcm16Stereo};

    MappedPackFile() = default;
    MappedPackFile(const MappedPackFile&) = delete;
    MappedPackFile& operator=(const MappedPackFile&) = delete;
    MappedPackFile(MappedPackFile&& other) noexcept;
    MappedPackFile& operator=(MappedPackFile&& other) noexcept;
    ~MappedPackFile();

    void closeMapping() noexcept;
};

struct RuntimeRegion {
    RdpkRegionDesc   desc{};
    RdpkSampleFormat format{RdpkSampleFormat::Pcm16Stereo};
    const uint8_t*   hot_head_ptr{nullptr}; // Points into pinned Hot-Head Anon pool
    const uint8_t*   body_ptr{nullptr};     // Points into read-only mmap Body (or built-in body)
    uint32_t         body_byte_len{0};
    uint32_t         hot_head_byte_len{0};
};

struct RuntimeInstrument {
    RdpkInstrumentDesc desc{};
    bool               ready{false};
    int32_t            mapped_file_index{-1};
    uint32_t           first_region{0};
    uint32_t           region_count{0};
    uint64_t           body_start_addr{0};
    uint64_t           body_byte_span{0};
};

// Immutable sample bank snapshot read lock-free on the real-time audio thread.
// Published via atomic pointer swap and retired strictly off the RT thread.
class RdpkBank {
public:
    RdpkBank() = default;
    ~RdpkBank() = default;

    RdpkBank(const RdpkBank&) = delete;
    RdpkBank& operator=(const RdpkBank&) = delete;

    // RT-safe read-only lookup (zero locks, zero allocation).
    const RuntimeRegion* findRegion(uint16_t instrument_id,
                                    uint8_t midi_note,
                                    uint8_t velocity,
                                    uint8_t articulation,
                                    uint32_t rr_counter) const noexcept;

    bool isInstrumentReady(uint16_t instrument_id) const noexcept {
        if (instrument_id >= kRdpkMaxInstruments) return false;
        return (ready_mask_ & (1ULL << instrument_id)) != 0ULL;
    }

    uint64_t readyInstrumentMask() const noexcept { return ready_mask_; }
    uint32_t readyInstrumentCount() const noexcept { return ready_count_; }
    uint32_t anonPoolKb() const noexcept { return anon_pool_kb_; }
    uint32_t bodyMappedKb() const noexcept { return body_mapped_kb_; }
    uint32_t sampleRateHz() const noexcept { return sample_rate_hz_; }
    bool     isFromDiskPack() const noexcept { return from_disk_pack_; }

    const RuntimeInstrument* instrument(uint16_t id) const noexcept {
        if (id >= kRdpkMaxInstruments) return nullptr;
        return &instruments_[id];
    }

    // Idea #A: Markov-driven mmap prefetch / eviction (called strictly off-RT).
    void advisePrefetchInstrument(uint16_t instrument_id) const noexcept;
    void adviseEvictInstrument(uint16_t instrument_id) const noexcept;
    uint32_t measureResidentMmapKb() const noexcept;

    // Decode a single stereo frame [left, right] at exact frame index (RT-safe, zero alloc).
    static void readStereoFrame(const RuntimeRegion& region,
                                uint32_t frame_index,
                                float& out_left,
                                float& out_right) noexcept;

private:
    friend class RdpkLoader;

    uint32_t sample_rate_hz_{48000};
    uint64_t ready_mask_{0};
    uint32_t ready_count_{0};
    uint32_t anon_pool_kb_{0};
    uint32_t body_mapped_kb_{0};
    bool     from_disk_pack_{false};

    std::array<RuntimeInstrument, kRdpkMaxInstruments> instruments_{};
    std::vector<RuntimeRegion> regions_;
    std::vector<uint8_t> hot_head_pool_; // Pinned Anon pool for zero-fault attack frames
    std::vector<uint8_t> builtin_body_;  // Used only when no external .rdpk exists
    std::vector<MappedPackFile> mapped_files_;
};

struct RdpkValidationResult {
    bool        ok{false};
    std::string error;
    uint16_t    instrument_count{0};
    uint32_t    region_count{0};
    uint64_t    hot_head_bytes{0};
    uint64_t    body_bytes{0};
};

// Loads and validates pre-normalized .rdpk packs with 16 KB alignment checks,
// builds the built-in multi-instrument calibration bank when no disk packs exist,
// and implements Idea #A Markov transition-driven mmap prefetching.
class RdpkLoader {
public:
    static constexpr uint32_t kDefaultHotHeadMs = 150;

    // Pure buffer validation entry point (also exercised directly by libFuzzer).
    static RdpkValidationResult validateBuffer(const uint8_t* data, std::size_t size) noexcept;

    // Load all valid *.rdpk files in `pack_root_dir` (respecting `max_anon_mb` cap),
    // falling back to the built-in 40-instrument acoustic bank for any unloaded IDs
    // or if `pack_root_dir` is empty.
    static std::unique_ptr<RdpkBank> loadDirectoryOrBuiltin(const std::string& pack_root_dir,
                                                            uint32_t sample_rate_hz,
                                                            uint32_t max_anon_mb,
                                                            bool high_quality_24bit);

    static std::unique_ptr<RdpkBank> buildBuiltinBank(uint32_t sample_rate_hz,
                                                      bool high_quality_24bit);

    // Idea #A: Prefetch top-K probable next instruments for a station and release cold pages.
    static void runMarkovPrefetch(const RdpkBank& bank,
                                  uint32_t station_id,
                                  uint32_t max_mmap_ws_mb) noexcept;
};

} // namespace daytool::radio
