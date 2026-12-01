#pragma once

#include <cstdint>

namespace daytool::radio {

// Pre-normalized Radio Instrument Pack binary format (.rdpk v1).
// Eliminates runtime SFZ text parsing attack surface and guarantees 16 KB page alignment
// so Body PCM sections can be cleanly mmap'd (PROT_READ, MAP_SHARED) on Android 16/17+
// without inflating Android 17 MemoryLimiter:AnonSwap.

inline constexpr char kRdpkMagic[8] = {'R', 'D', 'P', 'K', '0', '0', '0', '1'};
inline constexpr uint32_t kRdpkFormatVersion = 1;
inline constexpr uint32_t kRdpkPageAlign = 16384; // 16 KB page boundary
inline constexpr uint32_t kRdpkMaxInstruments = 64;
inline constexpr uint32_t kRdpkMaxRegions = 16384;

enum class RdpkSampleFormat : uint16_t {
    Pcm16Stereo = 1, // Standard quality: 2ch int16_t interleaved (4 bytes/frame)
    Pcm24Stereo = 2, // Ultra quality: 2ch packed 24-bit signed little-endian (6 bytes/frame)
    Pcm32FloatStereo = 3 // Direct 2ch float32 interleaved (8 bytes/frame)
};

enum class InstrumentCategory : uint8_t {
    Keys = 0,
    Strings = 1,
    Woodwinds = 2,
    Brass = 3,
    Bass = 4,
    GuitarPluck = 5,
    Percussion = 6,
    PadTexture = 7
};

#pragma pack(push, 1)
struct RdpkHeader {
    char     magic[8];
    uint32_t version;
    uint32_t flags;
    uint32_t sample_rate_hz;      // Must be 48000
    uint16_t sample_format;       // RdpkSampleFormat
    uint16_t instrument_count;    // <= kRdpkMaxInstruments
    uint32_t region_count;        // <= kRdpkMaxRegions
    uint32_t station_id;          // Owning station pack ID
    uint64_t instruments_offset;  // Offset to RdpkInstrumentDesc[instrument_count]
    uint64_t regions_offset;      // Offset to RdpkRegionDesc[region_count]
    uint64_t hot_head_offset;     // 16 KB aligned Hot-Head PCM blob (pinned in Anon)
    uint64_t hot_head_size;
    uint64_t body_offset;         // 16 KB aligned Body PCM blob (clean mmap)
    uint64_t body_size;
    uint64_t total_file_size;
    uint8_t  content_sha256[32];  // Optional integrity digest over sections
    uint8_t  reserved[24];
};

struct RdpkInstrumentDesc {
    uint16_t instrument_id;       // Canonical DAYTOOL Radio instrument ID (0..63)
    uint8_t  category;            // InstrumentCategory
    uint8_t  gm_program;          // General MIDI program hint (0..127)
    uint8_t  min_note;            // Physical playable lowest MIDI note
    uint8_t  max_note;            // Physical playable highest MIDI note
    uint8_t  default_pan;         // 0..127 (64 = center)
    uint8_t  default_reverb_send; // 0..127
    uint32_t first_region_index;
    uint32_t region_count;
    float    gain_db;             // Normalized calibration gain
    char     name[32];            // Null-terminated ASCII/UTF-8 label
};

struct RdpkRegionDesc {
    uint16_t instrument_id;
    uint8_t  lokey;
    uint8_t  hikey;
    uint8_t  pitch_keycenter;
    uint8_t  lovel;
    uint8_t  hivel;
    uint8_t  rr_index;            // Round-robin slot (0..rr_count-1)
    uint8_t  rr_count;            // >= 1
    uint8_t  articulation;        // 0=sustain, 1=staccato, 2=pizzicato, 3=legato
    uint8_t  loop_mode;           // 0=one-shot, 1=sustain-loop
    uint8_t  reserved0;
    int16_t  tune_cents;
    uint16_t reserved1;
    uint32_t total_frames;        // Total stereo frames (Hot-Head + Body)
    uint32_t hot_head_frames;     // Number of initial frames residing in Hot-Head Anon pool
    uint32_t loop_start_frame;
    uint32_t loop_end_frame;
    uint64_t hot_head_byte_offset; // Relative to header.hot_head_offset
    uint64_t body_byte_offset;     // Relative to header.body_offset
    float    attack_sec;
    float    hold_sec;
    float    decay_sec;
    float    sustain_level;       // 0.0..1.0
    float    release_sec;
    float    filter_cutoff_hz;    // Base low-pass cutoff (200..22000)
    float    region_gain_linear;
};
#pragma pack(pop)

static_assert(sizeof(RdpkHeader) == 144, "RdpkHeader ABI size must remain stable");
static_assert(sizeof(RdpkInstrumentDesc) == 52, "RdpkInstrumentDesc ABI size must remain stable");
static_assert(sizeof(RdpkRegionDesc) == 76, "RdpkRegionDesc ABI size must remain stable");

inline constexpr uint32_t bytesPerStereoFrame(RdpkSampleFormat fmt) noexcept {
    switch (fmt) {
        case RdpkSampleFormat::Pcm16Stereo:      return 4U;
        case RdpkSampleFormat::Pcm24Stereo:      return 6U;
        case RdpkSampleFormat::Pcm32FloatStereo: return 8U;
    }
    return 0U;
}

} // namespace daytool::radio
