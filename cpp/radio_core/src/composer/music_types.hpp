#pragma once

#include "../rdpk/rdpk_format.hpp"

#include <array>
#include <cstdint>

namespace daytool::radio {

inline constexpr uint32_t kCanonicalInstrumentCount = 40;
inline constexpr uint32_t kStationCount = 5;

enum class FormSection : uint8_t {
    Intro       = 0,
    ThemeA      = 1,
    BridgeB     = 2,
    Development = 3,
    Coda        = 4
};

enum class TrackRole : uint8_t {
    Lead    = 0,
    Harmony = 1,
    Bass    = 2,
    Perc    = 3,
    Pad     = 4
};

enum class ScaleMode : uint8_t {
    Major  = 0,
    Minor  = 1,
    Dorian = 2,
    Lydian = 3
};

struct CanonicalInstrumentSpec {
    uint16_t           id;
    InstrumentCategory category;
    uint8_t            gm_program;
    uint8_t            min_note;
    uint8_t            max_note;
    uint8_t            default_pan;         // 0..127 (64 center)
    uint8_t            default_reverb_send; // 0..127
    float              gain_db;
    float              attack_sec;
    float              decay_sec;
    float              sustain_level;
    float              release_sec;
    float              cutoff_hz;
    const char*        name;
};

struct StationProfile {
    uint16_t    station_id;
    const char* name;
    const char* genre_tag;
    float       min_bpm;
    float       max_bpm;
    ScaleMode   preferred_mode;
    uint8_t     lead_instruments[4];
    uint8_t     harmony_instruments[4];
    uint8_t     bass_instruments[2];
    uint8_t     perc_instruments[2];
    uint8_t     pad_instruments[2];
};

// Trivially copyable event passed across lock-free SPSC ring from Composer -> Synth RT thread.
struct NoteEvent {
    uint64_t  start_frame;       // Absolute audio frame timestamp
    uint32_t  duration_frames;   // Note duration in frames (0 for one-shot perc)
    uint16_t  instrument_id;     // Canonical instrument ID (0..63)
    uint8_t   midi_note;         // 0..127
    uint8_t   velocity;          // 1..127
    uint8_t   role;              // TrackRole
    uint8_t   articulation;      // 0=sustain, 1=staccato, 2=pizzicato, 3=legato
    uint8_t   expression_cc11;   // 1..127
    uint8_t   sustain_cc64;      // 0 or 127
    int16_t   pitch_bend_cents;  // -200..+200
    uint8_t   pan;               // 0..127
    uint8_t   reverb_send;       // 0..127
};

// Lookahead per-bar spatial mix cue (Idea #3: Auto-Orchestration Spatial Mixer).
struct BarMixCue {
    uint64_t start_frame;
    uint16_t station_id;
    int16_t  bpm_x10;
    uint8_t  key_pc;            // bits 0..3 pitch class, bit 4 minor flag
    uint8_t  form_section;      // FormSection
    uint8_t  energy_u8;         // 0..255
    uint8_t  lead_density_u8;   // 0..255 (drives harmony/pad sidechain EQ)
    uint8_t  reverb_room_u8;    // 0..255
    uint8_t  active_count;
    uint8_t  active_instruments[12];
};

// Chapter marker emitted at musical form / modulation / ensemble transitions (Idea #B).
// Contains ONLY musical broadcast structure labels — never scores, notes, or RNG seeds.
struct AircheckChapterEvent {
    uint64_t frame_position;
    uint16_t station_id;
    int16_t  bpm_x10;
    uint8_t  key_pc;
    uint8_t  form_section;
    uint8_t  reason;            // 0=section_change, 1=modulation, 2=station_change
    uint8_t  reserved;
    char     title[64];
};

// 40 canonical acoustic, orchestral, jazz, world, and ambient instruments.
inline constexpr std::array<CanonicalInstrumentSpec, kCanonicalInstrumentCount> kCanonicalInstruments = {{
    // Keys (0..5)
    { 0, InstrumentCategory::Keys, 0,  21, 108, 64, 42, -1.0f, 0.004f, 1.40f, 0.22f, 0.45f, 12000.0f, "Concert Grand Piano"},
    { 1, InstrumentCategory::Keys, 1,  24, 104, 60, 48, -1.5f, 0.008f, 1.10f, 0.28f, 0.55f,  7200.0f, "Felt Upright Piano"},
    { 2, InstrumentCategory::Keys, 4,  28,  96, 68, 52, -2.0f, 0.005f, 1.25f, 0.35f, 0.40f,  6800.0f, "Warm Electric Piano"},
    { 3, InstrumentCategory::Keys, 11, 53,  96, 78, 64, -2.5f, 0.003f, 1.60f, 0.12f, 0.80f, 10500.0f, "Concert Vibraphone"},
    { 4, InstrumentCategory::Keys, 8,  60, 108, 50, 70, -3.5f, 0.004f, 0.90f, 0.10f, 0.65f, 14000.0f, "Celesta"},
    { 5, InstrumentCategory::Keys, 19, 36,  96, 64, 78, -3.0f, 0.060f, 0.40f, 0.85f, 0.70f,  6200.0f, "Chamber Pipe Organ"},

    // Strings (6..12)
    { 6, InstrumentCategory::Strings, 40, 55, 100, 44, 68, -2.0f, 0.090f, 0.35f, 0.82f, 0.50f,  9800.0f, "Solo Violin"},
    { 7, InstrumentCategory::Strings, 48, 55,  96, 48, 72, -2.5f, 0.140f, 0.40f, 0.85f, 0.65f,  8600.0f, "Violins I Section"},
    { 8, InstrumentCategory::Strings, 49, 52,  91, 56, 72, -2.5f, 0.150f, 0.40f, 0.84f, 0.68f,  7800.0f, "Violins II Section"},
    { 9, InstrumentCategory::Strings, 41, 48,  84, 72, 70, -2.0f, 0.130f, 0.42f, 0.82f, 0.62f,  6600.0f, "Viola Section"},
    {10, InstrumentCategory::Strings, 42, 36,  76, 82, 66, -1.5f, 0.110f, 0.45f, 0.84f, 0.60f,  5400.0f, "Solo Cello"},
    {11, InstrumentCategory::Strings, 48, 36,  74, 86, 70, -2.0f, 0.160f, 0.45f, 0.86f, 0.72f,  4800.0f, "Celli Ensemble"},
    {12, InstrumentCategory::Strings, 45, 40,  88, 62, 54, -2.0f, 0.004f, 0.42f, 0.05f, 0.22f,  7400.0f, "Pizzicato Strings"},

    // Woodwinds (13..19)
    {13, InstrumentCategory::Woodwinds, 73, 60,  96, 54, 64, -2.5f, 0.055f, 0.30f, 0.80f, 0.36f, 11000.0f, "Concert Flute"},
    {14, InstrumentCategory::Woodwinds, 73, 55,  88, 50, 68, -2.5f, 0.065f, 0.32f, 0.78f, 0.42f,  8200.0f, "Alto Flute"},
    {15, InstrumentCategory::Woodwinds, 68, 58,  91, 70, 62, -2.5f, 0.050f, 0.28f, 0.82f, 0.32f,  9200.0f, "Orchestral Oboe"},
    {16, InstrumentCategory::Woodwinds, 69, 52,  82, 74, 66, -2.5f, 0.060f, 0.30f, 0.82f, 0.38f,  7600.0f, "English Horn"},
    {17, InstrumentCategory::Woodwinds, 71, 50,  91, 58, 60, -2.0f, 0.045f, 0.30f, 0.82f, 0.34f,  8000.0f, "Bb Clarinet"},
    {18, InstrumentCategory::Woodwinds, 70, 34,  72, 76, 58, -1.5f, 0.055f, 0.32f, 0.80f, 0.38f,  4400.0f, "Bassoon"},
    {19, InstrumentCategory::Woodwinds, 66, 44,  79, 68, 58, -2.0f, 0.040f, 0.35f, 0.82f, 0.35f,  7200.0f, "Tenor Saxophone"},

    // Brass (20..24)
    {20, InstrumentCategory::Brass, 60, 41, 77, 46, 74, -2.5f, 0.095f, 0.40f, 0.82f, 0.50f, 5200.0f, "French Horn"},
    {21, InstrumentCategory::Brass, 56, 55, 86, 78, 66, -3.0f, 0.045f, 0.35f, 0.80f, 0.38f, 8800.0f, "Muted Trumpet"},
    {22, InstrumentCategory::Brass, 57, 40, 74, 84, 70, -2.5f, 0.080f, 0.38f, 0.82f, 0.48f, 5600.0f, "Tenor Trombone"},
    {23, InstrumentCategory::Brass, 59, 46, 82, 60, 68, -2.5f, 0.060f, 0.35f, 0.82f, 0.44f, 6400.0f, "Flugelhorn"},
    {24, InstrumentCategory::Brass, 58, 28, 58, 88, 72, -1.5f, 0.110f, 0.45f, 0.84f, 0.55f, 3000.0f, "Concert Tuba"},

    // Bass (25..28)
    {25, InstrumentCategory::Bass, 32, 28, 60, 64, 24,  0.0f, 0.006f, 0.85f, 0.25f, 0.30f, 2800.0f, "Acoustic Upright Bass"},
    {26, InstrumentCategory::Bass, 43, 28, 58, 66, 46, -0.5f, 0.140f, 0.45f, 0.84f, 0.58f, 2400.0f, "Contrabass Arco"},
    {27, InstrumentCategory::Bass, 33, 28, 62, 64, 18,  0.0f, 0.005f, 0.90f, 0.32f, 0.26f, 3200.0f, "Warm Fingered Bass"},
    {28, InstrumentCategory::Bass, 38, 24, 55, 64, 22, -1.0f, 0.025f, 0.60f, 0.68f, 0.38f, 1800.0f, "Sub Analog Bass"},

    // Guitar & Plucked World (29..33)
    {29, InstrumentCategory::GuitarPluck, 24, 40, 84, 52, 54, -1.5f, 0.004f, 1.10f, 0.16f, 0.38f,  9200.0f, "Nylon Classical Guitar"},
    {30, InstrumentCategory::GuitarPluck, 26, 40, 84, 74, 48, -1.5f, 0.004f, 0.95f, 0.22f, 0.34f,  6800.0f, "Hollowbody Jazz Guitar"},
    {31, InstrumentCategory::GuitarPluck, 46, 24, 96, 42, 72, -2.0f, 0.005f, 1.80f, 0.12f, 0.85f, 11500.0f, "Concert Harp"},
    {32, InstrumentCategory::GuitarPluck, 107, 48, 88, 82, 64, -2.5f, 0.004f, 1.25f, 0.10f, 0.55f, 10200.0f, "Koto Ensemble"},
    {33, InstrumentCategory::GuitarPluck, 12, 36, 84, 56, 56, -2.0f, 0.003f, 0.65f, 0.08f, 0.30f,  7600.0f, "Rosewood Marimba"},

    // Percussion (34..36)
    {34, InstrumentCategory::Percussion, 0,  36, 76, 64, 38, -2.5f, 0.002f, 0.28f, 0.02f, 0.18f, 12500.0f, "Jazz Brush Drum Kit"},
    {35, InstrumentCategory::Percussion, 47, 36, 62, 60, 68, -2.0f, 0.004f, 0.90f, 0.04f, 0.55f,  4200.0f, "Orchestral Timpani"},
    {36, InstrumentCategory::Percussion, 116, 42, 78, 70, 52, -3.0f, 0.002f, 0.35f, 0.02f, 0.24f,  9600.0f, "World Hand Percussion"},

    // Pads & Textures (37..39)
    {37, InstrumentCategory::PadTexture, 89, 36, 88, 64, 86, -4.5f, 0.350f, 0.60f, 0.85f, 1.10f, 4200.0f, "Warm Glass Pad"},
    {38, InstrumentCategory::PadTexture, 52, 48, 84, 64, 92, -4.5f, 0.400f, 0.60f, 0.88f, 1.25f, 4800.0f, "Ethereal Choir Aah"},
    {39, InstrumentCategory::PadTexture, 95, 36, 84, 64, 88, -5.0f, 0.450f, 0.70f, 0.82f, 1.40f, 3800.0f, "Ambient Tape Drone"}
}};

inline constexpr std::array<StationProfile, kStationCount> kStations = {{
    {
        0, "Nocturne Piano & Strings", "Neoclassical",
        66.0f, 88.0f, ScaleMode::Minor,
        {0, 1, 6, 10},       // Lead: Grand Piano, Felt Piano, Solo Violin, Solo Cello
        {7, 8, 9, 31},       // Harmony: Violins I/II, Viola, Harp
        {11, 26},            // Bass: Celli, Contrabass Arco
        {35, 34},            // Perc: Timpani, Brush Kit
        {37, 38}             // Pad: Glass Pad, Choir
    },
    {
        1, "Chamber Orchestra", "Classical",
        78.0f, 114.0f, ScaleMode::Major,
        {6, 13, 15, 20},     // Lead: Solo Violin, Flute, Oboe, French Horn
        {7, 8, 9, 17},       // Harmony: Violins I/II, Viola, Clarinet
        {11, 18},            // Bass: Celli, Bassoon
        {35, 12},            // Perc/Rhythm: Timpani, Pizzicato
        {38, 5}              // Pad: Choir, Chamber Organ
    },
    {
        2, "Midnight Jazz Lounge", "Jazz",
        82.0f, 122.0f, ScaleMode::Dorian,
        {19, 21, 23, 3},     // Lead: Tenor Sax, Muted Trumpet, Flugelhorn, Vibraphone
        {0, 2, 30, 1},       // Harmony: Grand Piano, Electric Piano, Jazz Guitar, Felt Piano
        {25, 27},            // Bass: Upright Bass, Fingered Bass
        {34, 36},            // Perc: Brush Kit, Hand Perc
        {37, 2}              // Pad: Warm Glass Pad, EP
    },
    {
        3, "Acoustic World & Winds", "World / Folk",
        72.0f, 104.0f, ScaleMode::Lydian,
        {14, 29, 32, 16},    // Lead: Alto Flute, Nylon Guitar, Koto, English Horn
        {31, 33, 4, 13},     // Harmony: Harp, Marimba, Celesta, Flute
        {25, 10},            // Bass: Upright Bass, Solo Cello
        {36, 33},            // Perc: World Hand Perc, Marimba
        {39, 37}             // Pad: Tape Drone, Glass Pad
    },
    {
        4, "Cinematic Horizon", "Orchestral Ambient",
        64.0f, 96.0f, ScaleMode::Minor,
        {20, 10, 6, 22},     // Lead: French Horn, Solo Cello, Solo Violin, Trombone
        {7, 9, 11, 31},      // Harmony: Violins, Viola, Celli, Harp
        {26, 24},            // Bass: Contrabass Arco, Tuba
        {35, 36},            // Perc: Timpani, World Perc
        {38, 39}             // Pad: Choir, Tape Drone
    }
}};

inline const CanonicalInstrumentSpec& canonicalInstrument(uint16_t id) noexcept {
    if (id < kCanonicalInstrumentCount) {
        return kCanonicalInstruments[id];
    }
    return kCanonicalInstruments[0];
}

inline const StationProfile& stationProfile(uint32_t station_id) noexcept {
    return kStations[station_id % kStationCount];
}

inline const char* formSectionName(FormSection section) noexcept {
    switch (section) {
        case FormSection::Intro:       return "Intro";
        case FormSection::ThemeA:      return "Theme A";
        case FormSection::BridgeB:     return "Bridge B";
        case FormSection::Development: return "Development";
        case FormSection::Coda:        return "Coda";
    }
    return "Theme A";
}

inline const char* pitchClassName(uint8_t key_pc) noexcept {
    static constexpr const char* kNames[12] = {
        "C", "Db", "D", "Eb", "E", "F", "Gb", "G", "Ab", "A", "Bb", "B"
    };
    return kNames[(key_pc & 0x0FU) % 12U];
}

} // namespace daytool::radio
