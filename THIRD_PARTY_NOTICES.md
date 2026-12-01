# Third-Party Notices & Audio Sample Attributions (DAYTOOL Radio)

DAYTOOL Radio bundles and distributes pre-normalized `.rdpk` instrument packs built exclusively from audited **CC0 1.0 Universal (Public Domain Dedication)** and **CC BY 3.0 Unported (Attribution)** real-recorded studio instrument libraries, alongside open-source native audio and ML inference runtimes.

No CC-BY-NC, CC-BY-SA, or proprietary/restrictive sample libraries are included.

---

## 1. CC-BY 3.0 Audio Sample Libraries (Attribution Required)

### Salamander Grand Piano V3 (Yamaha C5)
- **Author / Recorder**: Alexander Holm
- **License**: Creative Commons Attribution 3.0 Unported (`CC-BY-3.0`) — https://creativecommons.org/licenses/by/3.0/
- **Source Repository**: https://github.com/sfzinstruments/SalamanderGrandPiano
- **Pinned Commit**: `3382bf9496bba2486f5ab0de55a264d1dfc38404`
- **Used For**: Canonical Instrument `#0` (`Concert Grand Piano`)
- **Modifications**: Resampled to 48 kHz stereo, leading silence trimmed, peak-normalized, and packed into 16-bit (`Standard` / `Starter`) and 24-bit (`Ultra`) 16 KB-aligned `.rdpk` binary format.

### Greg Sullivan E-Pianos (Wurlitzer EP200)
- **Author / Recorder**: Greg Sullivan
- **License**: Creative Commons Attribution 3.0 Unported (`CC-BY-3.0`) — https://creativecommons.org/licenses/by/3.0/
- **Source Repository**: https://github.com/sfzinstruments/GregSullivan.E-Pianos
- **Pinned Commit**: `8c3e581acda3594b553948ff0222d4f84a698376`
- **Used For**: Canonical Instrument `#2` (`Warm Electric Piano`)
- **Modifications**: Resampled to 48 kHz stereo, leading silence trimmed, peak-normalized, and packed into `.rdpk` binary format.

---

## 2. CC0 1.0 Universal (Public Domain) Audio Sample Libraries

### Versilian Studios Chamber Orchestra 2: Community Edition (VSCO 2 CE)
- **Author**: Versilian Studios LLC
- **License**: CC0 1.0 Universal (`CC0-1.0`) — https://creativecommons.org/publicdomain/zero/1.0/
- **Source Repository**: https://github.com/sgossner/VSCO-2-CE (`SFZ` branch)
- **Pinned Commit**: `6dd651d55dde97fd4028699be9d4481f26917891`
- **Used For**: Upright Piano, Glockenspiel/Celesta, Chamber Pipe Organ, Solo Violin, Violins I/II, Viola Section, Solo/Ensemble Celli, Pizzicato Strings, Concert & Alto Flute, Oboe & English Horn, Bb Clarinet, Bassoon, French Horn, Muted Trumpet, Tenor Trombone, Flugelhorn/Trumpet, Concert Tuba, Acoustic Upright Bass (Contrabass Pizz), Contrabass Arco, Concert Harp, Rosewood Marimba, Orchestral Timpani.

### Versilian Community Sample Library (VCSL)
- **Author**: Versilian Studios LLC
- **License**: CC0 1.0 Universal (`CC0-1.0`) — https://creativecommons.org/publicdomain/zero/1.0/
- **Source Repository**: https://github.com/sgossner/VCSL
- **Pinned Commit**: `c1ea7bcc3c7309650ab0da9d15c9cd1fbc4a4c7e`
- **Used For**: Concert Vibraphone, Tenor Saxophone, Dan Tranh (Koto Ensemble), World Hand Percussion (Darbuka, Conga, Bongos, Cajon), Wine Glasses (Warm Glass Pad), Bowed Psaltery (Ambient Tape Drone).

### Virtuosity Drums
- **Author**: Versilian Studios & Karoryfer Samples
- **License**: CC0 1.0 Universal (`CC0-1.0`)
- **Source Repository**: https://github.com/sfzinstruments/virtuosity_drums
- **Pinned Commit**: `9f04cf9a734527edfbb0a4eee1f674e45bbf71bc`
- **Used For**: Canonical Instrument `#34` (`Jazz Brush Drum Kit`)

### Black And Blue Basses
- **Author**: Karoryfer Samples
- **License**: CC0 1.0 Universal (`CC0-1.0`)
- **Source Repository**: https://github.com/sfzinstruments/karoryfer.black-and-blue-basses
- **Pinned Commit**: `6e7d674cdb41be7a54dbccb15472401ad01099b9`
- **Used For**: Canonical Instrument `#27` (`Warm Fingered Bass`)

### Spanish Classical Guitar (FreePats)
- **Author**: FreePats Project
- **License**: CC0 1.0 Universal (`CC0-1.0`)
- **Source Repository**: https://github.com/freepats/spanish-classical-guitar
- **Pinned Commit**: `6f4eb1b092acc88f5448cea1a0001bd07b971af8`
- **Used For**: Canonical Instrument `#29` (`Nylon Classical Guitar`)

### Emilyguitar
- **Author**: Karoryfer Lecolds
- **License**: CC0 1.0 Universal (`CC0-1.0`)
- **Source Repository**: https://github.com/sfzinstruments/Karoryfer.Emilyguitar
- **Pinned Commit**: `b4920dc662fd9cad6dcaccdeecffdd91c8725d8c`
- **Used For**: Canonical Instrument `#30` (`Hollowbody Jazz Guitar`)

### Lately Bass (FreePats)
- **Author**: FreePats Project
- **License**: CC0 1.0 Universal (`CC0-1.0`)
- **Source Repository**: https://github.com/freepats/lately-bass
- **Pinned Commit**: `e27530dec05161ec3b661e86f4feb2065e0675aa`
- **Used For**: Canonical Instrument `#28` (`Sub Analog Bass`)

### Legato Vocal Tutorial (Vowel Aah Sustain)
- **Author**: Karoryfer Samples / sfzinstruments
- **License**: CC0 1.0 Universal (`CC0-1.0`)
- **Source Repository**: https://github.com/sfzinstruments/legato_vocal_tutorial
- **Pinned Commit**: `fac6461ee4c7f498b23246eced644616fa58d2ec`
- **Used For**: Canonical Instrument `#38` (`Ethereal Choir Aah`)

---

## 3. Native Audio, ML Inference & Build/CI Runtimes

- **Microsoft ONNX Runtime `1.32.0`** — MIT License (`com.microsoft.onnxruntime:onnxruntime-android:1.32.0` / `com.microsoft.onnxruntime:onnxruntime:1.32.0`, Maven Central)
- **Google Oboe `1.11.2`** — Apache License 2.0 (https://github.com/google/oboe)
- **Xiph.Org libFLAC `1.5.0`** — BSD 3-Clause License (https://github.com/xiph/flac)
- **Bytecode Alliance Wasmtime `v51.0.0`** — Apache License 2.0 with LLVM Exception (CI/WASI verification tool, https://github.com/bytecodealliance/wasmtime)
