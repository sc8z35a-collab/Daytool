# Third-Party Notices & License Attribution

DAYTOOL is licensed under the **GNU General Public License v3.0 (GPL-3.0)** — see [LICENSE](./LICENSE).

This repository and its Android distribution incorporate or link against the following open-source components:

## FFmpeg & FFmpegKit (Full GPL)
- **Package**: `ffmpeg_kit_flutter_new` (`com.antonkarpenko:ffmpeg-kit-full-gpl`)
- **Upstream**: FFmpeg (GPL v3.0 / LGPL v2.1+ components)
- **Included GPL / Open-Source Encoders & Libraries**:
  - `x264` (GPL v2+)
  - `x265` (GPL v2+)
  - `libvpx` (BSD 3-Clause)
  - `libaom` / `dav1d` (BSD 2-Clause)
  - `libopus` (BSD 3-Clause)
  - `libvorbis`, `libmp3lame`, `libwebp`, `freetype`, `fontconfig`, `fribidi`, `gmp`, `gnutls`, etc.
- Pursuant to the GNU GPL v3.0, the complete corresponding source code of DAYTOOL is made available in this repository, and the corresponding source of the bundled FFmpegKit / FFmpeg binaries is available from the upstream FFmpegKit / FFmpeg projects.

## Flutter & Dart Packages
- **Flutter SDK** — BSD 3-Clause License
- **flutter_riverpod** — MIT License
- **drift / drift_flutter / sqlite3** — MIT License / Public Domain
- **google_sign_in** — BSD 3-Clause License
- **flutter_secure_storage** — BSD 3-Clause License
- **connectivity_plus** — BSD 3-Clause License
- **http / path / path_provider / uuid** — BSD 3-Clause / MIT Licenses

## AndroidX & Kotlin
- **Kotlin Standard Library & Coroutines** — Apache License 2.0
- **AndroidX Core / ExifInterface / DocumentFile** — Apache License 2.0
- **AndroidX Media3 ExoPlayer** (Bucket PASS 2026 in-memory video playback) — Apache License 2.0

## Bucket PASS 2026 native core (`rust/pass_core`, shipped as `libpass_core.so`)
Statically linked Rust crates (exact versions in `rust/pass_core/Cargo.lock`), all GPL-3.0 compatible:
- **RustCrypto** `aes-gcm`, `chacha20poly1305`, `argon2`, `ml-kem`, `ml-dsa`, `p256`, `hkdf`, `hmac`, `sha2`, `zeroize` and their dependencies — MIT OR Apache-2.0
- **dalek-cryptography** `x25519-dalek`, `curve25519-dalek` — BSD-3-Clause; `subtle` — BSD-3-Clause; `fiat-crypto` — MIT OR Apache-2.0 OR BSD-1-Clause
- **zxcvbn** (password strength estimation) — MIT; its dependencies `fancy-regex` — MIT, `aho-corasick` / `memchr` — Unlicense OR MIT
- **serde / serde_json**, **getrandom**, **rand_core**, **libc**, **jni** — MIT OR Apache-2.0; `unicode-ident` — (MIT OR Apache-2.0) AND Unicode-3.0; `bytes`, `combine`, `slab`, `zmij` — MIT
- **Test vectors** (tests only, not shipped): NIST ACVP-Server ML-KEM-1024 / ML-DSA-65 vectors (U.S. Government work, public domain); test vectors published in RFC 9106, RFC 8439 and RFC 7748 (IETF), used only to verify the implementation.
- **Dictionaries** `rust/pass_core/dict/*.txt` (compiled into the library): word lists written for this project (GPL-3.0 with DAYTOOL).
- **Key Attestation revocation snapshot** `app/android/app/src/main/assets/pass/attestation_revoked_serials.txt`: serial numbers from Google's public attestation status list (`https://android.googleapis.com/attestation/status`), refreshed at release build time.

## Cloudflare Workers Backend
- **Cloudflare Workers Runtime / Wrangler** — Apache License 2.0 / MIT License
- **TypeScript** — Apache License 2.0
- **Vitest** — MIT License

## android-play-forge (bundled AI plugin) — MIT License
- **Source**: `plugins/android-play-forge/` (packaged into `app/assets/plugins/*.zip` by `scripts/package_plugin.py`)
- **License**: MIT — see `plugins/android-play-forge/LICENSE`. The plugin is a separate work that is only distributed alongside DAYTOOL (aggregation); DAYTOOL's GPL-3.0 does not apply to the plugin or to apps generated with it.
- The plugin's templates reference third-party projects (AndroidX, OkHttp, Google Play libraries, Cloudflare Wrangler, TypeScript, Vitest, …) only as dependencies to be downloaded by the user's own build; none of them are bundled in the ZIPs.

## Country Itizu (Offline Map, Geodesy & OpenStreetMap Data)
- **maplibre** (`maplibre` / `maplibre_native` / `maplibre_native_ffi` — MapLibre Native) — BSD 2-Clause / BSD 3-Clause License (GPL-3.0 compatible).
- **GeographicLib-Java** (`net.sf.geographiclib:GeographicLib-Java:2.1`) — MIT License (WGS84 Karney geodesic distance/azimuth).
- **OpenStreetMap Offline Map Data** (user-imported on-demand offline packs, not bundled in APK) — © OpenStreetMap contributors, licensed under the **Open Database License (ODbL 1.0)** (`https://www.openstreetmap.org/copyright`).
- **go-pmtiles** (build-time offline vector tile extraction tool) — BSD 3-Clause License.

## Rocin'Time v1.0 native core (`rust/rocintime_core`, shipped as `librocintime_core.so` & `decryptor.wasm`)
Statically linked Rust crates (exact versions in `rust/rocintime_core/Cargo.lock`), verified via `cargo-deny`:
- **blsful / bls12_381_plus** — Apache-2.0 OR MIT
- **reed-solomon-simd** — MIT OR Apache-2.0
- **slh-dsa / ml-dsa / argon2 / hkdf / sha2 / aes-gcm / chacha20poly1305** — MIT OR Apache-2.0
- **Wasmtime** (CI/local 3-way 2036 WASI verification runtime, not bundled in APK) — Apache-2.0 WITH LLVM-exception.

## DAYTOOL Radio native core (`cpp/radio_core`, shipped as `libradio_core.so` & `libonnxruntime.so`)
- **Google Oboe** (`v1.11.2`) — Apache License 2.0.
- **Xiph.Org libFLAC** (`1.5.0`) — BSD 3-Clause License.
- **Microsoft ONNX Runtime** (`1.32.0`, fetched from Maven Central with SHA-256 verification) — MIT License.
- **AndroidX Media3 Session** (`1.11.1`) — Apache License 2.0.
- **40-Instrument Real-Recorded CC0-1.0 & CC-BY-3.0 Studio Packs (`.rdpk`)** — Full per-library commit pins, authors, and CC-BY 3.0 attributions are listed in [`THIRD_PARTY_NOTICES.md`](./THIRD_PARTY_NOTICES.md).

## Cash Drive APP v1.0 (`app/android/.../cashdrive`)
- **AndroidX WebKit** (`androidx.webkit:webkit:1.18.0`) — Apache License 2.0.


## SS Mangan native core (`rust/mangan_core`, shipped as `libmangan_core.so`)
Statically linked Rust crates (exact versions in `rust/mangan_core/Cargo.lock`), isolated from `rust/pass_core` and GPL-3.0 compatible:
- **Brave `adblock` (`adblock-rust` 0.13.6)** — **Mozilla Public License 2.0 (MPL-2.0)** (compatible with GPL-3.0 under MPL-2.0 Section 3.3).
- **`ammonia` (4.2.5)** — MIT OR Apache-2.0 (HTML5 Airlock Reader zero-JS sanitizer).
- **RustCrypto / dalek / standard crates** (`aes-gcm`, `hkdf`, `sha2`, `x25519-dalek`, `zeroize`, `subtle`, `getrandom`, `url`, `serde`, `serde_json`, `libc`, `jni`) — MIT OR Apache-2.0 / BSD-3-Clause.
- **Built-in / Optional Filter Rules**: EasyList / EasyPrivacy syntax compatible filter rules — dual-licensed under **GNU GPL v3.0+** and **CC BY-SA 3.0+** (`https://easylist.to/pages/licence.html`).
- **AndroidX WebKit (`androidx.webkit:webkit:1.18.0`)** — Apache License 2.0.

## SimBench v1.0 native cores (`cpp/sim_core` & `rust/sim_codec`, shipped as `libsim_core.so` & `libsim_codec.so`)
All dependencies are GPL-3.0 compatible and verified via `cargo-deny`:
- **Box2D** (`v3.2.0`, optional CMake Android build target) — MIT License.
- **Google Oboe** (`v1.11.2`, Android output-only modal audio stream) — Apache License 2.0.
- **Rust `sim_codec` crates** (`ml-dsa`, `aes-gcm`, `chacha20poly1305`, `hkdf`, `hmac`, `sha2`, `zeroize`, `subtle`, `crc32fast`, `png`, `serde`, `serde_json`, `getrandom`, `rand_core`, `libc`, `jni`) — MIT OR Apache-2.0 / BSD-3-Clause (exact locked versions in `rust/sim_codec/Cargo.lock`).
