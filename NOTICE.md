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

## Cloudflare Workers Backend
- **Cloudflare Workers Runtime / Wrangler** — Apache License 2.0 / MIT License
- **TypeScript** — Apache License 2.0
- **Vitest** — MIT License

## android-play-forge (bundled AI plugin) — MIT License
- **Source**: `plugins/android-play-forge/` (packaged into `app/assets/plugins/*.zip` by `scripts/package_plugin.py`)
- **License**: MIT — see `plugins/android-play-forge/LICENSE`. The plugin is a separate work that is only distributed alongside DAYTOOL (aggregation); DAYTOOL's GPL-3.0 does not apply to the plugin or to apps generated with it.
- The plugin's templates reference third-party projects (AndroidX, OkHttp, Google Play libraries, Cloudflare Wrangler, TypeScript, Vitest, …) only as dependencies to be downloaded by the user's own build; none of them are bundled in the ZIPs.
