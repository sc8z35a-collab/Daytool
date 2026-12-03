#!/usr/bin/env python3
"""Query primary sources for the latest *stable* Android / Flutter / Cloudflare toolchain versions.

android-play-forge never ships pre-release dependencies. This script re-verifies the
versions pinned in ``templates/android-build-config/gradle/libs.versions.toml`` against
the primary sources (Google Maven, Maven Central, Gradle Plugin Portal, services.gradle.org,
the Android SDK repository XML, Flutter's release JSON and the npm registry).

Usage:
  python3 check_latest_versions.py                    # Markdown table to stdout
  python3 check_latest_versions.py --format json      # machine readable
  python3 check_latest_versions.py --fail-on-prerelease --catalog path/to/libs.versions.toml

Network failures are reported per row ("unreachable") and never crash the script, so it is
safe to run in offline sandboxes: the pinned values from reference 01 are then used as-is.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import tomllib
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Callable, Optional

SKILL_DIR = Path(__file__).resolve().parent.parent
DEFAULT_CATALOG = SKILL_DIR / "templates" / "android-build-config" / "gradle" / "libs.versions.toml"

GOOGLE_MAVEN = "https://dl.google.com/dl/android/maven2"
MAVEN_CENTRAL = "https://repo1.maven.org/maven2"
MAVEN_CENTRAL_MIRROR = "https://maven-central.storage-download.googleapis.com/maven2"
GRADLE_PLUGIN_PORTAL = "https://plugins.gradle.org/m2"
SDK_REPOSITORY = "https://dl.google.com/android/repository/repository2-3.xml"
FLUTTER_RELEASES = "https://storage.googleapis.com/flutter_infra_release/releases/releases_linux.json"
NPM_REGISTRY = "https://registry.npmjs.org"
GRADLE_CURRENT = "https://services.gradle.org/versions/current"

PRERELEASE_RE = re.compile(
    r"(alpha|beta|\brc\b|-rc|\.rc|(?:^|[-._+\d])rc\d|(?:^|[-._+\d])cr\d|milestone|-m\d|preview|-dev|\.dev|snapshot|eap|-pre|\.pre|canary|nightly)",
    re.IGNORECASE,
)
USER_AGENT = "android-play-forge-version-check/2.2"
MAX_FETCH_BYTES = 20 * 1024 * 1024  # 20 MiB cap against unbounded response bodies


def is_prerelease(version: str) -> bool:
    return bool(PRERELEASE_RE.search(version))


def version_key(version: str) -> tuple:
    """Sort key: numeric components first; stable sorts after a pre-release of the same numbers."""
    nums = [int(n) for n in re.findall(r"\d+", version.split("-")[0].split("+")[0])]
    return (nums, 0 if is_prerelease(version) else 1, version)


def fetch(url: str, timeout: float = 20.0, max_bytes: int = MAX_FETCH_BYTES) -> bytes:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https" or not parsed.netloc:
        raise ValueError(f"Refusing non-HTTPS URL: {url}")
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 (https validated above)
        data = resp.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise ValueError(f"Response from {parsed.netloc} exceeded {max_bytes} bytes")
    return data


def latest_stable(versions: list[str]) -> Optional[str]:
    stable = [v for v in versions if not is_prerelease(v)]
    if not stable:
        return None
    return max(stable, key=version_key)


def maven_versions(base: str, coordinate: str) -> list[str]:
    parts = coordinate.split(":")
    if len(parts) != 2 or not all(parts):
        raise ValueError(f"Invalid Maven coordinate: {coordinate!r}")
    group, artifact = parts
    group_segs = group.split(".")
    if any(not seg or seg in (".", "..") or "/" in seg or "\\" in seg for seg in group_segs):
        raise ValueError(f"Invalid Maven group: {group!r}")
    if artifact in (".", "..") or "/" in artifact or "\\" in artifact:
        raise ValueError(f"Invalid Maven artifact: {artifact!r}")
    group_path = "/".join(urllib.parse.quote(seg, safe="") for seg in group_segs)
    artifact_seg = urllib.parse.quote(artifact, safe="")
    url = f"{base}/{group_path}/{artifact_seg}/maven-metadata.xml"
    xml = fetch(url).decode("utf-8", "replace")
    return re.findall(r"<version>([^<]+)</version>", xml)


def from_google(coordinate: str) -> Optional[str]:
    return latest_stable(maven_versions(GOOGLE_MAVEN, coordinate))


def from_central(coordinate: str) -> Optional[str]:
    try:
        return latest_stable(maven_versions(MAVEN_CENTRAL, coordinate))
    except (urllib.error.URLError, TimeoutError, OSError):
        # repo1 answers HTTP 429 on shared CI IPs: fall back to Google's official mirror.
        return latest_stable(maven_versions(MAVEN_CENTRAL_MIRROR, coordinate))


def from_plugin_portal(plugin_id: str) -> Optional[str]:
    coordinate = f"{plugin_id}:{plugin_id}.gradle.plugin"
    return latest_stable(maven_versions(GRADLE_PLUGIN_PORTAL, coordinate))


def from_gradle(_: str) -> Optional[str]:
    data = json.loads(fetch(GRADLE_CURRENT))
    if not isinstance(data, dict):
        return None
    version = data.get("version")
    if not isinstance(version, str) or not version or is_prerelease(version):
        return None
    return version


_sdk_xml_cache: dict[str, str] = {}


def _sdk_xml() -> str:
    if "xml" not in _sdk_xml_cache:
        _sdk_xml_cache["xml"] = fetch(SDK_REPOSITORY, timeout=40).decode("utf-8", "replace")
    return _sdk_xml_cache["xml"]


def from_sdk(prefix: str) -> Optional[str]:
    """prefix examples: 'platforms;android-', 'build-tools;', 'ndk;' (stable channel only)."""
    xml = _sdk_xml()
    found: list[str] = []
    for path, body in re.findall(r'<remotePackage path="([^"]+)">(.*?)</remotePackage>', xml, re.S):
        if not path.startswith(prefix):
            continue
        channel = re.search(r'<channelRef ref="([^"]+)"', body)
        if channel and channel.group(1) != "channel-0":
            continue
        value = path[len(prefix):]
        if "ext" in value or is_prerelease(value):
            continue
        found.append(value)
    return latest_stable(found)


def from_flutter(_: str) -> Optional[str]:
    data = json.loads(fetch(FLUTTER_RELEASES, timeout=40))
    if not isinstance(data, dict):
        return None
    releases = data.get("releases")
    if not isinstance(releases, list):
        return None
    stable = [
        r for r in releases
        if isinstance(r, dict)
        and r.get("channel") == "stable"
        and isinstance(r.get("version"), str)
        and r["version"]
        and not is_prerelease(r["version"])
    ]
    if not stable:
        return None
    newest = max(stable, key=lambda r: str(r.get("release_date") or ""))
    release_date = str(newest.get("release_date") or "")[:10]
    dart_ver = newest.get("dart_sdk_version") or "?"
    return f"{newest['version']} (Dart {dart_ver}, {release_date})"


def from_npm(package: str) -> Optional[str]:
    if not package or ".." in package.split("/") or any(c.isspace() for c in package):
        raise ValueError(f"Invalid npm package name: {package!r}")
    encoded = urllib.parse.quote(package, safe="@/")
    data = json.loads(fetch(f"{NPM_REGISTRY}/{encoded}"))
    if not isinstance(data, dict):
        return None
    dist_tags = data.get("dist-tags")
    if not isinstance(dist_tags, dict):
        return None
    latest = dist_tags.get("latest")
    if not isinstance(latest, str) or not latest or is_prerelease(latest):
        return None
    return latest


@dataclass
class Target:
    key: str
    label: str
    source: str
    query: str
    track: str = "native"


TARGETS: list[Target] = [
    Target("gradle", "Gradle", "gradle", "current"),
    Target("agp", "Android Gradle Plugin", "google", "com.android.tools.build:gradle"),
    Target("kotlin", "Kotlin Gradle Plugin", "central", "org.jetbrains.kotlin:kotlin-gradle-plugin"),
    Target("compileSdk", "Android SDK Platform (stable)", "sdk", "platforms;android-"),
    Target("buildTools", "Android SDK Build-Tools", "sdk", "build-tools;"),
    Target("ndk", "Android NDK (side by side)", "sdk", "ndk;"),
    Target("composeBom", "Compose BOM", "google", "androidx.compose:compose-bom"),
    Target("composeUi", "Compose UI", "google", "androidx.compose.ui:ui"),
    Target("coreKtx", "AndroidX Core", "google", "androidx.core:core-ktx"),
    Target("activityCompose", "Activity Compose", "google", "androidx.activity:activity-compose"),
    Target("lifecycle", "Lifecycle", "google", "androidx.lifecycle:lifecycle-runtime-ktx"),
    Target("navigationCompose", "Navigation Compose", "google", "androidx.navigation:navigation-compose"),
    Target("media3", "Media3", "google", "androidx.media3:media3-exoplayer"),
    Target("webkit", "AndroidX WebKit", "google", "androidx.webkit:webkit"),
    Target("credentials", "AndroidX Credentials", "google", "androidx.credentials:credentials"),
    Target("googleid", "Google ID (Sign in with Google)", "google", "com.google.android.libraries.identity.googleid:googleid"),
    Target("playIntegrity", "Play Integrity", "google", "com.google.android.play:integrity"),
    Target("billing", "Play Billing", "google", "com.android.billingclient:billing-ktx"),
    Target("appUpdate", "Play In-App Updates", "google", "com.google.android.play:app-update-ktx"),
    Target("assetDelivery", "Play Asset Delivery", "google", "com.google.android.play:asset-delivery-ktx"),
    Target("gamesActivity", "AGDK GameActivity", "google", "androidx.games:games-activity"),
    Target("profileInstaller", "ProfileInstaller", "google", "androidx.profileinstaller:profileinstaller"),
    Target("baselineProfilePlugin", "Baseline Profile Gradle plugin", "google", "androidx.baselineprofile:androidx.baselineprofile.gradle.plugin"),
    Target("benchmarkMacro", "Macrobenchmark", "google", "androidx.benchmark:benchmark-macro-junit4"),
    Target("work", "WorkManager", "google", "androidx.work:work-runtime-ktx"),
    Target("glance", "Glance AppWidget", "google", "androidx.glance:glance-appwidget"),
    Target("biometric", "Biometric", "google", "androidx.biometric:biometric"),
    Target("datastore", "DataStore", "google", "androidx.datastore:datastore-preferences"),
    Target("okhttp", "OkHttp", "central", "com.squareup.okhttp3:okhttp"),
    Target("coroutines", "kotlinx.coroutines", "central", "org.jetbrains.kotlinx:kotlinx-coroutines-android"),
    Target("serializationJson", "kotlinx.serialization JSON", "central", "org.jetbrains.kotlinx:kotlinx-serialization-json"),
    Target("sqlcipher", "SQLCipher for Android", "central", "net.zetetic:sqlcipher-android"),
    Target("cyclonedx", "CycloneDX Gradle plugin", "portal", "org.cyclonedx.bom"),
    Target("flutter", "Flutter (stable)", "flutter", "stable", track="flutter"),
    Target("wrangler", "Wrangler", "npm", "wrangler", track="backend"),
    Target("typescript", "TypeScript", "npm", "typescript", track="backend"),
    Target("workersTypes", "@cloudflare/workers-types", "npm", "@cloudflare/workers-types", track="backend"),
    Target("vitest", "Vitest", "npm", "vitest", track="backend"),
]

SOURCES: dict[str, Callable[[str], Optional[str]]] = {
    "google": from_google,
    "central": from_central,
    "portal": from_plugin_portal,
    "gradle": from_gradle,
    "sdk": from_sdk,
    "flutter": from_flutter,
    "npm": from_npm,
}


@dataclass
class Row:
    key: str
    label: str
    track: str
    pinned: Optional[str]
    latest: Optional[str]
    status: str


def load_pinned(catalog: Path, strict: bool = False) -> dict[str, str]:
    if not catalog.is_file():
        if strict:
            raise FileNotFoundError(f"Catalog file not found: {catalog}")
        return {}
    try:
        data = tomllib.loads(catalog.read_text(encoding="utf-8"))
    except (tomllib.TOMLDecodeError, OSError, UnicodeDecodeError) as exc:
        raise ValueError(f"Failed to parse version catalog {catalog}: {exc}") from exc
    raw_versions = data.get("versions", {})
    if not isinstance(raw_versions, dict):
        raise ValueError(f"Invalid [versions] table in {catalog}")
    return {k: str(v) for k, v in raw_versions.items()}


def compare(pinned: Optional[str], latest: Optional[str]) -> str:
    if pinned and is_prerelease(pinned):
        return "ERROR: pinned value is a pre-release"
    if latest is None:
        return "unreachable"
    if not pinned:
        return "info"
    latest_plain = latest.split(" ")[0]
    if pinned == latest_plain:
        return "up-to-date"
    if version_key(latest_plain) > version_key(pinned):
        return "newer stable available"
    return "pinned is newer than source (check)"


def run(catalog: Path, strict_catalog: bool = False) -> list[Row]:
    pinned = load_pinned(catalog, strict=strict_catalog)
    rows: list[Row] = []
    for target in TARGETS:
        pin = pinned.get(target.key)
        try:
            latest = SOURCES[target.source](target.query)
        except (urllib.error.URLError, TimeoutError, OSError, ValueError, KeyError, json.JSONDecodeError) as exc:
            latest = None
            fetch_status = f"unreachable ({exc.__class__.__name__})"
        else:
            fetch_status = ""
        # Always flag pre-release pins even when primary sources are unreachable (offline CI).
        if pin and is_prerelease(pin):
            row_status = "ERROR: pinned value is a pre-release"
        else:
            row_status = fetch_status or compare(pin, latest)
        rows.append(Row(target.key, target.label, target.track, pin, latest, row_status))
    return rows


def _md_cell(value: Optional[str], default: str = "-") -> str:
    text = default if not value else str(value)
    return text.replace("|", "\\|").replace("\r", " ").replace("\n", " ")


def to_markdown(rows: list[Row]) -> str:
    lines = [
        "| key | component | track | pinned (catalog) | latest stable (primary source) | status |",
        "| :-- | :-- | :-- | :-- | :-- | :-- |",
    ]
    for r in rows:
        lines.append(
            f"| `{_md_cell(r.key)}` | {_md_cell(r.label)} | {_md_cell(r.track)} "
            f"| {_md_cell(r.pinned)} | {_md_cell(r.latest)} | {_md_cell(r.status)} |"
        )
    lines.append("")
    lines.append(
        "Track rule: Flutter apps keep AGP/Gradle/KGP within the Flutter tooling's known range; "
        "Unity/Godot use the engine-bundled Gradle/AGP. Never adopt a pre-release."
    )
    return "\n".join(lines)


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--catalog", type=Path, default=None, help="libs.versions.toml to compare against")
    parser.add_argument("--format", choices=("markdown", "json"), default="markdown")
    parser.add_argument("--fail-on-prerelease", action="store_true", help="exit 1 when a pinned value is a pre-release")
    args = parser.parse_args(argv)

    explicit_catalog = args.catalog is not None
    catalog_path = args.catalog if explicit_catalog else DEFAULT_CATALOG
    try:
        rows = run(catalog_path, strict_catalog=explicit_catalog)
    except (FileNotFoundError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.format == "json":
        print(json.dumps([asdict(r) for r in rows], ensure_ascii=False, indent=2))
    else:
        print(to_markdown(rows))

    if args.fail_on_prerelease and any(r.status.startswith("ERROR") for r in rows):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
