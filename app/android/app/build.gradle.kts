import java.io.FileInputStream
import java.util.Properties
import org.gradle.api.GradleException

plugins {
    id("com.android.application")
    // The Flutter Gradle Plugin must be applied after the Android and Kotlin Gradle plugins.
    id("dev.flutter.flutter-gradle-plugin")
}

// Load optional local signing properties (app/android/key.properties — gitignored).
val keyPropertiesFile = rootProject.file("key.properties")
val keyProperties = Properties().apply {
    if (keyPropertiesFile.isFile) {
        FileInputStream(keyPropertiesFile).use { load(it) }
    }
}

fun resolveSigningValue(envName: String, propName: String): String {
    val envVal = System.getenv(envName)?.trim()
    if (!envVal.isNullOrEmpty()) return envVal
    val propVal = keyProperties.getProperty(propName)?.trim()
    return propVal ?: ""
}

val releaseKeystorePath = resolveSigningValue("ANDROID_KEYSTORE_PATH", "storeFile")
val releaseStorePassword = resolveSigningValue("ANDROID_KEYSTORE_PASSWORD", "storePassword")
val releaseKeyAlias = resolveSigningValue("ANDROID_KEY_ALIAS", "keyAlias").ifEmpty { "daytool" }
// PKCS12 uses a single shared password by default unless keyPassword is explicitly overridden.
val releaseKeyPassword = resolveSigningValue("ANDROID_KEY_PASSWORD", "keyPassword")
    .ifEmpty { releaseStorePassword }

val releaseKeystoreFile = if (releaseKeystorePath.isNotEmpty()) {
    val candidate = file(releaseKeystorePath)
    if (candidate.isAbsolute) candidate else rootProject.file(releaseKeystorePath)
} else {
    null
}

val hasReleaseSigning =
    releaseKeystoreFile != null &&
        releaseKeystoreFile.isFile &&
        releaseStorePassword.isNotEmpty() &&
        releaseKeyAlias.isNotEmpty() &&
        releaseKeyPassword.isNotEmpty()

val isReleaseBuildRequested = gradle.startParameter.taskNames.any { task ->
    val lower = task.lowercase()
    val leaf = lower.substringAfterLast(':')
    (lower.contains("release") && !lower.contains("debug")) ||
        leaf == "assemble" ||
        leaf == "bundle" ||
        leaf == "build" ||
        leaf == "publish"
}

val isCiEnvironment =
    System.getenv("CI").equals("true", ignoreCase = true) ||
        System.getenv("GITHUB_ACTIONS").equals("true", ignoreCase = true)

fun requireReleaseSigningOrThrow() {
    if (hasReleaseSigning) return
    val missingItems = buildList {
        if (releaseKeystorePath.isEmpty()) {
            add("ANDROID_KEYSTORE_PATH (または key.properties の storeFile)")
        } else if (releaseKeystoreFile == null || !releaseKeystoreFile.isFile) {
            add("指定されたキーストアファイルが存在しません: $releaseKeystorePath")
        }
        if (releaseStorePassword.isEmpty()) {
            add("ANDROID_KEYSTORE_PASSWORD (または key.properties の storePassword)")
        }
    }.joinToString(", ")

    val envLabel = if (isCiEnvironment) "CI 環境" else "ローカル環境"
    throw GradleException(
        "[$envLabel] リリース署名情報が不足しているためリリースビルドを中止しました" +
            "（デバッグ署名へのフォールバックは安全のため禁止されています）。不足項目: $missingItems",
    )
}

if (isReleaseBuildRequested) {
    requireReleaseSigningOrThrow()
}

gradle.taskGraph.whenReady {
    val schedulesReleaseArtifact = allTasks.any { task ->
        val name = task.name.lowercase()
        task.project.path == ":app" &&
            !name.contains("debug") &&
            !name.contains("test") &&
            (name.contains("assemblerelease") ||
                name.contains("bundlerelease") ||
                name.contains("packagerelease") ||
                name.contains("validatesigningrelease"))
    }
    if (schedulesReleaseArtifact) {
        requireReleaseSigningOrThrow()
    }
}

fun sanitizeBuildConfigEnv(raw: String?): String =
    (raw ?: "")
        .replace("\r", "")
        .replace("\n", "")
        .replace("\\", "")
        .replace("\"", "")
        .trim()

android {
    namespace = "io.github.sc8z35a.daytool"
    compileSdk = 36
    ndkVersion = flutter.ndkVersion

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    buildFeatures {
        buildConfig = true
        aidl = true
    }

    defaultConfig {
        applicationId = "io.github.sc8z35a.daytool"
        minSdk = 24
        // Google Play requires targetSdk 36 (Android 16) for new apps and updates
        // since 2026-08-31.
        targetSdk = 36
        versionCode = flutter.versionCode
        versionName = flutter.versionName

        val expectedSigningPins = sanitizeBuildConfigEnv(System.getenv("DAYTOOL_EXPECTED_SIGNING_SHA256"))
        val playIntegrityProject = sanitizeBuildConfigEnv(System.getenv("PLAY_INTEGRITY_CLOUD_PROJECT_NUMBER"))

        buildConfigField(
            "String",
            "EXPECTED_SIGNING_SHA256_LIST",
            "\"$expectedSigningPins\"",
        )
        buildConfigField(
            "String",
            "PLAY_INTEGRITY_CLOUD_PROJECT_NUMBER",
            "\"$playIntegrityProject\"",
        )
        // Reported by TEPPEKI L13 (anti-analysis); true only in the minified release build
        buildConfigField("boolean", "R8_MINIFIED", "false")
    }

    signingConfigs {
        create("release") {
            if (hasReleaseSigning) {
                storeFile = releaseKeystoreFile
                storePassword = releaseStorePassword
                keyAlias = releaseKeyAlias
                keyPassword = releaseKeyPassword
            }
        }
    }

    buildTypes {
        release {
            // Strictly use release signingConfig — never fall back to debug signing.
            signingConfig = signingConfigs.getByName("release")
            isMinifyEnabled = true
            isShrinkResources = true
            buildConfigField("boolean", "R8_MINIFIED", "true")
            ndk {
                // Google Play Console native crash symbolication requirement
                debugSymbolLevel = "SYMBOL_TABLE"
            }
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro",
            )
        }
    }

    androidResources {
        // Keep large binary instrument banks, INT8 ONNX models, WASI decryptors, and PMTiles
        // uncompressed inside APK/AAB (deflate gives negligible gain and slows packaging/extraction).
        noCompress += listOf("rdpk", "onnx", "wasm", "pmtiles")
    }

    packaging {
        // libpass_core.so (Bucket PASS 2026) is built by scripts/build_pass_core.sh into
        // src/main/jniLibs/<abi>/ with 16 KB aligned LOAD segments.
        jniLibs {
            // Keep 16KB-aligned FFmpeg/SQLite .so libraries uncompressed for Android 15+ compatibility
            useLegacyPackaging = false
            pickFirsts += setOf("**/libc++_shared.so")
        }
    }
}

kotlin {
    compilerOptions {
        jvmTarget = org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17
    }
}

dependencies {
    implementation("androidx.core:core-ktx:1.15.0")
    implementation("androidx.documentfile:documentfile:1.1.0")
    implementation("androidx.exifinterface:exifinterface:1.4.0")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.10.2")
    // Bucket PASS 2026: in-memory playback of encrypted vault videos (custom DataSource,
    // ALLOW_CAPTURE_BY_NONE, optional AOSP software-only decoders). No MediaSession module.
    implementation("androidx.media3:media3-exoplayer:1.11.1")
    // DAYTOOL Radio (:radio_engine): MediaSessionService & non-rewindable SimpleBasePlayer.
    implementation("androidx.media3:media3-session:1.11.1")
    // Secua Z2 L18: Google Play Integrity Standard API (graceful fallback on non-Play APK builds).
    implementation("com.google.android.play:integrity:1.6.0")
    // Country Itizu: Karney (2013) WGS84 ellipsoidal geodesic solver (MIT, pure Java, 0 native .so).
    implementation("net.sf.geographiclib:GeographicLib-Java:2.1")
    // Cash Drive APP: hardened offline WebView container (WebViewAssetLoader,
    // WebMessageListener, ProfileStore ephemeral isolation, addDocumentStartJavaScript).
    implementation("androidx.webkit:webkit:1.18.0")

    // JVM unit tests for the pure-Kotlin TEPPEKI / PASS / Country Itizu helpers
    testImplementation("junit:junit:4.13.2")
    testImplementation("org.json:json:20240303")
}

flutter {
    source = "../.."
}
