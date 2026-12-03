import java.io.FileInputStream
import java.net.URI
import java.util.Locale
import java.util.Properties
import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    alias(libs.plugins.android.application)
    // AGP 9 built-in Kotlin compiles Kotlin sources; only the Compose compiler plugin is applied here.
    alias(libs.plugins.kotlin.compose)
    // CycloneDX SBOM (task: cyclonedxDirectBom → app/build/reports/cyclonedx-direct/bom.json)
    alias(libs.plugins.cyclonedx)
}

// ---------------------------------------------------------------------------------------------
// Strict release signing: values come from CI environment variables (GitHub Secrets) or a local,
// git-ignored key.properties on the developer's own machine. A release build NEVER falls back to
// the debug key — it fails instead.
// ---------------------------------------------------------------------------------------------
val keyProperties = Properties().apply {
    val f = rootProject.file("key.properties")
    if (f.isFile) FileInputStream(f).use { load(it) }
}

fun signingValue(env: String, prop: String): String =
    System.getenv(env)?.trim().takeUnless { it.isNullOrEmpty() } ?: keyProperties.getProperty(prop)?.trim().orEmpty()

fun escapeBuildConfigString(value: String): String = buildString {
    append('"')
    for (ch in value) {
        when (ch) {
            '\\' -> append("\\\\")
            '"' -> append("\\\"")
            '\n' -> append("\\n")
            '\r' -> append("\\r")
            else -> append(ch)
        }
    }
    append('"')
}

val releaseStorePath = signingValue("ANDROID_KEYSTORE_PATH", "storeFile")
val releaseStorePassword = signingValue("ANDROID_KEYSTORE_PASSWORD", "storePassword")
val releaseKeyAlias = signingValue("ANDROID_KEY_ALIAS", "keyAlias").ifEmpty { "upload" }
val releaseKeyPassword = signingValue("ANDROID_KEY_PASSWORD", "keyPassword").ifEmpty { releaseStorePassword }
val releaseStoreFile = releaseStorePath.takeIf { it.isNotEmpty() }?.let { p ->
    file(p).takeIf { it.isAbsolute } ?: rootProject.file(p)
}
val hasReleaseSigning = releaseStoreFile?.isFile == true && releaseStorePassword.isNotEmpty()
val releaseRequested = gradle.startParameter.taskNames.any { t ->
    val lower = t.lowercase(Locale.ROOT)
    val shortName = lower.substringAfterLast(':')
    shortName in setOf("build", "assemble", "bundle") || (lower.contains("release") && !lower.contains("debug"))
}
if (releaseRequested && !hasReleaseSigning) {
    throw GradleException(
        "Release signing is not configured (ANDROID_KEYSTORE_PATH / ANDROID_KEYSTORE_PASSWORD or key.properties). " +
            "Falling back to the debug key is forbidden.",
    )
}

fun forgeProperty(name: String): String = (findProperty(name) as String?)?.trim().orEmpty()

val forgeApiBaseUrl = forgeProperty("forge.apiBaseUrl")
val forgeGoogleWebClientId = forgeProperty("forge.googleWebClientId")
val forgeCloudProjectNumber = forgeProperty("forge.cloudProjectNumber").toLongOrNull() ?: 0L
val forgeRequiresBackend = forgeProperty("forge.requiresBackend").ifEmpty { "true" }.equals("true", ignoreCase = true)
val forgeVersionCodeRaw = forgeProperty("forge.versionCode")
val forgeVersionCode = if (forgeVersionCodeRaw.isEmpty()) {
    1
} else {
    forgeVersionCodeRaw.toIntOrNull()?.takeIf { it in 1..2_100_000_000 }
        ?: throw GradleException("forge.versionCode must be an integer in 1..2100000000 (got '$forgeVersionCodeRaw').")
}

if (releaseRequested) {
    val invalidPlaceholders = listOf(forgeApiBaseUrl, forgeGoogleWebClientId).any { it.contains("{{") || it.contains("}}") }
    if (invalidPlaceholders) {
        throw GradleException("Unresolved {{...}} placeholder detected in forge.* Gradle properties.")
    }
    if (forgeRequiresBackend) {
        val parsedApiUri = runCatching { URI(forgeApiBaseUrl) }.getOrNull()
        val validApiHttps = parsedApiUri != null &&
            parsedApiUri.scheme.equals("https", ignoreCase = true) &&
            !parsedApiUri.host.isNullOrBlank() &&
            parsedApiUri.userInfo == null
        if (!validApiHttps) {
            throw GradleException("Release build requires valid -Pforge.apiBaseUrl=https://<host>... (set -Pforge.requiresBackend=false for 100% offline apps).")
        }
        if (forgeGoogleWebClientId.isEmpty()) {
            throw GradleException("Release build requires -Pforge.googleWebClientId=... (Web OAuth Client ID).")
        }
        if (forgeCloudProjectNumber <= 0L) {
            throw GradleException("Release build requires numeric -Pforge.cloudProjectNumber=<GCP Project Number> for Play Integrity.")
        }
    }
}

// Named with a "forge" prefix on purpose: inside android { } an unqualified `compileSdkMinor` would
// resolve to the extension's own (null) property and silently compile against 37.0.
val (forgeCompileSdkMajor, forgeCompileSdkMinor) = libs.versions.compileSdk.get().split(".").let {
    it[0].toInt() to (it.getOrNull(1)?.toInt() ?: 0)
}

android {
    namespace = "com.example.forge" // {{APPLICATION_ID}}
    compileSdk {
        version = release(forgeCompileSdkMajor) { minorApiLevel = forgeCompileSdkMinor }
    }

    defaultConfig {
        applicationId = "com.example.forge" // {{APPLICATION_ID}}
        minSdk = libs.versions.minSdk.get().toInt()
        targetSdk = libs.versions.targetSdk.get().toInt()
        versionCode = forgeVersionCode
        versionName = forgeProperty("forge.versionName").ifEmpty { "1.0.0" }

        buildConfigField("String", "API_BASE_URL", escapeBuildConfigString(forgeApiBaseUrl))
        buildConfigField("String", "GOOGLE_WEB_CLIENT_ID", escapeBuildConfigString(forgeGoogleWebClientId))
        buildConfigField("long", "CLOUD_PROJECT_NUMBER", "${forgeCloudProjectNumber}L")
    }

    signingConfigs {
        create("release") {
            if (hasReleaseSigning) {
                storeFile = releaseStoreFile
                storePassword = releaseStorePassword
                keyAlias = releaseKeyAlias
                keyPassword = releaseKeyPassword
            }
        }
    }

    buildTypes {
        release {
            signingConfig = signingConfigs.getByName("release")
            isMinifyEnabled = true // R8 full mode is the default since AGP 8
            isShrinkResources = true
            isDebuggable = false
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
        }
    }

    buildFeatures {
        compose = true
        buildConfig = true
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    packaging {
        jniLibs {
            // Keep .so files uncompressed and 16 KB aligned (Android 15+ page size requirement).
            useLegacyPackaging = false
        }
        resources {
            // Keep /META-INF/*.kotlin_module intact so Kotlin reflection & kotlinx.serialization metadata work cleanly.
            excludes += setOf("/META-INF/{AL2.0,LGPL2.1}")
        }
    }

    lint {
        abortOnError = true
        checkReleaseBuilds = true
        warningsAsErrors = false
    }
}

kotlin {
    compilerOptions {
        jvmTarget.set(JvmTarget.JVM_17)
    }
}

dependencies {
    implementation(libs.androidx.core.ktx)
    implementation(libs.androidx.activity.compose)
    implementation(libs.androidx.lifecycle.runtime.ktx)
    implementation(platform(libs.compose.bom))
    implementation(libs.compose.ui)
    implementation(libs.compose.material3)
    implementation(libs.compose.ui.tooling.preview)
    debugImplementation(libs.compose.ui.tooling)

    // android-security-kotlin templates
    implementation(libs.androidx.webkit)
    implementation(libs.okhttp)
    implementation(libs.play.integrity)
    implementation(libs.play.billing.ktx)
    implementation(libs.play.app.update.ktx)
    implementation(libs.kotlinx.coroutines.android)
    implementation(libs.kotlinx.coroutines.play.services)
    implementation(libs.androidx.credentials)
    implementation(libs.androidx.credentials.play.services)
    implementation(libs.googleid)

    // Baseline Profiles: src/main/baseline-prof.txt is packaged automatically; profileinstaller
    // applies it on sideloaded/debug installs too. Add a :baselineprofile producer module with
    // the androidx.baselineprofile plugin to regenerate it from Macrobenchmark journeys.
    implementation(libs.androidx.profileinstaller)

    testImplementation(libs.junit)
    androidTestImplementation(libs.androidx.test.ext.junit)
    androidTestImplementation(libs.androidx.test.espresso.core)
}

// SBOM of what actually ships in the release APK/AAB. Scanning the whole build classpath reports
// AGP/lint tooling libraries (bouncycastle, httpclient, guava ...) that never reach the device.
tasks.named<org.cyclonedx.gradle.CyclonedxDirectTask>("cyclonedxDirectBom") {
    includeConfigs.set(listOf("releaseRuntimeClasspath"))
    includeBuildEnvironment.set(false)
}
