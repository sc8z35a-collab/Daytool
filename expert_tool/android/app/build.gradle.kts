import java.io.FileInputStream
import java.util.Properties

plugins {
    id("com.android.application")
    // The Flutter Gradle Plugin must be applied after the Android and Kotlin Gradle plugins.
    id("dev.flutter.flutter-gradle-plugin")
}

// Optional release signing (CI secrets or local key.properties).
// Expert Tool is a pure zero-security utility APK; when no release keystore is provided,
// local builds fall back cleanly to debug signing so direct APK builds always succeed.
val keyPropertiesFile = rootProject.file("key.properties")
val keyProperties = Properties().apply {
    if (keyPropertiesFile.isFile) {
        FileInputStream(keyPropertiesFile).use { load(it) }
    }
}

fun resolveSigningValue(envPrimary: String, envFallback: String, propName: String): String {
    System.getenv(envPrimary)?.trim()?.takeIf { it.isNotEmpty() }?.let { return it }
    System.getenv(envFallback)?.trim()?.takeIf { it.isNotEmpty() }?.let { return it }
    return keyProperties.getProperty(propName)?.trim() ?: ""
}

val releaseKeystorePath = resolveSigningValue("EXPERT_TOOL_KEYSTORE_PATH", "ANDROID_KEYSTORE_PATH", "storeFile")
val releaseStorePassword = resolveSigningValue("EXPERT_TOOL_KEYSTORE_PASSWORD", "ANDROID_KEYSTORE_PASSWORD", "storePassword")
val releaseKeyAlias = resolveSigningValue("EXPERT_TOOL_KEY_ALIAS", "ANDROID_KEY_ALIAS", "keyAlias").ifEmpty { "experttool" }
val releaseKeyPassword = resolveSigningValue("EXPERT_TOOL_KEY_PASSWORD", "ANDROID_KEY_PASSWORD", "keyPassword")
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

android {
    namespace = "io.github.sc8z35a.experttool"
    compileSdk = 36
    ndkVersion = flutter.ndkVersion

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    defaultConfig {
        applicationId = "io.github.sc8z35a.experttool"
        minSdk = 24
        targetSdk = 36
        versionCode = flutter.versionCode
        versionName = flutter.versionName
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
            signingConfig = if (hasReleaseSigning) {
                signingConfigs.getByName("release")
            } else {
                signingConfigs.getByName("debug")
            }
            isMinifyEnabled = false
            isShrinkResources = false
        }
    }

    packaging {
        jniLibs {
            useLegacyPackaging = false
        }
    }
}

kotlin {
    compilerOptions {
        jvmTarget = org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17
    }
}

flutter {
    source = "../.."
}
