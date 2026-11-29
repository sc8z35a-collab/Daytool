plugins {
    alias(libs.plugins.android.application) apply false
    // Pins KGP on the classpath for AGP 9 built-in Kotlin (never applied to modules).
    alias(libs.plugins.kotlin.android) apply false
    alias(libs.plugins.kotlin.compose) apply false
    alias(libs.plugins.kotlin.serialization) apply false
    alias(libs.plugins.baselineprofile) apply false
    alias(libs.plugins.cyclonedx) apply false
}
