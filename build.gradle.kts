// Pure Kotlin/JVM security modules always build. The Android application (:app) is included by settings.gradle.kts only when an Android SDK is configured.
plugins {
    alias(libs.plugins.kotlin.jvm) apply false
    alias(libs.plugins.android.application) apply false
    alias(libs.plugins.kotlin.android) apply false
    alias(libs.plugins.ksp) apply false
    alias(libs.plugins.kotlin.compose) apply false
}
