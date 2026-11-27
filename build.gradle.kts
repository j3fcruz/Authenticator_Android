// Pure Kotlin/JVM security modules always build. The Android application (:app) is included by settings.gradle.kts only when an Android SDK is configured.
plugins {
    alias(libs.plugins.kotlin.jvm) apply false
    alias(libs.plugins.android.application) apply false
    alias(libs.plugins.kotlin.android) apply false
    alias(libs.plugins.ksp) apply false
    alias(libs.plugins.kotlin.compose) apply false
}

// F-06: dependency locking in Gradle's DEFAULT lock mode: configurations without a lockfile resolve exactly as before; once lockfiles exist, drift fails.
// Generate them on a networked machine:   gradlew.bat dependencies --write-locks   (and :app:dependencies --write-locks with the SDK set)
// then commit every */gradle.lockfile. After that, any version drift fails the build until the locks are deliberately updated.
allprojects {
    dependencyLocking {
        lockAllConfigurations()
    }
}
