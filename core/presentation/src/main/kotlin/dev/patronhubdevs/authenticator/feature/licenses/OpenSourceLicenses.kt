package dev.patronhubdevs.authenticator.feature.licenses

data class LicenseEntry(val name: String, val coordinates: List<String>, val version: String, val license: String, val url: String, val shipped: Boolean = true)

/**
 * Shown in Settings > Open-source licenses. A unit test keeps this list in sync with `gradle/libs.versions.toml` so a new dependency cannot ship
 * without an entry. (Versions listed are the pinned ones; Android pins are unverified until a real build resolves them — see BUILD_STATUS.md.)
 */
object OpenSourceLicenses {
    const val PROJECT_LICENSE_NOTE = "PatronHubDevs Authenticator is open source. The project licence is chosen by PatronHubDevs IT Services and is stated in the repository."

    val ENTRIES: List<LicenseEntry> = listOf(
        LicenseEntry("Kotlin standard library", listOf("org.jetbrains.kotlin:kotlin-stdlib"), "2.2.20", "Apache-2.0", "https://kotlinlang.org"),
        LicenseEntry("Bouncy Castle (Argon2id)", listOf("org.bouncycastle:bcprov-jdk18on"), "1.82", "Bouncy Castle Licence (MIT-style)", "https://www.bouncycastle.org/java.html"),
        LicenseEntry("ZXing core (offline QR decoding)", listOf("com.google.zxing:core"), "3.5.3", "Apache-2.0", "https://github.com/zxing/zxing"),
        LicenseEntry("AndroidX Room", listOf("androidx.room:room-runtime", "androidx.room:room-ktx", "androidx.room:room-compiler", "androidx.room:room-testing"), "2.7.2", "Apache-2.0", "https://developer.android.com/jetpack/androidx/releases/room"),
        LicenseEntry("AndroidX Biometric", listOf("androidx.biometric:biometric"), "1.1.0", "Apache-2.0", "https://developer.android.com/jetpack/androidx/releases/biometric"),
        LicenseEntry("AndroidX Core / Fragment / Lifecycle / Activity", listOf("androidx.core:core-ktx", "androidx.fragment:fragment-ktx", "androidx.lifecycle:lifecycle-process", "androidx.lifecycle:lifecycle-runtime-compose", "androidx.lifecycle:lifecycle-viewmodel-compose", "androidx.activity:activity-compose"), "see build", "Apache-2.0", "https://developer.android.com/jetpack/androidx"),
        LicenseEntry("Jetpack Compose and Material 3", listOf("androidx.compose:compose-bom", "androidx.compose.material3:material3", "androidx.compose.material:material-icons-extended", "androidx.compose.ui:ui", "androidx.compose.ui:ui-tooling-preview", "androidx.compose.ui:ui-tooling", "androidx.compose.ui:ui-test-junit4", "androidx.compose.ui:ui-test-manifest"), "BOM", "Apache-2.0", "https://developer.android.com/jetpack/compose"),
        LicenseEntry("Navigation Compose", listOf("androidx.navigation:navigation-compose"), "see build", "Apache-2.0", "https://developer.android.com/jetpack/androidx/releases/navigation"),
        LicenseEntry("CameraX", listOf("androidx.camera:camera-core", "androidx.camera:camera-camera2", "androidx.camera:camera-lifecycle", "androidx.camera:camera-view"), "see build", "Apache-2.0", "https://developer.android.com/jetpack/androidx/releases/camera"),
        LicenseEntry("Kotlin coroutines", listOf("org.jetbrains.kotlinx:kotlinx-coroutines-android"), "see build", "Apache-2.0", "https://github.com/Kotlin/kotlinx.coroutines"),
        LicenseEntry("JUnit 5", listOf("org.junit:junit-bom", "org.junit.jupiter:junit-jupiter", "org.junit.platform:junit-platform-launcher"), "5.13.4", "EPL-2.0", "https://junit.org", shipped = false),
        LicenseEntry("AndroidX Test", listOf("androidx.test:core", "androidx.test.ext:junit", "androidx.test:runner", "androidx.test:rules", "androidx.test.uiautomator:uiautomator", "androidx.test:orchestrator"), "see build", "Apache-2.0", "https://developer.android.com/training/testing", shipped = false),
    )

    fun coveredCoordinates(): Set<String> = ENTRIES.flatMap { it.coordinates }.toSet()
}
