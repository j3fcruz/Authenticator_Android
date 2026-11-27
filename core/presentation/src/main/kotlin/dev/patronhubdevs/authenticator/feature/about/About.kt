package dev.patronhubdevs.authenticator.feature.about

import dev.patronhubdevs.authenticator.core.vault.VaultClock
import dev.patronhubdevs.authenticator.feature.common.AsyncRunner
import dev.patronhubdevs.authenticator.feature.common.ImmediateRunner
import dev.patronhubdevs.authenticator.feature.common.StateHolder
import java.time.Instant
import java.time.ZoneId

/** PatronHubDevs Android About Signature v1.1 — publisher and product identity for THIS application. */
object PublisherIdentity {
    const val PUBLISHER_NAME = "PatronHubDevs IT Services"
    const val PUBLISHER_WEBSITE = "https://patronhubdevs.com"
    const val PUBLISHER_WEBSITE_LABEL = "Official Website"
    /** Assigned by PatronHubDevs for this product. Displayed as an address; the app never checks or claims that it is online. */
    const val PRODUCT_WEBSITE = "https://authenticator.patronhubdevs.com"
    const val PRODUCT_WEBSITE_LABEL = "Official Product Website"

    fun copyright(year: Int): String = "© $year $PUBLISHER_NAME. All rights reserved."
}

/** Only HTTPS links to patronhubdevs.com or its subdomains may be opened from the About screen. */
object SafeLinks {
    private val ALLOWED = Regex("^https://([a-z0-9]([a-z0-9-]*[a-z0-9])?\\.)*patronhubdevs\\.com(/[A-Za-z0-9._~/-]*)?$")
    fun isAllowed(url: String): Boolean = ALLOWED.matches(url)
}

data class ChangelogEntry(
    val versionName: String,
    val versionCode: Long,
    val releaseDate: String,
    val newFeatures: List<String> = emptyList(),
    val improvements: List<String> = emptyList(),
    val bugFixes: List<String> = emptyList(),
    val performance: List<String> = emptyList(),
    val security: List<String> = emptyList(),
)

/**
 * Version-specific "What's New". [forInstalled] returns the entry for EXACTLY the installed version (name and code) or null — never a newer or
 * unrelated release. A unit test fails the build if the version in gradle.properties has no entry here.
 */
object Changelog {
    val ENTRIES: List<ChangelogEntry> = listOf(
        ChangelogEntry(
            versionName = "1.0.0-rc12", versionCode = 16, releaseDate = "2026-11-23",
            improvements = listOf(
                "New unlock screen: app logo and name in a top bar, one password-style field with a lock icon and a Show/Hide button, a blue Unlock Vault button and an Unlock with Biometrics button.",
                "PIN users now type the PIN in that field (numeric keyboard) instead of on the on-screen keypad.",
                "\"Forgot master PIN/passphrase?\" sits under the field and opens the backup-code recovery.",
            ),
        ),
        ChangelogEntry(
            versionName = "1.0.0-rc11", versionCode = 15, releaseDate = "2026-11-23",
            improvements = listOf(
                "Password, passphrase and backup-code fields now show a lock icon and a Show/Hide button.",
                "The recovery screen explains that your vault came with 10 backup codes: any one sets a new PIN or passphrase, and each works once.",
            ),
            bugFixes = listOf("Fixed several build-check (lint) problems. The app now targets Android 16 (API 36). No change in how your vault is stored."),
        ),
        ChangelogEntry(
            versionName = "1.0.0-rc10", versionCode = 14, releaseDate = "2026-11-23",
            bugFixes = listOf("Fixed build-check (lint) problems in the app's lint settings and icon files. No change in behaviour."),
        ),
        ChangelogEntry(
            versionName = "1.0.0-rc9", versionCode = 13, releaseDate = "2026-11-23",
            bugFixes = listOf("Fixed a build error in the backup-codes feature added in the previous version. No change in behaviour."),
        ),
        ChangelogEntry(
            versionName = "1.0.0-rc8", versionCode = 12, releaseDate = "2026-11-23",
            newFeatures = listOf(
                "Backup codes: when you create your vault you now get ten one-time codes. If you forget your PIN or passphrase, enter one on the lock screen (Forgot PIN?) and choose a new one. Your accounts stay intact.",
                "Create a fresh set of backup codes any time in Settings › Backup codes (needs your current PIN or passphrase; the old set stops working).",
            ),
            improvements = listOf(
                "New lock screen design: larger shield logo, clearer text and a Forgot PIN? link.",
                "Vaults created before this version have no backup codes yet: create them in Settings › Backup codes.",
            ),
        ),
        ChangelogEntry(
            versionName = "1.0.0-rc7", versionCode = 11, releaseDate = "2026-11-21",
            newFeatures = listOf(
                "New app icon: the shield now appears as the launcher icon, including the themed icon on Android 13 and newer.",
                "The shield is shown on the lock screen and at the top of this About screen.",
            ),
            improvements = listOf(
                "On Android 12 and newer, the app now opens with a branded splash screen instead of a blank white screen.",
            ),
        ),
        ChangelogEntry(
            versionName = "1.0.0-rc6", versionCode = 10, releaseDate = "2026-11-17",
            security = listOf(
                "Deleting an account now requires your PIN or passphrase, with the same lockout as the lock screen.",
                "Re-entering your PIN for a sensitive action no longer changes the stored vault, so it can never interfere with saving.",
            ),
        ),
        ChangelogEntry(
            versionName = "1.0.0-rc5", versionCode = 9, releaseDate = "2026-11-17",
            bugFixes = listOf(
                "Fingerprint unlock no longer disappears from the lock screen after returning to the app: the lock screen is built once per lock, and a fingerprint result from an earlier prompt can no longer hide the option.",
            ),
        ),
        ChangelogEntry(
            versionName = "1.0.0-rc4", versionCode = 8, releaseDate = "2026-11-17",
            newFeatures = listOf(
                "Transfer an account to another authenticator app: long-press it to show its QR code. Account details moved to the ⓘ button on each account.",
            ),
            security = listOf(
                "The transfer QR code needs your PIN or passphrase again, disappears after 60 seconds or when the app locks, and can never be screenshotted.",
            ),
        ),
        ChangelogEntry(
            versionName = "1.0.0-rc3", versionCode = 7, releaseDate = "2026-11-17",
            bugFixes = listOf(
                "Backups, restores, Aegis imports and scanning from an image no longer fail because opening the system file picker locked the vault.",
                "An interrupted backup no longer leaves an empty backup file behind.",
            ),
            improvements = listOf(
                "Screens fit around the system bars and the keyboard on Android 15 and newer.",
                "Security settings and lock state are read without blocking the screen.",
            ),
            security = listOf(
                "Locking the app while it is saving can no longer damage the vault: every save works on its own protected copy of the key and either completes fully or writes nothing.",
            ),
        ),
        ChangelogEntry(
            versionName = "1.0.0-rc2", versionCode = 6, releaseDate = "2026-11-17",
            newFeatures = listOf(
                "Official About screen: application, device and engine information, version-specific What's New, product and publisher websites.",
            ),
            improvements = listOf(
                "The account list refreshes only when your settings actually change.",
                "Sort icon follows right-to-left layouts.",
            ),
            bugFixes = listOf(
                "Fixes found by the first real Android build: AndroidX build flag, database transaction handling, account form error text, dashboard settings handling.",
            ),
        ),
        ChangelogEntry(
            versionName = "1.0.0-rc1", versionCode = 5, releaseDate = "2026-11-16",
            newFeatures = listOf(
                "Import accounts from Aegis exports (plain and password-encrypted), with a preview before anything is added.",
                "Release builds can be signed with credentials supplied outside the project.",
            ),
            security = listOf(
                "The app refuses to open an older copy of your vault (rollback protection).",
                "The build tool download is verified with a checksum.",
            ),
        ),
    )

    fun forInstalled(versionName: String, versionCode: Long): ChangelogEntry? =
        ENTRIES.firstOrNull { it.versionName == versionName.removeSuffix(DEBUG_SUFFIX) && it.versionCode == versionCode }

    const val DEBUG_SUFFIX = "-debug"
}

enum class TechnologySource { RUNTIME, BUILD }

/** An engine version. RUNTIME = read from the running library; BUILD = the exact version packaged into this build. */
data class TechnologyItem(val name: String, val version: String, val source: TechnologySource)

/** Raw values collected by the Android layer from PackageManager, BuildConfig and Build.VERSION. Nothing here is hard-coded by the UI. */
data class AppIdentityInputs(
    val appName: String,
    val versionName: String,
    val versionCode: Long,
    val applicationId: String,
    val buildType: String,
    val androidRelease: String,
    val sdkInt: Int,
    val technologies: List<TechnologyItem>,
)

data class AboutInfo(
    val appName: String,
    val versionName: String,
    val versionCode: Long,
    val applicationId: String,
    val buildType: String,
    val publisher: String,
    val androidVersion: String,
    val technologies: List<TechnologyItem>,
    val changelog: ChangelogEntry?,
    val productWebsite: String?,
    val productWebsiteLabel: String,
    val publisherWebsite: String,
    val publisherWebsiteLabel: String,
    val copyright: String,
)

object AboutBuilder {
    fun build(inputs: AppIdentityInputs, year: Int): AboutInfo = AboutInfo(
        appName = inputs.appName,
        versionName = inputs.versionName,
        versionCode = inputs.versionCode,
        applicationId = inputs.applicationId,
        buildType = inputs.buildType.lowercase().replaceFirstChar { it.uppercase() },
        publisher = PublisherIdentity.PUBLISHER_NAME,
        androidVersion = "Android ${inputs.androidRelease} (API ${inputs.sdkInt})",
        technologies = inputs.technologies.filter { it.version.isNotBlank() },
        changelog = Changelog.forInstalled(inputs.versionName, inputs.versionCode),
        productWebsite = PublisherIdentity.PRODUCT_WEBSITE.takeIf { SafeLinks.isAllowed(it) },
        productWebsiteLabel = PublisherIdentity.PRODUCT_WEBSITE_LABEL,
        publisherWebsite = PublisherIdentity.PUBLISHER_WEBSITE,
        publisherWebsiteLabel = PublisherIdentity.PUBLISHER_WEBSITE_LABEL,
        copyright = PublisherIdentity.copyright(year),
    )
}

/** Builds the About information offline; the SQLite engine version is queried off the UI thread and added when available. */
class AboutPresenter(
    private val inputs: () -> AppIdentityInputs,
    private val sqliteVersion: () -> String?,
    private val clock: VaultClock,
    private val zone: ZoneId = ZoneId.systemDefault(),
    private val runner: AsyncRunner = ImmediateRunner,
) {
    val state = StateHolder<AboutInfo?>(null)

    fun load() {
        val year = Instant.ofEpochSecond(clock.epochSeconds).atZone(zone).year
        val base = AboutBuilder.build(inputs(), year)
        state.set(base)
        runner.run({ sqliteVersion() }) { r ->
            val v = r.getOrNull()?.trim()
            if (!v.isNullOrEmpty() && Regex("[0-9][0-9.]*").matches(v)) {
                state.update { it?.copy(technologies = it.technologies + TechnologyItem("SQLite (vault storage)", v, TechnologySource.RUNTIME)) }
            }
        }
    }
}
