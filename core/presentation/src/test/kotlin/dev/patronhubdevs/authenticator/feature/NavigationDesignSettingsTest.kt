package dev.patronhubdevs.authenticator.feature

import dev.patronhubdevs.authenticator.core.auth.EncryptedStateFile
import dev.patronhubdevs.authenticator.core.auth.StateCipher
import dev.patronhubdevs.authenticator.core.crypto.AesGcm
import dev.patronhubdevs.authenticator.core.crypto.AuthenticationFailedException
import dev.patronhubdevs.authenticator.feature.design.Accessibility
import dev.patronhubdevs.authenticator.feature.design.Dimens
import dev.patronhubdevs.authenticator.feature.design.PhdPalette
import dev.patronhubdevs.authenticator.feature.design.PhdScheme
import dev.patronhubdevs.authenticator.feature.design.WcagContrast
import dev.patronhubdevs.authenticator.feature.licenses.OpenSourceLicenses
import dev.patronhubdevs.authenticator.feature.navigation.NavStack
import dev.patronhubdevs.authenticator.feature.navigation.Route
import dev.patronhubdevs.authenticator.feature.navigation.VaultPhase
import dev.patronhubdevs.authenticator.feature.settings.AppSettings
import dev.patronhubdevs.authenticator.feature.settings.EncryptedSettingsStore
import dev.patronhubdevs.authenticator.feature.settings.InMemorySettingsStore
import dev.patronhubdevs.authenticator.feature.settings.SettingsFormatException
import dev.patronhubdevs.authenticator.feature.settings.SettingsPresenter
import dev.patronhubdevs.authenticator.feature.settings.SortOrder
import dev.patronhubdevs.authenticator.feature.settings.ThemeMode
import dev.patronhubdevs.authenticator.feature.vault.IconCatalog
import dev.patronhubdevs.authenticator.feature.vault.OtpFormat
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.io.File
import java.nio.file.Files
import java.util.UUID
import kotlin.random.Random

class NavigationDesignSettingsTest {

    // ================================================================ navigation

    @Test
    fun routesRoundTripAndOnlyCarryAccountIds() {
        val id = UUID.randomUUID()
        for (r in listOf(Route.Setup, Route.Lock, Route.Recovery, Route.Dashboard, Route.AddAccount, Route.Scanner, Route.AccountDetail(id), Route.EditAccount(id), Route.Settings, Route.SecurityStatus, Route.ChangePin, Route.BackupRestore, Route.About, Route.Licenses, Route.Privacy)) {
            assertEquals(r, Route.fromPath(r.path)); assertTrue(r.pattern in Route.PATTERNS, r.pattern)
            assertTrue(Regex("[a-z-]+(/[0-9a-f-]{36})?").matches(r.path), "route ${r.path} may only carry a UUID")
        }
        assertEquals(15, Route.PATTERNS.size); assertEquals(Route.PATTERNS.size, Route.PATTERNS.toSet().size)
        for (bad in listOf("detail/alice@example.com", "detail/JBSWY3DPEHPK3PXP", "detail/", "detail/${id}/x", "add?secret=X", "unknown", "", "edit/../../x")) assertNull(Route.fromPath(bad), bad)
    }

    @Test
    fun noDuplicateDestinationsAndCorrectBack() {
        val nav = NavStack.start(VaultPhase.UNLOCKED)
        assertTrue(nav.navigate(Route.Settings)); assertFalse(nav.navigate(Route.Settings), "single top")
        nav.navigate(Route.BackupRestore); nav.navigate(Route.Settings)
        assertEquals(listOf(Route.Dashboard, Route.BackupRestore, Route.Settings), nav.routes, "existing destination moved to top, not duplicated")
        assertTrue(nav.back()); assertEquals(Route.BackupRestore, nav.current)
        assertTrue(nav.back()); assertEquals(Route.Dashboard, nav.current)
        assertFalse(nav.back(), "back at the root leaves the app")
        assertFalse(nav.navigate(Route.Lock)); assertFalse(nav.navigate(Route.Setup))
    }

    @Test
    fun lockTakesPriorityAndBackCannotRevealVaultScreens() {
        val nav = NavStack.start(VaultPhase.UNLOCKED)
        nav.navigate(Route.AccountDetail(UUID.randomUUID())); nav.navigate(Route.EditAccount(UUID.randomUUID()))
        nav.onLocked()
        assertEquals(listOf(Route.Lock), nav.routes); assertFalse(nav.back())
        for (r in listOf(Route.Dashboard, Route.Settings, Route.AddAccount, Route.Scanner, Route.BackupRestore, Route.AccountDetail(UUID.randomUUID()))) assertFalse(nav.navigate(r), "$r reachable while locked")
        assertTrue(nav.navigate(Route.Recovery)); assertTrue(nav.back())
        nav.onUnlocked(); assertEquals(listOf(Route.Dashboard), nav.routes)
    }

    @Test
    fun startDestinationsAndPhases() {
        assertEquals(Route.Setup, NavStack.start(VaultPhase.NO_VAULT).current)
        assertEquals(Route.Lock, NavStack.start(VaultPhase.LOCKED).current)
        assertEquals(Route.Recovery, NavStack.start(VaultPhase.DATABASE_DAMAGED).current)
        val setup = NavStack.start(VaultPhase.NO_VAULT); assertFalse(setup.navigate(Route.Dashboard)); setup.onVaultCreated(); assertEquals(Route.Dashboard, setup.current)
        val damaged = NavStack.start(VaultPhase.DATABASE_DAMAGED); assertFalse(damaged.navigate(Route.Lock)); damaged.onVaultMissing(); assertEquals(Route.Setup, damaged.current)
    }

    @Test
    fun restoredStacksAreAlwaysSafe() {
        val nav = NavStack.start(VaultPhase.UNLOCKED); val id = UUID.randomUUID()
        nav.navigate(Route.Settings); nav.navigate(Route.AccountDetail(id))
        val saved = nav.snapshot()
        assertEquals(listOf("dashboard", "settings", "detail/$id"), saved)
        assertEquals(listOf(Route.Lock), NavStack.restore(saved, VaultPhase.LOCKED).routes, "after process death the vault is locked")
        assertEquals(nav.routes, NavStack.restore(saved, VaultPhase.UNLOCKED).routes)
        assertEquals(listOf(Route.Dashboard), NavStack.restore(listOf("dashboard", "detail/not-a-uuid", "lock", "garbage"), VaultPhase.UNLOCKED).routes)
    }

    // ================================================================ design & accessibility

    private fun checkScheme(name: String, s: PhdScheme) {
        val text = listOf(
            "onPrimary/primary" to (s.onPrimary to s.primary), "onPrimaryContainer/primaryContainer" to (s.onPrimaryContainer to s.primaryContainer),
            "onSecondary/secondary" to (s.onSecondary to s.secondary), "onSecondaryContainer/secondaryContainer" to (s.onSecondaryContainer to s.secondaryContainer),
            "onSuccess/success" to (s.onSuccess to s.success), "onError/error" to (s.onError to s.error), "onErrorContainer/errorContainer" to (s.onErrorContainer to s.errorContainer),
            "onBackground/background" to (s.onBackground to s.background), "onSurface/surface" to (s.onSurface to s.surface),
            "onSurface/surfaceContainer" to (s.onSurface to s.surfaceContainer), "onSurfaceVariant/surface" to (s.onSurfaceVariant to s.surface),
            "onSurfaceVariant/surfaceContainer" to (s.onSurfaceVariant to s.surfaceContainer), "onSurfaceVariant/surfaceVariant" to (s.onSurfaceVariant to s.surfaceVariant),
            "primary text/surfaceContainer" to (s.primary to s.surfaceContainer), "error text/surface" to (s.error to s.surface),
        )
        for ((label, pair) in text) {
            val r = WcagContrast.ratio(pair.first, pair.second)
            assertTrue(r >= WcagContrast.TEXT_MIN, "$name $label = ${"%.2f".format(r)} < 4.5")
        }
        val ui = listOf("outline/surface" to (s.outline to s.surface), "ringActive/surfaceContainer" to (s.ringActive to s.surfaceContainer), "ringWarning/surfaceContainer" to (s.ringWarning to s.surfaceContainer), "primary/surface" to (s.primary to s.surface))
        for ((label, pair) in ui) {
            val r = WcagContrast.ratio(pair.first, pair.second)
            assertTrue(r >= WcagContrast.LARGE_TEXT_AND_UI_MIN, "$name $label = ${"%.2f".format(r)} < 3.0")
        }
        assertTrue(WcagContrast.ratio(s.ringWarning, s.ringActive) >= 1.3, "$name: warning colour must differ visibly from the normal ring (plus the number itself)")
    }

    @Test fun lightThemeMeetsWcagContrast() = checkScheme("light", PhdPalette.light)
    @Test fun darkThemeMeetsWcagContrast() = checkScheme("dark", PhdPalette.dark)

    @Test
    fun contrastMathMatchesKnownValues() {
        assertEquals(21.0, WcagContrast.ratio(0xFF000000.toInt(), 0xFFFFFFFF.toInt()), 0.01)
        assertEquals(1.0, WcagContrast.ratio(0xFF777777.toInt(), 0xFF777777.toInt()), 0.0001)
        assertEquals(4.48, WcagContrast.ratio(0xFF777777.toInt(), 0xFFFFFFFF.toInt()), 0.01) // #777 on white, the classic borderline value
    }

    @Test
    fun touchTargetsTypeSizesAndResponsiveColumns() {
        assertTrue(Dimens.MIN_TOUCH_TARGET_DP >= 48); assertTrue(Dimens.PIN_KEY_SIZE_DP >= 48); assertTrue(Dimens.RING_SIZE_DP >= 24)
        assertTrue(Dimens.MIN_TEXT_SP >= 12); assertTrue(Dimens.CODE_TEXT_SP >= 24)
        assertEquals(1, Dimens.gridColumns(360)); assertEquals(1, Dimens.gridColumns(599)); assertEquals(2, Dimens.gridColumns(600)); assertEquals(2, Dimens.gridColumns(839)); assertEquals(3, Dimens.gridColumns(1280))
        assertTrue(Dimens.ANIMATION_MILLIS <= 300, "restrained animations")
    }

    @Test
    fun screenReaderDescriptions() {
        assertEquals("GitHub, octocat, favorite, code 2 8 7 0 8 2, expires in 1 second", Accessibility.describeAccount("GitHub", "octocat", "287082", 1, false, true))
        assertEquals("Bank, code hidden, double tap to reveal", Accessibility.describeAccount("Bank", "", null, 20, false, false))
        assertEquals("Key, counter based code, double tap to generate", Accessibility.describeAccount("Key", "Key", null, null, true, false))
        assertEquals("1 2 3 4 5 6 7 8", Accessibility.digitsSpelled("1234 5678"))
        assertEquals("No digits entered", Accessibility.describePinProgress(0)); assertEquals("1 digit entered", Accessibility.describePinProgress(1))
        assertEquals("12 seconds remaining", Accessibility.describeCountdown(12))
    }

    @Test
    fun formattingAndIcons() {
        assertEquals("123 456", OtpFormat.group("123456")); assertEquals("1234 5678", OtpFormat.group("12345678")); assertEquals("1234 567", OtpFormat.group("1234567"))
        assertEquals(0.5f, OtpFormat.progress(15, 30)); assertEquals(0f, OtpFormat.progress(5, 0)); assertEquals(1f, OtpFormat.progress(99, 30))
        val a = IconCatalog.resolve("Zed", "me", null); assertEquals(a, IconCatalog.resolve("Zed", "me", null), "deterministic")
        assertTrue(a.colorIndex in 0 until IconCatalog.AVATAR_COLOR_COUNT)
        assertEquals("wallet", IconCatalog.resolve("PayPal", "x", null).builtinKey); assertEquals("?", IconCatalog.resolve(null, "!!!", null).letter)
        assertNull(IconCatalog.resolve("Zed", "me", "not-a-key").builtinKey); assertEquals(16, IconCatalog.KEYS.toSet().size)
        assertTrue(IconCatalog.KEYS.all { Regex("[a-z0-9_-]{1,32}").matches(it) }, "keys are valid vault icon keys")
    }

    // ================================================================ settings

    @Test
    fun settingsCodecIsStrictAndRoundTrips() {
        val s = AppSettings(ThemeMode.DARK, 300, 60, 15, false, SortOrder.FAVORITES_FIRST, true, true, false, dev.patronhubdevs.authenticator.feature.settings.CredentialKind.PASSPHRASE)
        assertEquals(s, AppSettings.decode(s.encode())); assertEquals(AppSettings.DEFAULT, AppSettings.decode(AppSettings.DEFAULT.encode()))
        val bytes = s.encode()
        for (len in 0 until bytes.size) assertRejects(SettingsFormatException::class.java, "len $len") { AppSettings.decode(bytes.copyOf(len)) }
        assertRejects(SettingsFormatException::class.java, "unsupported timeout") { AppSettings.decode(bytes.copyOf().also { it[10] = 0x7F }) }
        val random = Random(3)
        repeat(1000) { val m = bytes.copyOf().also { c -> c[random.nextInt(c.size)] = random.nextInt().toByte() }; runCatching { AppSettings.decode(m) }.exceptionOrNull()?.let { assertTrue(it is SettingsFormatException, "$it") } }
        assertRejects(IllegalArgumentException::class.java, "bad option") { AppSettings(backgroundLockSeconds = 7) }
    }

    @Test
    fun safeDefaults() {
        val d = AppSettings.DEFAULT
        assertTrue(d.screenshotProtection); assertEquals(0, d.backgroundLockSeconds); assertEquals(30, d.clipboardClearSeconds); assertEquals(ThemeMode.SYSTEM, d.theme)
    }

    @Test
    fun encryptedSettingsFallBackToSafeDefaultsWhenTampered() {
        val dir = Files.createTempDirectory("phd-settings").toFile()
        try {
            val key = AesGcm.generateKey()
            val cipher = object : StateCipher {
                override fun encrypt(plaintext: ByteArray, aad: ByteArray) = AesGcm.encrypt(key, plaintext, aad).let { it.nonce + it.ciphertextAndTag }
                override fun decrypt(blob: ByteArray, aad: ByteArray): ByteArray { if (blob.size < 28) throw AuthenticationFailedException(); return AesGcm.decrypt(key, blob.copyOf(12), blob.copyOfRange(12, blob.size), aad) }
            }
            val raw = File(dir, "settings.state")
            val store = EncryptedSettingsStore(EncryptedStateFile(raw, cipher, "settings"))
            assertEquals(AppSettings.DEFAULT, store.load())
            val weak = AppSettings(screenshotProtection = false, clipboardClearSeconds = 0)
            store.save(weak); assertEquals(weak, store.load())
            raw.writeBytes(raw.readBytes().also { it[it.size - 1] = (it[it.size - 1].toInt() xor 1).toByte() })
            assertEquals(AppSettings.DEFAULT, store.load(), "tampering can only restore the safe defaults")
        } finally { dir.deleteRecursively() }
    }

    @Test
    fun presenterPersistsValidatesAndNeedsConfirmationToWeakenScreenshotProtection() {
        val store = InMemorySettingsStore(); val p = SettingsPresenter(store)
        p.setTheme(ThemeMode.LIGHT); p.setBackgroundLock(60); p.setInactivityLock(300); p.setClipboardClear(60); p.setSortOrder(SortOrder.NEWEST_FIRST)
        assertEquals(AppSettings(ThemeMode.LIGHT, 60, 300, 60, sortOrder = SortOrder.NEWEST_FIRST), store.load())
        p.setBackgroundLock(42); assertEquals(60, p.current.backgroundLockSeconds, "values outside the offered options are ignored")
        p.requestScreenshotProtection(false); assertTrue(p.current.screenshotProtection); assertTrue(p.state.value.pendingScreenshotDisable)
        p.cancelDisableScreenshotProtection(); p.confirmDisableScreenshotProtection(); assertTrue(p.current.screenshotProtection, "confirm without a pending request does nothing")
        p.requestScreenshotProtection(false); p.confirmDisableScreenshotProtection(); assertFalse(p.current.screenshotProtection)
        p.requestScreenshotProtection(true); assertTrue(p.current.screenshotProtection)
        store.failSaves = true; p.setTheme(ThemeMode.DARK)
        assertEquals(ThemeMode.LIGHT, p.current.theme); assertEquals(dev.patronhubdevs.authenticator.feature.common.TextKey.SAVE_FAILED, p.state.value.message?.key)
    }

    // ================================================================ licences & hygiene

    @Test
    fun everyCatalogLibraryHasALicenceEntry() {
        val toml = File("../../gradle/libs.versions.toml"); check(toml.isFile) { "run from the module dir" }
        val modules = Regex("""module\s*=\s*"([^"]+)"""").findAll(toml.readText()).map { it.groupValues[1] }.toList()
        assertTrue(modules.size > 20)
        val covered = OpenSourceLicenses.coveredCoordinates()
        val missing = modules.filter { it !in covered }
        assertEquals(emptyList<String>(), missing, "add these to OpenSourceLicenses")
        assertTrue(OpenSourceLicenses.ENTRIES.all { it.license.isNotBlank() && it.url.startsWith("https://") })
    }

    @Test
    fun presentationSourcesHaveNoAndroidLoggingFileOrNetworkDependencies() {
        val dir = File("src/main"); check(dir.isDirectory)
        val forbidden = listOf("import android.", "import androidx.", "println(", "print(", "printStackTrace", "System.out", "System.err", "java.io.File", "FileOutputStream", "java.net.", "SharedPreferences", "java.util.Random", "Math.random")
        for (f in dir.walkTopDown().filter { it.isFile && it.extension == "kt" }) {
            val t = f.readText(); for (tok in forbidden) assertFalse(t.contains(tok), "${f.name} contains '$tok'")
        }
    }
}

class MessageResourcesTest {
    @org.junit.jupiter.api.Test
    fun everyTextKeyHasAnAndroidStringAndMapping() {
        val xml = java.io.File("../../app/src/main/res/values/strings_messages.xml").readText()
        val kt = java.io.File("../../app/src/main/kotlin/dev/patronhubdevs/authenticator/ui/common/Messages.kt").readText()
        for (k in dev.patronhubdevs.authenticator.feature.common.TextKey.values()) {
            org.junit.jupiter.api.Assertions.assertTrue(xml.contains("name=\"msg_${k.name.lowercase()}\""), "string for $k")
            org.junit.jupiter.api.Assertions.assertTrue(kt.contains("TextKey.${k.name} -> R.string.msg_${k.name.lowercase()}"), "mapping for $k")
        }
        org.junit.jupiter.api.Assertions.assertTrue(xml.contains("formatted=\"true\">Too many attempts. Try again in %1\$s seconds."))
    }
}
