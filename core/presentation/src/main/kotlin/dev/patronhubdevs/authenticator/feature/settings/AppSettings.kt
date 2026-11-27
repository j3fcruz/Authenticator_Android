package dev.patronhubdevs.authenticator.feature.settings

import dev.patronhubdevs.authenticator.core.auth.EncryptedStateFile
import dev.patronhubdevs.authenticator.core.auth.StateUnreadableException
import dev.patronhubdevs.authenticator.feature.common.Effects
import dev.patronhubdevs.authenticator.feature.common.StateHolder
import dev.patronhubdevs.authenticator.feature.common.TextKey
import dev.patronhubdevs.authenticator.feature.common.UiText
import java.nio.BufferUnderflowException
import java.nio.ByteBuffer

enum class ThemeMode(val code: Int) { SYSTEM(0), LIGHT(1), DARK(2) }
enum class SortOrder(val code: Int) { ISSUER_AZ(0), ACCOUNT_AZ(1), NEWEST_FIRST(2), FAVORITES_FIRST(3) }
enum class CredentialKind(val code: Int) { PIN(0), PASSPHRASE(1) }

class SettingsFormatException : Exception("invalid settings")

/**
 * User preferences. Not secrets, but stored encrypted with the device-bound key (never in plain key-value preference files) so they cannot be silently edited,
 * and unreadable/tampered settings fall back to the SAFE defaults (screenshot protection on, immediate lock, 30 s clipboard).
 */
data class AppSettings(
    val theme: ThemeMode = ThemeMode.SYSTEM,
    /** Seconds in the background before the vault locks (0 = immediately). */
    val backgroundLockSeconds: Int = 0,
    /** Seconds without interaction in the foreground before the vault locks. */
    val inactivityLockSeconds: Int = 120,
    /** Seconds before a copied code is removed from the clipboard (0 = never). */
    val clipboardClearSeconds: Int = 30,
    val screenshotProtection: Boolean = true,
    val sortOrder: SortOrder = SortOrder.ISSUER_AZ,
    val groupByCategory: Boolean = false,
    /** Hide codes until the account is tapped (10 s). */
    val tapToReveal: Boolean = false,
    val showIcons: Boolean = true,
    val credentialKind: CredentialKind = CredentialKind.PIN,
) {
    init {
        require(backgroundLockSeconds in BACKGROUND_LOCK_OPTIONS) { "unsupported background lock timeout" }
        require(inactivityLockSeconds in INACTIVITY_LOCK_OPTIONS) { "unsupported inactivity timeout" }
        require(clipboardClearSeconds in CLIPBOARD_CLEAR_OPTIONS) { "unsupported clipboard timeout" }
    }

    fun encode(): ByteArray = ByteBuffer.allocate(4 + 2 + 1 + 4 + 4 + 4 + 1 + 1 + 1 + 1 + 1 + 1).apply {
        put(MAGIC); putShort(VERSION.toShort()); put(theme.code.toByte()); putInt(backgroundLockSeconds); putInt(inactivityLockSeconds); putInt(clipboardClearSeconds)
        put(if (screenshotProtection) 1 else 0); put(sortOrder.code.toByte()); put(if (groupByCategory) 1 else 0); put(if (tapToReveal) 1 else 0)
        put(if (showIcons) 1 else 0); put(credentialKind.code.toByte())
    }.array()

    companion object {
        val BACKGROUND_LOCK_OPTIONS = listOf(0, 30, 60, 300, 900)
        val INACTIVITY_LOCK_OPTIONS = listOf(30, 60, 120, 300, 900)
        val CLIPBOARD_CLEAR_OPTIONS = listOf(15, 30, 60, 0)
        private val MAGIC = "PHDS".toByteArray(Charsets.US_ASCII)
        private const val VERSION = 1
        val DEFAULT = AppSettings()

        /** Strict decode: anything unexpected throws [SettingsFormatException] (callers fall back to [DEFAULT]). */
        fun decode(bytes: ByteArray): AppSettings = try {
            val b = ByteBuffer.wrap(bytes)
            val magic = ByteArray(4).also { b.get(it) }
            if (!magic.contentEquals(MAGIC) || b.short.toInt() != VERSION) throw SettingsFormatException()
            fun <T> pick(values: Array<T>, code: Int, of: (T) -> Int): T = values.firstOrNull { of(it) == code } ?: throw SettingsFormatException()
            fun flag(): Boolean = when (b.get().toInt()) { 0 -> false; 1 -> true; else -> throw SettingsFormatException() }
            val theme = pick(ThemeMode.values(), b.get().toInt()) { it.code }
            val bg = b.int; val inactivity = b.int; val clip = b.int
            val shot = flag()
            val sort = pick(SortOrder.values(), b.get().toInt()) { it.code }
            val group = flag(); val reveal = flag(); val icons = flag()
            val kind = pick(CredentialKind.values(), b.get().toInt()) { it.code }
            if (b.hasRemaining()) throw SettingsFormatException()
            try { AppSettings(theme, bg, inactivity, clip, shot, sort, group, reveal, icons, kind) } catch (_: IllegalArgumentException) { throw SettingsFormatException() }
        } catch (_: BufferUnderflowException) {
            throw SettingsFormatException()
        }
    }
}

interface SettingsStore {
    /** Never throws: unreadable settings yield [AppSettings.DEFAULT]. */
    fun load(): AppSettings
    fun save(settings: AppSettings)
}

class InMemorySettingsStore(private var settings: AppSettings = AppSettings.DEFAULT) : SettingsStore {
    var failSaves = false
    override fun load(): AppSettings = settings
    override fun save(settings: AppSettings) { if (failSaves) throw java.io.IOException("simulated"); this.settings = settings }
}

class EncryptedSettingsStore(private val file: EncryptedStateFile) : SettingsStore {
    override fun load(): AppSettings = try {
        file.read()?.let { AppSettings.decode(it) } ?: AppSettings.DEFAULT
    } catch (_: StateUnreadableException) { AppSettings.DEFAULT } catch (_: SettingsFormatException) { AppSettings.DEFAULT }

    override fun save(settings: AppSettings) = file.write(settings.encode())
}

data class SettingsState(val settings: AppSettings, val pendingScreenshotDisable: Boolean = false, val message: UiText? = null)

sealed interface SettingsEffect {
    /** The user chose to clear the clipboard right now. */
    data object ClearClipboardNow : SettingsEffect
}

/**
 * F-03: the app constructs this with `loadNow = false` and calls [loadAsync] on its I/O runner, so no disk/Keystore work happens on the UI thread.
 * Until the stored settings arrive the STRICTEST defaults apply ([AppSettings.DEFAULT]: screenshot protection on, immediate background lock).
 * Changes are applied in memory at once and saved through [runner]; a failed save reverts the change and reports SAVE_FAILED.
 */
class SettingsPresenter(
    private val store: SettingsStore,
    private val runner: dev.patronhubdevs.authenticator.feature.common.AsyncRunner = dev.patronhubdevs.authenticator.feature.common.ImmediateRunner,
    loadNow: Boolean = true,
) {
    val state = StateHolder(SettingsState(if (loadNow) store.load() else AppSettings.DEFAULT))

    @Volatile var isLoaded: Boolean = loadNow
        private set

    /** Loads the stored settings off the UI thread. Changes made before it completes are kept only if loading fails. */
    fun loadAsync(onLoaded: () -> Unit = {}) {
        runner.run({ store.load() }) { r ->
            state.update { it.copy(settings = r.getOrElse { AppSettings.DEFAULT }) }
            isLoaded = true
            onLoaded()
        }
    }
    val effects = Effects<SettingsEffect>()

    val current: AppSettings get() = state.value.settings

    private fun change(transform: (AppSettings) -> AppSettings) {
        val old = state.value.settings
        val next = try { transform(old) } catch (_: IllegalArgumentException) { return }
        if (next == old) return
        state.update { it.copy(settings = next, message = null) }
        runner.run({ store.save(next) }) { r ->
            // Revert only if nothing newer replaced this change in the meantime.
            if (r.isFailure && state.value.settings == next) state.update { it.copy(settings = old, message = UiText(TextKey.SAVE_FAILED)) }
        }
    }

    fun setTheme(mode: ThemeMode) = change { it.copy(theme = mode) }
    fun setBackgroundLock(seconds: Int) = change { it.copy(backgroundLockSeconds = seconds) }
    fun setInactivityLock(seconds: Int) = change { it.copy(inactivityLockSeconds = seconds) }
    fun setClipboardClear(seconds: Int) = change { it.copy(clipboardClearSeconds = seconds) }
    fun setSortOrder(order: SortOrder) = change { it.copy(sortOrder = order) }
    fun setGroupByCategory(on: Boolean) = change { it.copy(groupByCategory = on) }
    fun setTapToReveal(on: Boolean) = change { it.copy(tapToReveal = on) }
    fun setShowIcons(on: Boolean) = change { it.copy(showIcons = on) }
    fun setCredentialKind(kind: CredentialKind) = change { it.copy(credentialKind = kind) }

    /** Turning protection ON is immediate; turning it OFF needs an explicit confirmation step. */
    fun requestScreenshotProtection(enabled: Boolean) {
        if (enabled) { change { it.copy(screenshotProtection = true) }; state.update { it.copy(pendingScreenshotDisable = false) } }
        else state.update { it.copy(pendingScreenshotDisable = true) }
    }

    fun confirmDisableScreenshotProtection() {
        if (!state.value.pendingScreenshotDisable) return
        change { it.copy(screenshotProtection = false) }
        state.update { it.copy(pendingScreenshotDisable = false) }
    }

    fun cancelDisableScreenshotProtection() = state.update { it.copy(pendingScreenshotDisable = false) }

    fun clearClipboardNow() = effects.emit(SettingsEffect.ClearClipboardNow)
}
