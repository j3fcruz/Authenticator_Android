package dev.patronhubdevs.authenticator

import androidx.core.net.toUri
import android.content.Context
import android.content.pm.PackageManager
import androidx.biometric.BiometricManager
import dev.patronhubdevs.authenticator.core.auth.AppLockTracker
import dev.patronhubdevs.authenticator.core.auth.EncryptedAuthStateStore
import dev.patronhubdevs.authenticator.core.auth.EncryptedLockoutStore
import dev.patronhubdevs.authenticator.core.auth.EncryptedRevisionWitness
import dev.patronhubdevs.authenticator.core.auth.EncryptedStateFile
import dev.patronhubdevs.authenticator.core.auth.UnlockCoordinator
import dev.patronhubdevs.authenticator.core.database.DatabaseIntegrity
import dev.patronhubdevs.authenticator.core.database.PhdDatabase
import dev.patronhubdevs.authenticator.core.database.RoomVaultStore
import dev.patronhubdevs.authenticator.core.security.AndroidKeystoreDeviceKeys
import dev.patronhubdevs.authenticator.core.security.AndroidVaultClock
import dev.patronhubdevs.authenticator.core.security.KeystoreStateCipher
import dev.patronhubdevs.authenticator.core.security.SensitiveClipboard
import dev.patronhubdevs.authenticator.core.vault.CachingVaultStore
import dev.patronhubdevs.authenticator.core.vault.LockoutPolicy
import dev.patronhubdevs.authenticator.core.vault.VaultManager
import dev.patronhubdevs.authenticator.core.vault.VaultSession
import dev.patronhubdevs.authenticator.feature.accounts.EnrollmentInbox
import dev.patronhubdevs.authenticator.feature.authentication.BiometricHardware
import dev.patronhubdevs.authenticator.feature.common.StateHolder
import dev.patronhubdevs.authenticator.feature.navigation.VaultPhase
import dev.patronhubdevs.authenticator.feature.settings.EncryptedSettingsStore
import dev.patronhubdevs.authenticator.feature.settings.SettingsPresenter
import dev.patronhubdevs.authenticator.ui.common.AndroidAsyncRunner
import java.io.File
import java.util.concurrent.CopyOnWriteArraySet

/**
 * Manual dependency container (no DI framework, no reflection). Everything sensitive lives in `noBackupFilesDir` (never backed up).
 * [lockVault] is the single place that wipes in-memory secrets; the UI observes it and replaces the navigation stack with the lock screen.
 */
class AppContainer(context: Context) {
    private val appContext = context.applicationContext
    val clock = AndroidVaultClock
    val runner = AndroidAsyncRunner()

    private val stateCipher = KeystoreStateCipher()
    private val noBackup = appContext.noBackupFilesDir
    private val lockoutPolicy = LockoutPolicy()
    // F-03: in-memory write-through caches, preloaded on the I/O thread in initialize(); the UI thread never decrypts state files afterwards.
    private val lockoutStore = dev.patronhubdevs.authenticator.core.auth.CachingLockoutStore(EncryptedLockoutStore(EncryptedStateFile(File(noBackup, "lockout.state"), stateCipher, "lockout"), lockoutPolicy, clock))
    private val authStateStore = dev.patronhubdevs.authenticator.core.auth.CachingAuthStateStore(EncryptedAuthStateStore(EncryptedStateFile(File(noBackup, "auth.state"), stateCipher, "auth")))

    /** F-03: loaded off the main thread; until then the strictest defaults apply (screenshot protection on, immediate background lock). */
    val settingsPresenter = SettingsPresenter(EncryptedSettingsStore(EncryptedStateFile(File(noBackup, "settings.state"), stateCipher, "settings")), runner, loadNow = false)
    val database: PhdDatabase by lazy { PhdDatabase.create(appContext) }
    /** Room behind an in-memory cache of the sealed bytes: the UI thread never queries the database. */
    private val vaultStore: CachingVaultStore by lazy { CachingVaultStore(RoomVaultStore(database, clock)) }
    private val revisionWitness = EncryptedRevisionWitness(EncryptedStateFile(File(noBackup, "revision.state"), stateCipher, "revision"))
    val vaultManager: VaultManager by lazy { VaultManager(vaultStore, lockoutStore, lockoutPolicy, clock, revisionWitness = revisionWitness) }
    val deviceKeys = AndroidKeystoreDeviceKeys()
    val unlockCoordinator: UnlockCoordinator by lazy { UnlockCoordinator(vaultManager, deviceKeys, authStateStore, clock) }
    val lockTracker = AppLockTracker(clock, backgroundTimeoutSeconds = settingsPresenter.current.backgroundLockSeconds.toLong())
    /** F-01: system-picker results survive navigation and recreation; opening a picker arms a bounded lock grace. */
    val pickers = dev.patronhubdevs.authenticator.feature.common.PickerCoordinator(lockTracker::expectExternalActivity, lockTracker::externalActivityFinished)
    /** Installed by ExternalPickerHost in the root composition. */
    @Volatile var pickerLauncher: ((dev.patronhubdevs.authenticator.feature.common.PickerKind, String) -> Boolean)? = null
    val clipboard = SensitiveClipboard(appContext)
    val inbox = EnrollmentInbox()

    /** null until [initialize] finished on the background thread. */
    val phase = StateHolder<VaultPhase?>(null)

    @Volatile var session: VaultSession? = null
        private set
    @Volatile var biometricReenrollHint = false
        private set

    private val lockListeners = CopyOnWriteArraySet<() -> Unit>()

    init {
        settingsPresenter.state.subscribe { s ->
            lockTracker.backgroundTimeoutSeconds = s.settings.backgroundLockSeconds.toLong()
            runCatching { session?.autoLockTimeoutSeconds = s.settings.inactivityLockSeconds.toLong() }
        }
    }

    /** Off the main thread: open the database, verify integrity (re-applying guard triggers), warm the cache, decide the start phase. */
    fun initialize() {
        settingsPresenter.loadAsync()          // queued first on the single I/O thread
        runner.run({
            lockoutStore.preload()               // Keystore decrypts happen here, not on the UI thread
            authStateStore.preload()
            DatabaseIntegrity.verify(database.openHelper.writableDatabase)
            vaultStore.warm()
            if (vaultStore.read() == null) VaultPhase.NO_VAULT else VaultPhase.LOCKED
        }) { r -> phase.set(r.getOrElse { VaultPhase.DATABASE_DAMAGED }) } // any failure (integrity, I/O, open) => damaged; never auto-deleted
    }

    /** Launches a system picker through the root host; false if no picker app exists (the caller shows its idle state again). */
    fun launchPicker(kind: dev.patronhubdevs.authenticator.feature.common.PickerKind, arg: String = ""): Boolean = pickerLauncher?.invoke(kind, arg) ?: false

    /** Deletes a document this app created through the picker (orphaned/failed backups). Blocking I/O: call on [runner]. */
    fun deleteDocument(uri: String): Boolean = runCatching { android.provider.DocumentsContract.deleteDocument(appContext.contentResolver, uri.toUri()) }.getOrDefault(false)

    fun vaultExistsCached(): Boolean = vaultStore.isWarm && vaultStore.read() != null

    fun inactivitySeconds(): Long = settingsPresenter.current.inactivityLockSeconds.toLong()

    fun biometricHardware(): BiometricHardware = when (BiometricManager.from(appContext).canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG)) {
        BiometricManager.BIOMETRIC_SUCCESS -> BiometricHardware.AVAILABLE
        BiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED -> BiometricHardware.NONE_ENROLLED
        BiometricManager.BIOMETRIC_ERROR_NO_HARDWARE -> BiometricHardware.NO_HARDWARE
        else -> BiometricHardware.UNAVAILABLE
    }

    /** Reads the INSTALLED package's permission state (expected: not granted, because it is never requested). */
    fun hasInternetPermission(): Boolean = appContext.checkSelfPermission("android.permission.INTERNET") == PackageManager.PERMISSION_GRANTED

    /** About screen inputs, read from the INSTALLED package and the running system (never hard-coded). */
    fun appIdentityInputs(): dev.patronhubdevs.authenticator.feature.about.AppIdentityInputs {
        val pm = appContext.packageManager
        @Suppress("DEPRECATION")
        val info = pm.getPackageInfo(appContext.packageName, 0)
        val code = if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.P) info.longVersionCode else @Suppress("DEPRECATION") info.versionCode.toLong()
        return dev.patronhubdevs.authenticator.feature.about.AppIdentityInputs(
            appName = appContext.applicationInfo.loadLabel(pm).toString(),
            versionName = info.versionName ?: BuildConfig.VERSION_NAME,
            versionCode = code,
            applicationId = appContext.packageName,
            buildType = BuildConfig.BUILD_TYPE,
            androidRelease = android.os.Build.VERSION.RELEASE,
            sdkInt = android.os.Build.VERSION.SDK_INT,
            technologies = listOf(
                dev.patronhubdevs.authenticator.feature.about.TechnologyItem("Kotlin runtime", KotlinVersion.CURRENT.toString(), dev.patronhubdevs.authenticator.feature.about.TechnologySource.RUNTIME),
                dev.patronhubdevs.authenticator.feature.about.TechnologyItem("Bouncy Castle (Argon2id, scrypt)", BuildConfig.BOUNCY_CASTLE_VERSION, dev.patronhubdevs.authenticator.feature.about.TechnologySource.BUILD),
                dev.patronhubdevs.authenticator.feature.about.TechnologyItem("ZXing (offline QR decoding)", BuildConfig.ZXING_VERSION, dev.patronhubdevs.authenticator.feature.about.TechnologySource.BUILD),
            ),
        )
    }

    /** The SQLite engine actually running under Room (call off the main thread). */
    fun sqliteVersion(): String? = runCatching {
        database.openHelper.readableDatabase.query("SELECT sqlite_version()").use { c -> if (c.moveToFirst()) c.getString(0) else null }
    }.getOrNull()

    fun isUnlocked(): Boolean = session?.let { !it.isLocked } ?: false

    fun onUnlocked(unlocked: VaultSession, biometricNeedsReenrollment: Boolean = false) {
        unlocked.autoLockTimeoutSeconds = inactivitySeconds()
        session = unlocked
        biometricReenrollHint = biometricNeedsReenrollment
        phase.set(VaultPhase.UNLOCKED)
    }

    /** User interaction resets the inactivity timer (`isLocked` checks do not). */
    fun touch() { runCatching { session?.touch() } }

    /** Called every second by the UI: locks as soon as the inactivity timeout passed, even if nothing else happened. */
    fun enforceInactivityLock() { val s = session ?: return; if (s.isLocked) lockVault() }

    fun onVaultWiped() {
        deviceKeys.delete()
        session = null
        phase.set(VaultPhase.NO_VAULT)
    }

    fun addLockListener(listener: () -> Unit) { lockListeners += listener }
    fun removeLockListener(listener: () -> Unit) { lockListeners -= listener }

    /** Wipes the key and every decrypted secret, clears our clipboard entry and pending scans, and tells the UI to show the lock screen. Idempotent. */
    /**
     * Locks the vault. Idempotent (bug fix rc5): lock listeners — which reset navigation to the Lock screen — run only on a real
     * unlocked → locked transition. Before, every call (background at onStop, again at onStart, screen-off while already locked) rebuilt the
     * Lock screen, so a second fingerprint prompt replaced the first one's callback and a successful fingerprint was rejected.
     */
    fun lockVault() {
        val wasUnlocked = session != null || phase.value == VaultPhase.UNLOCKED
        session?.lock()
        session = null
        inbox.clear()
        clipboard.clearIfOurs()
        if (phase.value == VaultPhase.UNLOCKED) phase.set(VaultPhase.LOCKED)
        if (wasUnlocked) lockListeners.forEach { it() }
    }
}
