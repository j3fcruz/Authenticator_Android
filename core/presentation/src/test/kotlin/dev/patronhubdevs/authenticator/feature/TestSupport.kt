package dev.patronhubdevs.authenticator.feature

import dev.patronhubdevs.authenticator.core.auth.AuthenticatedCipherWrapper
import dev.patronhubdevs.authenticator.core.auth.DeviceKeyInvalidatedException
import dev.patronhubdevs.authenticator.core.auth.DeviceKeyProvider
import dev.patronhubdevs.authenticator.core.auth.InMemoryAuthStateStore
import dev.patronhubdevs.authenticator.core.auth.KeyProtection
import dev.patronhubdevs.authenticator.core.auth.UnlockCoordinator
import dev.patronhubdevs.authenticator.core.crypto.AesGcm
import dev.patronhubdevs.authenticator.core.crypto.Argon2idLimits
import dev.patronhubdevs.authenticator.core.crypto.Argon2idParams
import dev.patronhubdevs.authenticator.core.otp.OtpAlgorithm
import dev.patronhubdevs.authenticator.core.otp.OtpParameters
import dev.patronhubdevs.authenticator.core.otp.OtpSecret
import dev.patronhubdevs.authenticator.core.otp.OtpType
import dev.patronhubdevs.authenticator.core.vault.InMemoryLockoutStore
import dev.patronhubdevs.authenticator.core.vault.InMemoryVaultStore
import dev.patronhubdevs.authenticator.core.vault.LockoutPolicy
import dev.patronhubdevs.authenticator.core.vault.VaultClock
import dev.patronhubdevs.authenticator.core.vault.VaultEntry
import dev.patronhubdevs.authenticator.core.vault.VaultManager
import dev.patronhubdevs.authenticator.core.vault.VaultSession
import dev.patronhubdevs.authenticator.core.vault.VaultStore
import dev.patronhubdevs.authenticator.feature.accounts.EnrollmentInbox
import dev.patronhubdevs.authenticator.feature.authentication.BiometricHardware
import dev.patronhubdevs.authenticator.feature.common.AsyncRunner
import dev.patronhubdevs.authenticator.feature.common.Effects
import dev.patronhubdevs.authenticator.feature.settings.InMemorySettingsStore
import dev.patronhubdevs.authenticator.feature.settings.SettingsPresenter
import org.junit.jupiter.api.Assertions.assertThrows
import java.util.UUID
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

internal val TEST_LIMITS = Argon2idLimits(8, 4096, 1, 10, 1, 8)
internal val TEST_PARAMS = Argon2idParams(64, 1, 1)
internal const val PIN = "246810"

internal class FakeClock(var epoch: Long = 1_700_000_000L, var mono: Long = 0L) : VaultClock {
    override val epochSeconds: Long get() = epoch
    override val monotonicSeconds: Long get() = mono
}

/** LOGIC-LEVEL stand-in for the Keystore key (see core:auth tests): proves the protocol, not hardware gating. */
internal class SoftwareDeviceKeys : DeviceKeyProvider {
    private var key: ByteArray? = null
    private var invalidated = false
    fun invalidate() { invalidated = true }
    private fun usable(): ByteArray = key?.takeIf { !invalidated } ?: throw DeviceKeyInvalidatedException()
    override fun exists() = key != null
    override fun generate() { key = AesGcm.generateKey(); invalidated = false }
    override fun delete() { key = null; invalidated = false }
    override fun newEncryptCipher(): Cipher = Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.ENCRYPT_MODE, SecretKeySpec(usable(), "AES")) }
    override fun newDecryptCipher(iv: ByteArray): Cipher =
        Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.DECRYPT_MODE, SecretKeySpec(usable(), "AES"), GCMParameterSpec(128, iv)) }
    override fun protection() = KeyProtection.SOFTWARE
}

/** Queues work so tests can assert the UI is NOT blocked (busy state) before the slow part finishes. */
internal class DeferredRunner : AsyncRunner {
    private val queue = ArrayDeque<() -> Unit>()
    val pending: Int get() = queue.size
    override fun <T> run(work: () -> T, onDone: (Result<T>) -> Unit) { queue.addLast { onDone(try { Result.success(work()) } catch (e: Exception) { Result.failure(e) }) } }
    fun flush() { while (queue.isNotEmpty()) queue.removeFirst()() }
}

internal class FlakyStore(private val inner: VaultStore = InMemoryVaultStore()) : VaultStore {
    var failWrites = false
    override fun read(): ByteArray? = inner.read()
    override fun wipe() = inner.wipe()
    override fun write(bytes: ByteArray, newRevision: Long, expectedPreviousRevision: Long?) {
        if (failWrites) throw java.io.IOException("simulated disk failure")
        inner.write(bytes, newRevision, expectedPreviousRevision)
    }
}

internal class Capture<E>(effects: Effects<E>) {
    val items = ArrayList<E>()
    init { effects.collect { items += it } }
    inline fun <reified T : E> all(): List<T> = items.filterIsInstance<T>()
    inline fun <reified T : E> last(): T? = items.filterIsInstance<T>().lastOrNull()
}

/** A complete real stack (vault, coordinator, settings) with fast KDF parameters. */
internal class Rig(
    val clock: FakeClock = FakeClock(),
    val store: VaultStore = InMemoryVaultStore(),
    val runner: AsyncRunner = dev.patronhubdevs.authenticator.feature.common.ImmediateRunner,
    lockoutPolicy: LockoutPolicy = LockoutPolicy(),
) {
    val manager = VaultManager(store, InMemoryLockoutStore(), lockoutPolicy, clock, kdfParams = TEST_PARAMS, limits = TEST_LIMITS)
    val keys = SoftwareDeviceKeys()
    val authStore = InMemoryAuthStateStore()
    val coordinator = UnlockCoordinator(manager, keys, authStore, clock)
    val settingsStore = InMemorySettingsStore()
    val settings = SettingsPresenter(settingsStore)
    val inbox = EnrollmentInbox()
    var hardware = BiometricHardware.AVAILABLE
    var session: VaultSession? = null

    fun provider(): VaultSession? = session

    fun createVault(pin: String = PIN, vararg entries: VaultEntry): VaultSession {
        val s = manager.create(pin.toCharArray())
        entries.forEach { s.add(it) }
        manager.save(s)
        coordinator.markPinVerified()
        session = s
        return s
    }
}

internal val RFC_SHA1 = "12345678901234567890".toByteArray()

internal fun entry(
    issuer: String? = "GitHub", account: String = "octocat@example.com", secret: ByteArray = RFC_SHA1, type: OtpType = OtpType.TOTP, digits: Int = 6, period: Int = 30,
    counter: Long = 0, algorithm: OtpAlgorithm = OtpAlgorithm.SHA1, favorite: Boolean = false, category: String? = null, created: Long = 1_700_000_000L, iconKey: String? = null,
    id: UUID = UUID.randomUUID(),
) = VaultEntry(id, issuer, account, OtpParameters(type, OtpSecret.fromBytes(secret), algorithm, digits, period, counter), favorite, category, created, iconKey)

/** Distinct secret per seed (first two bytes carry the seed). */
internal fun seeded(seed: Int): ByteArray = ByteArray(20) { when (it) { 0 -> (seed shr 8).toByte(); 1 -> seed.toByte(); else -> (seed * 31 + it * 7 + 1).toByte() } }

internal fun <T : Throwable> assertRejects(type: Class<T>, message: String, block: () -> Any?) { assertThrows(type, { block() }, message) }
