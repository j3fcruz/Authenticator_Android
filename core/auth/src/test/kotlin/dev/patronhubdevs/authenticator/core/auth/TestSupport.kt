package dev.patronhubdevs.authenticator.core.auth

import dev.patronhubdevs.authenticator.core.crypto.AesGcm
import dev.patronhubdevs.authenticator.core.crypto.Argon2idLimits
import dev.patronhubdevs.authenticator.core.crypto.Argon2idParams
import dev.patronhubdevs.authenticator.core.crypto.AuthenticationFailedException
import dev.patronhubdevs.authenticator.core.otp.OtpAlgorithm
import dev.patronhubdevs.authenticator.core.otp.OtpParameters
import dev.patronhubdevs.authenticator.core.otp.OtpSecret
import dev.patronhubdevs.authenticator.core.otp.OtpType
import dev.patronhubdevs.authenticator.core.vault.InMemoryLockoutStore
import dev.patronhubdevs.authenticator.core.vault.InMemoryVaultStore
import dev.patronhubdevs.authenticator.core.vault.LockoutPolicy
import dev.patronhubdevs.authenticator.core.vault.LockoutStore
import dev.patronhubdevs.authenticator.core.vault.VaultClock
import dev.patronhubdevs.authenticator.core.vault.VaultEntry
import dev.patronhubdevs.authenticator.core.vault.VaultManager
import dev.patronhubdevs.authenticator.core.vault.VaultStore
import org.junit.jupiter.api.Assertions.assertThrows
import java.io.File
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

/**
 * LOGIC-LEVEL stand-in for the Android Keystore key: a plain in-memory AES-GCM key behind the same [DeviceKeyProvider] interface.
 * It proves the protocol (wrapping, rejection, invalidation, recovery); it proves nothing about hardware protection or per-use user
 * authentication — those need the instrumented tests on a real device (BLOCKED in this environment).
 */
internal class SoftwareDeviceKeys : DeviceKeyProvider {
    private var key: ByteArray? = null
    private var invalidated = false
    var deleteCalls = 0

    fun invalidate() { invalidated = true }
    private fun usable(): ByteArray = key?.takeIf { !invalidated } ?: throw DeviceKeyInvalidatedException()

    override fun exists() = key != null
    override fun generate() { key = AesGcm.generateKey(); invalidated = false }
    override fun delete() { key = null; invalidated = false; deleteCalls++ }
    override fun newEncryptCipher(): Cipher = Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.ENCRYPT_MODE, SecretKeySpec(usable(), "AES")) }
    override fun newDecryptCipher(iv: ByteArray): Cipher =
        Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.DECRYPT_MODE, SecretKeySpec(usable(), "AES"), GCMParameterSpec(128, iv)) }
    override fun protection() = KeyProtection.SOFTWARE
}

/** LOGIC-LEVEL stand-in for the Keystore-backed [StateCipher]. */
internal class SoftwareStateCipher(private val key: ByteArray = AesGcm.generateKey()) : StateCipher {
    override fun encrypt(plaintext: ByteArray, aad: ByteArray): ByteArray = AesGcm.encrypt(key, plaintext, aad).let { it.nonce + it.ciphertextAndTag }
    override fun decrypt(blob: ByteArray, aad: ByteArray): ByteArray {
        if (blob.size < 12 + 16) throw AuthenticationFailedException()
        return AesGcm.decrypt(key, blob.copyOf(12), blob.copyOfRange(12, blob.size), aad)
    }
}

internal fun secretBytes(seed: Int): ByteArray = ByteArray(20) { when (it) { 0 -> (seed shr 8).toByte(); 1 -> seed.toByte(); else -> (seed * 31 + it * 7 + 1).toByte() } }

internal fun entry(seed: Int): VaultEntry = VaultEntry(
    UUID.randomUUID(), "Issuer$seed", "user$seed@example.com",
    OtpParameters(OtpType.TOTP, OtpSecret.fromBytes(secretBytes(seed)), OtpAlgorithm.SHA1, 6, 30, 0), createdAtEpochSeconds = 1_700_000_000L + seed,
)

internal fun newManager(
    store: VaultStore = InMemoryVaultStore(),
    clock: FakeClock = FakeClock(),
    lockoutStore: LockoutStore = InMemoryLockoutStore(),
    policy: LockoutPolicy = LockoutPolicy(),
) = VaultManager(store, lockoutStore, policy, clock, kdfParams = TEST_PARAMS, limits = TEST_LIMITS)

internal fun <T : Throwable> assertRejects(type: Class<T>, message: String, block: () -> Any?) { assertThrows(type, { block() }, message) }

internal fun mainSources(): List<File> {
    val dir = File("src/main")
    check(dir.isDirectory) { "expected to run from the module directory, cwd=${File(".").absoluteFile}" }
    return dir.walkTopDown().filter { it.isFile && it.extension == "kt" }.toList().also { check(it.isNotEmpty()) }
}

/** Plants arbitrary bytes into a store using only its public contract (store is empty or the bytes carry a valid header revision). */
internal fun InMemoryVaultStore.pokeForTestsViaWrite(bytes: ByteArray) {
    wipe()
    // bypass the revision contract for garbage by using reflection-free trick: garbage has no header, so go through a subclass-free path
    val field = InMemoryVaultStore::class.java.getDeclaredField("content")
    field.isAccessible = true
    field.set(this, bytes.copyOf())
}
