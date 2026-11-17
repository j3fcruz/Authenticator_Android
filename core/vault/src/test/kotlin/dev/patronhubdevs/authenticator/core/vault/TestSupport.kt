package dev.patronhubdevs.authenticator.core.vault

import dev.patronhubdevs.authenticator.core.crypto.Argon2idLimits
import dev.patronhubdevs.authenticator.core.crypto.Argon2idParams
import dev.patronhubdevs.authenticator.core.crypto.RandomSource
import dev.patronhubdevs.authenticator.core.crypto.SecureRandomSource
import dev.patronhubdevs.authenticator.core.otp.Base32
import dev.patronhubdevs.authenticator.core.otp.OtpAlgorithm
import dev.patronhubdevs.authenticator.core.otp.OtpParameters
import dev.patronhubdevs.authenticator.core.otp.OtpSecret
import dev.patronhubdevs.authenticator.core.otp.OtpType
import org.junit.jupiter.api.Assertions.assertThrows
import java.io.File
import java.util.UUID

internal val TEST_LIMITS = Argon2idLimits(8, 4096, 1, 10, 1, 8)
internal val TEST_PARAMS = Argon2idParams(64, 1, 1)
internal const val PIN = "246810"
internal val NO_LOCKOUT = LockoutPolicy(freeAttempts = 1_000_000)

internal class FakeClock(var epoch: Long = 1_700_000_000L, var mono: Long = 0L) : VaultClock {
    override val epochSeconds: Long get() = epoch
    override val monotonicSeconds: Long get() = mono
}

/** Unique per seed (the first two bytes carry the seed itself), so large generated vaults contain no accidental duplicates. */
internal fun secretBytes(seed: Int): ByteArray = ByteArray(20) {
    when (it) { 0 -> (seed shr 8).toByte(); 1 -> seed.toByte(); else -> (seed * 31 + it * 7 + 1).toByte() }
}

internal fun entry(
    seed: Int,
    issuer: String? = "Issuer$seed",
    account: String = "user$seed@example.com",
    type: OtpType = OtpType.TOTP,
    counter: Long = 0,
    algorithm: OtpAlgorithm = OtpAlgorithm.SHA1,
    digits: Int = 6,
    period: Int = 30,
    favorite: Boolean = false,
    category: String? = null,
    id: UUID = UUID.randomUUID(),
): VaultEntry = VaultEntry(
    id, issuer, account,
    OtpParameters(type, OtpSecret.fromBytes(secretBytes(seed)), algorithm, digits, period, counter),
    favorite, category, createdAtEpochSeconds = 1_700_000_000L + seed,
)

internal fun manager(
    store: VaultStore = InMemoryVaultStore(),
    clock: FakeClock = FakeClock(),
    lockoutStore: LockoutStore = InMemoryLockoutStore(),
    policy: LockoutPolicy = NO_LOCKOUT,
    random: RandomSource = SecureRandomSource,
) = VaultManager(store, lockoutStore, policy, clock, random, TEST_PARAMS, TEST_LIMITS)

internal fun <T : Throwable> assertRejects(type: Class<T>, message: String, block: () -> Any?) {
    assertThrows(type, { block() }, message)
}

internal fun ByteArray.indexOfSubArray(needle: ByteArray): Int {
    if (needle.isEmpty() || needle.size > size) return -1
    outer@ for (i in 0..size - needle.size) {
        for (j in needle.indices) if (this[i + j] != needle[j]) continue@outer
        return i
    }
    return -1
}

internal fun ByteArray.flipBit(index: Int, bit: Int): ByteArray = copyOf().also { it[index] = (it[index].toInt() xor (1 shl bit)).toByte() }

internal fun secretNeedles(vararg seeds: Int): List<ByteArray> = seeds.flatMap {
    listOf(secretBytes(it), Base32.encode(secretBytes(it)).toByteArray(), secretBytes(it).copyOf(8))
}

/** Store whose writes can be made to fail, to prove restore/save atomicity. */
internal class FlakyStore(private val inner: VaultStore = InMemoryVaultStore()) : VaultStore {
    var failWrites = false
    override fun wipe() = inner.wipe()
    override fun read(): ByteArray? = inner.read()
    override fun write(bytes: ByteArray, newRevision: Long, expectedPreviousRevision: Long?) {
        if (failWrites) throw java.io.IOException("simulated disk failure")
        inner.write(bytes, newRevision, expectedPreviousRevision)
    }
}

internal fun mainSources(): List<File> {
    val dir = File("src/main")
    check(dir.isDirectory) { "expected to run from the module directory, cwd=${File(".").absoluteFile}" }
    return dir.walkTopDown().filter { it.isFile && it.extension == "kt" }.toList().also { check(it.isNotEmpty()) }
}
