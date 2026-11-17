package dev.patronhubdevs.authenticator.core.vault

import dev.patronhubdevs.authenticator.core.crypto.AesGcm
import dev.patronhubdevs.authenticator.core.crypto.AuthenticationFailedException
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class PinLockoutTest {

    @Test
    fun delaysGrowExponentiallyAndAreCapped() {
        val p = LockoutPolicy()
        assertEquals(listOf(0L, 0L, 0L, 0L), (1..4).map { p.delayAfter(it) })
        assertEquals(listOf(30L, 60L, 120L, 240L, 480L, 960L, 1920L, 3600L, 3600L), (5..13).map { p.delayAfter(it) })
        assertEquals(3600L, p.delayAfter(Int.MAX_VALUE))
        assertEquals(3600L, p.delayAfter(1_000))
    }

    @Test
    fun policyIsConfigurableAndValidated() {
        val p = LockoutPolicy(freeAttempts = 3, baseDelaySeconds = 10, maxDelaySeconds = 50)
        assertEquals(listOf(0L, 0L, 10L, 20L, 40L, 50L, 50L), (1..7).map { p.delayAfter(it) })
        assertRejects(IllegalArgumentException::class.java, "zero free attempts") { LockoutPolicy(freeAttempts = 0) }
        assertRejects(IllegalArgumentException::class.java, "max < base") { LockoutPolicy(baseDelaySeconds = 100, maxDelaySeconds = 10) }
    }

    private fun lockedSetup(): Triple<VaultManager, FakeClock, InMemoryLockoutStore> {
        val clock = FakeClock()
        val store = InMemoryLockoutStore()
        val m = manager(clock = clock, lockoutStore = store, policy = LockoutPolicy())
        m.create(PIN.toCharArray()).lock()
        return Triple(m, clock, store)
    }

    @Test
    fun fiveWrongPinsLockEvenTheCorrectPinUntilTheDelayPasses() {
        val (m, clock, _) = lockedSetup()
        repeat(5) { assertRejects(AuthenticationFailedException::class.java, "wrong #$it") { m.unlockWithPassword("000000".toCharArray()) } }
        val e = runCatching { m.unlockWithPassword(PIN.toCharArray()) }.exceptionOrNull()
        assertTrue(e is LockedOutException && e.remainingSeconds == 30L, "correct PIN must be refused while locked out: $e")
        assertEquals(30L, m.lockoutRemainingSeconds())
        clock.epoch += 29
        assertEquals(1L, m.lockoutRemainingSeconds())
        assertRejects(LockedOutException::class.java, "1 second early") { m.unlockWithPassword(PIN.toCharArray()) }
        clock.epoch += 1
        assertEquals(0, m.unlockWithPassword(PIN.toCharArray()).entries().size)
    }

    @Test
    fun lockedOutAttemptsDoNotRunTheKdfAndDoNotCountAsFailures() {
        val (m, clock, store) = lockedSetup()
        repeat(5) { runCatching { m.unlockWithPassword("000000".toCharArray()) } }
        val before = store.load()
        val started = System.nanoTime()
        repeat(50) { assertRejects(LockedOutException::class.java, "attempt $it") { m.unlockWithPassword("whatever".toCharArray()) } }
        assertEquals(before, store.load(), "refused attempts must not escalate the lockout")
        assertTrue((System.nanoTime() - started) / 1_000_000 < 1500, "refusals must be cheap (no KDF)")
        clock.epoch += 30
        assertEquals(before.failedAttempts, store.load().failedAttempts)
    }

    @Test
    fun furtherFailuresDoubleTheDelayAndSuccessResets() {
        val (m, clock, store) = lockedSetup()
        repeat(5) { runCatching { m.unlockWithPassword("000000".toCharArray()) } }
        clock.epoch += 30
        assertRejects(AuthenticationFailedException::class.java, "6th failure") { m.unlockWithPassword("000000".toCharArray()) }
        assertEquals(60L, m.lockoutRemainingSeconds())
        clock.epoch += 60
        assertRejects(AuthenticationFailedException::class.java, "7th failure") { m.unlockWithPassword("000000".toCharArray()) }
        assertEquals(120L, m.lockoutRemainingSeconds())
        clock.epoch += 120
        m.unlockWithPassword(PIN.toCharArray()).lock()
        assertEquals(LockoutState.CLEAR, store.load())
        repeat(4) { assertRejects(AuthenticationFailedException::class.java, "fresh count $it") { m.unlockWithPassword("000000".toCharArray()) } }
        assertEquals(0L, m.lockoutRemainingSeconds(), "counter restarted after success")
    }

    @Test
    fun lockoutSurvivesRestartBecauseItLivesInTheLockoutStore() {
        val (m, clock, store) = lockedSetup()
        repeat(5) { runCatching { m.unlockWithPassword("000000".toCharArray()) } }
        val restored = InMemoryLockoutStore(LockoutState.decode(store.load().encode()))
        val rebooted = VaultManager(InMemoryVaultStore(), restored, LockoutPolicy(), clock, kdfParams = TEST_PARAMS, limits = TEST_LIMITS)
        assertEquals(30L, rebooted.lockoutRemainingSeconds())
    }

    @Test
    fun lockoutStateEncodingRoundTripsAndRejectsGarbage() {
        val state = LockoutState(7, 1_700_000_123L)
        assertEquals(state, LockoutState.decode(state.encode()))
        for (bad in listOf(ByteArray(0), ByteArray(11), ByteArray(13), ByteArray(12).also { it[0] = 0xFF.toByte() }, ByteArray(12).also { it[4] = 0x80.toByte() })) {
            assertRejects(VaultFormatException::class.java, "bad state ${bad.size}") { LockoutState.decode(bad) }
        }
    }

    @Test
    fun unusableOrEmptyPinCountsAsAFailure() {
        val (m, _, store) = lockedSetup()
        assertRejects(AuthenticationFailedException::class.java, "empty pin") { m.unlockWithPassword(CharArray(0)) }
        assertEquals(1, store.load().failedAttempts)
    }

    @Test
    fun keyUnlockIsNotSubjectToPinLockout() {
        val clock = FakeClock()
        val kek = AesGcm.generateKey()
        val m = manager(clock = clock, policy = LockoutPolicy())
        m.create(PIN.toCharArray(), AesGcmKeyWrapper(kek)).lock()
        repeat(5) { runCatching { m.unlockWithPassword("000000".toCharArray()) } }
        assertRejects(LockedOutException::class.java, "pin locked") { m.unlockWithPassword(PIN.toCharArray()) }
        assertEquals(0, m.unlockWithKey(AesGcmKeyWrapper(kek)).entries().size)
    }
}
