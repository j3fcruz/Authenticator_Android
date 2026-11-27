package dev.patronhubdevs.authenticator.core.auth

import dev.patronhubdevs.authenticator.core.vault.LockoutPolicy
import dev.patronhubdevs.authenticator.core.vault.LockoutState
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.io.File
import java.nio.file.Files
import kotlin.random.Random

class StateAndPolicyTest {

    private inline fun withDir(block: (File) -> Unit) {
        val dir = Files.createTempDirectory("phd-auth").toFile()
        try { block(dir) } finally { dir.deleteRecursively() }
    }

    // ---------------------------------------------------------------- AuthState codec

    @Test
    fun authStateRoundTripAndStrictDecoding() {
        val state = AuthState(true, 1_700_000_123L, 3, BiometricBlock.TOO_MANY_FAILURES)
        assertEquals(state, AuthState.decode(state.encode()))
        assertEquals(AuthState.DEFAULT, AuthState.decode(AuthState.DEFAULT.encode()))
        val bytes = state.encode()
        for (length in 0 until bytes.size) assertRejects(AuthStateFormatException::class.java, "truncated $length") { AuthState.decode(bytes.copyOf(length)) }
        assertRejects(AuthStateFormatException::class.java, "trailing") { AuthState.decode(bytes + byteArrayOf(0)) }
        val bad = listOf(
            bytes.copyOf().also { it[0] = 'X'.code.toByte() }, bytes.copyOf().also { it[5] = 9 }, bytes.copyOf().also { it[6] = 2 },
            bytes.copyOf().also { it[bytes.size - 1] = 9 }, bytes.copyOf().also { it[7] = 0x80.toByte() },
        )
        for ((i, b) in bad.withIndex()) assertRejects(AuthStateFormatException::class.java, "bad #$i") { AuthState.decode(b) }
    }

    @Test
    fun randomMutationsOfAuthStateNeverThrowAnythingElse() {
        val random = Random(5)
        val bytes = AuthState(true, 99, 7, BiometricBlock.KEY_INVALIDATED).encode()
        repeat(2000) {
            val m = bytes.copyOf().also { c -> repeat(random.nextInt(1, 4)) { c[random.nextInt(c.size)] = random.nextInt().toByte() } }
            runCatching { AuthState.decode(m) }.exceptionOrNull()?.let { assertTrue(it is AuthStateFormatException, "unexpected $it") }
        }
    }

    // ---------------------------------------------------------------- EncryptedStateFile

    @Test
    fun encryptedFileRoundTripsAndNeverStoresPlaintext() = withDir { dir ->
        val file = EncryptedStateFile(File(dir, "s.bin"), SoftwareStateCipher(), "s")
        assertNull(file.read())
        val secret = "marker-plaintext-0123456789".toByteArray()
        file.write(secret)
        assertArrayEquals(secret, file.read())
        assertEquals(-1, String(File(dir, "s.bin").readBytes(), Charsets.ISO_8859_1).indexOf("marker-plaintext"))
        assertEquals(listOf("s.bin"), dir.list()!!.toList())
        file.write("second".toByteArray())
        assertArrayEquals("second".toByteArray(), file.read())
        file.delete()
        assertNull(file.read())
    }

    @Test
    fun anyModificationTruncationOrKeyChangeMakesTheFileUnreadable() = withDir { dir ->
        val cipher = SoftwareStateCipher()
        val raw = File(dir, "s.bin")
        EncryptedStateFile(raw, cipher, "s").write("state".toByteArray())
        val original = raw.readBytes()
        for (i in original.indices) for (bit in intArrayOf(0, 7)) {
            raw.writeBytes(original.copyOf().also { it[i] = (it[i].toInt() xor (1 shl bit)).toByte() })
            assertRejects(StateUnreadableException::class.java, "byte $i bit $bit") { EncryptedStateFile(raw, cipher, "s").read() }
        }
        for (len in 0 until original.size) { raw.writeBytes(original.copyOf(len)); assertRejects(StateUnreadableException::class.java, "truncated $len") { EncryptedStateFile(raw, cipher, "s").read() } }
        raw.writeBytes(original)
        assertRejects(StateUnreadableException::class.java, "other key") { EncryptedStateFile(raw, SoftwareStateCipher(), "s").read() }
    }

    @Test
    fun stateFilesAreBoundToTheirNameSoTheyCannotBeSwapped() = withDir { dir ->
        val cipher = SoftwareStateCipher()
        EncryptedStateFile(File(dir, "lockout.bin"), cipher, "lockout").write("A".toByteArray())
        File(dir, "lockout.bin").copyTo(File(dir, "auth.bin"))
        assertRejects(StateUnreadableException::class.java, "lockout file presented as auth file") { EncryptedStateFile(File(dir, "auth.bin"), cipher, "auth").read() }
    }

    @Test
    fun failedWriteLeavesPreviousStateAndNoTempFile() = withDir { dir ->
        val failing = object : StateCipher {
            var fail = false
            val inner = SoftwareStateCipher()
            override fun encrypt(plaintext: ByteArray, aad: ByteArray): ByteArray = if (fail) throw java.io.IOException("boom") else inner.encrypt(plaintext, aad)
            override fun decrypt(blob: ByteArray, aad: ByteArray): ByteArray = inner.decrypt(blob, aad)
        }
        val file = EncryptedStateFile(File(dir, "s.bin"), failing, "s")
        file.write("v1".toByteArray())
        failing.fail = true
        assertRejects(java.io.IOException::class.java, "failing write") { file.write("v2".toByteArray()) }
        failing.fail = false
        assertArrayEquals("v1".toByteArray(), file.read())
        assertEquals(listOf("s.bin"), dir.list()!!.toList())
    }

    // ---------------------------------------------------------------- stores fail closed

    @Test
    fun lockoutStorePersistsAndFailsClosedOnTamper() = withDir { dir ->
        val clock = FakeClock()
        val cipher = SoftwareStateCipher()
        val policy = LockoutPolicy()
        val raw = File(dir, "lockout.bin")
        val store = EncryptedLockoutStore(EncryptedStateFile(raw, cipher, "lockout"), policy, clock)
        assertEquals(LockoutState.CLEAR, store.load())
        store.save(LockoutState(3, 0))
        assertEquals(LockoutState(3, 0), EncryptedLockoutStore(EncryptedStateFile(raw, cipher, "lockout"), policy, clock).load())

        raw.writeBytes(raw.readBytes().also { it[it.size - 1] = (it[it.size - 1].toInt() xor 1).toByte() }) // tamper
        val closed = EncryptedLockoutStore(EncryptedStateFile(raw, cipher, "lockout"), policy, clock).load()
        assertTrue(closed.failedAttempts > policy.freeAttempts)
        assertEquals(clock.epoch + policy.maxDelaySeconds, closed.lockedUntilEpochSeconds, "tampering = maximum lockout, never a reset")
        // and the closed state was persisted, so deleting/replacing nothing else changes the outcome
        assertEquals(closed, EncryptedLockoutStore(EncryptedStateFile(raw, cipher, "lockout"), policy, clock).load())
    }

    @Test
    fun lockoutStoreFailsClosedWhenTheDeviceKeyIsGone() = withDir { dir ->
        val clock = FakeClock()
        val raw = File(dir, "lockout.bin")
        EncryptedLockoutStore(EncryptedStateFile(raw, SoftwareStateCipher(), "lockout"), LockoutPolicy(), clock).save(LockoutState.CLEAR)
        val closed = EncryptedLockoutStore(EncryptedStateFile(raw, SoftwareStateCipher() /* new key */, "lockout"), LockoutPolicy(), clock).load()
        assertTrue(closed.lockedUntilEpochSeconds > clock.epoch)
    }

    @Test
    fun authStateStoreDisablesBiometricsWhenUnreadable() = withDir { dir ->
        val cipher = SoftwareStateCipher()
        val raw = File(dir, "auth.bin")
        val store = EncryptedAuthStateStore(EncryptedStateFile(raw, cipher, "auth"))
        assertEquals(AuthState.DEFAULT, store.load())
        val state = AuthState(true, 5, 1, null)
        store.save(state)
        assertEquals(state, EncryptedAuthStateStore(EncryptedStateFile(raw, cipher, "auth")).load())
        raw.writeBytes(ByteArray(40) { 7 })
        val loaded = EncryptedAuthStateStore(EncryptedStateFile(raw, cipher, "auth")).load()
        assertFalse(loaded.biometricEnabled)
        assertEquals(BiometricBlock.STATE_UNREADABLE, loaded.block)
    }

    // ---------------------------------------------------------------- biometric error mapping

    @Test
    fun androidxErrorCodesMapToOutcomes() {
        val expected = mapOf(
            1 to BiometricOutcome.NOT_AVAILABLE, 2 to BiometricOutcome.ERROR, 3 to BiometricOutcome.ERROR, 4 to BiometricOutcome.ERROR,
            5 to BiometricOutcome.CANCELLED, 7 to BiometricOutcome.TEMPORARY_LOCKOUT, 8 to BiometricOutcome.ERROR,
            9 to BiometricOutcome.PERMANENT_LOCKOUT, 10 to BiometricOutcome.CANCELLED, 11 to BiometricOutcome.NOT_AVAILABLE,
            12 to BiometricOutcome.NOT_AVAILABLE, 13 to BiometricOutcome.CANCELLED, 14 to BiometricOutcome.NOT_AVAILABLE,
            15 to BiometricOutcome.NOT_AVAILABLE, 0 to BiometricOutcome.ERROR, 6 to BiometricOutcome.ERROR, 99 to BiometricOutcome.ERROR, -1 to BiometricOutcome.ERROR,
        )
        for ((code, outcome) in expected) assertEquals(outcome, BiometricErrorMapper.map(code), "code $code")
        assertFalse(BiometricErrorMapper.map(123456) == BiometricOutcome.AUTHENTICATED, "an error code can never map to success")
    }

    // ---------------------------------------------------------------- app lock tracker

    @Test
    fun immediateLockOnBackground() {
        val clock = FakeClock(); val t = AppLockTracker(clock, 0)
        assertFalse(t.onForegrounded(), "never backgrounded")
        t.onBackgrounded(); assertTrue(t.onForegrounded())
        assertFalse(t.onForegrounded(), "already handled")
    }

    @Test
    fun lockAfterConfiguredBackgroundTimeAndSchedulingHelper() {
        val clock = FakeClock(); val t = AppLockTracker(clock, 30)
        assertNull(t.secondsUntilLockDue())
        t.onBackgrounded(); clock.mono = 10
        assertEquals(20L, t.secondsUntilLockDue())
        t.onBackgrounded() // repeated events must not restart the timer
        assertEquals(20L, t.secondsUntilLockDue())
        clock.mono = 29; assertFalse(t.onForegrounded())
        t.onBackgrounded(); clock.mono = 29 + 30; assertEquals(0L, t.secondsUntilLockDue()); assertTrue(t.onForegrounded())
    }

    @Test
    fun screenOffAlwaysLocksAndTimeoutIsValidated() {
        val clock = FakeClock(); val t = AppLockTracker(clock, 600)
        assertTrue(t.onScreenOff())
        t.onBackgrounded(); t.onScreenOff()
        assertNull(t.secondsUntilLockDue())
        assertRejects(IllegalArgumentException::class.java, "negative") { t.backgroundTimeoutSeconds = -1 }
        assertRejects(IllegalArgumentException::class.java, "negative ctor") { AppLockTracker(clock, -5) }
    }

    @Test
    fun policyValidation() {
        assertRejects(IllegalArgumentException::class.java, "age") { AuthPolicy(maxBiometricAgeSeconds = 0) }
        assertRejects(IllegalArgumentException::class.java, "failures") { AuthPolicy(maxBiometricFailures = 0) }
    }
}

class RevisionWitnessTest {
    @org.junit.jupiter.api.Test
    fun encryptedWitnessPersistsOnlyIncreasesAndRollbackMapsToCorrupted() {
        val dir = java.nio.file.Files.createTempDirectory("phd-witness").toFile()
        try {
            val cipher = SoftwareStateCipher()
            val file = { EncryptedStateFile(java.io.File(dir, "rev.state"), cipher, "revision") }
            val w = EncryptedRevisionWitness(file())
            org.junit.jupiter.api.Assertions.assertEquals(0L, w.highestSeen())
            w.record(5); w.record(3)
            org.junit.jupiter.api.Assertions.assertEquals(5L, EncryptedRevisionWitness(file()).highestSeen())
            val clock = FakeClock(); val store = dev.patronhubdevs.authenticator.core.vault.InMemoryVaultStore()
            val m = dev.patronhubdevs.authenticator.core.vault.VaultManager(store, dev.patronhubdevs.authenticator.core.vault.InMemoryLockoutStore(), dev.patronhubdevs.authenticator.core.vault.LockoutPolicy(), clock, kdfParams = TEST_PARAMS, limits = TEST_LIMITS, revisionWitness = w)
            w.reset()
            val s = m.create(PIN.toCharArray()); val v1 = store.read()!!; m.save(s); s.lock()
            store.wipe(); store.write(v1, 1, null)
            val c = UnlockCoordinator(m, SoftwareDeviceKeys(), InMemoryAuthStateStore(), clock)
            org.junit.jupiter.api.Assertions.assertEquals(UnlockResult.Corrupted, c.unlockWithPin(PIN.toCharArray()))
        } finally { dir.deleteRecursively() }
    }
}

/** F-01: external-activity (system picker) grace vs genuine background transitions. Deterministic fake clock. */
class ExternalActivityGraceTest {
    private fun tracker(bg: Long = 0, clock: FakeClock = FakeClock()) = AppLockTracker(clock, bg, externalActivityGraceSeconds = 120) to clock

    @Test fun genuineBackgroundStillLocksImmediately() {
        val (t, _) = tracker()
        t.onBackgrounded(); assertEquals(0L, t.secondsUntilLockDue()); assertTrue(t.onForegrounded())
    }

    @Test fun pickerLaunchDoesNotLockAndReturningWithinTheGraceKeepsTheVaultOpen() {
        val (t, c) = tracker()
        t.expectExternalActivity(); t.onBackgrounded()
        assertEquals(120L, t.secondsUntilLockDue(), "timer scheduled for the end of the grace")
        c.mono += 45
        assertFalse(t.onForegrounded())
    }

    @Test fun neverReturningFromThePickerStillLocksWhenTheGraceEnds() {
        val (t, c) = tracker()
        t.expectExternalActivity(); t.onBackgrounded()
        c.mono += 119; assertEquals(1L, t.secondsUntilLockDue())
        c.mono += 1; assertEquals(0L, t.secondsUntilLockDue())
        c.mono += 500; assertTrue(t.onForegrounded())
    }

    @Test fun theGraceIsSingleUseAndConsumedOnReturn() {
        val (t, c) = tracker()
        t.expectExternalActivity(); t.onBackgrounded(); c.mono += 10; assertFalse(t.onForegrounded())
        t.onBackgrounded(); assertTrue(t.onForegrounded(), "second background period is genuine")
    }

    @Test fun anArmThatWasNeverUsedExpiresOnItsOwn() {
        val (t, c) = tracker()
        t.expectExternalActivity(); assertTrue(t.isExternalActivityExpected())
        c.mono += 121; assertFalse(t.isExternalActivityExpected())
        t.onBackgrounded(); assertTrue(t.onForegrounded())
    }

    @Test fun finishingThePickerCancelsTheGrace() {
        val (t, _) = tracker()
        t.expectExternalActivity(); t.externalActivityFinished()
        t.onBackgrounded(); assertTrue(t.onForegrounded())
    }

    @Test fun screenOffAlwaysLocksAndClearsTheGrace() {
        val (t, _) = tracker()
        t.expectExternalActivity(); t.onBackgrounded()
        assertTrue(t.onScreenOff()); assertFalse(t.isExternalActivityExpected())
        t.onBackgrounded(); assertTrue(t.onForegrounded())
    }

    @Test fun aLongerConfiguredBackgroundTimeoutIsNeverShortened() {
        val (t, c) = tracker(bg = 300)
        t.expectExternalActivity(); t.onBackgrounded()
        assertEquals(300L, t.secondsUntilLockDue()); c.mono += 200; assertFalse(t.onForegrounded())
    }

    @Test fun graceIsBounded() {
        assertThrows(IllegalArgumentException::class.java) { AppLockTracker(FakeClock(), 0, externalActivityGraceSeconds = 3600) }
        assertThrows(IllegalArgumentException::class.java) { AppLockTracker(FakeClock(), 0, externalActivityGraceSeconds = 0) }
    }
}

/** F-03: after preload, reads never reach the encrypted file; writes are write-through and failure-safe. */
class CachingStateStoresTest {
    private class CountingLockout(var state: LockoutState = LockoutState.CLEAR) : dev.patronhubdevs.authenticator.core.vault.LockoutStore {
        var loads = 0; var saves = 0; var failSaves = false
        override fun load(): LockoutState { loads++; return state }
        override fun save(state: LockoutState) { if (failSaves) throw java.io.IOException("disk"); saves++; this.state = state }
    }

    @Test fun preloadedReadsNeverHitTheDelegate() {
        val d = CountingLockout(); val c = CachingLockoutStore(d)
        assertFalse(c.isLoaded); c.preload(); assertTrue(c.isLoaded)
        repeat(100) { c.load() }
        assertEquals(1, d.loads)
    }

    @Test fun writesGoThroughAndAFailedWriteDoesNotChangeTheCache() {
        val d = CountingLockout(); val c = CachingLockoutStore(d); c.preload()
        val s1 = LockoutState(3, 0); c.save(s1); assertEquals(s1, c.load()); assertEquals(s1, d.state)
        d.failSaves = true
        assertThrows(java.io.IOException::class.java) { c.save(LockoutState(4, 0)) }
        assertEquals(s1, c.load(), "cache still matches storage")
    }

    @Test fun authStateCacheBehavesTheSameAndFailClosedValuesAreKept() {
        val d = InMemoryAuthStateStore(); val c = CachingAuthStateStore(d)
        c.preload(); val s = c.load().copy(consecutiveBiometricFailures = 5); c.save(s)
        assertEquals(5, d.load().consecutiveBiometricFailures); assertEquals(s, c.load())
    }
}
