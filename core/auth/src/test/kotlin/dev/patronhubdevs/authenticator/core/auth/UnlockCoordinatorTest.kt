package dev.patronhubdevs.authenticator.core.auth

import dev.patronhubdevs.authenticator.core.vault.InMemoryVaultStore
import dev.patronhubdevs.authenticator.core.vault.VaultSession
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import javax.crypto.Cipher

class UnlockCoordinatorTest {

    private class Rig(
        val clock: FakeClock = FakeClock(),
        val store: InMemoryVaultStore = InMemoryVaultStore(),
        val keys: SoftwareDeviceKeys = SoftwareDeviceKeys(),
        val authStore: InMemoryAuthStateStore = InMemoryAuthStateStore(),
    ) {
        val manager = newManager(store, clock)
        val coordinator = UnlockCoordinator(manager, keys, authStore, clock)

        /** Creates a vault with one entry, unlocks via PIN (so lastPinUnlock is set) and returns the live session. */
        fun setup(enrollBiometric: Boolean = false): VaultSession {
            manager.create(PIN.toCharArray()).also { it.add(entry(1)); manager.save(it); it.lock() }
            val session = (coordinator.unlockWithPin(PIN.toCharArray()) as UnlockResult.Success).session
            if (enrollBiometric) enroll(session)
            return session
        }

        fun enroll(session: VaultSession) {
            val cipher = coordinator.prepareBiometricEnrollment(session)
            assertEquals(EnrollmentResult.Enrolled, coordinator.completeBiometricEnrollment(session, cipher))
        }

        fun readyCipher(): Cipher = (coordinator.prepareBiometricUnlock() as BiometricPreparation.Ready).cipher
    }

    // ------------------------------------------------------------------ happy paths

    @Test
    fun biometricEnrollmentThenUnlockWithoutThePin() {
        val rig = Rig()
        val session = rig.setup(enrollBiometric = true)
        session.lock()
        val result = rig.coordinator.completeBiometricUnlock(rig.readyCipher())
        assertTrue(result is UnlockResult.Success, "$result")
        assertEquals(1, (result as UnlockResult.Success).session.entries().size)
        assertTrue(rig.keys.exists())
    }

    @Test
    fun pinUnlockStillWorksWhenBiometricsAreEnabled() {
        val rig = Rig()
        rig.setup(enrollBiometric = true).lock()
        assertTrue(rig.coordinator.unlockWithPin(PIN.toCharArray()) is UnlockResult.Success)
    }

    // ------------------------------------------------------------------ availability rules

    @Test
    fun biometricsAreNotOfferedUntilEnrolled() {
        val rig = Rig()
        rig.setup()
        assertEquals(BiometricPreparation.Blocked(BiometricBlockedReason.NOT_ENABLED), rig.coordinator.prepareBiometricUnlock())
    }

    @Test
    fun noVaultMeansNoBiometricOffer() {
        val rig = Rig()
        rig.authStore.save(AuthState(true, rig.clock.epoch, 0, null))
        assertEquals(BiometricPreparation.Blocked(BiometricBlockedReason.NO_VAULT), rig.coordinator.prepareBiometricUnlock())
    }

    @Test
    fun enabledFlagWithoutASlotIsNotEnrolled() {
        val rig = Rig()
        rig.setup()
        rig.authStore.save(AuthState(true, rig.clock.epoch, 0, null))
        assertEquals(BiometricPreparation.Blocked(BiometricBlockedReason.NOT_ENROLLED), rig.coordinator.prepareBiometricUnlock())
    }

    @Test
    fun pinIsRequiredAgainAfterTheConfiguredWindow() {
        val rig = Rig()
        rig.setup(enrollBiometric = true).lock()
        rig.clock.epoch += 72 * 3600
        assertTrue(rig.coordinator.prepareBiometricUnlock() is BiometricPreparation.Ready, "exactly at the limit is still fine")
        rig.clock.epoch += 1
        assertEquals(BiometricPreparation.Blocked(BiometricBlockedReason.PIN_REQUIRED_TIMEOUT), rig.coordinator.prepareBiometricUnlock())
        // a PIN unlock restarts the window
        assertTrue(rig.coordinator.unlockWithPin(PIN.toCharArray()) is UnlockResult.Success)
        assertTrue(rig.coordinator.prepareBiometricUnlock() is BiometricPreparation.Ready)
    }

    @Test
    fun aClockSetFarIntoThePastDoesNotExtendTheBiometricWindow() {
        val rig = Rig()
        rig.setup(enrollBiometric = true).lock()
        rig.clock.epoch -= 10 * 24 * 3600 // user/attacker rolls the clock back
        assertEquals(BiometricPreparation.Blocked(BiometricBlockedReason.PIN_REQUIRED_TIMEOUT), rig.coordinator.prepareBiometricUnlock())
    }

    // ------------------------------------------------------------------ cancellation / failure / lockouts

    @Test
    fun cancellationAndTemporaryLockoutCostNothingAndPinFallbackWorks() {
        val rig = Rig()
        rig.setup(enrollBiometric = true).lock()
        repeat(20) {
            rig.coordinator.onBiometricOutcome(BiometricOutcome.CANCELLED)
            rig.coordinator.onBiometricOutcome(BiometricOutcome.TEMPORARY_LOCKOUT)
            rig.coordinator.onBiometricOutcome(BiometricOutcome.NOT_AVAILABLE)
            rig.coordinator.onBiometricOutcome(BiometricOutcome.ERROR)
        }
        assertNull(rig.coordinator.biometricBlockedReason())
        assertEquals(0, rig.coordinator.state().consecutiveBiometricFailures)
        assertTrue(rig.coordinator.unlockWithPin(PIN.toCharArray()) is UnlockResult.Success, "PIN fallback")
    }

    @Test
    fun repeatedNonMatchesBlockBiometricsUntilThePinIsUsed() {
        val rig = Rig()
        rig.setup(enrollBiometric = true).lock()
        repeat(4) { rig.coordinator.onBiometricOutcome(BiometricOutcome.NOT_RECOGNIZED) }
        assertNull(rig.coordinator.biometricBlockedReason(), "4 misses: still allowed")
        rig.coordinator.onBiometricOutcome(BiometricOutcome.NOT_RECOGNIZED)
        assertEquals(BiometricBlockedReason.TOO_MANY_FAILURES, rig.coordinator.biometricBlockedReason())
        assertEquals(BiometricPreparation.Blocked(BiometricBlockedReason.TOO_MANY_FAILURES), rig.coordinator.prepareBiometricUnlock())
        assertTrue(rig.coordinator.unlockWithPin(PIN.toCharArray()) is UnlockResult.Success)
        assertNull(rig.coordinator.biometricBlockedReason())
        assertEquals(0, rig.coordinator.state().consecutiveBiometricFailures)
    }

    @Test
    fun aSuccessfulBiometricUnlockResetsTheMissCounter() {
        val rig = Rig()
        rig.setup(enrollBiometric = true).lock()
        repeat(3) { rig.coordinator.onBiometricOutcome(BiometricOutcome.NOT_RECOGNIZED) }
        assertTrue(rig.coordinator.completeBiometricUnlock(rig.readyCipher()) is UnlockResult.Success)
        assertEquals(0, rig.coordinator.state().consecutiveBiometricFailures)
    }

    @Test
    fun permanentPlatformLockoutBlocksBiometricsUntilPinAndThenClears() {
        val rig = Rig()
        rig.setup(enrollBiometric = true).lock()
        rig.coordinator.onBiometricOutcome(BiometricOutcome.PERMANENT_LOCKOUT)
        assertEquals(BiometricBlockedReason.PERMANENT_LOCKOUT, rig.coordinator.biometricBlockedReason())
        assertTrue(rig.coordinator.unlockWithPin(PIN.toCharArray()) is UnlockResult.Success)
        assertNull(rig.coordinator.biometricBlockedReason())
    }

    // ------------------------------------------------------------------ bypass resistance

    @Test
    fun aBiometricSuccessCallbackWithTheWrongKeyNeverOpensTheVault() {
        val rig = Rig()
        rig.setup(enrollBiometric = true).lock()
        val wrapped = rig.manager.externalSlotWrapped()!!
        val attacker = SoftwareDeviceKeys().also { it.generate() } // a different key, e.g. from a re-created alias or another device
        val forged = attacker.newDecryptCipher(AuthenticatedCipherWrapper.ivOf(wrapped))
        val result = rig.coordinator.completeBiometricUnlock(forged)
        assertEquals(UnlockResult.KeyRejected, result)
        assertEquals(BiometricBlockedReason.SLOT_REJECTED, rig.coordinator.biometricBlockedReason())
        assertEquals(BiometricPreparation.Blocked(BiometricBlockedReason.SLOT_REJECTED), rig.coordinator.prepareBiometricUnlock())
    }

    @Test
    fun aReusedOrWrongModeCipherIsRejected() {
        val rig = Rig()
        rig.setup(enrollBiometric = true).lock()
        val cipher = rig.readyCipher()
        assertTrue(rig.coordinator.completeBiometricUnlock(cipher) is UnlockResult.Success)
        assertEquals(UnlockResult.KeyRejected, rig.coordinator.completeBiometricUnlock(cipher), "single-use cipher")
        val encryptCipher = rig.keys.newEncryptCipher()
        assertEquals(UnlockResult.KeyRejected, rig.coordinator.completeBiometricUnlock(encryptCipher), "encrypt-mode cipher")
    }

    @Test
    fun aTamperedVaultSlotIsRejectedEvenWithTheRightKey() {
        val rig = Rig()
        rig.setup(enrollBiometric = true).lock()
        val cipher = rig.readyCipher()
        val file = rig.store.read()!!
        // flip a bit inside the (authenticated) wrapped external slot
        val wrapped = rig.manager.externalSlotWrapped()!!
        val at = file.indexOfSub(wrapped)
        assertTrue(at > 0)
        val store2 = InMemoryVaultStore().also { it.pokeForTestsViaWrite(file.copyOf().also { f -> f[at + 20] = (f[at + 20].toInt() xor 1).toByte() }) }
        val coordinator2 = UnlockCoordinator(newManager(store2, rig.clock), rig.keys, rig.authStore, rig.clock)
        val result = coordinator2.completeBiometricUnlock(cipher)
        assertTrue(result is UnlockResult.KeyRejected || result is UnlockResult.Corrupted, "$result")
    }

    @Test
    fun noSessionExistsUnlessTheUnwrapSucceeds() {
        val rig = Rig()
        rig.setup(enrollBiometric = true).lock()
        // Even if the UI "believes" biometric auth happened, the only way to a session is completeBiometricUnlock with a working cipher.
        rig.coordinator.onBiometricOutcome(BiometricOutcome.AUTHENTICATED)
        assertFalse(rig.manager.exists().not())
        assertTrue(rig.coordinator.state().biometricEnabled)
        // state is only a hint: tampering with it can disable biometrics but cannot create a session
        rig.authStore.save(AuthState(true, rig.clock.epoch, 0, null))
        assertEquals(UnlockResult.KeyRejected, rig.coordinator.completeBiometricUnlock(SoftwareDeviceKeys().also { it.generate() }.newEncryptCipher()))
    }

    // ------------------------------------------------------------------ key invalidation & recovery

    @Test
    fun invalidatedKeyFallsBackToPinThenRecoversByReEnrolling() {
        val rig = Rig()
        rig.setup(enrollBiometric = true).lock()
        rig.keys.invalidate() // e.g. a new fingerprint was enrolled on the device
        assertEquals(BiometricPreparation.Blocked(BiometricBlockedReason.KEY_INVALIDATED), rig.coordinator.prepareBiometricUnlock())

        val result = rig.coordinator.unlockWithPin(PIN.toCharArray())
        assertTrue(result is UnlockResult.Success && result.biometricNeedsReenrollment, "$result")
        val session = (result as UnlockResult.Success).session
        assertNull(rig.manager.externalSlotWrapped(), "stale slot removed")
        assertFalse(rig.keys.exists(), "stale key removed")
        assertFalse(rig.coordinator.state().biometricEnabled)
        assertEquals(BiometricPreparation.Blocked(BiometricBlockedReason.NOT_ENABLED), rig.coordinator.prepareBiometricUnlock())

        rig.enroll(session) // recovery: enable again with a fresh key
        session.lock()
        assertTrue(rig.coordinator.completeBiometricUnlock(rig.readyCipher()) is UnlockResult.Success)
    }

    @Test
    fun theOldKeyNeverOpensTheVaultAfterReEnrolment() {
        val rig = Rig()
        val session = rig.setup(enrollBiometric = true)
        val oldWrapped = rig.manager.externalSlotWrapped()!!
        val oldKeyCipher = rig.keys.newDecryptCipher(AuthenticatedCipherWrapper.ivOf(oldWrapped))
        rig.enroll(session) // replaces key and slot
        session.lock()
        assertEquals(UnlockResult.KeyRejected, rig.coordinator.completeBiometricUnlock(oldKeyCipher))
    }

    @Test
    fun keyLossWithoutAnyBiometricEventIsDetectedWhenPreparing() {
        val rig = Rig()
        rig.setup(enrollBiometric = true).lock()
        rig.keys.delete() // key removed (e.g. lock screen removed / data wiped)
        assertEquals(BiometricPreparation.Blocked(BiometricBlockedReason.KEY_INVALIDATED), rig.coordinator.prepareBiometricUnlock())
        assertTrue(rig.coordinator.unlockWithPin(PIN.toCharArray()) is UnlockResult.Success)
    }

    @Test
    fun invalidationDuringAPromptIsRecordedViaTheOutcome() {
        val rig = Rig()
        rig.setup(enrollBiometric = true).lock()
        rig.coordinator.onBiometricOutcome(BiometricOutcome.KEY_INVALIDATED)
        assertEquals(BiometricBlockedReason.KEY_INVALIDATED, rig.coordinator.biometricBlockedReason())
    }

    @Test
    fun unreadableAuthStateDisablesBiometricsAndRecoversOnPin() {
        val rig = Rig()
        rig.setup(enrollBiometric = true).lock()
        rig.authStore.save(AuthState.DEFAULT.copy(block = BiometricBlock.STATE_UNREADABLE)) // what EncryptedAuthStateStore returns for a tampered file
        assertEquals(BiometricPreparation.Blocked(BiometricBlockedReason.STATE_UNREADABLE), rig.coordinator.prepareBiometricUnlock())
        val r = rig.coordinator.unlockWithPin(PIN.toCharArray()) as UnlockResult.Success
        assertTrue(r.biometricNeedsReenrollment)
        assertNull(rig.manager.externalSlotWrapped())
    }

    // ------------------------------------------------------------------ enrolment management

    @Test
    fun cancellingEnrolmentLeavesNoKeyAndNoSlot() {
        val rig = Rig()
        val session = rig.setup()
        rig.coordinator.prepareBiometricEnrollment(session)
        assertTrue(rig.keys.exists())
        rig.coordinator.cancelBiometricEnrollment()
        assertFalse(rig.keys.exists())
        assertNull(rig.manager.externalSlotWrapped())
        assertFalse(rig.coordinator.state().biometricEnabled)
    }

    @Test
    fun anEnrolmentThatFailsToWrapCleansUpTheKey() {
        val rig = Rig()
        val session = rig.setup()
        val cipher = rig.coordinator.prepareBiometricEnrollment(session)
        cipher.update(ByteArray(1)) // a cipher that already did work can no longer be wrapped safely? doFinal with fresh AAD fails
        assertEquals(EnrollmentResult.Failed, rig.coordinator.completeBiometricEnrollment(session, cipher))
        assertFalse(rig.keys.exists())
        assertNull(rig.manager.externalSlotWrapped())
        assertFalse(rig.coordinator.state().biometricEnabled)
    }

    @Test
    fun disablingBiometricsRemovesSlotAndKey() {
        val rig = Rig()
        val session = rig.setup(enrollBiometric = true)
        rig.coordinator.disableBiometric(session)
        assertNull(rig.manager.externalSlotWrapped())
        assertFalse(rig.keys.exists())
        assertEquals(BiometricPreparation.Blocked(BiometricBlockedReason.NOT_ENABLED), rig.coordinator.prepareBiometricUnlock())
    }

    @Test
    fun changingThePinDropsBiometricEnrolmentAndInvalidatesTheOldPin() {
        val rig = Rig()
        val session = rig.setup(enrollBiometric = true)
        rig.coordinator.changePin(session, "135790".toCharArray())
        assertNull(rig.manager.externalSlotWrapped())
        assertFalse(rig.keys.exists())
        session.lock()
        assertTrue(rig.coordinator.unlockWithPin(PIN.toCharArray()) is UnlockResult.WrongPin)
        assertTrue(rig.coordinator.unlockWithPin("135790".toCharArray()) is UnlockResult.Success)
    }

    // ------------------------------------------------------------------ PIN lockout & result mapping

    @Test
    fun wrongPinsLockOutThePinButNotTheBiometricFactor() {
        val rig = Rig()
        rig.setup(enrollBiometric = true).lock()
        repeat(4) { assertEquals(UnlockResult.WrongPin(0), rig.coordinator.unlockWithPin("000000".toCharArray())) }
        assertEquals(UnlockResult.WrongPin(30), rig.coordinator.unlockWithPin("000000".toCharArray()), "5th failure triggers the delay")
        assertEquals(UnlockResult.LockedOut(30), rig.coordinator.unlockWithPin(PIN.toCharArray()), "correct PIN refused while locked out")
        val bio = rig.coordinator.completeBiometricUnlock(rig.readyCipher())
        assertTrue(bio is UnlockResult.Success, "biometric factor is independent: $bio")
        rig.clock.epoch += 30
        assertTrue(rig.coordinator.unlockWithPin(PIN.toCharArray()) is UnlockResult.Success)
    }

    @Test
    fun missingAndCorruptVaultsAreReported() {
        val rig = Rig()
        assertEquals(UnlockResult.NoVault, rig.coordinator.unlockWithPin(PIN.toCharArray()))
        rig.store.pokeForTestsViaWrite("garbage".toByteArray())
        assertEquals(UnlockResult.Corrupted, rig.coordinator.unlockWithPin(PIN.toCharArray()))
    }

    @Test
    fun stateIsSharedAcrossCoordinatorInstances() {
        val rig = Rig()
        rig.setup(enrollBiometric = true).lock()
        val second = UnlockCoordinator(rig.manager, rig.keys, rig.authStore, rig.clock)
        assertTrue(second.prepareBiometricUnlock() is BiometricPreparation.Ready)
    }

    @Test
    fun resultsNeverPrintSessionContents() {
        val rig = Rig()
        rig.setup().lock()
        val r = rig.coordinator.unlockWithPin(PIN.toCharArray())
        assertEquals("Success", r.toString())
    }

    private fun ByteArray.indexOfSub(needle: ByteArray): Int {
        outer@ for (i in 0..size - needle.size) { for (j in needle.indices) if (this[i + j] != needle[j]) continue@outer; return i }
        return -1
    }
}

class MarkPinVerifiedTest {
    @Test
    fun markingPinVerifiedAllowsBiometricEnrolmentRightAfterVaultCreation() {
        val clock = FakeClock()
        val store = InMemoryVaultStore()
        val manager = newManager(store, clock)
        val auth = InMemoryAuthStateStore()
        val keys = SoftwareDeviceKeys()
        val coordinator = UnlockCoordinator(manager, keys, auth, clock)
        val session = manager.create(PIN.toCharArray())
        coordinator.markPinVerified()
        val cipher = coordinator.prepareBiometricEnrollment(session)
        assertEquals(EnrollmentResult.Enrolled, coordinator.completeBiometricEnrollment(session, cipher))
        session.lock()
        assertTrue(coordinator.prepareBiometricUnlock() is BiometricPreparation.Ready, "window started by markPinVerified")
        assertEquals(clock.epoch, coordinator.state().lastPinUnlockEpochSeconds)
    }
}
