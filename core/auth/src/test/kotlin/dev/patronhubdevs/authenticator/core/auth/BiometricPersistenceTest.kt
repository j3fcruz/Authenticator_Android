package dev.patronhubdevs.authenticator.core.auth

import dev.patronhubdevs.authenticator.core.vault.InMemoryVaultStore
import dev.patronhubdevs.authenticator.core.vault.VaultSession
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

/** Bug report (rc4, Redmi Note 11): "after a successful login the fingerprint option is gone although biometric unlock is enabled". */
class BiometricPersistenceTest {
    private val store = InMemoryVaultStore()
    private val keys = SoftwareDeviceKeys()
    private val auth = InMemoryAuthStateStore()
    private val clock = FakeClock()
    private val manager = newManager(store, clock)
    private val coordinator = UnlockCoordinator(manager, keys, auth, clock)

    private fun stillOffered(step: String) {
        assertTrue(auth.load().biometricEnabled, "$step: still enabled")
        val prep = coordinator.prepareBiometricUnlock()
        assertTrue(prep is BiometricPreparation.Ready, "$step: fingerprint must still be offered, got $prep (reason ${coordinator.biometricBlockedReason()})")
    }

    private fun bioLogin(): VaultSession = (coordinator.completeBiometricUnlock((coordinator.prepareBiometricUnlock() as BiometricPreparation.Ready).cipher) as UnlockResult.Success).session
    private fun pinLogin(): VaultSession = (coordinator.unlockWithPin(PIN.toCharArray()) as UnlockResult.Success).session

    @Test
    fun fingerprintSurvivesEveryLoginAndSaveSequence() {
        val created = manager.create(PIN.toCharArray()); coordinator.markPinVerified()
        coordinator.completeBiometricEnrollment(created, coordinator.prepareBiometricEnrollment(created))
        created.add(entry(1)); manager.save(created); created.lock()
        stillOffered("after enrolment")

        var s = bioLogin(); s.add(entry(2)); manager.save(s); s.lock(); stillOffered("fingerprint login + save")
        s = pinLogin(); s.add(entry(3)); manager.save(s); s.lock(); stillOffered("PIN login + save")
        s = pinLogin(); coordinator.unlockWithPin(PIN.toCharArray()).let { (it as UnlockResult.Success).session.lock() } // transfer / change-PIN re-auth
        s.add(entry(4)); manager.save(s); s.lock(); stillOffered("PIN re-auth while unlocked + save")
        s = bioLogin(); s.lock(); stillOffered("fingerprint login, no save")
        s = bioLogin(); manager.exportBackup(s, "backup-pass".toCharArray()); s.add(entry(5)); manager.save(s); s.lock(); stillOffered("fingerprint login + backup + save")
    }
}

/** verifyPin(): re-authentication while unlocked must never write the vault (unlike unlockWithPin's biometric recovery). */
class VerifyPinTest {
    @Test
    fun verifyPinNeverWritesTheVaultSoTheLiveSessionStaysCurrent() {
        val store = InMemoryVaultStore(); val keys = SoftwareDeviceKeys(); val auth = InMemoryAuthStateStore(); val clock = FakeClock()
        val manager = newManager(store, clock); val coordinator = UnlockCoordinator(manager, keys, auth, clock)
        val live = manager.create(PIN.toCharArray()); coordinator.markPinVerified()
        coordinator.completeBiometricEnrollment(live, coordinator.prepareBiometricEnrollment(live))
        auth.save(auth.load().copy(block = BiometricBlock.KEY_INVALIDATED)) // the case where unlockWithPin would remove the slot (a vault write)
        val before = store.read()!!
        clock.epoch += 100
        org.junit.jupiter.api.Assertions.assertEquals(PinCheck.Verified, coordinator.verifyPin(PIN.toCharArray()))
        org.junit.jupiter.api.Assertions.assertArrayEquals(before, store.read(), "no vault write")
        org.junit.jupiter.api.Assertions.assertEquals(clock.epochSeconds, auth.load().lastPinUnlockEpochSeconds, "PIN proof recorded")
        org.junit.jupiter.api.Assertions.assertEquals(BiometricBlock.KEY_INVALIDATED, auth.load().block, "recovery is left to the next real login")
        live.add(entry(9)); manager.save(live) // would throw VaultConflictException if verification had written a revision
        assertTrue(!live.isDirty)
    }

    @Test
    fun verifyPinEnforcesTheLockout() {
        val store = InMemoryVaultStore(); val clock = FakeClock(); val auth = InMemoryAuthStateStore()
        val manager = dev.patronhubdevs.authenticator.core.vault.VaultManager(store, dev.patronhubdevs.authenticator.core.vault.InMemoryLockoutStore(),
            dev.patronhubdevs.authenticator.core.vault.LockoutPolicy(freeAttempts = 2), clock, kdfParams = TEST_PARAMS, limits = TEST_LIMITS)
        val coordinator = UnlockCoordinator(manager, SoftwareDeviceKeys(), auth, clock)
        manager.create(PIN.toCharArray()).lock()
        assertEquals(PinCheck.Wrong(0), coordinator.verifyPin("000000".toCharArray()))
        assertTrue(coordinator.verifyPin("000001".toCharArray()).let { it is PinCheck.Wrong && it.lockedOutForSeconds > 0 })
        assertTrue(coordinator.verifyPin(PIN.toCharArray()) is PinCheck.LockedOut)
    }
}
