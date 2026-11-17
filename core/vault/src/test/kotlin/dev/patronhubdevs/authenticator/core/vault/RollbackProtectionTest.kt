package dev.patronhubdevs.authenticator.core.vault

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test

class RollbackProtectionTest {
    private fun mgr(store: InMemoryVaultStore, witness: RevisionWitness) =
        VaultManager(store, InMemoryLockoutStore(), NO_LOCKOUT, FakeClock(), kdfParams = TEST_PARAMS, limits = TEST_LIMITS, revisionWitness = witness)

    @Test
    fun anOlderCopyOfTheVaultIsRefusedAfterANewerOneWasSeen() {
        val store = InMemoryVaultStore(); val witness = InMemoryRevisionWitness(); val m = mgr(store, witness)
        val s = m.create(PIN.toCharArray()); s.add(entry(1)); m.save(s)
        val oldCopy = store.read()!!                              // revision 2, e.g. copied off the device earlier
        s.add(entry(2)); m.save(s); s.lock()                      // revision 3 exists now
        assertEquals(3L, witness.highestSeen())
        store.pokeForTests(oldCopy)                               // attacker/bug restores the older file
        assertRejects(VaultRollbackException::class.java, "rollback") { m.unlockWithPassword(PIN.toCharArray()) }
    }

    @Test
    fun theCurrentVaultAndAFreshDeviceOpenNormallyAndWipeResets() {
        val store = InMemoryVaultStore(); val witness = InMemoryRevisionWitness(); val m = mgr(store, witness)
        val s = m.create(PIN.toCharArray()); m.save(s); m.save(s); s.lock()
        assertEquals(3L, m.unlockWithPassword(PIN.toCharArray()).revision)
        val elsewhere = mgr(InMemoryVaultStore().also { it.pokeForTests(store.read()!!) }, InMemoryRevisionWitness())
        assertEquals(3L, elsewhere.unlockWithPassword(PIN.toCharArray()).revision, "a new witness accepts any revision")
        m.wipe(WipeConfirmation.fromUserInput("ERASE VAULT")!!); assertEquals(0L, witness.highestSeen())
        m.create(PIN.toCharArray()) // revision 1 again after a wipe: allowed
    }
}
