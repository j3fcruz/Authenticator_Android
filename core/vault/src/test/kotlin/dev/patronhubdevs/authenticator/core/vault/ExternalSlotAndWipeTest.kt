package dev.patronhubdevs.authenticator.core.vault

import dev.patronhubdevs.authenticator.core.crypto.AesGcm
import dev.patronhubdevs.authenticator.core.crypto.AuthenticationFailedException
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.io.File
import java.nio.file.Files

class ExternalSlotAndWipeTest {

    private fun withEntry(m: VaultManager = manager()): Pair<VaultManager, VaultSession> =
        m to m.create(PIN.toCharArray()).also { it.add(entry(1)); m.save(it) }

    @Test
    fun externalSlotCanBeInstalledLaterWithoutChangingTheDekOrEntries() {
        val (m, s) = withEntry()
        val dekBefore = s.dekReferenceForTests!!.copyOf()
        val kek = AesGcm.generateKey()
        assertNull(m.externalSlotWrapped())
        m.installExternalSlot(s, AesGcmKeyWrapper(kek))
        assertArrayEquals(dekBefore, s.dekReferenceForTests, "DEK is unchanged")
        assertEquals(3L, s.revision)
        assertEquals(60, m.externalSlotWrapped()!!.size)
        s.lock()
        assertEquals(1, m.unlockWithKey(AesGcmKeyWrapper(kek)).entries().size)
        assertEquals(1, m.unlockWithPassword(PIN.toCharArray()).entries().size)
    }

    @Test
    fun replacingTheExternalSlotInvalidatesTheOldKey() {
        val (m, s) = withEntry()
        val old = AesGcm.generateKey(); val new = AesGcm.generateKey()
        m.installExternalSlot(s, AesGcmKeyWrapper(old))
        m.installExternalSlot(s, AesGcmKeyWrapper(new))
        s.lock()
        assertRejects(AuthenticationFailedException::class.java, "old key") { m.unlockWithKey(AesGcmKeyWrapper(old)) }
        assertEquals(1, m.unlockWithKey(AesGcmKeyWrapper(new)).entries().size)
    }

    @Test
    fun removingTheExternalSlotLeavesThePinWorking() {
        val (m, s) = withEntry()
        val kek = AesGcm.generateKey()
        assertFalse(m.removeExternalSlot(s), "nothing to remove")
        m.installExternalSlot(s, AesGcmKeyWrapper(kek))
        assertTrue(m.removeExternalSlot(s))
        assertNull(m.externalSlotWrapped())
        s.lock()
        assertRejects(VaultFormatException::class.java, "no slot") { m.unlockWithKey(AesGcmKeyWrapper(kek)) }
        assertEquals(1, m.unlockWithPassword(PIN.toCharArray()).entries().size)
    }

    @Test
    fun slotChangesAreAtomicAndNeedAnUnlockedSession() {
        val flaky = FlakyStore()
        val (m, s) = withEntry(manager(flaky))
        val before = flaky.read()!!
        val rev = s.revision
        flaky.failWrites = true
        assertRejects(java.io.IOException::class.java, "install with failing disk") { m.installExternalSlot(s, AesGcmKeyWrapper(AesGcm.generateKey())) }
        assertArrayEquals(before, flaky.read())
        assertEquals(rev, s.revision)
        assertNull(runCatching { m.externalSlotWrapped() }.getOrThrow(), "no slot was recorded")
        flaky.failWrites = false
        s.lock()
        assertRejects(VaultLockedException::class.java, "install on locked session") { m.installExternalSlot(s, AesGcmKeyWrapper(AesGcm.generateKey())) }
    }

    @Test
    fun aWrapperThatRefusesLeavesTheVaultUntouched() {
        val (m, s) = withEntry()
        val before = (m.exists() to s.revision)
        val refusing = object : KeyWrapper {
            override fun wrap(key: ByteArray, aad: ByteArray): ByteArray = throw java.security.GeneralSecurityException("user not authenticated")
            override fun unwrap(wrapped: ByteArray, aad: ByteArray): ByteArray = throw AuthenticationFailedException()
        }
        assertRejects(java.security.GeneralSecurityException::class.java, "wrapper refuses") { m.installExternalSlot(s, refusing) }
        assertEquals(before, m.exists() to s.revision)
        assertNull(m.externalSlotWrapped())
    }

    // ------------------------------------------------------------------ wipe / recovery

    @Test
    fun wipeNeedsTheExactTypedPhrase() {
        for (bad in listOf("", "erase vault", "ERASE", "ERASE VAULT NOW", "yes")) assertNull(WipeConfirmation.fromUserInput(bad), bad)
        assertNotNull(WipeConfirmation.fromUserInput("ERASE VAULT"))
        assertNotNull(WipeConfirmation.fromUserInput("  ERASE VAULT \n"))
    }

    @Test
    fun wipeWorksWithoutTheCredentialsAndAllowsCreatingAFreshVaultThenRestoringABackup() {
        val clock = FakeClock()
        val lockoutStore = InMemoryLockoutStore()
        val store = InMemoryVaultStore()
        val m = manager(store, clock, lockoutStore, LockoutPolicy())
        val s = m.create(PIN.toCharArray(), AesGcmKeyWrapper(AesGcm.generateKey()))
        s.add(entry(1)); s.add(entry(2)); m.save(s)
        val backup = m.exportBackup(s, "backup-passphrase-1".toCharArray())
        s.lock()
        repeat(5) { runCatching { m.unlockWithPassword("000000".toCharArray()) } }
        assertTrue(m.lockoutRemainingSeconds() > 0, "locked out and the device key is 'lost'")

        m.wipe(WipeConfirmation.fromUserInput("ERASE VAULT")!!)
        assertFalse(m.exists())
        assertEquals(0L, m.lockoutRemainingSeconds())

        val fresh = m.create("new-pin-13579".toCharArray())
        assertTrue(m.restore(fresh, backup, "backup-passphrase-1".toCharArray(), RestoreMode.MERGE) is RestoreResult.Restored)
        assertEquals(2, fresh.entries().size)
    }

    @Test
    fun fileStoreWipeRemovesTheFileAndAnyTempFile() {
        val dir = Files.createTempDirectory("phd-wipe").toFile()
        try {
            val file = File(dir, "v.bin")
            val m = manager(FileVaultStore(file))
            m.create(PIN.toCharArray())
            File(dir, "v.bin.tmp").writeBytes(byteArrayOf(1))
            m.wipe(WipeConfirmation.fromUserInput("ERASE VAULT")!!)
            assertEquals(emptyList<String>(), dir.list()!!.toList())
        } finally { dir.deleteRecursively() }
    }

    @Test
    fun publicStoreContractMatchesTheBuiltInStores() {
        val bytes = InMemoryVaultStore().also { manager(it).create(PIN.toCharArray()) }.read()!!
        VaultStoreContract.check(null, 1, null)
        VaultStoreContract.check(bytes, 2, 1)
        assertRejects(VaultConflictException::class.java, "stale") { VaultStoreContract.check(bytes, 2, 5) }
        assertRejects(VaultConflictException::class.java, "skip") { VaultStoreContract.check(bytes, 4, 1) }
        assertRejects(VaultConflictException::class.java, "create over existing") { VaultStoreContract.check(bytes, 1, null) }
    }
}
