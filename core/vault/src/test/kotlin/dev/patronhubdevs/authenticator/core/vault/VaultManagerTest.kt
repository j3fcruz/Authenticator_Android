package dev.patronhubdevs.authenticator.core.vault

import dev.patronhubdevs.authenticator.core.crypto.AesGcm
import dev.patronhubdevs.authenticator.core.crypto.AuthenticationFailedException
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class VaultManagerTest {

    private fun populated(store: InMemoryVaultStore = InMemoryVaultStore(), manager: VaultManager = manager(store)): Triple<InMemoryVaultStore, VaultManager, List<VaultEntry>> {
        val session = manager.create(PIN.toCharArray())
        val entries = listOf(entry(1), entry(2, favorite = true, category = "Work"), entry(3))
        entries.forEach { session.add(it) }
        manager.save(session)
        session.lock()
        return Triple(store, manager, entries)
    }

    @Test
    fun createSaveLockUnlockRoundTrip() {
        val (_, manager, entries) = populated()
        val session = manager.unlockWithPassword(PIN.toCharArray())
        assertEquals(entries.map { it.id }, session.entries().map { it.id })
        for ((a, b) in entries.zip(session.entries())) assertArrayEquals(secretBytes(entries.indexOf(a) + 1), b.parameters.secret.copyBytes())
        assertEquals(2L, session.revision)
    }

    @Test
    fun createNeverOverwritesAnExistingVault() {
        val (store, manager, _) = populated()
        val before = store.read()!!
        assertRejects(VaultAlreadyExistsException::class.java, "second create") { manager.create("another-pin".toCharArray()) }
        assertArrayEquals(before, store.read())
        assertEquals(3, manager.unlockWithPassword(PIN.toCharArray()).entries().size)
    }

    @Test
    fun storedBytesContainNoPlaintextSecretsLabelsPinOrKey() {
        val store = InMemoryVaultStore()
        val manager = manager(store)
        val session = manager.create(PIN.toCharArray())
        session.add(entry(1, issuer = "DistinctiveIssuerName", account = "distinctive.account@example.org"))
        session.add(entry(2))
        manager.save(session)
        val dek = session.dekReferenceForTests!!.copyOf()
        val file = store.read()!!
        val needles = secretNeedles(1, 2) + listOf(
            "DistinctiveIssuerName".toByteArray(), "distinctive.account".toByteArray(), "example.org".toByteArray(),
            PIN.toByteArray(), dek, dek.copyOf(8),
        )
        for (needle in needles) assertEquals(-1, file.indexOfSubArray(needle), "vault file leaks ${needle.size}-byte value")
        // no long run of the plaintext payload either
        val payload = PayloadCodec.encode(session.entries())
        for (start in 0..payload.size - 8 step 3) assertEquals(-1, file.indexOfSubArray(payload.copyOfRange(start, start + 8)), "payload run at $start")
    }

    @Test
    fun wrongPinIsRejectedAndCorrectPinStillWorks() {
        val (_, manager, _) = populated()
        for (wrong in listOf("000000", "246811", "", "2468100", PIN.reversed())) {
            assertRejects(AuthenticationFailedException::class.java, "pin '$wrong'") { manager.unlockWithPassword(wrong.toCharArray()) }
        }
        assertEquals(3, manager.unlockWithPassword(PIN.toCharArray()).entries().size)
    }

    @Test
    fun everySingleBitFlipInTheSealedVaultIsRejected() {
        val (store, _, _) = populated()
        val file = store.read()!!
        for (index in file.indices) for (bit in 0..7) {
            val tampered = InMemoryVaultStore().also { s -> s.pokeForTests(file.flipBit(index, bit)) }
            val outcome = runCatching { manager(tampered).unlockWithPassword(PIN.toCharArray()) }.exceptionOrNull()
            assertTrue(outcome is AuthenticationFailedException || outcome is VaultFormatException, "byte $index bit $bit -> $outcome")
        }
    }

    @Test
    fun truncationAtEveryLengthAndTrailingBytesAreRejected() {
        val (store, _, _) = populated()
        val file = store.read()!!
        for (length in 0 until file.size) {
            val tampered = InMemoryVaultStore().also { it.pokeForTests(file.copyOf(length)) }
            val outcome = runCatching { manager(tampered).unlockWithPassword(PIN.toCharArray()) }.exceptionOrNull()
            assertTrue(outcome is VaultFormatException, "truncated to $length -> $outcome")
        }
        val extended = InMemoryVaultStore().also { it.pokeForTests(file + byteArrayOf(0)) }
        assertRejects(VaultFormatException::class.java, "trailing byte") { manager(extended).unlockWithPassword(PIN.toCharArray()) }
    }

    @Test
    fun maliciousKdfCostInTheVaultHeaderIsRejectedBeforeAnyWork() {
        val (store, _, _) = populated()
        val file = store.read()!!
        val memoryAt = 8 + 2 + 16 + 8 + 1 + 1 + 16 // magic, version, vaultId, revision, slotCount, slot type, slotId
        val mutated = file.copyOf().also { it[memoryAt] = 0x7F; it[memoryAt + 1] = 0xFF.toByte(); it[memoryAt + 2] = 0xFF.toByte(); it[memoryAt + 3] = 0xFF.toByte() }
        val started = System.nanoTime()
        assertRejects(VaultFormatException::class.java, "huge memory") { manager(InMemoryVaultStore().also { it.pokeForTests(mutated) }).unlockWithPassword(PIN.toCharArray()) }
        assertTrue((System.nanoTime() - started) / 1_000_000 < 2000, "must reject immediately")
    }

    @Test
    fun revisionsIncreaseByOneAndEveryWriteUsesAFreshNonce() {
        val store = InMemoryVaultStore()
        val manager = manager(store)
        val session = manager.create(PIN.toCharArray())
        val files = mutableListOf(store.read()!!)
        session.add(entry(1)); manager.save(session); files += store.read()!!
        manager.save(session); files += store.read()!!
        assertEquals(listOf(1L, 2L, 3L), files.map { VaultFile.peekRevision(it) })
        val nonces = files.map { VaultFile.parse(it, TEST_LIMITS).nonce.toList() }
        assertEquals(3, nonces.toSet().size, "nonce reused across saves")
    }

    @Test
    fun staleOrSkippingWritesAreRejectedAsConflicts() {
        val store = InMemoryVaultStore()
        val manager = manager(store)
        val session = manager.create(PIN.toCharArray())
        val rev1 = store.read()!!
        manager.save(session); manager.save(session) // now revision 3
        val current = store.read()!!
        assertRejects(VaultConflictException::class.java, "rollback to old file") { store.write(rev1, 2, 1) }
        assertRejects(VaultConflictException::class.java, "skip revisions") { store.write(rev1, 5, 3) }
        assertRejects(VaultConflictException::class.java, "creation over existing") { store.write(rev1, 1, null) }
        assertArrayEquals(current, store.read())
    }

    @Test
    fun lostUpdateBetweenTwoSessionsIsDetected() {
        val (store, manager, _) = populated()
        val a = manager.unlockWithPassword(PIN.toCharArray())
        val b = manager.unlockWithPassword(PIN.toCharArray())
        a.add(entry(10)); manager.save(a)
        val afterA = store.read()!!
        b.add(entry(11))
        assertRejects(VaultConflictException::class.java, "second writer") { manager.save(b) }
        assertArrayEquals(afterA, store.read())
    }

    @Test
    fun unlockingWithoutAVaultFails() {
        assertRejects(VaultNotFoundException::class.java, "no vault") { manager().unlockWithPassword(PIN.toCharArray()) }
    }

    @Test
    fun externalKeySlotUnlocksWithoutThePin() {
        val kek = AesGcm.generateKey()
        val store = InMemoryVaultStore()
        val manager = manager(store)
        val session = manager.create(PIN.toCharArray(), AesGcmKeyWrapper(kek))
        session.add(entry(1)); manager.save(session); session.lock()
        assertEquals(1, manager.unlockWithKey(AesGcmKeyWrapper(kek)).entries().size)
        assertRejects(AuthenticationFailedException::class.java, "wrong kek") { manager.unlockWithKey(AesGcmKeyWrapper(AesGcm.generateKey())) }
        assertEquals(1, manager.unlockWithPassword(PIN.toCharArray()).entries().size)
        val pinOnly = manager()
        pinOnly.create(PIN.toCharArray())
        assertRejects(VaultFormatException::class.java, "no external slot") { pinOnly.unlockWithKey(AesGcmKeyWrapper(kek)) }
    }

    @Test
    fun slotsCannotBeTransplantedBetweenVaults() {
        val a = InMemoryVaultStore().also { manager(it).create(PIN.toCharArray()) }
        val b = InMemoryVaultStore().also { manager(it).create(PIN.toCharArray()) }
        val slotA = VaultFile.parse(a.read()!!, TEST_LIMITS).slot(VaultFile.SLOT_PASSWORD)!!
        val vaultIdB = VaultFile.parse(b.read()!!, TEST_LIMITS).vaultId
        assertRejects(AuthenticationFailedException::class.java, "slot moved to another vault") {
            VaultFile.unwrapWithPassword(slotA, PIN.toCharArray(), vaultIdB, TEST_LIMITS)
        }
    }

    @Test
    fun rotatingCredentialsInvalidatesTheOldPinKeyAndDek() {
        val kek = AesGcm.generateKey()
        val store = InMemoryVaultStore()
        val manager = manager(store)
        val session = manager.create(PIN.toCharArray(), AesGcmKeyWrapper(kek))
        session.add(entry(1)); manager.save(session)
        val oldFile = store.read()!!
        val oldDek = session.dekReferenceForTests!!.copyOf()

        manager.rotateCredentials(session, "135790".toCharArray(), externalWrapper = null)
        assertNotEquals(oldDek.toList(), session.dekReferenceForTests!!.toList(), "DEK must change")
        session.lock()

        assertRejects(AuthenticationFailedException::class.java, "old pin") { manager.unlockWithPassword(PIN.toCharArray()) }
        assertRejects(VaultFormatException::class.java, "old external slot is gone") { manager.unlockWithKey(AesGcmKeyWrapper(kek)) }
        val reopened = manager.unlockWithPassword("135790".toCharArray())
        assertEquals(1, reopened.entries().size)
        assertEquals(3L, reopened.revision)
        // the old DEK cannot open the new file's payload
        val parsed = VaultFile.parse(store.read()!!, TEST_LIMITS)
        assertRejects(AuthenticationFailedException::class.java, "old DEK vs new file") { AesGcm.decrypt(oldDek, parsed.nonce, parsed.ciphertextAndTag, parsed.aad) }
        // while the old file still opens with the old PIN (it is simply an older revision a store would refuse to restore)
        assertEquals(1, manager(InMemoryVaultStore().also { it.pokeForTests(oldFile) }).unlockWithPassword(PIN.toCharArray()).entries().size)
    }

    @Test
    fun savedHotpCountersAndMetadataSurviveLockAndUnlock() {
        val manager = manager()
        val session = manager.create(PIN.toCharArray())
        val hotp = entry(5, type = dev.patronhubdevs.authenticator.core.otp.OtpType.HOTP, counter = 41, favorite = true, category = "Bank")
        session.add(hotp)
        session.advanceHotpCounter(hotp.id)
        manager.save(session); session.lock()
        val loaded = manager.unlockWithPassword(PIN.toCharArray()).entries().single()
        assertEquals(42L, loaded.parameters.counter)
        assertTrue(loaded.favorite)
        assertEquals("Bank", loaded.category)
    }

    @Test
    fun largeVaultRoundTrips() {
        val manager = manager()
        val session = manager.create(PIN.toCharArray())
        repeat(300) { session.add(entry(it + 1)) }
        manager.save(session); session.lock()
        assertEquals(300, manager.unlockWithPassword(PIN.toCharArray()).entries().size)
    }
}
