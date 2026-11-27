package dev.patronhubdevs.authenticator.core.vault

import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

/**
 * F-02 regression suite: a lock (UI thread) racing any vault write must never commit a partially or zero-key encrypted vault, never overwrite
 * a newer revision, and never lose data that was already committed. Races are driven deterministically through [VaultWriteHooks]
 * (lock at an exact pipeline point) and, for real threads, through latches — no timing-dependent sleeps.
 */
class VaultConcurrencyTest {
    private val newPin = "135792468"

    private enum class Point { AFTER_SNAPSHOT, BEFORE_STORE_WRITE, AFTER_STORE_WRITE }

    private fun lockAt(point: Point, session: () -> VaultSession, seen: AtomicReference<WriteSnapshot>? = null) = object : VaultWriteHooks {
        override fun afterSnapshot(snapshot: WriteSnapshot) { seen?.set(snapshot); if (point == Point.AFTER_SNAPSHOT) session().lock() }
        override fun beforeStoreWrite(snapshot: WriteSnapshot) { if (point == Point.BEFORE_STORE_WRITE) session().lock() }
        override fun afterStoreWrite(snapshot: WriteSnapshot) { if (point == Point.AFTER_STORE_WRITE) session().lock() }
    }

    private fun reopen(m: VaultManager, pin: String = PIN): List<VaultEntry> = m.unlockWithPassword(pin.toCharArray()).let { s -> s.entries().also { s.lock() } }

    /** Secret bytes of the reopened vault, captured BEFORE the reopened session is locked (lock closes secrets). */
    private fun reopenSecrets(m: VaultManager): Set<List<Byte>> =
        m.unlockWithPassword(PIN.toCharArray()).let { s -> s.entries().map { it.parameters.secret.copyBytes().toList() }.toSet().also { s.lock() } }

    private fun backupWith(vararg seeds: Int): ByteArray {
        val other = manager(); val s = other.create(PIN.toCharArray()); seeds.forEach { s.add(entry(it)) }; other.save(s)
        return other.exportBackup(s, "backup-pass".toCharArray()).also { s.lock() }
    }

    @Test
    fun lockDuringEncryptionNeverSealsTheVaultUnderAWipedKey() {
        val m = manager(); val s = m.create(PIN.toCharArray()); val e = entry(1); s.add(e)
        val sessionKey = s.dekReferenceForTests!!
        val seen = AtomicReference<WriteSnapshot>()
        m.hooks = lockAt(Point.AFTER_SNAPSHOT, { s }, seen)
        m.save(s) // the snapshot (private key copy) was taken before the lock: a complete revision is written
        assertTrue(s.isLocked); assertTrue(sessionKey.all { it == 0.toByte() }, "the session key itself was wiped immediately")
        assertTrue(seen.get().dek.all { it == 0.toByte() } && seen.get().payload.all { it == 0.toByte() }, "the operation's private copies were wiped after use")
        m.hooks = VaultWriteHooks.NONE
        assertEquals(listOf(e.id), reopen(m).map { it.id }, "vault opens with the PIN and contains the saved entry")
    }

    @Test
    fun lockAtEveryPointOfASaveLeavesAReadableVault() {
        for (point in Point.entries) {
            val m = manager(); val s = m.create(PIN.toCharArray()); val e = entry(2); s.add(e)
            m.hooks = lockAt(point, { s })
            m.save(s)
            m.hooks = VaultWriteHooks.NONE
            assertEquals(listOf(e.id), reopen(m).map { it.id }, "$point")
            assertTrue(s.isLocked, "$point")
        }
    }

    @Test
    fun anOperationStartedAfterLockIsRejectedBeforeAnythingIsWritten() {
        val store = InMemoryVaultStore(); val m = manager(store); val s = m.create(PIN.toCharArray()); s.add(entry(3)); m.save(s)
        val before = store.read()!!
        s.lock()
        assertThrows(VaultLockedException::class.java) { m.save(s) }
        assertThrows(VaultLockedException::class.java) { m.exportBackup(s, "pw-123456".toCharArray()) }
        assertThrows(VaultLockedException::class.java) { m.installExternalSlot(s, AesGcmKeyWrapper(ByteArray(32) { 7 })) }
        assertThrows(VaultLockedException::class.java) { m.rotateCredentials(s, newPin.toCharArray()) }
        assertEquals(RestoreFailure.VAULT_LOCKED, (m.restore(s, backupWith(4), "backup-pass".toCharArray(), RestoreMode.MERGE) as RestoreResult.Failure).reason)
        assertEquals(ImportResult.Failure(RestoreFailure.VAULT_LOCKED), m.importEntries(s, listOf(entry(5))))
        assertArrayEquals(before, store.read(), "store untouched")
    }

    @Test
    fun sessionKeyInvalidationIsImmediateAndFinal() {
        val m = manager(); val s = m.create(PIN.toCharArray()); s.add(entry(6))
        val key = s.dekReferenceForTests!!; val secret = s.entries().single().parameters.secret
        s.lock()
        assertTrue(key.all { it == 0.toByte() }); assertNull(s.dekReferenceForTests); assertTrue(secret.isClosed)
        assertThrows(VaultLockedException::class.java) { s.snapshotForWrite() }
        assertThrows(VaultLockedException::class.java) { s.entries() }
        assertThrows(IllegalStateException::class.java) { VaultManager.requireUsableKey(ByteArray(32)) }
    }

    @Test
    fun realThreadsLockWhileASaveIsInFlightWithoutWaitingOrCorrupting() {
        val m = manager(); val s = m.create(PIN.toCharArray()); val e = entry(7); s.add(e)
        val snapshotTaken = CountDownLatch(1); val release = CountDownLatch(1); val failure = AtomicReference<Throwable?>()
        m.hooks = object : VaultWriteHooks {
            override fun afterSnapshot(snapshot: WriteSnapshot) { snapshotTaken.countDown(); release.await(10, TimeUnit.SECONDS) }
        }
        val saver = Thread { try { m.save(s) } catch (t: Throwable) { failure.set(t) } }.apply { start() }
        assertTrue(snapshotTaken.await(10, TimeUnit.SECONDS))
        s.lock() // UI thread: returns immediately although the save holds the write lock and is mid-pipeline
        assertTrue(s.isLocked && saver.isAlive, "lock did not wait for the in-flight save")
        release.countDown(); saver.join(10_000)
        assertNull(failure.get())
        m.hooks = VaultWriteHooks.NONE
        assertEquals(listOf(e.id), reopen(m).map { it.id })
    }

    @Test
    fun concurrentRestoreAndLockInEveryPhase() {
        for (mode in RestoreMode.entries) {
            // a) lock while the backup KDF runs: rejected, nothing written, decrypted secrets wiped
            run {
                val store = InMemoryVaultStore(); val m = manager(store); val s = m.create(PIN.toCharArray()); s.add(entry(1)); m.save(s)
                val before = store.read()!!
                val confirmation = if (mode == RestoreMode.REPLACE) RestoreConfirmation.forReplacing(s) else null
                m.hooks = object : VaultWriteHooks { override fun afterBackupDecoded() = s.lock() }
                val r = m.restore(s, backupWith(10, 11), "backup-pass".toCharArray(), mode, confirmation)
                assertEquals(RestoreResult.Failure(RestoreFailure.VAULT_LOCKED).reason, (r as RestoreResult.Failure).reason, "$mode during KDF")
                assertArrayEquals(before, store.read())
            }
            // b) lock after the snapshot / around the store write: the restore is stored completely; the locked session takes nothing
            for (point in Point.entries) {
                val m = manager(); val s = m.create(PIN.toCharArray()); val mine = entry(1); s.add(mine); m.save(s)
                val confirmation = if (mode == RestoreMode.REPLACE) RestoreConfirmation.forReplacing(s) else null
                m.hooks = lockAt(point, { s })
                assertTrue(m.restore(s, backupWith(10, 11), "backup-pass".toCharArray(), mode, confirmation) is RestoreResult.Restored, "$mode $point")
                m.hooks = VaultWriteHooks.NONE
                val ids = reopenSecrets(m)
                val expected = (if (mode == RestoreMode.MERGE) listOf(1, 10, 11) else listOf(10, 11)).map { secretBytes(it).toList() }.toSet()
                assertEquals(expected, ids, "$mode $point")
            }
        }
    }

    @Test
    fun interruptedOperationsLeaveTheStoredVaultAndSessionIntact() {
        val store = FlakyStore(); val m = manager(store); val s = m.create(PIN.toCharArray()); s.add(entry(1)); m.save(s)
        val before = store.read()!!; val rev = s.revision
        s.add(entry(2))
        store.failWrites = true
        assertThrows(java.io.IOException::class.java) { m.save(s) }
        assertEquals(RestoreFailure.WRITE_FAILED, (m.restore(s, backupWith(20), "backup-pass".toCharArray(), RestoreMode.MERGE) as RestoreResult.Failure).reason)
        assertEquals(ImportResult.Failure(RestoreFailure.WRITE_FAILED), m.importEntries(s, listOf(entry(21))))
        // a crash-like exception inside the pipeline (after the snapshot, before the write)
        store.failWrites = false
        m.hooks = object : VaultWriteHooks { override fun beforeStoreWrite(snapshot: WriteSnapshot) = throw IllegalStateException("simulated crash") }
        assertThrows(IllegalStateException::class.java) { m.save(s) }
        m.hooks = VaultWriteHooks.NONE
        assertArrayEquals(before, store.read(), "nothing partial was stored")
        assertEquals(rev, s.revision); assertTrue(s.isDirty); assertEquals(2, s.entries().size)
        m.save(s); assertEquals(rev + 1, s.revision); assertFalse(s.isDirty)
        s.lock(); assertEquals(2, reopen(m).size)
    }

    @Test
    fun concurrentSavesAreSerialisedAndRevisionsStayConsistent() {
        val m = manager(); val s = m.create(PIN.toCharArray())
        val start = CountDownLatch(1); val failures = java.util.concurrent.ConcurrentLinkedQueue<Throwable>()
        val threads = (0 until 4).map { t ->
            Thread {
                start.await()
                repeat(25) { i -> try { s.add(entry(1000 + t * 100 + i)); m.save(s) } catch (e: Throwable) { failures += e } }
            }.apply { start() }
        }
        start.countDown(); threads.forEach { it.join(60_000) }
        assertTrue(failures.isEmpty(), "no conflicts or corruption: $failures")
        assertEquals(1L + 100, s.revision, "exactly one revision per save")
        assertFalse(s.isDirty)
        s.lock()
        val reopened = m.unlockWithPassword(PIN.toCharArray())
        assertEquals(101L, reopened.revision); assertEquals(100, reopened.entries().size)
    }

    @Test
    fun aStaleSessionCanNeverOverwriteANewerRevision() {
        val store = InMemoryVaultStore(); val m = manager(store); val a = m.create(PIN.toCharArray()); a.lock()
        val s1 = m.unlockWithPassword(PIN.toCharArray()); val s2 = m.unlockWithPassword(PIN.toCharArray())
        s1.add(entry(1)); m.save(s1)
        s2.add(entry(2))
        assertThrows(VaultConflictException::class.java) { m.save(s2) }
        s1.lock(); s2.lock()
        assertEquals(setOf(secretBytes(1).toList()), reopenSecrets(m))
    }

    @Test
    fun editsMadeWhileAWriteIsInFlightAreKeptAndStayDirty() {
        val m = manager(); val s = m.create(PIN.toCharArray()); s.add(entry(1))
        m.hooks = object : VaultWriteHooks { override fun afterSnapshot(snapshot: WriteSnapshot) { if (s.entries().size == 1) s.add(entry(2)) } }
        m.save(s)
        assertTrue(s.isDirty); assertEquals(2, s.entries().size)
        m.importEntries(s, listOf(entry(3)))   // a structural commit must not drop the late addition either
        assertEquals(3, s.entries().size)
        m.hooks = VaultWriteHooks.NONE
        m.save(s); s.lock()
        assertEquals(3, reopen(m).size)
    }

    /** Every write operation × every lock point (or none): the stored vault always opens and decodes; nothing half-written. */
    @Test
    fun noCorruptedVaultAfterAnyOperationOrdering() {
        val ops: Map<String, (VaultManager, VaultSession) -> Unit> = mapOf(
            "save" to { m, s -> s.add(entry(50)); m.save(s) },
            "rotate" to { m, s -> m.rotateCredentials(s, newPin.toCharArray()) },
            "installExternal" to { m, s -> m.installExternalSlot(s, AesGcmKeyWrapper(ByteArray(32) { 9 })) },
            "removeExternal" to { m, s -> m.removeExternalSlot(s) },
            "restoreMerge" to { m, s -> m.restore(s, backupWith(60), "backup-pass".toCharArray(), RestoreMode.MERGE) },
            "restoreReplace" to { m, s -> m.restore(s, backupWith(61), "backup-pass".toCharArray(), RestoreMode.REPLACE, RestoreConfirmation.forReplacing(s)) },
            "import" to { m, s -> m.importEntries(s, listOf(entry(70))) },
            "export" to { m, s -> m.exportBackup(s, "pw-123456".toCharArray()) },
        )
        for ((name, op) in ops) for (point in listOf<Point?>(null) + Point.entries) {
            val m = manager(); val s = m.create(PIN.toCharArray(), AesGcmKeyWrapper(ByteArray(32) { 9 })); s.add(entry(1)); m.save(s)
            if (point != null) m.hooks = lockAt(point, { s })
            try { op(m, s) } catch (_: VaultLockedException) { /* rejected before writing: acceptable */ }
            m.hooks = VaultWriteHooks.NONE
            val opened = runCatching { m.unlockWithPassword(PIN.toCharArray()) }.recoverCatching { m.unlockWithPassword(newPin.toCharArray()) }
            assertTrue(opened.isSuccess, "$name @ $point: vault must open with the old or new PIN (${opened.exceptionOrNull()})")
            val reopened = opened.getOrThrow()
            assertTrue(reopened.entries().isNotEmpty(), "$name @ $point: payload decodes")
            reopened.lock(); s.lock()
        }
    }
}
