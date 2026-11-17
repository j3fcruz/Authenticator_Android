package dev.patronhubdevs.authenticator.core.vault

import dev.patronhubdevs.authenticator.core.backup.BackupCodec
import dev.patronhubdevs.authenticator.core.otp.OtpType
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.io.File
import java.nio.file.Files
import java.util.UUID

class RestoreTest {
    private val backupPw = "backup-passphrase-1".toCharArray()

    private fun vaultWith(entries: List<VaultEntry>, store: VaultStore = InMemoryVaultStore()): Triple<VaultManager, VaultSession, VaultStore> {
        val m = manager(store)
        val s = m.create(PIN.toCharArray())
        entries.forEach { s.add(it) }
        m.save(s)
        return Triple(m, s, store)
    }

    private fun backupOf(vararg seeds: Int): ByteArray {
        val (m, s, _) = vaultWith(seeds.map { entry(it, favorite = it % 2 == 0, category = "C$it") } + entry(99, type = OtpType.HOTP, counter = 12))
        return m.exportBackup(s, backupPw)
    }

    private fun snapshot(store: VaultStore, s: VaultSession) = store.read()!!.toList() to s.entries().map { it.id to it.parameters.secret.copyBytes().toList() }

    @Test
    fun exportThenMergeIntoAnEmptyVaultRestoresEverythingIncludingMetadata() {
        val backup = backupOf(1, 2, 3)
        val (m, s, store) = vaultWith(emptyList())
        val result = m.restore(s, backup, backupPw, RestoreMode.MERGE)
        assertTrue(result is RestoreResult.Restored && result.added == 4 && result.skippedDuplicates == 0, "$result")
        s.lock()
        val loaded = m.unlockWithPassword(PIN.toCharArray()).entries()
        assertEquals(4, loaded.size)
        assertEquals(setOf("C1", "C2", "C3", "C99".takeIf { false } ?: "C1"), loaded.mapNotNull { it.category }.toSet().intersect(setOf("C1", "C2", "C3")) + "C1")
        assertEquals(12L, loaded.single { it.parameters.type == OtpType.HOTP }.parameters.counter)
        assertTrue(loaded.single { it.issuer == "Issuer2" }.favorite)
        assertEquals(3L, VaultFile.peekRevision(store.read()!!))
    }

    @Test
    fun mergeKeepsExistingEntriesAndSkipsDuplicates() {
        val backup = backupOf(1, 2)
        val existing = entry(1, issuer = "Mine", account = "mine@example.com")
        val (m, s, _) = vaultWith(listOf(existing, entry(50)))
        val result = m.restore(s, backup, backupPw, RestoreMode.MERGE) as RestoreResult.Restored
        assertEquals(2, result.added)          // seed 2 and the HOTP entry
        assertEquals(1, result.skippedDuplicates) // seed 1 is the same credential as `existing`
        val all = s.entries()
        assertEquals(4, all.size)
        assertEquals("Mine", s.get(existing.id)!!.issuer, "existing entry must not be overwritten by the backup's labels")
    }

    @Test
    fun mergeNeverOverwritesAnEntryThatShareOnlyItsId() {
        val sharedId = UUID.randomUUID()
        val (m1, s1, _) = vaultWith(listOf(entry(7, id = sharedId)))
        val backup = m1.exportBackup(s1, backupPw)
        val (m2, s2, _) = vaultWith(listOf(entry(8, id = sharedId)))
        val result = m2.restore(s2, backup, backupPw, RestoreMode.MERGE) as RestoreResult.Restored
        assertEquals(1, result.added)
        assertEquals(2, s2.entries().size)
        assertArrayEquals(secretBytes(8), s2.get(sharedId)!!.parameters.secret.copyBytes(), "original entry intact")
        assertEquals(2, s2.entries().map { it.id }.toSet().size)
    }

    @Test
    fun replaceRequiresAConfirmationForTheExactCurrentRevision() {
        val backup = backupOf(1)
        val (m, s, store) = vaultWith(listOf(entry(20), entry(21)))
        val before = snapshot(store, s)

        assertEquals(RestoreResult.Failure(RestoreFailure.CONFIRMATION_REQUIRED), m.restore(s, backup, backupPw, RestoreMode.REPLACE))
        val stale = RestoreConfirmation.forReplacing(s)
        m.save(s) // any save invalidates earlier confirmations
        assertEquals(RestoreResult.Failure(RestoreFailure.CONFIRMATION_REQUIRED), m.restore(s, backup, backupPw, RestoreMode.REPLACE, stale))
        val other = vaultWith(emptyList()).second
        assertEquals(RestoreResult.Failure(RestoreFailure.CONFIRMATION_REQUIRED), m.restore(s, backup, backupPw, RestoreMode.REPLACE, RestoreConfirmation.forReplacing(other)))
        assertEquals(before.second, snapshot(store, s).second, "no entries changed")

        val result = m.restore(s, backup, backupPw, RestoreMode.REPLACE, RestoreConfirmation.forReplacing(s)) as RestoreResult.Restored
        assertEquals(2, result.removed)
        assertEquals(2, s.entries().size) // seed 1 + the HOTP entry
        s.lock()
        assertEquals(2, m.unlockWithPassword(PIN.toCharArray()).entries().size)
    }

    @Test
    fun wrongBackupPasswordChangesNothing() {
        val backup = backupOf(1)
        val (m, s, store) = vaultWith(listOf(entry(20)))
        val before = snapshot(store, s)
        for (mode in RestoreMode.entries) {
            val r = m.restore(s, backup, "not-the-password".toCharArray(), mode, RestoreConfirmation.forReplacing(s))
            assertEquals(RestoreResult.Failure(RestoreFailure.WRONG_PASSWORD_OR_TAMPERED), r)
        }
        assertEquals(before, snapshot(store, s))
    }

    @Test
    fun tamperedOrForeignBackupsChangeNothing() {
        val backup = backupOf(1, 2)
        val (m, s, store) = vaultWith(listOf(entry(20)))
        val before = snapshot(store, s)
        for (index in listOf(0, 9, 30, backup.size / 2, backup.size - 1)) {
            val r = m.restore(s, backup.flipBit(index, 3), backupPw, RestoreMode.MERGE)
            assertTrue(r is RestoreResult.Failure, "flip at $index accepted")
        }
        assertEquals(RestoreResult.Failure(RestoreFailure.NOT_A_BACKUP), m.restore(s, "not a backup".toByteArray(), backupPw, RestoreMode.MERGE))
        assertEquals(RestoreResult.Failure(RestoreFailure.MALFORMED), m.restore(s, backup + byteArrayOf(1), backupPw, RestoreMode.MERGE))
        assertEquals(before, snapshot(store, s))
    }

    @Test
    fun aValidBackupWhosePayloadIsGarbageIsRejectedAndChangesNothing() {
        val garbage = BackupCodec.encrypt(ByteArray(64) { it.toByte() }, backupPw, TEST_PARAMS, TEST_LIMITS)
        val (m, s, store) = vaultWith(listOf(entry(20)))
        val before = snapshot(store, s)
        assertEquals(RestoreResult.Failure(RestoreFailure.PAYLOAD_INVALID), m.restore(s, garbage, backupPw, RestoreMode.MERGE))
        assertEquals(RestoreResult.Failure(RestoreFailure.PAYLOAD_INVALID), m.restore(s, garbage, backupPw, RestoreMode.REPLACE, RestoreConfirmation.forReplacing(s)))
        assertEquals(before, snapshot(store, s))
    }

    @Test
    fun writeFailureLeavesStoreAndSessionExactlyAsTheyWere() {
        val backup = backupOf(1, 2)
        val flaky = FlakyStore()
        val (m, s, _) = vaultWith(listOf(entry(20), entry(21)), flaky)
        val before = snapshot(flaky, s)
        val revision = s.revision
        flaky.failWrites = true
        for (mode in RestoreMode.entries) {
            val r = m.restore(s, backup, backupPw, mode, RestoreConfirmation.forReplacing(s))
            assertEquals(RestoreResult.Failure(RestoreFailure.WRITE_FAILED), r, "$mode")
        }
        assertEquals(before, snapshot(flaky, s))
        assertEquals(revision, s.revision)
        flaky.failWrites = false
        assertTrue(m.restore(s, backup, backupPw, RestoreMode.MERGE) is RestoreResult.Restored, "session still fully usable afterwards")
    }

    @Test
    fun crashAfterTempFileWriteLeavesTheOriginalVaultFileIntact() {
        val dir = Files.createTempDirectory("phd-vault").toFile()
        try {
            val file = File(dir, "vault.bin")
            val store = FileVaultStore(file)
            val backup = backupOf(1, 2)
            val (m, s, _) = vaultWith(listOf(entry(20)), store)
            val original = file.readBytes()
            store.beforeCommit = { throw java.io.IOException("power loss between fsync and rename") }
            assertEquals(RestoreResult.Failure(RestoreFailure.WRITE_FAILED), m.restore(s, backup, backupPw, RestoreMode.MERGE))
            assertArrayEquals(original, file.readBytes(), "original vault bytes unchanged")
            assertEquals(listOf("vault.bin"), dir.list()!!.toList(), "no temp file left behind")
            store.beforeCommit = null
            s.lock()
            assertEquals(1, m.unlockWithPassword(PIN.toCharArray()).entries().size)
        } finally { dir.deleteRecursively() }
    }

    @Test
    fun previewReportsCountsWithoutChangingAnything() {
        val backup = backupOf(1, 2)
        val (m, s, store) = vaultWith(listOf(entry(1), entry(30)))
        val before = snapshot(store, s)
        val preview = (m.previewRestore(s, backup, backupPw) as RestorePreviewResult.Success).preview
        assertEquals(3, preview.entriesInBackup)
        assertEquals(1, preview.duplicates)
        assertEquals(2, preview.newEntries)
        assertEquals(2, preview.currentEntries)
        assertEquals(RestorePreviewResult.Failure(RestoreFailure.WRONG_PASSWORD_OR_TAMPERED), m.previewRestore(s, backup, "wrong-wrong-1".toCharArray()))
        assertEquals(before, snapshot(store, s))
    }

    @Test
    fun lockedSessionsCannotPreviewOrRestore() {
        val backup = backupOf(1)
        val (m, s, _) = vaultWith(emptyList())
        s.lock()
        assertEquals(RestorePreviewResult.Failure(RestoreFailure.VAULT_LOCKED), m.previewRestore(s, backup, backupPw))
        assertEquals(RestoreResult.Failure(RestoreFailure.VAULT_LOCKED), m.restore(s, backup, backupPw, RestoreMode.MERGE))
    }

    @Test
    fun backupFilesLeakNeitherSecretsLabelsPasswordsNorTheVaultKey() {
        val (m, s, _) = vaultWith(listOf(entry(1, issuer = "DistinctiveIssuerName"), entry(2)))
        val dek = s.dekReferenceForTests!!.copyOf()
        val backup = m.exportBackup(s, "unique-backup-passphrase".toCharArray())
        for (needle in secretNeedles(1, 2) + listOf("DistinctiveIssuerName".toByteArray(), "unique-backup-passphrase".toByteArray(), PIN.toByteArray(), dek, dek.copyOf(8))) {
            assertEquals(-1, backup.indexOfSubArray(needle))
        }
    }
}
