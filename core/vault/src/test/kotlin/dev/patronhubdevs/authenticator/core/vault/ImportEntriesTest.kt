package dev.patronhubdevs.authenticator.core.vault

import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class ImportEntriesTest {
    @Test
    fun importMergesSkipsDuplicatesPersistsAndNeverRemovesAnything() {
        val m = manager(); val s = m.create(PIN.toCharArray()); s.add(entry(1, issuer = "Mine")); m.save(s)
        val incoming = listOf(entry(1, issuer = "Same secret"), entry(2), entry(3), entry(3, issuer = "dup inside file"))
        assertEquals(2, m.previewImport(s, incoming).newEntries); assertEquals(2, m.previewImport(s, incoming).duplicates)
        val r = m.importEntries(s, incoming) as ImportResult.Imported
        assertEquals(2, r.added); assertEquals(2, r.skippedDuplicates)
        assertTrue(incoming[0].parameters.secret.isClosed && incoming[3].parameters.secret.isClosed, "skipped secrets wiped")
        assertFalse(incoming[1].parameters.secret.isClosed, "imported entries belong to the session")
        s.lock()
        val reopened = m.unlockWithPassword(PIN.toCharArray()).entries()
        assertEquals(3, reopened.size); assertTrue(reopened.any { it.issuer == "Mine" })
    }

    @Test
    fun aFailedImportChangesNothingAndCanBeRetried() {
        val flaky = FlakyStore(); val m = manager(flaky); val s = m.create(PIN.toCharArray()); s.add(entry(1)); m.save(s)
        val before = flaky.read()!!
        val incoming = listOf(entry(2), entry(3))
        flaky.failWrites = true
        assertEquals(ImportResult.Failure(RestoreFailure.WRITE_FAILED), m.importEntries(s, incoming))
        assertArrayEquals(before, flaky.read()); assertEquals(1, s.entries().size); assertFalse(incoming[0].parameters.secret.isClosed)
        flaky.failWrites = false
        assertEquals(2, (m.importEntries(s, incoming) as ImportResult.Imported).added)
    }

    @Test
    fun idsAreMadeUniqueAndLockedSessionsAreRefused() {
        val m = manager(); val s = m.create(PIN.toCharArray()); val e = entry(1); s.add(e); m.save(s)
        val clash = entry(2, id = e.id); val clash2 = entry(3, id = e.id)
        m.importEntries(s, listOf(clash, clash2))
        assertEquals(3, s.entries().map { it.id }.toSet().size)
        s.lock(); assertEquals(ImportResult.Failure(RestoreFailure.VAULT_LOCKED), m.importEntries(s, listOf(entry(9))))
    }

    @Test
    fun importingOnlyDuplicatesWritesNothing() {
        val m = manager(); val s = m.create(PIN.toCharArray()); s.add(entry(1)); m.save(s)
        val rev = s.revision
        assertEquals(0, (m.importEntries(s, listOf(entry(1))) as ImportResult.Imported).added)
        assertEquals(rev, s.revision)
    }
}
