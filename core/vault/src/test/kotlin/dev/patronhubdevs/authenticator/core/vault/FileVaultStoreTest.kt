package dev.patronhubdevs.authenticator.core.vault

import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.io.File
import java.nio.file.Files

class FileVaultStoreTest {
    private inline fun withDir(block: (File) -> Unit) {
        val dir = Files.createTempDirectory("phd-store").toFile()
        try { block(dir) } finally { dir.deleteRecursively() }
    }

    @Test
    fun missingFileReadsAsNull() = withDir { assertNull(FileVaultStore(File(it, "v.bin")).read()) }

    @Test
    fun fullLifecycleSurvivesReopeningTheStore() = withDir { dir ->
        val file = File(dir, "v.bin")
        val m1 = manager(FileVaultStore(file))
        val s = m1.create(PIN.toCharArray())
        s.add(entry(1)); s.add(entry(2)); m1.save(s); s.lock()

        val reopened = manager(FileVaultStore(file)) // fresh objects, same file
        assertEquals(2, reopened.unlockWithPassword(PIN.toCharArray()).entries().size)
        assertEquals(listOf("v.bin"), dir.list()!!.toList())
    }

    @Test
    fun fileOnDiskContainsNoPlaintext() = withDir { dir ->
        val file = File(dir, "v.bin")
        val m = manager(FileVaultStore(file))
        val s = m.create(PIN.toCharArray())
        s.add(entry(1, issuer = "DistinctiveIssuerName")); m.save(s)
        val bytes = file.readBytes()
        for (needle in secretNeedles(1) + listOf("DistinctiveIssuerName".toByteArray(), PIN.toByteArray())) assertEquals(-1, bytes.indexOfSubArray(needle))
    }

    @Test
    fun createRefusesToReplaceAndConflictsAreRejected() = withDir { dir ->
        val file = File(dir, "v.bin")
        val store = FileVaultStore(file)
        val m = manager(store)
        val s = m.create(PIN.toCharArray())
        val original = file.readBytes()
        assertRejects(VaultAlreadyExistsException::class.java, "create over existing") { manager(FileVaultStore(file)).create("other-pin-1".toCharArray()) }
        assertRejects(VaultConflictException::class.java, "stale revision") { store.write(original, 2, 5) }
        assertRejects(VaultConflictException::class.java, "creation over existing") { store.write(original, 1, null) }
        assertArrayEquals(original, file.readBytes())
        m.save(s)
        assertEquals(2L, VaultFile.peekRevision(file.readBytes()))
    }

    @Test
    fun failureBeforeRenameLeavesPreviousVersionAndNoTempFile() = withDir { dir ->
        val file = File(dir, "v.bin")
        val store = FileVaultStore(file)
        val m = manager(store)
        val s = m.create(PIN.toCharArray())
        s.add(entry(1)); m.save(s)
        val committed = file.readBytes()
        s.add(entry(2))
        store.beforeCommit = { throw java.io.IOException("simulated crash") }
        assertRejects(java.io.IOException::class.java, "save with crash") { m.save(s) }
        assertArrayEquals(committed, file.readBytes())
        assertTrue(dir.list()!!.none { it.endsWith(".tmp") })
    }

    @Test
    fun corruptFileIsReportedNotSilentlyReplaced() = withDir { dir ->
        val file = File(dir, "v.bin").also { it.writeBytes("garbage".toByteArray()) }
        val m = manager(FileVaultStore(file))
        assertRejects(VaultFormatException::class.java, "unlock corrupt") { m.unlockWithPassword(PIN.toCharArray()) }
        assertRejects(VaultAlreadyExistsException::class.java, "create must not clobber unreadable data") { m.create(PIN.toCharArray()) }
        assertEquals("garbage", String(file.readBytes()))
    }
}
