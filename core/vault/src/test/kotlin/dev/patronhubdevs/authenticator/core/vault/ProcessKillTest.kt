package dev.patronhubdevs.authenticator.core.vault

import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.io.File
import java.nio.file.Files
import java.util.concurrent.TimeUnit

/** Child process body: opens the vault in [args]`[1]`, performs a save in the requested mode, reports on stdout, then sleeps until killed. */
object KillChild {
    @JvmStatic
    fun main(args: Array<String>) {
        val file = File(args[0])
        val mode = args[1]
        val store = FileVaultStore(file)
        val m = manager(store)
        val s = m.unlockWithPassword(PIN.toCharArray())
        s.add(entry(77, issuer = "AddedByChild", account = "child@example.com"))
        if (mode == "before-rename") {
            store.beforeCommit = { println("READY"); System.out.flush(); Thread.sleep(600_000) }
            m.save(s)
        } else {
            m.save(s)
            println("DONE"); System.out.flush(); Thread.sleep(600_000)
        }
    }
}

/**
 * Real process termination (SIGKILL via destroyForcibly) of a JVM that is in the middle of / just finished persisting the vault.
 * Verifies the on-disk vault is always either the complete old revision or the complete new revision — never torn.
 */
class ProcessKillTest {

    private fun classpath(): String = System.getenv("PHD_TEST_CLASSPATH") ?: System.getProperty("java.class.path")

    private fun runChild(file: File, mode: String, awaitLine: String): Int {
        val java = File(System.getProperty("java.home"), "bin/java").let { if (it.exists()) it else File(System.getProperty("java.home"), "bin/java.exe") }.absolutePath
        val process = ProcessBuilder(java, "-cp", classpath(), "dev.patronhubdevs.authenticator.core.vault.KillChild", file.absolutePath, mode)
            .redirectErrorStream(true).start()
        val reader = process.inputStream.bufferedReader()
        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(60)
        var seen = false
        val log = StringBuilder()
        while (System.nanoTime() < deadline) {
            val line = reader.readLine() ?: break
            log.appendLine(line)
            if (line.trim() == awaitLine) { seen = true; break }
        }
        assertTrue(seen, "child never reported '$awaitLine'. Output:\n$log")
        process.destroyForcibly() // SIGKILL: no shutdown hooks, no finally blocks
        process.waitFor(30, TimeUnit.SECONDS)
        return process.exitValue()
    }

    private fun seedVault(dir: File): File {
        val file = File(dir, "vault.bin")
        val m = manager(FileVaultStore(file))
        val s = m.create(PIN.toCharArray())
        s.add(entry(1)); m.save(s); s.lock()
        return file
    }

    @Test
    fun killBetweenFsyncAndRenameLeavesTheOldVaultCompleteAndUsable() {
        val dir = Files.createTempDirectory("phd-kill").toFile()
        try {
            val file = seedVault(dir)
            val before = file.readBytes()
            val exit = runChild(file, "before-rename", "READY")
            assertTrue(exit != 0, "child must have been killed, exit=$exit")

            assertArrayEquals(before, file.readBytes(), "committed vault bytes must be untouched")
            val m = manager(FileVaultStore(file))
            val s = m.unlockWithPassword(PIN.toCharArray())
            assertEquals(1, s.entries().size)
            assertEquals(2L, s.revision)

            // a stale temp file from the killed writer must not block the next save
            s.add(entry(2)); m.save(s); s.lock()
            assertEquals(2, m.unlockWithPassword(PIN.toCharArray()).entries().size)
            assertTrue(dir.list()!!.none { it.endsWith(".tmp") }, "temp file cleaned by the next successful save")
        } finally { dir.deleteRecursively() }
    }

    @Test
    fun killRightAfterCommitKeepsTheNewRevision() {
        val dir = Files.createTempDirectory("phd-kill").toFile()
        try {
            val file = seedVault(dir)
            runChild(file, "after-commit", "DONE")
            val s = manager(FileVaultStore(file)).unlockWithPassword(PIN.toCharArray())
            assertEquals(3L, s.revision)
            assertEquals(setOf("Issuer1", "AddedByChild"), s.entries().map { it.issuer }.toSet())
        } finally { dir.deleteRecursively() }
    }
}
