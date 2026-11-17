package dev.patronhubdevs.authenticator.core.vault

import dev.patronhubdevs.authenticator.core.crypto.AuthenticationFailedException
import dev.patronhubdevs.authenticator.core.otp.Base32
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class VaultSecurityTest {

    private val b32 = Base32.encode(secretBytes(1))

    private fun assertClean(text: String, what: String) {
        for (needle in listOf(b32, b32.lowercase(), PIN, String(secretBytes(1), Charsets.ISO_8859_1))) assertFalse(text.contains(needle), "$what leaks '$needle'")
    }

    @Test
    fun noToStringExposesSecretsOrCredentials() {
        val m = manager()
        val s = m.create(PIN.toCharArray())
        val e = entry(1)
        s.add(e); m.save(s)
        val backup = m.exportBackup(s, "backup-passphrase-1".toCharArray())
        val preview = (m.previewRestore(s, backup, "backup-passphrase-1".toCharArray()) as RestorePreviewResult.Success)
        for ((what, text) in listOf(
            "VaultEntry" to e.toString(), "VaultSession" to s.toString(), "entries list" to s.entries().toString(),
            "AddResult" to s.add(entry(1)).toString(), "preview result" to preview.toString(), "lockout" to LockoutState(3, 5).toString(),
        )) assertClean(text, what)
    }

    @Test
    fun exceptionsAreDetailFree() {
        val m = manager(InMemoryVaultStore().also { it.pokeForTests("garbage".toByteArray()) })
        val failures = listOf(
            runCatching { m.unlockWithPassword(PIN.toCharArray()) }.exceptionOrNull()!!,
            runCatching { manager().also { it.create(PIN.toCharArray()) }.unlockWithPassword("wrong-pin".toCharArray()) }.exceptionOrNull()!!,
            runCatching { PayloadCodec.decode(ByteArray(30)) }.exceptionOrNull()!!,
            VaultLockedException(), VaultConflictException(), VaultAlreadyExistsException(), LockedOutException(42),
        )
        for (f in failures) {
            assertClean(f.message.orEmpty(), f::class.simpleName.orEmpty())
            assertTrue(f.cause == null, "no wrapped cause: ${f::class.simpleName}")
        }
        assertTrue(failures[1] is AuthenticationFailedException)
        assertEquals("invalid vault data", failures[0].message)
    }

    @Test
    fun unauthorizedAccessYieldsNothing() {
        val store = InMemoryVaultStore()
        val m = manager(store)
        m.create(PIN.toCharArray()).also { it.add(entry(1)); m.save(it); it.lock() }
        // Guessing never produces a session; a locked session exposes no data and handed-out secrets are dead.
        val guesses = (0 until 40).map { "%06d".format(it * 7919 % 1_000_000) }.filter { it != PIN }
        for (g in guesses) assertTrue(runCatching { m.unlockWithPassword(g.toCharArray()) }.exceptionOrNull() is AuthenticationFailedException)
        val s = m.unlockWithPassword(PIN.toCharArray())
        val leaked = s.entries().single()
        s.lock()
        assertRejects(VaultLockedException::class.java, "entries after lock") { s.entries() }
        assertRejects(IllegalStateException::class.java, "stolen entry after lock") { leaked.parameters.secret.copyBytes() }
        assertEquals(null, s.dekReferenceForTests)
    }

    @Test
    fun mainSourcesNeverLogAndOnlyTheStoreTouchesFiles() {
        val noLogging = listOf("println(", "print(", "printStackTrace", "System.out", "System.err", "java.util.logging", "android.util.Log", "SharedPreferences")
        val fileApis = listOf("java.io.File", "FileOutputStream", "FileWriter", "Files.write", "createTempFile", "java.nio.file")
        val weakCrypto = listOf("java.util.Random", "kotlin.random.Random", "Math.random", "AES/ECB", "AES/CBC", "MD5", "SHA-1")
        for (file in mainSources()) {
            val text = file.readText()
            for (t in noLogging + weakCrypto) assertFalse(text.contains(t), "${file.name} contains '$t'")
            if (file.name != "VaultStore.kt") for (t in fileApis) assertFalse(text.contains(t), "${file.name} must not do file I/O ('$t')")
        }
    }
}
