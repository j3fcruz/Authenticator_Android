package dev.patronhubdevs.authenticator.core.backup

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class BackupSecurityTest {

    private val secretText = "JBSWY3DPEHPK3PXP"

    @Test
    fun backupFileContainsNeitherPlaintextNorPassword() {
        val payload = """{"issuer":"ACME","secret":"$secretText","pin":"4921"}""".toByteArray()
        val file = backup(payload, password = "unique-Passw0rd-marker")
        for (needle in listOf(secretText.toByteArray(), "ACME".toByteArray(), "issuer".toByteArray(), "secret".toByteArray(), "4921".toByteArray(),
            "unique-Passw0rd-marker".toByteArray(), "Passw0rd".toByteArray(), payload.copyOf(16))) {
            assertEquals(-1, file.indexOfSubArray(needle), "backup leaks '${String(needle)}'")
        }
        // not even a long common run of the payload bytes
        for (start in 0..payload.size - 6) assertEquals(-1, file.indexOfSubArray(payload.copyOfRange(start, start + 6)), "6-byte run of plaintext at $start")
    }

    @Test
    fun resultsAndHeadersNeverPrintSecrets() {
        val file = backup(password = "unique-Passw0rd-marker")
        val success = decrypt(file, "unique-Passw0rd-marker")
        assertEquals("Success(<redacted>)", success.toString())
        val failure = decrypt(file, "unique-Passw0rd-WRONG")
        assertEquals("Failure(error=WRONG_PASSWORD_OR_TAMPERED)", failure.toString())
        val header = (BackupCodec.inspect(file, TEST_LIMITS) as BackupInspection.Valid).header
        for (text in listOf(success.toString(), failure.toString(), header.toString())) {
            assertFalse(text.contains(secretText))
            assertFalse(text.contains("Passw0rd"))
            assertFalse(text.contains("accounts"))
        }
    }

    @Test
    fun wrongPasswordNeverYieldsAnyPlaintext() {
        val file = backup()
        repeat(25) { i ->
            val result = decrypt(file, "wrong-password-$i")
            assertTrue(result is BackupDecryptResult.Failure, "attempt $i")
        }
    }

    @Test
    fun malformedInputNeverThrows() {
        val random = kotlin.random.Random(77)
        val valid = backup()
        repeat(300) {
            val mutated = valid.copyOf(random.nextInt(0, valid.size + 20)).also { copy ->
                repeat(random.nextInt(1, 6)) { if (copy.isNotEmpty()) copy[random.nextInt(copy.size)] = random.nextInt().toByte() }
            }
            val result = runCatching { decrypt(mutated) }
            assertTrue(result.isSuccess, "decrypt threw ${result.exceptionOrNull()}")
            assertTrue(runCatching { BackupCodec.inspect(mutated, TEST_LIMITS) }.isSuccess)
        }
        for (size in listOf(0, 1, 8, 30, 59, 1000)) assertTrue(runCatching { decrypt(random.nextBytes(size)) }.isSuccess)
    }

    @Test
    fun mainSourcesNeverLogOrPersistAnything() {
        val forbidden = listOf(
            "println(", "print(", "printStackTrace", "System.out", "System.err", "java.util.logging", "android.util.Log",
            "FileOutputStream", "FileWriter", "Files.write", "createTempFile", "java.io.File", "SharedPreferences",
        )
        for (file in mainSources()) {
            val text = file.readText()
            for (token in forbidden) assertFalse(text.contains(token), "${file.name} contains forbidden token '$token'")
        }
    }
}
