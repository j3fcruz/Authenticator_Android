package dev.patronhubdevs.authenticator.core.crypto

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class CryptoSecurityTest {

    @Test
    fun failureMessagesNeverContainKeyNoncePlaintextOrPassword() {
        val key = ByteArray(32) { 0x5A }
        val plaintext = "SEED-JBSWY3DPEHPK3PXP".toByteArray()
        val box = AesGcm.encrypt(key, plaintext)
        val tampered = box.ciphertextAndTag.copyOf().also { it[0] = (it[0].toInt() xor 1).toByte() }

        val failure = runCatching { AesGcm.decrypt(key, box.nonce, tampered) }.exceptionOrNull()!!
        assertTrue(failure is AuthenticationFailedException)
        assertEquals("authentication failed", failure.message)
        assertEquals(null, failure.cause, "no wrapped cause that could carry details")

        val sizeError = runCatching { AesGcm.decrypt(ByteArray(5) { 0x5A }, box.nonce, tampered) }.exceptionOrNull()!!
        for (secret in listOf(key.toHex(), "5a5a5a", "ZZZZ", plaintext.toHex(), box.nonce.toHex())) {
            assertFalse(sizeError.message.orEmpty().lowercase().contains(secret.lowercase()), "message leaks $secret")
        }

        val pwError = runCatching {
            Argon2idKdf.deriveKey("hunter2-secret-pw".toCharArray(), ByteArray(3), Argon2idParams.DEFAULT)
        }.exceptionOrNull()!!
        assertFalse(pwError.message.orEmpty().contains("hunter2"))
        val pwError2 = runCatching { Argon2idKdf.deriveKey(charArrayOf('h', 'u', '\uD800'), ByteArray(16), Argon2idParams(64, 1, 1), TEST_LIMITS) }.exceptionOrNull()!!
        assertFalse(pwError2.message.orEmpty().contains("hu"))
    }

    @Test
    fun ciphertextObjectDoesNotPrintContent() {
        val box = AesGcm.encrypt(ByteArray(32) { 1 }, "secret".toByteArray())
        assertEquals("AesGcmCiphertext(22 bytes)", box.toString())
    }

    @Test
    fun onlyAuthenticationFailedExceptionEscapesFromDecryptOfGarbage() {
        val key = AesGcm.generateKey()
        val random = kotlin.random.Random(11)
        repeat(200) {
            val garbage = random.nextBytes(random.nextInt(0, 200))
            val outcome = runCatching { AesGcm.decrypt(key, random.nextBytes(12), garbage) }.exceptionOrNull()
            assertTrue(outcome is AuthenticationFailedException, "unexpected outcome $outcome for ${garbage.size} bytes")
        }
    }

    @Test
    fun mainSourcesNeverLogOrPersistAnythingAndUseOnlyApprovedPrimitives() {
        val forbiddenCalls = listOf(
            "println(", "print(", "printStackTrace", "System.out", "System.err", "java.util.logging", "android.util.Log",
            "FileOutputStream", "FileWriter", "Files.write", "createTempFile", "java.io.File", "SharedPreferences",
        )
        // Deprecated / unsafe primitives that must never appear (the allow-list is AES/GCM/NoPadding + Argon2id).
        val forbiddenCrypto = listOf("\"DES", "DESede", "RC4", "AES/ECB", "AES/CBC", "PKCS5Padding", "MD5", "\"SHA1\"", "SHA-1", "java.util.Random", "kotlin.random.Random", "Math.random")
        for (file in mainSources()) {
            val text = file.readText()
            for (token in forbiddenCalls + forbiddenCrypto) assertFalse(text.contains(token), "${file.name} contains forbidden token '$token'")
        }
    }
}
