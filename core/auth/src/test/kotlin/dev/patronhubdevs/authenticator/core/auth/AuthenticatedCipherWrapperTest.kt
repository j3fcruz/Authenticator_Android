package dev.patronhubdevs.authenticator.core.auth

import dev.patronhubdevs.authenticator.core.crypto.AesGcm
import dev.patronhubdevs.authenticator.core.crypto.AuthenticationFailedException
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class AuthenticatedCipherWrapperTest {
    private val dek = AesGcm.generateKey()
    private val aad = "PHDVSLOT|vault|slot".toByteArray()

    private fun wrapped(keys: SoftwareDeviceKeys, withAad: ByteArray = aad): ByteArray =
        AuthenticatedCipherWrapper.forEncryption(keys.newEncryptCipher()).wrap(dek, withAad)

    private fun keys() = SoftwareDeviceKeys().also { it.generate() }

    @Test
    fun wrapUnwrapRoundTripWithIvPrefixedFormat() {
        val k = keys()
        val blob = wrapped(k)
        assertEquals(12 + 32 + 16, blob.size)
        val cipher = k.newDecryptCipher(AuthenticatedCipherWrapper.ivOf(blob))
        assertArrayEquals(dek, AuthenticatedCipherWrapper.forDecryption(cipher).unwrap(blob, aad))
    }

    @Test
    fun wrongAadIsRejectedAndNothingIsReturned() {
        val k = keys(); val blob = wrapped(k)
        assertRejects(AuthenticationFailedException::class.java, "wrong aad") {
            AuthenticatedCipherWrapper.forDecryption(k.newDecryptCipher(AuthenticatedCipherWrapper.ivOf(blob))).unwrap(blob, "other".toByteArray())
        }
    }

    @Test
    fun wrongKeyAndTamperedBlobAreRejected() {
        val k = keys(); val blob = wrapped(k)
        val other = keys()
        assertRejects(AuthenticationFailedException::class.java, "wrong key") {
            AuthenticatedCipherWrapper.forDecryption(other.newDecryptCipher(AuthenticatedCipherWrapper.ivOf(blob))).unwrap(blob, aad)
        }
        for (i in blob.indices) {
            val bad = blob.copyOf().also { it[i] = (it[i].toInt() xor 1).toByte() }
            assertRejects(AuthenticationFailedException::class.java, "byte $i") {
                AuthenticatedCipherWrapper.forDecryption(k.newDecryptCipher(AuthenticatedCipherWrapper.ivOf(bad))).unwrap(bad, aad) // IV is read from the stored blob, as UnlockCoordinator does
            }
        }
    }

    @Test
    fun anEncryptionModeCipherCanNeverPassAsAnUnwrap() {
        // An encrypt-mode cipher "succeeds" on doFinal and returns garbage; the wrapper must refuse it instead of returning a key-shaped value.
        val k = keys(); val blob = wrapped(k)
        val result = runCatching { AuthenticatedCipherWrapper.forDecryption(k.newEncryptCipher()).unwrap(blob, aad) }
        assertTrue(result.exceptionOrNull() is AuthenticationFailedException, "got $result")
    }

    @Test
    fun tooShortBlobsAreRejectedWithoutTouchingTheCipher() {
        val k = keys()
        for (size in listOf(0, 1, 11, 12, 27, 28)) {
            assertRejects(AuthenticationFailedException::class.java, "size $size") {
                AuthenticatedCipherWrapper.forDecryption(k.newDecryptCipher(ByteArray(12))).unwrap(ByteArray(size), aad)
            }
        }
        assertRejects(IllegalArgumentException::class.java, "ivOf short") { AuthenticatedCipherWrapper.ivOf(ByteArray(28)) }
    }

    @Test
    fun wrappersAreSingleUse() {
        val k = keys()
        val enc = AuthenticatedCipherWrapper.forEncryption(k.newEncryptCipher())
        enc.wrap(dek, aad)
        assertRejects(IllegalStateException::class.java, "second wrap") { enc.wrap(dek, aad) }
        val blob = wrapped(k)
        val dec = AuthenticatedCipherWrapper.forDecryption(k.newDecryptCipher(AuthenticatedCipherWrapper.ivOf(blob)))
        dec.unwrap(blob, aad)
        assertRejects(IllegalStateException::class.java, "second unwrap") { dec.unwrap(blob, aad) }
        assertRejects(IllegalStateException::class.java, "wrap with a decrypt wrapper") { AuthenticatedCipherWrapper.forDecryption(k.newDecryptCipher(ByteArray(12))).wrap(dek, aad) }
        assertRejects(IllegalStateException::class.java, "unwrap with an encrypt wrapper") { AuthenticatedCipherWrapper.forEncryption(k.newEncryptCipher()).unwrap(blob, aad) }
    }
}
