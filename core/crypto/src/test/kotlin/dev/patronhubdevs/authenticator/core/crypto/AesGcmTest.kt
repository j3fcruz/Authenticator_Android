package dev.patronhubdevs.authenticator.core.crypto

import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import kotlin.random.Random

class AesGcmTest {

    // McGrew & Viega / NIST GCM validation vectors for AES-256 (cross-checked with OpenSSL: tools/gen_gcm_oracle.py)
    private val kat256Key = "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308".hexToBytes()
    private val kat256Nonce = "cafebabefacedbaddecaf888".hexToBytes()
    private val kat256Plaintext = (
        "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72" +
            "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255"
        ).hexToBytes()
    private val kat256CiphertextAndTag = (
        "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa" +
            "8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662898015ad" +
            "b094dac5d93471bdec1a502270e3cc6c"
        ).hexToBytes()

    private val key = Random(1).nextBytes(32)

    @Test
    fun nistTestCase14_emptyPlaintext() {
        val zeroKey = ByteArray(32)
        val zeroNonce = ByteArray(12)
        val expectedTag = "530f8afbc74536b9a963b4f1c4cb738b".hexToBytes()
        assertArrayEquals(expectedTag, AesGcm.encryptWithNonce(zeroKey, zeroNonce, ByteArray(0), ByteArray(0)))
        assertEquals(0, AesGcm.decrypt(zeroKey, zeroNonce, expectedTag).size)
    }

    @Test
    fun nistTestCase15_encryptAndDecrypt() {
        assertArrayEquals(
            kat256CiphertextAndTag,
            AesGcm.encryptWithNonce(kat256Key, kat256Nonce, kat256Plaintext, ByteArray(0)),
        )
        assertArrayEquals(kat256Plaintext, AesGcm.decrypt(kat256Key, kat256Nonce, kat256CiphertextAndTag))
    }

    @Test
    fun knownAnswerWithAssociatedData() {
        val aad = "feedfacedeadbeeffeedfacedeadbeefabaddad2".hexToBytes()
        val plaintext = kat256Plaintext.copyOf(60)
        val expected = (
            "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838" +
                "c5f61e6393ba7a0abcc9f66276fc6ece0f4e1768cddf8853bb2d551b"
            ).hexToBytes()
        assertArrayEquals(expected, AesGcm.encryptWithNonce(kat256Key, kat256Nonce, plaintext, aad))
        assertArrayEquals(plaintext, AesGcm.decrypt(kat256Key, kat256Nonce, expected, aad))
        assertThrows(AuthenticationFailedException::class.java) { AesGcm.decrypt(kat256Key, kat256Nonce, expected, ByteArray(0)) }
    }

    @Test
    fun roundTripForAssortedSizes() {
        val random = Random(7)
        for (size in listOf(0, 1, 15, 16, 17, 31, 32, 33, 255, 4096, 1_000_000)) {
            val plaintext = random.nextBytes(size)
            val box = AesGcm.encrypt(key, plaintext)
            assertEquals(AesGcm.NONCE_SIZE_BYTES, box.nonce.size)
            assertEquals(size + AesGcm.TAG_SIZE_BYTES, box.ciphertextAndTag.size)
            assertArrayEquals(plaintext, AesGcm.decrypt(key, box.nonce, box.ciphertextAndTag), "size $size")
        }
    }

    @Test
    fun ciphertextDoesNotContainThePlaintext() {
        val plaintext = "TOP-SECRET-OTP-SEED-JBSWY3DPEHPK3PXP".toByteArray()
        val box = AesGcm.encrypt(key, plaintext)
        assertFalse(box.ciphertextAndTag.toHex().contains(plaintext.toHex()))
        assertFalse(String(box.ciphertextAndTag, Charsets.ISO_8859_1).contains("JBSWY3DP"))
    }

    @Test
    fun wrongKeyIsRejected() {
        val box = AesGcm.encrypt(key, "hello".toByteArray())
        val other = key.copyOf().also { it[0] = (it[0].toInt() xor 1).toByte() }
        assertThrows(AuthenticationFailedException::class.java) { AesGcm.decrypt(other, box.nonce, box.ciphertextAndTag) }
    }

    @Test
    fun associatedDataIsAuthenticated() {
        val box = AesGcm.encrypt(key, "hello".toByteArray(), aad = "header-v1".toByteArray())
        assertArrayEquals("hello".toByteArray(), AesGcm.decrypt(key, box.nonce, box.ciphertextAndTag, "header-v1".toByteArray()))
        for (wrong in listOf(ByteArray(0), "header-v2".toByteArray(), "header-v1 ".toByteArray(), "header-v".toByteArray())) {
            assertThrows(AuthenticationFailedException::class.java) { AesGcm.decrypt(key, box.nonce, box.ciphertextAndTag, wrong) }
        }
    }

    @Test
    fun everySingleBitFlipInCiphertextAndTagIsDetected() {
        val box = AesGcm.encrypt(key, Random(3).nextBytes(48), aad = "aad".toByteArray())
        for (index in box.ciphertextAndTag.indices) for (bit in 0..7) {
            val tampered = box.ciphertextAndTag.copyOf().also { it[index] = (it[index].toInt() xor (1 shl bit)).toByte() }
            assertThrows(AuthenticationFailedException::class.java, { AesGcm.decrypt(key, box.nonce, tampered, "aad".toByteArray()) }, "byte $index bit $bit")
        }
    }

    @Test
    fun everyNonceByteChangeIsDetected() {
        val box = AesGcm.encrypt(key, "hello world".toByteArray())
        for (index in box.nonce.indices) {
            val nonce = box.nonce.copyOf().also { it[index] = (it[index].toInt() xor 0x80).toByte() }
            assertThrows(AuthenticationFailedException::class.java, { AesGcm.decrypt(key, nonce, box.ciphertextAndTag) }, "nonce byte $index")
        }
    }

    @Test
    fun truncationAndExtensionAreDetected() {
        val box = AesGcm.encrypt(key, Random(5).nextBytes(40))
        for (length in 0 until box.ciphertextAndTag.size) {
            assertThrows(AuthenticationFailedException::class.java, { AesGcm.decrypt(key, box.nonce, box.ciphertextAndTag.copyOf(length)) }, "truncated to $length")
        }
        assertThrows(AuthenticationFailedException::class.java) { AesGcm.decrypt(key, box.nonce, box.ciphertextAndTag + byteArrayOf(0)) }
        assertThrows(AuthenticationFailedException::class.java) { AesGcm.decrypt(key, box.nonce, ByteArray(0)) }
    }

    @Test
    fun rejectsWrongKeyAndNonceSizes() {
        val box = AesGcm.encrypt(key, "x".toByteArray())
        for (size in listOf(0, 16, 24, 31, 33, 64)) {
            assertRejects(IllegalArgumentException::class.java, "key size $size") { AesGcm.encrypt(ByteArray(size), ByteArray(1)) }
            assertRejects(IllegalArgumentException::class.java, "key size $size") { AesGcm.decrypt(ByteArray(size), box.nonce, box.ciphertextAndTag) }
        }
        for (size in listOf(0, 8, 11, 13, 16)) {
            assertRejects(IllegalArgumentException::class.java, "nonce size $size") { AesGcm.decrypt(key, ByteArray(size), box.ciphertextAndTag) }
        }
    }

    @Test
    fun nonceIsFreshForEveryEncryption() {
        val nonces = HashSet<String>()
        val ciphertexts = HashSet<String>()
        repeat(20_000) {
            val box = AesGcm.encrypt(key, "same plaintext every time".toByteArray())
            assertTrue(nonces.add(box.nonce.toHex()), "nonce repeated after $it encryptions")
            assertTrue(ciphertexts.add(box.ciphertextAndTag.toHex()), "identical ciphertext produced for identical plaintext")
        }
    }

    @Test
    fun generatedNoncesAndKeysAreDistinctAndNotDegenerate() {
        val nonces = HashSet<String>()
        repeat(100_000) { assertTrue(nonces.add(AesGcm.generateNonce().toHex()), "duplicate nonce at $it") }
        val a = AesGcm.generateKey()
        val b = AesGcm.generateKey()
        assertEquals(32, a.size)
        assertNotEquals(a.toHex(), b.toHex())
        assertTrue(a.any { it != 0.toByte() })
    }

    @Test
    fun misbehavingRandomSourceIsRejected() {
        assertThrows(IllegalStateException::class.java) { AesGcm.encrypt(key, ByteArray(1), random = { ByteArray(5) }) }
        assertThrows(IllegalStateException::class.java) { AesGcm.generateKey { ByteArray(31) } }
    }

    @Test
    fun encryptionUsesTheSuppliedRandomSourceForTheNonce() {
        val fixed = ByteArray(12) { 9 }
        val box = AesGcm.encrypt(key, "x".toByteArray(), random = { size -> ByteArray(size) { 9 } })
        assertArrayEquals(fixed, box.nonce)
    }
}
