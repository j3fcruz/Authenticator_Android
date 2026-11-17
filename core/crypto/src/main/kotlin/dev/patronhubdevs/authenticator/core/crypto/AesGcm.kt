package dev.patronhubdevs.authenticator.core.crypto

import java.security.GeneralSecurityException
import javax.crypto.AEADBadTagException
import javax.crypto.BadPaddingException
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/** Thrown when GCM authentication fails: wrong key, wrong associated data, or modified/truncated data. Carries no data. */
class AuthenticationFailedException : GeneralSecurityException("authentication failed")

/** A 96-bit [nonce] and the ciphertext with the 128-bit GCM tag appended. */
class AesGcmCiphertext(val nonce: ByteArray, val ciphertextAndTag: ByteArray) {
    override fun toString(): String = "AesGcmCiphertext(${ciphertextAndTag.size} bytes)"
}

/**
 * AES-256-GCM via the platform JCA (`AES/GCM/NoPadding`, 96-bit nonce, 128-bit tag). Nothing here is
 * custom cryptography.
 *
 * Nonce policy: [encrypt] draws a fresh random 96-bit nonce per message. That is safe while a single
 * key protects fewer than ~2^32 messages (NIST SP 800-38D section 8.3). Backup keys are derived
 * per-backup from a fresh salt (so each key encrypts exactly one message); long-lived vault keys must
 * be wrapped/rotated accordingly (Phase 2).
 */
object AesGcm {
    const val KEY_SIZE_BYTES: Int = 32
    const val NONCE_SIZE_BYTES: Int = 12
    const val TAG_SIZE_BYTES: Int = 16

    private const val TRANSFORMATION = "AES/GCM/NoPadding"
    private const val TAG_SIZE_BITS = TAG_SIZE_BYTES * 8
    private val NO_AAD = ByteArray(0)

    fun generateKey(random: RandomSource = SecureRandomSource): ByteArray = random.checkedBytes(KEY_SIZE_BYTES)

    fun generateNonce(random: RandomSource = SecureRandomSource): ByteArray = random.checkedBytes(NONCE_SIZE_BYTES)

    /** Encrypts with a fresh random nonce. [aad] is authenticated but not encrypted. */
    fun encrypt(
        key: ByteArray,
        plaintext: ByteArray,
        aad: ByteArray = NO_AAD,
        random: RandomSource = SecureRandomSource,
    ): AesGcmCiphertext {
        val nonce = generateNonce(random)
        return AesGcmCiphertext(nonce, encryptWithNonce(key, nonce, plaintext, aad))
    }

    /**
     * Deterministic encryption for known-answer tests only. Reusing a (key, nonce) pair in GCM is
     * catastrophic, so this is deliberately not part of the public API.
     */
    internal fun encryptWithNonce(key: ByteArray, nonce: ByteArray, plaintext: ByteArray, aad: ByteArray): ByteArray {
        requireSizes(key, nonce)
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(TAG_SIZE_BITS, nonce))
        if (aad.isNotEmpty()) cipher.updateAAD(aad)
        return cipher.doFinal(plaintext)
    }

    /**
     * Decrypts and authenticates. Plaintext is only returned if the tag verifies; any failure throws
     * [AuthenticationFailedException] (never partial plaintext).
     */
    fun decrypt(key: ByteArray, nonce: ByteArray, ciphertextAndTag: ByteArray, aad: ByteArray = NO_AAD): ByteArray {
        requireSizes(key, nonce)
        if (ciphertextAndTag.size < TAG_SIZE_BYTES) throw AuthenticationFailedException()
        try {
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(TAG_SIZE_BITS, nonce))
            if (aad.isNotEmpty()) cipher.updateAAD(aad)
            return cipher.doFinal(ciphertextAndTag)
        } catch (_: AEADBadTagException) {
            throw AuthenticationFailedException()
        } catch (_: BadPaddingException) {
            throw AuthenticationFailedException()
        }
    }

    private fun requireSizes(key: ByteArray, nonce: ByteArray) {
        require(key.size == KEY_SIZE_BYTES) { "AES-256 key must be $KEY_SIZE_BYTES bytes" }
        require(nonce.size == NONCE_SIZE_BYTES) { "GCM nonce must be $NONCE_SIZE_BYTES bytes" }
    }
}
