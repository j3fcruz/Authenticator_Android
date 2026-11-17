package dev.patronhubdevs.authenticator.core.auth

import dev.patronhubdevs.authenticator.core.crypto.AesGcm
import dev.patronhubdevs.authenticator.core.crypto.AuthenticationFailedException
import dev.patronhubdevs.authenticator.core.vault.KeyWrapper
import javax.crypto.AEADBadTagException
import javax.crypto.BadPaddingException
import javax.crypto.Cipher

/**
 * [KeyWrapper] over one already-initialised (and, on Android, already user-authenticated) [Cipher]. Single use.
 * Wrapped format: `iv(12) ‖ ciphertext ‖ tag(16)`; the vault's slot AAD is bound through GCM associated data.
 */
class AuthenticatedCipherWrapper private constructor(private val cipher: Cipher, private val encrypting: Boolean) : KeyWrapper {
    private var used = false

    override fun wrap(key: ByteArray, aad: ByteArray): ByteArray {
        check(encrypting && !used) { "cipher is not an unused encryption cipher" }
        used = true
        cipher.updateAAD(aad)
        val ciphertext = cipher.doFinal(key)
        return cipher.iv + ciphertext
    }

    override fun unwrap(wrapped: ByteArray, aad: ByteArray): ByteArray {
        check(!encrypting && !used) { "cipher is not an unused decryption cipher" }
        used = true
        if (wrapped.size <= AesGcm.NONCE_SIZE_BYTES + AesGcm.TAG_SIZE_BYTES) throw AuthenticationFailedException()
        try {
            cipher.updateAAD(aad)
            val key = cipher.doFinal(wrapped, AesGcm.NONCE_SIZE_BYTES, wrapped.size - AesGcm.NONCE_SIZE_BYTES)
            if (key.size != AesGcm.KEY_SIZE_BYTES) { // e.g. an encryption-mode cipher "succeeds" with garbage of the wrong size
                key.fill(0)
                throw AuthenticationFailedException()
            }
            return key
        } catch (_: AEADBadTagException) {
            throw AuthenticationFailedException()
        } catch (_: BadPaddingException) {
            throw AuthenticationFailedException()
        }
    }

    companion object {
        fun forEncryption(cipher: Cipher) = AuthenticatedCipherWrapper(cipher, encrypting = true)
        fun forDecryption(cipher: Cipher) = AuthenticatedCipherWrapper(cipher, encrypting = false)

        /** The IV needed to initialise the decryption cipher *before* prompting. @throws IllegalArgumentException if [wrapped] is too short. */
        fun ivOf(wrapped: ByteArray): ByteArray {
            require(wrapped.size > AesGcm.NONCE_SIZE_BYTES + AesGcm.TAG_SIZE_BYTES) { "wrapped key too short" }
            return wrapped.copyOf(AesGcm.NONCE_SIZE_BYTES)
        }
    }
}
