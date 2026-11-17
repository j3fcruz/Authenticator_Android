package dev.patronhubdevs.authenticator.core.vault

import dev.patronhubdevs.authenticator.core.crypto.AesGcm
import dev.patronhubdevs.authenticator.core.crypto.AuthenticationFailedException
import dev.patronhubdevs.authenticator.core.crypto.RandomSource
import dev.patronhubdevs.authenticator.core.crypto.SecureRandomSource

/**
 * Wraps/unwraps the vault data-encryption key (DEK) with a key-encryption key (KEK) the vault itself never sees.
 * Phase 3 provides an Android Keystore implementation (hardware-backed, optionally biometric-bound). The vault only
 * stores the opaque wrapped bytes; [aad] binds the wrapped key to this vault and slot.
 */
interface KeyWrapper {
    fun wrap(key: ByteArray, aad: ByteArray): ByteArray

    /** @throws AuthenticationFailedException if the wrapped key or [aad] was modified, or this is the wrong KEK. */
    fun unwrap(wrapped: ByteArray, aad: ByteArray): ByteArray
}

/** KEK held as raw bytes (tests, and a building block for passphrase slots). The caller owns/wipes [kek]. */
class AesGcmKeyWrapper(private val kek: ByteArray, private val random: RandomSource = SecureRandomSource) : KeyWrapper {
    override fun wrap(key: ByteArray, aad: ByteArray): ByteArray = gcmWrap(kek, key, aad, random)
    override fun unwrap(wrapped: ByteArray, aad: ByteArray): ByteArray = gcmUnwrap(kek, wrapped, aad)
}

internal fun gcmWrap(kek: ByteArray, key: ByteArray, aad: ByteArray, random: RandomSource): ByteArray {
    val box = AesGcm.encrypt(kek, key, aad, random)
    return box.nonce + box.ciphertextAndTag
}

internal fun gcmUnwrap(kek: ByteArray, wrapped: ByteArray, aad: ByteArray): ByteArray {
    if (wrapped.size != AesGcm.NONCE_SIZE_BYTES + AesGcm.KEY_SIZE_BYTES + AesGcm.TAG_SIZE_BYTES) throw AuthenticationFailedException()
    return AesGcm.decrypt(kek, wrapped.copyOf(AesGcm.NONCE_SIZE_BYTES), wrapped.copyOfRange(AesGcm.NONCE_SIZE_BYTES, wrapped.size), aad)
}
