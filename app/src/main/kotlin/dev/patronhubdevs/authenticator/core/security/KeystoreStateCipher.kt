package dev.patronhubdevs.authenticator.core.security

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import dev.patronhubdevs.authenticator.core.auth.StateCipher
import dev.patronhubdevs.authenticator.core.crypto.AesGcm
import dev.patronhubdevs.authenticator.core.crypto.AuthenticationFailedException
import java.security.GeneralSecurityException
import java.security.KeyStore
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Device-bound AES-256-GCM key (Android Keystore, non-exportable, NO user-authentication requirement) that encrypts the small lockout/auth
 * state files. This is *not* a vault key: it protects counters and flags from casual reading/editing and makes tampering detectable
 * (the stores fail closed). Losing this key (factory reset, restore on another device) makes the state unreadable, which also means the
 * vault (in the no-backup directory) is gone on that device — recovery is the user's password-protected backup file.
 */
class KeystoreStateCipher(private val alias: String = DEFAULT_ALIAS) : StateCipher {

    private fun keyStore(): KeyStore = KeyStore.getInstance(AndroidKeystoreDeviceKeys.ANDROID_KEYSTORE).apply { load(null) }

    @Synchronized
    private fun keyOrCreate(): SecretKey {
        (keyStore().getKey(alias, null) as? SecretKey)?.let { return it }
        val spec = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setRandomizedEncryptionRequired(true)
            .build()
        return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, AndroidKeystoreDeviceKeys.ANDROID_KEYSTORE).apply { init(spec) }.generateKey()
    }

    override fun encrypt(plaintext: ByteArray, aad: ByteArray): ByteArray {
        val cipher = Cipher.getInstance(TRANSFORMATION).apply { init(Cipher.ENCRYPT_MODE, keyOrCreate()) }
        cipher.updateAAD(aad)
        return cipher.iv + cipher.doFinal(plaintext)
    }

    override fun decrypt(blob: ByteArray, aad: ByteArray): ByteArray {
        if (blob.size < AesGcm.NONCE_SIZE_BYTES + AesGcm.TAG_SIZE_BYTES) throw AuthenticationFailedException()
        try {
            val key = keyStore().getKey(alias, null) as? SecretKey ?: throw AuthenticationFailedException() // key gone => unreadable
            val cipher = Cipher.getInstance(TRANSFORMATION).apply {
                init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(TAG_BITS, blob.copyOf(AesGcm.NONCE_SIZE_BYTES)))
            }
            cipher.updateAAD(aad)
            return cipher.doFinal(blob, AesGcm.NONCE_SIZE_BYTES, blob.size - AesGcm.NONCE_SIZE_BYTES)
        } catch (_: AEADBadTagException) {
            throw AuthenticationFailedException()
        } catch (_: KeyPermanentlyInvalidatedException) {
            throw AuthenticationFailedException()
        } catch (_: GeneralSecurityException) {
            throw AuthenticationFailedException()
        }
    }

    companion object {
        const val DEFAULT_ALIAS = "dev.patronhubdevs.authenticator.state.v1"
        private const val TRANSFORMATION = "AES/GCM/NoPadding"
        private const val TAG_BITS = 128
    }
}
