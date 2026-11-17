package dev.patronhubdevs.authenticator.core.security

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import dev.patronhubdevs.authenticator.core.auth.DeviceKeyInvalidatedException
import dev.patronhubdevs.authenticator.core.auth.DeviceKeyProvider
import dev.patronhubdevs.authenticator.core.auth.KeyProtection
import java.security.KeyStore
import java.security.KeyStoreException
import java.security.ProviderException
import java.security.UnrecoverableKeyException
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec

/**
 * The biometric-gated, device-bound, NON-EXPORTABLE AES-256-GCM key (Android Keystore; StrongBox when the device has it).
 *
 *  * `setUserAuthenticationRequired(true)` with per-use authentication (timeout 0 on API 30+, `-1` before): every cipher operation needs
 *    a BiometricPrompt bound to *this* cipher via CryptoObject. The prompt is a gate in front of the key — the vault key is only
 *    recoverable by the key's own cryptographic operation, never by "prompt succeeded".
 *  * `setInvalidatedByBiometricEnrollment(true)`: enrolling a new fingerprint/face permanently invalidates the key (-> [DeviceKeyInvalidatedException]).
 *  * `setUnlockedDeviceRequired(true)` (API 28+): unusable while the device is locked.
 *  * The key never leaves the Keystore; `key.encoded` is null. It is NEVER written to Room, preferences or files.
 */
class AndroidKeystoreDeviceKeys(private val alias: String = DEFAULT_ALIAS) : DeviceKeyProvider {

    private fun keyStore(): KeyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }

    override fun exists(): Boolean = try { keyStore().containsAlias(alias) } catch (_: KeyStoreException) { false }

    override fun generate() {
        delete()
        try {
            generateInternal(strongBox = Build.VERSION.SDK_INT >= Build.VERSION_CODES.P)
        } catch (e: ProviderException) {
            // StrongBoxUnavailableException extends ProviderException (catching the base type keeps API 26/27 class loading safe).
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) generateInternal(strongBox = false) else throw e
        }
    }

    private fun generateInternal(strongBox: Boolean) {
        val builder = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setRandomizedEncryptionRequired(true)
            .setUserAuthenticationRequired(true)
            .setInvalidatedByBiometricEnrollment(true)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            builder.setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
        } else {
            @Suppress("DEPRECATION")
            builder.setUserAuthenticationValidityDurationSeconds(-1)
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            builder.setUnlockedDeviceRequired(true)
            if (strongBox) builder.setIsStrongBoxBacked(true)
        }
        KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE).apply { init(builder.build()) }.generateKey()
    }

    override fun delete() {
        try { keyStore().deleteEntry(alias) } catch (_: KeyStoreException) { /* already gone */ }
    }

    override fun newEncryptCipher(): Cipher = newCipher { it.init(Cipher.ENCRYPT_MODE, key()) }

    override fun newDecryptCipher(iv: ByteArray): Cipher = newCipher { it.init(Cipher.DECRYPT_MODE, key(), GCMParameterSpec(TAG_BITS, iv)) }

    private fun newCipher(init: (Cipher) -> Unit): Cipher = try {
        Cipher.getInstance(TRANSFORMATION).also(init)
    } catch (_: KeyPermanentlyInvalidatedException) {
        throw DeviceKeyInvalidatedException()
    } catch (_: UnrecoverableKeyException) {
        throw DeviceKeyInvalidatedException()
    } catch (_: KeyStoreException) {
        throw DeviceKeyInvalidatedException()
    }

    private fun key(): SecretKey = try {
        keyStore().getKey(alias, null) as? SecretKey ?: throw DeviceKeyInvalidatedException()
    } catch (_: UnrecoverableKeyException) {
        throw DeviceKeyInvalidatedException()
    }

    override fun protection(): KeyProtection = try {
        val key = key()
        val info = SecretKeyFactory.getInstance(key.algorithm, ANDROID_KEYSTORE).getKeySpec(key, KeyInfo::class.java) as KeyInfo
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            when (info.securityLevel) {
                KeyProperties.SECURITY_LEVEL_STRONGBOX -> KeyProtection.STRONGBOX
                KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT -> KeyProtection.TRUSTED_ENVIRONMENT
                KeyProperties.SECURITY_LEVEL_SOFTWARE -> KeyProtection.SOFTWARE
                else -> KeyProtection.UNKNOWN
            }
        } else {
            @Suppress("DEPRECATION")
            if (info.isInsideSecureHardware) KeyProtection.TRUSTED_ENVIRONMENT else KeyProtection.SOFTWARE
        }
    } catch (_: Exception) {
        KeyProtection.UNKNOWN
    }

    companion object {
        const val DEFAULT_ALIAS = "dev.patronhubdevs.authenticator.biometric.v1"
        internal const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val TRANSFORMATION = "AES/GCM/NoPadding"
        private const val TAG_BITS = 128
    }
}
