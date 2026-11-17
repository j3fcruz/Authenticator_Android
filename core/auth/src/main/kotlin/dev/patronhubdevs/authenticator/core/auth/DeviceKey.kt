package dev.patronhubdevs.authenticator.core.auth

import java.security.GeneralSecurityException
import javax.crypto.Cipher

/** The device-bound key is gone or can no longer be used (e.g. biometric enrolment changed, lock screen removed, factory reset). Detail-free. */
class DeviceKeyInvalidatedException : GeneralSecurityException("device key invalidated or missing")

enum class KeyProtection { STRONGBOX, TRUSTED_ENVIRONMENT, SOFTWARE, UNKNOWN }

/**
 * A non-exportable, device-bound AES-256-GCM key that gates unlocking the vault. The key material never leaves the provider;
 * callers only receive initialised [Cipher]s. On Android the implementation is Android Keystore with per-use user authentication,
 * so a returned cipher cannot encrypt/decrypt until a [BiometricOutcome.AUTHENTICATED] prompt bound to it (CryptoObject) succeeds —
 * the biometric prompt is a gate *in front of* the cryptographic key, never a substitute for it.
 */
interface DeviceKeyProvider {
    fun exists(): Boolean

    /** Creates a fresh key, replacing any existing one (anything previously wrapped by the old key becomes unrecoverable by design). */
    fun generate()

    fun delete()

    /** Cipher for wrapping; generates a fresh random 96-bit IV. @throws DeviceKeyInvalidatedException */
    fun newEncryptCipher(): Cipher

    /** Cipher for unwrapping with the given 96-bit [iv]. @throws DeviceKeyInvalidatedException */
    fun newDecryptCipher(iv: ByteArray): Cipher

    fun protection(): KeyProtection
}
