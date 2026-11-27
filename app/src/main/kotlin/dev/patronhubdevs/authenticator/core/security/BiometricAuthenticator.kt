package dev.patronhubdevs.authenticator.core.security

import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import dev.patronhubdevs.authenticator.core.auth.BiometricErrorMapper
import dev.patronhubdevs.authenticator.core.auth.BiometricOutcome
import java.util.concurrent.atomic.AtomicBoolean
import javax.crypto.Cipher

enum class BiometricAvailability { AVAILABLE, NONE_ENROLLED, NO_HARDWARE, TEMPORARILY_UNAVAILABLE, SECURITY_UPDATE_REQUIRED, UNSUPPORTED }

class BiometricPromptText(val title: String, val subtitle: String?, val negativeButton: String)

interface BiometricListener {
    /** One non-matching attempt; the system prompt stays open. */
    fun onNotRecognized()

    /** Exactly once. [authenticatedCipher] is non-null only for [BiometricOutcome.AUTHENTICATED] and is the very cipher that was passed in. */
    fun onFinished(outcome: BiometricOutcome, authenticatedCipher: Cipher?)
}

/**
 * Thin adapter over androidx BiometricPrompt: BIOMETRIC_STRONG only (Class 3), no device-credential fallback inside the prompt (our own
 * PIN is the fallback), confirmation required. Success is reported only if the prompt returns *our* CryptoObject cipher — a "success"
 * without it is treated as an error. The caller must still complete the unlock through `UnlockCoordinator`, whose cryptographic unwrap is
 * the only thing that opens the vault.
 */
class BiometricAuthenticator(private val activity: FragmentActivity) {

    fun availability(): BiometricAvailability = when (BiometricManager.from(activity).canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG)) {
        BiometricManager.BIOMETRIC_SUCCESS -> BiometricAvailability.AVAILABLE
        BiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED -> BiometricAvailability.NONE_ENROLLED
        BiometricManager.BIOMETRIC_ERROR_NO_HARDWARE -> BiometricAvailability.NO_HARDWARE
        BiometricManager.BIOMETRIC_ERROR_HW_UNAVAILABLE -> BiometricAvailability.TEMPORARILY_UNAVAILABLE
        BiometricManager.BIOMETRIC_ERROR_SECURITY_UPDATE_REQUIRED -> BiometricAvailability.SECURITY_UPDATE_REQUIRED
        else -> BiometricAvailability.UNSUPPORTED
    }

    fun authenticate(cipher: Cipher, text: BiometricPromptText, listener: BiometricListener) {
        val finished = AtomicBoolean(false)
        fun finish(outcome: BiometricOutcome, authenticated: Cipher? = null) {
            if (finished.compareAndSet(false, true)) listener.onFinished(outcome, authenticated)
        }
        val callback = object : BiometricPrompt.AuthenticationCallback() {
            override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                val returned = result.cryptoObject?.cipher
                // A result for a different prompt's cipher (androidx keeps one callback per activity) is not an error: no unlock, no penalty, button stays.
                if (returned != null && returned === cipher) finish(BiometricOutcome.AUTHENTICATED, returned) else finish(BiometricOutcome.CANCELLED)
            }

            override fun onAuthenticationFailed() = listener.onNotRecognized()

            override fun onAuthenticationError(errorCode: Int, errString: CharSequence) = finish(BiometricErrorMapper.map(errorCode))
        }
        val info = BiometricPrompt.PromptInfo.Builder()
            .setTitle(text.title)
            .setSubtitle(text.subtitle)
            .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
            .setNegativeButtonText(text.negativeButton)
            .setConfirmationRequired(true)
            .build()
        BiometricPrompt(activity, ContextCompat.getMainExecutor(activity), callback).authenticate(info, BiometricPrompt.CryptoObject(cipher))
    }
}
