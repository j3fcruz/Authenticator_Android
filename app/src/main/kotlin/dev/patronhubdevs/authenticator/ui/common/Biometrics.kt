package dev.patronhubdevs.authenticator.ui.common

import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.res.stringResource
import dev.patronhubdevs.authenticator.R
import dev.patronhubdevs.authenticator.core.auth.BiometricOutcome
import dev.patronhubdevs.authenticator.core.security.BiometricAuthenticator
import dev.patronhubdevs.authenticator.core.security.BiometricListener
import dev.patronhubdevs.authenticator.core.security.BiometricPromptText
import javax.crypto.Cipher

/** Shows the system prompt bound to [cipher] and reports back. Used for unlock and for enrolment. */
class BiometricLauncher(private val authenticator: BiometricAuthenticator, private val text: BiometricPromptText) {
    fun launch(cipher: Cipher, onNotRecognized: () -> Unit, onFinished: (BiometricOutcome, Cipher?) -> Unit) =
        authenticator.authenticate(cipher, text, object : BiometricListener {
            override fun onNotRecognized() = onNotRecognized()
            override fun onFinished(outcome: BiometricOutcome, authenticatedCipher: Cipher?) = onFinished(outcome, authenticatedCipher)
        })
}

@Composable
fun rememberBiometricLauncher(): BiometricLauncher {
    val activity = hostActivity()
    val text = BiometricPromptText(stringResource(R.string.biometric_title), stringResource(R.string.biometric_subtitle), stringResource(R.string.biometric_use_pin))
    return remember(activity) { BiometricLauncher(BiometricAuthenticator(activity), text) }
}
