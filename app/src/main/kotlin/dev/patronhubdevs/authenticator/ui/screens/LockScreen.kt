package dev.patronhubdevs.authenticator.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Fingerprint
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import dev.patronhubdevs.authenticator.AppContainer
import dev.patronhubdevs.authenticator.feature.authentication.LockEffect
import dev.patronhubdevs.authenticator.feature.authentication.LockPresenter
import dev.patronhubdevs.authenticator.feature.authentication.RecoveryReason
import dev.patronhubdevs.authenticator.feature.settings.CredentialKind
import dev.patronhubdevs.authenticator.ui.common.CollectEffects
import dev.patronhubdevs.authenticator.ui.common.PresenterViewModel
import dev.patronhubdevs.authenticator.ui.common.rememberBiometricLauncher
import dev.patronhubdevs.authenticator.ui.components.MessageText
import dev.patronhubdevs.authenticator.ui.components.PinDots
import dev.patronhubdevs.authenticator.ui.components.PinPad
import dev.patronhubdevs.authenticator.ui.components.ScreenTitle
import dev.patronhubdevs.authenticator.ui.components.SecretField
import kotlinx.coroutines.delay

@Composable
fun LockScreen(container: AppContainer, onUnlocked: () -> Unit, onRecovery: (RecoveryReason) -> Unit) {
    val vm = viewModel(key = "lock") {
        val p = LockPresenter(container.unlockCoordinator, container.vaultManager, { container.settingsPresenter.current.credentialKind }, container::biometricHardware, container::inactivitySeconds, container.runner)
        PresenterViewModel(p, p.state) { it.reset() }
    }
    val p = vm.presenter
    val state by vm.state.collectAsStateWithLifecycle()
    val biometric = rememberBiometricLauncher()
    CollectEffects(p.effects) { effect ->
        when (effect) {
            is LockEffect.ShowBiometricPrompt -> biometric.launch(effect.cipher, onNotRecognized = p::onNotRecognized) { outcome, cipher -> p.onBiometricFinished(outcome, cipher) }
            is LockEffect.Unlocked -> { container.onUnlocked(effect.session, effect.biometricNeedsReenrollment); p.reset(); onUnlocked() }
        }
    }
    DisposableEffect(Unit) { p.onShown(); onDispose { } }
    LaunchedEffect(state.lockoutRemainingSeconds) { if (state.lockoutRemainingSeconds > 0) { delay(1000); p.tick() } }

    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(24.dp), horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(16.dp)) {
        Icon(Icons.Filled.Lock, contentDescription = null, tint = MaterialTheme.colorScheme.primary, modifier = Modifier.size(48.dp))
        ScreenTitle("Vault locked")
        if (state.lockoutRemainingSeconds > 0) Text("Try again in ${state.lockoutRemainingSeconds} s", color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.titleMedium)
        if (state.kind == CredentialKind.PIN) {
            PinDots(state.enteredLength)
            PinPad(onDigit = p::append, onBackspace = p::backspace, onSubmit = p::submit, submitEnabled = state.canSubmit, submitLabel = "Unlock")
        } else {
            SecretField("Passphrase", onChange = p::setEntry, imeDone = p::submit)
            Button(onClick = p::submit, enabled = state.canSubmit, modifier = Modifier.fillMaxWidth()) { Text("Unlock") }
        }
        if (state.busy) CircularProgressIndicator()
        if (state.biometricOffered) FilledTonalButton(onClick = p::startBiometric, enabled = !state.busy) {
            Icon(Icons.Filled.Fingerprint, contentDescription = null); Text("  Unlock with biometrics")
        }
        MessageText(state.message, isError = true)
        state.recovery?.let { reason -> Button(onClick = { onRecovery(reason) }) { Text("Recovery options") } }
        TextButton(onClick = { onRecovery(RecoveryReason.VAULT_DAMAGED) }) { Text("Forgot PIN?") }
    }
}
