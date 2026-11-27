package dev.patronhubdevs.authenticator.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import dev.patronhubdevs.authenticator.AppContainer
import dev.patronhubdevs.authenticator.feature.onboarding.SetupEffect
import dev.patronhubdevs.authenticator.feature.onboarding.SetupState
import dev.patronhubdevs.authenticator.feature.onboarding.SetupStep
import dev.patronhubdevs.authenticator.feature.onboarding.Strength
import dev.patronhubdevs.authenticator.feature.onboarding.VaultSetupPresenter
import dev.patronhubdevs.authenticator.feature.settings.CredentialKind
import dev.patronhubdevs.authenticator.ui.common.CollectEffects
import dev.patronhubdevs.authenticator.ui.common.PresenterViewModel
import dev.patronhubdevs.authenticator.ui.common.rememberBiometricLauncher
import dev.patronhubdevs.authenticator.ui.components.MessageText
import dev.patronhubdevs.authenticator.ui.components.PinDots
import dev.patronhubdevs.authenticator.ui.components.PinPad
import dev.patronhubdevs.authenticator.ui.components.ScreenTitle
import dev.patronhubdevs.authenticator.ui.components.SecretField

@Composable
fun SetupScreen(container: AppContainer, onVaultReady: () -> Unit, onVaultExists: () -> Unit) {
    val vm = viewModel(key = "setup") {
        val p = VaultSetupPresenter(container.vaultManager, container.unlockCoordinator, container.settingsPresenter, container::biometricHardware, container::inactivitySeconds, container.runner)
        PresenterViewModel(p, p.state) { it.dispose() }
    }
    val p = vm.presenter
    val state by vm.state.collectAsStateWithLifecycle()
    val biometric = rememberBiometricLauncher()
    CollectEffects(p.effects) { effect ->
        when (effect) {
            is SetupEffect.VaultCreated -> container.onUnlocked(effect.session)
            is SetupEffect.ShowEnrollmentPrompt -> biometric.launch(effect.cipher, onNotRecognized = {}) { outcome, cipher -> p.onEnrollmentPromptFinished(outcome, cipher) }
            SetupEffect.VaultAlreadyExists -> onVaultExists()
            SetupEffect.GoToDashboard -> onVaultReady()
        }
    }
    Column(Modifier.fillMaxSize().safeDrawingPadding().verticalScroll(rememberScrollState()).padding(24.dp), horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(16.dp)) {
        when (state.step) {
            SetupStep.WELCOME -> {
                ScreenTitle("PatronHubDevs Authenticator")
                Text("Your codes stay on this device, encrypted with a key that only your PIN (and, optionally, your fingerprint) can unlock. You also get ten one-time backup codes in case you forget your PIN. No account, no cloud, no internet permission.", style = MaterialTheme.typography.bodyLarge)
                Button(onClick = p::begin, modifier = Modifier.fillMaxWidth()) { Text("Create my vault") }
            }
            SetupStep.CREATE, SetupStep.CONFIRM -> CredentialStep(state, p)
            SetupStep.CREATING -> { CircularProgressIndicator(); Text("Creating your encrypted vault…") }
            SetupStep.RECOVERY_CODES -> {
                var saved by remember { mutableStateOf(false) }
                ScreenTitle("Save your backup codes")
                Text(BACKUP_CODES_EXPLANATION, style = MaterialTheme.typography.bodyMedium)
                RecoveryCodesList(state.recoveryCodes, onCopy = { container.clipboard.copy("Backup codes", state.recoveryCodes.joinToString("\n"), 60) })
                CheckRow("I have saved my backup codes", saved) { saved = it }
                Button(onClick = p::acknowledgeRecoveryCodes, enabled = saved, modifier = Modifier.fillMaxWidth()) { Text("Continue") }
            }
            SetupStep.BIOMETRIC_OFFER -> {
                ScreenTitle("Unlock with biometrics?")
                Text("Your fingerprint or face unlocks a hardware-protected key on this device. Your PIN always works as a fallback.")
                Button(onClick = p::enrollBiometric, modifier = Modifier.fillMaxWidth()) { Text("Turn on biometric unlock") }
                OutlinedButton(onClick = p::skipBiometric, modifier = Modifier.fillMaxWidth()) { Text("Not now") }
            }
            SetupStep.DONE -> {
                ScreenTitle("Your vault is ready")
                Text(if (state.biometricEnabled) "Biometric unlock is on." else "You can turn on biometric unlock later in Settings › Security.")
                Text("Tip: create an encrypted backup once you have added accounts (Settings › Backup).", style = MaterialTheme.typography.bodyMedium)
                Button(onClick = p::finish, modifier = Modifier.fillMaxWidth()) { Text("Continue") }
            }
        }
        MessageText(state.message, isError = state.step == SetupStep.CREATE || state.step == SetupStep.CONFIRM)
    }
}

@Composable
private fun CredentialStep(state: SetupState, p: VaultSetupPresenter) {
    val confirming = state.step == SetupStep.CONFIRM
    ScreenTitle(if (confirming) "Confirm your ${if (state.kind == CredentialKind.PIN) "PIN" else "passphrase"}" else "Choose a ${if (state.kind == CredentialKind.PIN) "PIN" else "passphrase"}")
    if (!confirming) Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        FilterChip(state.kind == CredentialKind.PIN, onClick = { p.chooseKind(CredentialKind.PIN) }, label = { Text("PIN") })
        FilterChip(state.kind == CredentialKind.PASSPHRASE, onClick = { p.chooseKind(CredentialKind.PASSPHRASE) }, label = { Text("Passphrase (stronger)") })
    }
    if (state.kind == CredentialKind.PIN) {
        Text("6–16 digits. Longer is safer: anyone who copies the vault file can try PINs offline.", style = MaterialTheme.typography.bodyMedium)
        PinDots(state.enteredLength)
        StrengthLabel(state.strength)
        PinPad(onDigit = p::append, onBackspace = p::backspace, onSubmit = p::next, submitEnabled = state.enteredLength > 0, submitLabel = if (confirming) "Done" else "Next")
    } else {
        Text("At least 10 characters. A few unrelated words are easy to remember and hard to guess.", style = MaterialTheme.typography.bodyMedium)
        SecretField(if (confirming) "Repeat passphrase" else "Passphrase", onChange = p::setEntry, imeDone = p::next)
        StrengthLabel(state.strength)
        Button(onClick = p::next, enabled = state.enteredLength > 0, modifier = Modifier.fillMaxWidth()) { Text(if (confirming) "Create vault" else "Next") }
    }
    if (confirming) OutlinedButton(onClick = p::back) { Text("Start over") }
}

@Composable
fun StrengthLabel(strength: Strength?) {
    if (strength == null) return
    val (label, color) = when (strength) {
        Strength.WEAK -> "Weak" to MaterialTheme.colorScheme.error
        Strength.FAIR -> "Fair" to MaterialTheme.colorScheme.onSurfaceVariant
        Strength.STRONG -> "Strong" to MaterialTheme.colorScheme.primary
    }
    Text("Strength: $label", color = color, style = MaterialTheme.typography.labelLarge)
}
