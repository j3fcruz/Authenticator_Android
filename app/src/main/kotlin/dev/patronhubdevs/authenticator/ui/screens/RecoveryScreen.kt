package dev.patronhubdevs.authenticator.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import dev.patronhubdevs.authenticator.AppContainer
import dev.patronhubdevs.authenticator.core.vault.WipeConfirmation
import dev.patronhubdevs.authenticator.feature.authentication.CodeRecoveryEffect
import dev.patronhubdevs.authenticator.feature.authentication.CodeRecoveryPresenter
import dev.patronhubdevs.authenticator.feature.authentication.CodeRecoveryStep
import dev.patronhubdevs.authenticator.feature.authentication.RecoveryEffect
import dev.patronhubdevs.authenticator.feature.authentication.RecoveryPresenter
import dev.patronhubdevs.authenticator.feature.authentication.RecoveryReason
import dev.patronhubdevs.authenticator.feature.authentication.RecoveryStep
import dev.patronhubdevs.authenticator.feature.settings.CredentialKind
import dev.patronhubdevs.authenticator.ui.common.CollectEffects
import dev.patronhubdevs.authenticator.ui.common.PresenterViewModel
import dev.patronhubdevs.authenticator.ui.components.MessageText
import dev.patronhubdevs.authenticator.ui.components.PinDots
import dev.patronhubdevs.authenticator.ui.components.PinPad
import dev.patronhubdevs.authenticator.ui.components.ScreenTitle
import dev.patronhubdevs.authenticator.ui.components.SecretField
import dev.patronhubdevs.authenticator.ui.components.TypedConfirmDialog
import kotlinx.coroutines.delay

@Composable
fun RecoveryScreen(container: AppContainer, reason: RecoveryReason, onBack: () -> Unit, onGoToSetup: () -> Unit, onUnlocked: () -> Unit) {
    val vm = viewModel(key = "recovery") {
        val p = RecoveryPresenter(container.vaultManager, container::onVaultWiped, container.runner).also { it.begin(reason) }
        PresenterViewModel(p, p.state)
    }
    val p = vm.presenter
    val state by vm.state.collectAsStateWithLifecycle()
    CollectEffects(p.effects) { if (it is RecoveryEffect.GoToSetup) onGoToSetup() }
    Column(Modifier.fillMaxSize().safeDrawingPadding().verticalScroll(rememberScrollState()).padding(24.dp), verticalArrangement = Arrangement.spacedBy(16.dp)) {
        ScreenTitle("Recovery")
        when (state.reason) {
            RecoveryReason.VAULT_DAMAGED -> {
                Text("Forgot your PIN or passphrase? When you created this vault you were given 10 backup codes. Any ONE of them lets you set a new PIN or passphrase; each code works once, and the other codes stay valid.")
                CodeRecoveryPanel(container, onUnlocked)
                HorizontalDivider()
                Text("No backup code? The way back is your encrypted backup file: erase this vault, create a new one, then restore the backup in Settings › Backup & restore. If the vault data is damaged, this is also the way back.", style = MaterialTheme.typography.bodyMedium)
            }
            RecoveryReason.NO_VAULT -> {
                Text("No vault was found on this device.")
                Text("The way back is your encrypted backup file: create a new vault, then restore the backup in Settings › Backup & restore.", style = MaterialTheme.typography.bodyMedium)
            }
        }
        Text("Without a backup code or a backup file, the accounts in this vault are lost and must be re-added from each service.", color = MaterialTheme.colorScheme.error)
        Button(onClick = p::proceedToErase, colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.error), enabled = !state.busy, modifier = Modifier.fillMaxWidth()) { Text("Erase this vault…") }
        OutlinedButton(onClick = onBack, modifier = Modifier.fillMaxWidth()) { Text("Back") }
        MessageText(state.message, isError = state.step != RecoveryStep.WIPED)
    }
    if (state.step == RecoveryStep.CONFIRM_WIPE) TypedConfirmDialog(
        title = "Erase the vault?", body = "This permanently deletes every account in this vault on this device.",
        phrase = WipeConfirmation.PHRASE, confirmLabel = "Erase", onConfirm = p::confirmErase, onDismiss = p::cancel,
    )
}

/** Backup code → new PIN/passphrase → unlocked. Leaving the screen wipes everything typed (the ViewModel is cleared). */
@Composable
private fun CodeRecoveryPanel(container: AppContainer, onUnlocked: () -> Unit) {
    val vm = viewModel(key = "code-recovery") {
        val p = CodeRecoveryPresenter(container.unlockCoordinator, container.vaultManager, container.settingsPresenter, container::inactivitySeconds, container.runner).also { it.begin() }
        PresenterViewModel(p, p.state) { it.dispose() }
    }
    val p = vm.presenter
    val state by vm.state.collectAsStateWithLifecycle()
    CollectEffects(p.effects) { effect -> if (effect is CodeRecoveryEffect.Unlocked) { container.onUnlocked(effect.session); onUnlocked() } }
    LaunchedEffect(state.lockoutRemainingSeconds) { if (state.lockoutRemainingSeconds > 0) { delay(1000); p.tick() } }

    val secret = if (state.kind == CredentialKind.PIN) "PIN" else "passphrase"
    Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
        when (state.step) {
            CodeRecoveryStep.ENTER_CODE -> {
                Text("Enter one of your 10 backup codes", style = MaterialTheme.typography.titleMedium)
                // The field is rebuilt after every message, so a rejected code is cleared from the screen as well as from memory.
                key(state.message) { SecretField("Backup code", onChange = p::setEntry, imeDone = p::next) }
                if (state.lockoutRemainingSeconds > 0) Text("Try again in ${state.lockoutRemainingSeconds} s", color = MaterialTheme.colorScheme.error)
                Button(onClick = p::next, enabled = !state.busy && state.enteredLength > 0 && state.lockoutRemainingSeconds == 0L, modifier = Modifier.fillMaxWidth()) { Text("Continue") }
                if (state.busy) CircularProgressIndicator()
            }
            CodeRecoveryStep.ENTER_NEW, CodeRecoveryStep.CONFIRM_NEW -> key(state.step) {
                val confirming = state.step == CodeRecoveryStep.CONFIRM_NEW
                Text(if (confirming) "Confirm your new $secret" else "Choose a new $secret", style = MaterialTheme.typography.titleMedium)
                if (state.kind == CredentialKind.PIN) {
                    PinDots(state.enteredLength)
                    StrengthLabel(state.strength)
                    PinPad(onDigit = p::append, onBackspace = p::backspace, onSubmit = p::next, submitEnabled = state.enteredLength > 0, submitLabel = if (confirming) "Reset PIN" else "Next")
                } else {
                    SecretField(if (confirming) "Repeat passphrase" else "New passphrase", onChange = p::setEntry, imeDone = p::next)
                    StrengthLabel(state.strength)
                    Button(onClick = p::next, enabled = state.enteredLength > 0, modifier = Modifier.fillMaxWidth()) { Text(if (confirming) "Reset passphrase" else "Next") }
                }
            }
            CodeRecoveryStep.APPLYING -> { CircularProgressIndicator(); Text("Setting your new $secret…") }
            CodeRecoveryStep.DONE -> Text("Done. Opening your vault…")
        }
        MessageText(state.message, isError = state.step != CodeRecoveryStep.DONE)
    }
}
