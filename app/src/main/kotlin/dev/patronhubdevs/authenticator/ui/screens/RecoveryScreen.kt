package dev.patronhubdevs.authenticator.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import dev.patronhubdevs.authenticator.AppContainer
import dev.patronhubdevs.authenticator.core.vault.WipeConfirmation
import dev.patronhubdevs.authenticator.feature.authentication.RecoveryEffect
import dev.patronhubdevs.authenticator.feature.authentication.RecoveryPresenter
import dev.patronhubdevs.authenticator.feature.authentication.RecoveryReason
import dev.patronhubdevs.authenticator.feature.authentication.RecoveryStep
import dev.patronhubdevs.authenticator.ui.common.CollectEffects
import dev.patronhubdevs.authenticator.ui.common.PresenterViewModel
import dev.patronhubdevs.authenticator.ui.components.MessageText
import dev.patronhubdevs.authenticator.ui.components.ScreenTitle
import dev.patronhubdevs.authenticator.ui.components.TypedConfirmDialog

@Composable
fun RecoveryScreen(container: AppContainer, reason: RecoveryReason, onBack: () -> Unit, onGoToSetup: () -> Unit) {
    val vm = viewModel(key = "recovery") {
        val p = RecoveryPresenter(container.vaultManager, container::onVaultWiped, container.runner).also { it.begin(reason) }
        PresenterViewModel(p, p.state)
    }
    val p = vm.presenter
    val state by vm.state.collectAsStateWithLifecycle()
    CollectEffects(p.effects) { if (it is RecoveryEffect.GoToSetup) onGoToSetup() }
    Column(Modifier.fillMaxSize().padding(24.dp), verticalArrangement = Arrangement.spacedBy(16.dp)) {
        ScreenTitle("Recovery")
        Text(when (state.reason) {
            RecoveryReason.VAULT_DAMAGED -> "If you forgot your PIN, or the vault data is damaged, the vault cannot be opened — there is no back door, by design."
            RecoveryReason.NO_VAULT -> "No vault was found on this device."
        })
        Text("The way back is your encrypted backup file: erase this vault, create a new one, then restore the backup in Settings › Backup & restore.", style = MaterialTheme.typography.bodyMedium)
        Text("Without a backup, the accounts in this vault are lost and must be re-added from each service.", color = MaterialTheme.colorScheme.error)
        Button(onClick = p::proceedToErase, colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.error), enabled = !state.busy, modifier = Modifier.fillMaxWidth()) { Text("Erase this vault…") }
        OutlinedButton(onClick = onBack, modifier = Modifier.fillMaxWidth()) { Text("Back") }
        MessageText(state.message, isError = state.step != RecoveryStep.WIPED)
    }
    if (state.step == RecoveryStep.CONFIRM_WIPE) TypedConfirmDialog(
        title = "Erase the vault?", body = "This permanently deletes every account in this vault on this device.",
        phrase = WipeConfirmation.PHRASE, confirmLabel = "Erase", onConfirm = p::confirmErase, onDismiss = p::cancel,
    )
}
