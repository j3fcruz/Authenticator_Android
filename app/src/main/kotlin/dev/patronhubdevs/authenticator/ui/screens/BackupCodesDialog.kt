package dev.patronhubdevs.authenticator.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import androidx.compose.ui.window.SecureFlagPolicy
import dev.patronhubdevs.authenticator.AppContainer
import dev.patronhubdevs.authenticator.feature.authentication.BackupCodesPresenter
import dev.patronhubdevs.authenticator.feature.authentication.BackupCodesStep
import dev.patronhubdevs.authenticator.feature.settings.CredentialKind
import dev.patronhubdevs.authenticator.ui.common.asString
import dev.patronhubdevs.authenticator.ui.common.observeAsState
import dev.patronhubdevs.authenticator.ui.components.MessageText
import dev.patronhubdevs.authenticator.ui.components.PinDots
import dev.patronhubdevs.authenticator.ui.components.PinPad
import dev.patronhubdevs.authenticator.ui.components.SecretField
import kotlinx.coroutines.delay

/**
 * Settings › Backup codes: confirm → re-enter the PIN/passphrase → the ten NEW codes are shown once. The window is ALWAYS FLAG_SECURE (even if the
 * user turned screenshot protection off) because the codes can reset the PIN. Closing the dialog or locking the vault wipes them.
 */
@Composable
fun BackupCodesDialog(container: AppContainer, p: BackupCodesPresenter) {
    val state by p.state.observeAsState()
    if (state.step == BackupCodesStep.IDLE) {
        state.message?.let { msg ->
            AlertDialog(onDismissRequest = p::dismissMessage, confirmButton = { TextButton(onClick = p::dismissMessage) { Text("OK") } }, text = { Text(msg.asString()) })
        }
        return
    }
    LaunchedEffect(Unit) { while (true) { delay(1000); p.tick() } } // vault-lock check and lockout countdown
    Dialog(onDismissRequest = p::close, properties = DialogProperties(usePlatformDefaultWidth = false, dismissOnClickOutside = false, securePolicy = SecureFlagPolicy.SecureOn)) {
        Surface(shape = MaterialTheme.shapes.extraLarge, modifier = Modifier.fillMaxWidth(0.94f).padding(vertical = 24.dp)) {
            Column(Modifier.verticalScroll(rememberScrollState()).padding(20.dp), verticalArrangement = Arrangement.spacedBy(12.dp), horizontalAlignment = Alignment.CenterHorizontally) {
                Text("Backup codes", style = MaterialTheme.typography.titleLarge, modifier = Modifier.semantics { heading() })
                when (state.step) {
                    BackupCodesStep.AUTHENTICATE, BackupCodesStep.VERIFYING -> {
                        val ready = state.step == BackupCodesStep.AUTHENTICATE && state.enteredLength > 0 && state.lockoutRemainingSeconds == 0L
                        Text("This creates ten NEW backup codes. Any earlier codes stop working.", style = MaterialTheme.typography.bodyMedium)
                        if (state.kind == CredentialKind.PIN) {
                            Text("Enter your PIN to continue", style = MaterialTheme.typography.bodyLarge)
                            PinDots(state.enteredLength)
                            PinPad(p::append, p::backspace, p::submit, submitEnabled = ready, submitLabel = "Create codes")
                        } else {
                            Text("Enter your passphrase to continue", style = MaterialTheme.typography.bodyLarge)
                            SecretField("Passphrase", p::setEntry, imeDone = p::submit)
                            Button(onClick = p::submit, enabled = ready) { Text("Create codes") }
                        }
                        if (state.lockoutRemainingSeconds > 0) Text("Try again in ${state.lockoutRemainingSeconds} s", color = MaterialTheme.colorScheme.error)
                        if (state.step == BackupCodesStep.VERIFYING) CircularProgressIndicator()
                        MessageText(state.message, isError = true)
                        TextButton(onClick = p::close) { Text("Cancel") }
                    }
                    BackupCodesStep.SHOWING -> {
                        Text(BACKUP_CODES_EXPLANATION, style = MaterialTheme.typography.bodyMedium)
                        RecoveryCodesList(state.codes, onCopy = { container.clipboard.copy("Backup codes", state.codes.joinToString("\n"), 60) })
                        Button(onClick = p::close, modifier = Modifier.fillMaxWidth()) { Text("I have saved them") }
                    }
                    BackupCodesStep.IDLE -> Unit
                }
            }
        }
    }
}
