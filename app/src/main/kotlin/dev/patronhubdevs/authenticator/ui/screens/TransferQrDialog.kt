package dev.patronhubdevs.authenticator.ui.screens

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import androidx.compose.ui.window.SecureFlagPolicy
import dev.patronhubdevs.authenticator.core.qr.QrMatrix
import dev.patronhubdevs.authenticator.feature.common.UiText
import dev.patronhubdevs.authenticator.feature.settings.CredentialKind
import dev.patronhubdevs.authenticator.feature.transfer.TransferQrPresenter
import dev.patronhubdevs.authenticator.feature.transfer.TransferStep
import dev.patronhubdevs.authenticator.ui.common.asString
import dev.patronhubdevs.authenticator.ui.common.observeAsState
import dev.patronhubdevs.authenticator.ui.components.MessageText
import dev.patronhubdevs.authenticator.ui.components.PinDots
import dev.patronhubdevs.authenticator.ui.components.PinPad
import dev.patronhubdevs.authenticator.ui.components.SecretField
import kotlinx.coroutines.delay
import kotlin.math.floor

/**
 * Long-press → "Transfer to another app". The window is ALWAYS FLAG_SECURE ([SecureFlagPolicy.SecureOn]), even if the user disabled screenshot
 * protection for the rest of the app: the QR is the account's permanent secret.
 */
@Composable
fun TransferQrDialog(p: TransferQrPresenter) {
    val state by p.state.observeAsState()
    if (state.step == TransferStep.IDLE) {
        state.message?.let { msg ->
            AlertDialog(onDismissRequest = p::dismissMessage, confirmButton = { TextButton(onClick = p::dismissMessage) { Text("OK") } }, text = { Text(msg.asString()) })
        }
        return
    }
    LaunchedEffect(Unit) { while (true) { delay(1000); p.tick() } } // countdown, expiry, lock check, lockout countdown
    Dialog(onDismissRequest = p::close, properties = DialogProperties(usePlatformDefaultWidth = false, dismissOnClickOutside = false, securePolicy = SecureFlagPolicy.SecureOn)) {
        Surface(shape = MaterialTheme.shapes.extraLarge, modifier = Modifier.fillMaxWidth(0.94f).padding(vertical = 24.dp)) {
            Column(Modifier.verticalScroll(rememberScrollState()).padding(20.dp), verticalArrangement = Arrangement.spacedBy(12.dp), horizontalAlignment = Alignment.CenterHorizontally) {
                Text("Transfer to another app", style = MaterialTheme.typography.titleLarge, modifier = Modifier.semantics { heading() })
                Text(listOfNotNull(state.issuer, state.accountName).joinToString(" – "), style = MaterialTheme.typography.titleMedium)
                when (state.step) {
                    TransferStep.CONFIRM -> {
                        Text("This QR code contains the secret key of this account. Anyone who sees or photographs it can generate your codes — permanently. Show it only to your other device, in private.",
                            color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodyMedium)
                        Notes(state.notes.map { UiText(it) })
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            OutlinedButton(onClick = p::close) { Text("Cancel") }
                            Button(onClick = p::confirm) { Text("Continue") }
                        }
                    }
                    TransferStep.AUTHENTICATE, TransferStep.VERIFYING -> {
                        val ready = state.step == TransferStep.AUTHENTICATE && state.enteredLength > 0 && state.lockoutRemainingSeconds == 0L
                        if (state.kind == CredentialKind.PIN) {
                            Text("Enter your PIN to show the QR code", style = MaterialTheme.typography.bodyLarge)
                            PinDots(state.enteredLength)
                            PinPad(p::append, p::backspace, p::submit, submitEnabled = ready, submitLabel = "Show")
                        } else {
                            Text("Enter your passphrase to show the QR code", style = MaterialTheme.typography.bodyLarge)
                            SecretField("Passphrase", p::setEntry, imeDone = p::submit)
                            Button(onClick = p::submit, enabled = ready) { Text("Show QR code") }
                        }
                        if (state.step == TransferStep.VERIFYING) CircularProgressIndicator()
                        MessageText(state.message, isError = true)
                        TextButton(onClick = p::close) { Text("Cancel") }
                    }
                    TransferStep.SHOWING -> {
                        state.qr?.let { QrImage(it, Modifier.fillMaxWidth().aspectRatio(1f)) }
                        Text("Scan this with the other authenticator app, then check that both apps show the same code.", style = MaterialTheme.typography.bodyMedium)
                        Text("Hides in ${state.secondsLeft} s", style = MaterialTheme.typography.labelLarge, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        Notes(state.notes.map { UiText(it) })
                        Button(onClick = p::close) { Text("Done") }
                    }
                    TransferStep.IDLE -> Unit
                }
            }
        }
    }
}

@Composable
private fun Notes(notes: List<UiText>) {
    notes.forEach { Text("• ${it.asString()}", style = MaterialTheme.typography.bodySmall, modifier = Modifier.fillMaxWidth()) }
}

/** Black modules on white with the standard quiet zone, regardless of theme; whole-pixel cells so no gaps appear between modules. */
@Composable
private fun QrImage(m: QrMatrix, modifier: Modifier = Modifier) {
    Canvas(modifier.background(Color.White).semantics { contentDescription = "QR code for transferring this account to another authenticator app" }) {
        val total = m.size + 2 * QrMatrix.QUIET_ZONE
        val cell = floor(size.minDimension / total)
        if (cell < 1f) return@Canvas
        val origin = Offset((size.width - cell * total) / 2f + cell * QrMatrix.QUIET_ZONE, (size.height - cell * total) / 2f + cell * QrMatrix.QUIET_ZONE)
        for (y in 0 until m.size) for (x in 0 until m.size) if (m[x, y]) {
            drawRect(Color.Black, topLeft = Offset(origin.x + x * cell, origin.y + y * cell), size = Size(cell, cell))
        }
    }
}
