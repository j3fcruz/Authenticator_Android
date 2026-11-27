package dev.patronhubdevs.authenticator.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.QrCodeScanner
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import dev.patronhubdevs.authenticator.AppContainer
import dev.patronhubdevs.authenticator.core.otp.OtpAlgorithm
import dev.patronhubdevs.authenticator.core.otp.OtpType
import dev.patronhubdevs.authenticator.feature.accounts.AccountEditorPresenter
import dev.patronhubdevs.authenticator.feature.accounts.AddAccountEffect
import dev.patronhubdevs.authenticator.feature.accounts.AddAccountPresenter
import dev.patronhubdevs.authenticator.feature.accounts.AddField
import dev.patronhubdevs.authenticator.feature.accounts.EditorOutcome
import dev.patronhubdevs.authenticator.feature.accounts.FieldError
import dev.patronhubdevs.authenticator.feature.vault.IconCatalog
import dev.patronhubdevs.authenticator.ui.common.CollectEffects
import dev.patronhubdevs.authenticator.ui.common.PresenterViewModel
import dev.patronhubdevs.authenticator.ui.components.ConfirmDialog
import dev.patronhubdevs.authenticator.ui.components.MessageText
import dev.patronhubdevs.authenticator.ui.components.ScreenTitle
import dev.patronhubdevs.authenticator.ui.components.builtinIcon
import java.text.DateFormat
import java.util.Date
import java.util.UUID

private fun errorText(e: FieldError?): String? = when (e) {
    null -> null; FieldError.REQUIRED -> "Required"; FieldError.TOO_LONG -> "Too long"; FieldError.INVALID_SECRET -> "Not a valid setup key (letters A–Z and digits 2–7)"; FieldError.OUT_OF_RANGE -> "Out of range"
}

@Composable
private fun Field(label: String, value: String, error: FieldError?, onChange: (String) -> Unit, keyboard: KeyboardOptions = KeyboardOptions.Default, secret: Boolean = false) {
    OutlinedTextField(value, onChange, label = { Text(label) }, isError = error != null, supportingText = { errorText(error)?.let { Text(it) } }, singleLine = true, keyboardOptions = keyboard,
        visualTransformation = if (secret) PasswordVisualTransformation() else androidx.compose.ui.text.input.VisualTransformation.None, modifier = Modifier.fillMaxWidth())
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun IconPicker(selected: String?, onSelect: (String?) -> Unit) {
    Text("Icon", style = MaterialTheme.typography.labelLarge)
    FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        FilterChip(selected == null, { onSelect(null) }, label = { Text("Automatic") })
        IconCatalog.KEYS.forEach { key -> FilterChip(selected == key, { onSelect(key) }, label = { Text(key) }, leadingIcon = { builtinIcon(key)?.let { Icon(it, contentDescription = null) } }) }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun AddAccountScreen(container: AppContainer, onScan: () -> Unit, onDone: (UUID) -> Unit, onOpenExisting: (UUID) -> Unit) {
    val vm = viewModel(key = "add") {
        val p = AddAccountPresenter({ container.session }, container.vaultManager, container.clock, container.inbox, container.runner)
        PresenterViewModel(p, p.state) { it.clearForm() }
    }
    val p = vm.presenter
    val state by vm.state.collectAsStateWithLifecycle()
    LaunchedEffect(Unit) { p.consumeInbox() }
    CollectEffects(p.effects) { if (it is AddAccountEffect.Added) onDone(it.id) }
    val f = state.form
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        ScreenTitle(if (state.fromQr) "Confirm scanned account" else "Add account")
        if (!state.fromQr) OutlinedButton(onClick = onScan, modifier = Modifier.fillMaxWidth()) { Icon(Icons.Filled.QrCodeScanner, contentDescription = null); Text("  Scan QR code") }
        Field("Service (issuer)", f.issuer, state.errors[AddField.ISSUER], p::setIssuer, KeyboardOptions(capitalization = KeyboardCapitalization.Words))
        Field("Account or username", f.account, state.errors[AddField.ACCOUNT], p::setAccount, KeyboardOptions(keyboardType = KeyboardType.Email))
        Field("Setup key", f.secret, state.errors[AddField.SECRET], p::setSecret, KeyboardOptions(capitalization = KeyboardCapitalization.Characters, keyboardType = KeyboardType.Password), secret = true)
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            FilterChip(f.type == OtpType.TOTP, { p.setType(OtpType.TOTP) }, label = { Text("Time-based (TOTP)") })
            FilterChip(f.type == OtpType.HOTP, { p.setType(OtpType.HOTP) }, label = { Text("Counter (HOTP)") })
        }
        Text("Advanced", style = MaterialTheme.typography.labelLarge)
        FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            OtpAlgorithm.entries.forEach { a -> FilterChip(f.algorithm == a, { p.setAlgorithm(a) }, label = { Text(a.uriName) }) }
            listOf(6, 7, 8).forEach { d -> FilterChip(f.digits == d, { p.setDigits(d) }, label = { Text("$d digits") }) }
        }
        if (f.type == OtpType.TOTP) Field("Period (seconds)", f.period, state.errors[AddField.PERIOD], p::setPeriod, KeyboardOptions(keyboardType = KeyboardType.Number))
        else Field("Counter", f.counter, state.errors[AddField.COUNTER], p::setCounter, KeyboardOptions(keyboardType = KeyboardType.Number))
        Field("Category (optional)", f.category, state.errors[AddField.CATEGORY], p::setCategory)
        Row(verticalAlignment = Alignment.CenterVertically) { Text("Favorite", Modifier.weight(1f)); Switch(f.favorite, p::setFavorite) }
        IconPicker(f.iconKey, p::setIcon)
        if (state.weakSecret) Text("This service uses a short setup key. It works, but it is weaker than recommended.", color = MaterialTheme.colorScheme.error)
        MessageText(state.message, isError = !state.done)
        state.duplicate?.let { d -> TextButton(onClick = { onOpenExisting(d.existingId) }) { Text("Open the existing account (${d.existingTitle})") } }
        Button(onClick = p::submit, enabled = !state.saving, modifier = Modifier.fillMaxWidth()) { if (state.saving) CircularProgressIndicator() else Text("Save account") }
    }
}

@Composable
fun AccountDetailScreen(container: AppContainer, id: UUID, editing: Boolean, onEdit: () -> Unit, onClosed: () -> Unit) {
    val vm = viewModel(key = "editor-$id") {
        val p = AccountEditorPresenter({ container.session }, container.vaultManager, container.unlockCoordinator,
            { container.settingsPresenter.current.credentialKind }, container.runner).also { it.load(id) }
        PresenterViewModel(p, p.state) { it.onLocked() }
    }
    val p = vm.presenter
    val state by vm.state.collectAsStateWithLifecycle()
    LaunchedEffect(state.outcome) { if (state.outcome == EditorOutcome.DELETED || state.outcome == EditorOutcome.NOT_FOUND || (editing && state.outcome == EditorOutcome.SAVED)) onClosed() }
    val d = state.details ?: return
    val f = state.form
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        ScreenTitle(if (editing) "Edit account" else f.issuer.ifBlank { f.account })
        if (editing) {
            Field("Service (issuer)", f.issuer, state.errors[AddField.ISSUER], p::setIssuer)
            Field("Account or username", f.account, state.errors[AddField.ACCOUNT], p::setAccount)
            Field("Category", f.category, state.errors[AddField.CATEGORY], p::setCategory)
            Row(verticalAlignment = Alignment.CenterVertically) { Text("Favorite", Modifier.weight(1f)); Switch(f.favorite, p::setFavorite) }
            IconPicker(f.iconKey, p::setIcon)
            Button(onClick = p::save, enabled = state.dirty && !state.busy, modifier = Modifier.fillMaxWidth()) { Text("Save changes") }
        } else {
            Text(f.account, style = MaterialTheme.typography.bodyLarge)
            if (f.category.isNotBlank()) Text("Category: ${f.category}")
            Text(if (d.type == OtpType.TOTP) "Time-based · ${d.algorithm.uriName} · ${d.digits} digits · every ${d.periodSeconds} s" else "Counter-based · ${d.algorithm.uriName} · ${d.digits} digits · counter ${d.counter}")
            Text("Added ${DateFormat.getDateInstance().format(Date(d.createdAtEpochSeconds * 1000))}", color = MaterialTheme.colorScheme.onSurfaceVariant)
            Text("The setup key is not shown here. To move this account, long-press it in the account list to show its transfer QR code, or use an encrypted backup.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            Button(onClick = onEdit, modifier = Modifier.fillMaxWidth()) { Text("Edit") }
            OutlinedButton(onClick = p::requestDelete, modifier = Modifier.fillMaxWidth()) { Text("Delete account", color = MaterialTheme.colorScheme.error) }
        }
        MessageText(state.message, isError = state.outcome == EditorOutcome.NONE)
    }
    if (state.confirmingDelete) ConfirmDialog(
        title = "Delete this account?", body = "You will no longer be able to generate codes for ${f.issuer.ifBlank { f.account }}. Make sure you can still sign in to that service (for example with recovery codes) before deleting. You will need to enter your ${if (state.deleteKind == dev.patronhubdevs.authenticator.feature.settings.CredentialKind.PASSPHRASE) "passphrase" else "PIN"} to continue.",
        confirmLabel = "Continue", onConfirm = p::confirmDelete, onDismiss = p::cancelDelete, destructive = true,
    )
    if (state.deleteStep == dev.patronhubdevs.authenticator.feature.accounts.DeleteStep.AUTHENTICATE || state.deleteStep == dev.patronhubdevs.authenticator.feature.accounts.DeleteStep.VERIFYING)
        DeleteAuthDialog(state, f.issuer.ifBlank { f.account }, p)
}

/** Second step of deleting an account: the vault PIN/passphrase (same lockout as the lock screen). */
@Composable
private fun DeleteAuthDialog(state: dev.patronhubdevs.authenticator.feature.accounts.EditorState, name: String, p: AccountEditorPresenter) {
    val verifying = state.deleteStep == dev.patronhubdevs.authenticator.feature.accounts.DeleteStep.VERIFYING
    val ready = !verifying && state.deleteEnteredLength > 0 && state.lockoutRemainingSeconds == 0L
    androidx.compose.ui.window.Dialog(onDismissRequest = p::cancelDelete, properties = androidx.compose.ui.window.DialogProperties(usePlatformDefaultWidth = false, dismissOnClickOutside = false)) {
        androidx.compose.material3.Surface(shape = MaterialTheme.shapes.extraLarge, modifier = Modifier.fillMaxWidth(0.94f).padding(vertical = 24.dp)) {
            Column(Modifier.verticalScroll(rememberScrollState()).padding(20.dp), verticalArrangement = Arrangement.spacedBy(12.dp), horizontalAlignment = Alignment.CenterHorizontally) {
                Text("Delete $name", style = MaterialTheme.typography.titleLarge)
                if (state.deleteKind == dev.patronhubdevs.authenticator.feature.settings.CredentialKind.PIN) {
                    Text("Enter your PIN to delete this account", style = MaterialTheme.typography.bodyLarge)
                    dev.patronhubdevs.authenticator.ui.components.PinDots(state.deleteEnteredLength)
                    dev.patronhubdevs.authenticator.ui.components.PinPad(p::appendDeleteChar, p::backspaceDelete, p::submitDelete, submitEnabled = ready, submitLabel = "Delete")
                } else {
                    Text("Enter your passphrase to delete this account", style = MaterialTheme.typography.bodyLarge)
                    dev.patronhubdevs.authenticator.ui.components.SecretField("Passphrase", p::setDeleteSecret, imeDone = p::submitDelete)
                    Button(onClick = p::submitDelete, enabled = ready) { Text("Delete", color = MaterialTheme.colorScheme.error) }
                }
                if (verifying) androidx.compose.material3.CircularProgressIndicator()
                MessageText(state.message, isError = true)
                androidx.compose.material3.TextButton(onClick = p::cancelDelete) { Text("Cancel") }
            }
        }
    }
}
