package dev.patronhubdevs.authenticator.ui.screens

import androidx.core.net.toUri
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import dev.patronhubdevs.authenticator.AppContainer
import dev.patronhubdevs.authenticator.core.backup.BackupCodec
import dev.patronhubdevs.authenticator.core.vault.RestoreMode
import dev.patronhubdevs.authenticator.feature.backup.BackupEffect
import dev.patronhubdevs.authenticator.feature.backup.BackupPresenter
import dev.patronhubdevs.authenticator.feature.backup.CreateStep
import dev.patronhubdevs.authenticator.feature.backup.RestoreStep
import dev.patronhubdevs.authenticator.feature.backup.BackupSaveFlow
import dev.patronhubdevs.authenticator.feature.common.PickerKind
import dev.patronhubdevs.authenticator.feature.importer.AegisImportPresenter
import dev.patronhubdevs.authenticator.feature.importer.AegisStep
import dev.patronhubdevs.authenticator.core.aegis.RejectReason
import dev.patronhubdevs.authenticator.ui.common.CollectEffects
import dev.patronhubdevs.authenticator.ui.common.PresenterViewModel
import dev.patronhubdevs.authenticator.ui.components.MessageText
import dev.patronhubdevs.authenticator.ui.components.ScreenTitle
import dev.patronhubdevs.authenticator.ui.components.SecretField
import dev.patronhubdevs.authenticator.ui.components.TypedConfirmDialog
import java.io.ByteArrayOutputStream

/** Reads at most [limit] bytes (a larger file is reported as too large without loading it all). */
private fun readCapped(input: java.io.InputStream, limit: Int): ByteArray? {
    val out = ByteArrayOutputStream(); val buf = ByteArray(64 * 1024); var total = 0
    while (true) { val n = input.read(buf); if (n < 0) break; total += n; if (total > limit) return ByteArray(limit + 1); out.write(buf, 0, n) }
    return out.toByteArray()
}

/**
 * Backups are written and read only through the Storage Access Framework (the user picks the location; no storage permission). After writing,
 * the file is read back and compared byte for byte before success is reported.
 */
@Composable
fun BackupScreen(container: AppContainer, onRestored: () -> Unit) {
    val vm = viewModel(key = "backup") {
        val p = BackupPresenter(container.vaultManager, { container.session }, container.clock, runner = container.runner)
        PresenterViewModel(p, p.state) { it.dispose() }
    }
    val p = vm.presenter
    val state by vm.state.collectAsStateWithLifecycle()
    val resolver = LocalContext.current.contentResolver
    val limit = BackupCodec.MAX_PAYLOAD_BYTES + 2048
    var showReplace by remember { mutableStateOf(false) }

    // F-01: results arrive through the root ExternalPickerHost; the pending export lives in the presenter (ViewModel), not in composition state.
    DisposableEffect(p) {
        val save: (String?) -> Unit = { uri ->
            BackupSaveFlow.onLocationChosen(p, uri, container.runner,
                write = { u, bytes ->
                    val target = u.toUri()
                    resolver.openOutputStream(target, "wt")?.use { it.write(bytes); it.flush() } ?: error("cannot open")
                    resolver.openInputStream(target)?.use { readCapped(it, limit) }
                },
                delete = { container.deleteDocument(it) })
        }
        val open: (String?) -> Unit = { uri ->
            if (uri != null) container.runner.run({ resolver.openInputStream(uri.toUri())?.use { readCapped(it, limit) } }) { r -> p.onFileChosen(r.getOrNull()) }
        }
        container.pickers.register(PickerKind.CREATE_BACKUP, save)
        container.pickers.register(PickerKind.OPEN_BACKUP, open)
        onDispose { container.pickers.unregister(PickerKind.CREATE_BACKUP, save); container.pickers.unregister(PickerKind.OPEN_BACKUP, open) }
    }
    CollectEffects(p.effects) { effect ->
        when (effect) {
            is BackupEffect.SaveFile -> { effect.bytes.fill(0); if (!container.launchPicker(PickerKind.CREATE_BACKUP, effect.suggestedName)) p.onWriteCancelled() }
            BackupEffect.VaultChanged -> onRestored()
        }
    }

    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        ScreenTitle("Backup & restore")
        Text("Create a backup", style = MaterialTheme.typography.titleMedium)
        Text("The backup is encrypted with this password (Argon2id + AES-256-GCM). It is independent of this phone: you can restore it on a new device. Without the password nobody — including us — can open it.", style = MaterialTheme.typography.bodyMedium)
        SecretField("Backup password (at least 8 characters)", p::setPassword)
        SecretField("Repeat password", p::setConfirm)
        state.passwordStrength?.let { StrengthLabel(it) }
        Button(onClick = p::startCreate, enabled = state.createStep != CreateStep.WORKING && state.passwordLength > 0, modifier = Modifier.fillMaxWidth()) {
            if (state.createStep == CreateStep.WORKING) CircularProgressIndicator() else Text("Create and save backup")
        }
        HorizontalDivider()
        Text("Restore a backup", style = MaterialTheme.typography.titleMedium)
        when (state.restoreStep) {
            RestoreStep.IDLE, RestoreStep.DONE -> OutlinedButton(onClick = { container.launchPicker(PickerKind.OPEN_BACKUP) }, modifier = Modifier.fillMaxWidth()) { Text("Choose backup file") }
            RestoreStep.NEEDS_PASSWORD, RestoreStep.CHECKING -> {
                SecretField("Backup password", p::setRestorePassword, imeDone = p::submitRestorePassword)
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(onClick = p::submitRestorePassword, enabled = state.restoreStep != RestoreStep.CHECKING && state.restorePasswordLength > 0) { Text("Open backup") }
                    OutlinedButton(onClick = p::cancelRestore) { Text("Cancel") }
                }
                if (state.restoreStep == RestoreStep.CHECKING) CircularProgressIndicator()
            }
            RestoreStep.PREVIEW, RestoreStep.WORKING -> state.preview?.let { pv ->
                Text("This backup contains ${pv.entriesInBackup} accounts: ${pv.newEntries} new, ${pv.duplicates} already in your vault. Your vault has ${pv.currentEntries}.")
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    FilterChip(state.mode == RestoreMode.MERGE, { p.chooseMode(RestoreMode.MERGE) }, label = { Text("Merge (keep mine)") })
                    FilterChip(state.mode == RestoreMode.REPLACE, { p.chooseMode(RestoreMode.REPLACE) }, label = { Text("Replace everything") })
                }
                when (state.mode) {
                    RestoreMode.MERGE -> Button(onClick = p::confirmMerge, enabled = state.restoreStep != RestoreStep.WORKING, modifier = Modifier.fillMaxWidth()) { Text("Add ${pv.newEntries} accounts") }
                    RestoreMode.REPLACE -> Button(onClick = { showReplace = true }, enabled = state.restoreStep != RestoreStep.WORKING, modifier = Modifier.fillMaxWidth()) { Text("Replace my ${pv.currentEntries} accounts…", color = MaterialTheme.colorScheme.onError) }
                    null -> Unit
                }
                OutlinedButton(onClick = p::cancelRestore) { Text("Cancel") }
                if (state.restoreStep == RestoreStep.WORKING) CircularProgressIndicator()
            }
        }
        state.summary?.let { Text("Added ${it.added}, skipped ${it.skippedDuplicates} duplicates, removed ${it.removed}.") }
        MessageText(state.message, state.messageIsError)
        HorizontalDivider()
        AegisImportSection(container, readCappedLimit = limit, onImported = onRestored)
    }
    if (showReplace) TypedConfirmDialog(
        title = "Replace all accounts?", body = "Every account currently in your vault will be removed and replaced by the backup. This cannot be undone.",
        phrase = BackupPresenter.REPLACE_PHRASE, confirmLabel = "Replace", onConfirm = { showReplace = false; p.confirmReplace(it) }, onDismiss = { showReplace = false },
    )
}

private fun reasonText(r: RejectReason) = when (r) {
    RejectReason.UNSUPPORTED_TYPE_STEAM -> "Steam codes are not supported"; RejectReason.UNSUPPORTED_TYPE_MOTP -> "mOTP is not supported"
    RejectReason.UNSUPPORTED_TYPE_YANDEX -> "Yandex codes are not supported"; RejectReason.UNSUPPORTED_TYPE_OTHER -> "Unknown code type"
    RejectReason.INVALID_SECRET -> "Invalid secret"; RejectReason.UNSUPPORTED_ALGORITHM -> "Unsupported algorithm"; RejectReason.UNSUPPORTED_DIGITS -> "Unsupported number of digits"
    RejectReason.INVALID_PERIOD -> "Invalid period"; RejectReason.INVALID_COUNTER -> "Invalid counter"; RejectReason.MISSING_FIELD -> "Missing information"; RejectReason.INVALID_TEXT -> "Invalid name"
}

/** Import from an Aegis export (plain or password-encrypted). Merge only: existing accounts are never replaced. */
@Composable
private fun AegisImportSection(container: AppContainer, readCappedLimit: Int, onImported: () -> Unit) {
    val vm = viewModel(key = "aegis-import") {
        val p = AegisImportPresenter(container.vaultManager, { container.session }, container.clock, container.runner)
        PresenterViewModel(p, p.state) { it.dispose() }
    }
    val p = vm.presenter
    val state by vm.state.collectAsStateWithLifecycle()
    val resolver = LocalContext.current.contentResolver
    DisposableEffect(p) {
        val open: (String?) -> Unit = { uri ->
            if (uri != null) container.runner.run({ resolver.openInputStream(uri.toUri())?.use { readCapped(it, readCappedLimit) } }) { r -> p.onFileChosen(r.getOrNull()) }
        }
        container.pickers.register(PickerKind.OPEN_AEGIS, open)
        onDispose { container.pickers.unregister(PickerKind.OPEN_AEGIS, open) }
    }
    CollectEffects(p.effects) { if (it == BackupEffect.VaultChanged) onImported() }
    Text("Import from Aegis", style = MaterialTheme.typography.titleMedium)
    Text("Use an Aegis export (Aegis › Settings › Import & Export › Export). Encrypted exports need the Aegis password. Your current accounts are kept.", style = MaterialTheme.typography.bodyMedium)
    when (state.step) {
        AegisStep.IDLE, AegisStep.DONE -> OutlinedButton(onClick = { container.launchPicker(PickerKind.OPEN_AEGIS) }, modifier = Modifier.fillMaxWidth()) { Text("Choose Aegis export") }
        AegisStep.NEEDS_PASSWORD, AegisStep.DECRYPTING -> {
            SecretField("Aegis password", p::setPassword, imeDone = p::submitPassword)
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(onClick = p::submitPassword, enabled = state.step == AegisStep.NEEDS_PASSWORD && state.passwordLength > 0) { Text("Open export") }
                OutlinedButton(onClick = p::cancel) { Text("Cancel") }
            }
            if (state.step == AegisStep.DECRYPTING) CircularProgressIndicator()
        }
        AegisStep.PREVIEW, AegisStep.IMPORTING -> state.preview?.let { pv ->
            Text("${pv.inFile} records in the export: ${pv.newEntries} will be added, ${pv.duplicates} are already in your vault, ${pv.rejected.size} cannot be imported.")
            pv.rejected.forEach { r -> Text("• ${listOfNotNull(r.issuer, r.name).joinToString(" – ").ifBlank { "Record ${r.index + 1}" }}: ${reasonText(r.reason)}", color = MaterialTheme.colorScheme.error) }
            if (pv.notesNotImported > 0) Text("${pv.notesNotImported} notes will not be imported.")
            if (pv.iconsNotImported > 0) Text("${pv.iconsNotImported} custom icons will not be imported (built-in icons are used).")
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(onClick = p::confirmImport, enabled = state.step == AegisStep.PREVIEW && pv.newEntries > 0) { Text("Import ${pv.newEntries} accounts") }
                OutlinedButton(onClick = p::cancel) { Text("Cancel") }
            }
            if (state.step == AegisStep.IMPORTING) CircularProgressIndicator()
        }
    }
    state.added?.let { Text("Imported $it accounts, skipped ${state.skipped ?: 0} duplicates.") }
    MessageText(state.message, state.isError)
}
