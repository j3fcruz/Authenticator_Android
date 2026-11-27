package dev.patronhubdevs.authenticator.ui.screens

import androidx.compose.foundation.clickable
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.Button
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import dev.patronhubdevs.authenticator.AppContainer
import dev.patronhubdevs.authenticator.feature.authentication.BackupCodesPresenter
import dev.patronhubdevs.authenticator.feature.authentication.ChangePinPresenter
import dev.patronhubdevs.authenticator.feature.authentication.ChangePinStep
import dev.patronhubdevs.authenticator.feature.authentication.SecurityEffect
import dev.patronhubdevs.authenticator.feature.authentication.SecurityStatusPresenter
import dev.patronhubdevs.authenticator.feature.authentication.StatusId
import dev.patronhubdevs.authenticator.feature.authentication.StatusLevel
import dev.patronhubdevs.authenticator.feature.licenses.OpenSourceLicenses
import dev.patronhubdevs.authenticator.feature.settings.AppSettings
import dev.patronhubdevs.authenticator.feature.settings.CredentialKind
import dev.patronhubdevs.authenticator.feature.settings.ThemeMode
import dev.patronhubdevs.authenticator.ui.common.CollectEffects
import dev.patronhubdevs.authenticator.ui.common.PresenterViewModel
import dev.patronhubdevs.authenticator.ui.common.observeAsState
import dev.patronhubdevs.authenticator.ui.common.rememberBiometricLauncher
import dev.patronhubdevs.authenticator.ui.components.ConfirmDialog
import dev.patronhubdevs.authenticator.ui.components.MessageText
import dev.patronhubdevs.authenticator.ui.components.PinDots
import dev.patronhubdevs.authenticator.ui.components.PinPad
import dev.patronhubdevs.authenticator.ui.components.ScreenTitle
import dev.patronhubdevs.authenticator.ui.components.SecretField
import dev.patronhubdevs.authenticator.ui.theme.LocalPhdColors

@Composable
private fun SectionTitle(text: String) = Text(text, style = MaterialTheme.typography.titleSmall, color = MaterialTheme.colorScheme.primary, modifier = Modifier.padding(top = 16.dp).semantics { heading() })

@Composable
private fun NavRow(title: String, subtitle: String? = null, onClick: () -> Unit) {
    Column(Modifier.fillMaxWidth().heightIn(min = 56.dp).clickable(role = Role.Button, onClick = onClick).padding(vertical = 8.dp)) {
        Text(title, style = MaterialTheme.typography.bodyLarge)
        subtitle?.let { Text(it, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant) }
    }
}

@Composable
private fun SwitchRow(title: String, subtitle: String?, checked: Boolean, onChange: (Boolean) -> Unit) {
    // The whole row is one switch for TalkBack and touch (48 dp+), not a tiny control next to an inert label.
    Row(Modifier.fillMaxWidth().heightIn(min = 56.dp).toggleable(value = checked, role = Role.Switch, onValueChange = onChange), verticalAlignment = Alignment.CenterVertically) {
        Column(Modifier.weight(1f)) { Text(title); subtitle?.let { Text(it, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant) } }
        Switch(checked, onCheckedChange = null)
    }
}

private fun seconds(s: Int) = when { s == 0 -> "Immediately"; s < 60 -> "$s s"; else -> "${s / 60} min" }

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun SettingsScreen(container: AppContainer, onSecurity: () -> Unit, onChangePin: () -> Unit, onBackup: () -> Unit, onAbout: () -> Unit, onLicenses: () -> Unit, onPrivacy: () -> Unit) {
    val s by container.settingsPresenter.state.observeAsState()
    val settings = container.settingsPresenter
    // Backup codes (forgot-PIN recovery). Disposing the ViewModel (e.g. when the vault locks) wipes any shown codes.
    val codesVm = viewModel(key = "backup-codes") {
        val b = BackupCodesPresenter(container.vaultManager, container.unlockCoordinator, { container.session }, { container.settingsPresenter.current.credentialKind }, container.runner)
        PresenterViewModel(b, b.state) { it.dispose() }
    }
    val codes by codesVm.presenter.state.observeAsState()
    LaunchedEffect(Unit) { codesVm.presenter.refresh() }
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp)) {
        ScreenTitle("Settings")
        SectionTitle("Appearance")
        FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) { ThemeMode.values().forEach { m -> FilterChip(s.settings.theme == m, { settings.setTheme(m) }, label = { Text(m.name.lowercase().replaceFirstChar { it.uppercase() }) }) } }
        SwitchRow("Service icons", null, s.settings.showIcons, settings::setShowIcons)
        SwitchRow("Group by category", null, s.settings.groupByCategory, settings::setGroupByCategory)
        SwitchRow("Tap to reveal codes", "Hide codes until you tap an account", s.settings.tapToReveal, settings::setTapToReveal)

        SectionTitle("Security")
        NavRow("Security status", "Encryption, device key, biometrics, lockout", onSecurity)
        NavRow(if (s.settings.credentialKind == CredentialKind.PIN) "Change PIN" else "Change passphrase", null, onChangePin)
        NavRow("Backup codes", if (codes.remaining > 0) "${codes.remaining} of 10 unused · create a new set" else "None yet · create your forgot-PIN backup codes", codesVm.presenter::begin)
        Text("Lock when the app is in the background", style = MaterialTheme.typography.bodyLarge, modifier = Modifier.padding(top = 8.dp))
        FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) { AppSettings.BACKGROUND_LOCK_OPTIONS.forEach { o -> FilterChip(s.settings.backgroundLockSeconds == o, { settings.setBackgroundLock(o) }, label = { Text(seconds(o)) }) } }
        Text("Lock after inactivity", style = MaterialTheme.typography.bodyLarge, modifier = Modifier.padding(top = 8.dp))
        FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) { AppSettings.INACTIVITY_LOCK_OPTIONS.forEach { o -> FilterChip(s.settings.inactivityLockSeconds == o, { settings.setInactivityLock(o) }, label = { Text(seconds(o)) }) } }
        Text("Clear copied codes from the clipboard", style = MaterialTheme.typography.bodyLarge, modifier = Modifier.padding(top = 8.dp))
        FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) { AppSettings.CLIPBOARD_CLEAR_OPTIONS.forEach { o -> FilterChip(s.settings.clipboardClearSeconds == o, { settings.setClipboardClear(o) }, label = { Text(if (o == 0) "Never" else "After $o s") }) } }
        OutlinedButton(onClick = { container.clipboard.clearIfOurs() }, modifier = Modifier.padding(top = 4.dp)) { Text("Clear clipboard now") }
        SwitchRow("Screenshot protection", "Block screenshots, screen recording and recents previews", s.settings.screenshotProtection, settings::requestScreenshotProtection)

        SectionTitle("Data")
        NavRow("Backup & restore", "Encrypted, password-protected file you keep yourself", onBackup)

        SectionTitle("About")
        NavRow("About", "Version ${dev.patronhubdevs.authenticator.BuildConfig.VERSION_NAME} (${dev.patronhubdevs.authenticator.BuildConfig.VERSION_CODE}) · PatronHubDevs IT Services", onAbout)
        NavRow("Privacy & security", null, onPrivacy)
        NavRow("Open-source licences", null, onLicenses)
        MessageText(s.message, isError = true)
    }
    BackupCodesDialog(container, codesVm.presenter)
    if (s.pendingScreenshotDisable) ConfirmDialog(
        title = "Allow screenshots?", body = "Screenshots and screen recordings will be able to capture your one-time codes, and other apps may see the recents preview. Only turn this off if you understand the risk.",
        confirmLabel = "Allow screenshots", onConfirm = settings::confirmDisableScreenshotProtection, onDismiss = settings::cancelDisableScreenshotProtection, destructive = true,
    )
}

private fun statusTitle(id: StatusId) = when (id) {
    StatusId.VAULT_ENCRYPTION -> "Vault encryption"; StatusId.DEVICE_KEY -> "Device key protection"; StatusId.BIOMETRIC -> "Biometric unlock"; StatusId.PIN_LOCKOUT -> "PIN attempt limit"
    StatusId.PIN_AGE -> "PIN confirmation"; StatusId.AUTO_LOCK -> "Automatic lock"; StatusId.SCREENSHOT -> "Screenshots"; StatusId.CLIPBOARD -> "Clipboard"
    StatusId.NETWORK -> "Network"; StatusId.BACKUP_EXCLUSION -> "Android backup"
}

@Composable
fun SecurityStatusScreen(container: AppContainer) {
    val vm = viewModel(key = "security") {
        val p = SecurityStatusPresenter(container.vaultManager, container.unlockCoordinator, { container.session }, { container.settingsPresenter.current }, container.deviceKeys::protection,
            container::biometricHardware, container.clock, container::hasInternetPermission, container.runner)
        PresenterViewModel(p, p.state)
    }
    val p = vm.presenter
    val state by vm.state.collectAsStateWithLifecycle()
    val biometric = rememberBiometricLauncher()
    CollectEffects(p.effects) { if (it is SecurityEffect.ShowEnrollmentPrompt) biometric.launch(it.cipher, onNotRecognized = {}) { o, c -> p.onEnrollmentPromptFinished(o, c) } }
    LaunchedEffect(Unit) { p.refresh() }
    val colors = LocalPhdColors.current
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        ScreenTitle("Security status")
        state.items.forEach { item ->
            Row(Modifier.fillMaxWidth().heightIn(min = 56.dp), verticalAlignment = Alignment.CenterVertically) {
                val (icon, tint, label) = when (item.level) {
                    StatusLevel.OK -> Triple(Icons.Filled.CheckCircle, colors.success, "OK")
                    StatusLevel.INFO -> Triple(Icons.Filled.Info, MaterialTheme.colorScheme.onSurfaceVariant, "Information")
                    StatusLevel.WARNING -> Triple(Icons.Filled.Warning, MaterialTheme.colorScheme.error, "Warning")
                }
                Icon(icon, contentDescription = label, tint = tint)
                Column(Modifier.weight(1f).padding(start = 12.dp)) { Text(statusTitle(item.id)); Text(item.value, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant) }
            }
            HorizontalDivider()
        }
        if (state.biometricAvailable) {
            if (state.biometricEnabled) OutlinedButton(onClick = p::disableBiometric, modifier = Modifier.fillMaxWidth()) { Text("Turn off biometric unlock") }
            else Button(onClick = p::enableBiometric, modifier = Modifier.fillMaxWidth(), enabled = !state.busy) { Text("Turn on biometric unlock") }
        }
        MessageText(state.message, isError = false)
    }
}

@Composable
fun ChangePinScreen(container: AppContainer, onDone: () -> Unit) {
    val vm = viewModel(key = "change-pin") {
        val p = ChangePinPresenter(container.unlockCoordinator, container.vaultManager, { container.session }, container.settingsPresenter, container.runner).also { it.begin() }
        PresenterViewModel(p, p.state) { it.dispose() }
    }
    val p = vm.presenter
    val state by vm.state.collectAsStateWithLifecycle()
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(24.dp), horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(16.dp)) {
        ScreenTitle(when (state.step) { ChangePinStep.VERIFY_CURRENT -> "Enter your current PIN"; ChangePinStep.ENTER_NEW -> "Choose a new one"; ChangePinStep.CONFIRM_NEW -> "Confirm the new one"; ChangePinStep.APPLYING -> "Renewing your vault key…"; ChangePinStep.DONE -> "Done" })
        if (state.step == ChangePinStep.ENTER_NEW) Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            FilterChip(state.kind == CredentialKind.PIN, { p.chooseKindForNew(CredentialKind.PIN) }, label = { Text("PIN") })
            FilterChip(state.kind == CredentialKind.PASSPHRASE, { p.chooseKindForNew(CredentialKind.PASSPHRASE) }, label = { Text("Passphrase") })
        }
        if (state.step in setOf(ChangePinStep.VERIFY_CURRENT, ChangePinStep.ENTER_NEW, ChangePinStep.CONFIRM_NEW)) {
            val pin = if (state.step == ChangePinStep.VERIFY_CURRENT) container.settingsPresenter.current.credentialKind == CredentialKind.PIN else state.kind == CredentialKind.PIN
            if (pin) { PinDots(state.enteredLength); PinPad(p::append, p::backspace, p::next, state.enteredLength > 0 && !state.busy, "Next") }
            else { SecretField("Passphrase", p::setEntry, imeDone = p::next); Button(onClick = p::next, enabled = state.enteredLength > 0 && !state.busy) { Text("Next") } }
            state.strength?.let { StrengthLabel(it) }
        }
        if (state.step == ChangePinStep.DONE) Button(onClick = onDone) { Text("Close") }
        MessageText(state.message, isError = state.step != ChangePinStep.DONE)
    }
}


@Composable
fun PrivacyScreen() = InfoScreen("Privacy & security", listOf(
    "No internet: the app does not request the internet permission and contains no analytics, ads, crash reporting or cloud services.",
    "Encryption: accounts are stored only in an AES-256-GCM encrypted vault. The vault key is protected by your PIN/passphrase (Argon2id) and, if you enable it, by a hardware-backed Android Keystore key that requires your biometrics.",
    "Nothing leaves your device unless you export an encrypted backup yourself. The app is excluded from Android cloud backup and device transfer.",
    "Screens are protected from screenshots and recents previews by default. Copied codes are marked sensitive and cleared automatically.",
    "There is no account recovery service and no back door: if you forget your PIN, only your own backup file can restore your accounts.",
))

@Composable
fun LicensesScreen() = InfoScreen("Open-source licences", listOf(OpenSourceLicenses.PROJECT_LICENSE_NOTE) +
    OpenSourceLicenses.ENTRIES.filter { it.shipped }.map { "${it.name} — ${it.license}\n${it.url}" })

@Composable
private fun InfoScreen(title: String, paragraphs: List<String>) {
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        ScreenTitle(title)
        paragraphs.forEach { Text(it, style = MaterialTheme.typography.bodyLarge) }
    }
}
