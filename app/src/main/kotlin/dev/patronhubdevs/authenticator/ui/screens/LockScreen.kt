package dev.patronhubdevs.authenticator.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.WindowInsetsSides
import androidx.compose.foundation.layout.only
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Surface
import androidx.compose.runtime.remember
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.setValue
import androidx.compose.runtime.key
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.foundation.Image
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Fingerprint
import androidx.compose.material.icons.filled.Key
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import dev.patronhubdevs.authenticator.AppContainer
import dev.patronhubdevs.authenticator.R
import dev.patronhubdevs.authenticator.feature.authentication.LockEffect
import dev.patronhubdevs.authenticator.feature.authentication.LockPresenter
import dev.patronhubdevs.authenticator.feature.authentication.RecoveryReason
import dev.patronhubdevs.authenticator.feature.settings.CredentialKind
import dev.patronhubdevs.authenticator.ui.common.CollectEffects
import dev.patronhubdevs.authenticator.ui.common.PresenterViewModel
import dev.patronhubdevs.authenticator.ui.common.rememberBiometricLauncher
import dev.patronhubdevs.authenticator.ui.components.MessageText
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

    val isPin = state.kind == CredentialKind.PIN
    val secret = if (isPin) "PIN" else "passphrase"
    // The presenter wipes its copy on submit; bumping this rebuilds the field so the typed text disappears from the screen too.
    var attempt by remember { mutableIntStateOf(0) }
    fun submit() { if (state.canSubmit) { p.submit(); attempt++ } }

    Column(Modifier.fillMaxSize()) {
        // Top bar (reference mock-up): app name on a raised surface. No back arrow: the lock screen is the root.
        Surface(color = MaterialTheme.colorScheme.surface, shadowElevation = 3.dp, modifier = Modifier.fillMaxWidth()) {
            Text(stringResource(R.string.app_name), style = MaterialTheme.typography.titleLarge, modifier = Modifier.fillMaxWidth().statusBarsPadding().padding(horizontal = 24.dp, vertical = 18.dp).semantics { heading() })
        }
        Column(
            Modifier.fillMaxSize().windowInsetsPadding(WindowInsets.safeDrawing.only(WindowInsetsSides.Horizontal + WindowInsetsSides.Bottom))
                .verticalScroll(rememberScrollState()).padding(horizontal = 24.dp, vertical = 24.dp),
            horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            Surface(shape = RoundedCornerShape(28.dp), color = MaterialTheme.colorScheme.primaryContainer, border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline.copy(alpha = 0.25f))) {
                Image(painterResource(R.drawable.brand_logo), contentDescription = null, modifier = Modifier.padding(14.dp).size(88.dp))
            }
            Text("Unlock Vault", style = MaterialTheme.typography.headlineMedium, fontWeight = FontWeight.Bold, modifier = Modifier.semantics { heading() })
            Text("Enter your master $secret to open your local vault.", style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant, textAlign = TextAlign.Center)
            // Read-only: there is exactly one vault on this device, so nothing can be selected here.
            Surface(shape = RoundedCornerShape(12.dp), color = MaterialTheme.colorScheme.surface, border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline.copy(alpha = 0.4f)), modifier = Modifier.fillMaxWidth()) {
                Text("Local Vault: This device", style = MaterialTheme.typography.bodyLarge, modifier = Modifier.padding(horizontal = 16.dp, vertical = 16.dp))
            }
            if (state.lockoutRemainingSeconds > 0) Text("Try again in ${state.lockoutRemainingSeconds} s", color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.titleMedium)
            key(attempt) {
                SecretField(
                    label = if (isPin) "Master PIN" else "Master passphrase", onChange = p::setEntry, imeDone = ::submit,
                    keyboardType = if (isPin) KeyboardType.NumberPassword else KeyboardType.Password,
                )
            }
            MessageText(state.message, isError = true)
            // Forgot link: the backup-code path (one of the 10 single-use codes sets a new PIN/passphrase) or erase-and-restore.
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.End) {
                TextButton(onClick = { onRecovery(RecoveryReason.VAULT_DAMAGED) }) { Text("Forgot master $secret?", fontWeight = FontWeight.SemiBold) }
            }
            Button(onClick = ::submit, enabled = state.canSubmit, shape = RoundedCornerShape(12.dp), modifier = Modifier.fillMaxWidth().height(52.dp).testTag("unlock")) {
                Icon(Icons.Filled.Lock, contentDescription = null, modifier = Modifier.size(18.dp)); Text("  Unlock Vault", fontWeight = FontWeight.SemiBold)
            }
            if (state.busy) CircularProgressIndicator()
            if (state.biometricOffered) OutlinedButton(onClick = p::startBiometric, enabled = !state.busy, shape = RoundedCornerShape(12.dp), modifier = Modifier.fillMaxWidth().height(52.dp)) {
                Icon(Icons.Filled.Fingerprint, contentDescription = null); Text("  Unlock with Biometrics", fontWeight = FontWeight.SemiBold)
            }
            state.recovery?.let { reason -> Button(onClick = { onRecovery(reason) }) { Text("Recovery options") } }
            Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.padding(top = 8.dp)) {
                Icon(Icons.Filled.Key, contentDescription = null, modifier = Modifier.size(16.dp), tint = MaterialTheme.colorScheme.onSurfaceVariant)
                Text("  Offline Vault · Keys and data never leave this device", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
            Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.padding(top = 12.dp)) {
                Icon(Icons.Filled.Shield, contentDescription = null, modifier = Modifier.size(16.dp), tint = MaterialTheme.colorScheme.onSurfaceVariant)
                Text("  Secured by PatronHubDevs", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
    }
}
