package dev.patronhubdevs.authenticator.feature.authentication

import dev.patronhubdevs.authenticator.core.auth.BiometricBlockedReason
import dev.patronhubdevs.authenticator.core.auth.BiometricOutcome
import dev.patronhubdevs.authenticator.core.auth.EnrollmentResult
import dev.patronhubdevs.authenticator.core.auth.KeyProtection
import dev.patronhubdevs.authenticator.core.auth.UnlockCoordinator
import dev.patronhubdevs.authenticator.core.auth.UnlockResult
import dev.patronhubdevs.authenticator.core.vault.VaultClock
import dev.patronhubdevs.authenticator.core.vault.VaultManager
import dev.patronhubdevs.authenticator.core.vault.VaultSession
import dev.patronhubdevs.authenticator.core.vault.WipeConfirmation
import dev.patronhubdevs.authenticator.feature.common.AsyncRunner
import dev.patronhubdevs.authenticator.feature.common.Effects
import dev.patronhubdevs.authenticator.feature.common.ImmediateRunner
import dev.patronhubdevs.authenticator.feature.common.SecretInput
import dev.patronhubdevs.authenticator.feature.common.StateHolder
import dev.patronhubdevs.authenticator.feature.common.TextKey
import dev.patronhubdevs.authenticator.feature.common.UiText
import dev.patronhubdevs.authenticator.feature.common.secretsEqual
import dev.patronhubdevs.authenticator.feature.common.wipe
import dev.patronhubdevs.authenticator.feature.onboarding.CredentialIssue
import dev.patronhubdevs.authenticator.feature.onboarding.CredentialPolicy
import dev.patronhubdevs.authenticator.feature.onboarding.Strength
import dev.patronhubdevs.authenticator.feature.settings.AppSettings
import dev.patronhubdevs.authenticator.feature.settings.CredentialKind
import dev.patronhubdevs.authenticator.feature.settings.SettingsPresenter
import javax.crypto.Cipher

// ====================================================================== change PIN

enum class ChangePinStep { VERIFY_CURRENT, ENTER_NEW, CONFIRM_NEW, APPLYING, DONE }

data class ChangePinState(
    val step: ChangePinStep = ChangePinStep.VERIFY_CURRENT,
    val kind: CredentialKind = CredentialKind.PIN,
    val enteredLength: Int = 0,
    val strength: Strength? = null,
    val issues: List<CredentialIssue> = emptyList(),
    val lockoutRemainingSeconds: Long = 0,
    val busy: Boolean = false,
    val message: UiText? = null,
)

/**
 * Re-authenticates with the CURRENT PIN through the normal unlock path (so wrong guesses count towards the lockout), then rotates the credentials
 * with a fresh vault key. Biometric enrolment does not survive the rotation by design; the final message says so.
 */
class ChangePinPresenter(
    private val coordinator: UnlockCoordinator,
    private val manager: VaultManager,
    private val sessionProvider: () -> VaultSession?,
    private val settings: SettingsPresenter,
    private val runner: AsyncRunner = ImmediateRunner,
) {
    val state = StateHolder(ChangePinState())
    private val input = SecretInput()
    private var first: CharArray? = null

    fun begin() = state.set(ChangePinState(kind = settings.current.credentialKind, lockoutRemainingSeconds = manager.lockoutRemainingSeconds()))

    fun chooseKindForNew(kind: CredentialKind) { if (state.value.step == ChangePinStep.ENTER_NEW) { input.clear(); state.update { it.copy(kind = kind, enteredLength = 0, strength = null) } } }

    fun append(c: Char) { if (!state.value.busy && input.append(c)) changed() }
    fun backspace() { if (!state.value.busy) { input.backspace(); changed() } }
    fun setEntry(text: CharSequence) { if (state.value.busy) return; input.clear(); text.forEach { input.append(it) }; changed() }

    private fun changed() {
        val s = state.value
        val strength = if (s.step == ChangePinStep.ENTER_NEW && input.length > 0) input.copyChars().let { c -> CredentialPolicy.strength(s.kind, c).also { c.wipe() } } else null
        state.update { it.copy(enteredLength = input.length, strength = strength, message = null, issues = emptyList()) }
    }

    fun next() {
        val s = state.value
        if (s.busy) return
        when (s.step) {
            ChangePinStep.VERIFY_CURRENT -> verifyCurrent()
            ChangePinStep.ENTER_NEW -> {
                val chars = input.copyChars()
                val issues = CredentialPolicy.evaluate(s.kind, chars)
                if (issues.isNotEmpty()) { chars.wipe(); state.update { it.copy(issues = issues, message = UiText(issues.first().text)) }; return }
                first?.wipe(); first = chars; input.clear()
                state.update { it.copy(step = ChangePinStep.CONFIRM_NEW, enteredLength = 0, strength = null, message = null) }
            }
            ChangePinStep.CONFIRM_NEW -> {
                val second = input.copyChars(); val f = first ?: run { second.wipe(); return restartNew() }
                if (!secretsEqual(f, second)) { second.wipe(); restartNew(UiText(TextKey.CREDENTIAL_MISMATCH)); return }
                second.wipe(); input.clear(); apply(f)
            }
            else -> Unit
        }
    }

    private fun restartNew(message: UiText? = null) {
        first?.wipe(); first = null; input.clear()
        state.update { it.copy(step = ChangePinStep.ENTER_NEW, enteredLength = 0, strength = null, message = message) }
    }

    private fun verifyCurrent() {
        val chars = input.copyChars(); input.clear()
        if (chars.isEmpty()) return
        state.update { it.copy(busy = true, enteredLength = 0, message = null) }
        runner.run({
            try {
                val r = coordinator.unlockWithPin(chars)
                if (r is UnlockResult.Success) r.session.lock() // identity check only; the live app session is untouched
                r
            } finally { chars.wipe() }
        }) { result ->
            val r = result.getOrNull()
            val remaining = manager.lockoutRemainingSeconds()
            when (r) {
                is UnlockResult.Success -> state.update { it.copy(busy = false, step = ChangePinStep.ENTER_NEW, lockoutRemainingSeconds = 0) }
                is UnlockResult.WrongPin -> state.update { it.copy(busy = false, lockoutRemainingSeconds = remaining, message = UiText(if (remaining > 0) TextKey.LOCKED_OUT else TextKey.WRONG_PIN, listOf(remaining.toString()))) }
                is UnlockResult.LockedOut -> state.update { it.copy(busy = false, lockoutRemainingSeconds = r.remainingSeconds, message = UiText(TextKey.LOCKED_OUT, listOf(r.remainingSeconds.toString()))) }
                UnlockResult.Corrupted, UnlockResult.NoVault -> state.update { it.copy(busy = false, message = UiText(TextKey.VAULT_DAMAGED)) }
                else -> state.update { it.copy(busy = false, message = UiText(TextKey.UNEXPECTED_ERROR)) }
            }
        }
    }

    private fun apply(pin: CharArray) {
        val session = sessionProvider()
        if (session == null || session.isLocked) { pin.wipe(); first = null; state.update { it.copy(message = UiText(TextKey.VAULT_LOCKED), step = ChangePinStep.ENTER_NEW) }; return }
        val kind = state.value.kind
        state.update { it.copy(step = ChangePinStep.APPLYING, busy = true, message = null) }
        runner.run({ try { coordinator.changePin(session, pin) } finally { pin.wipe() } }) { result ->
            first = null
            result.fold(
                onSuccess = { settings.setCredentialKind(kind); state.update { it.copy(step = ChangePinStep.DONE, busy = false, message = UiText(TextKey.PIN_CHANGED_BIOMETRIC_DROPPED)) } },
                onFailure = { state.update { it.copy(step = ChangePinStep.ENTER_NEW, busy = false, message = UiText(TextKey.SAVE_FAILED)) } },
            )
        }
    }

    fun dispose() { first?.wipe(); first = null; input.clear(); state.set(ChangePinState()) }
}

// ====================================================================== recovery

enum class RecoveryStep { EXPLAIN, CONFIRM_WIPE, WIPED }

data class RecoveryState(val step: RecoveryStep = RecoveryStep.EXPLAIN, val reason: RecoveryReason = RecoveryReason.VAULT_DAMAGED, val busy: Boolean = false, val message: UiText? = null)

sealed interface RecoveryEffect {
    /** The vault is gone; set up a new one (and offer to restore a backup right after). */
    data object GoToSetup : RecoveryEffect
}

/**
 * The only way out when the PIN is forgotten, the vault is damaged, or both the PIN and the device key are lost: erase (typed confirmation),
 * create a new vault, restore a password backup. There is deliberately no back door that bypasses the PIN.
 */
class RecoveryPresenter(
    private val manager: VaultManager,
    private val onWiped: () -> Unit,
    private val runner: AsyncRunner = ImmediateRunner,
) {
    val state = StateHolder(RecoveryState())
    val effects = Effects<RecoveryEffect>()

    fun begin(reason: RecoveryReason) = state.set(RecoveryState(reason = reason))
    fun proceedToErase() = state.update { it.copy(step = RecoveryStep.CONFIRM_WIPE, message = null) }
    fun cancel() = state.update { it.copy(step = RecoveryStep.EXPLAIN, message = null) }

    fun confirmErase(typed: String) {
        if (state.value.step != RecoveryStep.CONFIRM_WIPE || state.value.busy) return
        val confirmation = WipeConfirmation.fromUserInput(typed) ?: return state.update { it.copy(message = UiText(TextKey.TYPED_CONFIRMATION_MISMATCH)) }
        state.update { it.copy(busy = true, message = null) }
        runner.run({ manager.wipe(confirmation); onWiped() }) { r ->
            r.fold(
                onSuccess = { state.update { it.copy(step = RecoveryStep.WIPED, busy = false, message = UiText(TextKey.VAULT_WIPED)) }; effects.emit(RecoveryEffect.GoToSetup) },
                onFailure = { state.update { it.copy(busy = false, message = UiText(TextKey.UNEXPECTED_ERROR)) } },
            )
        }
    }
}

// ====================================================================== security status + biometric settings

enum class StatusId { VAULT_ENCRYPTION, DEVICE_KEY, BIOMETRIC, PIN_LOCKOUT, PIN_AGE, AUTO_LOCK, SCREENSHOT, CLIPBOARD, NETWORK, BACKUP_EXCLUSION }
enum class StatusLevel { OK, INFO, WARNING }

data class StatusItem(val id: StatusId, val level: StatusLevel, val value: String)

data class SecurityState(
    val items: List<StatusItem> = emptyList(),
    val overall: StatusLevel = StatusLevel.INFO,
    val biometricEnabled: Boolean = false,
    val biometricAvailable: Boolean = false,
    val busy: Boolean = false,
    val message: UiText? = null,
)

sealed interface SecurityEffect { class ShowEnrollmentPrompt(val cipher: Cipher) : SecurityEffect }

class SecurityStatusPresenter(
    private val manager: VaultManager,
    private val coordinator: UnlockCoordinator,
    private val sessionProvider: () -> VaultSession?,
    private val settings: () -> AppSettings,
    private val keyProtection: () -> KeyProtection,
    private val biometricHardware: () -> BiometricHardware,
    private val clock: VaultClock,
    /** From the installed package: does it hold android.permission.INTERNET? (expected: false) */
    private val hasInternetPermission: () -> Boolean,
    private val runner: AsyncRunner = ImmediateRunner,
) {
    val state = StateHolder(SecurityState())
    val effects = Effects<SecurityEffect>()

    fun refresh() {
        val s = settings()
        val auth = coordinator.state()
        val hw = biometricHardware()
        val items = ArrayList<StatusItem>()
        items += StatusItem(StatusId.VAULT_ENCRYPTION, StatusLevel.OK, "AES-256-GCM · Argon2id")
        items += when (val level = keyProtection()) {
            KeyProtection.STRONGBOX -> StatusItem(StatusId.DEVICE_KEY, StatusLevel.OK, "StrongBox")
            KeyProtection.TRUSTED_ENVIRONMENT -> StatusItem(StatusId.DEVICE_KEY, StatusLevel.OK, "Secure hardware (TEE)")
            KeyProtection.SOFTWARE -> StatusItem(StatusId.DEVICE_KEY, StatusLevel.WARNING, "Software only")
            KeyProtection.UNKNOWN -> StatusItem(StatusId.DEVICE_KEY, StatusLevel.INFO, if (auth.biometricEnabled) level.name.lowercase() else "Not created")
        }
        val blocked = coordinator.biometricBlockedReason()
        items += when {
            hw == BiometricHardware.NO_HARDWARE -> StatusItem(StatusId.BIOMETRIC, StatusLevel.INFO, "No biometric hardware")
            hw == BiometricHardware.NONE_ENROLLED -> StatusItem(StatusId.BIOMETRIC, StatusLevel.INFO, "No biometrics enrolled on the device")
            !auth.biometricEnabled -> StatusItem(StatusId.BIOMETRIC, StatusLevel.INFO, "Off")
            blocked == null -> StatusItem(StatusId.BIOMETRIC, StatusLevel.OK, "On")
            blocked == BiometricBlockedReason.PIN_REQUIRED_TIMEOUT -> StatusItem(StatusId.BIOMETRIC, StatusLevel.INFO, "PIN required first")
            else -> StatusItem(StatusId.BIOMETRIC, StatusLevel.WARNING, "Paused: ${blocked.name.lowercase().replace('_', ' ')}")
        }
        val remaining = manager.lockoutRemainingSeconds()
        items += if (remaining > 0) StatusItem(StatusId.PIN_LOCKOUT, StatusLevel.WARNING, "Locked for $remaining s") else StatusItem(StatusId.PIN_LOCKOUT, StatusLevel.OK, "Active (5 free attempts, then delays)")
        val ageHours = if (auth.lastPinUnlockEpochSeconds <= 0) null else (clock.epochSeconds - auth.lastPinUnlockEpochSeconds) / 3600
        items += StatusItem(StatusId.PIN_AGE, if (ageHours != null && ageHours > 72) StatusLevel.INFO else StatusLevel.OK, ageHours?.let { "Last entered $it h ago" } ?: "Not yet this session")
        items += StatusItem(StatusId.AUTO_LOCK, if (s.backgroundLockSeconds > 300) StatusLevel.INFO else StatusLevel.OK, "background ${label(s.backgroundLockSeconds)} · idle ${label(s.inactivityLockSeconds)}")
        items += StatusItem(StatusId.SCREENSHOT, if (s.screenshotProtection) StatusLevel.OK else StatusLevel.WARNING, if (s.screenshotProtection) "Blocked" else "Allowed")
        items += StatusItem(StatusId.CLIPBOARD, if (s.clipboardClearSeconds == 0) StatusLevel.WARNING else StatusLevel.OK, if (s.clipboardClearSeconds == 0) "Never cleared" else "Cleared after ${s.clipboardClearSeconds} s")
        items += if (hasInternetPermission()) StatusItem(StatusId.NETWORK, StatusLevel.WARNING, "Internet permission present") else StatusItem(StatusId.NETWORK, StatusLevel.OK, "Offline: no internet permission")
        items += StatusItem(StatusId.BACKUP_EXCLUSION, StatusLevel.OK, "Excluded from Android backup and transfer")
        val overall = when { items.any { it.level == StatusLevel.WARNING } -> StatusLevel.WARNING; items.any { it.level == StatusLevel.INFO } -> StatusLevel.INFO; else -> StatusLevel.OK }
        state.update { it.copy(items = items, overall = overall, biometricEnabled = auth.biometricEnabled, biometricAvailable = hw == BiometricHardware.AVAILABLE) }
    }

    private fun label(seconds: Int) = when { seconds == 0 -> "immediately"; seconds < 60 -> "$seconds s"; else -> "${seconds / 60} min" }

    fun enableBiometric() {
        val session = sessionProvider()
        if (session == null || session.isLocked) return state.update { it.copy(message = UiText(TextKey.VAULT_LOCKED)) }
        try { effects.emit(SecurityEffect.ShowEnrollmentPrompt(coordinator.prepareBiometricEnrollment(session))) }
        catch (_: Exception) { coordinator.cancelBiometricEnrollment(); state.update { it.copy(message = UiText(TextKey.BIOMETRIC_ENROLL_FAILED)) } }
    }

    fun onEnrollmentPromptFinished(outcome: BiometricOutcome, authenticatedCipher: Cipher?) {
        val session = sessionProvider() ?: return
        if (outcome == BiometricOutcome.AUTHENTICATED && authenticatedCipher != null) {
            state.update { it.copy(busy = true) }
            runner.run({ coordinator.completeBiometricEnrollment(session, authenticatedCipher) }) { r ->
                state.update { it.copy(busy = false, message = UiText(if (r.getOrNull() == EnrollmentResult.Enrolled) TextKey.BIOMETRIC_ENABLED else TextKey.BIOMETRIC_ENROLL_FAILED)) }
                refresh()
            }
        } else {
            coordinator.cancelBiometricEnrollment()
            state.update { it.copy(message = if (outcome == BiometricOutcome.CANCELLED) null else UiText(TextKey.BIOMETRIC_ENROLL_FAILED)) }
            refresh()
        }
    }

    fun disableBiometric() {
        val session = sessionProvider()
        if (session == null || session.isLocked) return state.update { it.copy(message = UiText(TextKey.VAULT_LOCKED)) }
        runner.run({ coordinator.disableBiometric(session) }) { r ->
            state.update { it.copy(message = UiText(if (r.isSuccess) TextKey.BIOMETRIC_DISABLED else TextKey.SAVE_FAILED)) }
            refresh()
        }
    }
}
