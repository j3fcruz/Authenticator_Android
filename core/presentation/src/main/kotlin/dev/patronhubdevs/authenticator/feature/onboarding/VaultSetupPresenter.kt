package dev.patronhubdevs.authenticator.feature.onboarding

import dev.patronhubdevs.authenticator.core.auth.BiometricOutcome
import dev.patronhubdevs.authenticator.core.auth.EnrollmentResult
import dev.patronhubdevs.authenticator.core.auth.UnlockCoordinator
import dev.patronhubdevs.authenticator.core.vault.VaultAlreadyExistsException
import dev.patronhubdevs.authenticator.core.vault.VaultManager
import dev.patronhubdevs.authenticator.core.vault.VaultSession
import dev.patronhubdevs.authenticator.feature.authentication.BiometricHardware
import dev.patronhubdevs.authenticator.feature.common.AsyncRunner
import dev.patronhubdevs.authenticator.feature.common.Effects
import dev.patronhubdevs.authenticator.feature.common.ImmediateRunner
import dev.patronhubdevs.authenticator.feature.common.SecretInput
import dev.patronhubdevs.authenticator.feature.common.StateHolder
import dev.patronhubdevs.authenticator.feature.common.TextKey
import dev.patronhubdevs.authenticator.feature.common.UiText
import dev.patronhubdevs.authenticator.feature.common.secretsEqual
import dev.patronhubdevs.authenticator.feature.common.wipe
import dev.patronhubdevs.authenticator.feature.settings.CredentialKind
import dev.patronhubdevs.authenticator.feature.settings.SettingsPresenter
import javax.crypto.Cipher

enum class SetupStep { WELCOME, CREATE, CONFIRM, CREATING, RECOVERY_CODES, BIOMETRIC_OFFER, DONE }

data class SetupState(
    val step: SetupStep = SetupStep.WELCOME,
    val kind: CredentialKind = CredentialKind.PIN,
    /** Only the LENGTH of what was typed is observable; the PIN itself never enters state. */
    val enteredLength: Int = 0,
    val issues: List<CredentialIssue> = emptyList(),
    val strength: Strength? = null,
    val biometricHardware: BiometricHardware = BiometricHardware.NO_HARDWARE,
    val biometricEnabled: Boolean = false,
    /**
     * The ten backup codes, only while the [SetupStep.RECOVERY_CODES] step is showing: they are secrets that exist nowhere else, are shown exactly
     * once, and are dropped from state as soon as the user confirms they were saved.
     */
    val recoveryCodes: List<String> = emptyList(),
    val message: UiText? = null,
)

sealed interface SetupEffect {
    /** The vault exists and is unlocked: the container takes ownership of [session]. */
    class VaultCreated(val session: VaultSession) : SetupEffect
    class ShowEnrollmentPrompt(val cipher: Cipher) : SetupEffect
    data object VaultAlreadyExists : SetupEffect
    data object GoToDashboard : SetupEffect
}

/** First-run flow: create credential -> confirm -> create vault -> show the ten backup codes once -> optional biometric enrolment. */
class VaultSetupPresenter(
    private val manager: VaultManager,
    private val coordinator: UnlockCoordinator,
    private val settings: SettingsPresenter,
    private val biometricHardware: () -> BiometricHardware,
    private val inactivityLockSeconds: () -> Long,
    private val runner: AsyncRunner = ImmediateRunner,
) {
    val state = StateHolder(SetupState())
    val effects = Effects<SetupEffect>()

    private val input = SecretInput()
    private var first: CharArray? = null
    private var session: VaultSession? = null

    fun begin() = state.update { it.copy(step = SetupStep.CREATE, kind = settings.current.credentialKind) }

    fun chooseKind(kind: CredentialKind) { input.clear(); state.update { it.copy(kind = kind, enteredLength = 0, issues = emptyList(), strength = null, message = null) } }

    fun append(c: Char) { if (input.append(c)) onInputChanged() }
    fun backspace() { input.backspace(); onInputChanged() }
    /** For passphrase text fields. */
    fun setEntry(text: CharSequence) { input.clear(); text.forEach { input.append(it) }; onInputChanged() }

    private fun onInputChanged() {
        val s = state.value
        val chars = input.copyChars()
        val strength = if (s.step == SetupStep.CREATE && chars.isNotEmpty()) CredentialPolicy.strength(s.kind, chars) else null
        chars.wipe()
        state.update { it.copy(enteredLength = input.length, strength = strength, issues = emptyList(), message = null) }
    }

    fun next() {
        val s = state.value
        when (s.step) {
            SetupStep.CREATE -> {
                val chars = input.copyChars()
                val issues = CredentialPolicy.evaluate(s.kind, chars)
                if (issues.isNotEmpty()) { chars.wipe(); state.update { it.copy(issues = issues, message = UiText(issues.first().text)) }; return }
                first?.wipe(); first = chars
                input.clear()
                state.update { it.copy(step = SetupStep.CONFIRM, enteredLength = 0, strength = null, issues = emptyList(), message = null) }
            }
            SetupStep.CONFIRM -> {
                val second = input.copyChars(); val firstCopy = first ?: run { second.wipe(); return restartCreate() }
                if (!secretsEqual(firstCopy, second)) { second.wipe(); restartCreate(UiText(TextKey.CREDENTIAL_MISMATCH)); return }
                second.wipe(); input.clear()
                createVault(firstCopy)
            }
            else -> Unit
        }
    }

    fun back() {
        if (state.value.step == SetupStep.CONFIRM) restartCreate()
    }

    private fun restartCreate(message: UiText? = null) {
        first?.wipe(); first = null; input.clear()
        state.update { it.copy(step = SetupStep.CREATE, enteredLength = 0, strength = null, issues = emptyList(), message = message) }
    }

    private fun createVault(pin: CharArray) {
        state.update { it.copy(step = SetupStep.CREATING, enteredLength = 0, message = null) }
        val kind = state.value.kind
        runner.run({
            try {
                val created = manager.create(pin, autoLockTimeoutSeconds = inactivityLockSeconds())
                // A failure here must not lose the vault that now exists: the codes can be created later in Settings.
                val codes = try { manager.generateRecoveryCodes(created) } catch (_: Exception) { null }
                created to codes
            } finally { pin.wipe() }
        }) { result ->
            first = null
            result.fold(
                onSuccess = { (created, codes) ->
                    session = created
                    coordinator.markPinVerified()
                    settings.setCredentialKind(kind)
                    effects.emit(SetupEffect.VaultCreated(created))
                    val hw = biometricHardware()
                    if (codes != null) state.update { it.copy(step = SetupStep.RECOVERY_CODES, recoveryCodes = codes, biometricHardware = hw) }
                    else state.update { it.copy(step = nextAfterCodes(hw), biometricHardware = hw, message = UiText(TextKey.RECOVERY_CODES_CREATE_FAILED)) }
                },
                onFailure = { e ->
                    if (e is VaultAlreadyExistsException) { effects.emit(SetupEffect.VaultAlreadyExists); state.update { it.copy(step = SetupStep.CREATE, message = UiText(TextKey.VAULT_ALREADY_EXISTS)) } }
                    else state.update { it.copy(step = SetupStep.CREATE, message = UiText(TextKey.SETUP_FAILED)) }
                },
            )
        }
    }

    // ------------------------------------------------------------------ backup codes

    private fun nextAfterCodes(hw: BiometricHardware) = if (hw == BiometricHardware.AVAILABLE) SetupStep.BIOMETRIC_OFFER else SetupStep.DONE

    /** The user confirmed they saved the codes: drop them from memory and continue. */
    fun acknowledgeRecoveryCodes() {
        val s = state.value
        if (s.step != SetupStep.RECOVERY_CODES) return
        state.update { it.copy(step = nextAfterCodes(it.biometricHardware), recoveryCodes = emptyList(), message = null) }
    }

    // ------------------------------------------------------------------ biometric offer

    fun enrollBiometric() {
        val s = session ?: return
        try { effects.emit(SetupEffect.ShowEnrollmentPrompt(coordinator.prepareBiometricEnrollment(s))) }
        catch (_: Exception) { coordinator.cancelBiometricEnrollment(); state.update { it.copy(message = UiText(TextKey.BIOMETRIC_ENROLL_FAILED)) } }
    }

    fun onEnrollmentPromptFinished(outcome: BiometricOutcome, authenticatedCipher: Cipher?) {
        val s = session ?: return
        if (outcome == BiometricOutcome.AUTHENTICATED && authenticatedCipher != null) {
            runner.run({ coordinator.completeBiometricEnrollment(s, authenticatedCipher) }) { r ->
                if (r.getOrNull() == EnrollmentResult.Enrolled) state.update { it.copy(step = SetupStep.DONE, biometricEnabled = true, message = UiText(TextKey.BIOMETRIC_ENABLED)) }
                else state.update { it.copy(message = UiText(TextKey.BIOMETRIC_ENROLL_FAILED)) }
            }
            return
        }
        coordinator.cancelBiometricEnrollment()
        val message = when (outcome) {
            BiometricOutcome.CANCELLED -> null
            BiometricOutcome.NOT_AVAILABLE -> UiText(TextKey.BIOMETRIC_UNAVAILABLE)
            else -> UiText(TextKey.BIOMETRIC_ENROLL_FAILED)
        }
        state.update { it.copy(message = message) }
    }

    fun skipBiometric() = state.update { it.copy(step = SetupStep.DONE, message = null) }

    fun finish() { if (state.value.step == SetupStep.DONE) effects.emit(SetupEffect.GoToDashboard) }

    /** Leaving the screen: forget everything typed. The created session (if any) stays with the container. */
    fun dispose() { first?.wipe(); first = null; input.clear(); session = null; state.update { it.copy(recoveryCodes = emptyList()) } }
}
