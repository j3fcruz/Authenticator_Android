package dev.patronhubdevs.authenticator.feature.authentication

import dev.patronhubdevs.authenticator.core.auth.RecoveryCodeCheck
import dev.patronhubdevs.authenticator.core.auth.RecoveryResult
import dev.patronhubdevs.authenticator.core.auth.UnlockCoordinator
import dev.patronhubdevs.authenticator.core.vault.VaultManager
import dev.patronhubdevs.authenticator.core.vault.VaultSession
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
import dev.patronhubdevs.authenticator.feature.settings.CredentialKind
import dev.patronhubdevs.authenticator.feature.settings.SettingsPresenter

enum class CodeRecoveryStep { ENTER_CODE, ENTER_NEW, CONFIRM_NEW, APPLYING, DONE }

/** Observable state. Only LENGTHS of typed secrets are visible; neither the backup code nor the new PIN ever enters state. */
data class CodeRecoveryState(
    val step: CodeRecoveryStep = CodeRecoveryStep.ENTER_CODE,
    val kind: CredentialKind = CredentialKind.PIN,
    val enteredLength: Int = 0,
    val strength: Strength? = null,
    val issues: List<CredentialIssue> = emptyList(),
    val lockoutRemainingSeconds: Long = 0,
    val busy: Boolean = false,
    val message: UiText? = null,
)

sealed interface CodeRecoveryEffect {
    /** The vault is open under the NEW credential: the container takes ownership of [session]. */
    class Unlocked(val session: VaultSession) : CodeRecoveryEffect
}

/**
 * "Forgot PIN?" with a backup code: (1) the code is checked first (so a typo is reported before anything else is asked; wrong codes share the
 * PIN lockout), (2) the user chooses and confirms a new PIN/passphrase, (3) ONE atomic write opens the vault, replaces the credentials, drops the
 * biometric slot and spends that code. The remaining codes stay valid. Nothing changes if any step fails or the screen is left.
 */
class CodeRecoveryPresenter(
    private val coordinator: UnlockCoordinator,
    private val manager: VaultManager,
    private val settings: SettingsPresenter,
    private val inactivityLockSeconds: () -> Long,
    private val runner: AsyncRunner = ImmediateRunner,
) {
    val state = StateHolder(CodeRecoveryState())
    val effects = Effects<CodeRecoveryEffect>()

    private val input = SecretInput()
    private var code: CharArray? = null
    private var first: CharArray? = null

    fun begin() {
        wipeSecrets()
        state.set(CodeRecoveryState(kind = settings.current.credentialKind, lockoutRemainingSeconds = manager.lockoutRemainingSeconds()))
    }

    fun append(c: Char) { if (!state.value.busy && input.append(c)) changed() }
    fun backspace() { if (!state.value.busy) { input.backspace(); changed() } }
    fun setEntry(text: CharSequence) { if (state.value.busy) return; input.clear(); text.forEach { input.append(it) }; changed() }

    private fun changed() {
        val s = state.value
        val strength = if (s.step == CodeRecoveryStep.ENTER_NEW && input.length > 0) input.copyChars().let { c -> CredentialPolicy.strength(s.kind, c).also { c.wipe() } } else null
        state.update { it.copy(enteredLength = input.length, strength = strength, issues = emptyList(), message = null) }
    }

    /** Call about once per second while a lockout is showing. */
    fun tick() { if (state.value.lockoutRemainingSeconds > 0) state.update { it.copy(lockoutRemainingSeconds = manager.lockoutRemainingSeconds()) } }

    fun next() {
        val s = state.value
        if (s.busy) return
        when (s.step) {
            CodeRecoveryStep.ENTER_CODE -> checkCode()
            CodeRecoveryStep.ENTER_NEW -> {
                val chars = input.copyChars()
                val issues = CredentialPolicy.evaluate(s.kind, chars)
                if (issues.isNotEmpty()) { chars.wipe(); state.update { it.copy(issues = issues, message = UiText(issues.first().text)) }; return }
                first?.wipe(); first = chars; input.clear()
                state.update { it.copy(step = CodeRecoveryStep.CONFIRM_NEW, enteredLength = 0, strength = null, message = null) }
            }
            CodeRecoveryStep.CONFIRM_NEW -> {
                val second = input.copyChars(); val f = first ?: run { second.wipe(); return restartNew() }
                if (!secretsEqual(f, second)) { second.wipe(); restartNew(UiText(TextKey.CREDENTIAL_MISMATCH)); return }
                second.wipe(); input.clear(); first = null
                apply(f)
            }
            CodeRecoveryStep.APPLYING, CodeRecoveryStep.DONE -> Unit
        }
    }

    private fun restartNew(message: UiText? = null) {
        first?.wipe(); first = null; input.clear()
        state.update { it.copy(step = CodeRecoveryStep.ENTER_NEW, enteredLength = 0, strength = null, issues = emptyList(), message = message) }
    }

    private fun backToCode(message: UiText?, lockoutSeconds: Long = 0) {
        wipeSecrets()
        state.update { it.copy(step = CodeRecoveryStep.ENTER_CODE, busy = false, enteredLength = 0, strength = null, issues = emptyList(), lockoutRemainingSeconds = lockoutSeconds, message = message) }
    }

    private fun checkCode() {
        val s = state.value
        if (input.length == 0 || s.lockoutRemainingSeconds > 0) return
        val chars = input.copyChars(); input.clear()
        state.update { it.copy(busy = true, enteredLength = 0, message = null) }
        runner.run({ coordinator.checkRecoveryCode(chars) }) { result ->
            when (val check = result.getOrElse { RecoveryCodeCheck.Unavailable }) {
                RecoveryCodeCheck.Valid -> {
                    code?.wipe(); code = chars
                    state.update { it.copy(busy = false, step = CodeRecoveryStep.ENTER_NEW, lockoutRemainingSeconds = 0, message = null) }
                }
                is RecoveryCodeCheck.Wrong -> {
                    chars.wipe()
                    val locked = check.lockedOutForSeconds
                    state.update { it.copy(busy = false, lockoutRemainingSeconds = locked, message = if (locked > 0) UiText(TextKey.LOCKED_OUT, listOf(locked.toString())) else UiText(TextKey.RECOVERY_CODE_WRONG)) }
                }
                is RecoveryCodeCheck.LockedOut -> {
                    chars.wipe()
                    state.update { it.copy(busy = false, lockoutRemainingSeconds = check.remainingSeconds, message = UiText(TextKey.LOCKED_OUT, listOf(check.remainingSeconds.toString()))) }
                }
                RecoveryCodeCheck.NotAvailable -> { chars.wipe(); state.update { it.copy(busy = false, message = UiText(TextKey.RECOVERY_NOT_AVAILABLE)) } }
                RecoveryCodeCheck.Unavailable -> { chars.wipe(); state.update { it.copy(busy = false, message = UiText(TextKey.VAULT_DAMAGED)) } }
            }
        }
    }

    private fun apply(pin: CharArray) {
        val c = code ?: run { pin.wipe(); return backToCode(null) }
        code = null
        val kind = state.value.kind
        state.update { it.copy(step = CodeRecoveryStep.APPLYING, busy = true, enteredLength = 0, message = null) }
        runner.run({ try { coordinator.recoverWithCode(c, pin, inactivityLockSeconds()) } finally { pin.wipe(); c.wipe() } }) { result ->
            when (val r = result.getOrNull()) {
                is RecoveryResult.Success -> {
                    settings.setCredentialKind(kind)
                    state.update { it.copy(step = CodeRecoveryStep.DONE, busy = false, message = UiText(TextKey.RECOVERY_DONE)) }
                    effects.emit(CodeRecoveryEffect.Unlocked(r.session))
                }
                is RecoveryResult.WrongCode -> backToCode(if (r.lockedOutForSeconds > 0) UiText(TextKey.LOCKED_OUT, listOf(r.lockedOutForSeconds.toString())) else UiText(TextKey.RECOVERY_CODE_WRONG), r.lockedOutForSeconds)
                is RecoveryResult.LockedOut -> backToCode(UiText(TextKey.LOCKED_OUT, listOf(r.remainingSeconds.toString())), r.remainingSeconds)
                RecoveryResult.NotAvailable -> backToCode(UiText(TextKey.RECOVERY_NOT_AVAILABLE))
                RecoveryResult.NoVault -> backToCode(UiText(TextKey.NO_VAULT))
                RecoveryResult.Corrupted -> backToCode(UiText(TextKey.VAULT_DAMAGED))
                null -> backToCode(UiText(TextKey.SAVE_FAILED)) // nothing was changed; the code was not spent
            }
        }
    }

    private fun wipeSecrets() { code?.wipe(); code = null; first?.wipe(); first = null; input.clear() }

    /** The screen is left: forget every typed secret. */
    fun dispose() { wipeSecrets(); effects.clear(); state.set(CodeRecoveryState()) }
}
