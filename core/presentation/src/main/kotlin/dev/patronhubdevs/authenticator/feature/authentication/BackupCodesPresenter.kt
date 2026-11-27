package dev.patronhubdevs.authenticator.feature.authentication

import dev.patronhubdevs.authenticator.core.auth.PinCheck
import dev.patronhubdevs.authenticator.core.auth.UnlockCoordinator
import dev.patronhubdevs.authenticator.core.vault.VaultManager
import dev.patronhubdevs.authenticator.core.vault.VaultSession
import dev.patronhubdevs.authenticator.feature.common.AsyncRunner
import dev.patronhubdevs.authenticator.feature.common.ImmediateRunner
import dev.patronhubdevs.authenticator.feature.common.Reauth
import dev.patronhubdevs.authenticator.feature.common.SecretInput
import dev.patronhubdevs.authenticator.feature.common.StateHolder
import dev.patronhubdevs.authenticator.feature.common.TextKey
import dev.patronhubdevs.authenticator.feature.common.UiText
import dev.patronhubdevs.authenticator.feature.settings.CredentialKind

enum class BackupCodesStep { IDLE, AUTHENTICATE, VERIFYING, SHOWING }

/** [codes] holds secrets and is non-empty ONLY while [step] is SHOWING; it is replaced by an empty list on [BackupCodesPresenter.close]. */
data class BackupCodesState(
    val step: BackupCodesStep = BackupCodesStep.IDLE,
    /** How many unused codes the vault has (0 = none created yet, or all spent). */
    val remaining: Int = 0,
    val kind: CredentialKind = CredentialKind.PIN,
    val enteredLength: Int = 0,
    val lockoutRemainingSeconds: Long = 0,
    val codes: List<String> = emptyList(),
    val message: UiText? = null,
) {
    override fun toString() = "BackupCodesState(step=$step, remaining=$remaining)"
}

/**
 * Settings › Backup codes. Creating a set REPLACES the previous one, so it needs the PIN/passphrase again (same lockout and Argon2id check as every
 * other sensitive action); the codes are then shown once and wiped when the dialog closes or the vault locks.
 */
class BackupCodesPresenter(
    private val manager: VaultManager,
    private val coordinator: UnlockCoordinator,
    private val sessionProvider: () -> VaultSession?,
    private val credentialKind: () -> CredentialKind,
    private val runner: AsyncRunner = ImmediateRunner,
) {
    val state = StateHolder(BackupCodesState())
    private val input = SecretInput(128)

    private fun unlocked(): VaultSession? = sessionProvider()?.takeIf { !it.isLocked }

    /** Re-reads how many unused codes exist (call when Settings is shown). */
    fun refresh() = state.update { it.copy(remaining = manager.recoveryCodesRemaining()) }

    fun begin() {
        if (unlocked() == null) return state.update { it.copy(message = UiText(TextKey.VAULT_LOCKED)) }
        state.update { it.copy(step = BackupCodesStep.AUTHENTICATE, kind = credentialKind(), enteredLength = 0, lockoutRemainingSeconds = manager.lockoutRemainingSeconds(), message = null) }
    }

    fun append(c: Char) { if (state.value.step == BackupCodesStep.AUTHENTICATE && input.append(c)) changed() }
    fun backspace() { if (state.value.step == BackupCodesStep.AUTHENTICATE) { input.backspace(); changed() } }
    fun setEntry(text: CharSequence) { if (state.value.step != BackupCodesStep.AUTHENTICATE) return; input.clear(); text.forEach { input.append(it) }; changed() }
    private fun changed() = state.update { it.copy(enteredLength = input.length, message = null) }

    private sealed interface Outcome {
        class Created(val codes: List<String>) : Outcome
        class Failed(val message: UiText, val lockout: Long = 0, val keepAuthenticating: Boolean = true) : Outcome
    }

    fun submit() {
        if (state.value.step != BackupCodesStep.AUTHENTICATE || input.length == 0 || state.value.lockoutRemainingSeconds > 0) return
        val chars = input.copyChars(); input.clear()
        state.update { it.copy(step = BackupCodesStep.VERIFYING, enteredLength = 0, message = null) }
        runner.run({
            when (val check = Reauth.verify(coordinator, chars)) {
                PinCheck.Verified -> {
                    val session = unlocked()
                    if (session == null) Outcome.Failed(UiText(TextKey.VAULT_LOCKED), keepAuthenticating = false) else Outcome.Created(manager.generateRecoveryCodes(session))
                }
                PinCheck.Unavailable -> Outcome.Failed(UiText(TextKey.VAULT_DAMAGED), keepAuthenticating = false)
                else -> Outcome.Failed(Reauth.message(check)!!, Reauth.lockoutSeconds(check))
            }
        }) { r ->
            if (state.value.step != BackupCodesStep.VERIFYING) return@run // closed meanwhile; the codes (if any) are simply dropped
            when (val o = r.getOrElse { Outcome.Failed(UiText(TextKey.SAVE_FAILED), keepAuthenticating = false) }) {
                is Outcome.Created -> state.update { it.copy(step = BackupCodesStep.SHOWING, codes = o.codes, remaining = o.codes.size, lockoutRemainingSeconds = 0, message = null) }
                is Outcome.Failed -> if (o.keepAuthenticating) state.update { it.copy(step = BackupCodesStep.AUTHENTICATE, message = o.message, lockoutRemainingSeconds = o.lockout) }
                    else { close(); state.update { it.copy(message = o.message) } }
            }
        }
    }

    /** Call about once per second while the dialog is visible: hides the codes if the vault locked; counts a lockout down. */
    fun tick() {
        val s = state.value
        if (s.step == BackupCodesStep.IDLE) return
        if (unlocked() == null) { close(); state.update { it.copy(message = UiText(TextKey.VAULT_LOCKED)) }; return }
        if (s.step == BackupCodesStep.AUTHENTICATE && s.lockoutRemainingSeconds > 0) state.update { it.copy(lockoutRemainingSeconds = manager.lockoutRemainingSeconds()) }
    }

    /** Hides and forgets everything (the shown codes and any typed credential). */
    fun close() {
        input.clear()
        state.update { it.copy(step = BackupCodesStep.IDLE, codes = emptyList(), enteredLength = 0, lockoutRemainingSeconds = 0, message = null, remaining = manager.recoveryCodesRemaining()) }
    }

    fun dismissMessage() = state.update { it.copy(message = null) }

    fun dispose() { input.clear(); state.set(BackupCodesState()) }
}
