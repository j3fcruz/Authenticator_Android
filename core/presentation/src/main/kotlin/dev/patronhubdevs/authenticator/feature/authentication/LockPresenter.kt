package dev.patronhubdevs.authenticator.feature.authentication

import dev.patronhubdevs.authenticator.core.auth.BiometricBlockedReason
import dev.patronhubdevs.authenticator.core.auth.BiometricOutcome
import dev.patronhubdevs.authenticator.core.auth.BiometricPreparation
import dev.patronhubdevs.authenticator.core.auth.UnlockCoordinator
import dev.patronhubdevs.authenticator.core.auth.UnlockResult
import dev.patronhubdevs.authenticator.core.vault.VaultManager
import dev.patronhubdevs.authenticator.core.vault.VaultSession
import dev.patronhubdevs.authenticator.feature.common.AsyncRunner
import dev.patronhubdevs.authenticator.feature.common.Effects
import dev.patronhubdevs.authenticator.feature.common.ImmediateRunner
import dev.patronhubdevs.authenticator.feature.common.SecretInput
import dev.patronhubdevs.authenticator.feature.common.StateHolder
import dev.patronhubdevs.authenticator.feature.common.TextKey
import dev.patronhubdevs.authenticator.feature.common.UiText
import dev.patronhubdevs.authenticator.feature.common.wipe
import dev.patronhubdevs.authenticator.feature.settings.CredentialKind
import javax.crypto.Cipher

data class LockState(
    val kind: CredentialKind = CredentialKind.PIN,
    val enteredLength: Int = 0,
    val biometricOffered: Boolean = false,
    val lockoutRemainingSeconds: Long = 0,
    val busy: Boolean = false,
    val message: UiText? = null,
    val recovery: RecoveryReason? = null,
) {
    val canSubmit: Boolean get() = !busy && lockoutRemainingSeconds == 0L && enteredLength > 0
}

sealed interface LockEffect {
    /** Show the system prompt bound to [cipher]; report back through [LockPresenter.onBiometricFinished]. */
    class ShowBiometricPrompt(val cipher: Cipher) : LockEffect
    class Unlocked(val session: VaultSession, val biometricNeedsReenrollment: Boolean) : LockEffect
}

/** Unlock screen logic. All decisions and attempt limits come from [UnlockCoordinator]/[VaultManager]; this class only maps results to UI state. */
class LockPresenter(
    private val coordinator: UnlockCoordinator,
    private val manager: VaultManager,
    private val credentialKind: () -> CredentialKind,
    private val biometricHardware: () -> BiometricHardware,
    private val inactivityLockSeconds: () -> Long,
    private val runner: AsyncRunner = ImmediateRunner,
) {
    val state = StateHolder(LockState())
    val effects = Effects<LockEffect>()

    private val input = SecretInput()
    private var autoPrompted = false
    /** The cipher of the prompt THIS presenter launched and is waiting for; null when no prompt is in flight. */
    private var pendingCipher: Cipher? = null

    /** Call whenever the lock screen becomes visible. Starts biometrics once per lock event if allowed. */
    fun onShown() {
        refresh()
        if (!autoPrompted && pendingCipher == null && state.value.biometricOffered && state.value.lockoutRemainingSeconds == 0L) { autoPrompted = true; startBiometric() }
    }

    fun tick() = refresh()

    private fun refresh() {
        val hw = biometricHardware()
        val offered = hw == BiometricHardware.AVAILABLE && coordinator.biometricBlockedReason() == null
        state.update { it.copy(kind = credentialKind(), enteredLength = input.length, biometricOffered = offered, lockoutRemainingSeconds = manager.lockoutRemainingSeconds()) }
    }

    fun append(c: Char) { if (!state.value.busy && input.append(c)) state.update { it.copy(enteredLength = input.length, message = null) } }
    fun backspace() { if (!state.value.busy) { input.backspace(); state.update { it.copy(enteredLength = input.length, message = null) } } }
    fun setEntry(text: CharSequence) { if (state.value.busy) return; input.clear(); text.forEach { input.append(it) }; state.update { it.copy(enteredLength = input.length, message = null) } }

    fun submit() {
        val s = state.value
        if (!s.canSubmit) return
        val chars = input.copyChars()
        input.clear()
        state.update { it.copy(busy = true, enteredLength = 0, message = null) }
        runner.run({ try { coordinator.unlockWithPin(chars, inactivityLockSeconds()) } finally { chars.wipe() } }) { result ->
            handle(result.getOrElse { return@run state.update { s2 -> s2.copy(busy = false, message = UiText(TextKey.UNEXPECTED_ERROR)) } })
        }
    }

    private fun handle(result: UnlockResult) {
        when (result) {
            is UnlockResult.Success -> {
                autoPrompted = false
                state.update { it.copy(busy = false, message = null) }
                effects.emit(LockEffect.Unlocked(result.session, result.biometricNeedsReenrollment))
            }
            is UnlockResult.WrongPin -> {
                refresh()
                state.update { it.copy(busy = false, message = UiText(if (result.lockedOutForSeconds > 0) TextKey.LOCKED_OUT else TextKey.WRONG_PIN, listOf(result.lockedOutForSeconds.toString()))) }
            }
            is UnlockResult.LockedOut -> { refresh(); state.update { it.copy(busy = false, message = UiText(TextKey.LOCKED_OUT, listOf(result.remainingSeconds.toString()))) } }
            UnlockResult.NoVault -> state.update { it.copy(busy = false, recovery = RecoveryReason.NO_VAULT, message = UiText(TextKey.NO_VAULT)) }
            UnlockResult.Corrupted -> state.update { it.copy(busy = false, recovery = RecoveryReason.VAULT_DAMAGED, message = UiText(TextKey.VAULT_DAMAGED)) }
            UnlockResult.KeyRejected -> state.update { it.copy(busy = false, message = UiText(TextKey.BIOMETRIC_REJECTED), biometricOffered = false) }
        }
    }

    // ------------------------------------------------------------------ biometric

    /**
     * Launches the prompt. Called automatically once per lock event (see [onShown]) and by the fingerprint button; a button press always starts
     * a fresh prompt, and any result belonging to an earlier prompt is then ignored (see [onBiometricFinished]).
     */
    fun startBiometric() {
        if (state.value.busy) return
        when (val prep = coordinator.prepareBiometricUnlock()) {
            is BiometricPreparation.Ready -> { pendingCipher = prep.cipher; effects.emit(LockEffect.ShowBiometricPrompt(prep.cipher)) }
            is BiometricPreparation.Blocked -> {
                val key = BiometricMessages.forBlock(prep.reason)
                state.update { it.copy(biometricOffered = false, message = key?.let { k -> UiText(k) } ?: it.message) }
            }
        }
    }

    fun onNotRecognized() {
        if (pendingCipher == null) return // a prompt that is not ours (any more)
        coordinator.onBiometricOutcome(BiometricOutcome.NOT_RECOGNIZED)
        coordinator.biometricBlockedReason()?.let { reason ->
            state.update { it.copy(biometricOffered = false, message = BiometricMessages.forBlock(reason)?.let { k -> UiText(k) }) }
        }
    }

    /** [authenticatedCipher] is the cipher from the prompt's CryptoObject (only for AUTHENTICATED). The vault opens only if it unwraps the key. */
    fun onBiometricFinished(outcome: BiometricOutcome, authenticatedCipher: Cipher?) {
        // Bug fix (rc5): a result that does not belong to the prompt this presenter is waiting for — e.g. from a lock screen that was replaced
        // while its prompt was showing — must neither hide the fingerprint option nor count against the user. It is treated as a cancel.
        val expected = pendingCipher ?: return
        if (outcome == BiometricOutcome.AUTHENTICATED && authenticatedCipher !== expected) return
        pendingCipher = null
        coordinator.onBiometricOutcome(outcome)
        when (outcome) {
            BiometricOutcome.AUTHENTICATED -> {
                if (authenticatedCipher == null) return state.update { it.copy(biometricOffered = false, message = UiText(TextKey.BIOMETRIC_REJECTED)) }
                state.update { it.copy(busy = true) }
                runner.run({ coordinator.completeBiometricUnlock(authenticatedCipher, inactivityLockSeconds()) }) { r ->
                    handle(r.getOrElse { return@run state.update { s -> s.copy(busy = false, message = UiText(TextKey.UNEXPECTED_ERROR)) } })
                }
            }
            BiometricOutcome.CANCELLED, BiometricOutcome.NOT_RECOGNIZED -> Unit // PIN stays available, no penalty
            BiometricOutcome.TEMPORARY_LOCKOUT -> state.update { it.copy(biometricOffered = false, message = UiText(TextKey.BIOMETRIC_TEMP_LOCKED)) }
            BiometricOutcome.PERMANENT_LOCKOUT -> state.update { it.copy(biometricOffered = false, message = UiText(TextKey.BIOMETRIC_PERMANENT_LOCKED)) }
            BiometricOutcome.KEY_INVALIDATED -> state.update { it.copy(biometricOffered = false, message = UiText(TextKey.BIOMETRIC_KEY_INVALIDATED)) }
            BiometricOutcome.NOT_AVAILABLE, BiometricOutcome.ERROR -> state.update { it.copy(biometricOffered = false, message = UiText(TextKey.BIOMETRIC_UNAVAILABLE)) }
        }
    }

    /** The screen is left (or the vault just unlocked): drop typed secrets and allow a fresh automatic prompt next time. */
    fun reset() { input.clear(); autoPrompted = false; pendingCipher = null; effects.clear(); state.set(LockState(kind = credentialKind())) }

    val hint: BiometricBlockedReason? get() = coordinator.biometricBlockedReason()
}
