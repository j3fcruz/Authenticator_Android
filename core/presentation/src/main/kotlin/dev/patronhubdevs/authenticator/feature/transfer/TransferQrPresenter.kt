package dev.patronhubdevs.authenticator.feature.transfer

import dev.patronhubdevs.authenticator.core.auth.UnlockCoordinator
import dev.patronhubdevs.authenticator.core.otp.OtpAlgorithm
import dev.patronhubdevs.authenticator.core.otp.OtpAuthUriBuilder
import dev.patronhubdevs.authenticator.core.otp.OtpParameters
import dev.patronhubdevs.authenticator.core.otp.OtpType
import dev.patronhubdevs.authenticator.core.qr.QrEncoder
import dev.patronhubdevs.authenticator.core.qr.QrMatrix
import dev.patronhubdevs.authenticator.core.vault.VaultClock
import dev.patronhubdevs.authenticator.core.vault.VaultManager
import dev.patronhubdevs.authenticator.core.vault.VaultSession
import dev.patronhubdevs.authenticator.feature.common.AsyncRunner
import dev.patronhubdevs.authenticator.feature.common.ImmediateRunner
import dev.patronhubdevs.authenticator.feature.common.SecretInput
import dev.patronhubdevs.authenticator.feature.common.StateHolder
import dev.patronhubdevs.authenticator.feature.common.TextKey
import dev.patronhubdevs.authenticator.feature.common.UiText
import dev.patronhubdevs.authenticator.feature.common.wipe
import dev.patronhubdevs.authenticator.feature.settings.CredentialKind
import java.util.UUID

enum class TransferStep { IDLE, CONFIRM, AUTHENTICATE, VERIFYING, SHOWING }

/** UI state. Contains no secret text: the QR is a [QrMatrix] (toString never shows content), labels are issuer/account only. */
data class TransferQrState(
    val step: TransferStep = TransferStep.IDLE,
    val issuer: String? = null,
    val accountName: String = "",
    val notes: List<TextKey> = emptyList(),
    val kind: CredentialKind = CredentialKind.PIN,
    val enteredLength: Int = 0,
    val lockoutRemainingSeconds: Long = 0,
    val qr: QrMatrix? = null,
    val secondsLeft: Long = 0,
    val message: UiText? = null,
)

/**
 * "Transfer to another authenticator": shows ONE account as a standard otpauth:// QR code.
 *
 * The QR carries the shared secret, so: (1) explicit confirmation of a warning, (2) the vault PIN/passphrase must be entered again
 * (same lockout as the lock screen; verified off the UI thread), (3) the code is shown for at most [showSeconds] and then wiped,
 * (4) it disappears immediately if the vault locks or the account is gone. The Android dialog forces FLAG_SECURE even when the user
 * turned screenshot protection off.
 */
class TransferQrPresenter(
    private val manager: VaultManager,
    private val coordinator: UnlockCoordinator,
    private val sessionProvider: () -> VaultSession?,
    private val credentialKind: () -> CredentialKind,
    private val clock: VaultClock,
    private val runner: AsyncRunner = ImmediateRunner,
    val showSeconds: Long = DEFAULT_SHOW_SECONDS,
) {
    val state = StateHolder(TransferQrState())
    private val input = SecretInput(128)
    private var entryId: UUID? = null
    private var shownUntil: Long = 0

    private fun unlocked(): VaultSession? = sessionProvider()?.takeIf { !it.isLocked }

    fun begin(id: UUID) {
        close()
        val entry = unlocked()?.get(id) ?: return state.set(TransferQrState(message = UiText(TextKey.TRANSFER_ENTRY_GONE)))
        entryId = id
        state.set(TransferQrState(step = TransferStep.CONFIRM, issuer = entry.issuer, accountName = entry.accountName, notes = notesFor(entry.parameters)))
    }

    fun confirm() {
        if (state.value.step != TransferStep.CONFIRM) return
        state.update { it.copy(step = TransferStep.AUTHENTICATE, kind = credentialKind(), lockoutRemainingSeconds = manager.lockoutRemainingSeconds(), message = null) }
    }

    fun append(c: Char) { if (state.value.step == TransferStep.AUTHENTICATE && input.append(c)) changed() }
    fun backspace() { if (state.value.step == TransferStep.AUTHENTICATE) { input.backspace(); changed() } }
    fun setEntry(text: CharSequence) { if (state.value.step != TransferStep.AUTHENTICATE) return; input.clear(); text.forEach { input.append(it) }; changed() }
    private fun changed() = state.update { it.copy(enteredLength = input.length, message = null) }

    private sealed interface Outcome {
        class Shown(val qr: QrMatrix) : Outcome
        class Failed(val message: UiText, val lockout: Long = 0, val keepAuthenticating: Boolean = true) : Outcome
    }

    fun submit() {
        val id = entryId ?: return
        if (state.value.step != TransferStep.AUTHENTICATE || input.length == 0) return
        val chars = input.copyChars(); input.clear()
        state.update { it.copy(step = TransferStep.VERIFYING, enteredLength = 0, message = null) }
        runner.run({
            when (val check = dev.patronhubdevs.authenticator.feature.common.Reauth.verify(coordinator, chars)) {
                dev.patronhubdevs.authenticator.core.auth.PinCheck.Verified -> {
                    val entry = unlocked()?.get(id)
                    when {
                        sessionProvider()?.isLocked != false -> Outcome.Failed(UiText(TextKey.VAULT_LOCKED), keepAuthenticating = false)
                        entry == null -> Outcome.Failed(UiText(TextKey.TRANSFER_ENTRY_GONE), keepAuthenticating = false)
                        else -> try {
                            Outcome.Shown(QrEncoder.encode(OtpAuthUriBuilder.build(entry.parameters, entry.issuer, entry.accountName)))
                        } catch (_: IllegalArgumentException) { Outcome.Failed(UiText(TextKey.TRANSFER_TOO_LONG), keepAuthenticating = false) }
                    }
                }
                dev.patronhubdevs.authenticator.core.auth.PinCheck.Unavailable -> Outcome.Failed(UiText(TextKey.VAULT_DAMAGED), keepAuthenticating = false)
                else -> Outcome.Failed(dev.patronhubdevs.authenticator.feature.common.Reauth.message(check)!!, dev.patronhubdevs.authenticator.feature.common.Reauth.lockoutSeconds(check))
            }
        }) { r ->
            if (state.value.step != TransferStep.VERIFYING || entryId != id) { (r.getOrNull() as? Outcome.Shown)?.qr?.wipe(); return@run } // closed meanwhile
            when (val o = r.getOrElse { Outcome.Failed(UiText(TextKey.UNEXPECTED_ERROR)) }) {
                is Outcome.Shown -> {
                    shownUntil = clock.monotonicSeconds + showSeconds
                    state.update { it.copy(step = TransferStep.SHOWING, qr = o.qr, secondsLeft = showSeconds, lockoutRemainingSeconds = 0) }
                }
                is Outcome.Failed -> if (o.keepAuthenticating) state.update { it.copy(step = TransferStep.AUTHENTICATE, message = o.message, lockoutRemainingSeconds = o.lockout) }
                    else { close(); state.update { it.copy(message = o.message) } }
            }
        }
    }

    /** Call about once per second while visible. Hides the QR when its time is up or the vault locked. */
    fun tick() {
        val s = state.value
        if (s.step == TransferStep.IDLE) return
        if (unlocked() == null) { close(); state.update { it.copy(message = UiText(TextKey.VAULT_LOCKED)) }; return }
        when (s.step) {
            TransferStep.SHOWING -> {
                val left = shownUntil - clock.monotonicSeconds
                if (left <= 0) close() else state.update { it.copy(secondsLeft = left) }
            }
            TransferStep.AUTHENTICATE -> if (s.lockoutRemainingSeconds > 0) state.update { it.copy(lockoutRemainingSeconds = manager.lockoutRemainingSeconds()) }
            else -> Unit
        }
    }

    /** Hides and wipes everything (QR modules, typed credential). */
    fun close() {
        state.value.qr?.wipe()
        input.clear()
        entryId = null
        state.set(TransferQrState())
    }

    /** Acknowledges a message shown after the flow ended (e.g. the account no longer exists). */
    fun dismissMessage() = state.update { it.copy(message = null) }

    fun dispose() = close()

    companion object {
        const val DEFAULT_SHOW_SECONDS = 60L

        fun notesFor(p: OtpParameters): List<TextKey> = buildList {
            if (p.algorithm != OtpAlgorithm.SHA1) add(TextKey.TRANSFER_NOTE_ALGORITHM)
            if (p.digits != 6) add(TextKey.TRANSFER_NOTE_DIGITS)
            if (p.type == OtpType.TOTP && p.periodSeconds != 30) add(TextKey.TRANSFER_NOTE_PERIOD)
            if (p.type == OtpType.HOTP) add(TextKey.TRANSFER_NOTE_HOTP)
        }
    }
}
