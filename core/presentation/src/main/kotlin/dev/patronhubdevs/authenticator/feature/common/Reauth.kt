package dev.patronhubdevs.authenticator.feature.common

import dev.patronhubdevs.authenticator.core.auth.PinCheck
import dev.patronhubdevs.authenticator.core.auth.UnlockCoordinator

/** Shared re-authentication for sensitive actions while unlocked (delete account, transfer QR, change PIN). */
object Reauth {
    /** Blocking (Argon2id): call on the I/O runner. Always wipes [chars]. */
    fun verify(coordinator: UnlockCoordinator, chars: CharArray): PinCheck = try { coordinator.verifyPin(chars) } finally { chars.wipe() }

    /** Message for a failed check, or null when verified. */
    fun message(check: PinCheck): UiText? = when (check) {
        PinCheck.Verified -> null
        is PinCheck.Wrong -> if (check.lockedOutForSeconds > 0) UiText(TextKey.LOCKED_OUT, listOf(check.lockedOutForSeconds.toString())) else UiText(TextKey.WRONG_PIN, listOf("0"))
        is PinCheck.LockedOut -> UiText(TextKey.LOCKED_OUT, listOf(check.remainingSeconds.toString()))
        PinCheck.Unavailable -> UiText(TextKey.VAULT_DAMAGED)
    }

    fun lockoutSeconds(check: PinCheck): Long = when (check) { is PinCheck.Wrong -> check.lockedOutForSeconds; is PinCheck.LockedOut -> check.remainingSeconds; else -> 0 }
}
