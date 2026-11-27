package dev.patronhubdevs.authenticator.core.auth

import dev.patronhubdevs.authenticator.core.vault.VaultSession

/** Outcome of checking a backup code without changing anything. */
sealed interface RecoveryCodeCheck {
    data object Valid : RecoveryCodeCheck
    /** Wrong, malformed or already used. [lockedOutForSeconds] > 0 if this failure triggered a delay. */
    data class Wrong(val lockedOutForSeconds: Long) : RecoveryCodeCheck
    data class LockedOut(val remainingSeconds: Long) : RecoveryCodeCheck
    /** The vault has no unused backup codes. */
    data object NotAvailable : RecoveryCodeCheck
    data object Unavailable : RecoveryCodeCheck
}

/** Outcome of resetting the PIN/passphrase with a backup code. Only [Success] changes anything. */
sealed interface RecoveryResult {
    class Success(val session: VaultSession) : RecoveryResult {
        override fun toString() = "Success"
    }
    data class WrongCode(val lockedOutForSeconds: Long) : RecoveryResult
    data class LockedOut(val remainingSeconds: Long) : RecoveryResult
    data object NotAvailable : RecoveryResult
    data object NoVault : RecoveryResult
    data object Corrupted : RecoveryResult
}
