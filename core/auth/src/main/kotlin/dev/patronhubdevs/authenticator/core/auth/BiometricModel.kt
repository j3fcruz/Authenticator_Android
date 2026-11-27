package dev.patronhubdevs.authenticator.core.auth

/** What happened at the system biometric prompt, independent of the Android API. */
enum class BiometricOutcome {
    /** The prompt succeeded *and* returned our crypto object. Still not an unlock: only a successful key unwrap is. */
    AUTHENTICATED,
    /** User dismissed it / pressed "Use PIN" / the prompt was cancelled by the system. No penalty. */
    CANCELLED,
    /** One non-matching attempt (the prompt stays open). Counted. */
    NOT_RECOGNIZED,
    /** The platform temporarily refuses biometrics (about 30 s after repeated misses). Fall back to PIN, no penalty. */
    TEMPORARY_LOCKOUT,
    /** The platform locked biometrics until the device credential is used. */
    PERMANENT_LOCKOUT,
    /** No hardware / nothing enrolled / no screen lock / update required. */
    NOT_AVAILABLE,
    KEY_INVALIDATED,
    ERROR,
}

/**
 * Maps `androidx.biometric.BiometricPrompt.ERROR_*` codes. The numeric values are those documented for androidx.biometric and are
 * additionally asserted against the real constants by an instrumented test (BLOCKED here, no Android SDK).
 */
object BiometricErrorMapper {
    fun map(errorCode: Int): BiometricOutcome = when (errorCode) {
        5 /* ERROR_CANCELED */, 10 /* ERROR_USER_CANCELED */, 13 /* ERROR_NEGATIVE_BUTTON */ -> BiometricOutcome.CANCELLED
        7 /* ERROR_LOCKOUT */ -> BiometricOutcome.TEMPORARY_LOCKOUT
        9 /* ERROR_LOCKOUT_PERMANENT */ -> BiometricOutcome.PERMANENT_LOCKOUT
        1 /* ERROR_HW_UNAVAILABLE */, 11 /* ERROR_NO_BIOMETRICS */, 12 /* ERROR_HW_NOT_PRESENT */,
        14 /* ERROR_NO_DEVICE_CREDENTIAL */, 15 /* ERROR_SECURITY_UPDATE_REQUIRED */ -> BiometricOutcome.NOT_AVAILABLE
        else /* 2 UNABLE_TO_PROCESS, 3 TIMEOUT, 4 NO_SPACE, 8 VENDOR, unknown */ -> BiometricOutcome.ERROR
    }
}

enum class BiometricBlockedReason {
    NOT_ENABLED, NOT_ENROLLED, NO_VAULT, PIN_REQUIRED_TIMEOUT, KEY_INVALIDATED, PERMANENT_LOCKOUT, TOO_MANY_FAILURES, SLOT_REJECTED, STATE_UNREADABLE,
}

data class AuthPolicy(
    /** Biometrics are only offered if the PIN was entered within this window (Android's own "strong auth" idea). Default 72 h. */
    val maxBiometricAgeSeconds: Long = 72 * 3600,
    /** Consecutive non-matching attempts (counted by us across prompts) before biometrics are blocked until the PIN is used. */
    val maxBiometricFailures: Int = 5,
) { init { require(maxBiometricAgeSeconds >= 1 && maxBiometricFailures >= 1) } }

/** Result of [UnlockCoordinator.verifyPin]. */
sealed interface PinCheck {
    data object Verified : PinCheck
    /** [lockedOutForSeconds] > 0 when this miss started a lockout. */
    data class Wrong(val lockedOutForSeconds: Long) : PinCheck
    data class LockedOut(val remainingSeconds: Long) : PinCheck
    /** Vault missing/damaged or an unexpected error: the action is refused. */
    data object Unavailable : PinCheck
}
