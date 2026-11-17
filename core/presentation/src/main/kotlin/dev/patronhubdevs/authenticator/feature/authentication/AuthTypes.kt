package dev.patronhubdevs.authenticator.feature.authentication

import dev.patronhubdevs.authenticator.core.auth.BiometricBlockedReason
import dev.patronhubdevs.authenticator.feature.common.TextKey

/** What the device offers (from `BiometricManager`); supplied by the Android layer as a lambda so presenters stay platform-free. */
enum class BiometricHardware { AVAILABLE, NONE_ENROLLED, NO_HARDWARE, UNAVAILABLE }

enum class RecoveryReason { NO_VAULT, VAULT_DAMAGED }

object BiometricMessages {
    /** Message for a blocked biometric offer, or null when staying silent is right (never enabled, nothing enrolled). */
    fun forBlock(reason: BiometricBlockedReason): TextKey? = when (reason) {
        BiometricBlockedReason.NOT_ENABLED, BiometricBlockedReason.NOT_ENROLLED, BiometricBlockedReason.NO_VAULT -> null
        BiometricBlockedReason.PIN_REQUIRED_TIMEOUT -> TextKey.BIOMETRIC_PIN_REQUIRED
        BiometricBlockedReason.KEY_INVALIDATED -> TextKey.BIOMETRIC_KEY_INVALIDATED
        BiometricBlockedReason.PERMANENT_LOCKOUT -> TextKey.BIOMETRIC_PERMANENT_LOCKED
        BiometricBlockedReason.TOO_MANY_FAILURES -> TextKey.BIOMETRIC_TOO_MANY_FAILURES
        BiometricBlockedReason.SLOT_REJECTED -> TextKey.BIOMETRIC_REJECTED
        BiometricBlockedReason.STATE_UNREADABLE -> TextKey.BIOMETRIC_KEY_INVALIDATED
    }
}
