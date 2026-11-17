package dev.patronhubdevs.authenticator

import androidx.biometric.BiometricPrompt
import androidx.test.ext.junit.runners.AndroidJUnit4
import dev.patronhubdevs.authenticator.core.auth.BiometricErrorMapper
import dev.patronhubdevs.authenticator.core.auth.BiometricOutcome
import org.junit.Assert.assertEquals
import org.junit.Test
import org.junit.runner.RunWith

/**
 * The pure-Kotlin [BiometricErrorMapper] uses numeric literals (it has no Android dependency). This test pins them to the real androidx constants,
 * so a library change cannot silently turn a lockout into a "cancel". Status: WRITTEN, BLOCKED (androidx.biometric unavailable here).
 * Real prompt behaviour (cancel, wrong finger, lockout, enrolment change) needs a human: see docs/DEVICE_TEST_PLAN.md.
 */
@RunWith(AndroidJUnit4::class)
class BiometricConstantsInstrumentedTest {
    @Test
    fun mapperLiteralsEqualTheRealConstants() {
        val expected = mapOf(
            BiometricPrompt.ERROR_CANCELED to BiometricOutcome.CANCELLED,
            BiometricPrompt.ERROR_USER_CANCELED to BiometricOutcome.CANCELLED,
            BiometricPrompt.ERROR_NEGATIVE_BUTTON to BiometricOutcome.CANCELLED,
            BiometricPrompt.ERROR_LOCKOUT to BiometricOutcome.TEMPORARY_LOCKOUT,
            BiometricPrompt.ERROR_LOCKOUT_PERMANENT to BiometricOutcome.PERMANENT_LOCKOUT,
            BiometricPrompt.ERROR_HW_UNAVAILABLE to BiometricOutcome.NOT_AVAILABLE,
            BiometricPrompt.ERROR_NO_BIOMETRICS to BiometricOutcome.NOT_AVAILABLE,
            BiometricPrompt.ERROR_HW_NOT_PRESENT to BiometricOutcome.NOT_AVAILABLE,
            BiometricPrompt.ERROR_NO_DEVICE_CREDENTIAL to BiometricOutcome.NOT_AVAILABLE,
            BiometricPrompt.ERROR_SECURITY_UPDATE_REQUIRED to BiometricOutcome.NOT_AVAILABLE,
            BiometricPrompt.ERROR_UNABLE_TO_PROCESS to BiometricOutcome.ERROR,
            BiometricPrompt.ERROR_TIMEOUT to BiometricOutcome.ERROR,
            BiometricPrompt.ERROR_NO_SPACE to BiometricOutcome.ERROR,
            BiometricPrompt.ERROR_VENDOR to BiometricOutcome.ERROR,
        )
        for ((code, outcome) in expected) assertEquals("BiometricPrompt error constant $code", outcome, BiometricErrorMapper.map(code))
    }
}
