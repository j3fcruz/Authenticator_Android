package dev.patronhubdevs.authenticator.core.otp

enum class OtpType { TOTP, HOTP }

/**
 * Everything needed to generate codes for one account. Validated on construction.
 *
 * [periodSeconds] only affects TOTP and [counter] only affects HOTP; both are always validated so a
 * stored account can never be in an invalid state.
 *
 * `toString()` never reveals the secret (see [OtpSecret.toString]).
 */
data class OtpParameters(
    val type: OtpType,
    val secret: OtpSecret,
    val algorithm: OtpAlgorithm = OtpAlgorithm.SHA1,
    val digits: Int = DEFAULT_DIGITS,
    val periodSeconds: Int = DEFAULT_PERIOD_SECONDS,
    val counter: Long = 0L,
) {
    init {
        require(digits in MIN_DIGITS..MAX_DIGITS) { "digits must be in $MIN_DIGITS..$MAX_DIGITS" }
        require(periodSeconds in MIN_PERIOD_SECONDS..MAX_PERIOD_SECONDS) {
            "period must be in $MIN_PERIOD_SECONDS..$MAX_PERIOD_SECONDS seconds"
        }
        require(counter >= 0) { "counter must not be negative" }
    }

    /** HOTP only: the parameters to persist after a code has been used. Does not mutate this instance. */
    fun withAdvancedCounter(): OtpParameters {
        require(type == OtpType.HOTP) { "only HOTP has a counter to advance" }
        check(counter < Long.MAX_VALUE) { "HOTP counter exhausted" }
        return copy(counter = counter + 1)
    }

    companion object {
        const val DEFAULT_DIGITS: Int = 6
        const val DEFAULT_PERIOD_SECONDS: Int = 30
        const val MIN_DIGITS: Int = 6
        const val MAX_DIGITS: Int = 8
        const val MIN_PERIOD_SECONDS: Int = 1
        const val MAX_PERIOD_SECONDS: Int = 3600
    }
}
