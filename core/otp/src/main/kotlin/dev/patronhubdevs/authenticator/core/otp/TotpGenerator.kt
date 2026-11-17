package dev.patronhubdevs.authenticator.core.otp

/**
 * RFC 6238 TOTP, built on [HotpGenerator]. All functions take the time explicitly (Unix epoch
 * seconds) so behaviour is deterministic and testable; callers decide where "now" comes from.
 *
 * Time is a 64-bit value, so there is no year-2038 problem (RFC 6238 itself tests t = 20000000000).
 */
object TotpGenerator {

    /** The moving factor T = (time - t0) / period, rounded down. */
    fun counterAt(epochSeconds: Long, periodSeconds: Int, t0Seconds: Long = 0L): Long {
        requirePeriod(periodSeconds)
        val elapsed = Math.subtractExact(epochSeconds, t0Seconds)
        require(elapsed >= 0) { "time is before the start epoch" }
        return elapsed / periodSeconds
    }

    fun generate(
        secret: OtpSecret,
        epochSeconds: Long,
        digits: Int = OtpParameters.DEFAULT_DIGITS,
        algorithm: OtpAlgorithm = OtpAlgorithm.SHA1,
        periodSeconds: Int = OtpParameters.DEFAULT_PERIOD_SECONDS,
        t0Seconds: Long = 0L,
    ): String = HotpGenerator.generate(secret, counterAt(epochSeconds, periodSeconds, t0Seconds), digits, algorithm)

    /**
     * Seconds until the current code stops being valid, in `1..periodSeconds`. At the exact start of a
     * period the full period remains; one second before the end exactly 1 remains.
     */
    fun secondsRemaining(epochSeconds: Long, periodSeconds: Int, t0Seconds: Long = 0L): Int {
        requirePeriod(periodSeconds)
        val elapsed = Math.subtractExact(epochSeconds, t0Seconds)
        require(elapsed >= 0) { "time is before the start epoch" }
        return (periodSeconds - (elapsed % periodSeconds)).toInt()
    }

    /** Epoch second at which the next code takes effect (useful for scheduling refreshes). */
    fun nextRefreshAt(epochSeconds: Long, periodSeconds: Int, t0Seconds: Long = 0L): Long =
        Math.addExact(epochSeconds, secondsRemaining(epochSeconds, periodSeconds, t0Seconds).toLong())

    private fun requirePeriod(periodSeconds: Int) {
        require(periodSeconds in OtpParameters.MIN_PERIOD_SECONDS..OtpParameters.MAX_PERIOD_SECONDS) {
            "unsupported period"
        }
    }
}
