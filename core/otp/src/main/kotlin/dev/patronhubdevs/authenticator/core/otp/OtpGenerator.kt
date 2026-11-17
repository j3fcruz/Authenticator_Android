package dev.patronhubdevs.authenticator.core.otp

/** Single entry point that dispatches on [OtpType]. Never mutates [OtpParameters]; use [OtpParameters.withAdvancedCounter] for HOTP. */
object OtpGenerator {
    /**
     * TOTP: the code for [epochSeconds]. HOTP: the code for the stored counter ([epochSeconds] is ignored);
     * the caller must persist [OtpParameters.withAdvancedCounter] after the code has been shown.
     */
    fun generate(parameters: OtpParameters, epochSeconds: Long): String = when (parameters.type) {
        OtpType.TOTP -> TotpGenerator.generate(
            secret = parameters.secret,
            epochSeconds = epochSeconds,
            digits = parameters.digits,
            algorithm = parameters.algorithm,
            periodSeconds = parameters.periodSeconds,
        )
        OtpType.HOTP -> HotpGenerator.generate(
            secret = parameters.secret,
            counter = parameters.counter,
            digits = parameters.digits,
            algorithm = parameters.algorithm,
        )
    }
}
