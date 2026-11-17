package dev.patronhubdevs.authenticator.feature.design

/**
 * Screen-reader text, kept out of the Compose layer so it can be unit-tested. Codes are read digit by digit; the account list never exposes
 * a hidden code (tap-to-reveal) to accessibility services either.
 */
object Accessibility {
    fun digitsSpelled(code: String): String = code.filter { it.isDigit() }.toCharArray().joinToString(" ")

    fun describeAccount(title: String, subtitle: String, code: String?, secondsRemaining: Int?, isHotp: Boolean, favorite: Boolean): String = buildString {
        append(title)
        if (subtitle.isNotBlank() && subtitle != title) append(", ").append(subtitle)
        if (favorite) append(", favorite")
        when {
            code == null && isHotp -> append(", counter based code, double tap to generate")
            code == null -> append(", code hidden, double tap to reveal")
            else -> {
                append(", code ").append(digitsSpelled(code))
                if (!isHotp && secondsRemaining != null) append(", expires in ").append(secondsRemaining).append(if (secondsRemaining == 1) " second" else " seconds")
            }
        }
    }

    fun describeCountdown(secondsRemaining: Int): String = "$secondsRemaining ${if (secondsRemaining == 1) "second" else "seconds"} remaining"

    fun describePinProgress(entered: Int): String = if (entered == 0) "No digits entered" else "$entered ${if (entered == 1) "digit" else "digits"} entered"
}
