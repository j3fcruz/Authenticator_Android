package dev.patronhubdevs.authenticator.core.otp

/**
 * Builds a Key URI (`otpauth://`) for transferring an account to another authenticator app — the inverse of [OtpAuthUri.parse].
 *
 * Format (Google Key URI format, as written by Google Authenticator and Aegis):
 * `otpauth://TYPE/ISSUER:ACCOUNT?secret=BASE32&issuer=ISSUER&algorithm=ALG&digits=N&period=P` (HOTP: `counter=C` instead of `period`).
 * Label parts and the issuer are percent-encoded (UTF-8, RFC 3986 unreserved characters kept). The secret is unpadded Base32.
 * Colons: the label separator is the first ':'. An issuer containing ':' is therefore carried only in the `issuer` parameter, and an account
 * containing ':' without a usable issuer prefix gets an empty prefix (":account"), so the result always round-trips through [OtpAuthUri.parse].
 *
 * The returned String contains the secret and cannot be wiped (JVM Strings are immutable): keep it only as long as the QR is shown.
 */
object OtpAuthUriBuilder {
    /** @throws IllegalArgumentException if the account name is blank or the URI would exceed [OtpAuthUri.MAX_URI_LENGTH]. */
    fun build(parameters: OtpParameters, issuer: String?, accountName: String): String {
        val account = accountName.trim()
        require(account.isNotEmpty()) { "account name must not be blank" }
        val cleanIssuer = issuer?.trim()?.takeIf { it.isNotEmpty() }
        val prefix = cleanIssuer?.takeIf { ':' !in it }
        val label = when {
            prefix != null -> encode(prefix) + ":" + encode(account)
            ':' in account -> ":" + encode(account)
            else -> encode(account)
        }
        val raw = parameters.secret.copyBytes()
        val secret = try { Base32.encode(raw) } finally { raw.fill(0) }
        val sb = StringBuilder("otpauth://").append(parameters.type.name.lowercase()).append('/').append(label)
            .append("?secret=").append(secret)
        cleanIssuer?.let { sb.append("&issuer=").append(encode(it)) }
        sb.append("&algorithm=").append(parameters.algorithm.uriName).append("&digits=").append(parameters.digits)
        if (parameters.type == OtpType.TOTP) sb.append("&period=").append(parameters.periodSeconds) else sb.append("&counter=").append(parameters.counter)
        require(sb.length <= OtpAuthUri.MAX_URI_LENGTH) { "URI too long for a QR transfer" }
        return sb.toString()
    }

    private fun encode(text: String): String {
        val out = StringBuilder()
        for (b in text.toByteArray(Charsets.UTF_8)) {
            val c = b.toInt() and 0xFF
            if (c in 'A'.code..'Z'.code || c in 'a'.code..'z'.code || c in '0'.code..'9'.code || c == '-'.code || c == '.'.code || c == '_'.code || c == '~'.code) out.append(c.toChar())
            else out.append('%').append("0123456789ABCDEF"[c shr 4]).append("0123456789ABCDEF"[c and 15])
        }
        return out.toString()
    }
}
