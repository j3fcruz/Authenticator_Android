package dev.patronhubdevs.authenticator.core.otp

import java.util.Locale

/** A successfully parsed and validated `otpauth://` URI. `toString()` does not reveal the secret. */
data class ParsedOtpAuth(
    val parameters: OtpParameters,
    /** Issuer from the `issuer` parameter (preferred) or the label prefix; null if neither is present. */
    val issuer: String?,
    /** Account name from the label (the part after `Issuer:`), never blank. */
    val accountName: String,
)

/**
 * Why a URI was rejected. Deliberately coarse and free of input text so it can be shown or logged
 * without leaking anything from the (secret-bearing) URI.
 */
enum class OtpAuthError {
    TOO_LONG,
    INVALID_SCHEME,
    UNSUPPORTED_TYPE,
    INVALID_ENCODING,
    MISSING_LABEL,
    INVALID_LABEL,
    DUPLICATE_PARAMETER,
    MISSING_SECRET,
    INVALID_SECRET,
    UNSUPPORTED_ALGORITHM,
    INVALID_DIGITS,
    INVALID_PERIOD,
    MISSING_COUNTER,
    INVALID_COUNTER,
}

sealed interface OtpAuthParseResult {
    data class Success(val value: ParsedOtpAuth) : OtpAuthParseResult
    data class Failure(val error: OtpAuthError) : OtpAuthParseResult
}

/**
 * Parser/validator for the Key URI Format used by authenticator QR codes
 * (https://github.com/google/google-authenticator/wiki/Key-Uri-Format).
 *
 * Accepted: `otpauth://totp/LABEL?secret=...[&issuer=][&algorithm=SHA1|SHA256|SHA512][&digits=6..8][&period=1..3600]`
 * and `otpauth://hotp/LABEL?secret=...&counter=N[...]`. Scheme, type, parameter names and the
 * algorithm are case-insensitive; unknown parameters are ignored.
 *
 * Rejected (never guessed): duplicate known parameters, HOTP without `counter`, MD5/SHA224/other
 * algorithms, out-of-range digits/period, malformed percent-escapes or UTF-8, control or bidi
 * override characters in the label/issuer (display spoofing), and URIs over [MAX_URI_LENGTH].
 *
 * Label/issuer precedence: if both the label prefix and the `issuer` parameter are present, the
 * parameter wins (the account name always comes from the label).
 */
object OtpAuthUri {
    const val MAX_URI_LENGTH: Int = 2048

    private const val SCHEME_PREFIX = "otpauth://"
    private val KNOWN_KEYS = setOf("secret", "issuer", "algorithm", "digits", "period", "counter")
    private const val DEFAULT_PERIOD = OtpParameters.DEFAULT_PERIOD_SECONDS

    fun parse(uri: String): OtpAuthParseResult {
        if (uri.length > MAX_URI_LENGTH) return fail(OtpAuthError.TOO_LONG)
        val trimmed = uri.trim()
        if (!trimmed.regionMatches(0, SCHEME_PREFIX, 0, SCHEME_PREFIX.length, ignoreCase = true)) {
            return fail(OtpAuthError.INVALID_SCHEME)
        }

        val fragmentStart = trimmed.indexOf('#')
        val withoutFragment = if (fragmentStart >= 0) trimmed.substring(0, fragmentStart) else trimmed
        val rest = withoutFragment.substring(SCHEME_PREFIX.length)

        val queryStart = rest.indexOf('?')
        val pathPart = if (queryStart >= 0) rest.substring(0, queryStart) else rest
        val query = if (queryStart >= 0) rest.substring(queryStart + 1) else ""

        val slash = pathPart.indexOf('/')
        val typeText = if (slash >= 0) pathPart.substring(0, slash) else pathPart
        val rawLabel = if (slash >= 0) pathPart.substring(slash + 1) else ""
        val type = when (typeText.lowercase(Locale.ROOT)) {
            "totp" -> OtpType.TOTP
            "hotp" -> OtpType.HOTP
            else -> return fail(OtpAuthError.UNSUPPORTED_TYPE)
        }

        // Query parameters (only the ones we understand are kept; duplicates of those are ambiguous => reject).
        val params = HashMap<String, String>()
        for (segment in query.split('&')) {
            if (segment.isEmpty()) continue
            val eq = segment.indexOf('=')
            val key = (if (eq >= 0) segment.substring(0, eq) else segment).lowercase(Locale.ROOT)
            val value = if (eq >= 0) segment.substring(eq + 1) else ""
            if (key in KNOWN_KEYS && params.put(key, value) != null) return fail(OtpAuthError.DUPLICATE_PARAMETER)
        }

        // Label => issuer prefix + account name
        val label = PercentDecoder.decode(rawLabel, plusAsSpace = false) ?: return fail(OtpAuthError.INVALID_ENCODING)
        val colon = label.indexOf(':')
        val labelIssuer = if (colon >= 0) label.substring(0, colon).trim() else null
        val accountName = (if (colon >= 0) label.substring(colon + 1) else label).trim()
        val issuerParam = params["issuer"]?.let {
            (PercentDecoder.decode(it, plusAsSpace = true) ?: return fail(OtpAuthError.INVALID_ENCODING)).trim()
        }
        val issuer = issuerParam?.takeIf { it.isNotEmpty() } ?: labelIssuer?.takeIf { it.isNotEmpty() }
        if (accountName.isEmpty()) return fail(OtpAuthError.MISSING_LABEL)
        if (hasUnsafeDisplayChars(accountName) || (issuer != null && hasUnsafeDisplayChars(issuer))) {
            return fail(OtpAuthError.INVALID_LABEL)
        }

        // Algorithm / digits / period / counter
        val algorithm = when (val raw = params["algorithm"]) {
            null -> OtpAlgorithm.SHA1
            else -> {
                val decoded = PercentDecoder.decode(raw, plusAsSpace = true) ?: return fail(OtpAuthError.INVALID_ENCODING)
                OtpAlgorithm.fromUriName(decoded) ?: return fail(OtpAuthError.UNSUPPORTED_ALGORITHM)
            }
        }
        val digits = when (val raw = params["digits"]) {
            null -> OtpParameters.DEFAULT_DIGITS
            else -> strictNumber(raw, maxChars = 2)?.toInt()
                ?.takeIf { it in OtpParameters.MIN_DIGITS..OtpParameters.MAX_DIGITS }
                ?: return fail(OtpAuthError.INVALID_DIGITS)
        }
        val period = if (type == OtpType.TOTP) {
            when (val raw = params["period"]) {
                null -> DEFAULT_PERIOD
                else -> strictNumber(raw, maxChars = 5)?.toInt()
                    ?.takeIf { it in OtpParameters.MIN_PERIOD_SECONDS..OtpParameters.MAX_PERIOD_SECONDS }
                    ?: return fail(OtpAuthError.INVALID_PERIOD)
            }
        } else {
            DEFAULT_PERIOD
        }
        val counter = if (type == OtpType.HOTP) {
            val raw = params["counter"] ?: return fail(OtpAuthError.MISSING_COUNTER)
            strictNumber(raw, maxChars = 19) ?: return fail(OtpAuthError.INVALID_COUNTER)
        } else {
            0L
        }

        // Secret last: nothing needs wiping if an earlier check failed.
        val rawSecret = params["secret"] ?: return fail(OtpAuthError.MISSING_SECRET)
        val decodedSecret = PercentDecoder.decode(rawSecret, plusAsSpace = true) ?: return fail(OtpAuthError.INVALID_SECRET)
        val secret = OtpSecret.fromBase32(decodedSecret) ?: return fail(OtpAuthError.INVALID_SECRET)

        val parameters = OtpParameters(
            type = type,
            secret = secret,
            algorithm = algorithm,
            digits = digits,
            periodSeconds = period,
            counter = counter,
        )
        return OtpAuthParseResult.Success(ParsedOtpAuth(parameters, issuer, accountName))
    }

    private fun fail(error: OtpAuthError): OtpAuthParseResult = OtpAuthParseResult.Failure(error)

    /** Digits only (no sign, spaces or separators); null if empty, too long, or not a valid non-negative Long. */
    private fun strictNumber(raw: String, maxChars: Int): Long? {
        val text = PercentDecoder.decode(raw, plusAsSpace = false) ?: return null
        if (text.isEmpty() || text.length > maxChars || !text.all { it in '0'..'9' }) return null
        return text.toLongOrNull()
    }

    private fun hasUnsafeDisplayChars(text: String): Boolean = text.any {
        Character.isISOControl(it) ||
            it in '\u202A'..'\u202E' || // bidi embeddings / overrides
            it in '\u2066'..'\u2069' // bidi isolates
    }
}
