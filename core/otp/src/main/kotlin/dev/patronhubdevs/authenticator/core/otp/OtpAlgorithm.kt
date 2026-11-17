package dev.patronhubdevs.authenticator.core.otp

import java.util.Locale

/** HMAC hash functions allowed by RFC 6238 (and the otpauth Key URI Format). */
enum class OtpAlgorithm(
    /** Standard JCA `Mac` algorithm name. */
    internal val jcaMacName: String,
    /** Name used in `otpauth://` URIs (`algorithm=` parameter). */
    val uriName: String,
) {
    SHA1("HmacSHA1", "SHA1"),
    SHA256("HmacSHA256", "SHA256"),
    SHA512("HmacSHA512", "SHA512"),
    ;

    companion object {
        /** Case-insensitive lookup by URI name. Returns null for anything unsupported (e.g. MD5, SHA224). */
        fun fromUriName(name: String): OtpAlgorithm? =
            entries.firstOrNull { it.uriName == name.uppercase(Locale.ROOT) }
    }
}
