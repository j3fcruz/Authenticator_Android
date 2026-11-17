package dev.patronhubdevs.authenticator.core.otp

import java.nio.ByteBuffer
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * RFC 4226 HOTP using the platform JCA HMAC (no custom cryptography).
 *
 * Counters are non-negative 64-bit values; digits are 6..8 (RFC 4226 section 5.3 bounds).
 */
object HotpGenerator {
    private val POWERS_OF_TEN = intArrayOf(1, 10, 100, 1_000, 10_000, 100_000, 1_000_000, 10_000_000, 100_000_000)

    fun generate(
        secret: OtpSecret,
        counter: Long,
        digits: Int = OtpParameters.DEFAULT_DIGITS,
        algorithm: OtpAlgorithm = OtpAlgorithm.SHA1,
    ): String {
        require(counter >= 0) { "counter must not be negative" }
        require(digits in OtpParameters.MIN_DIGITS..OtpParameters.MAX_DIGITS) { "unsupported digit count" }

        val mac = Mac.getInstance(algorithm.jcaMacName)
        secret.useBytes { key ->
            // SecretKeySpec copies the key; the JCA copy cannot be wiped by us (documented limitation).
            mac.init(SecretKeySpec(key, algorithm.jcaMacName))
        }
        val hash = mac.doFinal(ByteBuffer.allocate(Long.SIZE_BYTES).putLong(counter).array())
        try {
            // RFC 4226 section 5.3 dynamic truncation
            val offset = hash[hash.size - 1].toInt() and 0x0F
            val binary = ((hash[offset].toInt() and 0x7F) shl 24) or
                ((hash[offset + 1].toInt() and 0xFF) shl 16) or
                ((hash[offset + 2].toInt() and 0xFF) shl 8) or
                (hash[offset + 3].toInt() and 0xFF)
            return (binary % POWERS_OF_TEN[digits]).toString().padStart(digits, '0')
        } finally {
            hash.fill(0)
        }
    }
}
