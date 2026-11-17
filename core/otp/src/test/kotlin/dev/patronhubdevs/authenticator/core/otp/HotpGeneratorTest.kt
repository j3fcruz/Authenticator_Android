package dev.patronhubdevs.authenticator.core.otp

import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Test

class HotpGeneratorTest {

    /** RFC 4226 Appendix D: secret "12345678901234567890", SHA-1, 6 digits, counters 0..9. */
    private val rfc4226 = listOf(
        "755224", "287082", "359152", "969429", "338314",
        "254676", "287922", "162583", "399871", "520489",
    )

    @Test
    fun rfc4226AppendixDVectors() {
        rfcSeed(OtpAlgorithm.SHA1).use { secret ->
            rfc4226.forEachIndexed { counter, expected ->
                assertEquals(expected, HotpGenerator.generate(secret, counter.toLong(), 6, OtpAlgorithm.SHA1), "counter $counter")
            }
        }
    }

    @Test
    fun independentOracleBoundaryVectorsForAllAlgorithmsAndDigitCounts() {
        for (v in OracleVectors.HOTP_BOUNDARY) {
            rfcSeed(v.algorithm).use { secret ->
                assertEquals(v.expected, HotpGenerator.generate(secret, v.counter, v.digits, v.algorithm), "$v")
            }
        }
    }

    @Test
    fun leadingZerosArePreserved() {
        rfcSeed(OtpAlgorithm.SHA1).use { assertEquals("0181742", HotpGenerator.generate(it, Long.MAX_VALUE, 7, OtpAlgorithm.SHA1)) }
        rfcSeed(OtpAlgorithm.SHA512).use { assertEquals("006271", HotpGenerator.generate(it, 0xFFFFFFFFL, 6, OtpAlgorithm.SHA512)) }
    }

    @Test
    fun outputAlwaysHasExactlyTheRequestedNumberOfDigits() {
        for (algorithm in OtpAlgorithm.entries) rfcSeed(algorithm).use { secret ->
            for (digits in 6..8) for (counter in 0L..300L) {
                val code = HotpGenerator.generate(secret, counter, digits, algorithm)
                assertEquals(digits, code.length, "$algorithm/$digits/$counter")
                assertEquals(true, code.all { it in '0'..'9' })
            }
        }
    }

    @Test
    fun rejectsInvalidArguments() {
        rfcSeed(OtpAlgorithm.SHA1).use { secret ->
            assertThrows(IllegalArgumentException::class.java) { HotpGenerator.generate(secret, -1L, 6) }
            assertThrows(IllegalArgumentException::class.java) { HotpGenerator.generate(secret, 0L, 5) }
            assertThrows(IllegalArgumentException::class.java) { HotpGenerator.generate(secret, 0L, 9) }
        }
    }

    @Test
    fun closedSecretCannotBeUsed() {
        val secret = rfcSeed(OtpAlgorithm.SHA1)
        secret.close()
        assertThrows(IllegalStateException::class.java) { HotpGenerator.generate(secret, 0L, 6) }
    }

    @Test
    fun generatingDoesNotModifyTheSecret() {
        rfcSeed(OtpAlgorithm.SHA256).use { secret ->
            val before = secret.copyBytes()
            repeat(5) { HotpGenerator.generate(secret, it.toLong(), 8, OtpAlgorithm.SHA256) }
            assertArrayEquals(before, secret.copyBytes())
        }
    }
}
