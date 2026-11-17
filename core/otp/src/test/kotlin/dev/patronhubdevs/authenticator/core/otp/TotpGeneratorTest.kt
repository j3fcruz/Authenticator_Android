package dev.patronhubdevs.authenticator.core.otp

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Test

class TotpGeneratorTest {

    /** RFC 6238 Appendix B (8 digits, X = 30): time -> [SHA-1, SHA-256, SHA-512]. */
    private val rfc6238 = listOf(
        59L to listOf("94287082", "46119246", "90693936"),
        1111111109L to listOf("07081804", "68084774", "25091201"),
        1111111111L to listOf("14050471", "67062674", "99943326"),
        1234567890L to listOf("89005924", "91819424", "93441116"),
        2000000000L to listOf("69279037", "90698825", "38618901"),
        20000000000L to listOf("65353130", "77737706", "47863826"),
    )

    @Test
    fun rfc6238AppendixBVectorsForSha1Sha256Sha512() {
        val algorithms = listOf(OtpAlgorithm.SHA1, OtpAlgorithm.SHA256, OtpAlgorithm.SHA512)
        for ((time, expectedPerAlgorithm) in rfc6238) {
            algorithms.forEachIndexed { i, algorithm ->
                rfcSeed(algorithm).use { secret ->
                    assertEquals(
                        expectedPerAlgorithm[i],
                        TotpGenerator.generate(secret, time, 8, algorithm, 30),
                        "$algorithm @ $time",
                    )
                }
            }
        }
    }

    @Test
    fun oracleVectorsMatchRfcTable() {
        // The generated Python-oracle table must agree with the literal RFC table above.
        for (v in OracleVectors.TOTP_RFC6238) {
            rfcSeed(v.algorithm).use { assertEquals(v.expected, TotpGenerator.generate(it, v.epochSeconds, 8, v.algorithm, 30)) }
        }
    }

    @Test
    fun configurablePeriodsAndStartOffsetMatchOracle() {
        rfcSeed(OtpAlgorithm.SHA1).use { secret ->
            for (v in OracleVectors.PERIODS) {
                assertEquals(
                    v.expected,
                    TotpGenerator.generate(secret, v.epochSeconds, 6, OtpAlgorithm.SHA1, v.periodSeconds, v.t0Seconds),
                    "$v",
                )
            }
        }
    }

    @Test
    fun codeChangesExactlyAtPeriodBoundaries() {
        rfcSeed(OtpAlgorithm.SHA1).use { secret ->
            fun code(t: Long) = TotpGenerator.generate(secret, t, 8, OtpAlgorithm.SHA1, 30)
            assertEquals(code(0), code(29))
            assertNotEquals(code(29), code(30))
            assertEquals(code(30), code(59))
            assertNotEquals(code(59), code(60))
            for (k in 1L..200L) {
                assertEquals(code((k - 1) * 30), code(k * 30 - 1), "end of window ${k - 1}")
                assertNotEquals(code(k * 30 - 1), code(k * 30), "start of window $k")
            }
        }
    }

    @Test
    fun counterMapping() {
        assertEquals(0L, TotpGenerator.counterAt(0, 30))
        assertEquals(0L, TotpGenerator.counterAt(29, 30))
        assertEquals(1L, TotpGenerator.counterAt(30, 30))
        assertEquals(41152263L, TotpGenerator.counterAt(1234567890L, 30))
        assertEquals(666666666L, TotpGenerator.counterAt(20000000000L, 30))
        assertEquals(9L, TotpGenerator.counterAt(1100, 100, t0Seconds = 200))
    }

    @Test
    fun secondsRemainingForCountdown() {
        assertEquals(30, TotpGenerator.secondsRemaining(0, 30))
        assertEquals(29, TotpGenerator.secondsRemaining(1, 30))
        assertEquals(1, TotpGenerator.secondsRemaining(29, 30))
        assertEquals(30, TotpGenerator.secondsRemaining(30, 30))
        assertEquals(1, TotpGenerator.secondsRemaining(59, 30))
        assertEquals(59, TotpGenerator.secondsRemaining(61, 60))
        assertEquals(1, TotpGenerator.secondsRemaining(12345, 1))
        assertEquals(30, TotpGenerator.secondsRemaining(1000, 30, t0Seconds = 1000))
        for (t in 0L..300L) assertEquals(true, TotpGenerator.secondsRemaining(t, 30) in 1..30)
    }

    @Test
    fun nextRefreshInstant() {
        assertEquals(30L, TotpGenerator.nextRefreshAt(0, 30))
        assertEquals(30L, TotpGenerator.nextRefreshAt(29, 30))
        assertEquals(60L, TotpGenerator.nextRefreshAt(30, 30))
        assertThrows(ArithmeticException::class.java) { TotpGenerator.nextRefreshAt(Long.MAX_VALUE, 30) }
    }

    @Test
    fun rejectsInvalidTimeAndPeriod() {
        rfcSeed(OtpAlgorithm.SHA1).use { secret ->
            assertThrows(IllegalArgumentException::class.java) { TotpGenerator.generate(secret, -1L) }
            assertThrows(IllegalArgumentException::class.java) { TotpGenerator.generate(secret, 999L, t0Seconds = 1000L) }
            for (bad in listOf(0, -1, 3601, Int.MIN_VALUE, Int.MAX_VALUE)) {
                assertRejects(IllegalArgumentException::class.java, "period $bad") { TotpGenerator.generate(secret, 100L, periodSeconds = bad) }
                assertRejects(IllegalArgumentException::class.java, "period $bad") { TotpGenerator.secondsRemaining(100L, bad) }
            }
        }
    }

    @Test
    fun farFutureTimeIsHandledWith64BitMath() {
        rfcSeed(OtpAlgorithm.SHA1).use { secret ->
            assertEquals(8, TotpGenerator.generate(secret, Long.MAX_VALUE, 8).length)
        }
    }

    @Test
    fun otpGeneratorDispatchesOnType() {
        val totp = OtpParameters(OtpType.TOTP, rfcSeed(OtpAlgorithm.SHA256), OtpAlgorithm.SHA256, digits = 8, periodSeconds = 30)
        assertEquals("46119246", OtpGenerator.generate(totp, 59))

        val hotp = OtpParameters(OtpType.HOTP, rfcSeed(OtpAlgorithm.SHA1), counter = 3)
        assertEquals("969429", OtpGenerator.generate(hotp, epochSeconds = 0))
        assertEquals("969429", OtpGenerator.generate(hotp, epochSeconds = 99999999999L), "HOTP must ignore the clock")
    }
}
