package dev.patronhubdevs.authenticator.core.otp

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Test

class OtpParametersTest {

    private fun hotp(counter: Long = 0) = OtpParameters(OtpType.HOTP, rfcSeed(OtpAlgorithm.SHA1), counter = counter)

    @Test
    fun hotpCounterAdvancesAcrossRfc4226VectorsWithoutMutatingTheOriginal() {
        val expected = listOf("755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583", "399871", "520489")
        var params = hotp()
        expected.forEachIndexed { i, code ->
            assertEquals(i.toLong(), params.counter)
            assertEquals(code, OtpGenerator.generate(params, 0))
            val next = params.withAdvancedCounter()
            assertEquals(i.toLong(), params.counter, "original must stay unchanged")
            assertEquals(i + 1L, next.counter)
            params = next
        }
    }

    @Test
    fun hotpCanStartFromAnyConfiguredCounter() {
        assertEquals("254676", OtpGenerator.generate(hotp(counter = 5), 0))
        assertEquals("254676", OtpGenerator.generate(hotp(counter = 5), 0), "generating must not advance the counter")
    }

    @Test
    fun counterBoundaries() {
        assertEquals(Long.MAX_VALUE, hotp(Long.MAX_VALUE - 1).withAdvancedCounter().counter)
        assertThrows(IllegalStateException::class.java) { hotp(Long.MAX_VALUE).withAdvancedCounter() }
        assertThrows(IllegalArgumentException::class.java) { hotp(-1) }
    }

    @Test
    fun totpHasNoCounterToAdvance() {
        val totp = OtpParameters(OtpType.TOTP, rfcSeed(OtpAlgorithm.SHA1))
        assertThrows(IllegalArgumentException::class.java) { totp.withAdvancedCounter() }
    }

    @Test
    fun validatesDigitsAndPeriod() {
        val secret = rfcSeed(OtpAlgorithm.SHA1)
        for (digits in listOf(0, 5, 9, 10, -6)) {
            assertRejects(IllegalArgumentException::class.java, "digits $digits") { OtpParameters(OtpType.TOTP, secret, digits = digits) }
        }
        for (period in listOf(0, -30, 3601)) {
            assertRejects(IllegalArgumentException::class.java, "period $period") { OtpParameters(OtpType.TOTP, secret, periodSeconds = period) }
        }
        for (digits in 6..8) OtpParameters(OtpType.TOTP, secret, digits = digits)
        OtpParameters(OtpType.TOTP, secret, periodSeconds = 1)
        OtpParameters(OtpType.TOTP, secret, periodSeconds = 3600)
    }

    @Test
    fun secretSizeLimits() {
        assertThrows(IllegalArgumentException::class.java) { OtpSecret.fromBytes(ByteArray(0)) }
        assertThrows(IllegalArgumentException::class.java) { OtpSecret.fromBytes(ByteArray(OtpSecret.MAX_SIZE_BYTES + 1)) }
        assertEquals(1, OtpSecret.fromBytes(ByteArray(1)).size)
        assertEquals(OtpSecret.MAX_SIZE_BYTES, OtpSecret.fromBytes(ByteArray(OtpSecret.MAX_SIZE_BYTES)).size)
    }

    @Test
    fun equalityComparesSecretContent() {
        assertEquals(hotp(1), hotp(1))
        assertNotEquals(hotp(1), hotp(2))
        assertNotEquals(hotp(1), OtpParameters(OtpType.HOTP, asciiSecret("different-secret-bytes"), counter = 1))
    }

    @Test
    fun algorithmUriNameLookup() {
        assertEquals(OtpAlgorithm.SHA1, OtpAlgorithm.fromUriName("sha1"))
        assertEquals(OtpAlgorithm.SHA256, OtpAlgorithm.fromUriName("SHA256"))
        assertEquals(OtpAlgorithm.SHA512, OtpAlgorithm.fromUriName("Sha512"))
        for (unsupported in listOf("MD5", "SHA224", "SHA384", "SHA-1", "SHA3-256", "", " SHA1")) {
            assertEquals(null, OtpAlgorithm.fromUriName(unsupported), unsupported)
        }
    }
}
