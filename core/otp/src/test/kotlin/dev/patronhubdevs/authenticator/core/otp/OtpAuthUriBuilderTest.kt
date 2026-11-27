package dev.patronhubdevs.authenticator.core.otp

import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.io.File

class OtpAuthUriBuilderTest {
    private fun params(type: OtpType = OtpType.TOTP, secret: String = "JBSWY3DPEHPK3PXP", alg: OtpAlgorithm = OtpAlgorithm.SHA1, digits: Int = 6, period: Int = 30, counter: Long = 0) =
        OtpParameters(type, OtpSecret.fromBase32(secret)!!, alg, digits, period, counter)

    private fun parsed(uri: String): ParsedOtpAuth = (OtpAuthUri.parse(uri) as? OtpAuthParseResult.Success)?.value ?: error("did not parse: ${OtpAuthUri.parse(uri)}")

    @Test
    fun producesTheStandardGoogleKeyUriFormat() {
        assertEquals("otpauth://totp/Example:alice%40google.com?secret=JBSWY3DPEHPK3PXP&issuer=Example&algorithm=SHA1&digits=6&period=30",
            OtpAuthUriBuilder.build(params(), "Example", "alice@google.com"))
        assertEquals("otpauth://hotp/Bank:bob?secret=JBSWY3DPEHPK3PXP&issuer=Bank&algorithm=SHA512&digits=8&counter=42",
            OtpAuthUriBuilder.build(params(OtpType.HOTP, alg = OtpAlgorithm.SHA512, digits = 8, counter = 42), "Bank", "bob"))
        assertEquals("otpauth://totp/solo?secret=JBSWY3DPEHPK3PXP&algorithm=SHA1&digits=6&period=30", OtpAuthUriBuilder.build(params(), null, "solo"))
    }

    @Test
    fun everyParameterCombinationRoundTripsThroughTheStrictParser() {
        for (type in OtpType.entries) for (alg in OtpAlgorithm.entries) for (digits in 6..8) for (period in listOf(1, 30, 60, 3600)) {
            val p = params(type, alg = alg, digits = digits, period = period, counter = if (type == OtpType.HOTP) 9_000_000_000L else 0)
            val back = parsed(OtpAuthUriBuilder.build(p, "Issuer", "user@example.com"))
            assertEquals(type, back.parameters.type); assertEquals(alg, back.parameters.algorithm); assertEquals(digits, back.parameters.digits)
            if (type == OtpType.TOTP) assertEquals(period, back.parameters.periodSeconds) else assertEquals(9_000_000_000L, back.parameters.counter)
            assertArrayEquals(p.secret.copyBytes(), back.parameters.secret.copyBytes())
            assertEquals("Issuer", back.issuer); assertEquals("user@example.com", back.accountName)
        }
    }

    @Test
    fun specialAndUnicodeCharactersRoundTrip() {
        val cases = listOf(
            "Bánk Ünïcødé" to "jöhn doe", "A&B=C?D#E%F+G/H" to "x&y=z?w#v%u+t/s", "日本銀行" to "ユーザー", "Acme" to "acct:with:colons",
            "Iss:uer" to "plain", "Iss:uer" to "acct:colon",
        ) + listOf(null to "acct:colon", null to "plain account")
        for ((issuer, account) in cases) {
            val back = parsed(OtpAuthUriBuilder.build(params(), issuer, account))
            assertEquals(issuer, back.issuer, "issuer for $issuer/$account"); assertEquals(account, back.accountName, "account for $issuer/$account")
        }
    }

    @Test
    fun aegisReferenceUrisRebuildToEquivalentUris() {
        // Aegis' own plain.txt vectors (see core/aegis/src/test/resources/aegis/NOTICE.md): parse -> build -> parse is lossless.
        val uris = File("../aegis/src/test/resources/aegis/plain.txt").readText().split(Regex("\\s+")).filter { it.startsWith("otpauth://totp") || it.startsWith("otpauth://hotp") }
        assertTrue(uris.size >= 6)
        for (u in uris) {
            val a = parsed(u)
            val b = parsed(OtpAuthUriBuilder.build(a.parameters, a.issuer, a.accountName))
            assertEquals(a.issuer, b.issuer); assertEquals(a.accountName, b.accountName)
            assertEquals(a.parameters.type, b.parameters.type); assertEquals(a.parameters.algorithm, b.parameters.algorithm)
            assertEquals(a.parameters.digits, b.parameters.digits); assertEquals(a.parameters.periodSeconds, b.parameters.periodSeconds); assertEquals(a.parameters.counter, b.parameters.counter)
            assertArrayEquals(a.parameters.secret.copyBytes(), b.parameters.secret.copyBytes(), u.substringBefore('?'))
        }
    }

    @Test
    fun rejectsBlankAccountsAndOversizedUris() {
        assertThrows(IllegalArgumentException::class.java) { OtpAuthUriBuilder.build(params(), "X", "  ") }
        assertThrows(IllegalArgumentException::class.java) { OtpAuthUriBuilder.build(params(), "X".repeat(700), "日".repeat(300)) }
    }
}
