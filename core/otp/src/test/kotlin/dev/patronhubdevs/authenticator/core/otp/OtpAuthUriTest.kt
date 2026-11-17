package dev.patronhubdevs.authenticator.core.otp

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class OtpAuthUriTest {

    private val s = GOOGLE_SECRET_B32

    private fun ok(uri: String): ParsedOtpAuth {
        val result = OtpAuthUri.parse(uri)
        assertTrue(result is OtpAuthParseResult.Success, "expected success, got $result")
        return (result as OtpAuthParseResult.Success).value
    }

    private fun err(uri: String, expected: OtpAuthError) {
        val result = OtpAuthUri.parse(uri)
        assertEquals(OtpAuthParseResult.Failure(expected), result, "uri under test (length ${uri.length})")
    }

    // ---------------------------------------------------------------- valid URIs

    @Test
    fun googleKeyUriExample() {
        val p = ok("otpauth://totp/Example:alice@google.com?secret=$s&issuer=Example")
        assertEquals("Example", p.issuer)
        assertEquals("alice@google.com", p.accountName)
        assertEquals(OtpType.TOTP, p.parameters.type)
        assertEquals(OtpAlgorithm.SHA1, p.parameters.algorithm)
        assertEquals(6, p.parameters.digits)
        assertEquals(30, p.parameters.periodSeconds)
        assertEquals(GOOGLE_SECRET_HEX, p.parameters.secret.copyBytes().toHex())
        // end-to-end: parsed parameters produce the independently computed (Python oracle) code
        assertEquals(OracleVectors.GOOGLE_EXAMPLE_TOTP_1700000000, OtpGenerator.generate(p.parameters, 1_700_000_000L))
    }

    @Test
    fun defaultsAreAppliedWhenOptionalParametersAreMissing() {
        val p = ok("otpauth://totp/alice?secret=$s")
        assertNull(p.issuer)
        assertEquals("alice", p.accountName)
        assertEquals(OtpAlgorithm.SHA1, p.parameters.algorithm)
        assertEquals(6, p.parameters.digits)
        assertEquals(30, p.parameters.periodSeconds)
    }

    @Test
    fun allParameters() {
        val p = ok("otpauth://totp/ACME%20Co:john.doe@email.com?secret=HXDMVJECJJWSRB3HWIZR4IFUGFTMXBOZ&issuer=ACME%20Co&algorithm=SHA256&digits=8&period=60")
        assertEquals("ACME Co", p.issuer)
        assertEquals("john.doe@email.com", p.accountName)
        assertEquals(OtpAlgorithm.SHA256, p.parameters.algorithm)
        assertEquals(8, p.parameters.digits)
        assertEquals(60, p.parameters.periodSeconds)
    }

    @Test
    fun hotpWithCounter() {
        val p = ok("otpauth://hotp/Example:alice?secret=$s&counter=7&digits=8&algorithm=SHA256&issuer=Example")
        assertEquals(OtpType.HOTP, p.parameters.type)
        assertEquals(7L, p.parameters.counter)
        assertEquals(OracleVectors.GOOGLE_EXAMPLE_HOTP_SHA256_8_C7, OtpGenerator.generate(p.parameters, 0))
        assertEquals(8L, p.parameters.withAdvancedCounter().counter)
    }

    @Test
    fun schemeTypeParameterNamesAndAlgorithmAreCaseInsensitive() {
        val p = ok("OTPAUTH://TOTP/x?SECRET=${s.lowercase()}&Algorithm=sha512&DIGITS=7&Period=45")
        assertEquals(OtpAlgorithm.SHA512, p.parameters.algorithm)
        assertEquals(7, p.parameters.digits)
        assertEquals(45, p.parameters.periodSeconds)
    }

    @Test
    fun issuerFromLabelPrefixOnly() {
        val p = ok("otpauth://totp/Example:alice?secret=$s")
        assertEquals("Example", p.issuer)
        assertEquals("alice", p.accountName)
    }

    @Test
    fun issuerParameterWinsOverLabelPrefix() {
        val p = ok("otpauth://totp/Old:alice?secret=$s&issuer=New")
        assertEquals("New", p.issuer)
        assertEquals("alice", p.accountName)
    }

    @Test
    fun percentEncodedColonSplitsLabelAndWhitespaceIsTrimmed() {
        val p = ok("otpauth://totp/Example%3A%20alice?secret=$s")
        assertEquals("Example", p.issuer)
        assertEquals("alice", p.accountName)
        val q = ok("otpauth://totp/Example:%20%20alice%20?secret=$s")
        assertEquals("alice", q.accountName)
    }

    @Test
    fun plusIsLiteralInLabelButSpaceInQueryValues() {
        assertEquals("a+b", ok("otpauth://totp/a+b?secret=$s").accountName)
        assertEquals("My Corp", ok("otpauth://totp/x?secret=$s&issuer=My+Corp").issuer)
    }

    @Test
    fun unicodeLabelsEncodedOrRaw() {
        val encoded = ok("otpauth://totp/%E3%83%86%E3%82%B9%E3%83%88:%C3%A9mile?secret=$s")
        assertEquals("\u30c6\u30b9\u30c8", encoded.issuer)
        assertEquals("\u00e9mile", encoded.accountName)
        val raw = ok("otpauth://totp/\u30c6\u30b9\u30c8:\u00e9mile?secret=$s")
        assertEquals(encoded, raw)
        val emoji = ok("otpauth://totp/%F0%9F%94%91key?secret=$s")
        assertEquals("\uD83D\uDD11key", emoji.accountName)
    }

    @Test
    fun unknownParametersFragmentsAndWhitespaceAreTolerated() {
        ok("otpauth://totp/x?secret=$s&image=https%3A%2F%2Fexample.com%2Fa.png&lock=true&foo")
        ok("otpauth://totp/x?secret=$s#fragment")
        ok("  otpauth://totp/x?secret=$s \n")
        ok("otpauth://totp/x?&&secret=$s&&")
    }

    @Test
    fun totpIgnoresCounterAndHotpIgnoresPeriod() {
        assertEquals(0L, ok("otpauth://totp/x?secret=$s&counter=abc").parameters.counter)
        assertEquals(30, ok("otpauth://hotp/x?secret=$s&counter=3&period=abc").parameters.periodSeconds)
    }

    @Test
    fun secretFormattingVariants() {
        assertEquals(GOOGLE_SECRET_HEX, ok("otpauth://totp/x?secret=jbsw%20y3dp%20ehpk%203pxp").parameters.secret.copyBytes().toHex())
        assertEquals("foob", String(ok("otpauth://totp/x?secret=MZXW6YQ%3D").parameters.secret.copyBytes()))
        assertEquals("foob", String(ok("otpauth://totp/x?secret=MZXW6YQ").parameters.secret.copyBytes()))
    }

    @Test
    fun numericBoundariesAreAccepted() {
        assertEquals(1, ok("otpauth://totp/x?secret=$s&period=1").parameters.periodSeconds)
        assertEquals(3600, ok("otpauth://totp/x?secret=$s&period=3600").parameters.periodSeconds)
        assertEquals(6, ok("otpauth://totp/x?secret=$s&digits=6").parameters.digits)
        assertEquals(8, ok("otpauth://totp/x?secret=$s&digits=8").parameters.digits)
        assertEquals(0L, ok("otpauth://hotp/x?secret=$s&counter=0").parameters.counter)
        assertEquals(Long.MAX_VALUE, ok("otpauth://hotp/x?secret=$s&counter=9223372036854775807").parameters.counter)
        assertEquals(7L, ok("otpauth://hotp/x?secret=$s&counter=007").parameters.counter)
    }

    @Test
    fun uriAtTheLengthLimitIsAccepted() {
        val base = "otpauth://totp/x?secret=$s&pad="
        ok(base + "a".repeat(OtpAuthUri.MAX_URI_LENGTH - base.length))
    }

    // ---------------------------------------------------------------- invalid URIs

    @Test
    fun rejectsWrongSchemes() {
        err("", OtpAuthError.INVALID_SCHEME)
        err("https://example.com/totp/x?secret=$s", OtpAuthError.INVALID_SCHEME)
        err("otpauth-migration://offline?data=CjEKCkhlbGxvId6tvu8SGEV4YW1wbGU6YWxpY2VAZ29vZ2xlLmNvbRoHRXhhbXBsZTAC", OtpAuthError.INVALID_SCHEME)
        err("otpauth:/totp/x?secret=$s", OtpAuthError.INVALID_SCHEME)
        err("totp/x?secret=$s", OtpAuthError.INVALID_SCHEME)
    }

    @Test
    fun rejectsUnsupportedTypes() {
        err("otpauth://steam/x?secret=$s", OtpAuthError.UNSUPPORTED_TYPE)
        err("otpauth://totpx/x?secret=$s", OtpAuthError.UNSUPPORTED_TYPE)
        err("otpauth://?secret=$s", OtpAuthError.UNSUPPORTED_TYPE)
        err("otpauth:///x?secret=$s", OtpAuthError.UNSUPPORTED_TYPE)
    }

    @Test
    fun rejectsMissingOrBlankLabel() {
        err("otpauth://totp/?secret=$s", OtpAuthError.MISSING_LABEL)
        err("otpauth://totp?secret=$s", OtpAuthError.MISSING_LABEL)
        err("otpauth://totp/Issuer:?secret=$s", OtpAuthError.MISSING_LABEL)
        err("otpauth://totp/%20%20?secret=$s", OtpAuthError.MISSING_LABEL)
    }

    @Test
    fun rejectsDisplaySpoofingCharacters() {
        err("otpauth://totp/a%0Ab?secret=$s", OtpAuthError.INVALID_LABEL)
        err("otpauth://totp/a%00b?secret=$s", OtpAuthError.INVALID_LABEL)
        err("otpauth://totp/a%E2%80%AEb?secret=$s", OtpAuthError.INVALID_LABEL) // U+202E RIGHT-TO-LEFT OVERRIDE
        err("otpauth://totp/a%E2%81%A6b?secret=$s", OtpAuthError.INVALID_LABEL) // U+2066 LEFT-TO-RIGHT ISOLATE
        err("otpauth://totp/x?secret=$s&issuer=a%0Db", OtpAuthError.INVALID_LABEL)
        err("otpauth://totp/Is%1Fsuer:x?secret=$s", OtpAuthError.INVALID_LABEL)
    }

    @Test
    fun rejectsMalformedPercentEncoding() {
        err("otpauth://totp/a%zz?secret=$s", OtpAuthError.INVALID_ENCODING)
        err("otpauth://totp/a%4?secret=$s", OtpAuthError.INVALID_ENCODING)
        err("otpauth://totp/a%?secret=$s", OtpAuthError.INVALID_ENCODING)
        err("otpauth://totp/a%C3%28?secret=$s", OtpAuthError.INVALID_ENCODING) // invalid UTF-8
        err("otpauth://totp/a%FF?secret=$s", OtpAuthError.INVALID_ENCODING)
        err("otpauth://totp/x?secret=$s&issuer=%E0%A4", OtpAuthError.INVALID_ENCODING)
    }

    @Test
    fun rejectsMissingOrInvalidSecrets() {
        err("otpauth://totp/x?issuer=a", OtpAuthError.MISSING_SECRET)
        err("otpauth://totp/x", OtpAuthError.MISSING_SECRET)
        err("otpauth://totp/x?secret=", OtpAuthError.INVALID_SECRET)
        err("otpauth://totp/x?secret=JBSWY3DP1", OtpAuthError.INVALID_SECRET)
        err("otpauth://totp/x?secret=A", OtpAuthError.INVALID_SECRET)
        err("otpauth://totp/x?secret=%zz", OtpAuthError.INVALID_SECRET)
        err("otpauth://totp/x?secret=MZXW6=Y", OtpAuthError.INVALID_SECRET)
        val tooBig = Base32.encode(ByteArray(OtpSecret.MAX_SIZE_BYTES + 1) { 1 })
        err("otpauth://totp/x?secret=$tooBig", OtpAuthError.INVALID_SECRET)
    }

    @Test
    fun rejectsUnsupportedAlgorithms() {
        for (algorithm in listOf("MD5", "SHA224", "SHA384", "SHA-256", "SHA3-256", "", "nope")) {
            err("otpauth://totp/x?secret=$s&algorithm=$algorithm", OtpAuthError.UNSUPPORTED_ALGORITHM)
        }
    }

    @Test
    fun rejectsInvalidDigits() {
        for (digits in listOf("0", "5", "9", "10", "100", "abc", "+6", "-6", "6.0", "", "%206", "6%20", "\u0666")) {
            err("otpauth://totp/x?secret=$s&digits=$digits", OtpAuthError.INVALID_DIGITS)
        }
    }

    @Test
    fun rejectsInvalidPeriods() {
        for (period in listOf("0", "-1", "3601", "99999", "1000000", "abc", "", "30s", "+30", "1e1")) {
            err("otpauth://totp/x?secret=$s&period=$period", OtpAuthError.INVALID_PERIOD)
        }
    }

    @Test
    fun rejectsMissingOrInvalidCounters() {
        err("otpauth://hotp/x?secret=$s", OtpAuthError.MISSING_COUNTER)
        for (counter in listOf("-1", "abc", "", "9223372036854775808", "99999999999999999999", "1.5", "+1", "0x10")) {
            err("otpauth://hotp/x?secret=$s&counter=$counter", OtpAuthError.INVALID_COUNTER)
        }
    }

    @Test
    fun rejectsDuplicateKnownParameters() {
        err("otpauth://totp/x?secret=$s&secret=$s", OtpAuthError.DUPLICATE_PARAMETER)
        err("otpauth://totp/x?secret=$s&Secret=MZXW6YTB", OtpAuthError.DUPLICATE_PARAMETER)
        err("otpauth://totp/x?secret=$s&digits=6&digits=8", OtpAuthError.DUPLICATE_PARAMETER)
        err("otpauth://totp/x?secret=$s&period=30&period=30", OtpAuthError.DUPLICATE_PARAMETER)
        err("otpauth://totp/x?secret=$s&algorithm=SHA1&algorithm=SHA256", OtpAuthError.DUPLICATE_PARAMETER)
        err("otpauth://totp/x?secret=$s&issuer=a&issuer=b", OtpAuthError.DUPLICATE_PARAMETER)
        err("otpauth://hotp/x?secret=$s&counter=1&counter=2", OtpAuthError.DUPLICATE_PARAMETER)
    }

    @Test
    fun rejectsOverlongUris() {
        val base = "otpauth://totp/x?secret=$s&pad="
        err(base + "a".repeat(OtpAuthUri.MAX_URI_LENGTH - base.length + 1), OtpAuthError.TOO_LONG)
        err("otpauth://totp/" + "a".repeat(100_000), OtpAuthError.TOO_LONG)
    }
}
