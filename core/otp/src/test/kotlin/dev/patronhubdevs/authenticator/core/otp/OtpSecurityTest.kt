package dev.patronhubdevs.authenticator.core.otp

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

/** Secret-leakage and hygiene checks. */
class OtpSecurityTest {

    private val forbiddenInText = listOf(GOOGLE_SECRET_B32, GOOGLE_SECRET_B32.lowercase(), GOOGLE_SECRET_HEX, "Hello", "deadbeef", "DEADBEEF")

    private fun assertNoSecret(text: String, what: String) {
        for (needle in forbiddenInText) assertFalse(text.contains(needle), "$what leaks '$needle': $text")
    }

    @Test
    fun toStringNeverRevealsTheSecret() {
        val uri = "otpauth://totp/Example:alice?secret=$GOOGLE_SECRET_B32&issuer=Example"
        val parsed = (OtpAuthUri.parse(uri) as OtpAuthParseResult.Success)
        assertNoSecret(parsed.value.parameters.secret.toString(), "OtpSecret")
        assertNoSecret(parsed.value.parameters.toString(), "OtpParameters")
        assertNoSecret(parsed.value.toString(), "ParsedOtpAuth")
        assertNoSecret(parsed.toString(), "Success")
        assertNoSecret(parsed.value.parameters.withAdvancedCounterIfHotp().toString(), "advanced OtpParameters")
        assertNoSecret("${parsed.value.parameters}", "string template")
    }

    private fun OtpParameters.withAdvancedCounterIfHotp(): OtpParameters = if (type == OtpType.HOTP) withAdvancedCounter() else this

    @Test
    fun failureResultsContainOnlyAnErrorCode() {
        val badUris = listOf(
            "otpauth://totp/x?secret=$GOOGLE_SECRET_B32&digits=99",
            "otpauth://totp/x?secret=$GOOGLE_SECRET_B32&algorithm=MD5",
            "otpauth://hotp/x?secret=$GOOGLE_SECRET_B32",
            "otpauth://totp/x?secret=$GOOGLE_SECRET_B32&secret=$GOOGLE_SECRET_B32",
            "otpauth://totp/a%zz?secret=$GOOGLE_SECRET_B32",
            "otpauth://steam/x?secret=$GOOGLE_SECRET_B32",
            "otpauth://totp/x?secret=${GOOGLE_SECRET_B32}1",
        )
        for (uri in badUris) {
            val result = OtpAuthUri.parse(uri)
            assertTrue(result is OtpAuthParseResult.Failure, uri)
            assertNoSecret(result.toString(), "failure result")
            assertTrue(Regex("Failure\\(error=[A-Z_]+\\)").matches(result.toString()), result.toString())
        }
    }

    @Test
    fun exceptionMessagesNeverContainSecretMaterial() {
        val oversized = ByteArray(OtpSecret.MAX_SIZE_BYTES + 1) { 0x41 }
        val ex = assertThrows(IllegalArgumentException::class.java) { OtpSecret.fromBytes(oversized) }
        assertFalse(ex.message.orEmpty().contains("AAAA"))
        val closed = OtpSecret.fromBytes(GOOGLE_SECRET_HEX.chunked(2).map { it.toInt(16).toByte() }.toByteArray())
        closed.close()
        val state = assertThrows(IllegalStateException::class.java) { closed.copyBytes() }
        assertNoSecret(state.message.orEmpty(), "closed-secret exception")
    }

    @Test
    fun closeZeroesTheBackingArrayAndBlocksFurtherUse() {
        val secret = OtpSecret.fromBytes(ByteArray(20) { (it + 1).toByte() })
        val backing = secret.useBytes { it } // leak the reference on purpose to observe wiping (test-only, internal API)
        assertTrue(backing.any { it != 0.toByte() })
        secret.close()
        assertTrue(secret.isClosed)
        assertTrue(backing.all { it == 0.toByte() }, "backing array must be zeroed after close()")
        assertThrows(IllegalStateException::class.java) { secret.copyBytes() }
        assertThrows(IllegalStateException::class.java) { secret.useBytes { } }
    }

    @Test
    fun secretsAreCopiedOnWayInAndOut() {
        val source = ByteArray(20) { 7 }
        val secret = OtpSecret.fromBytes(source)
        source.fill(0)
        assertEquals(20, secret.copyBytes().count { it == 7.toByte() }, "mutating the source must not affect the secret")
        val copy = secret.copyBytes()
        copy.fill(0)
        assertEquals(20, secret.copyBytes().count { it == 7.toByte() }, "mutating a returned copy must not affect the secret")
    }

    @Test
    fun equalityIsContentBasedAndFalseForClosedSecrets() {
        val a = OtpSecret.fromBytes(ByteArray(10) { 1 })
        val b = OtpSecret.fromBytes(ByteArray(10) { 1 })
        val c = OtpSecret.fromBytes(ByteArray(10) { 2 })
        assertEquals(a, b)
        assertEquals(a.hashCode(), b.hashCode())
        assertNotEquals(a, c)
        b.close()
        assertNotEquals(a, b)
    }

    @Test
    fun mainSourcesNeverLogOrPersistAnything() {
        val forbidden = listOf(
            "println(", "print(", "printStackTrace", "System.out", "System.err", "java.util.logging", "android.util.Log",
            "FileOutputStream", "FileWriter", "Files.write", "createTempFile", "java.io.File", "SharedPreferences",
        )
        for (file in mainSources()) {
            val text = file.readText()
            for (token in forbidden) assertFalse(text.contains(token), "${file.name} contains forbidden token '$token'")
        }
    }
}
