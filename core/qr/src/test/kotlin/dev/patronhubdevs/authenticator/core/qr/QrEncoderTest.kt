package dev.patronhubdevs.authenticator.core.qr

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Test

class QrEncoderTest {
    private fun render(m: QrMatrix, scale: Int = 4): Triple<IntArray, Int, Int> {
        val q = QrMatrix.QUIET_ZONE; val size = (m.size + 2 * q) * scale
        val px = IntArray(size * size) { 0xFFFFFFFF.toInt() }
        for (y in 0 until m.size) for (x in 0 until m.size) if (m[x, y]) for (dy in 0 until scale) for (dx in 0 until scale) px[((y + q) * scale + dy) * size + (x + q) * scale + dx] = 0xFF000000.toInt()
        return Triple(px, size, size)
    }

    @Test
    fun encodedCodesDecodeBackToTheSameTextWithTheRealDecoder() {
        val texts = listOf(
            "otpauth://totp/Example:alice%40google.com?secret=JBSWY3DPEHPK3PXP&issuer=Example&algorithm=SHA1&digits=6&period=30",
            "otpauth://hotp/B%C3%A1nk:x?secret=" + "A".repeat(103) + "&issuer=B%C3%A1nk&algorithm=SHA512&digits=8&counter=123456789",
            "otpauth://totp/" + "L".repeat(1900) + "?secret=JBSWY3DP",
        )
        for (t in texts) {
            val m = QrEncoder.encode(t)
            val (px, w, h) = render(m)
            assertEquals(t, QrFrameDecoder.decodeArgb(px, w, h), "length ${t.length}")
        }
    }

    @Test
    fun wipeClearsTheModulesAndToStringNeverShowsContent() {
        val m = QrEncoder.encode("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP")
        assertFalse(m.toString().contains("JBSWY"))
        m.wipe()
        assertFalse((0 until m.size).any { y -> (0 until m.size).any { x -> m[x, y] } })
    }

    @Test
    fun boundsAreEnforced() {
        assertThrows(IllegalArgumentException::class.java) { QrEncoder.encode("") }
        assertThrows(IllegalArgumentException::class.java) { QrEncoder.encode("x".repeat(QrEncoder.MAX_TEXT + 1)) }
    }
}
