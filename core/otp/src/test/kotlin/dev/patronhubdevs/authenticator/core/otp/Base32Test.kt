package dev.patronhubdevs.authenticator.core.otp

import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Test
import kotlin.random.Random

class Base32Test {

    /** RFC 4648 section 10 test vectors. */
    private val rfc4648 = listOf(
        "" to "",
        "f" to "MY======",
        "fo" to "MZXQ====",
        "foo" to "MZXW6===",
        "foob" to "MZXW6YQ=",
        "fooba" to "MZXW6YTB",
        "foobar" to "MZXW6YTBOI======",
    )

    @Test
    fun rfc4648Vectors() {
        for ((plain, encoded) in rfc4648) {
            assertEquals(encoded, Base32.encode(plain.toByteArray(), padding = true), "encode '$plain'")
            assertEquals(encoded.trimEnd('='), Base32.encode(plain.toByteArray()), "encode unpadded '$plain'")
            assertArrayEquals(plain.toByteArray(), Base32.decode(encoded), "decode '$encoded'")
            assertArrayEquals(plain.toByteArray(), Base32.decode(encoded.trimEnd('=')), "decode unpadded '$encoded'")
        }
    }

    @Test
    fun roundTripForAllLengthsUpTo130() {
        val random = Random(42)
        for (length in 0..130) {
            val data = random.nextBytes(length)
            assertArrayEquals(data, Base32.decode(Base32.encode(data)), "length $length")
            assertArrayEquals(data, Base32.decode(Base32.encode(data, padding = true)), "padded length $length")
        }
    }

    @Test
    fun toleratesHumanFormatting() {
        val expected = Base32.decode(GOOGLE_SECRET_B32)
        assertNotNull(expected)
        assertEquals(GOOGLE_SECRET_HEX, expected!!.toHex())
        assertArrayEquals(expected, Base32.decode(GOOGLE_SECRET_B32.lowercase()))
        assertArrayEquals(expected, Base32.decode("jbsw y3dp ehpk 3pxp"))
        assertArrayEquals(expected, Base32.decode("JBSW-Y3DP-EHPK-3PXP"))
        assertArrayEquals(expected, Base32.decode("  JBSWY3DP\nEHPK3PXP\r\n"))
    }

    @Test
    fun rejectsInvalidCharacters() {
        for (bad in listOf("MY1", "MY0", "MY8", "MY9", "MY!", "MY.", "MY_", "M\u00c9", "MY\u0661", "MY/", "MY+")) {
            assertNull(Base32.decode(bad), bad)
        }
    }

    @Test
    fun rejectsImpossibleLengthsAndMalformedPadding() {
        assertNull(Base32.decode("M"), "1 data char")
        assertNull(Base32.decode("MZX"), "3 data chars")
        assertNull(Base32.decode("MZXW6Y"), "6 data chars")
        assertNull(Base32.decode("MZXW6=="), "wrong pad count")
        assertNull(Base32.decode("MY======="), "too much padding")
        assertNull(Base32.decode("=MY"), "padding before data")
        assertNull(Base32.decode("MY=A"), "data after padding")
        assertNull(Base32.decode("MY==A==="), "data after padding (2)")
    }

    @Test
    fun emptyInputDecodesToEmptyArray() {
        assertEquals(0, Base32.decode("")!!.size)
        assertEquals(0, Base32.decode("  - \n")!!.size)
    }

    @Test
    fun secretFactoryRejectsEmptyAndOversized() {
        assertNull(OtpSecret.fromBase32(""))
        assertNull(OtpSecret.fromBase32("MZXW6Y"))
        assertNull(OtpSecret.fromBase32(Base32.encode(ByteArray(OtpSecret.MAX_SIZE_BYTES + 1) { 1 })))
        assertNotNull(OtpSecret.fromBase32(Base32.encode(ByteArray(OtpSecret.MAX_SIZE_BYTES) { 1 })))
    }
}
