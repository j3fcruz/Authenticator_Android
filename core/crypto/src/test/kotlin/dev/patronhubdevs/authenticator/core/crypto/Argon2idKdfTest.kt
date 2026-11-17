package dev.patronhubdevs.authenticator.core.crypto

import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class Argon2idKdfTest {

    private fun bytes(from: Int, count: Int) = ByteArray(count) { (from + it).toByte() }

    // Expected keys come from libargon2 (the Argon2 reference implementation) via argon2-cffi:
    //   python3 tools/gen_argon2_oracle.py    (password handling mirrored: NFKC then UTF-8)

    @Test
    fun matchesReferenceImplementation_asciiPassword() {
        val key = Argon2idKdf.deriveKey("correct horse battery staple".toCharArray(), bytes(0, 16), Argon2idParams(64, 2, 1), TEST_LIMITS)
        assertEquals("2df47ede6358ed17a9976d4fcedb897a10036d432a4acef17d263bfc98bd20ac", key.toHex())
    }

    @Test
    fun matchesReferenceImplementation_nfkcNormalisedPassword() {
        // U+FB01 (fi ligature) and "a" + U+0308 / "o" + U+0308 (decomposed) must normalise to "final-Pässwörd-1".
        val key = Argon2idKdf.deriveKey("\uFB01nal-Pa\u0308sswo\u0308rd-1".toCharArray(), bytes(16, 16), Argon2idParams(64, 2, 1), TEST_LIMITS)
        assertEquals("86b953fd3b260b99e780ca1ac99016eee6a89a3c3463acf9f20366ddd5a19da4", key.toHex())
    }

    @Test
    fun matchesReferenceImplementation_multipleLanesAndLongSalt() {
        val key = Argon2idKdf.deriveKey("pa55w0rd-test".toCharArray(), bytes(0, 32), Argon2idParams(1024, 3, 4), TEST_LIMITS)
        assertEquals("0eb7fe910232e8e13a180166901db471d93d8e897a80c131f868b9cb9a03a26a", key.toHex())
    }

    @Test
    fun matchesReferenceImplementation_defaultProductionParameters() {
        val key = Argon2idKdf.deriveKey("production-params-check".toCharArray(), bytes(32, 16), Argon2idParams.DEFAULT, Argon2idLimits.PRODUCTION)
        assertEquals("bd59fa4820d9923ab7e3afd8aeb95d996d31554b2d028166b71a20c956324f21", key.toHex())
    }

    @Test
    fun canonicallyEquivalentPasswordsGiveTheSameKey() {
        val salt = bytes(0, 16)
        val p = Argon2idParams(64, 1, 1)
        val composed = Argon2idKdf.deriveKey("p\u00e4ssw\u00f6rd!".toCharArray(), salt, p, TEST_LIMITS)
        val decomposed = Argon2idKdf.deriveKey("pa\u0308sswo\u0308rd!".toCharArray(), salt, p, TEST_LIMITS)
        assertArrayEquals(composed, decomposed)
    }

    @Test
    fun deterministicAndSensitiveToEveryInput() {
        val salt = bytes(0, 16)
        val p = Argon2idParams(64, 1, 1)
        val base = Argon2idKdf.deriveKey("password-one".toCharArray(), salt, p, TEST_LIMITS)
        assertArrayEquals(base, Argon2idKdf.deriveKey("password-one".toCharArray(), salt, p, TEST_LIMITS))
        val variants = listOf(
            Argon2idKdf.deriveKey("password-two".toCharArray(), salt, p, TEST_LIMITS),
            Argon2idKdf.deriveKey("Password-one".toCharArray(), salt, p, TEST_LIMITS),
            Argon2idKdf.deriveKey("password-one".toCharArray(), bytes(1, 16), p, TEST_LIMITS),
            Argon2idKdf.deriveKey("password-one".toCharArray(), salt, Argon2idParams(128, 1, 1), TEST_LIMITS),
            Argon2idKdf.deriveKey("password-one".toCharArray(), salt, Argon2idParams(64, 2, 1), TEST_LIMITS),
            Argon2idKdf.deriveKey("password-one".toCharArray(), salt, Argon2idParams(64, 1, 2), TEST_LIMITS),
        )
        for ((i, v) in variants.withIndex()) {
            assertEquals(32, v.size)
            assertNotEquals(base.toHex(), v.toHex(), "variant $i must differ")
        }
        assertEquals(variants.size, variants.map { it.toHex() }.toSet().size, "all variants distinct")
    }

    @Test
    fun doesNotModifyTheCallersPasswordArray() {
        val password = "do-not-touch-me".toCharArray()
        val copy = password.copyOf()
        Argon2idKdf.deriveKey(password, bytes(0, 16), Argon2idParams(64, 1, 1), TEST_LIMITS)
        assertArrayEquals(copy, password)
    }

    @Test
    fun rejectsInvalidPasswords() {
        val salt = bytes(0, 16)
        val p = Argon2idParams(64, 1, 1)
        assertRejects(IllegalArgumentException::class.java, "empty") { Argon2idKdf.deriveKey(CharArray(0), salt, p, TEST_LIMITS) }
        assertRejects(IllegalArgumentException::class.java, "too long") {
            Argon2idKdf.deriveKey(CharArray(Argon2idKdf.MAX_PASSWORD_CHARS + 1) { 'a' }, salt, p, TEST_LIMITS)
        }
        assertRejects(IllegalArgumentException::class.java, "lone high surrogate") { Argon2idKdf.deriveKey(charArrayOf('a', '\uD800', 'b'), salt, p, TEST_LIMITS) }
        assertRejects(IllegalArgumentException::class.java, "lone low surrogate") { Argon2idKdf.deriveKey(charArrayOf('a', '\uDC00', 'b'), salt, p, TEST_LIMITS) }
        // a valid surrogate pair (emoji) is fine
        assertEquals(32, Argon2idKdf.deriveKey("pw\uD83D\uDD11".toCharArray(), salt, p, TEST_LIMITS).size)
        assertEquals(32, Argon2idKdf.deriveKey("a".repeat(Argon2idKdf.MAX_PASSWORD_CHARS).toCharArray(), salt, p, TEST_LIMITS).size)
    }

    @Test
    fun rejectsInvalidSaltSizes() {
        for (size in listOf(0, 1, 8, 15, 65, 128)) {
            assertRejects(IllegalArgumentException::class.java, "salt $size") {
                Argon2idKdf.deriveKey("password".toCharArray(), ByteArray(size), Argon2idParams(64, 1, 1), TEST_LIMITS)
            }
        }
        for (size in listOf(16, 17, 32, 64)) Argon2idKdf.deriveKey("password".toCharArray(), ByteArray(size), Argon2idParams(64, 1, 1), TEST_LIMITS)
    }

    @Test
    fun limitsAreEnforcedBeforeAnyWorkIsDone() {
        val salt = bytes(0, 16)
        val pw = "password".toCharArray()
        val prod = Argon2idLimits.PRODUCTION
        val bad = listOf(
            "too little memory" to Argon2idParams(1024, 3, 1),
            "just below memory floor" to Argon2idParams(19 * 1024 - 1, 3, 1),
            "too much memory (would exhaust the heap)" to Argon2idParams(128 * 1024 + 1, 3, 1),
            "absurd memory" to Argon2idParams(Int.MAX_VALUE, 3, 1),
            "too few iterations" to Argon2idParams(65536, 1, 1),
            "too many iterations" to Argon2idParams(65536, 11, 1),
            "zero parallelism" to Argon2idParams(65536, 3, 0),
            "too many lanes" to Argon2idParams(65536, 3, 9),
            "negative values" to Argon2idParams(-1, -1, -1),
        )
        for ((name, params) in bad) {
            assertFalse(prod.allows(params), name)
            assertRejects(IllegalArgumentException::class.java, name) { Argon2idKdf.deriveKey(pw, salt, params, prod) }
        }
        assertTrue(prod.allows(Argon2idParams.DEFAULT))
        assertTrue(prod.allows(Argon2idParams(19 * 1024, 2, 1)))
        assertTrue(prod.allows(Argon2idParams(128 * 1024, 10, 8)))
        // Argon2 itself requires m >= 8p
        assertFalse(TEST_LIMITS.allows(Argon2idParams(8, 1, 2)))
        assertTrue(TEST_LIMITS.allows(Argon2idParams(16, 1, 2)))
    }

    @Test
    fun generatedSaltsAreUniqueAndCorrectlySized() {
        val salts = HashSet<String>()
        repeat(10_000) {
            val salt = Argon2idKdf.generateSalt()
            assertEquals(Argon2idKdf.DEFAULT_SALT_BYTES, salt.size)
            assertTrue(salts.add(salt.toHex()), "duplicate salt")
        }
    }
}
