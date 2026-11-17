package dev.patronhubdevs.authenticator.core.vault

import dev.patronhubdevs.authenticator.core.otp.OtpAlgorithm
import dev.patronhubdevs.authenticator.core.otp.OtpType
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import kotlin.random.Random

class PayloadCodecTest {

    private fun sample() = listOf(
        entry(1),
        entry(2, issuer = null, account = "\u00e9mile@\u30c6\u30b9\u30c8.jp", favorite = true, category = "Work \uD83D\uDD11"),
        entry(3, type = OtpType.HOTP, counter = Long.MAX_VALUE - 5, algorithm = OtpAlgorithm.SHA512, digits = 8),
        entry(4, algorithm = OtpAlgorithm.SHA256, digits = 7, period = 3600),
    )

    @Test
    fun roundTripPreservesEveryField() {
        val original = sample()
        val decoded = PayloadCodec.decode(PayloadCodec.encode(original))
        assertEquals(original.size, decoded.size)
        for ((a, b) in original.zip(decoded)) {
            assertEquals(a.id, b.id); assertEquals(a.issuer, b.issuer); assertEquals(a.accountName, b.accountName)
            assertEquals(a.favorite, b.favorite); assertEquals(a.category, b.category); assertEquals(a.createdAtEpochSeconds, b.createdAtEpochSeconds)
            assertEquals(a.parameters, b.parameters)
            assertArrayEquals(a.parameters.secret.copyBytes(), b.parameters.secret.copyBytes())
        }
    }

    @Test
    fun emptyEntryList() {
        assertEquals(0, PayloadCodec.decode(PayloadCodec.encode(emptyList())).size)
    }

    @Test
    fun truncationAtEveryLengthIsRejectedWithOnlyVaultFormatException() {
        val bytes = PayloadCodec.encode(sample())
        for (length in 0 until bytes.size) {
            assertRejects(VaultFormatException::class.java, "truncated to $length") { PayloadCodec.decode(bytes.copyOf(length)) }
        }
        assertRejects(VaultFormatException::class.java, "trailing byte") { PayloadCodec.decode(bytes + byteArrayOf(0)) }
    }

    @Test
    fun hugeOrInconsistentCountsAreRejectedWithoutAllocating() {
        val bytes = PayloadCodec.encode(listOf(entry(1)))
        for (count in listOf(0xFFFFFFFFL, 100_001L, 2L, 1_000_000L)) {
            val mutated = bytes.copyOf().also { for (i in 0..3) it[6 + i] = (count shr (24 - 8 * i)).toByte() }
            assertRejects(VaultFormatException::class.java, "count $count") { PayloadCodec.decode(mutated) }
        }
    }

    @Test
    fun invalidFieldValuesAreRejected() {
        val one = PayloadCodec.encode(listOf(entry(1, issuer = null, account = "a@b")))  // v2 layout: fields before the icon key are unchanged
        // offsets: magic4 ver2 count4 | id16 | issuerFlag1 | acctLen2 acct3 | type1 algo1 digits1 period2 counter8 | secretLen2 secret20 | fav1 | catFlag1 | created8
        val typeAt = 10 + 16 + 1 + 2 + 3
        val bad = listOf(
            "type 0" to one.copyOf().also { it[typeAt] = 0 },
            "type 3" to one.copyOf().also { it[typeAt] = 3 },
            "algo 0" to one.copyOf().also { it[typeAt + 1] = 0 },
            "algo 4" to one.copyOf().also { it[typeAt + 1] = 4 },
            "digits 5" to one.copyOf().also { it[typeAt + 2] = 5 },
            "digits 9" to one.copyOf().also { it[typeAt + 2] = 9 },
            "period 0" to one.copyOf().also { it[typeAt + 3] = 0; it[typeAt + 4] = 0 },
            "negative counter" to one.copyOf().also { it[typeAt + 5] = 0x80.toByte() },
            "issuer flag 2" to one.copyOf().also { it[10 + 16] = 2 },
            "bad magic" to one.copyOf().also { it[0] = 'X'.code.toByte() },
            "bad version" to one.copyOf().also { it[5] = 9 },
            "favorite flag 2" to one.copyOf().also { it[typeAt + 3 + 2 + 8 + 2 + 20] = 2 },
            "invalid utf-8 in account" to one.copyOf().also { it[10 + 16 + 1 + 2] = 0xFF.toByte() },
            "blank account" to one.copyOf().also { it[10 + 16 + 1 + 2] = ' '.code.toByte(); it[10 + 16 + 1 + 3] = ' '.code.toByte(); it[10 + 16 + 1 + 4] = ' '.code.toByte() },
        )
        for ((name, bytes) in bad) assertRejects(VaultFormatException::class.java, name) { PayloadCodec.decode(bytes) }
    }

    @Test
    fun duplicateIdsAreRejected() {
        val id = java.util.UUID.randomUUID()
        val bytes = PayloadCodec.encode(listOf(entry(1, id = id), entry(2, id = id)))
        assertRejects(VaultFormatException::class.java, "duplicate id") { PayloadCodec.decode(bytes) }
    }

    @Test
    fun randomMutationsEitherDecodeOrFailWithOnlyVaultFormatException() {
        val random = Random(123)
        val bytes = PayloadCodec.encode(sample())
        var accepted = 0
        repeat(3000) {
            val mutated = bytes.copyOf().also { copy -> repeat(random.nextInt(1, 5)) { copy[random.nextInt(copy.size)] = random.nextInt().toByte() } }
            try {
                PayloadCodec.decode(mutated).forEach { it.parameters.secret.close() }
                accepted++
            } catch (_: VaultFormatException) { /* expected */ }
        }
        assertTrue(accepted < 3000)
    }

    @Test
    fun entryValidation() {
        assertRejects(IllegalArgumentException::class.java, "blank account") { entry(1, account = "  ") }
        assertRejects(IllegalArgumentException::class.java, "too long") { entry(1, account = "a".repeat(VaultEntry.MAX_TEXT_CHARS + 1)) }
    }
}
