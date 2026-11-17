package dev.patronhubdevs.authenticator.core.vault

import dev.patronhubdevs.authenticator.core.backup.BackupCodec
import dev.patronhubdevs.authenticator.core.crypto.Argon2idLimits
import dev.patronhubdevs.authenticator.core.crypto.Argon2idParams
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class PayloadV2Test {
    /** The exact Phase 2 (version 1) encoder, kept here to prove old vaults and backups remain readable. */
    private fun encodeV1(entries: List<VaultEntry>): ByteArray {
        val w = BinWriter()
        w.bytes("PHDE".toByteArray(Charsets.US_ASCII)); w.u16(1); w.u32(entries.size.toLong())
        for (e in entries) {
            w.bytes(e.id.toBytes()); w.optStr(e.issuer); w.str(e.accountName)
            w.u8(if (e.parameters.type == dev.patronhubdevs.authenticator.core.otp.OtpType.TOTP) 1 else 2)
            w.u8(e.parameters.algorithm.ordinal + 1); w.u8(e.parameters.digits); w.u16(e.parameters.periodSeconds); w.i64(e.parameters.counter)
            val s = e.parameters.secret.copyBytes(); try { w.lp16(s) } finally { s.fill(0) }
            w.u8(if (e.favorite) 1 else 0); w.optStr(e.category); w.i64(e.createdAtEpochSeconds)
        }
        return w.toByteArray()
    }

    @Test
    fun iconKeyRoundTripsInV2() {
        val e = entry(1, issuer = "GitHub").copy(iconKey = "code")
        val decoded = PayloadCodec.decode(PayloadCodec.encode(listOf(e, entry(2)))).associateBy { it.accountName }
        assertEquals("code", decoded.getValue("user1@example.com").iconKey)
        assertNull(decoded.getValue("user2@example.com").iconKey)
    }

    @Test
    fun version1PayloadsFromPhase2StillDecodeWithoutAnIcon() {
        val original = listOf(entry(1, favorite = true, category = "Work"), entry(2))
        val decoded = PayloadCodec.decode(encodeV1(original))
        assertEquals(2, decoded.size)
        assertTrue(decoded.all { it.iconKey == null })
        assertArrayEquals(secretBytes(1), decoded[0].parameters.secret.copyBytes())
        assertEquals("Work", decoded[0].category)
    }

    @Test
    fun newPayloadsAreVersion2AndOldReadersWouldRefuseThem() {
        val bytes = PayloadCodec.encode(listOf(entry(1)))
        assertEquals(2, ((bytes[4].toInt() and 0xFF) shl 8) or (bytes[5].toInt() and 0xFF))
    }

    @Test
    fun aPhase2BackupStillRestoresIntoAPhase4Vault() {
        val params = Argon2idParams(64, 1, 1); val limits = Argon2idLimits(8, 4096, 1, 10, 1, 8)
        val backup = BackupCodec.encrypt(encodeV1(listOf(entry(5), entry(6))), "backup-passphrase-1".toCharArray(), params, limits)
        val m = manager(); val s = m.create(PIN.toCharArray())
        val r = m.restore(s, backup, "backup-passphrase-1".toCharArray(), RestoreMode.MERGE)
        assertTrue(r is RestoreResult.Restored && r.added == 2, "$r")
    }

    @Test
    fun invalidIconKeysAreRejectedEverywhere() {
        for (bad in listOf("", "UPPER", "has space", "x".repeat(33), "ünï", "../x", "a.b")) {
            assertRejects(IllegalArgumentException::class.java, "key '$bad'") { entry(1).copy(iconKey = bad) }
        }
        val good = PayloadCodec.encode(listOf(entry(1).copy(iconKey = "shield")))
        val idx = good.indexOfSubArray("shield".toByteArray())
        assertTrue(idx > 0)
        val bad = good.copyOf().also { it[idx] = 'S'.code.toByte() } // 'Shield' violates the key pattern
        assertRejects(VaultFormatException::class.java, "decode rejects invalid icon key") { PayloadCodec.decode(bad) }
    }

    @Test
    fun truncationOfV2PayloadsIsStillRejectedAtEveryLength() {
        val bytes = PayloadCodec.encode(listOf(entry(1).copy(iconKey = "mail"), entry(2)))
        for (len in 0 until bytes.size) assertRejects(VaultFormatException::class.java, "len $len") { PayloadCodec.decode(bytes.copyOf(len)) }
    }
}
