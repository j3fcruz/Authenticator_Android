package dev.patronhubdevs.authenticator.core.vault

import dev.patronhubdevs.authenticator.core.otp.OtpAlgorithm
import dev.patronhubdevs.authenticator.core.otp.OtpParameters
import dev.patronhubdevs.authenticator.core.otp.OtpSecret
import dev.patronhubdevs.authenticator.core.otp.OtpType

/**
 * Plaintext serialisation of the entry list — only ever used as the *input to encryption* (vault file payload and backup payload).
 *
 * Layout: "PHDE" | u16 version(2; 1 is still accepted) | u32 count | entries...
 * entry:  uuid(16) | optStr issuer | str account | u8 type(1=TOTP,2=HOTP) | u8 algo(1=SHA1,2=SHA256,3=SHA512) | u8 digits |
 *         u16 period | i64 counter | lp16 secret | u8 favorite | optStr category | i64 createdAt | [v2: optStr iconKey]
 */
internal object PayloadCodec {
    private val MAGIC = "PHDE".toByteArray(Charsets.US_ASCII)
    /** Version written. Version 1 (no icon key) is still read, so Phase 2 vaults and backups keep working. */
    private const val VERSION = 2
    const val MAX_ENTRIES = 100_000
    private const val MIN_ENTRY_BYTES = 16 + 1 + 2 + 1 + 1 + 1 + 2 + 8 + 2 + 1 + 1 + 8

    fun encode(entries: List<VaultEntry>): ByteArray {
        require(entries.size <= MAX_ENTRIES) { "too many entries" }
        val w = BinWriter()
        w.bytes(MAGIC)
        w.u16(VERSION)
        w.u32(entries.size.toLong())
        for (e in entries) {
            w.bytes(e.id.toBytes())
            w.optStr(e.issuer)
            w.str(e.accountName)
            w.u8(if (e.parameters.type == OtpType.TOTP) 1 else 2)
            w.u8(e.parameters.algorithm.ordinal + 1)
            w.u8(e.parameters.digits)
            w.u16(e.parameters.periodSeconds)
            w.i64(e.parameters.counter)
            val secret = e.parameters.secret.copyBytes()
            try { w.lp16(secret) } finally { secret.fill(0) }
            w.u8(if (e.favorite) 1 else 0)
            w.optStr(e.category)
            w.i64(e.createdAtEpochSeconds)
            w.optStr(e.iconKey)
        }
        return w.toByteArray()
    }

    /** Throws [VaultFormatException] for anything malformed; secrets already built are wiped first. */
    fun decode(bytes: ByteArray): List<VaultEntry> {
        val built = ArrayList<VaultEntry>()
        try {
            val r = BinReader(bytes)
            if (!r.bytes(MAGIC.size).contentEquals(MAGIC)) throw VaultFormatException()
            val version = r.u16()
            if (version != 1 && version != VERSION) throw VaultFormatException()
            val count = r.u32()
            if (count > MAX_ENTRIES || count * MIN_ENTRY_BYTES > r.remaining) throw VaultFormatException()
            val ids = HashSet<java.util.UUID>()
            repeat(count.toInt()) {
                val id = uuidFromBytes(r.bytes(16))
                val issuer = r.optStr(VaultEntry.MAX_TEXT_CHARS)
                val account = r.str(VaultEntry.MAX_TEXT_CHARS)
                val type = when (r.u8()) { 1 -> OtpType.TOTP; 2 -> OtpType.HOTP; else -> throw VaultFormatException() }
                val algorithm = OtpAlgorithm.entries.getOrNull(r.u8() - 1) ?: throw VaultFormatException()
                val digits = r.u8()
                val period = r.u16()
                val counter = r.i64()
                val secretBytes = r.lp16()
                val favorite = r.bool()
                val category = r.optStr(VaultEntry.MAX_TEXT_CHARS)
                val createdAt = r.i64()
                val iconKey = if (version >= 2) r.optStr(32) else null
                try {
                    if (!ids.add(id)) throw VaultFormatException()
                    val secret = OtpSecret.fromBytes(secretBytes)
                    try {
                        built += VaultEntry(id, issuer, account, OtpParameters(type, secret, algorithm, digits, period, counter), favorite, category, createdAt, iconKey)
                    } catch (e: IllegalArgumentException) {
                        secret.close()
                        throw VaultFormatException()
                    }
                } catch (e: IllegalArgumentException) {
                    throw VaultFormatException()
                } finally {
                    secretBytes.fill(0)
                }
            }
            r.requireEnd()
            return built
        } catch (e: VaultFormatException) {
            built.forEach { it.parameters.secret.close() }
            throw e
        }
    }
}
