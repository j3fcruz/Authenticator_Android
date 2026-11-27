package dev.patronhubdevs.authenticator.core.vault

import dev.patronhubdevs.authenticator.core.crypto.AesGcm
import dev.patronhubdevs.authenticator.core.crypto.AuthenticationFailedException
import dev.patronhubdevs.authenticator.core.crypto.RandomSource
import java.security.MessageDigest

/**
 * Backup (recovery) codes: ten single-use codes created when the vault is set up, each able to get the owner back in after a forgotten PIN.
 *
 * Design (one [VaultFile.SLOT_RECOVERY] slot, nothing about any code is stored):
 *  * Every code is 20 random symbols (100 bits). Its key is `SHA-256(domain | slotId | index | code)`; a slow KDF is unnecessary for 100 random bits.
 *  * A random recovery key RK is wrapped once PER CODE (`rkByCode[i]`), the vault key DEK is wrapped by RK (`dekByRk`), and RK is also wrapped by
 *    the DEK (`rkByDek`). Any one code opens RK, and RK opens the DEK.
 *  * `rkByDek` lets [VaultManager.rotateCredentials] re-wrap the slot for a fresh DEK WITHOUT knowing any code, so a PIN change never invalidates the
 *    codes the user wrote down. Using a code deletes only its own `rkByCode` entry (single use); the others stay valid.
 *  * Every wrapped item is bound to the vault and slot (AAD) and to its role/index, and the whole blob is covered by the vault file's AAD.
 *
 * Blob layout (big-endian): `u8 n(1..10) | n x { u8 index(0..9) | wrapped(60) } | dekByRk(60) | rkByDek(60)`, where wrapped = nonce(12) + key(32) + tag(16).
 */
internal object RecoveryCodes {
    const val COUNT = 10
    const val CODE_SYMBOLS = 20
    /** Upper bound the file parser accepts for this slot's blob (the real maximum is 731 bytes). */
    const val MAX_BLOB_BYTES = 1024

    /** Crockford base32: no I, L, O or U, so a code written down by hand is hard to misread. */
    private const val ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
    private const val WRAPPED = AesGcm.NONCE_SIZE_BYTES + AesGcm.KEY_SIZE_BYTES + AesGcm.TAG_SIZE_BYTES
    private val DOMAIN = "PHDVRCOV".toByteArray(Charsets.US_ASCII)
    private const val TAG_CODE: Byte = 1
    private const val TAG_DEK: Byte = 2
    private const val TAG_RK: Byte = 3

    class Generated(val slot: SlotData, val codes: List<String>)

    /** An opened slot. [rk] and [dek] belong to the caller, who must [wipe] them. */
    class Opened(val index: Int, val rk: ByteArray, val dek: ByteArray) {
        fun wipe() { rk.fill(0); dek.fill(0) }
    }

    private class Blob(val entries: List<Pair<Int, ByteArray>>, val dekByRk: ByteArray, val rkByDek: ByteArray) {
        fun encode(): ByteArray {
            val w = BinWriter()
            w.u8(entries.size)
            for ((index, wrapped) in entries) { w.u8(index); w.bytes(wrapped) }
            w.bytes(dekByRk); w.bytes(rkByDek)
            return w.toByteArray()
        }

        companion object {
            fun parse(bytes: ByteArray): Blob? {
                try {
                    val r = BinReader(bytes)
                    val n = r.u8()
                    if (n !in 1..COUNT) return null
                    val entries = ArrayList<Pair<Int, ByteArray>>()
                    repeat(n) {
                        val index = r.u8()
                        if (index >= COUNT || entries.any { it.first == index }) throw VaultFormatException()
                        entries += index to r.bytes(WRAPPED)
                    }
                    val dekByRk = r.bytes(WRAPPED)
                    val rkByDek = r.bytes(WRAPPED)
                    r.requireEnd()
                    return Blob(entries, dekByRk, rkByDek)
                } catch (_: VaultFormatException) {
                    return null
                }
            }
        }
    }

    /** Creates a recovery slot for [dek] and the ten codes (shown to the user once, formatted `XXXXX-XXXXX-XXXXX-XXXXX`). */
    fun generate(dek: ByteArray, vaultId: ByteArray, random: RandomSource): Generated {
        val slotId = random.nextBytes(16)
        val rk = AesGcm.generateKey(random)
        try {
            val entries = ArrayList<Pair<Int, ByteArray>>()
            val codes = ArrayList<String>()
            for (index in 0 until COUNT) {
                val code = newCode(random)
                val key = codeKey(code, slotId, index)
                try {
                    entries += index to gcmWrap(key, rk, aad(vaultId, slotId, TAG_CODE, index), random)
                } finally { key.fill(0) }
                codes += format(code)
                code.fill('\u0000')
            }
            val blob = Blob(entries, gcmWrap(rk, dek, aad(vaultId, slotId, TAG_DEK, 0), random), gcmWrap(dek, rk, aad(vaultId, slotId, TAG_RK, 0), random))
            return Generated(SlotData(VaultFile.SLOT_RECOVERY, slotId, null, null, blob.encode()), codes)
        } finally { rk.fill(0) }
    }

    /** Number of codes that can still be used. */
    fun remaining(slot: SlotData): Int = Blob.parse(slot.wrapped)?.entries?.size ?: 0

    /**
     * Opens the slot with a user-typed [code] (dashes, spaces and case are ignored).
     * @throws AuthenticationFailedException wrong, already used or malformed code.
     * @throws VaultFormatException the slot itself is damaged.
     */
    fun open(slot: SlotData, code: CharArray, vaultId: ByteArray): Opened {
        val blob = Blob.parse(slot.wrapped) ?: throw VaultFormatException()
        val normalized = normalize(code) ?: throw AuthenticationFailedException()
        try {
            for ((index, wrapped) in blob.entries) {
                val key = codeKey(normalized, slot.slotId, index)
                val rk = try {
                    gcmUnwrap(key, wrapped, aad(vaultId, slot.slotId, TAG_CODE, index))
                } catch (_: AuthenticationFailedException) {
                    null
                } finally { key.fill(0) }
                if (rk != null) {
                    val dek = try {
                        gcmUnwrap(rk, blob.dekByRk, aad(vaultId, slot.slotId, TAG_DEK, 0))
                    } catch (e: AuthenticationFailedException) {
                        rk.fill(0)
                        throw e
                    }
                    return Opened(index, rk, dek)
                }
            }
            throw AuthenticationFailedException()
        } finally { normalized.fill('\u0000') }
    }

    /** The recovery key, unwrapped with the vault key of an unlocked session (used when credentials are rotated). Caller wipes the result. */
    fun recoveryKey(slot: SlotData, dek: ByteArray, vaultId: ByteArray): ByteArray {
        val blob = Blob.parse(slot.wrapped) ?: throw VaultFormatException()
        return gcmUnwrap(dek, blob.rkByDek, aad(vaultId, slot.slotId, TAG_RK, 0))
    }

    /**
     * Re-wraps the slot for [newDek]. The per-code entries are untouched (they wrap RK, not the DEK), except [drop], the index of a code that was
     * just used. Returns null if no code is left, in which case the slot should be removed.
     */
    fun rewrap(slot: SlotData, rk: ByteArray, newDek: ByteArray, vaultId: ByteArray, drop: Int?, random: RandomSource): SlotData? {
        val blob = Blob.parse(slot.wrapped) ?: throw VaultFormatException()
        val remaining = blob.entries.filter { it.first != drop }
        if (remaining.isEmpty()) return null
        val next = Blob(remaining, gcmWrap(rk, newDek, aad(vaultId, slot.slotId, TAG_DEK, 0), random), gcmWrap(newDek, rk, aad(vaultId, slot.slotId, TAG_RK, 0), random))
        return SlotData(VaultFile.SLOT_RECOVERY, slot.slotId, null, null, next.encode())
    }

    /** Upper-cases, drops dashes and spaces, reads O as 0 and I/L as 1. Null unless exactly [CODE_SYMBOLS] valid symbols remain. */
    fun normalize(input: CharArray): CharArray? {
        val out = CharArray(CODE_SYMBOLS)
        var n = 0
        for (raw in input) {
            if (raw == '-' || raw == ' ') continue
            val c = when (val u = raw.uppercaseChar()) { 'O' -> '0'; 'I', 'L' -> '1'; else -> u }
            if (ALPHABET.indexOf(c) < 0 || n == CODE_SYMBOLS) { out.fill('\u0000'); return null }
            out[n++] = c
        }
        if (n != CODE_SYMBOLS) { out.fill('\u0000'); return null }
        return out
    }

    fun format(code: CharArray): String = String(code).chunked(5).joinToString("-")

    private fun newCode(random: RandomSource): CharArray {
        val raw = random.nextBytes(CODE_SYMBOLS * 5 / 8 + 1)
        val out = CharArray(CODE_SYMBOLS)
        var acc = 0
        var bits = 0
        var pos = 0
        for (b in raw) {
            acc = (acc shl 8) or (b.toInt() and 0xFF)
            bits += 8
            while (bits >= 5 && pos < CODE_SYMBOLS) { bits -= 5; out[pos++] = ALPHABET[(acc shr bits) and 31] }
            if (pos == CODE_SYMBOLS) break
            acc = acc and ((1 shl bits) - 1)
        }
        raw.fill(0)
        check(pos == CODE_SYMBOLS) { "not enough random bytes for a recovery code" }
        return out
    }

    private fun codeKey(code: CharArray, slotId: ByteArray, index: Int): ByteArray {
        val digest = MessageDigest.getInstance("SHA-256")
        digest.update(DOMAIN)
        digest.update(slotId)
        digest.update(index.toByte())
        val ascii = ByteArray(code.size) { code[it].code.toByte() }
        digest.update(ascii)
        ascii.fill(0)
        return digest.digest()
    }

    private fun aad(vaultId: ByteArray, slotId: ByteArray, tag: Byte, index: Int): ByteArray {
        val header = SlotData(VaultFile.SLOT_RECOVERY, slotId, null, null, ByteArray(0)).headerBytes()
        return VaultFile.slotAad(vaultId, header) + byteArrayOf(tag, index.toByte())
    }
}
