package dev.patronhubdevs.authenticator.core.vault

import dev.patronhubdevs.authenticator.core.crypto.AesGcm
import dev.patronhubdevs.authenticator.core.crypto.Argon2idKdf
import dev.patronhubdevs.authenticator.core.crypto.Argon2idLimits
import dev.patronhubdevs.authenticator.core.crypto.Argon2idParams
import dev.patronhubdevs.authenticator.core.crypto.AuthenticationFailedException
import dev.patronhubdevs.authenticator.core.crypto.RandomSource

/**
 * A key slot: the DEK wrapped by one KEK. PASSWORD slots derive the KEK from a PIN/passphrase with Argon2id;
 * EXTERNAL slots are wrapped by a [KeyWrapper] (Android Keystore in Phase 3); RECOVERY slots hold the backup-code material of [RecoveryCodes].
 */
internal class SlotData(
    val type: Int,
    val slotId: ByteArray,
    val kdf: Argon2idParams?,
    val salt: ByteArray?,
    val wrapped: ByteArray,
) {
    /** Everything except the wrapped key; part of the slot's AAD. */
    fun headerBytes(): ByteArray {
        val w = BinWriter()
        w.u8(type)
        w.bytes(slotId)
        if (type == VaultFile.SLOT_PASSWORD) {
            w.u32(kdf!!.memoryKiB.toLong()); w.u32(kdf.iterations.toLong()); w.u32(kdf.parallelism.toLong())
            w.u8(salt!!.size); w.bytes(salt)
        }
        return w.toByteArray()
    }
}

internal class ParsedVault(
    val vaultId: ByteArray,
    val revision: Long,
    val slots: List<SlotData>,
    /** Header bytes authenticated as AAD of the payload (includes slots, wrapped keys and revision). */
    val aad: ByteArray,
    val nonce: ByteArray,
    val ciphertextAndTag: ByteArray,
) {
    fun slot(type: Int): SlotData? = slots.firstOrNull { it.type == type }
}

/**
 * Sealed vault file, version 1 (big-endian):
 *   "PHDVAULT" | u16 version | vaultId(16) | u64 revision | u8 slotCount(1..4) |
 *   slots: { u8 type (1 password, 2 external, 3 recovery) | slotId(16) | [type 1: u32 m, u32 t, u32 p, u8 saltLen, salt] | u16 wrappedLen | wrapped } |
 *   nonce(12) | u32 ciphertextLen | AES-256-GCM(DEK, payload, AAD = all bytes before the nonce)
 * Each slot's wrapped DEK uses AAD = "PHDVSLOT" | version | vaultId | slot header, so slots cannot be moved between vaults.
 */
internal object VaultFile {
    private val MAGIC = "PHDVAULT".toByteArray(Charsets.US_ASCII)
    private val SLOT_MAGIC = "PHDVSLOT".toByteArray(Charsets.US_ASCII)
    const val VERSION = 1
    const val SLOT_PASSWORD = 1
    const val SLOT_EXTERNAL = 2
    /** Ten single-use backup codes that can get the owner in after a forgotten PIN; see [RecoveryCodes]. */
    const val SLOT_RECOVERY = 3
    const val MAX_PAYLOAD_BYTES = 16 * 1024 * 1024

    fun slotAad(vaultId: ByteArray, slotHeader: ByteArray): ByteArray {
        val w = BinWriter()
        w.bytes(SLOT_MAGIC); w.u16(VERSION); w.bytes(vaultId); w.bytes(slotHeader)
        return w.toByteArray()
    }

    fun newPasswordSlot(dek: ByteArray, password: CharArray, vaultId: ByteArray, params: Argon2idParams, limits: Argon2idLimits, random: RandomSource): SlotData {
        val slotId = random.nextBytes(16)
        val salt = Argon2idKdf.generateSalt(random)
        val unwrapped = SlotData(SLOT_PASSWORD, slotId, params, salt, ByteArray(0))
        val kek = Argon2idKdf.deriveKey(password, salt, params, limits)
        try {
            return SlotData(SLOT_PASSWORD, slotId, params, salt, gcmWrap(kek, dek, slotAad(vaultId, unwrapped.headerBytes()), random))
        } finally { kek.fill(0) }
    }

    fun newExternalSlot(dek: ByteArray, wrapper: KeyWrapper, vaultId: ByteArray, random: RandomSource): SlotData {
        val slotId = random.nextBytes(16)
        val header = SlotData(SLOT_EXTERNAL, slotId, null, null, ByteArray(0)).headerBytes()
        return SlotData(SLOT_EXTERNAL, slotId, null, null, wrapper.wrap(dek, slotAad(vaultId, header)))
    }

    /** @throws AuthenticationFailedException wrong password or modified slot. */
    fun unwrapWithPassword(slot: SlotData, password: CharArray, vaultId: ByteArray, limits: Argon2idLimits): ByteArray {
        val kek = try {
            Argon2idKdf.deriveKey(password, slot.salt!!, slot.kdf!!, limits)
        } catch (_: IllegalArgumentException) {
            throw AuthenticationFailedException() // unusable password cannot be correct
        }
        try {
            return gcmUnwrap(kek, slot.wrapped, slotAad(vaultId, slot.headerBytes()))
        } finally { kek.fill(0) }
    }

    fun unwrapWithKey(slot: SlotData, wrapper: KeyWrapper, vaultId: ByteArray): ByteArray =
        wrapper.unwrap(slot.wrapped, slotAad(vaultId, slot.headerBytes()))

    fun write(vaultId: ByteArray, revision: Long, slots: List<SlotData>, dek: ByteArray, payload: ByteArray, random: RandomSource): ByteArray {
        require(payload.size <= MAX_PAYLOAD_BYTES && revision >= 1 && slots.size in 1..4) { "invalid vault parameters" }
        val h = BinWriter()
        h.bytes(MAGIC); h.u16(VERSION); h.bytes(vaultId); h.i64(revision); h.u8(slots.size)
        for (s in slots) { h.bytes(s.headerBytes()); h.lp16(s.wrapped) }
        val aad = h.toByteArray()
        val box = AesGcm.encrypt(dek, payload, aad, random)
        val w = BinWriter()
        w.bytes(aad); w.bytes(box.nonce); w.u32(box.ciphertextAndTag.size.toLong()); w.bytes(box.ciphertextAndTag)
        return w.toByteArray()
    }

    fun parse(file: ByteArray, limits: Argon2idLimits): ParsedVault {
        val r = BinReader(file)
        if (!r.bytes(MAGIC.size).contentEquals(MAGIC) || r.u16() != VERSION) throw VaultFormatException()
        val vaultId = r.bytes(16)
        val revision = r.i64()
        if (revision < 1) throw VaultFormatException()
        val count = r.u8()
        if (count !in 1..4) throw VaultFormatException()
        val slots = ArrayList<SlotData>()
        repeat(count) {
            val type = r.u8()
            if (type != SLOT_PASSWORD && type != SLOT_EXTERNAL && type != SLOT_RECOVERY || slots.any { it.type == type }) throw VaultFormatException()
            val slotId = r.bytes(16)
            var params: Argon2idParams? = null
            var salt: ByteArray? = null
            if (type == SLOT_PASSWORD) {
                val m = r.u32(); val t = r.u32(); val p = r.u32()
                if (m > Int.MAX_VALUE || t > Int.MAX_VALUE || p > Int.MAX_VALUE) throw VaultFormatException()
                params = Argon2idParams(m.toInt(), t.toInt(), p.toInt())
                if (!limits.allows(params)) throw VaultFormatException()
                val saltLen = r.u8()
                if (saltLen !in Argon2idKdf.MIN_SALT_BYTES..Argon2idKdf.MAX_SALT_BYTES) throw VaultFormatException()
                salt = r.bytes(saltLen)
            }
            val wrapped = r.lp16()
            if (wrapped.isEmpty() || wrapped.size > (if (type == SLOT_RECOVERY) RecoveryCodes.MAX_BLOB_BYTES else 512)) throw VaultFormatException()
            slots += SlotData(type, slotId, params, salt, wrapped)
        }
        val aadEnd = r.position
        val nonce = r.bytes(AesGcm.NONCE_SIZE_BYTES)
        val ctLen = r.u32()
        if (ctLen < AesGcm.TAG_SIZE_BYTES || ctLen > MAX_PAYLOAD_BYTES.toLong() + AesGcm.TAG_SIZE_BYTES || r.remaining.toLong() != ctLen) throw VaultFormatException()
        return ParsedVault(vaultId, revision, slots, file.copyOf(aadEnd), nonce, r.bytes(ctLen.toInt()))
    }

    /** Revision from the unauthenticated header (used only for optimistic concurrency checks in stores). */
    fun peekRevision(file: ByteArray): Long? = try {
        val r = BinReader(file)
        if (!r.bytes(MAGIC.size).contentEquals(MAGIC) || r.u16() != VERSION) null else { r.bytes(16); r.i64() }
    } catch (_: VaultFormatException) { null }
}
