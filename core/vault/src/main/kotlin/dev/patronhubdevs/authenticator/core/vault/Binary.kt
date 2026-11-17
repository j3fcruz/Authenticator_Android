package dev.patronhubdevs.authenticator.core.vault

import java.io.ByteArrayOutputStream
import java.io.DataOutputStream
import java.nio.ByteBuffer
import java.nio.charset.CharacterCodingException
import java.nio.charset.CodingErrorAction
import java.util.UUID

/** Big-endian writer. NOTE: the internal buffer holds plaintext while serialising (memory only, never persisted). */
internal class BinWriter {
    private val out = ByteArrayOutputStream()
    private val data = DataOutputStream(out)

    fun u8(v: Int) = data.writeByte(v)
    fun u16(v: Int) = data.writeShort(v)
    fun u32(v: Long) = data.writeInt(v.toInt())
    fun i64(v: Long) = data.writeLong(v)
    fun bytes(b: ByteArray) = data.write(b)

    fun lp16(b: ByteArray) {
        require(b.size <= 0xFFFF) { "field too long" }
        u16(b.size)
        bytes(b)
    }

    fun str(s: String) = lp16(s.toByteArray(Charsets.UTF_8))
    fun optStr(s: String?) {
        if (s == null) u8(0) else { u8(1); str(s) }
    }

    fun toByteArray(): ByteArray = out.toByteArray()
}

/** Bounds-checked big-endian reader. Every failure is a [VaultFormatException]; nothing is allocated from an unchecked length. */
internal class BinReader(private val data: ByteArray, start: Int = 0) {
    var position: Int = start
        private set
    val remaining: Int get() = data.size - position

    private fun need(n: Int) {
        if (n < 0 || n > remaining) throw VaultFormatException()
    }

    fun u8(): Int {
        need(1)
        return data[position++].toInt() and 0xFF
    }

    fun u16(): Int = (u8() shl 8) or u8()
    fun u32(): Long = (u16().toLong() shl 16) or u16().toLong()
    fun i64(): Long = (u32() shl 32) or u32()

    fun bytes(n: Int): ByteArray {
        need(n)
        return data.copyOfRange(position, position + n).also { position += n }
    }

    fun lp16(): ByteArray = bytes(u16())

    fun str(maxChars: Int): String {
        val raw = lp16()
        val text = try {
            Charsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT).onUnmappableCharacter(CodingErrorAction.REPORT)
                .decode(ByteBuffer.wrap(raw)).toString()
        } catch (_: CharacterCodingException) {
            throw VaultFormatException()
        }
        if (text.length > maxChars) throw VaultFormatException()
        return text
    }

    fun optStr(maxChars: Int): String? = when (u8()) {
        0 -> null
        1 -> str(maxChars)
        else -> throw VaultFormatException()
    }

    fun bool(): Boolean = when (u8()) {
        0 -> false
        1 -> true
        else -> throw VaultFormatException()
    }

    fun requireEnd() {
        if (remaining != 0) throw VaultFormatException()
    }
}

internal fun UUID.toBytes(): ByteArray = ByteBuffer.allocate(16).putLong(mostSignificantBits).putLong(leastSignificantBits).array()

internal fun uuidFromBytes(b: ByteArray): UUID = ByteBuffer.wrap(b).let { UUID(it.long, it.long) }
