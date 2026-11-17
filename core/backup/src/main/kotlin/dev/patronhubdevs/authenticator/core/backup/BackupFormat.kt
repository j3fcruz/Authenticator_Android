package dev.patronhubdevs.authenticator.core.backup

import dev.patronhubdevs.authenticator.core.crypto.AesGcm
import dev.patronhubdevs.authenticator.core.crypto.Argon2idKdf
import dev.patronhubdevs.authenticator.core.crypto.Argon2idLimits
import dev.patronhubdevs.authenticator.core.crypto.Argon2idParams
import java.nio.ByteBuffer

internal class BackupFormatException(val error: BackupError) : Exception(error.name)

/** Binary layout of format version 1 — see docs/BACKUP_FORMAT.md. */
internal object BackupFormat {
    val MAGIC: ByteArray = "PHDABKUP".toByteArray(Charsets.US_ASCII)
    const val VERSION = 1
    const val KDF_ARGON2ID = 1
    const val ARGON2_VERSION_1_3 = 0x13
    const val CIPHER_AES_256_GCM = 1
    const val MAX_PAYLOAD_BYTES = 16 * 1024 * 1024

    class Parsed(val header: BackupHeader, val aad: ByteArray, val ciphertextAndTag: ByteArray)

    /** Everything that is authenticated as AAD: magic .. nonce-length byte. */
    fun encodeAad(params: Argon2idParams, salt: ByteArray): ByteArray {
        val buffer = ByteBuffer.allocate(MAGIC.size + 2 + 1 + 1 + 4 + 4 + 4 + 1 + salt.size + 1 + 1)
        buffer.put(MAGIC)
        buffer.putShort(VERSION.toShort())
        buffer.put(KDF_ARGON2ID.toByte())
        buffer.put(ARGON2_VERSION_1_3.toByte())
        buffer.putInt(params.memoryKiB)
        buffer.putInt(params.iterations)
        buffer.putInt(params.parallelism)
        buffer.put(salt.size.toByte())
        buffer.put(salt)
        buffer.put(CIPHER_AES_256_GCM.toByte())
        buffer.put(AesGcm.NONCE_SIZE_BYTES.toByte())
        return buffer.array()
    }

    fun assemble(aad: ByteArray, nonce: ByteArray, ciphertextAndTag: ByteArray): ByteArray {
        val buffer = ByteBuffer.allocate(aad.size + nonce.size + 4 + ciphertextAndTag.size)
        buffer.put(aad)
        buffer.put(nonce)
        buffer.putInt(ciphertextAndTag.size)
        buffer.put(ciphertextAndTag)
        return buffer.array()
    }

    /** Strict, bounds-checked parse. Never allocates based on an unvalidated length. Throws [BackupFormatException]. */
    fun parse(file: ByteArray, limits: Argon2idLimits): Parsed {
        if (file.size < MAGIC.size || !file.copyOfRange(0, MAGIC.size).contentEquals(MAGIC)) {
            throw BackupFormatException(BackupError.NOT_A_BACKUP)
        }
        val reader = Reader(file, MAGIC.size)
        if (reader.u16() != VERSION) throw BackupFormatException(BackupError.UNSUPPORTED_VERSION)

        val kdfId = reader.u8()
        val argonVersion = reader.u8()
        if (kdfId != KDF_ARGON2ID || argonVersion != ARGON2_VERSION_1_3) throw BackupFormatException(BackupError.UNSUPPORTED_PARAMETERS)

        val memory = reader.u32()
        val iterations = reader.u32()
        val parallelism = reader.u32()
        if (memory > Int.MAX_VALUE || iterations > Int.MAX_VALUE || parallelism > Int.MAX_VALUE) {
            throw BackupFormatException(BackupError.UNSUPPORTED_PARAMETERS)
        }
        val params = Argon2idParams(memory.toInt(), iterations.toInt(), parallelism.toInt())
        if (!limits.allows(params)) throw BackupFormatException(BackupError.UNSUPPORTED_PARAMETERS)

        val saltLength = reader.u8()
        if (saltLength !in Argon2idKdf.MIN_SALT_BYTES..Argon2idKdf.MAX_SALT_BYTES) throw BackupFormatException(BackupError.MALFORMED)
        val salt = reader.bytes(saltLength)

        val cipherId = reader.u8()
        val nonceLength = reader.u8()
        if (cipherId != CIPHER_AES_256_GCM || nonceLength != AesGcm.NONCE_SIZE_BYTES) {
            throw BackupFormatException(BackupError.UNSUPPORTED_PARAMETERS)
        }
        val aadEnd = reader.position
        val nonce = reader.bytes(nonceLength)

        val ciphertextLength = reader.u32()
        if (ciphertextLength < AesGcm.TAG_SIZE_BYTES || ciphertextLength > MAX_PAYLOAD_BYTES.toLong() + AesGcm.TAG_SIZE_BYTES) {
            throw BackupFormatException(BackupError.MALFORMED)
        }
        if (reader.remaining.toLong() != ciphertextLength) throw BackupFormatException(BackupError.MALFORMED)
        val ciphertext = reader.bytes(ciphertextLength.toInt())

        return Parsed(BackupHeader(VERSION, params, salt, nonce), file.copyOfRange(0, aadEnd), ciphertext)
    }

    private class Reader(private val data: ByteArray, start: Int) {
        var position: Int = start
            private set
        val remaining: Int get() = data.size - position

        fun u8(): Int {
            need(1)
            return data[position++].toInt() and 0xFF
        }

        fun u16(): Int = (u8() shl 8) or u8()

        fun u32(): Long = (u16().toLong() shl 16) or u16().toLong()

        fun bytes(count: Int): ByteArray {
            need(count)
            return data.copyOfRange(position, position + count).also { position += count }
        }

        private fun need(count: Int) {
            if (count < 0 || count > remaining) throw BackupFormatException(BackupError.MALFORMED)
        }
    }
}
