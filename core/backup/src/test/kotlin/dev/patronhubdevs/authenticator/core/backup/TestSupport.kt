package dev.patronhubdevs.authenticator.core.backup

import dev.patronhubdevs.authenticator.core.crypto.Argon2idLimits
import dev.patronhubdevs.authenticator.core.crypto.Argon2idParams
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import java.io.File

internal fun ByteArray.toHex(): String = joinToString("") { "%02x".format(it.toInt() and 0xFF) }

internal fun String.hexToBytes(): ByteArray = ByteArray(length / 2) { substring(it * 2, it * 2 + 2).toInt(16).toByte() }

/** Cheap Argon2id settings so the exhaustive tamper sweeps stay fast. Production limits are tested separately. */
internal val TEST_LIMITS = Argon2idLimits(
    minMemoryKiB = 8, maxMemoryKiB = 4096, minIterations = 1, maxIterations = 10, minParallelism = 1, maxParallelism = 8,
)
internal val TEST_PARAMS = Argon2idParams(memoryKiB = 64, iterations = 1, parallelism = 1)
internal const val PASSWORD = "correct-horse-battery"
internal val PAYLOAD: ByteArray = """{"accounts":[{"issuer":"Example","secret":"JBSWY3DPEHPK3PXP"}]}""".toByteArray()

internal fun backup(
    payload: ByteArray = PAYLOAD,
    password: String = PASSWORD,
    params: Argon2idParams = TEST_PARAMS,
): ByteArray = BackupCodec.encrypt(payload, password.toCharArray(), params, TEST_LIMITS)

internal fun decrypt(file: ByteArray, password: String = PASSWORD, limits: Argon2idLimits = TEST_LIMITS): BackupDecryptResult =
    BackupCodec.decrypt(file, password.toCharArray(), limits)

internal fun assertFailure(expected: BackupError, result: BackupDecryptResult, message: String = "") {
    assertEquals(BackupDecryptResult.Failure(expected), result, message)
}

internal fun assertSuccess(expected: ByteArray, result: BackupDecryptResult, message: String = "") {
    assertTrue(result is BackupDecryptResult.Success, "$message expected success but got $result")
    org.junit.jupiter.api.Assertions.assertArrayEquals(expected, (result as BackupDecryptResult.Success).payload, message)
}

internal fun <T : Throwable> assertRejects(type: Class<T>, message: String, block: () -> Any?) {
    assertThrows(type, { block() }, message)
}

internal fun ByteArray.indexOfSubArray(needle: ByteArray): Int {
    if (needle.isEmpty() || needle.size > size) return -1
    outer@ for (i in 0..size - needle.size) {
        for (j in needle.indices) if (this[i + j] != needle[j]) continue@outer
        return i
    }
    return -1
}

/** Offsets in a version-1 file with a 16-byte salt (docs/BACKUP_FORMAT.md). */
internal object Offsets {
    const val VERSION = 8
    const val KDF_ID = 10
    const val ARGON_VERSION = 11
    const val MEMORY = 12
    const val ITERATIONS = 16
    const val PARALLELISM = 20
    const val SALT_LENGTH = 24
    const val SALT = 25
    const val CIPHER_ID = 41
    const val NONCE_LENGTH = 42
    const val NONCE = 43
    const val CIPHERTEXT_LENGTH = 55
    const val CIPHERTEXT = 59
}

internal fun ByteArray.withByte(index: Int, value: Int): ByteArray = copyOf().also { it[index] = value.toByte() }

internal fun ByteArray.withInt(index: Int, value: Long): ByteArray = copyOf().also {
    for (i in 0..3) it[index + i] = (value shr (24 - 8 * i)).toByte()
}

internal fun mainSources(): List<File> {
    val dir = File("src/main")
    check(dir.isDirectory) { "expected to run from the module directory, cwd=${File(".").absoluteFile}" }
    return dir.walkTopDown().filter { it.isFile && it.extension == "kt" }.toList().also { check(it.isNotEmpty()) }
}
