package dev.patronhubdevs.authenticator.core.crypto

import org.junit.jupiter.api.Assertions.assertThrows
import java.io.File

internal fun ByteArray.toHex(): String = joinToString("") { "%02x".format(it.toInt() and 0xFF) }

internal fun String.hexToBytes(): ByteArray {
    require(length % 2 == 0)
    return ByteArray(length / 2) { substring(it * 2, it * 2 + 2).toInt(16).toByte() }
}

/** Small-cost Argon2id limits so unit tests stay fast; production limits are tested separately. */
internal val TEST_LIMITS = Argon2idLimits(
    minMemoryKiB = 8, maxMemoryKiB = 4096, minIterations = 1, maxIterations = 10, minParallelism = 1, maxParallelism = 8,
)

internal fun <T : Throwable> assertRejects(type: Class<T>, message: String, block: () -> Any?) {
    assertThrows(type, { block() }, message)
}

internal fun mainSources(): List<File> {
    val dir = File("src/main")
    check(dir.isDirectory) { "expected to run from the module directory, cwd=${File(".").absoluteFile}" }
    return dir.walkTopDown().filter { it.isFile && it.extension == "kt" }.toList().also { check(it.isNotEmpty()) }
}
