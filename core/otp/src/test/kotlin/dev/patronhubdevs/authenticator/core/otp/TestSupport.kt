package dev.patronhubdevs.authenticator.core.otp

import java.io.File

internal fun ByteArray.toHex(): String = joinToString("") { "%02x".format(it.toInt() and 0xFF) }

internal fun asciiSecret(text: String): OtpSecret = OtpSecret.fromBytes(text.toByteArray(Charsets.US_ASCII))

/** The RFC 6238 Appendix B seeds: ASCII "1234567890" repeated to 20 / 32 / 64 bytes. */
internal fun rfcSeed(algorithm: OtpAlgorithm): OtpSecret = asciiSecret(
    when (algorithm) {
        OtpAlgorithm.SHA1 -> "12345678901234567890"
        OtpAlgorithm.SHA256 -> "12345678901234567890123456789012"
        OtpAlgorithm.SHA512 -> "1234567890123456789012345678901234567890123456789012345678901234"
    },
)

internal const val GOOGLE_SECRET_B32 = "JBSWY3DPEHPK3PXP"
internal const val GOOGLE_SECRET_HEX = "48656c6c6f21deadbeef"

/** Main source files of the module under test (tests run with the module directory as working dir). */
internal fun mainSources(): List<File> {
    val dir = File("src/main")
    check(dir.isDirectory) { "expected to run from the module directory, cwd=${File(".").absoluteFile}" }
    return dir.walkTopDown().filter { it.isFile && it.extension == "kt" }.toList().also { check(it.isNotEmpty()) }
}

/** JUnit's `assertThrows(type, executable, message)` with Kotlin-friendly argument order. */
internal fun <T : Throwable> assertRejects(type: Class<T>, message: String, block: () -> Any?) {
    org.junit.jupiter.api.Assertions.assertThrows(type, { block() }, message)
}
