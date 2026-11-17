package dev.patronhubdevs.authenticator.core.crypto

import java.security.SecureRandom

/**
 * Source of random bytes. Production code always uses [SecureRandomSource]; the interface exists so
 * tests can prove behaviour (e.g. misbehaving sources are rejected) without weakening production.
 */
fun interface RandomSource {
    /** Must return exactly [size] bytes. */
    fun nextBytes(size: Int): ByteArray
}

/** [java.security.SecureRandom] (on Android: backed by the kernel CSPRNG). */
object SecureRandomSource : RandomSource {
    private val random = SecureRandom()

    override fun nextBytes(size: Int): ByteArray = ByteArray(size).also { random.nextBytes(it) }
}

internal fun RandomSource.checkedBytes(size: Int): ByteArray {
    val bytes = nextBytes(size)
    check(bytes.size == size) { "RandomSource returned ${bytes.size} bytes, expected $size" }
    return bytes
}
