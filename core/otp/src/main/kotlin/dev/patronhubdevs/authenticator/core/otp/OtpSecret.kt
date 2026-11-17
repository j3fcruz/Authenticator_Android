package dev.patronhubdevs.authenticator.core.otp

import java.security.MessageDigest

/**
 * Raw OTP shared-secret bytes.
 *
 * Design goals:
 *  - never printed: [toString] is constant, so logging or string templates cannot leak the secret;
 *  - compared in constant time;
 *  - explicitly wipeable via [close] (best effort: the JVM may have made other copies, see SECURITY.md).
 *
 * Instances are not thread-safe.
 */
class OtpSecret private constructor(private val bytes: ByteArray) : AutoCloseable {

    private var closed = false

    val size: Int get() = bytes.size

    val isClosed: Boolean get() = closed

    /** Returns a copy of the secret. The caller is responsible for wiping the copy. */
    fun copyBytes(): ByteArray {
        check(!closed) { "OtpSecret is closed" }
        return bytes.copyOf()
    }

    internal fun <R> useBytes(block: (ByteArray) -> R): R {
        check(!closed) { "OtpSecret is closed" }
        return block(bytes)
    }

    /** Overwrites the secret with zeros. The instance is unusable afterwards. */
    override fun close() {
        closed = true
        bytes.fill(0)
    }

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is OtpSecret || closed || other.closed) return false
        return MessageDigest.isEqual(bytes, other.bytes)
    }

    override fun hashCode(): Int = bytes.size

    override fun toString(): String = "OtpSecret(<redacted>)"

    companion object {
        const val MIN_SIZE_BYTES: Int = 1
        const val MAX_SIZE_BYTES: Int = 1024

        /** Copies [source]. Throws [IllegalArgumentException] (message never contains the secret) if the size is out of range. */
        fun fromBytes(source: ByteArray): OtpSecret {
            require(source.size in MIN_SIZE_BYTES..MAX_SIZE_BYTES) { "OTP secret size out of range" }
            return OtpSecret(source.copyOf())
        }

        /** Parses a Base32 secret as typed or scanned by a user. Returns null if it is not valid or has an unsupported size. */
        fun fromBase32(text: CharSequence): OtpSecret? {
            val decoded = Base32.decode(text) ?: return null
            try {
                if (decoded.size !in MIN_SIZE_BYTES..MAX_SIZE_BYTES) return null
                return OtpSecret(decoded.copyOf())
            } finally {
                decoded.fill(0)
            }
        }
    }
}
