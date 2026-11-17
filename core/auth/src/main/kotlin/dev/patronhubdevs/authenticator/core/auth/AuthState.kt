package dev.patronhubdevs.authenticator.core.auth

import java.nio.BufferUnderflowException
import java.nio.ByteBuffer

class AuthStateFormatException : Exception("invalid auth state")

/** Why biometric unlock is currently refused; cleared by a successful PIN unlock (after recovery work, where needed). */
enum class BiometricBlock(val code: Int) {
    KEY_INVALIDATED(1), PERMANENT_LOCKOUT(2), TOO_MANY_FAILURES(3), SLOT_REJECTED(4), STATE_UNREADABLE(5);

    companion object { fun fromCode(code: Int): BiometricBlock? = entries.firstOrNull { it.code == code } }
}

/** Small persisted state that decides *whether to offer* biometrics. It never decides whether the vault opens — only cryptography does. */
data class AuthState(
    val biometricEnabled: Boolean,
    val lastPinUnlockEpochSeconds: Long,
    val consecutiveBiometricFailures: Int,
    val block: BiometricBlock?,
) {
    fun encode(): ByteArray = ByteBuffer.allocate(4 + 2 + 1 + 8 + 2 + 1).apply {
        put(MAGIC); putShort(VERSION.toShort()); put(if (biometricEnabled) 1 else 0); putLong(lastPinUnlockEpochSeconds)
        putShort(consecutiveBiometricFailures.coerceIn(0, 0xFFFF).toShort()); put((block?.code ?: 0).toByte())
    }.array()

    companion object {
        private val MAGIC = "PHDA".toByteArray(Charsets.US_ASCII)
        private const val VERSION = 1
        val DEFAULT = AuthState(biometricEnabled = false, lastPinUnlockEpochSeconds = 0, consecutiveBiometricFailures = 0, block = null)

        fun decode(bytes: ByteArray): AuthState {
            try {
                val b = ByteBuffer.wrap(bytes)
                val magic = ByteArray(4).also { b.get(it) }
                if (!magic.contentEquals(MAGIC) || b.short.toInt() != VERSION) throw AuthStateFormatException()
                val enabled = when (b.get().toInt()) { 0 -> false; 1 -> true; else -> throw AuthStateFormatException() }
                val lastPin = b.long
                val failures = b.short.toInt() and 0xFFFF
                val blockCode = b.get().toInt()
                val block = if (blockCode == 0) null else BiometricBlock.fromCode(blockCode) ?: throw AuthStateFormatException()
                if (b.hasRemaining() || lastPin < 0) throw AuthStateFormatException()
                return AuthState(enabled, lastPin, failures, block)
            } catch (_: BufferUnderflowException) {
                throw AuthStateFormatException()
            }
        }
    }
}

interface AuthStateStore {
    fun load(): AuthState
    fun save(state: AuthState)
}

class InMemoryAuthStateStore(private var state: AuthState = AuthState.DEFAULT) : AuthStateStore {
    override fun load(): AuthState = state
    override fun save(state: AuthState) { this.state = state }
}
