package dev.patronhubdevs.authenticator.core.auth

import dev.patronhubdevs.authenticator.core.crypto.AuthenticationFailedException
import dev.patronhubdevs.authenticator.core.vault.LockoutPolicy
import dev.patronhubdevs.authenticator.core.vault.LockoutState
import dev.patronhubdevs.authenticator.core.vault.LockoutStore
import dev.patronhubdevs.authenticator.core.vault.VaultClock
import dev.patronhubdevs.authenticator.core.vault.VaultFormatException
import java.io.File
import java.io.FileOutputStream
import java.nio.file.Files
import java.nio.file.StandardCopyOption

/** Encrypts small blobs with a device-bound key (Android: Keystore AES-GCM, no user-auth requirement). */
interface StateCipher {
    fun encrypt(plaintext: ByteArray, aad: ByteArray): ByteArray

    /** @throws AuthenticationFailedException if the blob was modified, truncated, bound to another AAD, or the key is gone. */
    fun decrypt(blob: ByteArray, aad: ByteArray): ByteArray
}

/** The state file exists but cannot be trusted (tampered, corrupt, or its key is gone). */
class StateUnreadableException : Exception("state unreadable")

/**
 * One encrypted, atomically replaced state file (temp + fsync + rename). AAD binds the ciphertext to [name], so files cannot be swapped.
 * Never holds anything the vault's cryptography depends on — only counters/flags that must not be trivially editable.
 */
class EncryptedStateFile(private val file: File, private val cipher: StateCipher, private val name: String) {
    private val aad = "PHDSTATE|$name".toByteArray(Charsets.UTF_8)

    /** Null if the file does not exist. @throws StateUnreadableException if it exists but fails authentication. */
    @Synchronized
    fun read(): ByteArray? {
        if (!file.exists()) return null
        return try { cipher.decrypt(Files.readAllBytes(file.toPath()), aad) } catch (_: AuthenticationFailedException) { throw StateUnreadableException() }
    }

    @Synchronized
    fun write(plaintext: ByteArray) {
        val tmp = File(file.parentFile, file.name + ".tmp")
        try {
            FileOutputStream(tmp).use { out -> out.write(cipher.encrypt(plaintext, aad)); out.flush(); out.fd.sync() }
            Files.move(tmp.toPath(), file.toPath(), StandardCopyOption.ATOMIC_MOVE)
        } finally { if (tmp.exists()) tmp.delete() }
    }

    @Synchronized fun delete() { Files.deleteIfExists(file.toPath()) }
}

/**
 * PIN-attempt state in an encrypted file. **Fails closed**: a state file that exists but is tampered/unreadable is treated as
 * "many failures just happened" (maximum delay), never as a reset. (A *missing* file reads as clear — see SECURITY.md for what a
 * root-level attacker can still do.)
 */
class EncryptedLockoutStore(private val file: EncryptedStateFile, private val policy: LockoutPolicy, private val clock: VaultClock) : LockoutStore {
    override fun load(): LockoutState = try {
        file.read()?.let { LockoutState.decode(it) } ?: LockoutState.CLEAR
    } catch (_: StateUnreadableException) { failClosed() } catch (_: VaultFormatException) { failClosed() }

    override fun save(state: LockoutState) = file.write(state.encode())

    private fun failClosed(): LockoutState {
        val state = LockoutState(policy.freeAttempts + 5, clock.epochSeconds + policy.maxDelaySeconds)
        runCatching { save(state) }
        return state
    }
}

/** Biometric/PIN bookkeeping in an encrypted file; unreadable state disables biometrics until the next PIN unlock. */
class EncryptedAuthStateStore(private val file: EncryptedStateFile) : AuthStateStore {
    override fun load(): AuthState = try {
        file.read()?.let { AuthState.decode(it) } ?: AuthState.DEFAULT
    } catch (_: StateUnreadableException) { unreadable() } catch (_: AuthStateFormatException) { unreadable() }

    override fun save(state: AuthState) = file.write(state.encode())

    private fun unreadable() = AuthState.DEFAULT.copy(block = BiometricBlock.STATE_UNREADABLE)
}

/** [dev.patronhubdevs.authenticator.core.vault.RevisionWitness] in a device-key-encrypted file. Unreadable/tampered reads as 0 (same as deletion). */
class EncryptedRevisionWitness(private val file: EncryptedStateFile) : dev.patronhubdevs.authenticator.core.vault.RevisionWitness {
    override fun highestSeen(): Long = try {
        file.read()?.takeIf { it.size == 8 }?.let { b -> java.nio.ByteBuffer.wrap(b).long.coerceAtLeast(0) } ?: 0L
    } catch (_: StateUnreadableException) { 0L }

    override fun record(revision: Long) { if (revision > highestSeen()) file.write(java.nio.ByteBuffer.allocate(8).putLong(revision).array()) }

    override fun reset() = file.delete()
}
