package dev.patronhubdevs.authenticator.core.crypto

import org.bouncycastle.crypto.generators.Argon2BytesGenerator
import org.bouncycastle.crypto.params.Argon2Parameters
import java.nio.CharBuffer
import java.nio.charset.CharacterCodingException
import java.nio.charset.CodingErrorAction
import java.text.Normalizer

/** Argon2id cost parameters (RFC 9106). Memory is in KiB. */
data class Argon2idParams(val memoryKiB: Int, val iterations: Int, val parallelism: Int) {
    companion object {
        /**
         * RFC 9106 section 4 "second recommended option": t=3, m=64 MiB, p=4. Bouncy Castle executes lanes
         * sequentially, so on a phone expect roughly the single-thread cost of 3 passes over 64 MiB.
         */
        val DEFAULT = Argon2idParams(memoryKiB = 64 * 1024, iterations = 3, parallelism = 4)
    }
}

/**
 * Bounds applied to cost parameters, in particular to parameters read from an untrusted backup file:
 * the upper bounds stop a crafted file from exhausting memory/CPU, the lower bounds stop a downgrade
 * to a trivially brute-forceable KDF.
 */
data class Argon2idLimits(
    val minMemoryKiB: Int,
    val maxMemoryKiB: Int,
    val minIterations: Int,
    val maxIterations: Int,
    val minParallelism: Int,
    val maxParallelism: Int,
) {
    fun allows(params: Argon2idParams): Boolean =
        params.memoryKiB in minMemoryKiB..maxMemoryKiB &&
            params.iterations in minIterations..maxIterations &&
            params.parallelism in minParallelism..maxParallelism &&
            params.memoryKiB >= 8 * params.parallelism // Argon2 requires m >= 8p

    companion object {
        /** Floor = OWASP minimum (19 MiB, t=2, p=1); ceiling keeps a malicious file from needing >128 MiB of heap. */
        val PRODUCTION = Argon2idLimits(
            minMemoryKiB = 19 * 1024,
            maxMemoryKiB = 128 * 1024,
            minIterations = 2,
            maxIterations = 10,
            minParallelism = 1,
            maxParallelism = 8,
        )
    }
}

/**
 * Password-based key derivation with Argon2id (Bouncy Castle `Argon2BytesGenerator`, Argon2 version 1.3).
 *
 * Passwords are Unicode-normalised (NFKC) and encoded as UTF-8 before hashing, so the same password
 * typed on different keyboards/IMEs yields the same key. Lone surrogates are rejected rather than
 * silently replaced.
 */
object Argon2idKdf {
    const val KEY_SIZE_BYTES: Int = 32
    const val DEFAULT_SALT_BYTES: Int = 16
    const val MIN_SALT_BYTES: Int = 16
    const val MAX_SALT_BYTES: Int = 64
    const val MAX_PASSWORD_CHARS: Int = 1024

    fun generateSalt(random: RandomSource = SecureRandomSource): ByteArray = random.checkedBytes(DEFAULT_SALT_BYTES)

    /**
     * Derives a 256-bit key. The caller owns the returned array and should wipe it after use.
     * Does not modify [password] (the caller is responsible for wiping its own copy).
     *
     * @throws IllegalArgumentException for an empty/oversized/invalid password, a bad salt size, or
     *   parameters outside [limits] (messages never include the password or salt).
     */
    fun deriveKey(
        password: CharArray,
        salt: ByteArray,
        params: Argon2idParams = Argon2idParams.DEFAULT,
        limits: Argon2idLimits = Argon2idLimits.PRODUCTION,
    ): ByteArray {
        require(salt.size in MIN_SALT_BYTES..MAX_SALT_BYTES) { "salt must be $MIN_SALT_BYTES..$MAX_SALT_BYTES bytes" }
        require(limits.allows(params)) { "Argon2id parameters outside the allowed limits" }
        val passwordBytes = passwordToBytes(password)
        try {
            val parameters = Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
                .withVersion(Argon2Parameters.ARGON2_VERSION_13)
                .withIterations(params.iterations)
                .withMemoryAsKB(params.memoryKiB)
                .withParallelism(params.parallelism)
                .withSalt(salt)
                .build()
            val generator = Argon2BytesGenerator()
            generator.init(parameters)
            val key = ByteArray(KEY_SIZE_BYTES)
            generator.generateBytes(passwordBytes, key)
            return key
        } finally {
            passwordBytes.fill(0)
        }
    }

    private fun passwordToBytes(password: CharArray): ByteArray {
        require(password.isNotEmpty()) { "password must not be empty" }
        require(password.size <= MAX_PASSWORD_CHARS) { "password too long" }
        // NOTE: normalisation creates an immutable String copy that cannot be wiped (documented limitation).
        val normalized = Normalizer.normalize(String(password), Normalizer.Form.NFKC)
        val encoded = try {
            Charsets.UTF_8.newEncoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
                .encode(CharBuffer.wrap(normalized))
        } catch (_: CharacterCodingException) {
            throw IllegalArgumentException("password is not valid Unicode")
        }
        val bytes = ByteArray(encoded.remaining())
        encoded.get(bytes)
        if (encoded.hasArray()) encoded.array().fill(0)
        return bytes
    }
}
