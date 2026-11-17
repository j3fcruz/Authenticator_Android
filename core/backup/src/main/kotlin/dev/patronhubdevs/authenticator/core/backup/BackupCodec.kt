package dev.patronhubdevs.authenticator.core.backup

import dev.patronhubdevs.authenticator.core.crypto.AesGcm
import dev.patronhubdevs.authenticator.core.crypto.Argon2idKdf
import dev.patronhubdevs.authenticator.core.crypto.Argon2idLimits
import dev.patronhubdevs.authenticator.core.crypto.Argon2idParams
import dev.patronhubdevs.authenticator.core.crypto.AuthenticationFailedException
import dev.patronhubdevs.authenticator.core.crypto.RandomSource
import dev.patronhubdevs.authenticator.core.crypto.SecureRandomSource

/**
 * Password-protected, versioned, authenticated backups: Argon2id -> AES-256-GCM (see docs/BACKUP_FORMAT.md).
 *
 * This layer encrypts an opaque payload; it does no I/O. Writing the file atomically and restoring
 * without touching the existing vault until verification succeeds is the job of the vault layer (Phase 2).
 */
object BackupCodec {
    const val FORMAT_VERSION: Int = BackupFormat.VERSION
    const val MIN_PASSWORD_LENGTH: Int = 8
    const val MAX_PAYLOAD_BYTES: Int = BackupFormat.MAX_PAYLOAD_BYTES

    /**
     * Encrypts [payload]. Fresh salt and nonce every time.
     *
     * @throws IllegalArgumentException if the password is shorter than [MIN_PASSWORD_LENGTH] or otherwise
     *   unusable, the payload exceeds [MAX_PAYLOAD_BYTES], or [params] violate [limits].
     */
    fun encrypt(
        payload: ByteArray,
        password: CharArray,
        params: Argon2idParams = Argon2idParams.DEFAULT,
        limits: Argon2idLimits = Argon2idLimits.PRODUCTION,
        random: RandomSource = SecureRandomSource,
    ): ByteArray {
        require(password.size >= MIN_PASSWORD_LENGTH) { "backup password must be at least $MIN_PASSWORD_LENGTH characters" }
        require(payload.size <= MAX_PAYLOAD_BYTES) { "payload too large" }
        require(limits.allows(params)) { "Argon2id parameters outside the allowed limits" }

        val salt = Argon2idKdf.generateSalt(random)
        val key = Argon2idKdf.deriveKey(password, salt, params, limits)
        try {
            val aad = BackupFormat.encodeAad(params, salt)
            val box = AesGcm.encrypt(key, payload, aad, random)
            return BackupFormat.assemble(aad, box.nonce, box.ciphertextAndTag)
        } finally {
            key.fill(0)
        }
    }

    /** Validates the structure and reads the public header without a password and without running the KDF. */
    fun inspect(file: ByteArray, limits: Argon2idLimits = Argon2idLimits.PRODUCTION): BackupInspection =
        try {
            BackupInspection.Valid(BackupFormat.parse(file, limits).header)
        } catch (e: BackupFormatException) {
            BackupInspection.Failure(e.error)
        }

    /**
     * Authenticates and decrypts. Never throws for bad input files or wrong passwords; those are [BackupDecryptResult.Failure].
     * (Programmer errors such as an unusable password array surface as `Failure(WRONG_PASSWORD_OR_TAMPERED)` too: such a
     * password cannot have produced a backup, because [encrypt] rejects it.)
     */
    fun decrypt(
        file: ByteArray,
        password: CharArray,
        limits: Argon2idLimits = Argon2idLimits.PRODUCTION,
    ): BackupDecryptResult {
        val parsed = try {
            BackupFormat.parse(file, limits)
        } catch (e: BackupFormatException) {
            return BackupDecryptResult.Failure(e.error)
        }
        val key = try {
            Argon2idKdf.deriveKey(password, parsed.header.salt, parsed.header.kdfParams, limits)
        } catch (_: IllegalArgumentException) {
            return BackupDecryptResult.Failure(BackupError.WRONG_PASSWORD_OR_TAMPERED)
        }
        try {
            val payload = AesGcm.decrypt(key, parsed.header.nonce, parsed.ciphertextAndTag, parsed.aad)
            return BackupDecryptResult.Success(payload)
        } catch (_: AuthenticationFailedException) {
            return BackupDecryptResult.Failure(BackupError.WRONG_PASSWORD_OR_TAMPERED)
        } finally {
            key.fill(0)
        }
    }

    /** Integrity check without keeping the plaintext: null if the backup decrypts and authenticates, otherwise the reason. */
    fun verify(file: ByteArray, password: CharArray, limits: Argon2idLimits = Argon2idLimits.PRODUCTION): BackupError? =
        when (val result = decrypt(file, password, limits)) {
            is BackupDecryptResult.Success -> {
                result.payload.fill(0)
                null
            }
            is BackupDecryptResult.Failure -> result.error
        }
}
