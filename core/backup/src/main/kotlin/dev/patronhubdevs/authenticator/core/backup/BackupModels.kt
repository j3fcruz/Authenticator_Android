package dev.patronhubdevs.authenticator.core.backup

import dev.patronhubdevs.authenticator.core.crypto.Argon2idParams

/** Why a backup could not be read. Coarse on purpose: nothing here can carry file content or secrets. */
enum class BackupError {
    /** Does not start with the backup magic. */
    NOT_A_BACKUP,

    /** Valid magic, but a format version this build does not know. */
    UNSUPPORTED_VERSION,

    /** Truncated, trailing garbage, or an impossible field value. */
    MALFORMED,

    /** Unknown KDF/cipher, or cost parameters outside the allowed limits. */
    UNSUPPORTED_PARAMETERS,

    /** Authentication failed: wrong password, or the file was modified. GCM cannot tell these apart. */
    WRONG_PASSWORD_OR_TAMPERED,
}

/** Non-secret header fields (salt and nonce are public by design). */
class BackupHeader(
    val version: Int,
    val kdfParams: Argon2idParams,
    val salt: ByteArray,
    val nonce: ByteArray,
) {
    override fun toString(): String = "BackupHeader(version=$version, kdf=$kdfParams)"
}

sealed interface BackupInspection {
    class Valid(val header: BackupHeader) : BackupInspection
    data class Failure(val error: BackupError) : BackupInspection
}

sealed interface BackupDecryptResult {
    /** The caller owns [payload] and should wipe it when done. `toString()` never shows it. */
    class Success(val payload: ByteArray) : BackupDecryptResult {
        override fun toString(): String = "Success(<redacted>)"
    }

    data class Failure(val error: BackupError) : BackupDecryptResult
}
