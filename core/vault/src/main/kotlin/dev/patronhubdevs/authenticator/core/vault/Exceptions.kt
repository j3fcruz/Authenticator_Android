package dev.patronhubdevs.authenticator.core.vault

/** Vault/backup payload is structurally invalid. Deliberately detail-free: nothing from the data can leak through it. */
class VaultFormatException : Exception("invalid vault data")

class VaultLockedException : IllegalStateException("vault is locked")

class VaultNotFoundException : IllegalStateException("no vault exists")

/** Creating a vault never replaces an existing one. */
class VaultAlreadyExistsException : IllegalStateException("a vault already exists; refusing to overwrite it")

/** The stored vault changed underneath us, or the revision would not advance by exactly one (rollback/lost update guard). */
class VaultConflictException : IllegalStateException("vault revision conflict")

/** Too many failed PIN attempts: try again in [remainingSeconds]. Thrown *before* any key derivation is attempted. */
class LockedOutException(val remainingSeconds: Long) : IllegalStateException("too many failed attempts")

/** The stored vault is OLDER than one this device has already opened or written (rollback of the database/file). Treated as damaged. */
class VaultRollbackException : IllegalStateException("vault revision is older than the last one seen")

/** The vault has no (remaining) backup codes, so it cannot be recovered with one. */
class RecoveryNotAvailableException : IllegalStateException("no backup codes are available for this vault")
