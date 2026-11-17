package dev.patronhubdevs.authenticator.core.vault

import dev.patronhubdevs.authenticator.core.backup.BackupCodec
import dev.patronhubdevs.authenticator.core.backup.BackupDecryptResult
import dev.patronhubdevs.authenticator.core.backup.BackupError
import dev.patronhubdevs.authenticator.core.crypto.AesGcm
import dev.patronhubdevs.authenticator.core.crypto.Argon2idLimits
import dev.patronhubdevs.authenticator.core.crypto.Argon2idParams
import dev.patronhubdevs.authenticator.core.crypto.AuthenticationFailedException
import dev.patronhubdevs.authenticator.core.crypto.RandomSource
import dev.patronhubdevs.authenticator.core.crypto.SecureRandomSource
import java.util.UUID

enum class RestoreMode {
    /** Add backup entries that are not already present; existing entries are kept. */
    MERGE,

    /** Destroys the current entries. Requires a [RestoreConfirmation] for the exact current revision. */
    REPLACE,
}

/** Proof that the user was shown the preview and agreed to replace *this* revision of *this* vault. Cannot be reused after any save. */
class RestoreConfirmation private constructor(internal val vaultId: ByteArray, internal val revision: Long) {
    companion object {
        fun forReplacing(session: VaultSession): RestoreConfirmation = RestoreConfirmation(session.vaultId.copyOf(), session.revision)
    }
}

enum class RestoreFailure {
    NOT_A_BACKUP, UNSUPPORTED_VERSION, MALFORMED, UNSUPPORTED_PARAMETERS, WRONG_PASSWORD_OR_TAMPERED,
    /** Decrypted fine but the contents are not a valid entry list (nothing was changed). */
    PAYLOAD_INVALID,
    CONFIRMATION_REQUIRED, VAULT_LOCKED,
    /** Persisting failed; the stored vault and the in-memory session are exactly as before. */
    WRITE_FAILED,
}

/**
 * Proof that the user typed the exact confirmation phrase before an irreversible wipe. The only recovery after a wipe is a backup.
 * (Used when the PIN is forgotten *and* the device key is gone/invalidated, so the vault can never be opened again.)
 */
class WipeConfirmation private constructor() {
    companion object {
        const val PHRASE: String = "ERASE VAULT"

        /** Null unless [input] (trimmed) equals [PHRASE] exactly. */
        fun fromUserInput(input: String): WipeConfirmation? = if (input.trim() == PHRASE) WipeConfirmation() else null
    }
}

class ImportPreview(val newEntries: Int, val duplicates: Int)

sealed interface ImportResult {
    class Imported(val added: Int, val skippedDuplicates: Int) : ImportResult
    data class Failure(val reason: RestoreFailure) : ImportResult
}

class RestorePreview(val entriesInBackup: Int, val newEntries: Int, val duplicates: Int, val currentEntries: Int)

sealed interface RestorePreviewResult {
    class Success(val preview: RestorePreview) : RestorePreviewResult
    data class Failure(val reason: RestoreFailure) : RestorePreviewResult
}

sealed interface RestoreResult {
    class Restored(val added: Int, val skippedDuplicates: Int, val removed: Int) : RestoreResult
    data class Failure(val reason: RestoreFailure) : RestoreResult
}

/**
 * Orchestrates the vault lifecycle over a [VaultStore]. Key hierarchy: random 256-bit DEK encrypts the payload; the DEK is
 * wrapped per slot by a KEK (PIN/passphrase via Argon2id, and/or an external [KeyWrapper] such as the Android Keystore).
 */
class VaultManager(
    private val store: VaultStore,
    private val lockoutStore: LockoutStore = InMemoryLockoutStore(),
    private val lockoutPolicy: LockoutPolicy = LockoutPolicy(),
    private val clock: VaultClock = SystemVaultClock,
    private val random: RandomSource = SecureRandomSource,
    private val kdfParams: Argon2idParams = Argon2idParams.DEFAULT,
    private val limits: Argon2idLimits = Argon2idLimits.PRODUCTION,
    private val revisionWitness: RevisionWitness = InMemoryRevisionWitness(),
) {
    private val lockout = PinLockout(lockoutStore, lockoutPolicy, clock)

    fun exists(): Boolean = store.read() != null

    /** Seconds until PIN entry is allowed again (0 = allowed). */
    fun lockoutRemainingSeconds(): Long = lockout.remainingSeconds()

    /** Creates a new vault. Never replaces an existing one ([VaultAlreadyExistsException]). */
    fun create(password: CharArray, externalWrapper: KeyWrapper? = null, autoLockTimeoutSeconds: Long = DEFAULT_AUTOLOCK_SECONDS): VaultSession {
        if (store.read() != null) throw VaultAlreadyExistsException()
        val vaultId = random.nextBytes(16)
        val dek = AesGcm.generateKey(random)
        val slots = ArrayList<SlotData>()
        slots += VaultFile.newPasswordSlot(dek, password, vaultId, kdfParams, limits, random)
        if (externalWrapper != null) slots += VaultFile.newExternalSlot(dek, externalWrapper, vaultId, random)
        val session = VaultSession(vaultId, 0, slots, dek, emptyList(), clock, autoLockTimeoutSeconds)
        persist(session, emptyList(), previous = null)
        session.markSaved(1)
        return session
    }

    /** @throws LockedOutException before any KDF work if too many failures; @throws AuthenticationFailedException on a wrong PIN. */
    fun unlockWithPassword(password: CharArray, autoLockTimeoutSeconds: Long = DEFAULT_AUTOLOCK_SECONDS): VaultSession {
        val remaining = lockout.remainingSeconds()
        if (remaining > 0) throw LockedOutException(remaining)
        val parsed = VaultFile.parse(store.read() ?: throw VaultNotFoundException(), limits)
        val slot = parsed.slot(VaultFile.SLOT_PASSWORD) ?: throw VaultFormatException()
        val dek = try {
            VaultFile.unwrapWithPassword(slot, password, parsed.vaultId, limits)
        } catch (e: AuthenticationFailedException) {
            lockout.recordFailure()
            throw e
        }
        lockout.recordSuccess()
        return open(parsed, dek, autoLockTimeoutSeconds)
    }

    /** Unlock via the external (e.g. Keystore/biometric) slot. Attempt limiting is the wrapper's job, not ours. */
    fun unlockWithKey(wrapper: KeyWrapper, autoLockTimeoutSeconds: Long = DEFAULT_AUTOLOCK_SECONDS): VaultSession {
        val parsed = VaultFile.parse(store.read() ?: throw VaultNotFoundException(), limits)
        val slot = parsed.slot(VaultFile.SLOT_EXTERNAL) ?: throw VaultFormatException()
        return open(parsed, VaultFile.unwrapWithKey(slot, wrapper, parsed.vaultId), autoLockTimeoutSeconds)
    }

    private fun open(parsed: ParsedVault, dek: ByteArray, timeout: Long): VaultSession {
        // The revision is authenticated (payload AAD), so it can be trusted once the payload decrypts; checked right after.
        val payload = try {
            AesGcm.decrypt(dek, parsed.nonce, parsed.ciphertextAndTag, parsed.aad)
        } catch (e: AuthenticationFailedException) {
            dek.fill(0)
            throw VaultFormatException() // slot opened but payload does not authenticate: corrupted/tampered vault
        }
        try {
            if (parsed.revision < revisionWitness.highestSeen()) { dek.fill(0); throw VaultRollbackException() }
            val entries = try { PayloadCodec.decode(payload) } catch (e: VaultFormatException) { dek.fill(0); throw e }
            revisionWitness.record(parsed.revision)
            return VaultSession(parsed.vaultId, parsed.revision, parsed.slots, dek, entries, clock, timeout)
        } finally { payload.fill(0) }
    }

    /** Persists the session's entries as the next revision. */
    fun save(session: VaultSession) {
        val entries = session.entries()
        persist(session, entries, previous = session.revision)
        session.markSaved(session.revision + 1)
    }

    /**
     * Replaces the credentials: fresh DEK (so an old PIN or key can no longer decrypt future saves), new PIN slot, and a new
     * external slot only if [externalWrapper] is supplied. Persists immediately.
     */
    fun rotateCredentials(session: VaultSession, newPassword: CharArray, externalWrapper: KeyWrapper? = null) {
        val entries = session.entries()
        val dek = AesGcm.generateKey(random)
        try {
            val slots = ArrayList<SlotData>()
            slots += VaultFile.newPasswordSlot(dek, newPassword, session.vaultId, kdfParams, limits, random)
            if (externalWrapper != null) slots += VaultFile.newExternalSlot(dek, externalWrapper, session.vaultId, random)
            val payload = PayloadCodec.encode(entries)
            try {
                val bytes = VaultFile.write(session.vaultId, session.revision + 1, slots, dek, payload, random)
                store.write(bytes, session.revision + 1, session.revision)
                revisionWitness.record(session.revision + 1)
            } finally { payload.fill(0) }
            session.rekey(slots, dek)
        } finally { dek.fill(0) }
    }

    /** The wrapped-DEK blob of the external (Keystore) slot, or null if none. Public information; needed to prepare the key's cipher before prompting. */
    fun externalSlotWrapped(): ByteArray? = VaultFile.parse(store.read() ?: throw VaultNotFoundException(), limits).slot(VaultFile.SLOT_EXTERNAL)?.wrapped

    /** Adds or replaces the external slot (same DEK, new revision). Nothing changes if [wrapper] or the write fails. */
    fun installExternalSlot(session: VaultSession, wrapper: KeyWrapper) {
        val entries = session.entries()
        val slot = session.withDek { dek -> VaultFile.newExternalSlot(dek, wrapper, session.vaultId, random) }
        val slots = session.slots.filter { it.type != VaultFile.SLOT_EXTERNAL } + slot
        persist(session, entries, session.revision, slots)
        session.installSlots(slots)
    }

    /** Removes the external slot; returns false if there was none. The PIN slot always remains. */
    fun removeExternalSlot(session: VaultSession): Boolean {
        val entries = session.entries()
        if (session.slots.none { it.type == VaultFile.SLOT_EXTERNAL }) return false
        val slots = session.slots.filter { it.type != VaultFile.SLOT_EXTERNAL }
        persist(session, entries, session.revision, slots)
        session.installSlots(slots)
        return true
    }

    /** Irreversibly deletes the stored vault (and resets PIN lockout). Requires a typed [WipeConfirmation]; a backup is the only way back. */
    fun wipe(@Suppress("UNUSED_PARAMETER") confirmation: WipeConfirmation) {
        store.wipe()
        lockout.recordSuccess()
        revisionWitness.reset()
    }

    /** Encrypted backup of the current entries (Argon2id + AES-256-GCM, see docs/BACKUP_FORMAT.md). */
    fun exportBackup(session: VaultSession, backupPassword: CharArray): ByteArray {
        val payload = PayloadCodec.encode(session.entries())
        try {
            return BackupCodec.encrypt(payload, backupPassword, kdfParams, limits, random)
        } finally { payload.fill(0) }
    }

    fun previewRestore(session: VaultSession, backupFile: ByteArray, backupPassword: CharArray): RestorePreviewResult {
        if (session.isLocked) return RestorePreviewResult.Failure(RestoreFailure.VAULT_LOCKED)
        return when (val decoded = decodeBackup(backupFile, backupPassword)) {
            is Decoded.Failure -> RestorePreviewResult.Failure(decoded.reason)
            is Decoded.Ok -> try {
                val current = session.entries()
                val dups = decoded.entries.count { b -> current.any { it.isSameCredentialAs(b) } }
                RestorePreviewResult.Success(RestorePreview(decoded.entries.size, decoded.entries.size - dups, dups, current.size))
            } finally { decoded.entries.forEach { it.parameters.secret.close() } }
        }
    }

    /**
     * Decrypts and validates the backup completely in memory, persists the resulting vault atomically, and only then updates
     * the session. On *any* failure the stored vault and the session are untouched.
     */
    fun restore(session: VaultSession, backupFile: ByteArray, backupPassword: CharArray, mode: RestoreMode, confirmation: RestoreConfirmation? = null): RestoreResult {
        if (session.isLocked) return RestoreResult.Failure(RestoreFailure.VAULT_LOCKED)
        if (mode == RestoreMode.REPLACE && (confirmation == null || confirmation.revision != session.revision || !confirmation.vaultId.contentEquals(session.vaultId))) {
            return RestoreResult.Failure(RestoreFailure.CONFIRMATION_REQUIRED)
        }
        val decoded = when (val d = decodeBackup(backupFile, backupPassword)) {
            is Decoded.Failure -> return RestoreResult.Failure(d.reason)
            is Decoded.Ok -> d.entries
        }
        val current = session.entries()
        val toAdd: List<VaultEntry>
        val next: List<VaultEntry>
        var skipped = 0
        if (mode == RestoreMode.REPLACE) {
            toAdd = decoded; next = decoded
        } else {
            val (accepted, duplicates) = mergeCandidates(current, decoded)
            duplicates.forEach { it.parameters.secret.close() }
            skipped = duplicates.size
            toAdd = accepted; next = current + accepted
        }
        try {
            persist(session, next, previous = session.revision)
        } catch (e: Exception) {
            decoded.forEach { it.parameters.secret.close() }
            return RestoreResult.Failure(RestoreFailure.WRITE_FAILED)
        }
        val removed = if (mode == RestoreMode.REPLACE) current.size else 0
        session.replaceEntries(next)
        session.markSaved(session.revision + 1)
        return RestoreResult.Restored(toAdd.size, skipped, removed)
    }

    /** Splits [incoming] into entries to add (ids made unique) and duplicates of existing/earlier credentials. Shared by restore-merge and imports. */
    private fun mergeCandidates(current: List<VaultEntry>, incoming: List<VaultEntry>): Pair<List<VaultEntry>, List<VaultEntry>> {
        val existingIds = current.map { it.id }.toHashSet()
        val accepted = ArrayList<VaultEntry>(); val duplicates = ArrayList<VaultEntry>()
        for (b in incoming) {
            if (current.any { it.isSameCredentialAs(b) } || accepted.any { it.isSameCredentialAs(b) }) { duplicates += b; continue }
            accepted += if (b.id in existingIds || accepted.any { it.id == b.id }) b.copy(id = UUID.randomUUID()) else b
        }
        return accepted to duplicates
    }

    /** Counts what [importEntries] would do, without changing anything. */
    fun previewImport(session: VaultSession, incoming: List<VaultEntry>): ImportPreview {
        val (accepted, duplicates) = mergeCandidates(session.entries(), incoming)
        return ImportPreview(accepted.size, duplicates.size)
    }

    /**
     * Adds third-party entries (e.g. an Aegis export) by MERGING — an import can never replace or remove existing accounts. Duplicates of existing
     * credentials are skipped. Atomic: on any failure the stored vault and the session are unchanged and nothing is closed (the caller may retry).
     * On success the added entries belong to the session and skipped duplicates have their secrets wiped.
     */
    fun importEntries(session: VaultSession, incoming: List<VaultEntry>): ImportResult {
        if (session.isLocked) return ImportResult.Failure(RestoreFailure.VAULT_LOCKED)
        val current = session.entries()
        val (accepted, duplicates) = mergeCandidates(current, incoming)
        if (accepted.isNotEmpty()) {
            try { persist(session, current + accepted, previous = session.revision) } catch (_: Exception) { return ImportResult.Failure(RestoreFailure.WRITE_FAILED) }
            session.replaceEntries(current + accepted)
            session.markSaved(session.revision + 1)
        }
        duplicates.forEach { it.parameters.secret.close() }
        return ImportResult.Imported(accepted.size, duplicates.size)
    }

    private sealed interface Decoded {
        class Ok(val entries: List<VaultEntry>) : Decoded
        class Failure(val reason: RestoreFailure) : Decoded
    }

    private fun decodeBackup(file: ByteArray, password: CharArray): Decoded =
        when (val result = BackupCodec.decrypt(file, password, limits)) {
            is BackupDecryptResult.Failure -> Decoded.Failure(
                when (result.error) {
                    BackupError.NOT_A_BACKUP -> RestoreFailure.NOT_A_BACKUP
                    BackupError.UNSUPPORTED_VERSION -> RestoreFailure.UNSUPPORTED_VERSION
                    BackupError.MALFORMED -> RestoreFailure.MALFORMED
                    BackupError.UNSUPPORTED_PARAMETERS -> RestoreFailure.UNSUPPORTED_PARAMETERS
                    BackupError.WRONG_PASSWORD_OR_TAMPERED -> RestoreFailure.WRONG_PASSWORD_OR_TAMPERED
                },
            )
            is BackupDecryptResult.Success -> try {
                Decoded.Ok(PayloadCodec.decode(result.payload))
            } catch (_: VaultFormatException) {
                Decoded.Failure(RestoreFailure.PAYLOAD_INVALID)
            } finally { result.payload.fill(0) }
        }

    private fun persist(session: VaultSession, entries: List<VaultEntry>, previous: Long?, slots: List<SlotData> = session.slots) {
        val payload = PayloadCodec.encode(entries)
        try {
            val next = (previous ?: 0L) + 1
            val bytes = session.withDek { dek -> VaultFile.write(session.vaultId, next, slots, dek, payload, random) }
            store.write(bytes, next, previous)
            revisionWitness.record(next)
        } finally { payload.fill(0) }
    }

    companion object {
        const val DEFAULT_AUTOLOCK_SECONDS: Long = 60
    }
}
