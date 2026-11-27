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
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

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

/** Deterministic interception points for concurrency tests (internal; production uses [NONE]). */
internal interface VaultWriteHooks {
    fun afterSnapshot(snapshot: WriteSnapshot) {}
    fun beforeStoreWrite(snapshot: WriteSnapshot) {}
    fun afterStoreWrite(snapshot: WriteSnapshot) {}
    /** Restore only: the backup has been decrypted (slow KDF done) but nothing has been snapshotted or written yet. */
    fun afterBackupDecoded() {}
    object NONE : VaultWriteHooks
}

/**
 * Every persisting operation runs one pipeline under a single write lock: atomic snapshot (private DEK copy) → encrypt →
 * [VaultStore.write] (revision-checked, atomic) → commit to the session. See [VaultSession] for the concurrency contract.
 *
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
    private val writeLock = ReentrantLock()
    internal var hooks: VaultWriteHooks = VaultWriteHooks.NONE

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
        val session = VaultSession(vaultId, 0, slots, dek.copyOf(), emptyList(), clock, autoLockTimeoutSeconds)
        dek.fill(0)
        writeLock.withLock { session.snapshotForWrite().use { s -> session.commit(s, persist(s, previous = null)) } }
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
            return VaultSession(parsed.vaultId, parsed.revision, parsed.slots, dek.copyOf(), entries, clock, timeout)
        } finally { payload.fill(0); dek.fill(0) }
    }

    /**
     * Persists the session's entries as the next revision. Safe against a concurrent [VaultSession.lock]: if the lock wins, this throws
     * [VaultLockedException] before writing; if the snapshot was taken first, a complete, correctly encrypted revision is stored.
     */
    fun save(session: VaultSession) {
        writeLock.withLock { session.snapshotForWrite().use { s -> session.commit(s, persist(s)) } }
    }

    /**
     * Replaces the credentials: fresh DEK (so an old PIN or key can no longer decrypt future saves), new PIN slot, and a new
     * external slot only if [externalWrapper] is supplied. Persists immediately. The backup codes (if any) are re-wrapped for the new key and
     * stay valid; a recovery slot that cannot be re-wrapped (damaged) is dropped, and the codes can be regenerated.
     */
    fun rotateCredentials(session: VaultSession, newPassword: CharArray, externalWrapper: KeyWrapper? = null) {
        writeLock.withLock {
            session.snapshotForWrite().use { s ->
                val dek = AesGcm.generateKey(random)
                try {
                    val slots = ArrayList<SlotData>()
                    slots += VaultFile.newPasswordSlot(dek, newPassword, s.vaultId, kdfParams, limits, random)
                    if (externalWrapper != null) slots += VaultFile.newExternalSlot(dek, externalWrapper, s.vaultId, random)
                    carryOverRecoverySlot(s, dek)?.let { slots += it }
                    session.commit(s, writeSnapshot(s, s.revision, slots, dek), newSlots = slots, newDek = dek)
                } finally { dek.fill(0) }
            }
        }
    }

    /** The wrapped-DEK blob of the external (Keystore) slot, or null if none. Public information; needed to prepare the key's cipher before prompting. */
    fun externalSlotWrapped(): ByteArray? = VaultFile.parse(store.read() ?: throw VaultNotFoundException(), limits).slot(VaultFile.SLOT_EXTERNAL)?.wrapped

    /** Adds or replaces the external slot (same DEK, new revision). Nothing changes if [wrapper] or the write fails. */
    fun installExternalSlot(session: VaultSession, wrapper: KeyWrapper) {
        writeLock.withLock {
            session.snapshotForWrite().use { s ->
                val slot = VaultFile.newExternalSlot(s.dek, wrapper, s.vaultId, random)
                val slots = s.slots.filter { it.type != VaultFile.SLOT_EXTERNAL } + slot
                session.commit(s, writeSnapshot(s, s.revision, slots, s.dek), newSlots = slots)
            }
        }
    }

    /** Removes the external slot; returns false if there was none. The PIN slot always remains. */
    fun removeExternalSlot(session: VaultSession): Boolean = writeLock.withLock {
        session.snapshotForWrite().use { s ->
            if (s.slots.none { it.type == VaultFile.SLOT_EXTERNAL }) return@withLock false
            val slots = s.slots.filter { it.type != VaultFile.SLOT_EXTERNAL }
            session.commit(s, writeSnapshot(s, s.revision, slots, s.dek), newSlots = slots)
            true
        }
    }

    // ------------------------------------------------------------------ backup (recovery) codes

    /** How many backup codes can still be used (0 = none were created, or all are spent). Public information; works while locked. */
    fun recoveryCodesRemaining(): Int {
        val file = store.read() ?: return 0
        return try {
            VaultFile.parse(file, limits).slot(VaultFile.SLOT_RECOVERY)?.let { RecoveryCodes.remaining(it) } ?: 0
        } catch (_: VaultFormatException) { 0 }
    }

    /**
     * Creates ten NEW single-use backup codes for the open [session], replacing any earlier set (the old codes stop working). The codes are
     * returned ONCE, formatted `XXXXX-XXXXX-XXXXX-XXXXX`; the vault stores only wrapped keys, so they can never be shown again. Persists immediately.
     */
    fun generateRecoveryCodes(session: VaultSession): List<String> = writeLock.withLock {
        session.snapshotForWrite().use { s ->
            val generated = RecoveryCodes.generate(s.dek, s.vaultId, random)
            val slots = s.slots.filter { it.type != VaultFile.SLOT_RECOVERY } + generated.slot
            session.commit(s, writeSnapshot(s, s.revision, slots, s.dek), newSlots = slots)
            generated.codes
        }
    }

    /**
     * Checks a backup code WITHOUT changing anything. Shares the PIN lockout (a wrong code counts as a failed attempt; a right one resets it).
     * @throws LockedOutException @throws RecoveryNotAvailableException @throws AuthenticationFailedException wrong, malformed or already used code.
     */
    fun verifyRecoveryCode(code: CharArray) {
        val (parsed, slot) = recoverySlotOrThrow()
        openRecovery(parsed, slot, code).wipe()
    }

    /**
     * Gets back into a vault whose PIN is forgotten: opens it with a backup [code], and in ONE atomic write replaces the credentials with
     * [newPassword] (fresh vault key, biometric slot removed) and spends the code. The other codes stay valid. Nothing changes if anything fails.
     * @throws LockedOutException @throws RecoveryNotAvailableException @throws AuthenticationFailedException wrong, malformed or already used code.
     */
    fun recoverWithCode(code: CharArray, newPassword: CharArray, autoLockTimeoutSeconds: Long = DEFAULT_AUTOLOCK_SECONDS): VaultSession {
        val (parsed, slot) = recoverySlotOrThrow()
        val opened = openRecovery(parsed, slot, code)
        try {
            val session = open(parsed, opened.dek.copyOf(), autoLockTimeoutSeconds)
            try {
                writeLock.withLock {
                    session.snapshotForWrite().use { s ->
                        val newDek = AesGcm.generateKey(random)
                        try {
                            val slots = ArrayList<SlotData>()
                            slots += VaultFile.newPasswordSlot(newDek, newPassword, s.vaultId, kdfParams, limits, random)
                            s.slots.firstOrNull { it.type == VaultFile.SLOT_RECOVERY }
                                ?.let { RecoveryCodes.rewrap(it, opened.rk, newDek, s.vaultId, opened.index, random) }
                                ?.let { slots += it }
                            session.commit(s, writeSnapshot(s, s.revision, slots, newDek), newSlots = slots, newDek = newDek)
                        } finally { newDek.fill(0) }
                    }
                }
            } catch (e: Exception) {
                session.lock()
                throw e
            }
            return session
        } finally { opened.wipe() }
    }

    private fun recoverySlotOrThrow(): Pair<ParsedVault, SlotData> {
        val remaining = lockout.remainingSeconds()
        if (remaining > 0) throw LockedOutException(remaining)
        val parsed = VaultFile.parse(store.read() ?: throw VaultNotFoundException(), limits)
        return parsed to (parsed.slot(VaultFile.SLOT_RECOVERY) ?: throw RecoveryNotAvailableException())
    }

    private fun openRecovery(parsed: ParsedVault, slot: SlotData, code: CharArray): RecoveryCodes.Opened {
        val opened = try {
            RecoveryCodes.open(slot, code, parsed.vaultId)
        } catch (e: AuthenticationFailedException) {
            lockout.recordFailure()
            throw e
        }
        lockout.recordSuccess()
        return opened
    }

    /** The recovery slot re-wrapped for [newDek] using the old key held by [s]; null if there is none, or it is damaged (codes are then lost). */
    private fun carryOverRecoverySlot(s: WriteSnapshot, newDek: ByteArray): SlotData? {
        val old = s.slots.firstOrNull { it.type == VaultFile.SLOT_RECOVERY } ?: return null
        return try {
            val rk = RecoveryCodes.recoveryKey(old, s.dek, s.vaultId)
            try { RecoveryCodes.rewrap(old, rk, newDek, s.vaultId, null, random) } finally { rk.fill(0) }
        } catch (_: AuthenticationFailedException) {
            null
        } catch (_: VaultFormatException) {
            null
        }
    }

    /** Irreversibly deletes the stored vault (and resets PIN lockout). Requires a typed [WipeConfirmation]; a backup is the only way back. */
    fun wipe(@Suppress("UNUSED_PARAMETER") confirmation: WipeConfirmation) {
        store.wipe()
        lockout.recordSuccess()
        revisionWitness.reset()
    }

    /** Encrypted backup of the current entries (Argon2id + AES-256-GCM, see docs/BACKUP_FORMAT.md). */
    fun exportBackup(session: VaultSession, backupPassword: CharArray): ByteArray =
        // Atomic snapshot; the slow KDF then runs on private copies, so a concurrent lock cannot corrupt the backup.
        session.snapshotForWrite().use { s -> BackupCodec.encrypt(s.payload, backupPassword, kdfParams, limits, random) }

    fun previewRestore(session: VaultSession, backupFile: ByteArray, backupPassword: CharArray): RestorePreviewResult {
        if (session.isLocked) return RestorePreviewResult.Failure(RestoreFailure.VAULT_LOCKED)
        return when (val decoded = decodeBackup(backupFile, backupPassword)) {
            is Decoded.Failure -> RestorePreviewResult.Failure(decoded.reason)
            is Decoded.Ok -> try {
                session.read { current ->
                    val dups = decoded.entries.count { b -> current.any { it.isSameCredentialAs(b) } }
                    RestorePreviewResult.Success(RestorePreview(decoded.entries.size, decoded.entries.size - dups, dups, current.size))
                }
            } catch (_: VaultLockedException) {
                RestorePreviewResult.Failure(RestoreFailure.VAULT_LOCKED)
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
        hooks.afterBackupDecoded()
        return writeLock.withLock {
            // Re-checked under the write lock: a save that happened after the preview invalidates a REPLACE confirmation.
            if (mode == RestoreMode.REPLACE && confirmation!!.revision != session.revision) {
                decoded.forEach { it.parameters.secret.close() }
                return@withLock RestoreResult.Failure(RestoreFailure.CONFIRMATION_REQUIRED)
            }
            var toAdd: List<VaultEntry> = emptyList(); var duplicates: List<VaultEntry> = emptyList(); var removed = 0
            val snapshot = try {
                session.snapshotForWrite { current ->
                    if (mode == RestoreMode.REPLACE) { toAdd = decoded; removed = current.size; decoded }
                    else { val (a, d) = mergeCandidates(current, decoded); toAdd = a; duplicates = d; current + a }
                }
            } catch (_: VaultLockedException) {
                decoded.forEach { it.parameters.secret.close() }
                return@withLock RestoreResult.Failure(RestoreFailure.VAULT_LOCKED)
            }
            snapshot.use { s ->
                val next = try { persist(s) } catch (_: Exception) {
                    decoded.forEach { it.parameters.secret.close() }
                    return@withLock RestoreResult.Failure(RestoreFailure.WRITE_FAILED)
                }
                duplicates.forEach { it.parameters.secret.close() }
                // Locked meanwhile: the restore IS stored (the next unlock shows it); the locked session must not take ownership, so wipe.
                if (!session.commit(s, next, newEntries = s.entries)) toAdd.forEach { it.parameters.secret.close() }
                RestoreResult.Restored(toAdd.size, duplicates.size, removed)
            }
        }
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
    fun previewImport(session: VaultSession, incoming: List<VaultEntry>): ImportPreview =
        session.read { current -> mergeCandidates(current, incoming).let { (a, d) -> ImportPreview(a.size, d.size) } }

    /**
     * Adds third-party entries (e.g. an Aegis export) by MERGING — an import can never replace or remove existing accounts. Duplicates of existing
     * credentials are skipped. Atomic: on any failure the stored vault and the session are unchanged and nothing is closed (the caller may retry).
     * On success the added entries belong to the session and skipped duplicates have their secrets wiped.
     */
    fun importEntries(session: VaultSession, incoming: List<VaultEntry>): ImportResult {
        if (session.isLocked) return ImportResult.Failure(RestoreFailure.VAULT_LOCKED)
        return writeLock.withLock {
            var accepted: List<VaultEntry> = emptyList(); var duplicates: List<VaultEntry> = emptyList()
            val snapshot = try {
                session.snapshotForWrite { current -> mergeCandidates(current, incoming).let { (a, d) -> accepted = a; duplicates = d; current + a } }
            } catch (_: VaultLockedException) { return@withLock ImportResult.Failure(RestoreFailure.VAULT_LOCKED) }
            snapshot.use { s ->
                if (accepted.isNotEmpty()) {
                    val next = try { persist(s) } catch (_: Exception) { return@withLock ImportResult.Failure(RestoreFailure.WRITE_FAILED) }
                    if (!session.commit(s, next, newEntries = s.entries)) accepted.forEach { it.parameters.secret.close() }
                }
                duplicates.forEach { it.parameters.secret.close() }
                ImportResult.Imported(accepted.size, duplicates.size)
            }
        }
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

    /** Writes [s] with its own slots and DEK copy as revision `previous + 1`. */
    private fun persist(s: WriteSnapshot, previous: Long? = s.revision): Long = writeSnapshot(s, previous, s.slots, s.dek)

    private fun writeSnapshot(s: WriteSnapshot, previous: Long?, slots: List<SlotData>, dek: ByteArray): Long {
        check(writeLock.isHeldByCurrentThread) { "vault writes must hold the write lock" }
        hooks.afterSnapshot(s)
        requireUsableKey(dek)
        val next = (previous ?: 0L) + 1
        val bytes = VaultFile.write(s.vaultId, next, slots, dek, s.payload, random)
        hooks.beforeStoreWrite(s)
        store.write(bytes, next, previous)
        revisionWitness.record(next)
        hooks.afterStoreWrite(s)
        return next
    }

    companion object {
        const val DEFAULT_AUTOLOCK_SECONDS: Long = 60

        /** Defence in depth: never encrypt under a wiped (all-zero) or malformed key. */
        internal fun requireUsableKey(dek: ByteArray) {
            check(dek.size == 32) { "DEK must be 256 bits" }
            var acc = 0
            for (b in dek) acc = acc or b.toInt()
            check(acc != 0) { "refusing to encrypt with a wiped (all-zero) key" }
        }
    }
}
