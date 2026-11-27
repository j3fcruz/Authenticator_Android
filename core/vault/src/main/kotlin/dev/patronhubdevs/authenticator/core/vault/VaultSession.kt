package dev.patronhubdevs.authenticator.core.vault

import dev.patronhubdevs.authenticator.core.otp.OtpType
import java.util.UUID

sealed interface AddResult {
    data object Added : AddResult
    /** The same credential is already stored (labels are ignored); nothing was changed. */
    data class Duplicate(val existingId: UUID) : AddResult
}

sealed interface UpdateResult {
    data object Updated : UpdateResult
    data object NotFound : UpdateResult
    data class Duplicate(val existingId: UUID) : UpdateResult
}

/**
 * Everything one write needs, captured ATOMICALLY while the session was unlocked: the encoded payload and a PRIVATE copy of the DEK.
 * [VaultSession.lock] can never zero these copies, so a concurrent lock can never produce a vault encrypted under a wiped key.
 * The owner must [close] it (wipes the payload and the DEK copy) — always use `use { }`.
 */
internal class WriteSnapshot(
    val vaultId: ByteArray,
    val revision: Long,
    val slots: List<SlotData>,
    val entries: List<VaultEntry>,
    val payload: ByteArray,
    val dek: ByteArray,
    val mutationCount: Long,
) : AutoCloseable {
    override fun close() { payload.fill(0); dek.fill(0) }
    override fun toString() = "WriteSnapshot(revision=$revision)"
}

/**
 * An unlocked vault: holds the DEK and decrypted entries in memory. [lock] (or inactivity) wipes the DEK and closes every secret; entries
 * previously handed out become unusable by design. Mutations only change memory; call [VaultManager.save] to persist.
 *
 * ## Concurrency contract (enforced)
 * * Every method is safe to call from any thread: all state is guarded by one monitor.
 * * [lock] never waits for a running save/restore/import. It wipes the session key immediately; an operation already in flight keeps
 *   working on its own [WriteSnapshot] (private payload + DEK copy) and either commits a complete, correctly encrypted revision or nothing.
 *   A commit that arrives after [lock] updates only the stored vault, never the locked session.
 * * An operation that starts after [lock] is rejected with [VaultLockedException] before anything is written.
 * * Persisting operations are serialised by [VaultManager] (snapshot → encrypt → store → commit), so revisions are strictly sequential and
 *   a newer revision is never overwritten.
 * * Edits made while a write is in flight are kept in memory and leave the session dirty, so the next save persists them.
 */
class VaultSession internal constructor(
    internal val vaultId: ByteArray,
    revision: Long,
    slots: List<SlotData>,
    dek: ByteArray,
    initial: List<VaultEntry>,
    private val clock: VaultClock,
    autoLockTimeoutSeconds: Long,
) : AutoCloseable {

    private val monitor = Any()
    private var dek: ByteArray? = dek
    private val entries = LinkedHashMap<UUID, VaultEntry>().also { map -> initial.forEach { map[it.id] = it } }
    private var lastActivity: Long = clock.monotonicSeconds
    private var mutationCount: Long = 0

    internal var slots: List<SlotData> = slots
        get() = synchronized(monitor) { field }
        private set

    internal var revision: Long = revision
        get() = synchronized(monitor) { field }
        private set

    var isDirty: Boolean = false
        get() = synchronized(monitor) { field }
        private set

    var autoLockTimeoutSeconds: Long = autoLockTimeoutSeconds
        set(value) {
            require(value >= 1) { "timeout must be at least 1 second" }
            synchronized(monitor) { field = value }
        }

    init { this.autoLockTimeoutSeconds = autoLockTimeoutSeconds }

    /** True once locked manually or by inactivity. Checking may itself perform the lock. */
    val isLocked: Boolean
        get() = synchronized(monitor) {
            if (dek == null) return true
            if (clock.monotonicSeconds - lastActivity >= autoLockTimeoutSeconds) { lockLocked(); return true }
            false
        }

    /** Test seam: the live DEK array (to verify it is wiped on lock). */
    internal val dekReferenceForTests: ByteArray? get() = synchronized(monitor) { dek }

    // Must be called while holding [monitor].
    private fun requireUnlocked(): ByteArray {
        if (isLocked) throw VaultLockedException()
        lastActivity = clock.monotonicSeconds
        return dek!!
    }

    /** Resets the inactivity timer (every other call on an unlocked session also does). */
    fun touch() { synchronized(monitor) { requireUnlocked() } }

    /** Wipes the key and every secret immediately. Never blocks on a running operation (see the class contract). */
    fun lock() { synchronized(monitor) { lockLocked() } }

    private fun lockLocked() {
        dek?.fill(0)
        dek = null
        entries.values.forEach { it.parameters.secret.close() }
        entries.clear()
    }

    override fun close() = lock()

    fun entries(): List<VaultEntry> = synchronized(monitor) { requireUnlocked(); entries.values.toList() }

    fun get(id: UUID): VaultEntry? = synchronized(monitor) { requireUnlocked(); entries[id] }

    fun add(entry: VaultEntry): AddResult = synchronized(monitor) {
        requireUnlocked()
        require(entry.id !in entries) { "an entry with this id already exists" }
        entries.values.firstOrNull { it.isSameCredentialAs(entry) }?.let { return AddResult.Duplicate(it.id) }
        entries[entry.id] = entry
        changed()
        AddResult.Added
    }

    fun update(entry: VaultEntry): UpdateResult = synchronized(monitor) {
        requireUnlocked()
        val old = entries[entry.id] ?: return UpdateResult.NotFound
        entries.values.firstOrNull { it.id != entry.id && it.isSameCredentialAs(entry) }?.let { return UpdateResult.Duplicate(it.id) }
        entries[entry.id] = entry
        if (old.parameters.secret !== entry.parameters.secret) old.parameters.secret.close()
        changed()
        UpdateResult.Updated
    }

    fun remove(id: UUID): Boolean = synchronized(monitor) {
        requireUnlocked()
        val removed = entries.remove(id) ?: return false
        removed.parameters.secret.close()
        changed()
        true
    }

    /** HOTP: moves the stored counter forward after a code was used. Persist with [VaultManager.save]. */
    fun advanceHotpCounter(id: UUID): VaultEntry = synchronized(monitor) {
        requireUnlocked()
        val entry = entries[id] ?: throw NoSuchElementException("no such entry")
        require(entry.parameters.type == OtpType.HOTP) { "not an HOTP entry" }
        entry.copy(parameters = entry.parameters.withAdvancedCounter()).also { entries[id] = it; changed() }
    }

    private fun changed() { isDirty = true; mutationCount++ }

    /** Runs [block] on a consistent view of the entries while holding the monitor (lock() waits only for this short read). */
    internal fun <R> read(block: (List<VaultEntry>) -> R): R = synchronized(monitor) { requireUnlocked(); block(entries.values.toList()) }

    /**
     * Atomically captures what a write needs. [transform] (run under the monitor; keep it fast and pure) derives the entry list to persist from
     * the current one. @throws VaultLockedException if locked — nothing has been written at that point.
     */
    internal fun snapshotForWrite(transform: (List<VaultEntry>) -> List<VaultEntry> = { it }): WriteSnapshot = synchronized(monitor) {
        val key = requireUnlocked()
        val next = transform(entries.values.toList())
        WriteSnapshot(vaultId, revision, slots, next, PayloadCodec.encode(next), key.copyOf(), mutationCount)
    }

    /**
     * Applies a write that is already durably stored as [newRevision]. Returns false and changes nothing if the session was locked meanwhile
     * (the stored vault is complete and consistent either way).
     */
    internal fun commit(
        snapshot: WriteSnapshot,
        newRevision: Long,
        newEntries: List<VaultEntry>? = null,
        newSlots: List<SlotData>? = null,
        newDek: ByteArray? = null,
    ): Boolean = synchronized(monitor) {
        val current = dek ?: return false
        check(revision == snapshot.revision) { "writes are serialised; revision moved underneath a write" }
        val editedMeanwhile = mutationCount != snapshot.mutationCount
        if (newEntries != null) {
            // Additions made while the write was in flight are kept (still dirty -> persisted by the next save).
            val persistedIds = snapshot.entries.map { it.id }.toHashSet()
            val lateAdditions = if (editedMeanwhile) entries.values.filter { it.id !in persistedIds } else emptyList()
            replaceEntriesLocked(newEntries + lateAdditions.filter { late -> newEntries.none { it.id == late.id } })
        }
        if (newSlots != null) slots = newSlots
        if (newDek != null) { current.fill(0); dek = newDek.copyOf() }
        revision = newRevision
        if (!editedMeanwhile) isDirty = false
        true
    }

    private fun replaceEntriesLocked(newEntries: List<VaultEntry>) {
        val keep = newEntries.map { it.parameters.secret }
        entries.values.filter { old -> keep.none { it === old.parameters.secret } }.forEach { it.parameters.secret.close() }
        entries.clear()
        newEntries.forEach { entries[it.id] = it }
    }

    override fun toString(): String = synchronized(monitor) { "VaultSession(locked=${dek == null}, revision=$revision)" }
}
