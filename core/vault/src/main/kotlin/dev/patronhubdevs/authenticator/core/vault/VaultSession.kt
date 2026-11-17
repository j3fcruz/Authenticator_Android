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
 * An unlocked vault: holds the DEK and decrypted entries in memory. [lock] (or inactivity) wipes the DEK and closes every
 * secret; entries previously handed out become unusable by design. Mutations only change memory; call
 * [VaultManager.save] to persist. Not thread-safe.
 */
class VaultSession internal constructor(
    internal val vaultId: ByteArray,
    revision: Long,
    internal var slots: List<SlotData>,
    dek: ByteArray,
    initial: List<VaultEntry>,
    private val clock: VaultClock,
    autoLockTimeoutSeconds: Long,
) : AutoCloseable {

    private var dek: ByteArray? = dek
    private val entries = LinkedHashMap<UUID, VaultEntry>().also { map -> initial.forEach { map[it.id] = it } }
    private var lastActivity: Long = clock.monotonicSeconds

    internal var revision: Long = revision
        private set
    var isDirty: Boolean = false
        private set

    var autoLockTimeoutSeconds: Long = autoLockTimeoutSeconds
        set(value) {
            require(value >= 1) { "timeout must be at least 1 second" }
            field = value
        }

    init { this.autoLockTimeoutSeconds = autoLockTimeoutSeconds }

    /** True once locked manually or by inactivity. Checking may itself perform the lock. */
    val isLocked: Boolean
        get() {
            if (dek == null) return true
            if (clock.monotonicSeconds - lastActivity >= autoLockTimeoutSeconds) { lock(); return true }
            return false
        }

    /** Test seam: the live DEK array (to verify it is wiped on lock). */
    internal val dekReferenceForTests: ByteArray? get() = dek

    private fun requireUnlocked(): ByteArray {
        if (isLocked) throw VaultLockedException()
        lastActivity = clock.monotonicSeconds
        return dek!!
    }

    /** Resets the inactivity timer (every other call on an unlocked session also does). */
    fun touch() { requireUnlocked() }

    fun lock() {
        dek?.fill(0)
        dek = null
        entries.values.forEach { it.parameters.secret.close() }
        entries.clear()
    }

    override fun close() = lock()

    fun entries(): List<VaultEntry> { requireUnlocked(); return entries.values.toList() }

    fun get(id: UUID): VaultEntry? { requireUnlocked(); return entries[id] }

    fun add(entry: VaultEntry): AddResult {
        requireUnlocked()
        require(entry.id !in entries) { "an entry with this id already exists" }
        entries.values.firstOrNull { it.isSameCredentialAs(entry) }?.let { return AddResult.Duplicate(it.id) }
        entries[entry.id] = entry
        isDirty = true
        return AddResult.Added
    }

    fun update(entry: VaultEntry): UpdateResult {
        requireUnlocked()
        val old = entries[entry.id] ?: return UpdateResult.NotFound
        entries.values.firstOrNull { it.id != entry.id && it.isSameCredentialAs(entry) }?.let { return UpdateResult.Duplicate(it.id) }
        entries[entry.id] = entry
        if (old.parameters.secret !== entry.parameters.secret) old.parameters.secret.close()
        isDirty = true
        return UpdateResult.Updated
    }

    fun remove(id: UUID): Boolean {
        requireUnlocked()
        val removed = entries.remove(id) ?: return false
        removed.parameters.secret.close()
        isDirty = true
        return true
    }

    /** HOTP: moves the stored counter forward after a code was used. Persist with [VaultManager.save]. */
    fun advanceHotpCounter(id: UUID): VaultEntry {
        requireUnlocked()
        val entry = entries[id] ?: throw NoSuchElementException("no such entry")
        require(entry.parameters.type == OtpType.HOTP) { "not an HOTP entry" }
        return entry.copy(parameters = entry.parameters.withAdvancedCounter()).also { entries[id] = it; isDirty = true }
    }

    internal fun <R> withDek(block: (ByteArray) -> R): R = block(requireUnlocked())

    internal fun markSaved(newRevision: Long) { revision = newRevision; isDirty = false }

    /** Replaces only the key slots (same DEK) after the new header has been persisted. */
    internal fun installSlots(newSlots: List<SlotData>) {
        slots = newSlots
        markSaved(revision + 1)
    }

    /** Installs a fresh DEK and slots after credentials were rotated and persisted. */
    internal fun rekey(newSlots: List<SlotData>, newDek: ByteArray) {
        dek?.fill(0)
        dek = newDek.copyOf()
        slots = newSlots
        markSaved(revision + 1)
    }

    /** Swaps in a fully-validated, already-persisted entry list; old secrets that are not reused are wiped. */
    internal fun replaceEntries(newEntries: List<VaultEntry>) {
        val keep = newEntries.map { it.parameters.secret }
        entries.values.filter { old -> keep.none { it === old.parameters.secret } }.forEach { it.parameters.secret.close() }
        entries.clear()
        newEntries.forEach { entries[it.id] = it }
    }

    override fun toString(): String = "VaultSession(locked=${dek == null}, revision=$revision)"
}
