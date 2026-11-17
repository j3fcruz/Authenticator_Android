package dev.patronhubdevs.authenticator.core.vault

import java.io.File
import java.io.FileOutputStream
import java.nio.file.Files
import java.nio.file.StandardCopyOption

/**
 * Persistence of the *sealed* vault bytes (already encrypted; stores never see plaintext).
 * Contract of [write]: all-or-nothing, and rejected with [VaultConflictException] unless the stored revision equals
 * [expectedPreviousRevision] (null = nothing stored yet) and [newRevision] is exactly one higher (0 -> 1 for creation).
 * Phase 3 adds a Room implementation (one BLOB row, one transaction).
 */
interface VaultStore {
    fun read(): ByteArray?
    fun write(bytes: ByteArray, newRevision: Long, expectedPreviousRevision: Long?)

    /** Irreversibly deletes the stored vault. Only [VaultManager.wipe] (which demands a typed [WipeConfirmation]) should call this. */
    fun wipe()
}

/** The revision rules every [VaultStore] must enforce, exposed so non-JVM-file stores (Room, Phase 3) apply the identical contract. */
object VaultStoreContract {
    /** @throws VaultConflictException unless [current] has revision [expectedPreviousRevision] and [newRevision] is exactly one higher. */
    fun check(current: ByteArray?, newRevision: Long, expectedPreviousRevision: Long?) =
        checkRevisionContract(current, newRevision, expectedPreviousRevision)

    /** The revision stored in a sealed vault's (unauthenticated) header, or null if [sealed] is not a vault file. Never throws. */
    fun peekRevision(sealed: ByteArray): Long? = VaultFile.peekRevision(sealed)
}

internal fun checkRevisionContract(current: ByteArray?, newRevision: Long, expectedPreviousRevision: Long?) {
    val currentRevision = current?.let { VaultFile.peekRevision(it) ?: throw VaultConflictException() }
    if (currentRevision != expectedPreviousRevision || newRevision != (expectedPreviousRevision ?: 0L) + 1) throw VaultConflictException()
}

class InMemoryVaultStore : VaultStore {
    private var content: ByteArray? = null

    /** Test seam: plants arbitrary stored bytes, bypassing the revision contract. */
    @Synchronized internal fun pokeForTests(bytes: ByteArray) { content = bytes.copyOf() }

    @Synchronized override fun read(): ByteArray? = content?.copyOf()

    @Synchronized override fun write(bytes: ByteArray, newRevision: Long, expectedPreviousRevision: Long?) {
        checkRevisionContract(content, newRevision, expectedPreviousRevision)
        content = bytes.copyOf()
    }

    @Synchronized override fun wipe() { content = null }
}

/**
 * Atomic file store: write a temp file in the same directory, fsync it, then atomically rename over the target. A crash or
 * error at any point leaves the previous vault file intact. (Directory fsync is not available portably from the JVM.)
 */
class FileVaultStore(private val file: File) : VaultStore {
    /** Test seam: runs after the temp file is fully written and synced, right before the atomic rename. */
    internal var beforeCommit: (() -> Unit)? = null

    @Synchronized override fun read(): ByteArray? = if (file.exists()) Files.readAllBytes(file.toPath()) else null

    @Synchronized override fun write(bytes: ByteArray, newRevision: Long, expectedPreviousRevision: Long?) {
        checkRevisionContract(read(), newRevision, expectedPreviousRevision)
        val tmp = File(file.parentFile, file.name + ".tmp")
        try {
            FileOutputStream(tmp).use { out ->
                out.write(bytes)
                out.flush()
                out.fd.sync()
            }
            beforeCommit?.invoke()
            Files.move(tmp.toPath(), file.toPath(), StandardCopyOption.ATOMIC_MOVE)
        } finally {
            if (tmp.exists()) tmp.delete()
        }
    }

    @Synchronized override fun wipe() {
        Files.deleteIfExists(file.toPath())
        Files.deleteIfExists(File(file.parentFile, file.name + ".tmp").toPath())
    }
}

/**
 * Write-through cache of the sealed vault bytes (ciphertext only). Android's Room forbids main-thread queries; with this wrapper the
 * database is read once on a background thread ([warm]) and every later [read] is served from memory, while writes still go to the
 * delegate first and only update the cache after they succeed.
 */
class CachingVaultStore(private val delegate: VaultStore) : VaultStore {
    private var cached: ByteArray? = null
    private var warmed = false

    /** Load from the delegate (call off the main thread at startup). */
    @Synchronized fun warm() { cached = delegate.read()?.copyOf(); warmed = true }

    val isWarm: Boolean @Synchronized get() = warmed

    @Synchronized override fun read(): ByteArray? { if (!warmed) warm(); return cached?.copyOf() }

    @Synchronized override fun write(bytes: ByteArray, newRevision: Long, expectedPreviousRevision: Long?) {
        delegate.write(bytes, newRevision, expectedPreviousRevision)
        cached = bytes.copyOf(); warmed = true
    }

    @Synchronized override fun wipe() { delegate.wipe(); cached = null; warmed = true }
}

/**
 * Remembers the highest vault revision this device has opened or written, in storage separate from the vault (Android: device-key-encrypted state
 * file). Detects whole-vault rollback to an older copy. A missing record reads as 0 (first run), so an attacker who can delete app files can defeat
 * it — it raises the bar against restoring old copies, it is not a hardware monotonic counter.
 */
interface RevisionWitness {
    fun highestSeen(): Long
    fun record(revision: Long)
    fun reset()
}

class InMemoryRevisionWitness : RevisionWitness {
    private var value = 0L
    @Synchronized override fun highestSeen() = value
    @Synchronized override fun record(revision: Long) { if (revision > value) value = revision }
    @Synchronized override fun reset() { value = 0 }
}
