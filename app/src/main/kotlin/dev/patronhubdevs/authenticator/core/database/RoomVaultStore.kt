package dev.patronhubdevs.authenticator.core.database

import android.database.sqlite.SQLiteConstraintException
import dev.patronhubdevs.authenticator.core.vault.SystemVaultClock
import dev.patronhubdevs.authenticator.core.vault.VaultClock
import dev.patronhubdevs.authenticator.core.vault.VaultConflictException
import dev.patronhubdevs.authenticator.core.vault.VaultStore
import dev.patronhubdevs.authenticator.core.vault.VaultStoreContract

/**
 * Production [VaultStore] on Room/SQLite. Stores only the sealed (encrypted) vault. Every write is one transaction that applies the
 * same revision contract as the pure-Kotlin stores ([VaultStoreContract]) *and* is backed by SQL triggers, so an application bug
 * cannot replace, skip, roll back or delete the vault. Any failure rolls the whole transaction back.
 */
class RoomVaultStore(private val database: PhdDatabase, private val clock: VaultClock = SystemVaultClock) : VaultStore {
    private val dao get() = database.vaultDao()

    override fun read(): ByteArray? {
        val row = dao.get() ?: return null
        DatabaseIntegrity.checkRow(row.revision, row.data, row.dataSha256) // refuse torn/corrupted rows before decryption is attempted
        return row.data
    }

    override fun write(bytes: ByteArray, newRevision: Long, expectedPreviousRevision: Long?) {
        try {
            database.runInTransaction(Runnable {
                val current = dao.get()
                VaultStoreContract.check(current?.data, newRevision, expectedPreviousRevision)
                val sha = DatabaseIntegrity.sha256(bytes)
                if (current == null) {
                    dao.insert(VaultBlobEntity(revision = newRevision, data = bytes, dataSha256 = sha, updatedAtEpochSeconds = clock.epochSeconds))
                } else if (dao.updateIfRevision(newRevision, bytes, sha, clock.epochSeconds, expectedPreviousRevision!!) != 1) {
                    throw VaultConflictException()
                }
            })
        } catch (_: SQLiteConstraintException) { // trigger or primary-key violation = the guard rails refused the write
            throw VaultConflictException()
        }
    }

    /** Irreversible. The trigger allows deletion only while `wipe_armed = 1`, which exists only inside this transaction. */
    override fun wipe() {
        database.runInTransaction(Runnable {
            dao.setWipeArmed(1)
            dao.deleteAll()
            dao.setWipeArmed(0)
        })
    }
}
