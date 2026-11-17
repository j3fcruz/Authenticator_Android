package dev.patronhubdevs.authenticator.core.database

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query

@Dao
interface VaultDao {
    @Query("SELECT * FROM vault_blob WHERE slot = 1")
    fun get(): VaultBlobEntity?

    /** ABORT on conflict: inserting while a vault exists fails instead of replacing it. */
    @Insert(onConflict = OnConflictStrategy.ABORT)
    fun insert(entity: VaultBlobEntity)

    /** Optimistic concurrency: affects 0 rows unless the stored revision is exactly [expectedRevision]. */
    @Query("UPDATE vault_blob SET revision = :newRevision, data = :data, data_sha256 = :sha256, updated_at = :updatedAt WHERE slot = 1 AND revision = :expectedRevision")
    fun updateIfRevision(newRevision: Long, data: ByteArray, sha256: ByteArray, updatedAt: Long, expectedRevision: Long): Int

    @Query("UPDATE vault_guard SET wipe_armed = :armed WHERE id = 1")
    fun setWipeArmed(armed: Int): Int

    @Query("DELETE FROM vault_blob")
    fun deleteAll(): Int

    @Query("SELECT COUNT(*) FROM vault_blob")
    fun count(): Int
}
