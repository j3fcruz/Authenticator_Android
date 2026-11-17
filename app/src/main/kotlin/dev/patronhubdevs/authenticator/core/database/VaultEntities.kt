package dev.patronhubdevs.authenticator.core.database

import androidx.room.ColumnInfo
import androidx.room.Entity
import androidx.room.PrimaryKey

/**
 * The one and only stored vault: the SEALED vault file (see docs/VAULT_FORMAT.md) — already encrypted with AES-256-GCM.
 * No key, PIN, secret or label ever appears in a column; [data] is opaque ciphertext plus public header fields.
 * Exactly one row (slot = 1); SQL triggers (assets/db/vault_guards_v1.sql) forbid replacement, revision skips and deletion.
 */
@Entity(tableName = "vault_blob")
class VaultBlobEntity(
    @PrimaryKey @ColumnInfo(name = "slot") val slot: Int = SINGLE_SLOT,
    @ColumnInfo(name = "revision") val revision: Long,
    @ColumnInfo(name = "data", typeAffinity = ColumnInfo.BLOB) val data: ByteArray,
    /** SHA-256 of [data]: detects torn/corrupted rows before any decryption is attempted (an integrity check, not authentication). */
    @ColumnInfo(name = "data_sha256", typeAffinity = ColumnInfo.BLOB) val dataSha256: ByteArray,
    @ColumnInfo(name = "updated_at") val updatedAtEpochSeconds: Long,
) {
    companion object { const val SINGLE_SLOT = 1 }
}

/** Single permanent row; `wipe_armed` is 1 only inside the transaction of an explicit, user-confirmed wipe. */
@Entity(tableName = "vault_guard")
class VaultGuardEntity(
    @PrimaryKey @ColumnInfo(name = "id") val id: Int = 1,
    @ColumnInfo(name = "wipe_armed") val wipeArmed: Int = 0,
)
