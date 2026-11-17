package dev.patronhubdevs.authenticator.core.database

import androidx.sqlite.db.SupportSQLiteDatabase
import dev.patronhubdevs.authenticator.core.vault.VaultStoreContract
import java.security.MessageDigest

/** The database is damaged or no longer has its guard rails. Detail-free; NEVER triggers automatic deletion — the user decides (restore a backup / wipe). */
class DatabaseIntegrityException(val problem: Problem) : Exception("vault database integrity check failed: ${problem.name}") {
    enum class Problem { SQLITE_INTEGRITY, TRIGGERS_MISSING, GUARD_ROW_MISSING, ROW_CHECKSUM, ROW_REVISION_MISMATCH, ROW_COUNT }
}

object DatabaseIntegrity {
    /** Must match the trigger names in assets/db/vault_guards_v1.sql (a Python test keeps the two in sync). */
    val REQUIRED_TRIGGERS: Set<String> = setOf(
        "vault_blob_insert_guard", "vault_blob_update_guard", "vault_blob_delete_guard", "vault_guard_no_delete", "vault_guard_no_extra_rows",
    )

    /** Run after the database opened (guards re-applied) and before the UI offers unlock. @throws DatabaseIntegrityException */
    fun verify(db: SupportSQLiteDatabase) {
        db.query("PRAGMA integrity_check").use { c ->
            val rows = ArrayList<String>()
            while (c.moveToNext()) rows += c.getString(0)
            if (rows != listOf("ok")) throw DatabaseIntegrityException(DatabaseIntegrityException.Problem.SQLITE_INTEGRITY)
        }
        val triggers = HashSet<String>()
        db.query("SELECT name FROM sqlite_master WHERE type = 'trigger'").use { c -> while (c.moveToNext()) triggers += c.getString(0) }
        if (!triggers.containsAll(REQUIRED_TRIGGERS)) throw DatabaseIntegrityException(DatabaseIntegrityException.Problem.TRIGGERS_MISSING)

        db.query("SELECT COUNT(*) FROM vault_guard WHERE id = 1").use { c ->
            if (!c.moveToFirst() || c.getInt(0) != 1) throw DatabaseIntegrityException(DatabaseIntegrityException.Problem.GUARD_ROW_MISSING)
        }
        db.query("SELECT COUNT(*) FROM vault_blob").use { c ->
            if (!c.moveToFirst() || c.getInt(0) > 1) throw DatabaseIntegrityException(DatabaseIntegrityException.Problem.ROW_COUNT)
        }
        db.query("SELECT revision, data, data_sha256 FROM vault_blob WHERE slot = 1").use { c ->
            if (c.moveToFirst()) checkRow(c.getLong(0), c.getBlob(1), c.getBlob(2))
        }
    }

    /** Checks one stored row: checksum matches and the column revision equals the revision inside the sealed header. */
    fun checkRow(revision: Long, data: ByteArray, sha256: ByteArray) {
        if (!MessageDigest.isEqual(sha256(data), sha256)) throw DatabaseIntegrityException(DatabaseIntegrityException.Problem.ROW_CHECKSUM)
        val headerRevision = VaultStoreContract.peekRevision(data)
        if (headerRevision != revision) throw DatabaseIntegrityException(DatabaseIntegrityException.Problem.ROW_REVISION_MISMATCH)
    }

    fun sha256(data: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(data)
}
