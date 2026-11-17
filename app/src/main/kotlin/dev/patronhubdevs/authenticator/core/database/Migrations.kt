package dev.patronhubdevs.authenticator.core.database

import androidx.room.migration.Migration

/**
 * Schema migrations, one per version bump, in order (`ALL.size == PhdDatabase.VERSION - 1` is asserted by an instrumented test).
 *
 * Version 1 is the first schema, so there is nothing to migrate yet.
 *
 * NEVER call `fallbackToDestructiveMigration()` anywhere: on a schema mismatch Room would silently DROP the tables and the
 * encrypted vault with them. A missing migration must fail loudly instead. (tools/manifest-audit enforces this in CI.)
 * Every future migration must keep the `vault_blob` row byte-for-byte and re-assert the triggers in assets/db/.
 */
object Migrations {
    val ALL: Array<Migration> = emptyArray()
}
