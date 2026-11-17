-- MIRROR of the DDL Room generates for schema version 1 (entities VaultBlobEntity / VaultGuardEntity).
-- Used ONLY by tools/test_vault_sql.py to exercise the guard triggers against a real SQLite engine.
-- The authoritative schema is Room's exported app/schemas/<version>.json (generated at the first real build; Room also validates it at runtime).
CREATE TABLE IF NOT EXISTS `vault_blob` (`slot` INTEGER NOT NULL, `revision` INTEGER NOT NULL, `data` BLOB NOT NULL, `data_sha256` BLOB NOT NULL, `updated_at` INTEGER NOT NULL, PRIMARY KEY(`slot`));
CREATE TABLE IF NOT EXISTS `vault_guard` (`id` INTEGER NOT NULL, `wipe_armed` INTEGER NOT NULL, PRIMARY KEY(`id`));
