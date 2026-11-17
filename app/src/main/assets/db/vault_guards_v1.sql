-- Guard rails for the single-row encrypted vault table. Applied by VaultGuardCallback on every database open.
-- Statements are separated by marker lines (a line consisting solely of two dashes, a space and two at-signs); triggers contain semicolons, so a naive split cannot be used.
-- These protect against ACCIDENTAL replacement/deletion/rollback by application bugs. They are not a defence against an attacker with
-- direct SQL access: confidentiality comes from the vault encryption, rollback detection from the app's last-seen-revision record.
-- @@
INSERT OR IGNORE INTO vault_guard (id, wipe_armed) VALUES (1, 0);
-- @@
CREATE TRIGGER IF NOT EXISTS vault_blob_insert_guard BEFORE INSERT ON vault_blob
WHEN NEW.slot != 1 OR NEW.revision != 1 OR length(NEW.data) = 0 OR length(NEW.data_sha256) != 32
BEGIN
    SELECT RAISE(ABORT, 'invalid vault insert');
END;
-- @@
CREATE TRIGGER IF NOT EXISTS vault_blob_update_guard BEFORE UPDATE ON vault_blob
WHEN NEW.slot != OLD.slot OR NEW.revision != OLD.revision + 1 OR length(NEW.data) = 0 OR length(NEW.data_sha256) != 32
BEGIN
    SELECT RAISE(ABORT, 'vault revision must advance by exactly one');
END;
-- @@
CREATE TRIGGER IF NOT EXISTS vault_blob_delete_guard BEFORE DELETE ON vault_blob
WHEN (SELECT wipe_armed FROM vault_guard WHERE id = 1) IS NOT 1
BEGIN
    SELECT RAISE(ABORT, 'vault deletion requires an explicit wipe');
END;
-- @@
CREATE TRIGGER IF NOT EXISTS vault_guard_no_delete BEFORE DELETE ON vault_guard
BEGIN
    SELECT RAISE(ABORT, 'guard row is permanent');
END;
-- @@
CREATE TRIGGER IF NOT EXISTS vault_guard_no_extra_rows BEFORE INSERT ON vault_guard
WHEN NEW.id != 1
BEGIN
    SELECT RAISE(ABORT, 'only one guard row is allowed');
END;
