#!/usr/bin/env python3
"""Real-SQLite verification of the vault table guards (Room itself cannot run here: no Android SDK / Maven access).

What is exercised against an actual SQLite engine (python3 stdlib `sqlite3`):
  * the PRODUCTION guard script app/src/main/assets/db/vault_guards_v1.sql, split exactly like VaultGuardCallback.splitStatements
  * the PRODUCTION DAO SQL, extracted from VaultDao.kt (not re-typed)
  * transactions / rollback, journal modes DELETE and WAL, process termination (SIGKILL) mid-transaction and after commit,
    file corruption detection, idempotent re-application of the guards, and trigger-name consistency with DatabaseIntegrity.kt.
What is NOT exercised: Room code generation, RoomVaultStore, Android's SQLite build (needs a device/emulator).
"""
import hashlib, os, re, sqlite3, subprocess, sys, tempfile, textwrap, time, unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
GUARDS = os.path.join(ROOT, "app/src/main/assets/db/vault_guards_v1.sql")
TABLES = os.path.join(ROOT, "tools/sql/vault_tables_v1.sql")
DAO = os.path.join(ROOT, "app/src/main/kotlin/dev/patronhubdevs/authenticator/core/database/VaultDao.kt")
INTEGRITY = os.path.join(ROOT, "app/src/main/kotlin/dev/patronhubdevs/authenticator/core/database/DatabaseIntegrity.kt")
CALLBACK = os.path.join(ROOT, "app/src/main/kotlin/dev/patronhubdevs/authenticator/core/database/VaultGuardCallback.kt")


def read(path):
    with open(path) as fh:
        return fh.read()


def split_statements(script: str):
    """Mirror of VaultGuardCallback.splitStatements."""
    out = []
    for chunk in re.split(r"(?m)^-- @@[ \t]*$", script):
        chunk = chunk.strip()
        if chunk and any(l.strip() and not l.strip().startswith("--") for l in chunk.splitlines()):
            out.append(chunk)
    return out


def dao_queries():
    """{function name: sql} parsed from the Kotlin DAO so the test runs the production SQL."""
    text = read(DAO)
    found = {}
    for m in re.finditer(r'@Query\("([^"]+)"\)\s*fun\s+(\w+)', text):
        found[m.group(2)] = m.group(1)
    return found


Q = dao_queries()
HEADER_MAGIC = b"PHDVAULT"


def sealed(revision: int, filler: int = 100) -> bytes:
    """A blob shaped like a sealed vault header (magic, version, vaultId, revision) followed by filler."""
    return HEADER_MAGIC + (1).to_bytes(2, "big") + bytes(16) + revision.to_bytes(8, "big") + bytes(filler)


def sha(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def open_db(path, journal="WAL"):
    conn = sqlite3.connect(path, isolation_level=None)  # explicit transaction control
    conn.execute(f"PRAGMA journal_mode={journal}")
    conn.executescript(read(TABLES))
    for stmt in split_statements(read(GUARDS)):
        conn.execute(stmt)
    return conn


def insert_vault(conn, revision=1, data=None, digest=None, slot=1):
    data = sealed(revision) if data is None else data
    conn.execute("INSERT INTO vault_blob (slot, revision, data, data_sha256, updated_at) VALUES (?,?,?,?,?)",
                 (slot, revision, data, sha(data) if digest is None else digest, 1700000000))


def update_vault(conn, new_rev, expected_rev, data=None):
    data = sealed(new_rev) if data is None else data
    cur = conn.execute(Q["updateIfRevision"], {"newRevision": new_rev, "data": data, "sha256": sha(data), "updatedAt": 1700000001, "expectedRevision": expected_rev})
    return cur.rowcount


def revision(conn):
    row = conn.execute("SELECT revision FROM vault_blob WHERE slot = 1").fetchone()
    return None if row is None else row[0]


class GuardTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="phd-sql-")
        self.path = os.path.join(self.dir, "vault.db")
        self.conn = open_db(self.path)

    def tearDown(self):
        self.conn.close()

    # ---- source consistency
    def test_dao_queries_were_found(self):
        for name in ("get", "updateIfRevision", "setWipeArmed", "deleteAll", "count"):
            self.assertIn(name, Q, f"DAO query {name} not parsed")

    def test_required_trigger_names_match_the_kotlin_integrity_check(self):
        in_kotlin = set(re.findall(r'"(vault_[a-z_]+)"', re.search(r"REQUIRED_TRIGGERS.*?\)\n", read(INTEGRITY), re.S).group(0)))
        in_sql = set(re.findall(r"CREATE TRIGGER IF NOT EXISTS (\w+)", read(GUARDS)))
        self.assertEqual(in_kotlin, in_sql)
        names = {r[0] for r in self.conn.execute("SELECT name FROM sqlite_master WHERE type='trigger'")}
        self.assertEqual(names, in_sql)

    def test_splitting_rule_matches_the_kotlin_callback(self):
        # the Kotlin source must use the same separator and the same comment-only filter
        with open(CALLBACK) as fh:
            k = fh.read()
        self.assertIn('Regex("(?m)^-- @@[ \\\\t]*$")', k)
        self.assertEqual(len(split_statements(read(GUARDS))), 6)

    # ---- creation / replacement
    def test_first_insert_succeeds_and_second_vault_cannot_replace_it(self):
        insert_vault(self.conn)
        with self.assertRaises(sqlite3.IntegrityError):
            insert_vault(self.conn)  # primary key
        with self.assertRaisesRegex(sqlite3.IntegrityError, "invalid vault insert"):
            insert_vault(self.conn, slot=2)
        self.assertEqual(revision(self.conn), 1)

    def test_insert_validation(self):
        with self.assertRaisesRegex(sqlite3.IntegrityError, "invalid vault insert"):
            insert_vault(self.conn, revision=2)               # a new vault starts at revision 1
        with self.assertRaisesRegex(sqlite3.IntegrityError, "invalid vault insert"):
            insert_vault(self.conn, data=b"")                 # empty blob
        with self.assertRaisesRegex(sqlite3.IntegrityError, "invalid vault insert"):
            insert_vault(self.conn, digest=b"short")          # checksum must be 32 bytes
        self.assertIsNone(revision(self.conn))

    # ---- updates / revision monotonicity
    def test_update_advances_exactly_one_revision(self):
        insert_vault(self.conn)
        self.assertEqual(update_vault(self.conn, 2, 1), 1)
        self.assertEqual(revision(self.conn), 2)
        self.assertEqual(update_vault(self.conn, 3, 2), 1)
        self.assertEqual(revision(self.conn), 3)

    def test_stale_expected_revision_affects_zero_rows(self):
        insert_vault(self.conn)
        update_vault(self.conn, 2, 1)
        self.assertEqual(update_vault(self.conn, 2, 1), 0, "optimistic concurrency: second writer from revision 1 loses")
        self.assertEqual(revision(self.conn), 2)

    def test_skipping_repeating_or_rolling_back_revisions_is_refused_by_the_trigger(self):
        insert_vault(self.conn)
        update_vault(self.conn, 2, 1)
        for bad in (4, 2, 1, 0):
            with self.assertRaisesRegex(sqlite3.IntegrityError, "advance by exactly one"):
                update_vault(self.conn, bad, 2)
        self.assertEqual(revision(self.conn), 2)

    def test_update_cannot_move_slot_or_empty_the_blob(self):
        insert_vault(self.conn)
        with self.assertRaises(sqlite3.IntegrityError):
            self.conn.execute("UPDATE vault_blob SET slot = 2, revision = 2 WHERE slot = 1")
        with self.assertRaises(sqlite3.IntegrityError):
            self.conn.execute("UPDATE vault_blob SET data = x'', revision = 2 WHERE slot = 1")
        with self.assertRaises(sqlite3.IntegrityError):
            self.conn.execute("UPDATE vault_blob SET data_sha256 = x'00', revision = 2 WHERE slot = 1")
        self.assertEqual(revision(self.conn), 1)

    # ---- deletion / wipe
    def test_delete_requires_the_explicit_wipe_arm_and_is_disarmed_afterwards(self):
        insert_vault(self.conn)
        with self.assertRaisesRegex(sqlite3.IntegrityError, "explicit wipe"):
            self.conn.execute(Q["deleteAll"])
        self.assertEqual(self.conn.execute(Q["count"]).fetchone()[0], 1)
        self.conn.execute("BEGIN")                              # what RoomVaultStore.wipe() does in one transaction
        self.conn.execute(Q["setWipeArmed"], {"armed": 1})
        self.conn.execute(Q["deleteAll"])
        self.conn.execute(Q["setWipeArmed"], {"armed": 0})
        self.conn.execute("COMMIT")
        self.assertEqual(self.conn.execute(Q["count"]).fetchone()[0], 0)
        self.assertEqual(self.conn.execute("SELECT wipe_armed FROM vault_guard").fetchone()[0], 0)
        insert_vault(self.conn)                                  # a fresh vault can be created again
        with self.assertRaises(sqlite3.IntegrityError):
            self.conn.execute(Q["deleteAll"])                    # and is protected again

    def test_a_failed_wipe_transaction_leaves_the_vault_and_the_guard_intact(self):
        insert_vault(self.conn)
        self.conn.execute("BEGIN")
        self.conn.execute(Q["setWipeArmed"], {"armed": 1})
        self.conn.execute(Q["deleteAll"])
        self.conn.execute("ROLLBACK")                           # e.g. crash/exception before commit
        self.assertEqual(revision(self.conn), 1)
        self.assertEqual(self.conn.execute("SELECT wipe_armed FROM vault_guard").fetchone()[0], 0)

    def test_guard_row_is_permanent_and_unique(self):
        with self.assertRaisesRegex(sqlite3.IntegrityError, "permanent"):
            self.conn.execute("DELETE FROM vault_guard")
        with self.assertRaisesRegex(sqlite3.IntegrityError, "only one guard row"):
            self.conn.execute("INSERT INTO vault_guard (id, wipe_armed) VALUES (2, 1)")

    # ---- transactions
    def test_multi_statement_transaction_rolls_back_atomically(self):
        insert_vault(self.conn)
        self.conn.execute("BEGIN")
        update_vault(self.conn, 2, 1)
        with self.assertRaises(sqlite3.IntegrityError):
            update_vault(self.conn, 9, 2)                       # violates the guard inside the same transaction
        self.conn.execute("ROLLBACK")
        self.assertEqual(revision(self.conn), 1, "the first update inside the failed transaction must be undone too")

    def test_guards_are_idempotent_and_restore_dropped_triggers(self):
        insert_vault(self.conn)
        for _ in range(3):
            for stmt in split_statements(read(GUARDS)):
                self.conn.execute(stmt)
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM vault_guard").fetchone()[0], 1)
        self.assertEqual(revision(self.conn), 1)
        self.conn.execute("DROP TRIGGER vault_blob_delete_guard")      # simulate tampering / bug
        self.conn.execute(Q["deleteAll"])                              # unguarded now
        insert_vault(self.conn)
        for stmt in split_statements(read(GUARDS)):             # what onOpen does
            self.conn.execute(stmt)
        with self.assertRaises(sqlite3.IntegrityError):
            self.conn.execute(Q["deleteAll"])


class JournalModeTests(unittest.TestCase):
    def test_guards_hold_in_both_journal_modes(self):
        for mode in ("DELETE", "WAL"):
            with self.subTest(mode=mode):
                d = tempfile.mkdtemp(prefix="phd-sql-")
                conn = open_db(os.path.join(d, "v.db"), journal=mode)
                insert_vault(conn)
                self.assertEqual(update_vault(conn, 2, 1), 1)
                with self.assertRaises(sqlite3.IntegrityError):
                    update_vault(conn, 5, 2)
                self.assertEqual(conn.execute("PRAGMA integrity_check").fetchall(), [("ok",)])
                conn.close()


CHILD = textwrap.dedent('''
    import sys, os, sqlite3, time, hashlib
    sys.path.insert(0, {tools!r})
    import test_vault_sql as t
    path, mode, journal = sys.argv[1], sys.argv[2], sys.argv[3]
    conn = t.open_db(path, journal=journal)
    if mode == "before-commit":
        conn.execute("BEGIN")
        t.update_vault(conn, 2, 1, data=t.sealed(2, filler=200000))   # large write so pages are spilled to the journal/WAL
        print("READY", flush=True); time.sleep(600)
    elif mode == "after-commit":
        t.update_vault(conn, 2, 1, data=t.sealed(2, filler=200000))   # autocommit: durable once this returns
        print("DONE", flush=True); time.sleep(600)
''')


class ProcessKillTests(unittest.TestCase):
    """SIGKILL a real process while it is inside a transaction / right after commit; reopen and inspect."""

    def run_child(self, journal, mode, marker):
        d = tempfile.mkdtemp(prefix="phd-kill-")
        path = os.path.join(d, "vault.db")
        conn = open_db(path, journal=journal)
        insert_vault(conn)
        conn.close()
        script = os.path.join(d, "child.py")
        with open(script, "w") as fh:
            fh.write(CHILD.format(tools=os.path.join(ROOT, "tools")))
        proc = subprocess.Popen([sys.executable, script, path, mode, journal], stdout=subprocess.PIPE, text=True)
        self.addCleanup(proc.stdout.close)
        line = proc.stdout.readline().strip()
        self.assertEqual(line, marker, f"child did not reach {marker}")
        proc.kill()  # SIGKILL on POSIX, TerminateProcess on Windows: no cleanup code runs in the child
        proc.wait(timeout=30)
        self.assertNotEqual(proc.returncode, 0, "child must have been killed, not exited")
        return path

    def test_kill_before_commit_keeps_the_old_revision_intact(self):
        for journal in ("DELETE", "WAL"):
            with self.subTest(journal=journal):
                path = self.run_child(journal, "before-commit", "READY")
                conn = sqlite3.connect(path)
                self.assertEqual(conn.execute("PRAGMA integrity_check").fetchall(), [("ok",)])
                row = conn.execute("SELECT revision, length(data) FROM vault_blob").fetchone()
                self.assertEqual(row, (1, len(sealed(1))), "uncommitted transaction must vanish completely")
                conn.close()

    def test_kill_after_commit_keeps_the_new_revision(self):
        for journal in ("DELETE", "WAL"):
            with self.subTest(journal=journal):
                path = self.run_child(journal, "after-commit", "DONE")
                conn = sqlite3.connect(path)
                self.assertEqual(conn.execute("PRAGMA integrity_check").fetchall(), [("ok",)])
                row = conn.execute("SELECT revision, data, data_sha256 FROM vault_blob").fetchone()
                self.assertEqual(row[0], 2)
                self.assertEqual(sha(row[1]), row[2], "stored checksum matches the committed blob")
                conn.close()


class CorruptionTests(unittest.TestCase):
    def make(self):
        d = tempfile.mkdtemp(prefix="phd-corrupt-")
        path = os.path.join(d, "v.db")
        conn = open_db(path, journal="DELETE")
        insert_vault(conn, data=sealed(1, filler=20000))
        conn.close()
        return path

    def check_detected(self, path):
        try:
            conn = sqlite3.connect(path)
            result = conn.execute("PRAGMA integrity_check").fetchall()
            conn.close()
            return result != [("ok",)]
        except sqlite3.DatabaseError:
            return True

    def test_truncated_database_is_detected(self):
        path = self.make()
        size = os.path.getsize(path)
        with open(path, "r+b") as f:
            f.truncate(size // 2)
        self.assertTrue(self.check_detected(path))

    def test_overwritten_header_is_detected(self):
        path = self.make()
        with open(path, "r+b") as f:
            f.seek(0); f.write(b"NOT A SQLITE DB!")
        self.assertTrue(self.check_detected(path))

    def test_blob_bit_rot_is_caught_by_the_row_checksum(self):
        path = self.make()
        conn = sqlite3.connect(path)
        data, digest = conn.execute("SELECT data, data_sha256 FROM vault_blob").fetchone()
        conn.close()
        with open(path, "rb") as fh:
            raw = fh.read()
        at = raw.find(data[:40])
        self.assertGreater(at, 0)
        flipped = bytearray(raw); flipped[at + 100] ^= 0x01        # SQLite itself does not checksum page content...
        with open(path, "wb") as fh:
            fh.write(bytes(flipped))
        conn = sqlite3.connect(path)
        self.assertEqual(conn.execute("PRAGMA integrity_check").fetchall(), [("ok",)], "structure still valid")
        data2, digest2 = conn.execute("SELECT data, data_sha256 FROM vault_blob").fetchone()
        conn.close()
        self.assertNotEqual(sha(data2), digest2, "...so the data_sha256 column is what catches silent corruption (DatabaseIntegrity.checkRow)")


if __name__ == "__main__":
    print("sqlite3 library version:", sqlite3.sqlite_version)
    unittest.main(verbosity=2)
