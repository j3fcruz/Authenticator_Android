package dev.patronhubdevs.authenticator

import android.content.Context
import androidx.room.Room
import androidx.sqlite.db.SupportSQLiteDatabase
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import dev.patronhubdevs.authenticator.core.crypto.Argon2idLimits
import dev.patronhubdevs.authenticator.core.crypto.Argon2idParams
import dev.patronhubdevs.authenticator.core.database.DatabaseIntegrity
import dev.patronhubdevs.authenticator.core.database.DatabaseIntegrityException
import dev.patronhubdevs.authenticator.core.database.PhdDatabase
import dev.patronhubdevs.authenticator.core.database.RoomVaultStore
import dev.patronhubdevs.authenticator.core.database.VaultGuardCallback
import dev.patronhubdevs.authenticator.core.vault.VaultAlreadyExistsException
import dev.patronhubdevs.authenticator.core.vault.VaultConflictException
import dev.patronhubdevs.authenticator.core.vault.VaultManager
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File

/**
 * Production Room persistence on a real device SQLite. Status here: WRITTEN, BLOCKED (no Android SDK / device).
 * The same trigger SQL and DAO queries are verified against a real SQLite engine by tools/test_vault_sql.py (TESTED).
 */
@RunWith(AndroidJUnit4::class)
class RoomVaultStoreInstrumentedTest {
    private val context: Context = InstrumentationRegistry.getInstrumentation().targetContext
    private lateinit var dbFile: File
    private var db: PhdDatabase? = null

    private fun open(): PhdDatabase = Room.databaseBuilder(context, PhdDatabase::class.java, dbFile.absolutePath)
        .addCallback(VaultGuardCallback(context)).build().also { db = it }

    private fun manager(store: RoomVaultStore) = VaultManager(store, kdfParams = Argon2idParams(64, 1, 1), limits = Argon2idLimits(8, 4096, 1, 10, 1, 8))

    @Before fun setUp() { dbFile = File(context.cacheDir, "test-vault-${System.nanoTime()}.db") }

    @After fun tearDown() { db?.close(); listOf("", "-wal", "-shm", "-journal").forEach { File(dbFile.path + it).delete() } }

    @Test
    fun createSaveReopenKeepsTheVaultAcrossProcessRestartsOfTheDatabase() {
        val m1 = manager(RoomVaultStore(open()))
        m1.create("246810".toCharArray()).lock()
        db!!.close()
        val m2 = manager(RoomVaultStore(open())) // brand-new Room instance over the same file
        assertTrue(m2.exists())
        assertEquals(0, m2.unlockWithPassword("246810".toCharArray()).entries().size)
    }

    @Test
    fun creatingASecondVaultNeverReplacesTheFirst() {
        val store = RoomVaultStore(open())
        val m = manager(store)
        m.create("246810".toCharArray()).lock()
        val before = store.read()!!
        assertThrows(VaultAlreadyExistsException::class.java) { m.create("another-pin".toCharArray()) }
        assertArrayEquals(before, store.read())
    }

    @Test
    fun revisionContractIsEnforcedAndStaleWritesRejected() {
        val store = RoomVaultStore(open())
        val m = manager(store)
        val session = m.create("246810".toCharArray())
        val rev1 = store.read()!!
        m.save(session); m.save(session) // revision 3
        assertThrows(VaultConflictException::class.java) { store.write(rev1, 2, 1) }
        assertThrows(VaultConflictException::class.java) { store.write(rev1, 5, 3) }
        assertThrows(VaultConflictException::class.java) { store.write(rev1, 1, null) }
    }

    @Test
    fun aFailingTransactionRollsBackEveryChange() {
        val database = open()
        val store = RoomVaultStore(database)
        val m = manager(store)
        val session = m.create("246810".toCharArray())
        val before = store.read()!!
        runCatching {
            database.runInTransaction(Runnable {
                val dao = database.vaultDao()
                val current = dao.get()!!
                val next = DatabaseIntegrity.sha256(byteArrayOf(1))
                dao.updateIfRevision(2, byteArrayOf(1, 2, 3), next, 0, current.revision)
                throw IllegalStateException("simulated failure after the update, before commit")
            })
        }
        assertArrayEquals("the first statement must be rolled back with the failed transaction", before, store.read())
        m.save(session) // and the store is still fully usable
        assertEquals(2L, database.vaultDao().get()!!.revision)
    }

    @Test
    fun guardTriggersRefuseDirectTamperingAndDeletion() {
        val database = open()
        manager(RoomVaultStore(database)).create("246810".toCharArray()).lock()
        val sql = database.openHelper.writableDatabase
        assertThrows(android.database.sqlite.SQLiteConstraintException::class.java) { sql.execSQL("DELETE FROM vault_blob") }
        assertThrows(android.database.sqlite.SQLiteConstraintException::class.java) { sql.execSQL("UPDATE vault_blob SET revision = 7") }
        assertEquals(1, database.vaultDao().count())
    }

    @Test
    fun wipeIsExplicitAndAllowsACleanStart() {
        val database = open()
        val store = RoomVaultStore(database)
        val m = manager(store)
        m.create("246810".toCharArray()).lock()
        store.wipe()
        assertNull(store.read())
        assertFalse(m.exists())
        m.create("135790".toCharArray()).lock()
        assertThrows(android.database.sqlite.SQLiteConstraintException::class.java) { database.openHelper.writableDatabase.execSQL("DELETE FROM vault_blob") }
    }

    @Test
    fun integrityCheckPassesOnAHealthyDatabaseAndDetectsMissingTriggers() {
        val database = open()
        manager(RoomVaultStore(database)).create("246810".toCharArray()).lock()
        val sql: SupportSQLiteDatabase = database.openHelper.writableDatabase
        DatabaseIntegrity.verify(sql)
        sql.execSQL("DROP TRIGGER vault_blob_delete_guard")
        val e = assertThrows(DatabaseIntegrityException::class.java) { DatabaseIntegrity.verify(sql) }
        assertEquals(DatabaseIntegrityException.Problem.TRIGGERS_MISSING, e.problem)
        database.close()
        DatabaseIntegrity.verify(open().openHelper.writableDatabase) // onOpen re-applied the guards
    }

    @Test
    fun aRowWithAWrongChecksumIsRefusedBeforeDecryption() {
        val database = open()
        val store = RoomVaultStore(database)
        manager(store).create("246810".toCharArray()).lock()
        database.openHelper.writableDatabase.execSQL("UPDATE vault_blob SET data_sha256 = zeroblob(32)")
        val e = assertThrows(DatabaseIntegrityException::class.java) { store.read() }
        assertEquals(DatabaseIntegrityException.Problem.ROW_CHECKSUM, e.problem)
    }

    @Test
    fun theDatabaseStoresOnlyCiphertext() {
        val database = open()
        val m = manager(RoomVaultStore(database))
        val s = m.create("246810".toCharArray())
        s.add(dev.patronhubdevs.authenticator.core.vault.VaultEntry(
            java.util.UUID.randomUUID(), "DistinctiveIssuerName", "marker.account@example.org",
            dev.patronhubdevs.authenticator.core.otp.OtpParameters(dev.patronhubdevs.authenticator.core.otp.OtpType.TOTP, dev.patronhubdevs.authenticator.core.otp.OtpSecret.fromBytes(ByteArray(20) { 0x41 })),
            createdAtEpochSeconds = 1,
        ))
        m.save(s); s.lock(); database.close()
        val raw = listOf("", "-wal").map { File(dbFile.path + it) }.filter { it.exists() }.joinToString("") { String(it.readBytes(), Charsets.ISO_8859_1) }
        for (needle in listOf("DistinctiveIssuerName", "marker.account", "246810", "AAAAAAAA")) assertEquals("database file leaks '$needle'", -1, raw.indexOf(needle))
        assertNotNull(raw)
    }
}
