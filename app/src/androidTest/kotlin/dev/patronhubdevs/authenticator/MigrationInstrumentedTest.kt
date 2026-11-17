package dev.patronhubdevs.authenticator

import androidx.room.testing.MigrationTestHelper
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import dev.patronhubdevs.authenticator.core.database.Migrations
import dev.patronhubdevs.authenticator.core.database.PhdDatabase
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Status: WRITTEN, BLOCKED. Schema version 1 is the first schema, so there is no migration to execute yet. These tests (a) validate that the
 * entities match the exported schema and (b) enforce the invariant that every future version bump ships a contiguous migration.
 * When version 2 is introduced, add a test that creates a v1 database containing a sealed vault row, migrates, and asserts the row is byte-identical.
 */
@RunWith(AndroidJUnit4::class)
class MigrationInstrumentedTest {
    @get:Rule
    val helper = MigrationTestHelper(InstrumentationRegistry.getInstrumentation(), PhdDatabase::class.java)

    @Test
    fun currentVersionMatchesTheExportedSchema() {
        helper.createDatabase("migration-test", PhdDatabase.VERSION).close()
        helper.runMigrationsAndValidate("migration-test", PhdDatabase.VERSION, true, *Migrations.ALL).close()
    }

    @Test
    fun everyVersionBumpHasExactlyOneContiguousMigration() {
        assertEquals("one migration per version bump", PhdDatabase.VERSION - 1, Migrations.ALL.size)
        Migrations.ALL.forEachIndexed { i, m ->
            assertEquals(i + 1, m.startVersion)
            assertEquals(i + 2, m.endVersion)
        }
    }
}
