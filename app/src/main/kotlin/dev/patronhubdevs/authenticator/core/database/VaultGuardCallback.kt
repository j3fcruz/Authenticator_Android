package dev.patronhubdevs.authenticator.core.database

import android.content.Context
import androidx.room.RoomDatabase
import androidx.sqlite.db.SupportSQLiteDatabase

/** Applies assets/db/vault_guards_v1.sql (idempotent) when the database is created and on every open, so dropped triggers are restored. */
class VaultGuardCallback(private val context: Context) : RoomDatabase.Callback() {
    override fun onCreate(db: SupportSQLiteDatabase) = applyGuards(db)

    override fun onOpen(db: SupportSQLiteDatabase) = applyGuards(db)

    private fun applyGuards(db: SupportSQLiteDatabase) {
        val script = context.assets.open(GUARDS_ASSET).bufferedReader().use { it.readText() }
        for (statement in splitStatements(script)) db.execSQL(statement)
    }

    companion object {
        const val GUARDS_ASSET = "db/vault_guards_v1.sql"
        /** A line consisting solely of the marker; text that merely mentions it (e.g. in a comment) never splits. */
        private val SEPARATOR = Regex("(?m)^-- @@[ \\t]*$")

        /** Same splitting rule as tools/test_vault_sql.py: statements are separated by marker-only lines; comment-only chunks are dropped. */
        fun splitStatements(script: String): List<String> = SEPARATOR.split(script)
            .map { it.trim() }
            .filter { chunk -> chunk.isNotEmpty() && chunk.lines().any { line -> line.isNotBlank() && !line.trimStart().startsWith("--") } }
    }
}
