package dev.patronhubdevs.authenticator.core.database

import android.content.Context
import androidx.room.Database
import androidx.room.Room
import androidx.room.RoomDatabase
import java.io.File

@Database(entities = [VaultBlobEntity::class, VaultGuardEntity::class], version = PhdDatabase.VERSION, exportSchema = true)
abstract class PhdDatabase : RoomDatabase() {
    abstract fun vaultDao(): VaultDao

    companion object {
        const val VERSION = 1
        const val FILE_NAME = "vault.db"

        /**
         * The database lives in `noBackupFilesDir` (never part of any backup or device transfer, in addition to the exclusion rules)
         * and uses write-ahead logging. There is intentionally NO destructive-migration fallback.
         */
        fun create(context: Context): PhdDatabase = Room.databaseBuilder(
            context.applicationContext, PhdDatabase::class.java, File(context.noBackupFilesDir, FILE_NAME).absolutePath,
        )
            .addCallback(VaultGuardCallback(context.applicationContext))
            .addMigrations(*Migrations.ALL)
            .setJournalMode(RoomDatabase.JournalMode.WRITE_AHEAD_LOGGING)
            .build()
    }
}
