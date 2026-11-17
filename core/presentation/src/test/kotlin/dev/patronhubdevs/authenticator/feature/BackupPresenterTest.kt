package dev.patronhubdevs.authenticator.feature

import dev.patronhubdevs.authenticator.core.backup.BackupCodec
import dev.patronhubdevs.authenticator.core.backup.BackupDecryptResult
import dev.patronhubdevs.authenticator.core.crypto.Argon2idLimits
import dev.patronhubdevs.authenticator.core.vault.RestoreMode
import dev.patronhubdevs.authenticator.feature.backup.BackupEffect
import dev.patronhubdevs.authenticator.feature.backup.BackupPresenter
import dev.patronhubdevs.authenticator.feature.backup.CreateStep
import dev.patronhubdevs.authenticator.feature.backup.RestoreStep
import dev.patronhubdevs.authenticator.feature.common.TextKey
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class BackupPresenterTest {
    private val pw = "backup-passphrase-1"

    private fun presenter(rig: Rig, limits: Argon2idLimits = TEST_LIMITS) = BackupPresenter(rig.manager, rig::provider, rig.clock, limits, rig.runner)

    private fun source(): Rig = Rig().also { it.createVault(PIN, entry("GitHub", "a", seeded(1)), entry("Bank", "b", seeded(2), favorite = true, category = "Finance")) }

    private fun exportFrom(rig: Rig): ByteArray = rig.manager.exportBackup(rig.session!!, pw.toCharArray())

    // ---------------------------------------------------------------- create

    @Test
    fun createVerifiesTheBackupOffersItForSavingAndConfirmsTheWrittenFile() {
        val rig = source(); val p = presenter(rig); val fx = Capture(p.effects)
        p.setPassword(pw); p.setConfirm(pw); p.startCreate()
        assertEquals(CreateStep.AWAITING_WRITE, p.state.value.createStep)
        val save = fx.last<BackupEffect.SaveFile>()!!
        assertEquals("patronhubdevs-backup-20231114-221320.phdbackup", save.suggestedName)
        val decrypted = BackupCodec.decrypt(save.bytes, pw.toCharArray(), TEST_LIMITS)
        assertTrue(decrypted is BackupDecryptResult.Success, "the offered file is a valid backup")
        p.onFileWritten(save.bytes.copyOf())
        assertEquals(CreateStep.DONE, p.state.value.createStep); assertEquals(TextKey.BACKUP_CREATED_VERIFIED, p.state.value.message?.key)
    }

    @Test
    fun aCorruptedOrUnreadableWriteIsReportedAsFailure() {
        val rig = source(); val p = presenter(rig); val fx = Capture(p.effects)
        p.setPassword(pw); p.setConfirm(pw); p.startCreate()
        val bytes = fx.last<BackupEffect.SaveFile>()!!.bytes
        p.onFileWritten(bytes.copyOf(bytes.size - 1))
        assertEquals(TextKey.BACKUP_WRITE_VERIFY_FAILED, p.state.value.message?.key); assertTrue(p.state.value.messageIsError); assertEquals(CreateStep.IDLE, p.state.value.createStep)
        p.startCreate(); p.onFileWritten(null); assertEquals(TextKey.BACKUP_WRITE_VERIFY_FAILED, p.state.value.message?.key)
        p.startCreate(); p.onWriteCancelled(); assertEquals(CreateStep.IDLE, p.state.value.createStep)
    }

    @Test
    fun passwordRulesAndSecrecy() {
        val rig = source(); val p = presenter(rig)
        p.setPassword("short"); p.setConfirm("short"); p.startCreate(); assertEquals(TextKey.BACKUP_PASSWORD_SHORT, p.state.value.message?.key)
        p.setPassword(pw); p.setConfirm(pw + "x"); p.startCreate(); assertEquals(TextKey.BACKUP_PASSWORD_MISMATCH, p.state.value.message?.key)
        assertFalse(p.state.value.toString().contains(pw)); assertEquals(pw.length, p.state.value.passwordLength)
        assertNotNull(p.state.value.passwordStrength)
        rig.session!!.lock(); p.setConfirm(pw); p.startCreate(); assertEquals(TextKey.VAULT_LOCKED, p.state.value.message?.key)
    }

    @Test
    fun creationRunsOffTheUiThread() {
        val deferred = DeferredRunner(); val rig = Rig(runner = deferred); rig.createVault(PIN, entry())
        val p = presenter(rig); p.setPassword(pw); p.setConfirm(pw); p.startCreate(); p.startCreate()
        assertEquals(CreateStep.WORKING, p.state.value.createStep); assertEquals(1, deferred.pending)
        deferred.flush(); assertEquals(CreateStep.AWAITING_WRITE, p.state.value.createStep)
    }

    // ---------------------------------------------------------------- restore

    @Test
    fun fileInspectionRejectsBadFilesBeforeAskingForAPassword() {
        val target = Rig(); target.createVault(PIN, entry()); val p = presenter(target)
        val good = exportFrom(source())
        p.onFileChosen(null); assertEquals(TextKey.BACKUP_NOT_A_BACKUP, p.state.value.message?.key)
        p.onFileChosen("hello".toByteArray()); assertEquals(TextKey.BACKUP_NOT_A_BACKUP, p.state.value.message?.key)
        p.onFileChosen(good.copyOf(good.size - 3)); assertEquals(TextKey.BACKUP_DAMAGED, p.state.value.message?.key)
        p.onFileChosen(good.copyOf().also { it[9] = 7 }); assertEquals(TextKey.BACKUP_UNSUPPORTED_VERSION, p.state.value.message?.key)
        p.onFileChosen(ByteArray(BackupCodec.MAX_PAYLOAD_BYTES + 4096)); assertEquals(TextKey.BACKUP_TOO_LARGE, p.state.value.message?.key)
        presenter(target, Argon2idLimits.PRODUCTION).also { it.onFileChosen(good) }.let { assertEquals(TextKey.BACKUP_UNSUPPORTED_PARAMETERS, it.state.value.message?.key, "weak KDF parameters refused") }
        assertEquals(RestoreStep.IDLE, p.state.value.restoreStep)
    }

    @Test
    fun wrongPasswordCanBeRetriedAndPreviewShowsCounts() {
        val target = Rig(); target.createVault(PIN, entry("GitHub", "a", seeded(1))); val p = presenter(target)
        p.onFileChosen(exportFrom(source())); assertEquals(RestoreStep.NEEDS_PASSWORD, p.state.value.restoreStep)
        p.setRestorePassword("wrong-password!"); p.submitRestorePassword()
        assertEquals(RestoreStep.NEEDS_PASSWORD, p.state.value.restoreStep); assertEquals(TextKey.BACKUP_WRONG_PASSWORD, p.state.value.message?.key)
        p.setRestorePassword(pw); p.submitRestorePassword()
        assertEquals(RestoreStep.PREVIEW, p.state.value.restoreStep)
        val preview = p.state.value.preview!!
        assertEquals(2, preview.entriesInBackup); assertEquals(1, preview.duplicates); assertEquals(1, preview.newEntries); assertEquals(1, preview.currentEntries)
        assertFalse(p.state.value.toString().contains(pw))
    }

    @Test
    fun mergeAddsOnlyNewAccountsAndSignalsTheDashboard() {
        val target = Rig(); target.createVault(PIN, entry("GitHub", "a", seeded(1))); val p = presenter(target); val fx = Capture(p.effects)
        p.onFileChosen(exportFrom(source())); p.setRestorePassword(pw); p.submitRestorePassword(); p.chooseMode(RestoreMode.MERGE); p.confirmMerge()
        assertEquals(RestoreStep.DONE, p.state.value.restoreStep)
        assertEquals(1, p.state.value.summary!!.added); assertEquals(1, p.state.value.summary!!.skippedDuplicates); assertEquals(0, p.state.value.summary!!.removed)
        assertNotNull(fx.last<BackupEffect.VaultChanged>())
        target.session!!.lock()
        assertEquals(setOf("GitHub", "Bank"), target.manager.unlockWithPassword(PIN.toCharArray()).entries().map { it.issuer }.toSet())
    }

    @Test
    fun replaceRequiresTheTypedPhraseAndThenReplacesEverything() {
        val target = Rig(); target.createVault(PIN, entry("Mine", "x", seeded(7)), entry("Mine2", "y", seeded(8))); val p = presenter(target)
        p.onFileChosen(exportFrom(source())); p.setRestorePassword(pw); p.submitRestorePassword(); p.chooseMode(RestoreMode.REPLACE)
        for (bad in listOf("", "replace", "REPLACE ALL", "yes")) { p.confirmReplace(bad); assertEquals(TextKey.TYPED_CONFIRMATION_MISMATCH, p.state.value.message?.key) }
        assertEquals(2, target.session!!.entries().size, "nothing replaced yet")
        p.confirmReplace(" REPLACE ")
        assertEquals(2, p.state.value.summary!!.removed); assertEquals(2, p.state.value.summary!!.added)
        assertEquals(setOf("GitHub", "Bank"), target.session!!.entries().map { it.issuer }.toSet())
    }

    @Test
    fun aFailedRestoreLeavesTheVaultUntouchedAndAllowsRetry() {
        val flaky = FlakyStore(); val target = Rig(store = flaky); target.createVault(PIN, entry("Mine", "x", seeded(7))); val p = presenter(target)
        val before = flaky.read()!!
        p.onFileChosen(exportFrom(source())); p.setRestorePassword(pw); p.submitRestorePassword()
        flaky.failWrites = true; p.confirmReplace("REPLACE")
        assertEquals(RestoreStep.PREVIEW, p.state.value.restoreStep); assertEquals(TextKey.RESTORE_WRITE_FAILED, p.state.value.message?.key)
        assertTrue(before.contentEquals(flaky.read())); assertEquals(listOf("Mine"), target.session!!.entries().map { it.issuer })
        flaky.failWrites = false; p.confirmMerge(); assertEquals(RestoreStep.DONE, p.state.value.restoreStep)
    }

    @Test
    fun tamperedBackupsAreRejectedAndCancelForgetsEverything() {
        val target = Rig(); target.createVault(PIN, entry()); val p = presenter(target)
        val bytes = exportFrom(source()); bytes[bytes.size - 5] = (bytes[bytes.size - 5].toInt() xor 1).toByte()
        p.onFileChosen(bytes); p.setRestorePassword(pw); p.submitRestorePassword()
        assertEquals(TextKey.BACKUP_WRONG_PASSWORD, p.state.value.message?.key); assertEquals(RestoreStep.NEEDS_PASSWORD, p.state.value.restoreStep)
        p.cancelRestore(); assertEquals(RestoreStep.IDLE, p.state.value.restoreStep); assertEquals(0, p.state.value.restorePasswordLength)
        p.submitRestorePassword(); assertEquals(RestoreStep.IDLE, p.state.value.restoreStep, "bytes were dropped")
        p.dispose(); assertEquals(CreateStep.IDLE, p.state.value.createStep)
    }
}
