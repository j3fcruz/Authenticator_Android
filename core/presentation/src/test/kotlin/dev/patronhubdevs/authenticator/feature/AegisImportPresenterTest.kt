package dev.patronhubdevs.authenticator.feature

import dev.patronhubdevs.authenticator.core.aegis.RejectReason
import dev.patronhubdevs.authenticator.feature.backup.BackupEffect
import dev.patronhubdevs.authenticator.feature.backup.BackupPresenter
import dev.patronhubdevs.authenticator.feature.common.TextKey
import dev.patronhubdevs.authenticator.feature.importer.AegisImportPresenter
import dev.patronhubdevs.authenticator.feature.importer.AegisStep
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.io.File

/** Real Aegis-generated fixtures (core/aegis/src/test/resources/aegis, see NOTICE.md) through the whole import flow into a real vault. */
class AegisImportPresenterTest {
    private val plain = File("../aegis/src/test/resources/aegis/aegis_plain.json").readBytes()
    private val encrypted = File("../aegis/src/test/resources/aegis/aegis_encrypted.json").readBytes()

    private fun presenter(rig: Rig) = AegisImportPresenter(rig.manager, rig::provider, rig.clock, rig.runner)

    @Test
    fun encryptedExportShowsAPreviewAndImportsOnlyAfterConfirmation() {
        val rig = Rig(); rig.createVault(PIN, entry("Mine", "me", seeded(1))); val p = presenter(rig); val fx = Capture(p.effects)
        p.onFileChosen(encrypted); assertEquals(AegisStep.NEEDS_PASSWORD, p.state.value.step)
        p.setPassword("wrong"); p.submitPassword()
        assertEquals(AegisStep.NEEDS_PASSWORD, p.state.value.step); assertEquals(TextKey.AEGIS_WRONG_PASSWORD, p.state.value.message?.key)
        p.setPassword("test"); p.submitPassword()
        assertEquals(AegisStep.PREVIEW, p.state.value.step)
        val pv = p.state.value.preview!!
        assertEquals(7, pv.inFile); assertEquals(6, pv.newEntries); assertEquals(0, pv.duplicates)
        assertEquals(listOf(RejectReason.UNSUPPORTED_TYPE_STEAM), pv.rejected.map { it.reason })
        assertEquals(1, rig.session!!.entries().size, "nothing imported before confirmation")
        assertFalse(p.state.value.toString().contains("test") && p.state.value.toString().contains("password"))
        p.confirmImport()
        assertEquals(AegisStep.DONE, p.state.value.step); assertEquals(6, p.state.value.added); assertNotNull(fx.last<BackupEffect.VaultChanged>())
        rig.session!!.lock()
        val all = rig.manager.unlockWithPassword(PIN.toCharArray()).entries()
        assertEquals(7, all.size); assertTrue(all.any { it.issuer == "Mine" }, "existing account preserved")
    }

    @Test
    fun plainExportGoesStraightToPreviewAndReimportingFindsOnlyDuplicates() {
        val rig = Rig(); rig.createVault(); val p = presenter(rig)
        p.onFileChosen(plain); assertEquals(AegisStep.PREVIEW, p.state.value.step); p.confirmImport()
        assertEquals(6, rig.session!!.entries().size)
        p.onFileChosen(plain)
        assertEquals(0, p.state.value.preview!!.newEntries); assertEquals(6, p.state.value.preview!!.duplicates); assertEquals(TextKey.AEGIS_NOTHING_TO_IMPORT, p.state.value.message?.key)
        p.confirmImport(); assertEquals(AegisStep.PREVIEW, p.state.value.step, "confirm disabled when nothing is new")
    }

    @Test
    fun failedImportLeavesTheVaultUntouchedAndCancelWipes() {
        val flaky = FlakyStore(); val rig = Rig(store = flaky); rig.createVault(PIN, entry()); val p = presenter(rig)
        val before = flaky.read()!!
        p.onFileChosen(plain); flaky.failWrites = true; p.confirmImport()
        assertEquals(TextKey.RESTORE_WRITE_FAILED, p.state.value.message?.key); assertTrue(before.contentEquals(flaky.read())); assertEquals(1, rig.session!!.entries().size)
        flaky.failWrites = false; p.confirmImport(); assertEquals(7, rig.session!!.entries().size, "retry works")
        p.onFileChosen(plain); p.cancel(); assertEquals(AegisStep.IDLE, p.state.value.step)
    }

    @Test
    fun nonAegisFilesAndLockedSessionsAreRejected() {
        val rig = Rig(); val s = rig.createVault(); val p = presenter(rig)
        p.onFileChosen("hello".toByteArray()); assertEquals(TextKey.AEGIS_NOT_AEGIS, p.state.value.message?.key)
        p.onFileChosen(null); assertEquals(TextKey.AEGIS_NOT_AEGIS, p.state.value.message?.key)
        s.lock(); p.onFileChosen(plain); assertEquals(TextKey.VAULT_LOCKED, p.state.value.message?.key); assertEquals(AegisStep.IDLE, p.state.value.step)
    }

    @Test
    fun theBackupRestorePickerRecognisesAegisFiles() {
        val rig = Rig(); rig.createVault()
        val b = BackupPresenter(rig.manager, rig::provider, rig.clock, TEST_LIMITS, rig.runner)
        b.onFileChosen(encrypted); assertEquals(TextKey.BACKUP_IS_AEGIS_FILE, b.state.value.message?.key)
        b.onFileChosen("junk".toByteArray()); assertEquals(TextKey.BACKUP_NOT_A_BACKUP, b.state.value.message?.key)
    }
}
