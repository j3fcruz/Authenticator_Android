package dev.patronhubdevs.authenticator.feature

import com.google.zxing.BarcodeFormat
import com.google.zxing.EncodeHintType
import com.google.zxing.qrcode.QRCodeWriter
import com.google.zxing.qrcode.decoder.ErrorCorrectionLevel
import dev.patronhubdevs.authenticator.core.auth.AppLockTracker
import dev.patronhubdevs.authenticator.core.backup.BackupCodec
import dev.patronhubdevs.authenticator.core.backup.BackupInspection
import dev.patronhubdevs.authenticator.feature.backup.BackupPresenter
import dev.patronhubdevs.authenticator.feature.backup.BackupSaveFlow
import dev.patronhubdevs.authenticator.feature.backup.CreateStep
import dev.patronhubdevs.authenticator.feature.backup.RestoreStep
import dev.patronhubdevs.authenticator.feature.common.PickerCoordinator
import dev.patronhubdevs.authenticator.feature.common.PickerKind
import dev.patronhubdevs.authenticator.feature.common.TextKey
import dev.patronhubdevs.authenticator.feature.importer.AegisImportPresenter
import dev.patronhubdevs.authenticator.feature.importer.AegisStep
import dev.patronhubdevs.authenticator.feature.scanner.ScannerPresenter
import dev.patronhubdevs.authenticator.feature.settings.AppSettings
import dev.patronhubdevs.authenticator.feature.settings.InMemorySettingsStore
import dev.patronhubdevs.authenticator.feature.settings.SettingsPresenter
import dev.patronhubdevs.authenticator.feature.settings.ThemeMode
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.io.File

/**
 * F-01 regression suite. [FakeDevice] reproduces exactly what AppLockObserver does on Android (a full-screen system picker stops the app →
 * onStop → lock decision; returning → timer/onStart → lock decision) using the real [AppLockTracker] and [PickerCoordinator], with a fake clock.
 */
class ExternalPickerFlowTest {
    private class FakeDevice(rig: Rig) {
        val clock = rig.clock
        val tracker = AppLockTracker(clock, backgroundTimeoutSeconds = 0)
        val pickers = PickerCoordinator(tracker::expectExternalActivity, tracker::externalActivityFinished)
        val documents = LinkedHashMap<String, ByteArray>()
        var locks = 0
        val lockVault: () -> Unit = { locks++; rig.session?.lock() }

        /** The app launches a picker; the picker covers the app. */
        fun open(kind: PickerKind) { pickers.beforeLaunch(kind); tracker.onBackgrounded(); if (tracker.secondsUntilLockDue() == 0L) lockVault() }
        /** The user spends [seconds] in the picker, then the app comes back and the result is delivered. */
        fun back(kind: PickerKind, uri: String?, seconds: Long = 5) {
            clock.mono += seconds
            if (tracker.secondsUntilLockDue() == 0L) lockVault()   // AppLockObserver's delayed lock timer
            if (tracker.onForegrounded()) lockVault()               // AppLockObserver.onStart
            pickers.onResult(kind, uri)
        }
        fun leaveAppGenuinely(seconds: Long = 1) { tracker.onBackgrounded(); if (tracker.secondsUntilLockDue() == 0L) lockVault(); clock.mono += seconds; if (tracker.onForegrounded()) lockVault() }
        fun screenOff() { tracker.onScreenOff(); lockVault() }
        /** CreateDocument: the picker creates an EMPTY document as soon as the user confirms a name. */
        fun pickerCreates(name: String) = "content://docs/$name".also { documents[it] = ByteArray(0) }
        fun cleanOrphans() = pickers.takeOrphans().forEach { if (it.kind.createsDocument) documents.remove(it.uri) }
    }

    private val pw = "correct horse battery"
    private fun backupPresenter(rig: Rig) = BackupPresenter(rig.manager, rig::provider, rig.clock, TEST_LIMITS, rig.runner)
    private fun saveHandler(p: BackupPresenter, d: FakeDevice, rig: Rig): (String?) -> Unit = { uri ->
        BackupSaveFlow.onLocationChosen(p, uri, rig.runner, write = { u, b -> d.documents[u] = b.copyOf(); d.documents[u] }, delete = { d.documents.remove(it) })
    }

    @Test
    fun pickerLaunchDoesNotLockAndBackupExportWritesAVerifiedFile() {
        val rig = Rig(); rig.createVault(PIN, entry("GitHub", "me", seeded(1))); val d = FakeDevice(rig); val p = backupPresenter(rig)
        d.pickers.register(PickerKind.CREATE_BACKUP, saveHandler(p, d, rig))
        p.setPassword(pw); p.setConfirm(pw); p.startCreate()
        d.open(PickerKind.CREATE_BACKUP)
        assertFalse(rig.session!!.isLocked, "opening the picker is not leaving the app")
        d.back(PickerKind.CREATE_BACKUP, d.pickerCreates("backup.phdbackup"), seconds = 30)
        assertEquals(0, d.locks); assertFalse(rig.session!!.isLocked)
        assertEquals(CreateStep.DONE, p.state.value.createStep); assertEquals(TextKey.BACKUP_CREATED_VERIFIED, p.state.value.message?.key)
        val file = d.documents.values.single()
        assertTrue(BackupCodec.inspect(file, TEST_LIMITS) is BackupInspection.Valid, "a complete, valid backup was written")
    }

    @Test
    fun pickerCancellationCreatesNothingAndDoesNotLock() {
        val rig = Rig(); rig.createVault(); val d = FakeDevice(rig); val p = backupPresenter(rig)
        d.pickers.register(PickerKind.CREATE_BACKUP, saveHandler(p, d, rig))
        p.setPassword(pw); p.setConfirm(pw); p.startCreate()
        d.open(PickerKind.CREATE_BACKUP); d.back(PickerKind.CREATE_BACKUP, null)
        assertTrue(d.documents.isEmpty()); assertEquals(CreateStep.IDLE, p.state.value.createStep); assertEquals(0, d.locks)
        assertNull(p.bytesToWrite(), "the cancelled export was wiped")
    }

    @Test
    fun aGenuineBackgroundTransitionStillLocksImmediately() {
        val rig = Rig(); rig.createVault(); val d = FakeDevice(rig)
        d.leaveAppGenuinely(); assertTrue(rig.session!!.isLocked); assertTrue(d.locks >= 1, "locked at onStop (and again, idempotently, at onStart)")
        // and a picker grace used once does not leak into the next genuine background period
        val rig2 = Rig(); rig2.createVault(); val d2 = FakeDevice(rig2)
        d2.open(PickerKind.OPEN_BACKUP); d2.back(PickerKind.OPEN_BACKUP, null)
        assertFalse(rig2.session!!.isLocked)
        d2.leaveAppGenuinely(); assertTrue(rig2.session!!.isLocked)
    }

    @Test
    fun stayingInThePickerPastTheGraceLocksAndTheEmptyDocumentIsRemoved() {
        val rig = Rig(); rig.createVault(); val d = FakeDevice(rig); val p = backupPresenter(rig)
        val handler = saveHandler(p, d, rig); d.pickers.register(PickerKind.CREATE_BACKUP, handler)
        p.setPassword(pw); p.setConfirm(pw); p.startCreate()
        d.open(PickerKind.CREATE_BACKUP)
        // The vault locks when the grace ends; the lock tears the screen down (presenter disposed, handler unregistered) before the result arrives.
        d.clock.mono += AppLockTracker.DEFAULT_EXTERNAL_ACTIVITY_GRACE_SECONDS
        if (d.tracker.secondsUntilLockDue() == 0L) { d.lockVault(); p.dispose(); d.pickers.unregister(PickerKind.CREATE_BACKUP, handler) }
        assertTrue(rig.session!!.isLocked, "the vault is never left unlocked indefinitely")
        d.back(PickerKind.CREATE_BACKUP, d.pickerCreates("late.phdbackup"), seconds = 1)
        d.cleanOrphans()
        assertTrue(d.documents.isEmpty(), "no empty backup file survives")
    }

    @Test
    fun screenOffDuringThePickerLocksAndALostExportRemovesTheDocument() {
        val rig = Rig(); rig.createVault(); val d = FakeDevice(rig); val p = backupPresenter(rig)
        d.pickers.register(PickerKind.CREATE_BACKUP, saveHandler(p, d, rig))
        p.setPassword(pw); p.setConfirm(pw); p.startCreate()
        d.open(PickerKind.CREATE_BACKUP)
        d.screenOff(); assertTrue(rig.session!!.isLocked)
        p.onWriteCancelled() // robustness case: the screen is still registered but its export no longer exists
        d.back(PickerKind.CREATE_BACKUP, d.pickerCreates("x.phdbackup"))
        assertTrue(d.documents.isEmpty()); assertEquals(TextKey.BACKUP_INTERRUPTED, p.state.value.message?.key)
    }

    @Test
    fun aFailedWriteOrAMismatchingReadBackDeletesTheDocument() {
        for (mode in listOf("throws", "short", "null")) {
            val rig = Rig(); rig.createVault(); val d = FakeDevice(rig); val p = backupPresenter(rig)
            d.pickers.register(PickerKind.CREATE_BACKUP) { uri ->
                BackupSaveFlow.onLocationChosen(p, uri, rig.runner, write = { u, b ->
                    when (mode) { "throws" -> throw java.io.IOException("disk full"); "short" -> { d.documents[u] = b.copyOf(b.size - 1); d.documents[u] }; else -> null }
                }, delete = { d.documents.remove(it) })
            }
            p.setPassword(pw); p.setConfirm(pw); p.startCreate()
            d.open(PickerKind.CREATE_BACKUP); d.back(PickerKind.CREATE_BACKUP, d.pickerCreates("b.phdbackup"))
            assertTrue(d.documents.isEmpty(), mode); assertEquals(TextKey.BACKUP_WRITE_VERIFY_FAILED, p.state.value.message?.key, mode)
        }
    }

    @Test
    fun backupImportThroughThePicker() {
        val source = Rig(); source.createVault(PIN, entry("Old", "phone", seeded(7)))
        val exported = source.manager.exportBackup(source.session!!, pw.toCharArray())
        val rig = Rig(); rig.createVault(); val d = FakeDevice(rig); val p = backupPresenter(rig)
        d.documents["content://docs/old.phdbackup"] = exported
        d.pickers.register(PickerKind.OPEN_BACKUP) { uri -> p.onFileChosen(uri?.let { d.documents[it] }) }
        d.open(PickerKind.OPEN_BACKUP); d.back(PickerKind.OPEN_BACKUP, "content://docs/old.phdbackup", seconds = 40)
        assertFalse(rig.session!!.isLocked)
        assertEquals(RestoreStep.NEEDS_PASSWORD, p.state.value.restoreStep)
        p.setRestorePassword(pw); p.submitRestorePassword(); p.confirmMerge()
        assertEquals(1, rig.session!!.entries().size)
    }

    @Test
    fun aegisImportThroughThePicker() {
        val rig = Rig(); rig.createVault(); val d = FakeDevice(rig)
        val p = AegisImportPresenter(rig.manager, rig::provider, rig.clock, rig.runner)
        d.documents["content://docs/aegis.json"] = File("../aegis/src/test/resources/aegis/aegis_encrypted.json").readBytes()
        d.pickers.register(PickerKind.OPEN_AEGIS) { uri -> p.onFileChosen(uri?.let { d.documents[it] }) }
        d.open(PickerKind.OPEN_AEGIS); d.back(PickerKind.OPEN_AEGIS, "content://docs/aegis.json")
        assertEquals(AegisStep.NEEDS_PASSWORD, p.state.value.step)
        p.setPassword("test"); p.submitPassword(); p.confirmImport()
        assertEquals(6, rig.session!!.entries().size); assertEquals(0, d.locks)
    }

    @Test
    fun scanFromImageThroughThePicker() {
        val rig = Rig(); rig.createVault(); val d = FakeDevice(rig); val scanner = ScannerPresenter(rig.inbox, rig.clock)
        val (px, w, h) = qrArgb("otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP&issuer=Example")
        d.pickers.register(PickerKind.OPEN_IMAGE) { uri -> if (uri != null) scanner.onImage(px, w, h) }
        d.open(PickerKind.OPEN_IMAGE); d.back(PickerKind.OPEN_IMAGE, "content://media/qr.png", seconds = 20)
        assertTrue(scanner.state.value.finished, "the QR from the image was accepted"); assertFalse(rig.session!!.isLocked)
    }

    @Test
    fun processRecreationWithPendingActivityResults() {
        // New process: a fresh coordinator; the result is delivered before (or without) the screen registering again.
        val rig = Rig(); rig.createVault(); val d = FakeDevice(rig)
        d.pickers.onResult(PickerKind.OPEN_BACKUP, "content://docs/a.phdbackup")
        var delivered: String? = null
        d.pickers.register(PickerKind.OPEN_BACKUP) { delivered = it }
        assertEquals("content://docs/a.phdbackup", delivered, "buffered result reaches the re-registered screen")
        // The backup screen never comes back (vault is locked after process death): the created empty document is removed.
        val created = d.pickerCreates("after-death.phdbackup")
        d.pickers.onResult(PickerKind.CREATE_BACKUP, created)
        d.cleanOrphans()
        assertFalse(d.documents.containsKey(created))
        assertTrue(d.pickers.takeOrphans().isEmpty())
    }

    @Test
    fun staleHandlersDoNotUnregisterNewerOnes() {
        val c = PickerCoordinator({}, {})
        val old: (String?) -> Unit = {}; var got: String? = null; val new: (String?) -> Unit = { got = it }
        c.register(PickerKind.OPEN_IMAGE, old); c.register(PickerKind.OPEN_IMAGE, new); c.unregister(PickerKind.OPEN_IMAGE, old)
        c.onResult(PickerKind.OPEN_IMAGE, "u"); assertEquals("u", got)
    }

    @Test
    fun settingsLoadAndSaveOffTheUiThreadWithStrictDefaultsMeanwhile() {
        val store = InMemorySettingsStore(); store.save(AppSettings.DEFAULT.copy(theme = ThemeMode.DARK, backgroundLockSeconds = 60))
        val runner = DeferredRunner()
        val s = SettingsPresenter(store, runner, loadNow = false)
        assertEquals(AppSettings.DEFAULT, s.current, "strictest defaults until loaded"); assertFalse(s.isLoaded)
        s.loadAsync(); assertEquals(1, runner.pending, "the load is queued on the I/O runner, not done on the calling thread"); assertFalse(s.isLoaded)
        runner.flush(); assertTrue(s.isLoaded); assertEquals(60, s.current.backgroundLockSeconds)
        s.setTheme(ThemeMode.LIGHT); assertEquals(ThemeMode.LIGHT, s.current.theme, "applied immediately")
        assertEquals(ThemeMode.DARK, store.load().theme, "saved only by the runner"); runner.flush(); assertEquals(ThemeMode.LIGHT, store.load().theme)
    }

    private fun qrArgb(text: String, scale: Int = 6): Triple<IntArray, Int, Int> {
        val hints = mapOf(EncodeHintType.ERROR_CORRECTION to ErrorCorrectionLevel.M, EncodeHintType.MARGIN to 0)
        val m = QRCodeWriter().encode(text, BarcodeFormat.QR_CODE, 0, 0, hints)
        val quiet = 4; val size = (m.width + 2 * quiet) * scale
        val px = IntArray(size * size) { 0xFFFFFFFF.toInt() }
        for (y in 0 until m.height) for (x in 0 until m.width) if (m.get(x, y)) for (dy in 0 until scale) for (dx in 0 until scale) px[((y + quiet) * scale + dy) * size + (x + quiet) * scale + dx] = 0xFF000000.toInt()
        return Triple(px, size, size)
    }
}
