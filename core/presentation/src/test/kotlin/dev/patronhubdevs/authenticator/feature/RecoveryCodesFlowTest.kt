package dev.patronhubdevs.authenticator.feature

import dev.patronhubdevs.authenticator.feature.authentication.BackupCodesPresenter
import dev.patronhubdevs.authenticator.feature.authentication.BackupCodesStep
import dev.patronhubdevs.authenticator.feature.authentication.CodeRecoveryEffect
import dev.patronhubdevs.authenticator.feature.authentication.CodeRecoveryPresenter
import dev.patronhubdevs.authenticator.feature.authentication.CodeRecoveryStep
import dev.patronhubdevs.authenticator.feature.common.TextKey
import dev.patronhubdevs.authenticator.feature.settings.CredentialKind
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class RecoveryCodesFlowTest {
    private val newPin = "135790"

    private fun type(text: String, append: (Char) -> Unit) = text.forEach(append)

    private fun recoveryPresenter(rig: Rig) = CodeRecoveryPresenter(rig.coordinator, rig.manager, rig.settings, { 120L }, rig.runner)

    private fun lockedVaultWithCodes(rig: Rig): List<String> {
        val s = rig.createVault()
        val codes = rig.manager.generateRecoveryCodes(s)
        s.lock()
        return codes
    }

    @Test
    fun aBackupCodeAndANewPinGetTheOwnerBackIn() {
        val rig = Rig(); val codes = lockedVaultWithCodes(rig)
        val p = recoveryPresenter(rig); val fx = Capture(p.effects)
        p.begin(); p.setEntry(codes[0]); p.next()
        assertEquals(CodeRecoveryStep.ENTER_NEW, p.state.value.step)
        type(newPin, p::append); p.next()
        assertEquals(CodeRecoveryStep.CONFIRM_NEW, p.state.value.step)
        type(newPin, p::append); p.next()
        assertEquals(CodeRecoveryStep.DONE, p.state.value.step); assertEquals(TextKey.RECOVERY_DONE, p.state.value.message?.key)
        val opened = fx.last<CodeRecoveryEffect.Unlocked>()!!.session
        assertFalse(opened.isLocked)
        opened.lock()
        assertEquals(9, rig.manager.recoveryCodesRemaining())
        rig.manager.unlockWithPassword(newPin.toCharArray()).lock()
    }

    @Test
    fun aWrongCodeIsReportedBeforeAnyNewPinIsAsked() {
        val rig = Rig(); lockedVaultWithCodes(rig)
        val p = recoveryPresenter(rig)
        p.begin(); p.setEntry("00000-00000-00000-00000"); p.next()
        assertEquals(CodeRecoveryStep.ENTER_CODE, p.state.value.step)
        assertEquals(TextKey.RECOVERY_CODE_WRONG, p.state.value.message?.key)
        assertEquals(0, p.state.value.enteredLength)
    }

    @Test
    fun aWeakNewPinIsRefusedAndNothingIsChanged() {
        val rig = Rig(); val codes = lockedVaultWithCodes(rig)
        val p = recoveryPresenter(rig)
        p.begin(); p.setEntry(codes[1]); p.next()
        type("123456", p::append); p.next()
        assertEquals(CodeRecoveryStep.ENTER_NEW, p.state.value.step); assertNotNull(p.state.value.message)
        assertEquals(10, rig.manager.recoveryCodesRemaining())
    }

    @Test
    fun neitherTheCodeNorTheNewPinAppearsInObservableState() {
        val rig = Rig(); val codes = lockedVaultWithCodes(rig)
        val p = recoveryPresenter(rig)
        p.begin(); p.setEntry(codes[2])
        assertFalse(p.state.value.toString().contains(codes[2].replace("-", "")))
        p.next(); type(newPin, p::append)
        assertFalse(p.state.value.toString().contains(newPin)); assertEquals(6, p.state.value.enteredLength)
    }

    @Test
    fun aVaultWithoutCodesSaysSo() {
        val rig = Rig(); rig.createVault().lock()
        val p = recoveryPresenter(rig)
        p.begin(); p.setEntry("00000-00000-00000-00000"); p.next()
        assertEquals(TextKey.RECOVERY_NOT_AVAILABLE, p.state.value.message?.key)
    }

    @Test
    fun settingsCreatesANewSetOnlyAfterTheCurrentPinIsEntered() {
        val rig = Rig(); val s = rig.createVault()
        val b = BackupCodesPresenter(rig.manager, rig.coordinator, { rig.session }, { CredentialKind.PIN }, rig.runner)
        b.refresh(); assertEquals(0, b.state.value.remaining)
        b.begin(); assertEquals(BackupCodesStep.AUTHENTICATE, b.state.value.step)
        type("000000", b::append); b.submit()
        assertEquals(BackupCodesStep.AUTHENTICATE, b.state.value.step); assertEquals(TextKey.WRONG_PIN, b.state.value.message?.key)
        assertTrue(b.state.value.codes.isEmpty()); assertEquals(0, rig.manager.recoveryCodesRemaining())
        type(PIN, b::append); b.submit()
        assertEquals(BackupCodesStep.SHOWING, b.state.value.step); assertEquals(10, b.state.value.codes.size)
        assertFalse(b.state.value.toString().contains(b.state.value.codes[0]))
        assertEquals(10, rig.manager.recoveryCodesRemaining())
        b.close()
        assertEquals(BackupCodesStep.IDLE, b.state.value.step); assertTrue(b.state.value.codes.isEmpty()); assertEquals(10, b.state.value.remaining)
        assertFalse(s.isLocked)
    }

    @Test
    fun lockingTheVaultHidesShownCodes() {
        val rig = Rig(); val s = rig.createVault()
        val b = BackupCodesPresenter(rig.manager, rig.coordinator, { rig.session }, { CredentialKind.PIN }, rig.runner)
        b.begin(); type(PIN, b::append); b.submit()
        assertEquals(BackupCodesStep.SHOWING, b.state.value.step)
        s.lock(); b.tick()
        assertEquals(BackupCodesStep.IDLE, b.state.value.step); assertTrue(b.state.value.codes.isEmpty())
        assertEquals(TextKey.VAULT_LOCKED, b.state.value.message?.key)
    }
}
