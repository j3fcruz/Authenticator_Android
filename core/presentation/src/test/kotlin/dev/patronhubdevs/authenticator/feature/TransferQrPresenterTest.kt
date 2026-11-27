package dev.patronhubdevs.authenticator.feature

import dev.patronhubdevs.authenticator.core.otp.OtpAlgorithm
import dev.patronhubdevs.authenticator.core.otp.OtpAuthParseResult
import dev.patronhubdevs.authenticator.core.otp.OtpAuthUri
import dev.patronhubdevs.authenticator.core.otp.OtpParameters
import dev.patronhubdevs.authenticator.core.otp.OtpSecret
import dev.patronhubdevs.authenticator.core.otp.OtpType
import dev.patronhubdevs.authenticator.core.qr.QrFrameDecoder
import dev.patronhubdevs.authenticator.core.qr.QrMatrix
import dev.patronhubdevs.authenticator.core.vault.LockoutPolicy
import dev.patronhubdevs.authenticator.core.vault.VaultEntry
import dev.patronhubdevs.authenticator.feature.common.TextKey
import dev.patronhubdevs.authenticator.feature.transfer.TransferQrPresenter
import dev.patronhubdevs.authenticator.feature.transfer.TransferStep
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.util.UUID

class TransferQrPresenterTest {
    private fun presenter(rig: Rig) = TransferQrPresenter(rig.manager, rig.coordinator, rig::provider, { rig.settings.current.credentialKind }, rig.clock, rig.runner)

    private fun typePin(p: TransferQrPresenter, pin: String) { pin.forEach(p::append); p.submit() }

    /** Renders the shown matrix like the dialog does and decodes it with the app's real QR decoder. */
    private fun scan(m: QrMatrix): String {
        val q = QrMatrix.QUIET_ZONE; val scale = 4; val size = (m.size + 2 * q) * scale
        val px = IntArray(size * size) { 0xFFFFFFFF.toInt() }
        for (y in 0 until m.size) for (x in 0 until m.size) if (m[x, y]) for (dy in 0 until scale) for (dx in 0 until scale) px[((y + q) * scale + dy) * size + (x + q) * scale + dx] = 0xFF000000.toInt()
        return QrFrameDecoder.decodeArgb(px, size, size)!!
    }

    @Test
    fun longPressFlowShowsAScannableQrOnlyAfterConfirmationAndPin() {
        val e = entry("GitHub", "alice@example.com", seeded(3))
        val rig = Rig(); rig.createVault(PIN, e); val p = presenter(rig)
        p.begin(e.id)
        assertEquals(TransferStep.CONFIRM, p.state.value.step); assertNull(p.state.value.qr); assertEquals("GitHub", p.state.value.issuer)
        p.submit(); assertNull(p.state.value.qr, "no QR without confirmation and PIN")
        p.confirm(); assertEquals(TransferStep.AUTHENTICATE, p.state.value.step)
        typePin(p, PIN)
        assertEquals(TransferStep.SHOWING, p.state.value.step); assertEquals(60L, p.state.value.secondsLeft)
        val parsed = (OtpAuthUri.parse(scan(p.state.value.qr!!)) as OtpAuthParseResult.Success).value
        assertEquals("GitHub", parsed.issuer); assertEquals("alice@example.com", parsed.accountName)
        assertArrayEquals(seeded(3), parsed.parameters.secret.copyBytes(), "the scanned QR carries exactly this account's secret")
        assertFalse(rig.session!!.isLocked, "the live session is untouched by the PIN check")
    }

    @Test
    fun aWrongPinShowsNothingAndCountsTowardsTheLockout() {
        val e = entry("X", "y", seeded(4)); val rig = Rig(lockoutPolicy = LockoutPolicy(freeAttempts = 2)); rig.createVault(PIN, e); val p = presenter(rig)
        p.begin(e.id); p.confirm()
        typePin(p, "999999"); assertEquals(TextKey.WRONG_PIN, p.state.value.message?.key); assertNull(p.state.value.qr)
        typePin(p, "999998"); typePin(p, "999997")
        assertEquals(TextKey.LOCKED_OUT, p.state.value.message?.key); assertTrue(p.state.value.lockoutRemainingSeconds > 0)
        typePin(p, PIN); assertNull(p.state.value.qr, "the lockout applies here exactly like on the lock screen")
    }

    @Test
    fun theQrIsHiddenAndWipedAfterSixtySeconds() {
        val e = entry("X", "y", seeded(5)); val rig = Rig(); rig.createVault(PIN, e); val p = presenter(rig)
        p.begin(e.id); p.confirm(); typePin(p, PIN)
        val qr = p.state.value.qr!!
        rig.clock.mono += 59; p.tick(); assertEquals(1L, p.state.value.secondsLeft)
        rig.clock.mono += 1; p.tick()
        assertEquals(TransferStep.IDLE, p.state.value.step); assertNull(p.state.value.qr)
        assertTrue((0 until qr.size).none { y -> (0 until qr.size).any { x -> qr[x, y] } }, "modules wiped")
    }

    @Test
    fun lockingTheVaultHidesTheQrImmediately() {
        val e = entry("X", "y", seeded(6)); val rig = Rig(); rig.createVault(PIN, e); val p = presenter(rig)
        p.begin(e.id); p.confirm(); typePin(p, PIN); assertEquals(TransferStep.SHOWING, p.state.value.step)
        rig.session!!.lock(); p.tick()
        assertNull(p.state.value.qr); assertEquals(TextKey.VAULT_LOCKED, p.state.value.message?.key)
    }

    @Test
    fun aDeletedAccountOrLockedVaultNeverProducesAQr() {
        val e = entry("X", "y", seeded(7)); val rig = Rig(); rig.createVault(PIN, e); val p = presenter(rig)
        p.begin(UUID.randomUUID()); assertEquals(TextKey.TRANSFER_ENTRY_GONE, p.state.value.message?.key)
        p.begin(e.id); p.confirm(); rig.session!!.remove(e.id); typePin(p, PIN)
        assertNull(p.state.value.qr); assertEquals(TextKey.TRANSFER_ENTRY_GONE, p.state.value.message?.key)
        rig.session!!.lock(); p.begin(e.id); assertEquals(TransferStep.IDLE, p.state.value.step)
    }

    @Test
    fun verificationRunsOffTheUiThreadAndClosingMeanwhileDiscardsTheResult() {
        val e = entry("X", "y", seeded(8)); val runner = DeferredRunner(); val rig = Rig(runner = runner); rig.createVault(PIN, e)
        val p = presenter(rig)
        p.begin(e.id); p.confirm(); PIN.forEach(p::append); p.submit()
        assertEquals(TransferStep.VERIFYING, p.state.value.step); assertEquals(1, runner.pending)
        p.close(); runner.flush()
        assertEquals(TransferStep.IDLE, p.state.value.step); assertNull(p.state.value.qr)
    }

    @Test
    fun compatibilityNotesAndNoSecretInState() {
        fun p(type: OtpType, alg: OtpAlgorithm, digits: Int, period: Int) = OtpParameters(type, OtpSecret.fromBytes(seeded(1)), alg, digits, period, 0)
        assertTrue(TransferQrPresenter.notesFor(p(OtpType.TOTP, OtpAlgorithm.SHA1, 6, 30)).isEmpty())
        assertEquals(listOf(TextKey.TRANSFER_NOTE_ALGORITHM, TextKey.TRANSFER_NOTE_DIGITS, TextKey.TRANSFER_NOTE_PERIOD), TransferQrPresenter.notesFor(p(OtpType.TOTP, OtpAlgorithm.SHA256, 8, 60)))
        assertEquals(listOf(TextKey.TRANSFER_NOTE_HOTP), TransferQrPresenter.notesFor(p(OtpType.HOTP, OtpAlgorithm.SHA1, 6, 30)))
        val e = VaultEntry(UUID.randomUUID(), "Bank", "me", OtpParameters(OtpType.TOTP, OtpSecret.fromBase32("JBSWY3DPEHPK3PXP")!!), createdAtEpochSeconds = 1)
        val rig = Rig(); rig.createVault(PIN, e); val pr = presenter(rig)
        pr.begin(e.id); pr.confirm(); typePin(pr, PIN)
        assertFalse(pr.state.value.toString().contains("JBSWY3DP"), "state never contains the secret")
    }
}
