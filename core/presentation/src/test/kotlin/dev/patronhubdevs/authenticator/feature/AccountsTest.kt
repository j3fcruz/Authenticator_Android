package dev.patronhubdevs.authenticator.feature

import com.google.zxing.BarcodeFormat
import com.google.zxing.EncodeHintType
import com.google.zxing.qrcode.QRCodeWriter
import com.google.zxing.qrcode.decoder.ErrorCorrectionLevel
import dev.patronhubdevs.authenticator.core.otp.Base32
import dev.patronhubdevs.authenticator.core.otp.OtpAlgorithm
import dev.patronhubdevs.authenticator.core.otp.OtpAuthParseResult
import dev.patronhubdevs.authenticator.core.otp.OtpAuthUri
import dev.patronhubdevs.authenticator.core.otp.OtpGenerator
import dev.patronhubdevs.authenticator.core.otp.OtpType
import dev.patronhubdevs.authenticator.feature.accounts.AccountEditorPresenter
import dev.patronhubdevs.authenticator.feature.accounts.AddAccountEffect
import dev.patronhubdevs.authenticator.feature.accounts.AddAccountPresenter
import dev.patronhubdevs.authenticator.feature.accounts.AddField
import dev.patronhubdevs.authenticator.feature.accounts.EditorOutcome
import dev.patronhubdevs.authenticator.feature.accounts.FieldError
import dev.patronhubdevs.authenticator.feature.common.TextKey
import dev.patronhubdevs.authenticator.feature.scanner.ScannerEffect
import dev.patronhubdevs.authenticator.feature.scanner.ScannerPresenter
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class AccountsTest {
    private val google = "JBSWY3DPEHPK3PXP"

    private fun adder(rig: Rig) = AddAccountPresenter(rig::provider, rig.manager, rig.clock, rig.inbox, rig.runner)

    private fun fillValid(p: AddAccountPresenter, secret: String = google) { p.setAccount("alice@example.com"); p.setIssuer("Example"); p.setSecret(secret) }

    // ---------------------------------------------------------------- manual enrolment

    @Test
    fun validationReportsEveryProblemWithoutTouchingTheVault() {
        val rig = Rig(); rig.createVault(); val p = adder(rig)
        p.submit()
        assertEquals(mapOf(AddField.ACCOUNT to FieldError.REQUIRED, AddField.SECRET to FieldError.REQUIRED), p.state.value.errors)
        p.setAccount("a"); p.setSecret("not base32!"); p.setPeriod("0"); p.submit()
        assertEquals(FieldError.INVALID_SECRET, p.state.value.errors[AddField.SECRET]); assertEquals(FieldError.OUT_OF_RANGE, p.state.value.errors[AddField.PERIOD])
        p.setSecret(google); p.setPeriod("3601"); p.submit(); assertEquals(FieldError.OUT_OF_RANGE, p.state.value.errors[AddField.PERIOD])
        p.setPeriod(""); p.submit(); assertEquals(FieldError.REQUIRED, p.state.value.errors[AddField.PERIOD])
        p.setPeriod("30"); p.setDigits(5); p.submit(); assertEquals(FieldError.OUT_OF_RANGE, p.state.value.errors[AddField.DIGITS])
        p.setDigits(6); p.setAccount("x".repeat(257)); p.submit(); assertEquals(FieldError.TOO_LONG, p.state.value.errors[AddField.ACCOUNT])
        assertEquals(0, rig.session!!.entries().size)
    }

    @Test
    fun manualTotpIsSavedPersistedAndGeneratesTheExpectedCode() {
        val rig = Rig(); rig.createVault(); val p = adder(rig); val fx = Capture(p.effects)
        fillValid(p, "jbsw y3dp-ehpk 3pxp"); p.setCategory(" Work "); p.setIcon("mail"); p.setFavorite(true)
        p.submit()
        assertTrue(p.state.value.done); assertEquals(TextKey.ACCOUNT_ADDED, p.state.value.message?.key); assertNotNull(fx.last<AddAccountEffect.Added>())
        rig.session!!.lock()
        val e = rig.manager.unlockWithPassword(PIN.toCharArray()).entries().single()
        assertEquals("Example", e.issuer); assertEquals("alice@example.com", e.accountName); assertEquals("Work", e.category); assertEquals("mail", e.iconKey); assertTrue(e.favorite)
        assertEquals(OracleGoogle.CODE_AT_1700000000, OtpGenerator.generate(e.parameters, 1_700_000_000L))
    }

    @Test
    fun manualHotpWithCounterAndOtherAlgorithm() {
        val rig = Rig(); rig.createVault(); val p = adder(rig)
        fillValid(p); p.setType(OtpType.HOTP); p.setCounter("41"); p.setAlgorithm(OtpAlgorithm.SHA256); p.setDigits(8)
        p.submit()
        val e = rig.session!!.entries().single()
        assertEquals(OtpType.HOTP, e.parameters.type); assertEquals(41L, e.parameters.counter); assertEquals(OtpAlgorithm.SHA256, e.parameters.algorithm); assertEquals(8, e.parameters.digits)
        p.setType(OtpType.HOTP); p.setSecret(Base32.encode(seeded(9))); p.setAccount("b"); p.setCounter(""); p.submit()
        assertEquals(FieldError.REQUIRED, p.state.value.errors[AddField.COUNTER])
    }

    @Test
    fun duplicateCredentialsAreDetectedWithAReferenceToTheExistingAccount() {
        val rig = Rig(); rig.createVault(PIN, entry("Existing", "me", Base32.decode(google)!!)); val p = adder(rig)
        fillValid(p)
        p.submit()
        assertFalse(p.state.value.done)
        assertEquals(TextKey.DUPLICATE_ACCOUNT, p.state.value.message?.key)
        assertEquals("Existing", p.state.value.duplicate?.existingTitle)
        assertEquals(rig.session!!.entries().single().id, p.state.value.duplicate?.existingId)
        assertEquals(1, rig.session!!.entries().size)
        p.setAccount("another name"); assertNull(p.state.value.duplicate, "editing clears the duplicate warning")
    }

    @Test
    fun aFailedSaveLeavesNothingBehindInMemoryOrOnDisk() {
        val flaky = FlakyStore(); val rig = Rig(store = flaky); rig.createVault(); val p = adder(rig)
        fillValid(p); flaky.failWrites = true
        p.submit()
        assertEquals(TextKey.SAVE_FAILED, p.state.value.message?.key); assertFalse(p.state.value.done); assertFalse(p.state.value.saving)
        assertEquals(0, rig.session!!.entries().size)
        flaky.failWrites = false; p.submit(); assertTrue(p.state.value.done, "form content kept, retry works")
    }

    @Test
    fun savingDoesNotBlockTheUiAndIsNotDoubleSubmitted() {
        val deferred = DeferredRunner(); val rig = Rig(runner = deferred); rig.createVault(); val p = adder(rig)
        fillValid(p); p.submit(); p.submit()
        assertTrue(p.state.value.saving, "busy while the save is pending"); assertEquals(1, deferred.pending)
        deferred.flush()
        assertTrue(p.state.value.done); assertEquals(1, rig.session!!.entries().size)
    }

    @Test
    fun shortSecretsAreAcceptedWithAWarning() {
        val rig = Rig(); rig.createVault(); val p = adder(rig)
        fillValid(p, Base32.encode(ByteArray(5) { (it + 1).toByte() })); p.submit()
        assertTrue(p.state.done()); assertTrue(p.state.value.weakSecret)
    }

    private fun dev.patronhubdevs.authenticator.feature.common.StateHolder<dev.patronhubdevs.authenticator.feature.accounts.AddAccountState>.done() = value.done

    @Test
    fun lockedSessionCannotAddAndFormNeverPrintsTheSecret() {
        val rig = Rig(); val s = rig.createVault(); val p = adder(rig)
        fillValid(p); s.lock(); p.submit()
        assertEquals(TextKey.VAULT_LOCKED, p.state.value.message?.key)
        assertFalse(p.state.value.form.toString().contains(google)); assertFalse(p.state.value.toString().contains(google))
    }

    @Test
    fun clearFormForgetsEverything() {
        val rig = Rig(); rig.createVault(); val p = adder(rig)
        fillValid(p); p.clearForm()
        assertEquals("", p.state.value.form.secret); assertEquals("", p.state.value.form.account)
    }

    // ---------------------------------------------------------------- scanner -> inbox -> form

    private fun qrArgb(text: String, scale: Int = 6): Triple<IntArray, Int, Int> {
        val hints = mapOf(EncodeHintType.ERROR_CORRECTION to ErrorCorrectionLevel.M, EncodeHintType.MARGIN to 0)
        val m = QRCodeWriter().encode(text, BarcodeFormat.QR_CODE, 0, 0, hints)
        val quiet = 4; val size = (m.width + 2 * quiet) * scale
        val px = IntArray(size * size) { 0xFFFFFFFF.toInt() }
        for (y in 0 until m.height) for (x in 0 until m.width) if (m.get(x, y)) for (dy in 0 until scale) for (dx in 0 until scale) px[((y + quiet) * scale + dy) * size + (x + quiet) * scale + dx] = 0xFF000000.toInt()
        return Triple(px, size, size)
    }

    @Test
    fun aRealQrImageBecomesASavedAccountWithoutAnySecretInNavigation() {
        val rig = Rig(); rig.createVault()
        val scanner = ScannerPresenter(rig.inbox, rig.clock); val sfx = Capture(scanner.effects)
        val uri = "otpauth://totp/Example:alice@google.com?secret=$google&issuer=Example&digits=8&period=60&algorithm=SHA256"
        val (px, w, h) = qrArgb(uri)
        scanner.onImage(px, w, h)
        assertNotNull(sfx.last<ScannerEffect.ProceedToAddAccount>())
        assertTrue(rig.inbox.hasPending())
        val add = adder(rig)
        assertTrue(add.consumeInbox()); assertFalse(rig.inbox.hasPending(), "inbox emptied (and its secret wiped)")
        assertTrue(add.state.value.fromQr)
        assertEquals("Example", add.state.value.form.issuer); assertEquals(8, add.state.value.form.digits); assertEquals("60", add.state.value.form.period); assertEquals(OtpAlgorithm.SHA256, add.state.value.form.algorithm)
        add.submit()
        val saved = rig.session!!.entries().single()
        assertArrayEquals(Base32.decode(google), saved.parameters.secret.copyBytes())
        assertEquals("alice@google.com", saved.accountName)
    }

    @Test
    fun scannerGivesPreciseSecretFreeMessages() {
        val rig = Rig(); val s = ScannerPresenter(rig.inbox, rig.clock)
        fun msg(text: String): TextKey? { s.reset(); s.onQrText(text); return s.state.value.message?.key }
        assertEquals(TextKey.QR_NOT_OTP, msg("https://example.com"))
        assertEquals(TextKey.QR_GOOGLE_MIGRATION, msg("otpauth-migration://offline?data=abc"))
        assertEquals(TextKey.QR_INVALID_SECRET, msg("otpauth://totp/x?secret=1111"))
        assertEquals(TextKey.QR_UNSUPPORTED_ALGORITHM, msg("otpauth://totp/x?secret=$google&algorithm=MD5"))
        assertEquals(TextKey.QR_UNSUPPORTED_TYPE, msg("otpauth://steam/x?secret=$google"))
        assertEquals(TextKey.QR_INVALID_PARAMETERS, msg("otpauth://hotp/x?secret=$google"))
        assertEquals(TextKey.QR_TOO_LONG, msg("otpauth://totp/x?secret=$google&pad=" + "a".repeat(2100)))
        assertFalse(rig.inbox.hasPending())
        for (key in TextKey.values().filter { it.name.startsWith("QR_") }) assertFalse(key.name.contains(google))
    }

    @Test
    fun repeatedFramesOfTheSameWrongCodeAreNotReportedAgainAndBlankFramesAreIgnored() {
        val rig = Rig(); val s = ScannerPresenter(rig.inbox, rig.clock)
        s.onQrText("hello"); assertEquals(TextKey.QR_NOT_OTP, s.state.value.message?.key)
        s.state.set(s.state.value.copy(message = null)); s.onQrText("hello"); assertNull(s.state.value.message, "same frame within 3 s ignored")
        rig.clock.mono += 3; s.onQrText("hello"); assertNotNull(s.state.value.message)
        s.reset(); s.onQrText(null); s.onQrText("  "); assertNull(s.state.value.message)
    }

    @Test
    fun imageWithoutACodeReportsIt() {
        val rig = Rig(); val s = ScannerPresenter(rig.inbox, rig.clock)
        s.onImage(IntArray(200 * 200) { 0xFFFFFFFF.toInt() }, 200, 200)
        assertEquals(TextKey.QR_NO_CODE_IN_IMAGE, s.state.value.message?.key)
        s.onImage(IntArray(2), 200, 200); assertEquals(TextKey.QR_NO_CODE_IN_IMAGE, s.state.value.message?.key, "invalid image never throws")
    }

    @Test
    fun inboxWipesTheSecretWhenReplacedOrCleared() {
        val rig = Rig()
        fun parsed(): dev.patronhubdevs.authenticator.core.otp.ParsedOtpAuth = (OtpAuthUri.parse("otpauth://totp/x?secret=$google") as OtpAuthParseResult.Success).value
        val first = parsed(); rig.inbox.offer(first); val second = parsed(); rig.inbox.offer(second)
        assertTrue(first.parameters.secret.isClosed, "replaced payload wiped")
        rig.inbox.clear(); assertTrue(second.parameters.secret.isClosed)
        assertNull(rig.inbox.take())
    }

    // ---------------------------------------------------------------- editor / delete

    private fun editor(rig: Rig) = AccountEditorPresenter(rig::provider, rig.manager, rig.coordinator, { rig.settings.current.credentialKind }, rig.runner)

    private fun deleteWithPin(p: AccountEditorPresenter, pin: String = PIN) { p.requestDelete(); p.confirmDelete(); pin.forEach(p::appendDeleteChar); p.submitDelete() }

    @Test
    fun detailsShowTechnicalParametersButNeverTheSecret() {
        val rig = Rig(); val s = rig.createVault(PIN, entry(digits = 8, period = 60, algorithm = OtpAlgorithm.SHA512)); val p = editor(rig)
        p.load(s.entries().single().id)
        val d = p.state.value.details!!
        assertEquals(OtpAlgorithm.SHA512, d.algorithm); assertEquals(8, d.digits); assertEquals(60, d.periodSeconds); assertEquals(OtpType.TOTP, d.type)
        assertFalse(p.state.value.toString().contains(Base32.encode(RFC_SHA1)))
    }

    @Test
    fun editingIssuerAccountCategoryIconAndFavoritePersists() {
        val rig = Rig(); val s = rig.createVault(PIN, entry()); val p = editor(rig)
        p.load(s.entries().single().id)
        p.setIssuer("GitHub Inc"); p.setAccount("new@example.com"); p.setCategory("Dev"); p.setIcon("code"); p.setFavorite(true)
        assertTrue(p.state.value.dirty); p.save()
        assertEquals(EditorOutcome.SAVED, p.state.value.outcome); assertFalse(p.state.value.dirty)
        s.lock()
        val e = rig.manager.unlockWithPassword(PIN.toCharArray()).entries().single()
        assertEquals("GitHub Inc", e.issuer); assertEquals("new@example.com", e.accountName); assertEquals("Dev", e.category); assertEquals("code", e.iconKey); assertTrue(e.favorite)
    }

    @Test
    fun editorValidationAndFailedSaveRollback() {
        val flaky = FlakyStore(); val rig = Rig(store = flaky); val s = rig.createVault(PIN, entry()); val p = editor(rig)
        val id = s.entries().single().id; p.load(id)
        p.setAccount("  "); p.save(); assertEquals(FieldError.REQUIRED, p.state.value.errors[AddField.ACCOUNT])
        p.setAccount("renamed"); flaky.failWrites = true; p.save()
        assertEquals(TextKey.SAVE_FAILED, p.state.value.message?.key)
        assertEquals("octocat@example.com", s.get(id)!!.accountName, "memory rolled back to what is on disk")
    }

    @Test
    fun deleteNeedsAConfirmationStepAndThenRemovesTheAccount() {
        val rig = Rig(); val s = rig.createVault(PIN, entry(), entry("Other", "o", seeded(5))); val p = editor(rig)
        val id = s.entries().first { it.issuer == "GitHub" }.id; p.load(id)
        p.confirmDelete(); assertEquals(2, s.entries().size, "no deletion without requestDelete")
        p.requestDelete(); assertTrue(p.state.value.confirmingDelete)
        p.cancelDelete(); p.confirmDelete(); assertEquals(2, s.entries().size)
        p.requestDelete(); p.confirmDelete()
        assertEquals(dev.patronhubdevs.authenticator.feature.accounts.DeleteStep.AUTHENTICATE, p.state.value.deleteStep)
        assertEquals(2, s.entries().size, "confirming alone deletes nothing: the PIN is required")
        PIN.forEach(p::appendDeleteChar); p.submitDelete()
        assertEquals(EditorOutcome.DELETED, p.state.value.outcome); assertEquals(TextKey.ACCOUNT_DELETED, p.state.value.message?.key)
        s.lock()
        assertEquals(listOf("Other"), rig.manager.unlockWithPassword(PIN.toCharArray()).entries().map { it.issuer })
    }

    @Test
    fun aWrongPinNeverDeletesAndCountsTowardsTheLockout() {
        val rig = Rig(lockoutPolicy = dev.patronhubdevs.authenticator.core.vault.LockoutPolicy(freeAttempts = 2)); val s = rig.createVault(PIN, entry()); val p = editor(rig)
        p.load(s.entries().single().id)
        deleteWithPin(p, "999999")
        assertEquals(TextKey.WRONG_PIN, p.state.value.message?.key); assertEquals(1, s.entries().size)
        assertEquals(dev.patronhubdevs.authenticator.feature.accounts.DeleteStep.AUTHENTICATE, p.state.value.deleteStep, "may retry")
        "999998".forEach(p::appendDeleteChar); p.submitDelete(); "999997".forEach(p::appendDeleteChar); p.submitDelete()
        assertEquals(TextKey.LOCKED_OUT, p.state.value.message?.key); assertTrue(p.state.value.lockoutRemainingSeconds > 0)
        PIN.forEach(p::appendDeleteChar); p.submitDelete()
        assertEquals(1, s.entries().size, "locked out: even the right PIN cannot delete until the lockout ends")
        rig.clock.epoch += 3600 // the lockout uses wall-clock time; the session stays active (monotonic time unchanged)
        PIN.forEach(p::appendDeleteChar); p.submitDelete()
        assertEquals(EditorOutcome.DELETED, p.state.value.outcome)
    }

    @Test
    fun cancellingOrLockingDuringVerificationDeletesNothing() {
        val runner = DeferredRunner(); val rig = Rig(runner = runner); val s = rig.createVault(PIN, entry()); val p = editor(rig)
        p.load(s.entries().single().id)
        p.requestDelete(); p.confirmDelete(); PIN.forEach(p::appendDeleteChar); p.submitDelete()
        assertEquals(dev.patronhubdevs.authenticator.feature.accounts.DeleteStep.VERIFYING, p.state.value.deleteStep); assertEquals(1, runner.pending, "verification is off the UI thread")
        p.cancelDelete(); runner.flush()
        assertEquals(1, s.entries().size); assertEquals(EditorOutcome.NONE, p.state.value.outcome)
        p.requestDelete(); p.confirmDelete(); PIN.forEach(p::appendDeleteChar); p.submitDelete()
        p.onLocked(); runner.flush()
        assertEquals(1, s.entries().size)
    }

    @Test
    fun aPassphraseVaultAsksForThePassphrase() {
        val rig = Rig(); val s = rig.createVault(PIN, entry()); val p = AccountEditorPresenter(rig::provider, rig.manager, rig.coordinator, { dev.patronhubdevs.authenticator.feature.settings.CredentialKind.PASSPHRASE }, rig.runner)
        p.load(s.entries().single().id); p.requestDelete()
        assertEquals(dev.patronhubdevs.authenticator.feature.settings.CredentialKind.PASSPHRASE, p.state.value.deleteKind, "known already in the confirmation text")
        p.confirmDelete()
        p.setDeleteSecret(PIN); p.submitDelete()
        assertEquals(EditorOutcome.DELETED, p.state.value.outcome)
    }

    @Test
    fun aFailedDeleteRestoresAFullyWorkingAccount() {
        val flaky = FlakyStore(); val rig = Rig(store = flaky); val s = rig.createVault(PIN, entry()); val p = editor(rig)
        val id = s.entries().single().id; p.load(id)
        flaky.failWrites = true; deleteWithPin(p)
        assertEquals(TextKey.SAVE_FAILED, p.state.value.message?.key)
        val restored = s.get(id)
        assertNotNull(restored)
        assertEquals("755224", OtpGenerator.generate(restored!!.parameters.copy(type = OtpType.HOTP, counter = 0), 0), "restored secret is intact and usable")
        assertEquals(1, s.entries().size)
    }

    @Test
    fun missingOrLockedAccountsAreHandled() {
        val rig = Rig(); val s = rig.createVault(PIN, entry()); val p = editor(rig)
        p.load(java.util.UUID.randomUUID()); assertEquals(EditorOutcome.NOT_FOUND, p.state.value.outcome)
        val id = s.entries().single().id; p.load(id); s.lock(); p.setAccount("x"); p.save()
        assertEquals(TextKey.VAULT_LOCKED, p.state.value.message?.key)
        p.onLocked(); assertNull(p.state.value.details)
    }
}

/** Independent oracle (Python hmac): secret JBSWY3DPEHPK3PXP, SHA-1, 6 digits, t=1700000000. Same value asserted in core:otp tests. */
internal object OracleGoogle { const val CODE_AT_1700000000 = "324550" }
