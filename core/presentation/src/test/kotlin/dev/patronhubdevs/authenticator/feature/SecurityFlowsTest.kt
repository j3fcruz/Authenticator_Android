package dev.patronhubdevs.authenticator.feature

import dev.patronhubdevs.authenticator.core.auth.AuthenticatedCipherWrapper
import dev.patronhubdevs.authenticator.core.auth.BiometricOutcome
import dev.patronhubdevs.authenticator.core.auth.KeyProtection
import dev.patronhubdevs.authenticator.core.crypto.AuthenticationFailedException
import dev.patronhubdevs.authenticator.core.vault.VaultStore
import dev.patronhubdevs.authenticator.feature.authentication.BiometricHardware
import dev.patronhubdevs.authenticator.feature.authentication.ChangePinPresenter
import dev.patronhubdevs.authenticator.feature.authentication.ChangePinStep
import dev.patronhubdevs.authenticator.feature.authentication.LockEffect
import dev.patronhubdevs.authenticator.feature.authentication.LockPresenter
import dev.patronhubdevs.authenticator.feature.authentication.RecoveryEffect
import dev.patronhubdevs.authenticator.feature.authentication.RecoveryPresenter
import dev.patronhubdevs.authenticator.feature.authentication.RecoveryReason
import dev.patronhubdevs.authenticator.feature.authentication.RecoveryStep
import dev.patronhubdevs.authenticator.feature.authentication.SecurityEffect
import dev.patronhubdevs.authenticator.feature.authentication.SecurityStatusPresenter
import dev.patronhubdevs.authenticator.feature.authentication.StatusId
import dev.patronhubdevs.authenticator.feature.authentication.StatusLevel
import dev.patronhubdevs.authenticator.feature.common.TextKey
import dev.patronhubdevs.authenticator.feature.onboarding.CredentialIssue
import dev.patronhubdevs.authenticator.feature.onboarding.CredentialPolicy
import dev.patronhubdevs.authenticator.feature.onboarding.SetupEffect
import dev.patronhubdevs.authenticator.feature.onboarding.SetupStep
import dev.patronhubdevs.authenticator.feature.onboarding.Strength
import dev.patronhubdevs.authenticator.feature.onboarding.VaultSetupPresenter
import dev.patronhubdevs.authenticator.feature.settings.CredentialKind
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class SecurityFlowsTest {

    private fun type(text: String, append: (Char) -> Unit) = text.forEach(append)

    // ================================================================ credential policy

    @Test
    fun pinPolicyBlocksWeakValues() {
        fun issues(pin: String) = CredentialPolicy.evaluate(CredentialKind.PIN, pin.toCharArray())
        assertTrue(CredentialIssue.TOO_SHORT in issues("12345"))
        assertTrue(CredentialIssue.TOO_LONG in issues("1".repeat(17) + "2"))
        assertTrue(CredentialIssue.NOT_DIGITS in issues("12ab56"))
        assertTrue(CredentialIssue.ALL_SAME in issues("111111"))
        assertTrue(CredentialIssue.SEQUENTIAL in issues("234567") && CredentialIssue.SEQUENTIAL in issues("987654"))
        assertTrue(CredentialIssue.REPEATED_PATTERN in issues("121212") && CredentialIssue.REPEATED_PATTERN in issues("123123"))
        assertTrue(CredentialIssue.COMMON in issues("123456") && CredentialIssue.COMMON in issues("1234567890"))
        assertEquals(emptyList<CredentialIssue>(), issues("246810")); assertEquals(emptyList<CredentialIssue>(), issues("958314"))
    }

    @Test
    fun passphrasePolicyAndStrengthLabels() {
        fun issues(p: String) = CredentialPolicy.evaluate(CredentialKind.PASSPHRASE, p.toCharArray())
        assertTrue(CredentialIssue.TOO_SHORT in issues("short"))
        assertTrue(CredentialIssue.COMMON in issues("Password123")); assertTrue(CredentialIssue.ALL_SAME in issues("aaaaaaaaaaaa"))
        assertEquals(emptyList<CredentialIssue>(), issues("correct horse battery staple"))
        assertEquals(Strength.WEAK, CredentialPolicy.strength(CredentialKind.PASSPHRASE, "abcdefghijk".toCharArray().also { it[3] = 'q' }))
        assertEquals(Strength.STRONG, CredentialPolicy.strength(CredentialKind.PASSPHRASE, "correct horse battery staple".toCharArray()))
        assertEquals(Strength.FAIR, CredentialPolicy.strength(CredentialKind.PIN, "246810".toCharArray()), "a 6-digit PIN is never labelled strong")
        assertEquals(Strength.STRONG, CredentialPolicy.strength(CredentialKind.PIN, "9583146207".toCharArray()))
        assertEquals(Strength.WEAK, CredentialPolicy.strength(CredentialKind.PIN, "123456".toCharArray()))
    }

    // ================================================================ setup

    private fun setupPresenter(rig: Rig) = VaultSetupPresenter(rig.manager, rig.coordinator, rig.settings, { rig.hardware }, { 120L }, rig.runner)

    private fun completeSetup(p: VaultSetupPresenter, pin: String = PIN) {
        p.begin(); type(pin, p::append); p.next(); type(pin, p::append); p.next()
        assertEquals(SetupStep.RECOVERY_CODES, p.state.value.step); assertEquals(10, p.state.value.recoveryCodes.size)
        p.acknowledgeRecoveryCodes()
    }

    @Test
    fun setupCreatesARealVaultThenOffersAndEnablesBiometrics() {
        val rig = Rig(); val p = setupPresenter(rig); val fx = Capture(p.effects)
        completeSetup(p)
        val created = fx.last<SetupEffect.VaultCreated>()!!.session
        assertEquals(SetupStep.BIOMETRIC_OFFER, p.state.value.step)
        assertTrue(rig.manager.exists()); assertFalse(created.isLocked)
        p.enrollBiometric()
        val cipher = fx.last<SetupEffect.ShowEnrollmentPrompt>()!!.cipher
        p.onEnrollmentPromptFinished(BiometricOutcome.AUTHENTICATED, cipher)
        assertEquals(SetupStep.DONE, p.state.value.step); assertTrue(p.state.value.biometricEnabled)
        p.finish(); assertNotNull(fx.last<SetupEffect.GoToDashboard>())
        created.lock()
        assertTrue(rig.coordinator.prepareBiometricUnlock() is dev.patronhubdevs.authenticator.core.auth.BiometricPreparation.Ready, "biometric usable right after setup")
        assertEquals(CredentialKind.PIN, rig.settings.current.credentialKind)
    }

    @Test
    fun weakOrMismatchedCredentialsNeverCreateAVault() {
        val rig = Rig(); val p = setupPresenter(rig)
        p.begin()
        for ((pin, issue) in listOf("123456" to CredentialIssue.COMMON, "111111" to CredentialIssue.ALL_SAME, "12345" to CredentialIssue.TOO_SHORT, "12ab56" to CredentialIssue.NOT_DIGITS)) {
            type(pin, p::append); p.next()
            assertEquals(SetupStep.CREATE, p.state.value.step, pin); assertTrue(issue in p.state.value.issues, "$pin -> ${p.state.value.issues}")
            repeat(pin.length) { p.backspace() }
        }
        type(PIN, p::append); p.next(); assertEquals(SetupStep.CONFIRM, p.state.value.step)
        type("246811", p::append); p.next()
        assertEquals(SetupStep.CREATE, p.state.value.step); assertEquals(TextKey.CREDENTIAL_MISMATCH, p.state.value.message?.key); assertEquals(0, p.state.value.enteredLength)
        assertFalse(rig.manager.exists())
        p.begin(); type(PIN, p::append); p.next(); p.back(); assertEquals(SetupStep.CREATE, p.state.value.step)
    }

    @Test
    fun thePinNeverAppearsInObservableStateAndCreationDoesNotBlockTheUi() {
        val deferred = DeferredRunner(); val rig = Rig(runner = deferred); val p = setupPresenter(rig)
        p.begin(); type(PIN, p::append)
        assertFalse(p.state.value.toString().contains(PIN)); assertEquals(6, p.state.value.enteredLength)
        p.next(); type(PIN, p::append); p.next()
        assertEquals(SetupStep.CREATING, p.state.value.step); assertFalse(rig.manager.exists(), "key derivation is still pending: the UI thread is free")
        assertFalse(p.state.value.toString().contains(PIN))
        deferred.flush()
        assertTrue(rig.manager.exists()); assertEquals(SetupStep.RECOVERY_CODES, p.state.value.step)
        p.acknowledgeRecoveryCodes(); assertEquals(SetupStep.BIOMETRIC_OFFER, p.state.value.step); assertTrue(p.state.value.recoveryCodes.isEmpty())
    }

    @Test
    fun noBiometricHardwareGoesStraightToDoneAndSkipWorks() {
        val rig = Rig(); rig.hardware = BiometricHardware.NO_HARDWARE; val p = setupPresenter(rig)
        completeSetup(p); assertEquals(SetupStep.DONE, p.state.value.step)
        val rig2 = Rig(); val p2 = setupPresenter(rig2); completeSetup(p2); p2.skipBiometric(); assertEquals(SetupStep.DONE, p2.state.value.step)
        assertFalse(rig2.coordinator.state().biometricEnabled)
    }

    @Test
    fun cancellingTheEnrolmentPromptLeavesNoDeviceKeyAndAllowsRetryOrSkip() {
        val rig = Rig(); val p = setupPresenter(rig); val fx = Capture(p.effects); completeSetup(p)
        p.enrollBiometric()
        p.onEnrollmentPromptFinished(BiometricOutcome.CANCELLED, null)
        assertEquals(SetupStep.BIOMETRIC_OFFER, p.state.value.step); assertFalse(rig.keys.exists()); assertNull(p.state.value.message)
        p.enrollBiometric(); assertEquals(2, fx.all<SetupEffect.ShowEnrollmentPrompt>().size)
        p.onEnrollmentPromptFinished(BiometricOutcome.ERROR, null); assertEquals(TextKey.BIOMETRIC_ENROLL_FAILED, p.state.value.message?.key)
    }

    @Test
    fun anExistingVaultIsNeverReplacedBySetup() {
        val rig = Rig(); rig.createVault(PIN, entry()); rig.session!!.lock()
        val before = rig.store.read()!!
        val p = setupPresenter(rig); val fx = Capture(p.effects)
        completeSetup(p, "958314")
        assertNotNull(fx.last<SetupEffect.VaultAlreadyExists>()); assertEquals(TextKey.VAULT_ALREADY_EXISTS, p.state.value.message?.key)
        assertTrue(before.contentEquals(rig.store.read()), "stored vault unchanged")
    }

    @Test
    fun passphraseSetupWorksAndRemembersTheKind() {
        val rig = Rig(); val p = setupPresenter(rig); p.begin(); p.chooseKind(CredentialKind.PASSPHRASE)
        p.setEntry("correct horse battery staple"); p.next(); p.setEntry("correct horse battery staple"); p.next()
        assertTrue(rig.manager.exists()); assertEquals(CredentialKind.PASSPHRASE, rig.settings.current.credentialKind)
        assertNotNull(rig.manager.unlockWithPassword("correct horse battery staple".toCharArray()))
    }

    // ================================================================ lock screen

    private fun lockRig(enrollBiometric: Boolean = false, store: VaultStore = dev.patronhubdevs.authenticator.core.vault.InMemoryVaultStore(), runner: dev.patronhubdevs.authenticator.feature.common.AsyncRunner = dev.patronhubdevs.authenticator.feature.common.ImmediateRunner): Rig {
        val rig = Rig(store = store, runner = runner); val s = rig.createVault(PIN, entry())
        if (enrollBiometric) { val c = rig.coordinator.prepareBiometricEnrollment(s); rig.coordinator.completeBiometricEnrollment(s, c) }
        s.lock(); rig.session = null
        return rig
    }

    private fun lockPresenter(rig: Rig) = LockPresenter(rig.coordinator, rig.manager, { rig.settings.current.credentialKind }, { rig.hardware }, { 120L }, rig.runner)

    @Test
    fun correctPinUnlocksAndEmitsTheSessionAndInputIsCleared() {
        val rig = lockRig(); val p = lockPresenter(rig); val fx = Capture(p.effects)
        p.onShown(); type(PIN, p::append); assertEquals(6, p.state.value.enteredLength); assertFalse(p.state.value.toString().contains(PIN))
        p.submit()
        val unlocked = fx.last<LockEffect.Unlocked>()!!
        assertEquals(1, unlocked.session.entries().size); assertEquals(0, p.state.value.enteredLength)
    }

    @Test
    fun wrongPinsEscalateToLockoutAndTheCorrectPinIsRefusedUntilTheDelayPasses() {
        val rig = lockRig(); val p = lockPresenter(rig); val fx = Capture(p.effects); p.onShown()
        repeat(4) { type("000000", p::append); p.submit(); assertEquals(TextKey.WRONG_PIN, p.state.value.message?.key) }
        type("000000", p::append); p.submit()
        assertEquals(TextKey.LOCKED_OUT, p.state.value.message?.key); assertEquals(listOf("30"), p.state.value.message?.args); assertEquals(30L, p.state.value.lockoutRemainingSeconds)
        type(PIN, p::append); assertFalse(p.state.value.canSubmit); p.submit()
        assertTrue(fx.all<LockEffect.Unlocked>().isEmpty(), "correct PIN refused while locked out")
        rig.clock.epoch += 15; p.tick(); assertEquals(15L, p.state.value.lockoutRemainingSeconds)
        rig.clock.epoch += 15; p.tick(); assertEquals(0L, p.state.value.lockoutRemainingSeconds)
        p.reset(); p.onShown(); type(PIN, p::append); p.submit()
        assertNotNull(fx.last<LockEffect.Unlocked>())
    }

    @Test
    fun theUiStaysResponsiveWhileTheKeyIsDerived() {
        val deferred = DeferredRunner(); val rig = lockRig(runner = deferred); val p = lockPresenter(rig); val fx = Capture(p.effects)
        p.onShown(); type(PIN, p::append); p.submit()
        assertTrue(p.state.value.busy); p.append('9'); assertEquals(0, p.state.value.enteredLength, "input ignored while busy")
        deferred.flush()
        assertFalse(p.state.value.busy); assertNotNull(fx.last<LockEffect.Unlocked>())
    }

    @Test
    fun biometricPromptStartsOncePerLockAndCancelCostsNothing() {
        val rig = lockRig(enrollBiometric = true); val p = lockPresenter(rig); val fx = Capture(p.effects)
        p.onShown(); p.onShown()
        assertEquals(1, fx.all<LockEffect.ShowBiometricPrompt>().size, "automatic prompt only once")
        assertTrue(p.state.value.biometricOffered)
        p.onBiometricFinished(BiometricOutcome.CANCELLED, null)
        assertNull(p.state.value.message); assertTrue(p.state.value.biometricOffered)
        type(PIN, p::append); p.submit(); assertNotNull(fx.last<LockEffect.Unlocked>(), "PIN fallback")
    }

    @Test
    fun biometricSuccessUnlocksOnlyThroughTheKeyUnwrap() {
        val rig = lockRig(enrollBiometric = true); val p = lockPresenter(rig); val fx = Capture(p.effects); p.onShown()
        val cipher = fx.last<LockEffect.ShowBiometricPrompt>()!!.cipher
        p.onBiometricFinished(BiometricOutcome.AUTHENTICATED, cipher)
        assertEquals(1, fx.last<LockEffect.Unlocked>()!!.session.entries().size)
    }

    @Test
    fun aForgedOrMissingCipherNeverUnlocksAndDoesNotDisableBiometrics() {
        val rig = lockRig(enrollBiometric = true); val p = lockPresenter(rig); val fx = Capture(p.effects); p.onShown()
        val real = fx.last<LockEffect.ShowBiometricPrompt>()!!.cipher
        val wrapped = rig.manager.externalSlotWrapped()!!
        val attacker = SoftwareDeviceKeys().also { it.generate() }
        p.onBiometricFinished(BiometricOutcome.AUTHENTICATED, attacker.newDecryptCipher(AuthenticatedCipherWrapper.ivOf(wrapped)))
        p.onBiometricFinished(BiometricOutcome.AUTHENTICATED, null)
        assertTrue(fx.all<LockEffect.Unlocked>().isEmpty(), "a cipher this lock screen did not issue never reaches the vault")
        assertTrue(p.state.value.biometricOffered); assertNull(p.state.value.message)
        assertNull(rig.coordinator.biometricBlockedReason(), "no persistent block: the next PIN login must not delete the enrolment")
        p.onBiometricFinished(BiometricOutcome.AUTHENTICATED, real)
        assertNotNull(fx.last<LockEffect.Unlocked>(), "the genuine prompt result still unlocks")
    }

    /** Regression (rc5): returning to the app rebuilt the Lock screen while its fingerprint prompt was showing; the old prompt's successful
     *  result reached the NEW screen and hid the fingerprint option. */
    @Test
    fun aResultFromAReplacedLockScreensPromptNeitherHidesFingerprintNorCounts() {
        val rig = lockRig(enrollBiometric = true)
        val first = lockPresenter(rig); val fx1 = Capture(first.effects); first.onShown()
        val oldCipher = fx1.last<LockEffect.ShowBiometricPrompt>()!!.cipher
        first.reset() // the first Lock screen is torn down while its prompt is still on screen
        val second = lockPresenter(rig); val fx2 = Capture(second.effects); second.onShown()
        val newCipher = fx2.last<LockEffect.ShowBiometricPrompt>()!!.cipher
        second.onBiometricFinished(BiometricOutcome.AUTHENTICATED, oldCipher)  // delivered to the replacing screen
        second.onNotRecognized(); first.onNotRecognized(); first.onBiometricFinished(BiometricOutcome.ERROR, null)
        assertTrue(fx2.all<LockEffect.Unlocked>().isEmpty())
        assertTrue(second.state.value.biometricOffered, "fingerprint stays offered"); assertNull(second.state.value.message)
        assertEquals(1, rig.authStore.load().consecutiveBiometricFailures, "only the miss on the live prompt counts")
        second.onBiometricFinished(BiometricOutcome.AUTHENTICATED, newCipher)
        assertNotNull(fx2.last<LockEffect.Unlocked>())
    }

    @Test
    fun fingerprintStaysAvailableAcrossRepeatedLockAndUnlockCycles() {
        val rig = lockRig(enrollBiometric = true)
        repeat(3) { cycle ->
            for (viaPin in listOf(false, true)) {
                val p = lockPresenter(rig); val fx = Capture(p.effects); p.onShown()
                assertTrue(p.state.value.biometricOffered, "cycle $cycle (pin=$viaPin): offered"); assertEquals(1, fx.all<LockEffect.ShowBiometricPrompt>().size)
                if (viaPin) { p.onBiometricFinished(BiometricOutcome.CANCELLED, null); type(PIN, p::append); p.submit() }
                else p.onBiometricFinished(BiometricOutcome.AUTHENTICATED, fx.last<LockEffect.ShowBiometricPrompt>()!!.cipher)
                val session = fx.last<LockEffect.Unlocked>()!!.session
                session.add(entry("Cycle$cycle$viaPin", "x", seeded(10 + cycle * 2 + if (viaPin) 1 else 0))); rig.manager.save(session)
                p.reset(); session.lock()
            }
        }
        assertNull(rig.coordinator.biometricBlockedReason())
    }

    @Test
    fun theButtonAlwaysStartsAFreshPromptAndOnlyItsResultCounts() {
        val rig = lockRig(enrollBiometric = true); val p = lockPresenter(rig); val fx = Capture(p.effects); p.onShown()
        val first = fx.last<LockEffect.ShowBiometricPrompt>()!!.cipher
        p.startBiometric()
        val second = fx.last<LockEffect.ShowBiometricPrompt>()!!.cipher
        assertTrue(first !== second)
        p.onBiometricFinished(BiometricOutcome.AUTHENTICATED, first); assertTrue(fx.all<LockEffect.Unlocked>().isEmpty())
        p.onBiometricFinished(BiometricOutcome.AUTHENTICATED, second); assertNotNull(fx.last<LockEffect.Unlocked>())
    }

    @Test
    fun repeatedBiometricMissesLockBiometricsButNotThePin() {
        val rig = lockRig(enrollBiometric = true); val p = lockPresenter(rig); p.onShown()
        repeat(5) { p.onNotRecognized() }
        assertFalse(p.state.value.biometricOffered); assertEquals(TextKey.BIOMETRIC_TOO_MANY_FAILURES, p.state.value.message?.key)
        assertTrue(rig.coordinator.prepareBiometricUnlock() is dev.patronhubdevs.authenticator.core.auth.BiometricPreparation.Blocked)
        type(PIN, p::append); p.submit(); assertEquals(0L, p.state.value.lockoutRemainingSeconds)
    }

    @Test
    fun platformLockoutsAndUnavailabilityHideTheBiometricButton() {
        for ((outcome, key) in listOf(BiometricOutcome.TEMPORARY_LOCKOUT to TextKey.BIOMETRIC_TEMP_LOCKED, BiometricOutcome.PERMANENT_LOCKOUT to TextKey.BIOMETRIC_PERMANENT_LOCKED, BiometricOutcome.KEY_INVALIDATED to TextKey.BIOMETRIC_KEY_INVALIDATED, BiometricOutcome.NOT_AVAILABLE to TextKey.BIOMETRIC_UNAVAILABLE)) {
            val rig = lockRig(enrollBiometric = true); val p = lockPresenter(rig); p.onShown()
            p.onBiometricFinished(outcome, null)
            assertFalse(p.state.value.biometricOffered, "$outcome"); assertEquals(key, p.state.value.message?.key)
        }
    }

    @Test
    fun noBiometricHardwareMeansNoOfferAndNoAutomaticPrompt() {
        val rig = lockRig(enrollBiometric = true); rig.hardware = BiometricHardware.NONE_ENROLLED
        val p = lockPresenter(rig); val fx = Capture(p.effects); p.onShown()
        assertFalse(p.state.value.biometricOffered); assertTrue(fx.all<LockEffect.ShowBiometricPrompt>().isEmpty())
    }

    @Test
    fun invalidatedKeyFallsBackToPinWithAReEnrolmentHint() {
        val rig = lockRig(enrollBiometric = true); rig.keys.invalidate()
        val p = lockPresenter(rig); val fx = Capture(p.effects); p.onShown()
        assertFalse(p.state.value.biometricOffered); assertEquals(TextKey.BIOMETRIC_KEY_INVALIDATED, p.state.value.message?.key)
        type(PIN, p::append); p.submit()
        assertTrue(fx.last<LockEffect.Unlocked>()!!.biometricNeedsReenrollment)
    }

    @Test
    fun damagedAndMissingVaultsOfferRecovery() {
        val garbageStore = object : VaultStore {
            override fun read() = "garbage".toByteArray()
            override fun write(bytes: ByteArray, newRevision: Long, expectedPreviousRevision: Long?) = throw java.io.IOException()
            override fun wipe() = Unit
        }
        val damaged = Rig(store = garbageStore); val p = lockPresenter(damaged); p.onShown(); type(PIN, p::append); p.submit()
        assertEquals(RecoveryReason.VAULT_DAMAGED, p.state.value.recovery); assertEquals(TextKey.VAULT_DAMAGED, p.state.value.message?.key)
        val empty = Rig(); val p2 = lockPresenter(empty); p2.onShown(); type(PIN, p2::append); p2.submit()
        assertEquals(RecoveryReason.NO_VAULT, p2.state.value.recovery)
    }

    @Test
    fun passphraseModeAndReset() {
        val rig = Rig(); rig.settings.setCredentialKind(CredentialKind.PASSPHRASE)
        val s = rig.manager.create("correct horse battery staple".toCharArray()); s.lock()
        val p = lockPresenter(rig); val fx = Capture(p.effects); p.onShown()
        assertEquals(CredentialKind.PASSPHRASE, p.state.value.kind)
        p.setEntry("wrong passphrase here"); p.submit(); assertEquals(TextKey.WRONG_PIN, p.state.value.message?.key)
        p.setEntry("correct horse battery staple"); p.reset(); assertEquals(0, p.state.value.enteredLength)
        p.setEntry("correct horse battery staple"); p.submit(); assertNotNull(fx.last<LockEffect.Unlocked>())
    }

    // ================================================================ change PIN

    @Test
    fun changePinReauthenticatesRotatesCredentialsAndDropsBiometrics() {
        val rig = Rig(); val s = rig.createVault(PIN, entry())
        rig.coordinator.completeBiometricEnrollment(s, rig.coordinator.prepareBiometricEnrollment(s))
        val p = ChangePinPresenter(rig.coordinator, rig.manager, rig::provider, rig.settings, rig.runner); p.begin()
        type("000000", p::append); p.next()
        assertEquals(ChangePinStep.VERIFY_CURRENT, p.state.value.step); assertEquals(TextKey.WRONG_PIN, p.state.value.message?.key)
        type(PIN, p::append); p.next(); assertEquals(ChangePinStep.ENTER_NEW, p.state.value.step)
        assertFalse(s.isLocked, "re-authentication never disturbs the live session")
        type("111111", p::append); p.next(); assertEquals(ChangePinStep.ENTER_NEW, p.state.value.step); assertTrue(p.state.value.issues.isNotEmpty())
        repeat(6) { p.backspace() }
        type("958314", p::append); p.next(); type("958315", p::append); p.next()
        assertEquals(ChangePinStep.ENTER_NEW, p.state.value.step); assertEquals(TextKey.CREDENTIAL_MISMATCH, p.state.value.message?.key)
        type("958314", p::append); p.next(); type("958314", p::append); p.next()
        assertEquals(ChangePinStep.DONE, p.state.value.step); assertEquals(TextKey.PIN_CHANGED_BIOMETRIC_DROPPED, p.state.value.message?.key)
        assertFalse(rig.keys.exists()); assertNull(rig.manager.externalSlotWrapped())
        s.lock()
        assertRejects(AuthenticationFailedException::class.java, "old PIN") { rig.manager.unlockWithPassword(PIN.toCharArray()) }
        assertEquals(1, rig.manager.unlockWithPassword("958314".toCharArray()).entries().size)
    }

    @Test
    fun changePinHonoursTheLockoutAndNeverLeaksTheCurrentPin() {
        val rig = Rig(); rig.createVault(PIN, entry())
        val p = ChangePinPresenter(rig.coordinator, rig.manager, rig::provider, rig.settings, rig.runner); p.begin()
        repeat(5) { type("000000", p::append); p.next() }
        assertTrue(p.state.value.lockoutRemainingSeconds > 0)
        type(PIN, p::append); assertFalse(p.state.value.toString().contains(PIN)); p.next()
        assertEquals(ChangePinStep.VERIFY_CURRENT, p.state.value.step, "correct PIN refused during lockout")
    }

    // ================================================================ recovery

    @Test
    fun recoveryErasesOnlyAfterTheExactTypedPhraseAndThenGoesToSetup() {
        val rig = Rig(); rig.createVault(PIN, entry()); rig.session!!.lock()
        var wiped = false
        val p = RecoveryPresenter(rig.manager, { wiped = true }, rig.runner); val fx = Capture(p.effects)
        p.begin(RecoveryReason.VAULT_DAMAGED)
        p.confirmErase("ERASE VAULT"); assertTrue(rig.manager.exists(), "not before the confirm step")
        p.proceedToErase()
        for (bad in listOf("", "erase vault", "ERASE", "yes please")) { p.confirmErase(bad); assertEquals(TextKey.TYPED_CONFIRMATION_MISMATCH, p.state.value.message?.key); assertTrue(rig.manager.exists()) }
        p.confirmErase("ERASE VAULT")
        assertFalse(rig.manager.exists()); assertTrue(wiped); assertEquals(RecoveryStep.WIPED, p.state.value.step); assertNotNull(fx.last<RecoveryEffect.GoToSetup>())
    }

    // ================================================================ security status

    private fun status(rig: Rig, protection: KeyProtection = KeyProtection.TRUSTED_ENVIRONMENT, internet: Boolean = false) =
        SecurityStatusPresenter(rig.manager, rig.coordinator, rig::provider, { rig.settings.current }, { protection }, { rig.hardware }, rig.clock, { internet }, rig.runner)

    private fun SecurityStatusPresenter.level(id: StatusId) = state.value.items.first { it.id == id }.level

    @Test
    fun statusScreenReflectsRealStateAndWarnsAboutWeakSettings() {
        val rig = Rig(); val s = rig.createVault(PIN, entry()); val p = status(rig)
        p.refresh()
        assertEquals(StatusLevel.INFO, p.level(StatusId.BIOMETRIC)); assertEquals(StatusLevel.OK, p.level(StatusId.DEVICE_KEY)); assertEquals(StatusLevel.OK, p.level(StatusId.SCREENSHOT)); assertEquals(StatusLevel.OK, p.level(StatusId.NETWORK))
        assertEquals(StatusLevel.INFO, p.state.value.overall)
        rig.coordinator.completeBiometricEnrollment(s, rig.coordinator.prepareBiometricEnrollment(s)); p.refresh()
        assertEquals(StatusLevel.OK, p.level(StatusId.BIOMETRIC)); assertTrue(p.state.value.biometricEnabled)
        assertEquals(StatusLevel.OK, p.state.value.overall, "everything is good: ${p.state.value.items}")
        rig.settings.requestScreenshotProtection(false); rig.settings.confirmDisableScreenshotProtection(); rig.settings.setClipboardClear(0); p.refresh()
        assertEquals(StatusLevel.WARNING, p.level(StatusId.SCREENSHOT)); assertEquals(StatusLevel.WARNING, p.level(StatusId.CLIPBOARD)); assertEquals(StatusLevel.WARNING, p.state.value.overall)
    }

    @Test
    fun statusWarnsForSoftwareKeysInternetPermissionLockoutAndPausedBiometrics() {
        val rig = Rig(); val s = rig.createVault(PIN, entry()); rig.coordinator.completeBiometricEnrollment(s, rig.coordinator.prepareBiometricEnrollment(s))
        assertEquals(StatusLevel.WARNING, status(rig, KeyProtection.SOFTWARE).also { it.refresh() }.level(StatusId.DEVICE_KEY))
        assertEquals(StatusLevel.WARNING, status(rig, internet = true).also { it.refresh() }.level(StatusId.NETWORK))
        s.lock(); repeat(5) { runCatching { rig.manager.unlockWithPassword("000000".toCharArray()) } }
        rig.session = rig.manager.let { s }
        assertEquals(StatusLevel.WARNING, status(rig).also { it.refresh() }.level(StatusId.PIN_LOCKOUT))
        rig.coordinator.onBiometricOutcome(BiometricOutcome.PERMANENT_LOCKOUT)
        assertEquals(StatusLevel.WARNING, status(rig).also { it.refresh() }.level(StatusId.BIOMETRIC))
    }

    @Test
    fun enablingAndDisablingBiometricsFromTheStatusScreen() {
        val rig = Rig(); rig.createVault(PIN, entry()); val p = status(rig); val fx = Capture(p.effects)
        p.enableBiometric()
        p.onEnrollmentPromptFinished(BiometricOutcome.AUTHENTICATED, fx.last<SecurityEffect.ShowEnrollmentPrompt>()!!.cipher)
        assertEquals(TextKey.BIOMETRIC_ENABLED, p.state.value.message?.key); assertTrue(p.state.value.biometricEnabled)
        p.disableBiometric()
        assertEquals(TextKey.BIOMETRIC_DISABLED, p.state.value.message?.key); assertFalse(p.state.value.biometricEnabled); assertNull(rig.manager.externalSlotWrapped())
        rig.session!!.lock(); p.enableBiometric(); assertEquals(TextKey.VAULT_LOCKED, p.state.value.message?.key)
    }
}
