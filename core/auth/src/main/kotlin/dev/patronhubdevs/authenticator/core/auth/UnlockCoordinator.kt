package dev.patronhubdevs.authenticator.core.auth

import dev.patronhubdevs.authenticator.core.crypto.AuthenticationFailedException
import dev.patronhubdevs.authenticator.core.vault.LockedOutException
import dev.patronhubdevs.authenticator.core.vault.RecoveryNotAvailableException
import dev.patronhubdevs.authenticator.core.vault.VaultClock
import dev.patronhubdevs.authenticator.core.vault.VaultFormatException
import dev.patronhubdevs.authenticator.core.vault.VaultManager
import dev.patronhubdevs.authenticator.core.vault.VaultNotFoundException
import dev.patronhubdevs.authenticator.core.vault.VaultSession
import javax.crypto.Cipher

sealed interface UnlockResult {
    /** [biometricNeedsReenrollment] = a stale/invalidated biometric key was cleaned up during this PIN unlock; offer to re-enable it. */
    class Success(val session: VaultSession, val biometricNeedsReenrollment: Boolean = false) : UnlockResult {
        override fun toString() = "Success"
    }
    /** Wrong PIN. [lockedOutForSeconds] > 0 if this failure triggered a delay. */
    data class WrongPin(val lockedOutForSeconds: Long) : UnlockResult
    data class LockedOut(val remainingSeconds: Long) : UnlockResult
    data object NoVault : UnlockResult
    data object Corrupted : UnlockResult
    /** The biometric prompt succeeded but the key could not open the vault slot. PIN required. */
    data object KeyRejected : UnlockResult
}

sealed interface BiometricPreparation {
    /** Put [cipher] in a CryptoObject and show the prompt. It cannot be used until the user authenticates. */
    class Ready(val cipher: Cipher) : BiometricPreparation
    data class Blocked(val reason: BiometricBlockedReason) : BiometricPreparation
}

sealed interface EnrollmentResult {
    data object Enrolled : EnrollmentResult
    data object Failed : EnrollmentResult
}

/**
 * Orchestrates PIN and biometric unlock on top of [VaultManager]. Security rules, all enforced here and tested:
 *  * Only a successful cryptographic unwrap (vault key from the device-bound key) produces a session. A biometric "success"
 *    callback alone — even one that arrives with a forged or wrong cipher — can never open the vault.
 *  * PIN attempts are limited by the vault's lockout (checked before key derivation); biometric attempts have their own counter,
 *    plus the platform's lockout. The two factors do not unlock each other's penalty.
 *  * Biometric availability is a *hint* persisted in [AuthStateStore]; losing or editing that state can only disable biometrics.
 *  * Invalidated/missing keys, rejected slots and unreadable state all fall back to the PIN and are cleaned up on the next PIN unlock.
 */
class UnlockCoordinator(
    private val manager: VaultManager,
    private val keys: DeviceKeyProvider,
    private val stateStore: AuthStateStore,
    private val clock: VaultClock,
    private val policy: AuthPolicy = AuthPolicy(),
) {
    /** Authenticated ciphers already used to attempt an unlock: a prompt result can be consumed once, never replayed. */
    private val consumedCiphers: MutableSet<Cipher> = java.util.Collections.synchronizedSet(java.util.Collections.newSetFromMap(java.util.WeakHashMap()))

    fun state(): AuthState = stateStore.load()

    /**
     * Re-authentication while the vault is ALREADY unlocked (delete an account, show a transfer QR, change the PIN).
     * Same lockout and KDF as the lock screen and the PIN proof is recorded (72 h biometric window, failure-count blocks cleared), but unlike
     * [unlockWithPin] it NEVER writes the vault: biometric recovery is left to the next real login, so the live session can never become stale.
     */
    fun verifyPin(pin: CharArray): PinCheck = try {
        manager.unlockWithPassword(pin).lock()
        val state = stateStore.load()
        val keepBlock = state.block?.takeUnless { it == BiometricBlock.PERMANENT_LOCKOUT || it == BiometricBlock.TOO_MANY_FAILURES }
        stateStore.save(state.copy(lastPinUnlockEpochSeconds = clock.epochSeconds, consecutiveBiometricFailures = 0, block = keepBlock))
        PinCheck.Verified
    } catch (_: AuthenticationFailedException) {
        PinCheck.Wrong(manager.lockoutRemainingSeconds())
    } catch (e: LockedOutException) {
        PinCheck.LockedOut(e.remainingSeconds)
    } catch (_: Exception) {
        PinCheck.Unavailable
    }

    // ------------------------------------------------------------------ PIN

    fun unlockWithPin(pin: CharArray, autoLockTimeoutSeconds: Long = VaultManager.DEFAULT_AUTOLOCK_SECONDS): UnlockResult = try {
        val session = manager.unlockWithPassword(pin, autoLockTimeoutSeconds)
        afterPinSuccess(session)
    } catch (_: AuthenticationFailedException) {
        UnlockResult.WrongPin(manager.lockoutRemainingSeconds())
    } catch (e: LockedOutException) {
        UnlockResult.LockedOut(e.remainingSeconds)
    } catch (_: VaultNotFoundException) {
        UnlockResult.NoVault
    } catch (_: VaultFormatException) {
        UnlockResult.Corrupted
    } catch (_: dev.patronhubdevs.authenticator.core.vault.VaultRollbackException) {
        UnlockResult.Corrupted
    }

    private fun afterPinSuccess(session: VaultSession): UnlockResult {
        var state = stateStore.load()
        var recovered = false
        when (state.block) {
            BiometricBlock.KEY_INVALIDATED, BiometricBlock.SLOT_REJECTED, BiometricBlock.STATE_UNREADABLE -> {
                // Recovery: the stale external slot and key are useless; remove both so biometrics can be enrolled afresh.
                val removed = try { manager.removeExternalSlot(session); true } catch (_: Exception) { false }
                if (removed) {
                    keys.delete()
                    state = state.copy(biometricEnabled = false, block = null)
                    recovered = true
                }
            }
            BiometricBlock.PERMANENT_LOCKOUT, BiometricBlock.TOO_MANY_FAILURES -> state = state.copy(block = null)
            null -> Unit
        }
        stateStore.save(state.copy(lastPinUnlockEpochSeconds = clock.epochSeconds, consecutiveBiometricFailures = 0))
        return UnlockResult.Success(session, biometricNeedsReenrollment = recovered)
    }

    /**
     * Records that the user has just proven knowledge of the PIN by a path other than [unlockWithPin] — i.e. right after creating the vault or
     * changing the PIN — so biometric enrolment is allowed immediately and the 72 h window starts now.
     */
    fun markPinVerified() {
        stateStore.save(stateStore.load().copy(lastPinUnlockEpochSeconds = clock.epochSeconds, consecutiveBiometricFailures = 0))
    }

    // ------------------------------------------------------------------ biometric unlock

    /** Why biometrics must not be offered right now (null = may be offered). Does not touch the key. */
    fun biometricBlockedReason(): BiometricBlockedReason? {
        val state = stateStore.load()
        state.block?.let { return it.toReason() }
        if (!state.biometricEnabled) return BiometricBlockedReason.NOT_ENABLED
        val age = clock.epochSeconds - state.lastPinUnlockEpochSeconds
        if (age > policy.maxBiometricAgeSeconds || age < -MAX_CLOCK_SKEW_SECONDS) return BiometricBlockedReason.PIN_REQUIRED_TIMEOUT
        return null
    }

    fun prepareBiometricUnlock(): BiometricPreparation {
        biometricBlockedReason()?.let { return BiometricPreparation.Blocked(it) }
        val wrapped = try {
            manager.externalSlotWrapped()
        } catch (_: VaultNotFoundException) {
            return BiometricPreparation.Blocked(BiometricBlockedReason.NO_VAULT)
        } catch (_: VaultFormatException) {
            return block(BiometricBlock.SLOT_REJECTED)
        } ?: return BiometricPreparation.Blocked(BiometricBlockedReason.NOT_ENROLLED)
        return try {
            BiometricPreparation.Ready(keys.newDecryptCipher(AuthenticatedCipherWrapper.ivOf(wrapped)))
        } catch (_: DeviceKeyInvalidatedException) {
            block(BiometricBlock.KEY_INVALIDATED)
        } catch (_: IllegalArgumentException) {
            block(BiometricBlock.SLOT_REJECTED)
        }
    }

    private fun block(reason: BiometricBlock): BiometricPreparation.Blocked {
        stateStore.save(stateStore.load().copy(block = reason))
        return BiometricPreparation.Blocked(reason.toReason())
    }

    /** Bookkeeping for prompt events. Does not unlock anything. */
    fun onBiometricOutcome(outcome: BiometricOutcome) {
        val state = stateStore.load()
        when (outcome) {
            BiometricOutcome.NOT_RECOGNIZED -> {
                val failures = state.consecutiveBiometricFailures + 1
                stateStore.save(state.copy(consecutiveBiometricFailures = failures, block = if (failures >= policy.maxBiometricFailures) BiometricBlock.TOO_MANY_FAILURES else state.block))
            }
            BiometricOutcome.PERMANENT_LOCKOUT -> stateStore.save(state.copy(block = BiometricBlock.PERMANENT_LOCKOUT))
            BiometricOutcome.KEY_INVALIDATED -> stateStore.save(state.copy(block = BiometricBlock.KEY_INVALIDATED))
            BiometricOutcome.AUTHENTICATED, BiometricOutcome.CANCELLED, BiometricOutcome.TEMPORARY_LOCKOUT,
            BiometricOutcome.NOT_AVAILABLE, BiometricOutcome.ERROR -> Unit
        }
    }

    /**
     * Call with the cipher that came back from the successful prompt. The result — not the prompt — decides: if the key cannot unwrap
     * the vault key, there is no session.
     */
    fun completeBiometricUnlock(authenticatedCipher: Cipher, autoLockTimeoutSeconds: Long = VaultManager.DEFAULT_AUTOLOCK_SECONDS): UnlockResult {
        if (!consumedCiphers.add(authenticatedCipher)) return UnlockResult.KeyRejected // replay of an already-used prompt result
        return unlockWith(authenticatedCipher, autoLockTimeoutSeconds)
    }

    private fun unlockWith(authenticatedCipher: Cipher, autoLockTimeoutSeconds: Long): UnlockResult = try {
        val session = manager.unlockWithKey(AuthenticatedCipherWrapper.forDecryption(authenticatedCipher), autoLockTimeoutSeconds)
        stateStore.save(stateStore.load().copy(consecutiveBiometricFailures = 0))
        UnlockResult.Success(session)
    } catch (_: AuthenticationFailedException) {
        rejected()
    } catch (_: VaultNotFoundException) {
        UnlockResult.NoVault
    } catch (_: dev.patronhubdevs.authenticator.core.vault.VaultRollbackException) {
        UnlockResult.Corrupted
    } catch (_: IllegalStateException) { // unusable or reused cipher
        rejected()
    } catch (_: IllegalArgumentException) {
        rejected()
    } catch (_: java.security.GeneralSecurityException) {
        rejected()
    } catch (_: VaultFormatException) {
        UnlockResult.Corrupted
    }

    private fun rejected(): UnlockResult {
        stateStore.save(stateStore.load().copy(block = BiometricBlock.SLOT_REJECTED))
        return UnlockResult.KeyRejected
    }

    // ------------------------------------------------------------------ enrolment / management (needs an unlocked session)

    /**
     * Step 1 of enabling biometrics: replaces any previous enrolment, generates a fresh device key and returns the encryption cipher to
     * put in the prompt's CryptoObject. If the user cancels, call [cancelBiometricEnrollment].
     */
    fun prepareBiometricEnrollment(session: VaultSession): Cipher {
        if (stateStore.load().biometricEnabled || manager.externalSlotWrapped() != null) disableBiometric(session)
        keys.generate()
        return try { keys.newEncryptCipher() } catch (e: Exception) { keys.delete(); throw e }
    }

    /** Step 2: with the cipher returned from the successful prompt, wrap the vault key into a new external slot. */
    fun completeBiometricEnrollment(session: VaultSession, authenticatedCipher: Cipher): EnrollmentResult = try {
        manager.installExternalSlot(session, AuthenticatedCipherWrapper.forEncryption(authenticatedCipher))
        stateStore.save(stateStore.load().copy(biometricEnabled = true, consecutiveBiometricFailures = 0, block = null))
        EnrollmentResult.Enrolled
    } catch (_: Exception) {
        keys.delete()
        EnrollmentResult.Failed
    }

    fun cancelBiometricEnrollment() = keys.delete()

    fun disableBiometric(session: VaultSession) {
        manager.removeExternalSlot(session)
        keys.delete()
        stateStore.save(stateStore.load().copy(biometricEnabled = false, consecutiveBiometricFailures = 0, block = null))
    }

    /** Changes the PIN with full credential rotation (fresh vault key). Biometric enrolment does not survive; re-enable it afterwards. */
    fun changePin(session: VaultSession, newPin: CharArray) {
        manager.rotateCredentials(session, newPin, externalWrapper = null)
        keys.delete()
        stateStore.save(stateStore.load().copy(biometricEnabled = false, consecutiveBiometricFailures = 0, block = null, lastPinUnlockEpochSeconds = clock.epochSeconds))
    }

    // ------------------------------------------------------------------ backup codes

    /** Checks a backup code without changing anything (shares the PIN lockout). Blocking: call on the I/O runner. */
    fun checkRecoveryCode(code: CharArray): RecoveryCodeCheck = try {
        manager.verifyRecoveryCode(code)
        RecoveryCodeCheck.Valid
    } catch (_: AuthenticationFailedException) {
        RecoveryCodeCheck.Wrong(manager.lockoutRemainingSeconds())
    } catch (e: LockedOutException) {
        RecoveryCodeCheck.LockedOut(e.remainingSeconds)
    } catch (_: RecoveryNotAvailableException) {
        RecoveryCodeCheck.NotAvailable
    } catch (_: Exception) {
        RecoveryCodeCheck.Unavailable
    }

    /**
     * Forgot-PIN path: opens the vault with a backup code and sets [newPin] (full credential rotation, the code is spent, the other codes stay valid).
     * Like [changePin], the biometric enrolment does not survive, so the device key is deleted and biometrics must be turned on again.
     * Blocking (Argon2id): call on the I/O runner.
     */
    fun recoverWithCode(code: CharArray, newPin: CharArray, autoLockTimeoutSeconds: Long = VaultManager.DEFAULT_AUTOLOCK_SECONDS): RecoveryResult = try {
        val session = manager.recoverWithCode(code, newPin, autoLockTimeoutSeconds)
        keys.delete()
        stateStore.save(stateStore.load().copy(biometricEnabled = false, consecutiveBiometricFailures = 0, block = null, lastPinUnlockEpochSeconds = clock.epochSeconds))
        RecoveryResult.Success(session)
    } catch (_: AuthenticationFailedException) {
        RecoveryResult.WrongCode(manager.lockoutRemainingSeconds())
    } catch (e: LockedOutException) {
        RecoveryResult.LockedOut(e.remainingSeconds)
    } catch (_: RecoveryNotAvailableException) {
        RecoveryResult.NotAvailable
    } catch (_: VaultNotFoundException) {
        RecoveryResult.NoVault
    } catch (_: VaultFormatException) {
        RecoveryResult.Corrupted
    } catch (_: dev.patronhubdevs.authenticator.core.vault.VaultRollbackException) {
        RecoveryResult.Corrupted
    }

    private fun BiometricBlock.toReason(): BiometricBlockedReason = when (this) {
        BiometricBlock.KEY_INVALIDATED -> BiometricBlockedReason.KEY_INVALIDATED
        BiometricBlock.PERMANENT_LOCKOUT -> BiometricBlockedReason.PERMANENT_LOCKOUT
        BiometricBlock.TOO_MANY_FAILURES -> BiometricBlockedReason.TOO_MANY_FAILURES
        BiometricBlock.SLOT_REJECTED -> BiometricBlockedReason.SLOT_REJECTED
        BiometricBlock.STATE_UNREADABLE -> BiometricBlockedReason.STATE_UNREADABLE
    }

    private companion object { const val MAX_CLOCK_SKEW_SECONDS = 300L }
}
