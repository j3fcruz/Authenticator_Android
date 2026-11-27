package dev.patronhubdevs.authenticator.core.vault

import dev.patronhubdevs.authenticator.core.crypto.AuthenticationFailedException
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class RecoveryCodesTest {
    private val newPin = "135790"
    private val otherPin = "246813"
    private val wrongCode = "00000-00000-00000-00000"

    private fun vaultWithCodes(store: InMemoryVaultStore = InMemoryVaultStore()): Triple<VaultManager, List<String>, InMemoryVaultStore> {
        val m = manager(store)
        val s = m.create(PIN.toCharArray())
        s.add(entry(1)); m.save(s)
        val codes = m.generateRecoveryCodes(s)
        s.lock()
        return Triple(m, codes, store)
    }

    @Test
    fun tenDistinctWellFormedCodes() {
        val (m, codes, _) = vaultWithCodes()
        assertEquals(10, codes.size); assertEquals(10, codes.toSet().size)
        val shape = Regex("[0-9A-HJKMNP-TV-Z]{5}(-[0-9A-HJKMNP-TV-Z]{5}){3}")
        codes.forEach { assertTrue(shape.matches(it), it) }
        assertEquals(10, m.recoveryCodesRemaining())
    }

    @Test
    fun aBackupCodeResetsAForgottenPinAndIsSpent() {
        val (m, codes, _) = vaultWithCodes()
        val s = m.recoverWithCode(codes[3].toCharArray(), newPin.toCharArray())
        assertEquals(1, s.entries().size, "the accounts are intact")
        s.lock()
        assertThrows(AuthenticationFailedException::class.java) { m.unlockWithPassword(PIN.toCharArray()) }
        m.unlockWithPassword(newPin.toCharArray()).lock()
        assertEquals(9, m.recoveryCodesRemaining())
        assertThrows(AuthenticationFailedException::class.java) { m.recoverWithCode(codes[3].toCharArray(), otherPin.toCharArray()) }
        m.recoverWithCode(codes[7].toCharArray(), otherPin.toCharArray()).lock() // the other codes still work
        assertEquals(8, m.recoveryCodesRemaining())
    }

    @Test
    fun aWrongCodeChangesNothing() {
        val (m, codes, _) = vaultWithCodes()
        assertThrows(AuthenticationFailedException::class.java) { m.recoverWithCode(wrongCode.toCharArray(), newPin.toCharArray()) }
        m.unlockWithPassword(PIN.toCharArray()).lock() // the old PIN still works
        assertEquals(10, m.recoveryCodesRemaining())
        m.verifyRecoveryCode(codes[0].toCharArray()) // and verifying does not spend a code
        assertEquals(10, m.recoveryCodesRemaining())
    }

    @Test
    fun codesSurviveAPinChange() {
        val m = manager()
        val s = m.create(PIN.toCharArray())
        val codes = m.generateRecoveryCodes(s)
        m.rotateCredentials(s, newPin.toCharArray())
        assertEquals(10, m.recoveryCodesRemaining())
        s.lock()
        m.recoverWithCode(codes[0].toCharArray(), otherPin.toCharArray()).lock()
        m.unlockWithPassword(otherPin.toCharArray()).lock()
    }

    @Test
    fun generatingANewSetInvalidatesTheOldOne() {
        val (m, old, _) = vaultWithCodes()
        val s = m.unlockWithPassword(PIN.toCharArray())
        val fresh = m.generateRecoveryCodes(s)
        s.lock()
        assertTrue(old.intersect(fresh.toSet()).isEmpty())
        assertThrows(AuthenticationFailedException::class.java) { m.verifyRecoveryCode(old[0].toCharArray()) }
        m.verifyRecoveryCode(fresh[0].toCharArray())
    }

    @Test
    fun typingIsForgiving() {
        val (m, codes, _) = vaultWithCodes()
        m.verifyRecoveryCode(codes[1].replace("-", "").lowercase().toCharArray())
        m.verifyRecoveryCode(("  " + codes[2] + " ").toCharArray())
    }

    @Test
    fun malformedCodesAreRejected() {
        val (m, _, _) = vaultWithCodes()
        for (bad in listOf("", "ABCDE-FGHJK", "UUUUU-UUUUU-UUUUU-UUUUU", "00000-00000-00000-00000-0")) {
            assertThrows(AuthenticationFailedException::class.java) { m.verifyRecoveryCode(bad.toCharArray()) }
        }
    }

    @Test
    fun aVaultWithoutCodesCannotBeRecovered() {
        val m = manager()
        m.create(PIN.toCharArray()).lock()
        assertEquals(0, m.recoveryCodesRemaining())
        assertThrows(RecoveryNotAvailableException::class.java) { m.verifyRecoveryCode(wrongCode.toCharArray()) }
    }

    @Test
    fun codesPersistAndNoCodeIsEverStored() {
        val (_, codes, store) = vaultWithCodes()
        val again = manager(store)
        assertEquals(10, again.recoveryCodesRemaining())
        again.verifyRecoveryCode(codes[9].toCharArray())
        val text = String(store.read()!!, Charsets.ISO_8859_1)
        codes.forEach { assertFalse(text.contains(it.replace("-", ""))) }
    }

    @Test
    fun wrongCodesShareThePinLockout() {
        val store = InMemoryVaultStore()
        vaultWithCodes(store)
        val m = manager(store, policy = LockoutPolicy())
        var locked = false
        repeat(12) {
            try { m.verifyRecoveryCode(wrongCode.toCharArray()) } catch (_: AuthenticationFailedException) { } catch (_: LockedOutException) { locked = true }
        }
        assertTrue(locked)
    }
}
