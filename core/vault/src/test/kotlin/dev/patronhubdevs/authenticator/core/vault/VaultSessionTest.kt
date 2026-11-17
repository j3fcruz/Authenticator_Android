package dev.patronhubdevs.authenticator.core.vault

import dev.patronhubdevs.authenticator.core.otp.OtpAlgorithm
import dev.patronhubdevs.authenticator.core.otp.OtpGenerator
import dev.patronhubdevs.authenticator.core.otp.OtpType
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class VaultSessionTest {

    private fun unlocked(clock: FakeClock = FakeClock(), timeout: Long = 60): Pair<VaultManager, VaultSession> {
        val m = manager(clock = clock)
        return m to m.create(PIN.toCharArray(), autoLockTimeoutSeconds = timeout)
    }

    // ---------------------------------------------------------------- locking

    @Test
    fun manualLockWipesTheKeyClosesSecretsAndBlocksEverything() {
        val (_, session) = unlocked()
        val e = entry(1)
        session.add(e)
        val dek = session.dekReferenceForTests!!
        assertTrue(dek.any { it != 0.toByte() })
        session.lock()
        assertTrue(session.isLocked)
        assertTrue(dek.all { it == 0.toByte() }, "DEK must be zeroed")
        assertTrue(e.parameters.secret.isClosed, "secrets handed out must be wiped")
        assertRejects(VaultLockedException::class.java, "entries") { session.entries() }
        assertRejects(VaultLockedException::class.java, "add") { session.add(entry(2)) }
        assertRejects(VaultLockedException::class.java, "remove") { session.remove(e.id) }
        assertRejects(IllegalStateException::class.java, "stale entry cannot produce codes") { OtpGenerator.generate(e.parameters, 59) }
    }

    @Test
    fun lockedSessionCannotBeSavedOrUsedForBackupOrRestore() {
        val (m, session) = unlocked()
        session.add(entry(1)); session.lock()
        assertRejects(VaultLockedException::class.java, "save") { m.save(session) }
        assertRejects(VaultLockedException::class.java, "export") { m.exportBackup(session, "backup-password".toCharArray()) }
    }

    @Test
    fun autoLockAfterConfiguredInactivity() {
        val clock = FakeClock()
        val (_, session) = unlocked(clock, timeout = 10)
        clock.mono = 9
        assertFalse(session.isLocked)
        clock.mono = 19 // 10 s after the call above counted as activity? isLocked alone does not touch
        assertTrue(session.isLocked, "expired relative to the last activity")
        assertRejects(VaultLockedException::class.java, "after expiry") { session.entries() }
    }

    @Test
    fun anyOperationCountsAsActivityAndExtendsTheTimer() {
        val clock = FakeClock()
        val (_, session) = unlocked(clock, timeout = 10)
        clock.mono = 9; session.entries()
        clock.mono = 18; session.touch()
        clock.mono = 27; assertEquals(0, session.entries().size)
        clock.mono = 37
        assertRejects(VaultLockedException::class.java, "10 s idle") { session.entries() }
    }

    @Test
    fun expiryWipesTheKeyEvenWithoutAnotherCall() {
        val clock = FakeClock()
        val (_, session) = unlocked(clock, timeout = 5)
        val dek = session.dekReferenceForTests!!
        clock.mono = 5
        assertTrue(session.isLocked)
        assertTrue(dek.all { it == 0.toByte() })
    }

    @Test
    fun timeoutIsConfigurableAndValidated() {
        val clock = FakeClock()
        val (_, session) = unlocked(clock, timeout = 60)
        session.autoLockTimeoutSeconds = 3
        clock.mono = 3
        assertTrue(session.isLocked)
        assertRejects(IllegalArgumentException::class.java, "zero") { session.autoLockTimeoutSeconds = 0 }
        assertRejects(IllegalArgumentException::class.java, "negative") { session.autoLockTimeoutSeconds = -5 }
        assertRejects(IllegalArgumentException::class.java, "create with 0") { manager().create(PIN.toCharArray(), autoLockTimeoutSeconds = 0) }
    }

    @Test
    fun unlockingAgainAfterAutoLockRequiresTheCredential() {
        val clock = FakeClock()
        val m = manager(clock = clock)
        val s = m.create(PIN.toCharArray(), autoLockTimeoutSeconds = 5)
        s.add(entry(1)); m.save(s)
        clock.mono = 6
        assertTrue(s.isLocked)
        assertEquals(1, m.unlockWithPassword(PIN.toCharArray()).entries().size)
    }

    // ---------------------------------------------------------------- duplicates & editing

    @Test
    fun exactDuplicateCredentialIsRejected() {
        val (_, session) = unlocked()
        val first = entry(1)
        assertEquals(AddResult.Added, session.add(first))
        assertEquals(AddResult.Duplicate(first.id), session.add(entry(1)))
        assertEquals(AddResult.Duplicate(first.id), session.add(entry(1, issuer = "Other", account = "someone.else@example.com")), "labels are ignored")
        assertEquals(1, session.entries().size)
    }

    @Test
    fun differentCredentialsAreNotDuplicates() {
        val (_, session) = unlocked()
        assertEquals(AddResult.Added, session.add(entry(1)))
        assertEquals(AddResult.Added, session.add(entry(2, issuer = "Issuer1", account = "user1@example.com")), "same label, different secret")
        assertEquals(AddResult.Added, session.add(entry(1, digits = 8)), "same secret, different digits")
        assertEquals(AddResult.Added, session.add(entry(1, algorithm = OtpAlgorithm.SHA256)), "same secret, different algorithm")
        assertEquals(AddResult.Added, session.add(entry(1, period = 60)), "same secret, different period")
        assertEquals(AddResult.Added, session.add(entry(1, type = OtpType.HOTP)), "same secret, HOTP instead of TOTP")
        assertEquals(6, session.entries().size)
    }

    @Test
    fun hotpDuplicatesIgnorePeriodButTotpDuplicatesDoNot() {
        val (_, session) = unlocked()
        session.add(entry(1, type = OtpType.HOTP, period = 30))
        assertTrue(session.add(entry(1, type = OtpType.HOTP, period = 45, counter = 9)) is AddResult.Duplicate)
    }

    @Test
    fun addingAnExistingIdIsAProgrammerError() {
        val (_, session) = unlocked()
        val e = entry(1)
        session.add(e)
        assertRejects(IllegalArgumentException::class.java, "same id") { session.add(entry(2, id = e.id)) }
    }

    @Test
    fun updateRenamesFavoritesAndRejectsCreatingADuplicate() {
        val (_, session) = unlocked()
        val a = entry(1); val b = entry(2)
        session.add(a); session.add(b)
        assertEquals(UpdateResult.Updated, session.update(a.copy(issuer = "Renamed", favorite = true, category = "Work")))
        assertEquals("Renamed", session.get(a.id)!!.issuer)
        assertTrue(session.get(a.id)!!.favorite)
        assertEquals(UpdateResult.Duplicate(a.id), session.update(b.copy(parameters = a.parameters)))
        assertEquals(UpdateResult.NotFound, session.update(entry(9)))
    }

    @Test
    fun removeDeletesAndWipes() {
        val (_, session) = unlocked()
        val e = entry(1)
        session.add(e)
        assertTrue(session.remove(e.id))
        assertTrue(e.parameters.secret.isClosed)
        assertNull(session.get(e.id))
        assertFalse(session.remove(e.id))
        assertEquals(0, session.entries().size)
    }

    @Test
    fun hotpCounterAdvances() {
        val (_, session) = unlocked()
        val h = entry(1, type = OtpType.HOTP, counter = 7)
        val t = entry(2)
        session.add(h); session.add(t)
        assertEquals(8L, session.advanceHotpCounter(h.id).parameters.counter)
        assertEquals(9L, session.advanceHotpCounter(h.id).parameters.counter)
        assertEquals(9L, session.get(h.id)!!.parameters.counter)
        assertRejects(IllegalArgumentException::class.java, "TOTP has no counter") { session.advanceHotpCounter(t.id) }
        assertRejects(NoSuchElementException::class.java, "unknown id") { session.advanceHotpCounter(java.util.UUID.randomUUID()) }
    }

    @Test
    fun dirtyFlagTracksUnsavedChanges() {
        val (m, session) = unlocked()
        assertFalse(session.isDirty)
        session.add(entry(1))
        assertTrue(session.isDirty)
        m.save(session)
        assertFalse(session.isDirty)
        session.entries(); session.get(java.util.UUID.randomUUID())
        assertFalse(session.isDirty)
    }
}
