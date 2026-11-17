package dev.patronhubdevs.authenticator.core.vault

import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class CachingVaultStoreTest {
    private class CountingStore(val inner: VaultStore = InMemoryVaultStore()) : VaultStore {
        var reads = 0; var failWrites = false
        override fun read(): ByteArray? { reads++; return inner.read() }
        override fun write(bytes: ByteArray, newRevision: Long, expectedPreviousRevision: Long?) { if (failWrites) throw java.io.IOException("x"); inner.write(bytes, newRevision, expectedPreviousRevision) }
        override fun wipe() = inner.wipe()
    }

    @Test
    fun readsHitTheDelegateOnceAndWritesAreWriteThrough() {
        val counting = CountingStore(); val cache = CachingVaultStore(counting)
        val m = manager(cache); val s = m.create(PIN.toCharArray())
        assertTrue(cache.isWarm)
        repeat(10) { cache.read() }
        s.add(entry(1)); m.save(s); s.lock()
        assertEquals(1, m.unlockWithPassword(PIN.toCharArray()).entries().size)
        assertTrue(counting.reads <= 1, "delegate reads: ${counting.reads}")
        assertArrayEquals(counting.inner.read(), cache.read(), "cache equals what is stored")
    }

    @Test
    fun aFailedWriteNeverUpdatesTheCache() {
        val counting = CountingStore(); val cache = CachingVaultStore(counting)
        val m = manager(cache); val s = m.create(PIN.toCharArray())
        val before = cache.read()!!
        counting.failWrites = true; s.add(entry(2))
        assertRejects(java.io.IOException::class.java, "failing save") { m.save(s) }
        assertArrayEquals(before, cache.read())
    }

    @Test
    fun warmLoadsExistingDataAndWipeClearsIt() {
        val inner = InMemoryVaultStore(); manager(inner).create(PIN.toCharArray())
        val cache = CachingVaultStore(inner); assertFalse(cache.isWarm)
        cache.warm(); assertTrue(cache.read() != null)
        manager(cache).wipe(WipeConfirmation.fromUserInput("ERASE VAULT")!!)
        assertNull(cache.read()); assertNull(inner.read())
    }

    @Test
    fun returnedBytesAreCopies() {
        val cache = CachingVaultStore(InMemoryVaultStore()); manager(cache).create(PIN.toCharArray())
        cache.read()!!.fill(0)
        assertEquals(1, manager(cache).let { it.unlockWithPassword(PIN.toCharArray()); 1 })
    }
}
