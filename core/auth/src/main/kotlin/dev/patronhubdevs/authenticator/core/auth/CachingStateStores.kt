package dev.patronhubdevs.authenticator.core.auth

import dev.patronhubdevs.authenticator.core.vault.LockoutState
import dev.patronhubdevs.authenticator.core.vault.LockoutStore

/**
 * F-03: write-through in-memory caches for the device-key-encrypted state files. The app calls [preload] once on its I/O thread at start-up;
 * afterwards `load()` (used by the lock screen every second and by PIN/biometric checks) never touches disk or the Keystore. Writes still go to the
 * encrypted file first and update the cache only after the write succeeded, so a failed write never leaves a cache that disagrees with storage.
 * Fail-closed decoding of the delegate (tamper → maximum lockout / biometric blocked) is preserved because the cache stores what the delegate returned.
 */
class CachingLockoutStore(private val delegate: LockoutStore) : LockoutStore {
    private var cached: LockoutState? = null
    @Synchronized override fun load(): LockoutState = cached ?: delegate.load().also { cached = it }
    @Synchronized override fun save(state: LockoutState) { delegate.save(state); cached = state }
    @Synchronized fun preload() { load() }
    @get:Synchronized val isLoaded: Boolean get() = cached != null
}

class CachingAuthStateStore(private val delegate: AuthStateStore) : AuthStateStore {
    private var cached: AuthState? = null
    @Synchronized override fun load(): AuthState = cached ?: delegate.load().also { cached = it }
    @Synchronized override fun save(state: AuthState) { delegate.save(state); cached = state }
    @Synchronized fun preload() { load() }
    @get:Synchronized val isLoaded: Boolean get() = cached != null
}
