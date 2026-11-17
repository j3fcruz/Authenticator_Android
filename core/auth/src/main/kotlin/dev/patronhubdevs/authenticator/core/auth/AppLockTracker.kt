package dev.patronhubdevs.authenticator.core.auth

import dev.patronhubdevs.authenticator.core.vault.VaultClock

/**
 * Decides when the *app* going to the background / the screen turning off must lock the vault. Pure logic; the Android layer feeds it
 * ProcessLifecycleOwner and ACTION_SCREEN_OFF events. Use a clock that keeps counting in deep sleep (Android: `elapsedRealtime`).
 */
class AppLockTracker(private val clock: VaultClock, backgroundTimeoutSeconds: Long = 0) {
    var backgroundTimeoutSeconds: Long = backgroundTimeoutSeconds
        set(value) { require(value >= 0); field = value }

    private var backgroundedAt: Long? = null

    init { this.backgroundTimeoutSeconds = backgroundTimeoutSeconds }

    fun onBackgrounded() { if (backgroundedAt == null) backgroundedAt = clock.monotonicSeconds }

    /** @return true if the vault must be locked now (it stayed in the background at least [backgroundTimeoutSeconds]). */
    fun onForegrounded(): Boolean {
        val at = backgroundedAt ?: return false
        backgroundedAt = null
        return clock.monotonicSeconds - at >= backgroundTimeoutSeconds
    }

    /** Seconds until a lock is due while backgrounded (0 = now), or null if the app is in the foreground. For scheduling a timer. */
    fun secondsUntilLockDue(): Long? = backgroundedAt?.let { maxOf(0, backgroundTimeoutSeconds - (clock.monotonicSeconds - it)) }

    /** Screen off always locks. */
    fun onScreenOff(): Boolean { backgroundedAt = null; return true }
}
