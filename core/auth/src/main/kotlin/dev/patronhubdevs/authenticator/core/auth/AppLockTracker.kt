package dev.patronhubdevs.authenticator.core.auth

import dev.patronhubdevs.authenticator.core.vault.VaultClock

/**
 * Decides when the *app* going to the background / the screen turning off must lock the vault. Pure logic; the Android layer feeds it
 * ProcessLifecycleOwner and ACTION_SCREEN_OFF events. Use a clock that keeps counting in deep sleep (Android: `elapsedRealtime`).
 *
 * External-activity grace (F-01): opening a system picker (Storage Access Framework) stops every activity of the app, which is indistinguishable
 * from leaving it. Right before launching such a picker the app calls [expectExternalActivity]; the next background period then gets at most
 * [externalActivityGraceSeconds] (or the normal background timeout, if longer). The grace is single-use, expires on its own, is consumed when the
 * app returns to the foreground, and never overrides screen-off. Leaving the app any other way still locks exactly as before.
 */
class AppLockTracker(
    private val clock: VaultClock,
    backgroundTimeoutSeconds: Long = 0,
    val externalActivityGraceSeconds: Long = DEFAULT_EXTERNAL_ACTIVITY_GRACE_SECONDS,
) {
    var backgroundTimeoutSeconds: Long = backgroundTimeoutSeconds
        set(value) { require(value >= 0); field = value }

    private var backgroundedAt: Long? = null
    private var externalArmedAt: Long? = null

    init {
        this.backgroundTimeoutSeconds = backgroundTimeoutSeconds
        require(externalActivityGraceSeconds in 1..MAX_EXTERNAL_ACTIVITY_GRACE_SECONDS)
    }

    /** Call immediately before launching a system UI the user must complete and return from (file picker). Single use. */
    @Synchronized fun expectExternalActivity() { externalArmedAt = clock.monotonicSeconds }

    /** The picker returned (result or cancel): the grace is no longer needed. */
    @Synchronized fun externalActivityFinished() { externalArmedAt = null }

    /** True while an armed grace is still within its window. */
    @Synchronized fun isExternalActivityExpected(): Boolean = activeArm() != null

    private fun activeArm(): Long? = externalArmedAt?.takeIf { clock.monotonicSeconds - it < externalActivityGraceSeconds }

    @Synchronized fun onBackgrounded() { if (backgroundedAt == null) backgroundedAt = clock.monotonicSeconds }

    /** Deadline (monotonic seconds) at which a background period must have locked, or null in the foreground. */
    private fun deadline(): Long? {
        val at = backgroundedAt ?: return null
        val normal = at + backgroundTimeoutSeconds
        val arm = externalArmedAt ?: return normal
        // Only a grace armed before (or at) the moment of backgrounding counts, and it ends grace-seconds after arming.
        return if (arm <= at && at - arm < externalActivityGraceSeconds) maxOf(normal, arm + externalActivityGraceSeconds) else normal
    }

    /** @return true if the vault must be locked now. Consumes the external-activity grace. */
    @Synchronized fun onForegrounded(): Boolean {
        val due = deadline() ?: return false
        backgroundedAt = null
        externalArmedAt = null
        return clock.monotonicSeconds >= due
    }

    /** Seconds until a lock is due while backgrounded (0 = now), or null if the app is in the foreground. For scheduling a timer. */
    @Synchronized fun secondsUntilLockDue(): Long? = deadline()?.let { maxOf(0, it - clock.monotonicSeconds) }

    /** Screen off always locks, armed grace or not. */
    @Synchronized fun onScreenOff(): Boolean { backgroundedAt = null; externalArmedAt = null; return true }

    companion object {
        const val DEFAULT_EXTERNAL_ACTIVITY_GRACE_SECONDS = 120L
        const val MAX_EXTERNAL_ACTIVITY_GRACE_SECONDS = 600L
    }
}
