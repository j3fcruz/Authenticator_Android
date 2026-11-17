package dev.patronhubdevs.authenticator.core.security

import android.os.SystemClock
import dev.patronhubdevs.authenticator.core.vault.VaultClock

/** `elapsedRealtime` keeps counting while the device sleeps (unlike `System.nanoTime`), so auto-lock cannot be outlasted by a sleeping phone. */
object AndroidVaultClock : VaultClock {
    override val epochSeconds: Long get() = System.currentTimeMillis() / 1000
    override val monotonicSeconds: Long get() = SystemClock.elapsedRealtime() / 1000
}
