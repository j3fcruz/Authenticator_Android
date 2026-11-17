package dev.patronhubdevs.authenticator.core.security

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.os.Handler
import android.os.Looper
import androidx.core.content.ContextCompat
import androidx.lifecycle.DefaultLifecycleObserver
import androidx.lifecycle.LifecycleOwner
import androidx.lifecycle.ProcessLifecycleOwner
import dev.patronhubdevs.authenticator.AppContainer

/**
 * Locks the vault from process lifecycle events: app backgrounded (immediately, or after the configured delay — also while the user never
 * returns), app foregrounded after the delay elapsed (the clock keeps counting in deep sleep), and screen off (always, immediately).
 * The decisions live in the unit-tested `AppLockTracker`; this class only forwards platform events. The receiver is registered at runtime
 * (never in the manifest) and not exported.
 */
class AppLockObserver(private val container: AppContainer) : DefaultLifecycleObserver {
    private val handler = Handler(Looper.getMainLooper())
    private val lockRunnable = Runnable { container.lockVault() }

    private val screenOffReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            if (intent.action == Intent.ACTION_SCREEN_OFF) {
                handler.removeCallbacks(lockRunnable)
                container.lockTracker.onScreenOff()
                container.lockVault()
            }
        }
    }

    fun register(context: Context) {
        ProcessLifecycleOwner.get().lifecycle.addObserver(this)
        ContextCompat.registerReceiver(context, screenOffReceiver, IntentFilter(Intent.ACTION_SCREEN_OFF), ContextCompat.RECEIVER_NOT_EXPORTED)
    }

    override fun onStop(owner: LifecycleOwner) {
        container.lockTracker.onBackgrounded()
        val due = container.lockTracker.secondsUntilLockDue() ?: return
        if (due == 0L) container.lockVault() else handler.postDelayed(lockRunnable, due * 1000)
    }

    override fun onStart(owner: LifecycleOwner) {
        handler.removeCallbacks(lockRunnable)
        if (container.lockTracker.onForegrounded()) container.lockVault()
    }
}
