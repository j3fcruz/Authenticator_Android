package dev.patronhubdevs.authenticator.core.security

import android.os.Build
import android.os.Bundle
import android.view.WindowManager
import androidx.fragment.app.FragmentActivity

/**
 * Base class of EVERY activity in the app (enforced by tools/manifest-audit). FLAG_SECURE is applied before the window is attached, so
 * OTP codes and the vault never appear in screenshots, screen recordings, the recents thumbnail or non-secure displays.
 */
abstract class SecureActivity : FragmentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
        super.onCreate(savedInstanceState)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) setRecentsScreenshotEnabled(false)
    }

    /**
     * Protection is ON by default (above, before any content exists). Only an explicit, confirmed user setting may relax it at runtime;
     * it is re-applied whenever the setting changes.
     */
    protected fun applyScreenshotProtection(enabled: Boolean) {
        if (enabled) window.addFlags(WindowManager.LayoutParams.FLAG_SECURE) else window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) setRecentsScreenshotEnabled(!enabled)
    }
}
