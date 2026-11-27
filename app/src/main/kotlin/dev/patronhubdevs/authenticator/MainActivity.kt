package dev.patronhubdevs.authenticator

import android.os.Bundle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import dev.patronhubdevs.authenticator.core.security.SecureActivity
import dev.patronhubdevs.authenticator.ui.PhdApp

/** The single, launcher-only activity. FLAG_SECURE is set by [SecureActivity] before any content; the Compose UI is [PhdApp]. */
class MainActivity : SecureActivity() {
    private val container get() = (application as PhdApplication).container
    private var unsubscribe: (() -> Unit)? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)  // SecureActivity applies FLAG_SECURE first
        enableEdgeToEdge()                   // F-04: consistent edge-to-edge on every API level; screens pad for system bars and the IME
        unsubscribe = container.settingsPresenter.state.subscribe { applyScreenshotProtection(it.settings.screenshotProtection) }
        if (container.phase.value == null) container.initialize()
        setContent { PhdApp(container) }
    }

    override fun onUserInteraction() {
        super.onUserInteraction()
        container.touch()
    }

    override fun onDestroy() {
        unsubscribe?.invoke()
        super.onDestroy()
    }
}
