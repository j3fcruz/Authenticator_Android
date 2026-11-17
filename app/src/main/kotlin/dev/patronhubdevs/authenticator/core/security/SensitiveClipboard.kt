package dev.patronhubdevs.authenticator.core.security

import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.PersistableBundle

/**
 * Copies one-time codes marked as sensitive (Android 13+ hides them from the clipboard preview) and removes them again after
 * the configured delay (0 = only when the vault locks) or when the vault locks — but only if the clipboard still holds our text (or cannot be read from the background).
 */
class SensitiveClipboard(context: Context) {
    private val manager = context.applicationContext.getSystemService(ClipboardManager::class.java)
    private val handler = Handler(Looper.getMainLooper())
    private var pending: String? = null
    private val clearRunnable = Runnable { clearIfOurs() }

    fun copy(label: String, text: String, clearAfterSeconds: Int) {
        val clip = ClipData.newPlainText(label, text)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            clip.description.extras = PersistableBundle().apply { putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true) }
        }
        manager.setPrimaryClip(clip)
        pending = text
        handler.removeCallbacks(clearRunnable)
        if (clearAfterSeconds > 0) handler.postDelayed(clearRunnable, clearAfterSeconds * 1000L)
    }

    fun clearIfOurs() {
        handler.removeCallbacks(clearRunnable)
        val ours = pending ?: return
        pending = null
        val current = try { manager.primaryClip } catch (_: SecurityException) { null }
        val holdsOurs = current != null && current.itemCount > 0 && current.getItemAt(0).text?.toString() == ours
        if (holdsOurs || current == null) {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) manager.clearPrimaryClip() else manager.setPrimaryClip(ClipData.newPlainText("", ""))
        }
    }
}
