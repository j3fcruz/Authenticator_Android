package dev.patronhubdevs.authenticator

import android.view.WindowManager
import androidx.lifecycle.Lifecycle
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.uiautomator.UiDevice
import dev.patronhubdevs.authenticator.core.crypto.Argon2idLimits
import dev.patronhubdevs.authenticator.core.crypto.Argon2idParams
import dev.patronhubdevs.authenticator.core.vault.InMemoryVaultStore
import dev.patronhubdevs.authenticator.core.vault.VaultManager
import dev.patronhubdevs.authenticator.core.vault.VaultSession
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/** Status: WRITTEN, BLOCKED (needs a device/emulator). Real lifecycle events drive the real [AppContainer] lock path. */
@RunWith(AndroidJUnit4::class)
class SecureWindowAndLockInstrumentedTest {
    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val container get() = (instrumentation.targetContext.applicationContext as PhdApplication).container

    private fun unlockedTestSession(): VaultSession {
        val manager = VaultManager(InMemoryVaultStore(), kdfParams = Argon2idParams(64, 1, 1), limits = Argon2idLimits(8, 4096, 1, 10, 1, 8))
        return manager.create("246810".toCharArray()).also { container.onUnlocked(it) }
    }

    private fun awaitLocked(session: VaultSession, timeoutMs: Long = 5_000): Boolean {
        val end = System.currentTimeMillis() + timeoutMs
        while (System.currentTimeMillis() < end) { if (session.isLocked) return true; Thread.sleep(50) }
        return session.isLocked
    }

    @Test
    fun everyScreenIsFlagSecure() {
        ActivityScenario.launch(MainActivity::class.java).use { scenario ->
            scenario.onActivity { activity ->
                assertNotEquals("FLAG_SECURE must be set", 0, activity.window.attributes.flags and WindowManager.LayoutParams.FLAG_SECURE)
            }
        }
    }

    @Test
    fun backgroundingTheAppLocksTheVaultAndClearsTheContainer() {
        val session = unlockedTestSession()
        var notified = false
        container.addLockListener { notified = true }
        ActivityScenario.launch(MainActivity::class.java).use { scenario ->
            assertFalse(session.isLocked)
            scenario.moveToState(Lifecycle.State.CREATED) // activity stopped; ProcessLifecycleOwner emits ON_STOP after its ~700 ms debounce
            assertTrue("vault must lock when the app goes to the background", awaitLocked(session))
            assertTrue("UI listeners must be told so they can drop derived state", notified)
        }
        assertEquals(null, container.session)
    }

    /** rc5 fingerprint fix: navigation is reset to the Lock screen once per real lock, never again while already locked. */
    @Test
    fun lockingAnAlreadyLockedVaultDoesNotRebuildTheLockScreen() {
        val session = unlockedTestSession()
        var notified = 0
        val listener: () -> Unit = { notified++ }
        container.addLockListener(listener)
        try {
            instrumentation.runOnMainSync { container.lockVault(); container.lockVault(); container.lockVault() }
            assertTrue(session.isLocked)
            assertEquals(1, notified)
        } finally { container.removeLockListener(listener) }
    }

    @Test
    fun screenOffLocksTheVaultImmediately() {
        val session = unlockedTestSession()
        val device = UiDevice.getInstance(instrumentation)
        ActivityScenario.launch(MainActivity::class.java).use {
            device.sleep()
            try { assertTrue("screen off must lock", awaitLocked(session)) } finally { device.wakeUp() }
        }
    }

    @Test
    fun anInactivityTimeoutLocksAnIdleForegroundSession() {
        val session = unlockedTestSession()
        session.autoLockTimeoutSeconds = 2
        Thread.sleep(3_000)
        assertTrue(session.isLocked)
    }
}
