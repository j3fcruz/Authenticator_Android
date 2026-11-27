package dev.patronhubdevs.authenticator.ui

import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performTextInput
import androidx.compose.ui.test.performTextReplacement
import androidx.test.espresso.Espresso
import androidx.test.ext.junit.runners.AndroidJUnit4
import dev.patronhubdevs.authenticator.MainActivity
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

/**
 * End-to-end flows on the real app (real Room, Keystore state cipher, Argon2id — slow on purpose). Each test starts from a cleared package
 * (Test Orchestrator `clearPackageData`). Status: WRITTEN, BLOCKED.
 */
@RunWith(AndroidJUnit4::class)
class AppFlowUiTest {
    @get:Rule val compose = createAndroidComposeRule<MainActivity>()

    private val timeout = 30_000L

    private fun waitForText(text: String) = compose.waitUntil(timeout) { compose.onAllNodesWithTextExists(text) }
    private fun androidx.compose.ui.test.junit4.AndroidComposeTestRule<*, *>.onAllNodesWithTextExists(text: String) =
        onAllNodes(androidx.compose.ui.test.hasText(text, substring = true)).fetchSemanticsNodes().isNotEmpty()

    /** Lock screen: one password-style field plus the "Unlock Vault" button (tagged, because the heading has the same text). */
    private fun unlockWith(pin: String) { compose.onNode(androidx.compose.ui.test.hasSetTextAction()).performTextInput(pin); compose.onNodeWithTag("unlock").performClick() }

    private fun typePin(pin: String) = pin.forEach { compose.onNodeWithContentDescription("Digit $it").performClick() }

    private fun createVault(pin: String = "958314") {
        waitForText("Create my vault"); compose.onNodeWithText("Create my vault").performClick()
        typePin(pin); compose.onNodeWithText("Next").performClick()
        typePin(pin); compose.onNodeWithText("Done").performClick()
        waitForText("Save your backup codes")
        compose.onNodeWithText("I have saved my backup codes").performClick(); compose.onNodeWithText("Continue").performClick()
        compose.waitUntil(timeout) { compose.onAllNodesWithTextExists("Not now") || compose.onAllNodesWithTextExists("Your vault is ready") }
        if (compose.onAllNodesWithTextExists("Not now")) compose.onNodeWithText("Not now").performClick()
        compose.onNodeWithText("Continue").performClick()
        waitForText("No accounts yet")
    }

    @Test
    fun weakPinIsRefusedDuringSetup() {
        waitForText("Create my vault"); compose.onNodeWithText("Create my vault").performClick()
        typePin("123456"); compose.onNodeWithText("Next").performClick()
        waitForText("most commonly used")
    }

    @Test
    fun setupLockUnlockAndBackCannotRevealTheVault() {
        createVault()
        compose.onNodeWithContentDescription("Lock vault now").performClick()
        waitForText("Unlock Vault")
        Espresso.pressBackUnconditionally() // leaves the app; relaunch shows the lock screen again, never the dashboard
        compose.activityRule.scenario.recreate()
        waitForText("Unlock Vault")
        unlockWith("000000"); waitForText("Incorrect")
        unlockWith("958314"); waitForText("No accounts yet")
    }

    @Test
    fun manualAccountShowsACodeAndDuplicateIsDetected() {
        createVault()
        compose.onNodeWithText("Add account").performClick()
        compose.onNodeWithText("Service (issuer)").performTextInput("Example")
        compose.onNodeWithText("Account or username").performTextInput("alice@example.com")
        compose.onNodeWithText("Setup key").performTextInput("JBSWY3DPEHPK3PXP")
        compose.onNodeWithText("Save account").performClick()
        compose.waitUntil(timeout) { compose.onAllNodes(androidx.compose.ui.test.hasContentDescription("Example, alice@example.com", substring = true)).fetchSemanticsNodes().isNotEmpty() }
        compose.onNodeWithText("Add account").performClick()
        compose.onNodeWithText("Account or username").performTextInput("someone else")
        compose.onNodeWithText("Setup key").performTextInput("jbsw y3dp ehpk 3pxp")
        compose.onNodeWithText("Save account").performClick()
        waitForText("already in your vault")
    }

    @Test
    fun backupScreenRefusesShortPasswordsAndRestoreAsksForAFile() {
        createVault()
        compose.onNodeWithContentDescription("Settings").performClick()
        compose.onNodeWithText("Backup & restore").performClick()
        compose.onNodeWithText("Backup password (at least 8 characters)").performTextInput("short")
        compose.onNodeWithText("Repeat password").performTextReplacement("short")
        compose.onNodeWithText("Create and save backup").performClick()
        waitForText("at least 8 characters")
        compose.onNodeWithText("Choose backup file").assertExists()
    }

    @Test
    fun screenshotProtectionCanOnlyBeDisabledAfterConfirmation() {
        createVault()
        compose.onNodeWithContentDescription("Settings").performClick()
        compose.onNodeWithText("Screenshot protection").performClick()
        waitForText("Allow screenshots?")
        compose.onNodeWithText("Cancel").performClick()
        compose.activityRule.scenario.onActivity { a ->
            org.junit.Assert.assertNotEquals(0, a.window.attributes.flags and android.view.WindowManager.LayoutParams.FLAG_SECURE)
        }
    }
}
