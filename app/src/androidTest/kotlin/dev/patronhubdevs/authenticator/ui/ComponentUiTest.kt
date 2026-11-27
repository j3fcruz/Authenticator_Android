package dev.patronhubdevs.authenticator.ui

import androidx.compose.ui.test.assertHasClickAction
import androidx.compose.ui.test.assertHeightIsAtLeast
import androidx.compose.ui.test.assertIsEnabled
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.assertWidthIsAtLeast
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.longClick
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performTouchInput
import androidx.compose.ui.test.performTextInput
import androidx.compose.ui.unit.dp
import androidx.test.ext.junit.runners.AndroidJUnit4
import dev.patronhubdevs.authenticator.feature.design.Dimens
import dev.patronhubdevs.authenticator.feature.settings.ThemeMode
import dev.patronhubdevs.authenticator.feature.vault.AccountItem
import dev.patronhubdevs.authenticator.feature.vault.IconSpec
import dev.patronhubdevs.authenticator.ui.components.CountdownRing
import dev.patronhubdevs.authenticator.ui.components.PinDots
import dev.patronhubdevs.authenticator.ui.components.PinPad
import dev.patronhubdevs.authenticator.ui.components.TypedConfirmDialog
import dev.patronhubdevs.authenticator.ui.screens.AccountCard
import dev.patronhubdevs.authenticator.ui.theme.PhdTheme
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import java.util.UUID

/** Compose UI component tests. Status: WRITTEN, BLOCKED (no Android SDK/device in the authoring environment). */
@RunWith(AndroidJUnit4::class)
class ComponentUiTest {
    @get:Rule val compose = createComposeRule()

    private fun item(code: String?, seconds: Int = 12, hotp: Boolean = false, favorite: Boolean = false) = AccountItem(

    /** rc4: long-press = transfer QR; account details moved to the ⓘ button. WRITTEN (run with connectedDebugAndroidTest). */
    @Test
    fun longPressStartsTransferAndInfoButtonOpensDetails() {
        var transfer = 0; var details = 0
        compose.setContent { PhdTheme(ThemeMode.LIGHT) { AccountCard(item("123456"), true, {}, {}, {}, onOpen = { details++ }, onRefreshHotp = {}, onTransfer = { transfer++ }) } }
        compose.onNodeWithText("123 456", substring = true, useUnmergedTree = true).performTouchInput { longClick() }
        compose.onNodeWithContentDescription("Account details").performClick()
        assertEquals(1, transfer); assertEquals(1, details)
    }
        UUID.randomUUID(), "GitHub", "octocat", "GitHub", "octocat", IconSpec("code", "G", 0), favorite, null, hotp, 6, 30,
        code, code?.let { it.substring(0, 3) + " " + it.substring(3) }, seconds, seconds / 30f, seconds <= 5,
    )

    @Test
    fun accountCardRendersGroupedCodeAndAnAccessibleDescription() {
        compose.setContent { PhdTheme(ThemeMode.LIGHT) { AccountCard(item("287082"), true, {}, {}, {}, {}, {}) } }
        compose.onNodeWithContentDescription("GitHub, octocat, code 2 8 7 0 8 2, expires in 12 seconds").assertHasClickAction()
        compose.onNodeWithContentDescription("Copy code", useUnmergedTree = true).assertWidthIsAtLeast(Dimens.MIN_TOUCH_TARGET_DP.dp).assertHeightIsAtLeast(Dimens.MIN_TOUCH_TARGET_DP.dp)
        compose.onNodeWithContentDescription("Add to favorites", useUnmergedTree = true).assertHeightIsAtLeast(Dimens.MIN_TOUCH_TARGET_DP.dp)
    }

    @Test
    fun hiddenAndHotpCodesNeverExposeDigitsToAccessibility() {
        compose.setContent { PhdTheme(ThemeMode.DARK) { AccountCard(item(null), true, {}, {}, {}, {}, {}) } }
        compose.onNodeWithContentDescription("GitHub, octocat, code hidden, double tap to reveal").assertHasClickAction()
    }

    @Test
    fun cardActionsInvokeTheirCallbacks() {
        var copies = 0; var favorites = 0
        compose.setContent { PhdTheme(ThemeMode.LIGHT) { AccountCard(item("287082"), true, onTap = {}, onCopy = { copies++ }, onFavorite = { favorites++ }, onOpen = {}, onRefreshHotp = {}) } }
        compose.onNodeWithContentDescription("Copy code", useUnmergedTree = true).performClick()
        compose.onNodeWithContentDescription("Add to favorites", useUnmergedTree = true).performClick()
        assertEquals(1, copies); assertEquals(1, favorites)
    }

    @Test
    fun countdownRingAnnouncesRemainingTime() {
        compose.setContent { PhdTheme(ThemeMode.LIGHT) { CountdownRing(0.2f, 6, warning = false) } }
        compose.onNodeWithContentDescription("6 seconds remaining").assertExists()
    }

    @Test
    fun pinPadKeysAreLargeLabelledAndDotsNeverShowDigits() {
        val typed = StringBuilder()
        compose.setContent { PhdTheme(ThemeMode.LIGHT) { PinDots(typed.length); PinPad({ typed.append(it) }, {}, {}, true, "Unlock") } }
        for (d in "958314") compose.onNodeWithContentDescription("Digit $d").assertWidthIsAtLeast(Dimens.MIN_TOUCH_TARGET_DP.dp).performClick()
        assertEquals("958314", typed.toString())
        compose.onNodeWithContentDescription("Delete last digit").assertHeightIsAtLeast(Dimens.MIN_TOUCH_TARGET_DP.dp)
        compose.onNodeWithText("958314").assertDoesNotExist()
    }

    @Test
    fun destructiveConfirmationStaysDisabledUntilThePhraseIsTyped() {
        var confirmed: String? = null
        compose.setContent { PhdTheme(ThemeMode.LIGHT) { TypedConfirmDialog("Replace?", "body", "REPLACE", "Replace", { confirmed = it }, {}) } }
        compose.onNodeWithText("Replace").assertIsNotEnabled()
        compose.onNodeWithText("Type REPLACE").performTextInput("REPLACE")
        compose.onNodeWithText("Replace").assertIsEnabled().performClick()
        assertEquals("REPLACE", confirmed)
    }
}

/** About signature rendering + link handling. Status: WRITTEN (run with connectedDebugAndroidTest). */
@RunWith(AndroidJUnit4::class)
class AboutScreenUiTest {
    @get:Rule val compose = createComposeRule()

    private val info = dev.patronhubdevs.authenticator.feature.about.AboutBuilder.build(
        dev.patronhubdevs.authenticator.feature.about.AppIdentityInputs("PatronHubDevs Authenticator", "1.0.0-rc2", 6, "dev.patronhubdevs.authenticator", "release", "13", 33, emptyList()), 2026,
    )

    @Test
    fun showsIdentityChangelogWebsitesAndCopyright() {
        val opened = ArrayList<String>()
        compose.setContent { PhdTheme(ThemeMode.LIGHT) { dev.patronhubdevs.authenticator.ui.screens.AboutContent(info, { opened += it }) } }
        compose.onNodeWithText("1.0.0-rc2").assertExists()
        compose.onNodeWithText("PatronHubDevs IT Services").assertExists()
        compose.onNodeWithText("What's new in 1.0.0-rc2").assertExists()
        compose.onNodeWithText("© 2026 PatronHubDevs IT Services. All rights reserved.").assertExists()
        compose.onNodeWithContentDescription("https://authenticator.patronhubdevs.com, opens in your browser").performClick()
        compose.onNodeWithContentDescription("https://patronhubdevs.com, opens in your browser").performClick()
        assertEquals(listOf("https://authenticator.patronhubdevs.com", "https://patronhubdevs.com"), opened)
    }

    @Test
    fun installedPackageValuesComeFromTheRuntime() {
        val container = (androidx.test.platform.app.InstrumentationRegistry.getInstrumentation().targetContext.applicationContext as dev.patronhubdevs.authenticator.PhdApplication).container
        val inputs = container.appIdentityInputs()
        assertEquals(androidx.test.platform.app.InstrumentationRegistry.getInstrumentation().targetContext.packageName, inputs.applicationId)
        assertEquals(dev.patronhubdevs.authenticator.BuildConfig.VERSION_CODE.toLong(), inputs.versionCode)
        assertEquals(android.os.Build.VERSION.SDK_INT, inputs.sdkInt)
        org.junit.Assert.assertNotNull(container.sqliteVersion())
    }
}
