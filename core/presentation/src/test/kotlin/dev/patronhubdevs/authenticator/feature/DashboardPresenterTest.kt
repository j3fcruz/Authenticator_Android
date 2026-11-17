package dev.patronhubdevs.authenticator.feature

import dev.patronhubdevs.authenticator.core.otp.OtpType
import dev.patronhubdevs.authenticator.feature.common.TextKey
import dev.patronhubdevs.authenticator.feature.settings.SortOrder
import dev.patronhubdevs.authenticator.feature.vault.AccountFilter
import dev.patronhubdevs.authenticator.feature.vault.AccountFilterKind
import dev.patronhubdevs.authenticator.feature.vault.DashboardEffect
import dev.patronhubdevs.authenticator.feature.vault.DashboardPresenter
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class DashboardPresenterTest {

    private fun presenter(rig: Rig) = DashboardPresenter(rig::provider, rig.manager, rig.clock, { rig.settings.current }, rig.runner)

    // ---------------------------------------------------------------- rendering and countdown

    @Test
    fun rendersRfcVectorCodesGroupedWithCountdown() {
        val rig = Rig(); rig.createVault(PIN, entry())
        val p = presenter(rig)
        rig.clock.epoch = 59; p.refresh()
        val item = p.state.value.items.single()
        assertEquals("287082", item.code); assertEquals("287 082", item.groupedCode)          // RFC 4226 counter 1 value, 6 digits
        assertEquals(1, item.secondsRemaining); assertEquals(1f / 30, item.progress, 1e-6f); assertTrue(item.warning)
        assertEquals("GitHub", item.title); assertEquals("octocat@example.com", item.subtitle)
    }

    @Test
    fun eightDigitCodesAreGroupedFourFour() {
        val rig = Rig(); rig.createVault(PIN, entry(digits = 8))
        rig.clock.epoch = 59
        val p = presenter(rig); p.refresh()
        assertEquals("94287082", p.state.value.items.single().code)                           // RFC 6238 Appendix B
        assertEquals("9428 7082", p.state.value.items.single().groupedCode)
    }

    @Test
    fun codesRefreshExactlyAtThePeriodBoundary() {
        val rig = Rig(); rig.createVault(PIN, entry())
        val p = presenter(rig)
        rig.clock.epoch = 59; p.refresh()
        assertEquals("287082", p.state.value.items.single().code)
        rig.clock.epoch = 60; p.tick()
        val after = p.state.value.items.single()
        assertEquals("359152", after.code); assertEquals(30, after.secondsRemaining); assertEquals(1f, after.progress); assertFalse(after.warning)
        rig.clock.epoch = 89; p.tick(); assertEquals("359152", p.state.value.items.single().code); assertEquals(1, p.state.value.items.single().secondsRemaining)
        rig.clock.epoch = 90; p.tick(); assertEquals("969429", p.state.value.items.single().code)
    }

    @Test
    fun countdownDecreasesSecondBySecondAndWarningStartsAtFiveSeconds() {
        val rig = Rig(); rig.createVault(PIN, entry())
        val p = presenter(rig)
        val seen = ArrayList<Pair<Int, Boolean>>()
        for (t in 30L..59L) { rig.clock.epoch = t; p.tick().also { if (t == 30L) p.refresh() }; p.tick(); seen += p.state.value.items.single().let { it.secondsRemaining to it.warning } }
        assertEquals((30 downTo 1).toList(), seen.map { it.first })
        assertEquals(seen.map { it.first <= 5 }, seen.map { it.second })
    }

    @Test
    fun customPeriodsAreHonoured() {
        val rig = Rig(); rig.createVault(PIN, entry(period = 60))
        rig.clock.epoch = 61
        val p = presenter(rig); p.refresh()
        assertEquals(59, p.state.value.items.single().secondsRemaining)
        assertEquals(60, p.state.value.items.single().periodSeconds)
    }

    @Test
    fun emptyVaultAndNoResultsFlags() {
        val rig = Rig(); rig.createVault()
        val p = presenter(rig); p.refresh()
        assertTrue(p.state.value.isEmptyVault); assertFalse(p.state.value.noResults)
        rig.session!!.add(entry()); p.refresh(); p.setQuery("zzz")
        assertFalse(p.state.value.isEmptyVault); assertTrue(p.state.value.noResults)
    }

    // ---------------------------------------------------------------- search / filter / sort / categories

    private fun populated(): Rig = Rig().also {
        it.createVault(PIN,
            entry("GitHub", "alice", seeded(1), favorite = true, category = "Work", created = 100),
            entry("Amazon", "bob@mail.com", seeded(2), category = "Shopping", created = 300),
            entry(null, "solo-account", seeded(3), created = 200),
            entry("Bank of Nowhere", "carol", seeded(4), favorite = true, category = "Finance", created = 400),
        )
    }

    @Test
    fun searchMatchesIssuerAccountAndCategoryCaseInsensitively() {
        val rig = populated(); val p = presenter(rig); p.refresh()
        p.setQuery("GIT"); assertEquals(listOf("GitHub"), p.state.value.items.map { it.title })
        p.setQuery("mail.com"); assertEquals(listOf("Amazon"), p.state.value.items.map { it.title })
        p.setQuery("finance"); assertEquals(listOf("Bank of Nowhere"), p.state.value.items.map { it.title })
        p.setQuery("solo"); assertEquals(listOf("solo-account"), p.state.value.items.map { it.title })
        p.setQuery("  "); assertEquals(4, p.state.value.items.size)
        p.setQuery("a".repeat(500)); assertEquals(DashboardPresenter.MAX_QUERY, p.state.value.query.length)
    }

    @Test
    fun filtersByFavoritesCategoryAndUncategorized() {
        val rig = populated(); val p = presenter(rig); p.refresh()
        p.setFilter(AccountFilter(AccountFilterKind.FAVORITES)); assertEquals(setOf("GitHub", "Bank of Nowhere"), p.state.value.items.map { it.title }.toSet())
        p.setFilter(AccountFilter(AccountFilterKind.CATEGORY, "work")); assertEquals(listOf("GitHub"), p.state.value.items.map { it.title })
        p.setFilter(AccountFilter(AccountFilterKind.UNCATEGORIZED)); assertEquals(listOf("solo-account"), p.state.value.items.map { it.title })
        p.setFilter(AccountFilter()); p.setQuery("bank"); p.setFilter(AccountFilter(AccountFilterKind.FAVORITES))
        assertEquals(listOf("Bank of Nowhere"), p.state.value.items.map { it.title }, "query and filter combine")
        assertEquals(listOf("Finance", "Shopping", "Work"), p.state.value.categories)
    }

    @Test
    fun sortsByIssuerAccountNewestAndFavoritesFirst() {
        val rig = populated(); val p = presenter(rig)
        p.refresh(); assertEquals(listOf("Amazon", "Bank of Nowhere", "GitHub", "solo-account"), p.state.value.items.map { it.title })
        rig.settings.setSortOrder(SortOrder.ACCOUNT_AZ); p.refresh(); assertEquals(listOf("alice", "bob@mail.com", "carol", "solo-account"), p.state.value.items.map { it.accountName })
        rig.settings.setSortOrder(SortOrder.NEWEST_FIRST); p.refresh(); assertEquals(listOf("Bank of Nowhere", "Amazon", "solo-account", "GitHub"), p.state.value.items.map { it.title })
        rig.settings.setSortOrder(SortOrder.FAVORITES_FIRST); p.refresh(); assertEquals(listOf("Bank of Nowhere", "GitHub", "Amazon", "solo-account"), p.state.value.items.map { it.title })
    }

    @Test
    fun groupingByCategoryPutsUncategorizedLast() {
        val rig = populated(); val p = presenter(rig)
        rig.settings.setGroupByCategory(true); p.refresh()
        assertEquals(listOf("Finance", "Shopping", "Work", null), p.state.value.sections.map { it.title })
        assertEquals(listOf("solo-account"), p.state.value.sections.last().items.map { it.title })
    }

    // ---------------------------------------------------------------- favourites, copy, tap to reveal

    @Test
    fun togglingFavoritePersistsAndSurvivesLockAndUnlock() {
        val rig = populated(); val p = presenter(rig); p.refresh()
        val id = p.state.value.items.first { it.title == "Amazon" }.id
        p.toggleFavorite(id)
        assertTrue(p.state.value.items.first { it.id == id }.favorite)
        rig.session!!.lock()
        val reopened = rig.manager.unlockWithPassword(PIN.toCharArray())
        assertTrue(reopened.entries().first { it.id == id }.favorite, "persisted to the vault")
    }

    @Test
    fun aFailedSaveRevertsTheFavoriteAndShowsAnError() {
        val flaky = FlakyStore(); val rig = Rig(store = flaky); rig.createVault(PIN, entry(favorite = false))
        val p = presenter(rig); p.refresh()
        val id = p.state.value.items.single().id
        flaky.failWrites = true
        p.toggleFavorite(id)
        assertFalse(p.state.value.items.single().favorite, "UI and memory match what is on disk")
        assertEquals(TextKey.SAVE_FAILED, p.state.value.message?.key)
        p.dismissMessage(); assertNull(p.state.value.message)
    }

    @Test
    fun copyEmitsAnEffectWithTheConfiguredClearDelay() {
        val rig = Rig(); rig.createVault(PIN, entry()); rig.clock.epoch = 59
        val p = presenter(rig); val fx = Capture(p.effects); p.refresh()
        p.copyCode(p.state.value.items.single().id)
        val copy = fx.last<DashboardEffect.CopyCode>()!!
        assertEquals("287082", copy.code); assertEquals("GitHub", copy.label); assertEquals(30, copy.clearAfterSeconds)
        rig.settings.setClipboardClear(0); p.copyCode(p.state.value.items.single().id)
        assertEquals(0, fx.last<DashboardEffect.CopyCode>()!!.clearAfterSeconds)
    }

    @Test
    fun tapToRevealHidesCodesUntilTappedAndHidesAgainAfterTenSeconds() {
        val rig = Rig(); rig.createVault(PIN, entry()); rig.settings.setTapToReveal(true); rig.clock.epoch = 100
        val p = presenter(rig); val fx = Capture(p.effects); p.refresh()
        val id = p.state.value.items.single().id
        assertNull(p.state.value.items.single().code, "hidden by default")
        p.reveal(id); assertNotNull(p.state.value.items.single().code)
        rig.clock.epoch = 109; p.tick(); assertNotNull(p.state.value.items.single().code)
        rig.clock.epoch = 110; p.tick(); assertNull(p.state.value.items.single().code)
        p.copyCode(id) // copying a hidden code reveals it first
        assertEquals(1, fx.all<DashboardEffect.CopyCode>().size)
        assertNotNull(p.state.value.items.single().code)
    }

    // ---------------------------------------------------------------- HOTP

    @Test
    fun hotpGeneratesTheCurrentCodeAdvancesAndPersistsTheCounter() {
        val rig = Rig(); rig.createVault(PIN, entry(type = OtpType.HOTP, counter = 0))
        val p = presenter(rig); p.refresh()
        val id = p.state.value.items.single().id
        assertNull(p.state.value.items.single().code, "no code until requested")
        p.generateHotp(id)
        assertEquals("755224", p.state.value.items.single().code, "RFC 4226 counter 0")
        p.generateHotp(id); assertEquals("287082", p.state.value.items.single().code, "counter 1")
        rig.session!!.lock()
        assertEquals(2L, rig.manager.unlockWithPassword(PIN.toCharArray()).entries().single().parameters.counter)
    }

    @Test
    fun aFailedSaveNeverRevealsAHotpCodeAndRestoresTheCounter() {
        val flaky = FlakyStore(); val rig = Rig(store = flaky); rig.createVault(PIN, entry(type = OtpType.HOTP, counter = 5))
        val p = presenter(rig); p.refresh()
        val id = p.state.value.items.single().id
        flaky.failWrites = true
        p.generateHotp(id)
        assertNull(p.state.value.items.single().code)
        assertEquals(5L, rig.session!!.get(id)!!.parameters.counter, "counter rolled back in memory")
        assertEquals(TextKey.SAVE_FAILED, p.state.value.message?.key)
        flaky.failWrites = false; p.generateHotp(id)
        assertEquals("254676", p.state.value.items.single().code, "RFC 4226 counter 5")
    }

    @Test
    fun hotpCodeHidesAfterSixtySeconds() {
        val rig = Rig(); rig.createVault(PIN, entry(type = OtpType.HOTP))
        val p = presenter(rig); p.refresh(); p.generateHotp(p.state.value.items.single().id)
        rig.clock.epoch += 59; p.tick(); assertNotNull(p.state.value.items.single().code)
        rig.clock.epoch += 1; p.tick(); assertNull(p.state.value.items.single().code)
    }

    // ---------------------------------------------------------------- locking

    @Test
    fun lockingClearsEverythingAndNothingReappearsWithoutAnUnlock() {
        val rig = populated(); val p = presenter(rig); p.refresh()
        p.setQuery("git")
        rig.session!!.lock()
        p.tick()
        assertTrue(p.state.value.locked)
        assertTrue(p.state.value.items.isEmpty() && p.state.value.sections.isEmpty() && p.state.value.query.isEmpty() && p.state.value.categories.isEmpty())
        assertEquals(0, p.state.value.totalCount)
        p.refresh(); assertTrue(p.state.value.locked, "refresh on a locked session stays locked")
        p.copyCode(java.util.UUID.randomUUID()); p.toggleFavorite(java.util.UUID.randomUUID()); p.generateHotp(java.util.UUID.randomUUID())
        assertTrue(p.state.value.items.isEmpty())
    }

    @Test
    fun onLockedWipesCachedCodesEvenIfTheSessionObjectIsStillAlive() {
        val rig = Rig(); rig.createVault(PIN, entry()); rig.clock.epoch = 59
        val p = presenter(rig); p.refresh()
        assertNotNull(p.state.value.items.single().code)
        p.onLocked()
        assertTrue(p.state.value.locked); assertTrue(p.state.value.items.isEmpty())
        assertFalse(p.state.value.toString().contains("287082"), "no code text remains in state")
    }

    @Test
    fun theNextUnlockStartsFromAFreshStateWithNoStaleQueryOrFilter() {
        val rig = populated(); val p = presenter(rig); p.refresh(); p.setQuery("git"); p.setFilter(AccountFilter(AccountFilterKind.FAVORITES))
        p.onLocked()
        rig.session = rig.manager.unlockWithPassword(PIN.toCharArray()); p.refresh()
        assertEquals("", p.state.value.query); assertEquals(AccountFilter(), p.state.value.filter); assertEquals(4, p.state.value.items.size)
    }

    @Test
    fun iconsAreResolvedFromKeyKeywordOrLetter() {
        val rig = Rig(); rig.createVault(PIN, entry("GitHub", "a", seeded(1)), entry("Acme", "b", seeded(2), iconKey = "bank"), entry("Zed Corp", "c", seeded(3)))
        val p = presenter(rig); p.refresh()
        val byTitle = p.state.value.items.associateBy { it.title }
        assertEquals("code", byTitle.getValue("GitHub").icon.builtinKey)
        assertEquals("bank", byTitle.getValue("Acme").icon.builtinKey)
        assertNull(byTitle.getValue("Zed Corp").icon.builtinKey); assertEquals("Z", byTitle.getValue("Zed Corp").icon.letter)
    }
}
