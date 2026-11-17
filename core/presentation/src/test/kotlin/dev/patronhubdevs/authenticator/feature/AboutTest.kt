package dev.patronhubdevs.authenticator.feature

import dev.patronhubdevs.authenticator.feature.about.AboutBuilder
import dev.patronhubdevs.authenticator.feature.about.AboutPresenter
import dev.patronhubdevs.authenticator.feature.about.AppIdentityInputs
import dev.patronhubdevs.authenticator.feature.about.Changelog
import dev.patronhubdevs.authenticator.feature.about.PublisherIdentity
import dev.patronhubdevs.authenticator.feature.about.SafeLinks
import dev.patronhubdevs.authenticator.feature.about.TechnologyItem
import dev.patronhubdevs.authenticator.feature.about.TechnologySource
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.io.File
import java.time.ZoneOffset

class AboutTest {
    private fun inputs(name: String = "1.0.0-rc2", code: Long = 6, type: String = "release", tech: List<TechnologyItem> = emptyList()) =
        AppIdentityInputs("PatronHubDevs Authenticator", name, code, "dev.patronhubdevs.authenticator", type, "13", 33, tech)

    @Test
    fun publisherIdentityIsExactlyTheOfficialOne() {
        assertEquals("PatronHubDevs IT Services", PublisherIdentity.PUBLISHER_NAME)
        assertEquals("https://patronhubdevs.com", PublisherIdentity.PUBLISHER_WEBSITE)
        assertEquals("Official Website", PublisherIdentity.PUBLISHER_WEBSITE_LABEL)
        assertEquals("https://authenticator.patronhubdevs.com", PublisherIdentity.PRODUCT_WEBSITE)
        assertEquals("Official Product Website", PublisherIdentity.PRODUCT_WEBSITE_LABEL)
        assertEquals("© 2027 PatronHubDevs IT Services. All rights reserved.", PublisherIdentity.copyright(2027))
    }

    @Test
    fun aboutInfoComesFromTheSuppliedInputsAndShowsBothWebsites() {
        val info = AboutBuilder.build(inputs(type = "debug"), 2026)
        assertEquals("1.0.0-rc2", info.versionName); assertEquals(6L, info.versionCode); assertEquals("Debug", info.buildType)
        assertEquals("dev.patronhubdevs.authenticator", info.applicationId); assertEquals("Android 13 (API 33)", info.androidVersion)
        assertEquals("https://authenticator.patronhubdevs.com", info.productWebsite); assertEquals("https://patronhubdevs.com", info.publisherWebsite)
        assertTrue(info.productWebsite != info.publisherWebsite, "product and publisher websites stay distinct")
        assertEquals("© 2026 PatronHubDevs IT Services. All rights reserved.", info.copyright)
    }

    @Test
    fun changelogMatchesOnlyTheExactInstalledVersion() {
        assertEquals("1.0.0-rc2", Changelog.forInstalled("1.0.0-rc2", 6)!!.versionName)
        assertEquals("1.0.0-rc2", Changelog.forInstalled("1.0.0-rc2-debug", 6)!!.versionName, "debug suffix ignored")
        assertEquals("1.0.0-rc1", Changelog.forInstalled("1.0.0-rc1", 5)!!.versionName)
        assertNull(Changelog.forInstalled("1.0.0-rc2", 5), "name/code mismatch never shows another release")
        assertNull(Changelog.forInstalled("1.0.0", 7), "a version without notes shows none rather than a different release's")
        assertNull(AboutBuilder.build(inputs("9.9.9", 99), 2026).changelog)
        assertEquals(Changelog.ENTRIES.size, Changelog.ENTRIES.map { it.versionName }.toSet().size, "one entry per version")
        assertEquals(Changelog.ENTRIES.size, Changelog.ENTRIES.map { it.versionCode }.toSet().size)
        assertTrue(Changelog.ENTRIES.all { e -> listOf(e.newFeatures, e.improvements, e.bugFixes, e.performance, e.security).any { it.isNotEmpty() } })
    }

    @Test
    fun theVersionBeingBuiltHasItsOwnChangelogEntry() {
        val props = File("../../gradle.properties").readLines().mapNotNull { l -> l.split("=", limit = 2).takeIf { it.size == 2 }?.let { it[0].trim() to it[1].trim() } }.toMap()
        val name = props.getValue("phd.versionName"); val code = props.getValue("phd.versionCode").toLong()
        assertNotNull(Changelog.forInstalled(name, code), "gradle.properties says $name ($code) but Changelog has no entry for it")
        assertEquals(Changelog.ENTRIES.maxOf { it.versionCode }, code, "the newest changelog entry is the version being built")
        val gradle = File("../../app/build.gradle.kts").readText()
        assertTrue(gradle.contains("providers.gradleProperty(\"phd.versionName\")") && gradle.contains("providers.gradleProperty(\"phd.versionCode\")"), "app version comes from gradle.properties")
    }

    @Test
    fun onlyHttpsPatronHubDevsLinksAreAllowed() {
        for (ok in listOf("https://patronhubdevs.com", "https://authenticator.patronhubdevs.com", "https://my-weather.patronhubdevs.com/about")) assertTrue(SafeLinks.isAllowed(ok), ok)
        for (bad in listOf("http://patronhubdevs.com", "https://patronhubdevs.com.evil.example", "https://evilpatronhubdevs.com", "https://patronhubdevs.com@evil.example",
            "javascript:alert(1)", "https://patronhubdevs.com/?q=<x>", "intent://patronhubdevs.com", "", "https://-bad.patronhubdevs.com", "HTTPS://patronhubdevs.com"))
            assertFalse(SafeLinks.isAllowed(bad), bad)
    }

    @Test
    fun presenterWorksOfflineUsesTheCurrentYearAndAddsTheRuntimeSqliteVersion() {
        val clock = FakeClock(epoch = 1_798_761_600L) // 2027-01-01T00:00:00Z
        val tech = listOf(TechnologyItem("Kotlin runtime", "2.2.20", TechnologySource.RUNTIME), TechnologyItem("Empty", "", TechnologySource.BUILD))
        val p = AboutPresenter({ inputs(tech = tech) }, { "3.45.1" }, clock, ZoneOffset.UTC)
        p.load()
        val info = p.state.value!!
        assertEquals("© 2027 PatronHubDevs IT Services. All rights reserved.", info.copyright)
        assertEquals(listOf("Kotlin runtime", "SQLite (vault storage)"), info.technologies.map { it.name }, "blank versions omitted, SQLite added")
        val noDb = AboutPresenter({ inputs() }, { null }, clock, ZoneOffset.UTC).also { it.load() }
        assertTrue(noDb.state.value!!.technologies.isEmpty(), "unavailable engine info is omitted, never invented")
        val junk = AboutPresenter({ inputs() }, { "<script>" }, clock, ZoneOffset.UTC).also { it.load() }
        assertTrue(junk.state.value!!.technologies.isEmpty())
    }

    @Test
    fun aboutLoadsWithoutBlockingTheUi() {
        val deferred = DeferredRunner()
        val p = AboutPresenter({ inputs() }, { "3.45.1" }, FakeClock(), runner = deferred)
        p.load()
        assertNotNull(p.state.value, "identity shown immediately"); assertEquals(1, deferred.pending)
        deferred.flush(); assertEquals("3.45.1", p.state.value!!.technologies.single().version)
    }
}
