package dev.patronhubdevs.authenticator.feature.vault

import dev.patronhubdevs.authenticator.core.otp.OtpGenerator
import dev.patronhubdevs.authenticator.core.otp.OtpType
import dev.patronhubdevs.authenticator.core.otp.TotpGenerator
import dev.patronhubdevs.authenticator.core.vault.VaultClock
import dev.patronhubdevs.authenticator.core.vault.VaultEntry
import dev.patronhubdevs.authenticator.core.vault.VaultManager
import dev.patronhubdevs.authenticator.core.vault.VaultSession
import dev.patronhubdevs.authenticator.feature.common.AsyncRunner
import dev.patronhubdevs.authenticator.feature.common.Effects
import dev.patronhubdevs.authenticator.feature.common.ImmediateRunner
import dev.patronhubdevs.authenticator.feature.common.StateHolder
import dev.patronhubdevs.authenticator.feature.common.TextKey
import dev.patronhubdevs.authenticator.feature.common.UiText
import dev.patronhubdevs.authenticator.feature.design.Dimens
import dev.patronhubdevs.authenticator.feature.settings.AppSettings
import dev.patronhubdevs.authenticator.feature.settings.SortOrder
import java.util.Locale
import java.util.UUID

enum class AccountFilterKind { ALL, FAVORITES, CATEGORY, UNCATEGORIZED }

data class AccountFilter(val kind: AccountFilterKind = AccountFilterKind.ALL, val category: String? = null)

/** One row of the dashboard. [code] is null while hidden (tap-to-reveal) or not yet generated (HOTP). */
data class AccountItem(
    val id: UUID,
    val issuer: String?,
    val accountName: String,
    val title: String,
    val subtitle: String,
    val icon: IconSpec,
    val favorite: Boolean,
    val category: String?,
    val isHotp: Boolean,
    val digits: Int,
    val periodSeconds: Int,
    val code: String?,
    val groupedCode: String?,
    val secondsRemaining: Int,
    val progress: Float,
    val warning: Boolean,
)

data class AccountSection(val title: String?, val items: List<AccountItem>)

data class DashboardState(
    val items: List<AccountItem> = emptyList(),
    val sections: List<AccountSection> = emptyList(),
    val totalCount: Int = 0,
    val query: String = "",
    val filter: AccountFilter = AccountFilter(),
    val categories: List<String> = emptyList(),
    val locked: Boolean = false,
    val message: UiText? = null,
) {
    val isEmptyVault: Boolean get() = totalCount == 0 && !locked
    val noResults: Boolean get() = totalCount > 0 && items.isEmpty()
}

sealed interface DashboardEffect {
    /** The UI copies [code] to the clipboard (marked sensitive) and clears it after [clearAfterSeconds] (0 = never). */
    data class CopyCode(val label: String, val code: String, val clearAfterSeconds: Int) : DashboardEffect
}

/**
 * Dashboard logic. Codes live only in this object's memory and in the emitted state; [onLocked] clears everything. Time comes from
 * [VaultClock] so countdowns and refreshes are deterministic in tests. The Android layer calls [tick] about once per second while visible.
 */
class DashboardPresenter(
    private val sessionProvider: () -> VaultSession?,
    private val manager: VaultManager,
    private val clock: VaultClock,
    private val settings: () -> AppSettings,
    private val runner: AsyncRunner = ImmediateRunner,
) {
    val state = StateHolder(DashboardState())
    val effects = Effects<DashboardEffect>()

    private var entries: List<VaultEntry> = emptyList()
    private var query = ""
    private var filter = AccountFilter()
    private var message: UiText? = null
    private val totpCache = HashMap<UUID, Pair<Long, String>>()          // id -> (time step, code)
    private val revealedUntil = HashMap<UUID, Long>()
    private val hotpShown = HashMap<UUID, Pair<String, Long>>()         // id -> (code, hide at epoch second)

    fun refresh() {
        val session = sessionProvider() ?: return onLocked()
        entries = try { session.entries() } catch (_: IllegalStateException) { return onLocked() }
        rebuild()
    }

    fun tick() {
        if (!sessionAlive()) { if (!state.value.locked) onLocked(); return }
        val now = clock.epochSeconds
        revealedUntil.entries.removeAll { it.value <= now }
        hotpShown.entries.removeAll { it.value.second <= now }
        if (!state.value.locked) rebuild()
    }

    fun setQuery(text: String) { query = text.take(MAX_QUERY); rebuild() }
    fun setFilter(f: AccountFilter) { filter = f; rebuild() }
    fun dismissMessage() { message = null; rebuild() }

    fun onLocked() {
        entries = emptyList(); totpCache.clear(); revealedUntil.clear(); hotpShown.clear(); query = ""; filter = AccountFilter(); message = null
        effects.clear()
        state.set(DashboardState(locked = true))
    }

    fun reveal(id: UUID) { revealedUntil[id] = clock.epochSeconds + REVEAL_SECONDS; rebuild() }
    fun hide(id: UUID) { revealedUntil.remove(id); hotpShown.remove(id); rebuild() }

    fun copyCode(id: UUID) {
        val item = state.value.items.firstOrNull { it.id == id } ?: return
        if (item.isHotp) { if (item.code == null) generateHotp(id) else emitCopy(item, item.code); return }
        if (item.code == null) reveal(id)
        val visible = state.value.items.firstOrNull { it.id == id }?.code ?: return
        emitCopy(item, visible)
    }

    private fun emitCopy(item: AccountItem, code: String) =
        effects.emit(DashboardEffect.CopyCode(item.title, code, settings().clipboardClearSeconds))

    fun toggleFavorite(id: UUID) {
        val session = sessionProvider() ?: return onLocked()
        val old = entries.firstOrNull { it.id == id } ?: return
        try { session.update(old.copy(favorite = !old.favorite)) } catch (_: IllegalStateException) { return onLocked() }
        entries = session.entries()
        rebuild()
        persist(session) {
            runCatching { session.update(old) }
            entries = runCatching { session.entries() }.getOrDefault(entries)
        }
    }

    /** HOTP: advance the counter and persist FIRST; only then reveal the code for the old counter value. A failed save never shows a code. */
    fun generateHotp(id: UUID) {
        val session = sessionProvider() ?: return onLocked()
        val entry = entries.firstOrNull { it.id == id && it.parameters.type == OtpType.HOTP } ?: return
        val now = clock.epochSeconds
        val code = try {
            val c = OtpGenerator.generate(entry.parameters, now)
            session.advanceHotpCounter(id)
            c
        } catch (_: IllegalStateException) { return onLocked() }
        entries = session.entries()
        persist(session, onFailure = {
            runCatching { session.update(session.get(id)!!.let { cur -> cur.copy(parameters = cur.parameters.copy(counter = entry.parameters.counter)) }) }
            entries = runCatching { session.entries() }.getOrDefault(entries)
        }) {
            hotpShown[id] = code to now + HOTP_SHOW_SECONDS
            rebuild()
        }
    }

    private fun persist(session: VaultSession, onFailure: () -> Unit, onSuccess: () -> Unit = {}) {
        runner.run({ manager.save(session) }) { result ->
            result.fold(onSuccess = { onSuccess() }, onFailure = { e ->
                if (e is IllegalStateException && session.isLocked) onLocked() else {
                    onFailure(); message = UiText(TextKey.SAVE_FAILED); rebuild()
                }
            })
        }
    }

    private fun persist(session: VaultSession, onFailure: () -> Unit) = persist(session, onFailure) {}

    // ------------------------------------------------------------------ view model construction

    /** Defence in depth: never render from cached codes once the session is locked, even if nobody told us. (`isLocked` does not count as activity.) */
    private fun sessionAlive(): Boolean { val s = sessionProvider(); return s != null && !s.isLocked }

    private fun rebuild() {
        if (!sessionAlive()) return onLocked()
        val s = settings()
        val now = clock.epochSeconds
        val visible = try {
            entries.filter { matchesFilter(it) && matchesQuery(it) }.sortedWith(comparator(s.sortOrder)).map { toItem(it, now, s) }
        } catch (_: IllegalStateException) { return onLocked() } // a secret was closed: the vault locked underneath us
        val categories = entries.mapNotNull { it.category?.takeIf { c -> c.isNotBlank() } }.distinct().sortedBy { it.lowercase(Locale.ROOT) }
        val sections = if (s.groupByCategory) {
            visible.groupBy { it.category?.takeIf { c -> c.isNotBlank() } }
                .toList().sortedWith(compareBy({ it.first == null }, { it.first?.lowercase(Locale.ROOT) }))
                .map { (cat, items) -> AccountSection(cat, items) }
        } else listOf(AccountSection(null, visible))
        state.set(DashboardState(visible, sections, entries.size, query, filter, categories, locked = false, message = message))
    }

    private fun matchesFilter(e: VaultEntry) = when (filter.kind) {
        AccountFilterKind.ALL -> true
        AccountFilterKind.FAVORITES -> e.favorite
        AccountFilterKind.CATEGORY -> e.category.equals(filter.category, ignoreCase = true)
        AccountFilterKind.UNCATEGORIZED -> e.category.isNullOrBlank()
    }

    private fun matchesQuery(e: VaultEntry): Boolean {
        val q = query.trim().lowercase(Locale.ROOT)
        if (q.isEmpty()) return true
        return listOfNotNull(e.issuer, e.accountName, e.category).any { it.lowercase(Locale.ROOT).contains(q) }
    }

    private fun comparator(order: SortOrder): Comparator<VaultEntry> {
        val byIssuer = compareBy<VaultEntry>({ (it.issuer ?: it.accountName).lowercase(Locale.ROOT) }, { it.accountName.lowercase(Locale.ROOT) })
        return when (order) {
            SortOrder.ISSUER_AZ -> byIssuer
            SortOrder.ACCOUNT_AZ -> compareBy<VaultEntry>({ it.accountName.lowercase(Locale.ROOT) }, { (it.issuer ?: "").lowercase(Locale.ROOT) })
            SortOrder.NEWEST_FIRST -> compareByDescending<VaultEntry> { it.createdAtEpochSeconds }.then(byIssuer)
            SortOrder.FAVORITES_FIRST -> compareByDescending<VaultEntry> { it.favorite }.then(byIssuer)
        }
    }

    private fun toItem(e: VaultEntry, now: Long, s: AppSettings): AccountItem {
        val p = e.parameters
        val title = e.issuer?.takeIf { it.isNotBlank() } ?: e.accountName
        val subtitle = if (e.issuer.isNullOrBlank()) "" else e.accountName
        val icon = IconCatalog.resolve(e.issuer, e.accountName, e.iconKey)
        if (p.type == OtpType.HOTP) {
            val shown = hotpShown[e.id]?.takeIf { it.second > now }?.first
            return AccountItem(e.id, e.issuer, e.accountName, title, subtitle, icon, e.favorite, e.category, true, p.digits, 0, shown, shown?.let { OtpFormat.group(it) }, 0, 0f, false)
        }
        val period = p.periodSeconds
        val remaining = TotpGenerator.secondsRemaining(now, period)
        val step = TotpGenerator.counterAt(now, period)
        val revealed = !s.tapToReveal || (revealedUntil[e.id] ?: 0) > now
        val code = if (revealed) totpCache[e.id]?.takeIf { it.first == step }?.second ?: OtpGenerator.generate(p, now).also { totpCache[e.id] = step to it } else null
        return AccountItem(e.id, e.issuer, e.accountName, title, subtitle, icon, e.favorite, e.category, false, p.digits, period, code, code?.let { OtpFormat.group(it) },
            remaining, OtpFormat.progress(remaining, period), remaining <= Dimens.WARNING_SECONDS)
    }

    companion object {
        const val MAX_QUERY = 100
        const val REVEAL_SECONDS = 10L
        const val HOTP_SHOW_SECONDS = 60L
    }
}
