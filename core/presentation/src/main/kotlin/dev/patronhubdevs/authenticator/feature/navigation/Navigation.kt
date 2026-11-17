package dev.patronhubdevs.authenticator.feature.navigation

import java.util.UUID

/**
 * Every destination. The only argument any route can carry is an account id (a random UUID, not a secret). Account names, codes, secrets, PINs,
 * backup bytes and enrolment payloads are NEVER route arguments (enrolment hands data over through the in-memory `EnrollmentInbox`).
 */
sealed class Route(val pattern: String) {
    open val path: String get() = pattern

    data object Setup : Route("setup")
    data object Lock : Route("lock")
    data object Recovery : Route("recovery")
    data object Dashboard : Route("dashboard")
    data object AddAccount : Route("add")
    data object Scanner : Route("scan")
    data class AccountDetail(val id: UUID) : Route(PATTERN_DETAIL) { override val path get() = "detail/$id" }
    data class EditAccount(val id: UUID) : Route(PATTERN_EDIT) { override val path get() = "edit/$id" }
    data object Settings : Route("settings")
    data object SecurityStatus : Route("security")
    data object ChangePin : Route("change-pin")
    data object BackupRestore : Route("backup")
    data object About : Route("about")
    data object Licenses : Route("licenses")
    data object Privacy : Route("privacy")

    companion object {
        const val PATTERN_DETAIL = "detail/{id}"
        const val PATTERN_EDIT = "edit/{id}"

        /** All routes with their NavHost patterns (the NavHost registers exactly these; a test keeps the lists in sync). */
        val PATTERNS: List<String> = listOf(
            "setup", "lock", "recovery", "dashboard", "add", "scan", PATTERN_DETAIL, PATTERN_EDIT, "settings", "security", "change-pin", "backup", "about", "licenses", "privacy",
        )

        /** Parses a path; any unknown shape or a non-UUID argument yields null (never an exception). */
        fun fromPath(path: String): Route? {
            val parts = path.split('/')
            if (parts.size == 2 && (parts[0] == "detail" || parts[0] == "edit")) {
                val id = parseUuid(parts[1]) ?: return null
                return if (parts[0] == "detail") AccountDetail(id) else EditAccount(id)
            }
            if (parts.size != 1) return null
            return listOf(Setup, Lock, Recovery, Dashboard, AddAccount, Scanner, Settings, SecurityStatus, ChangePin, BackupRestore, About, Licenses, Privacy).firstOrNull { it.pattern == path }
        }

        private fun parseUuid(text: String): UUID? =
            if (text.length == 36 && Regex("[0-9a-fA-F-]{36}").matches(text)) try { UUID.fromString(text) } catch (_: IllegalArgumentException) { null } else null
    }
}

/** What the app knows when choosing where to start. */
enum class VaultPhase { NO_VAULT, LOCKED, UNLOCKED, DATABASE_DAMAGED }

/**
 * Pure model of the back stack rules the NavHost is configured to follow (single-top, lock priority, safe restore):
 *  * no duplicate destinations: navigating to the route already on top does nothing, and a route already in the stack is moved to the top rather than stacked twice;
 *  * while the vault is not unlocked, only Setup / Lock / Recovery are reachable — everything else is ignored;
 *  * when the vault locks, the whole stack is replaced by Lock (so Back can never reveal a previous screen);
 *  * Back from the root (Dashboard / Lock / Setup / Recovery) leaves the app; Back elsewhere pops one screen;
 *  * after process death or restoration the vault is locked, so only a locked-safe stack is ever restored.
 */
class NavStack(initial: Route) {
    private val stack = ArrayDeque<Route>().apply { addLast(initial) }

    val current: Route get() = stack.last()
    val size: Int get() = stack.size
    val routes: List<Route> get() = stack.toList()

    var phase: VaultPhase = VaultPhase.LOCKED
        private set

    fun navigate(route: Route): Boolean {
        if (!isAllowed(route)) return false
        if (route == current) return false
        stack.remove(route) // never two copies of a destination (singleTop / popUpTo semantics)
        stack.addLast(route)
        return true
    }

    /** @return false when Back should leave the app (root reached). */
    fun back(): Boolean {
        if (stack.size <= 1) return false
        stack.removeLast()
        return true
    }

    /** The vault was locked (manually, by timeout, background, screen off): Lock takes priority over everything. */
    fun onLocked() { phase = VaultPhase.LOCKED; replaceWith(Route.Lock) }

    fun onUnlocked() { phase = VaultPhase.UNLOCKED; replaceWith(Route.Dashboard) }

    fun onVaultCreated() { phase = VaultPhase.UNLOCKED; replaceWith(Route.Dashboard) }

    fun onVaultMissing() { phase = VaultPhase.NO_VAULT; replaceWith(Route.Setup) }

    fun onDatabaseDamaged() { phase = VaultPhase.DATABASE_DAMAGED; replaceWith(Route.Recovery) }

    /** Route strings only (no arguments other than account ids), safe to put in saved instance state. */
    fun snapshot(): List<String> = stack.map { it.path }

    private fun replaceWith(route: Route) { stack.clear(); stack.addLast(route) }

    private fun isAllowed(route: Route): Boolean = when (phase) {
        VaultPhase.UNLOCKED -> route != Route.Lock && route != Route.Setup
        VaultPhase.LOCKED -> route == Route.Lock || route == Route.Recovery
        VaultPhase.NO_VAULT -> route == Route.Setup || route == Route.Recovery
        VaultPhase.DATABASE_DAMAGED -> route == Route.Recovery
    }

    companion object {
        /** Start destination for a given situation. */
        fun start(phase: VaultPhase): NavStack = NavStack(
            when (phase) { VaultPhase.NO_VAULT -> Route.Setup; VaultPhase.LOCKED -> Route.Lock; VaultPhase.UNLOCKED -> Route.Dashboard; VaultPhase.DATABASE_DAMAGED -> Route.Recovery },
        ).also { it.phase = phase }

        /**
         * Restores a saved stack. Anything that is not safe for the CURRENT phase is dropped; after process death the vault is locked, so the
         * result is always just the lock destination (or setup/recovery) — never a screen that showed vault data.
         */
        fun restore(saved: List<String>, phase: VaultPhase): NavStack {
            val result = start(phase)
            if (phase == VaultPhase.UNLOCKED) saved.mapNotNull { Route.fromPath(it) }.forEach { result.navigate(it) }
            return result
        }
    }
}
