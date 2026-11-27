package dev.patronhubdevs.authenticator.ui

import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.consumeWindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.navigation.NavHostController
import androidx.navigation.NavType
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.rememberNavController
import androidx.navigation.navArgument
import dev.patronhubdevs.authenticator.AppContainer
import dev.patronhubdevs.authenticator.feature.authentication.RecoveryReason
import dev.patronhubdevs.authenticator.feature.navigation.Route
import dev.patronhubdevs.authenticator.feature.navigation.VaultPhase
import dev.patronhubdevs.authenticator.ui.common.observeAsState
import dev.patronhubdevs.authenticator.ui.screens.AboutScreen
import dev.patronhubdevs.authenticator.ui.screens.AccountDetailScreen
import dev.patronhubdevs.authenticator.ui.screens.AddAccountScreen
import dev.patronhubdevs.authenticator.ui.screens.BackupScreen
import dev.patronhubdevs.authenticator.ui.screens.ChangePinScreen
import dev.patronhubdevs.authenticator.ui.screens.DashboardScreen
import dev.patronhubdevs.authenticator.ui.screens.LicensesScreen
import dev.patronhubdevs.authenticator.ui.screens.LockScreen
import dev.patronhubdevs.authenticator.ui.screens.PrivacyScreen
import dev.patronhubdevs.authenticator.ui.screens.RecoveryScreen
import dev.patronhubdevs.authenticator.ui.screens.ScannerScreen
import dev.patronhubdevs.authenticator.ui.screens.SecurityStatusScreen
import dev.patronhubdevs.authenticator.ui.screens.SettingsScreen
import dev.patronhubdevs.authenticator.ui.screens.SetupScreen
import dev.patronhubdevs.authenticator.ui.theme.PhdTheme
import kotlinx.coroutines.delay
import java.util.UUID

/** Clears the whole stack: used for lock/unlock/setup transitions so Back can never return to a screen of the other phase. */
fun NavHostController.resetTo(route: Route) = navigate(route.path) { popUpTo(0) { inclusive = true }; launchSingleTop = true }

/** Normal forward navigation: single top, existing copy brought to front (mirrors the unit-tested NavStack rules). */
fun NavHostController.go(route: Route) = navigate(route.path) { launchSingleTop = true; popUpTo(route.pattern) { inclusive = true } }

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun PhdApp(container: AppContainer) {
    val settings by container.settingsPresenter.state.observeAsState()
    val phase by container.phase.observeAsState()
    // F-01: first, unconditionally — picker launchers must be registered on the first frame after any recreation.
    dev.patronhubdevs.authenticator.ui.common.ExternalPickerHost(container)
    PhdTheme(settings.settings.theme) {
        Surface(Modifier.fillMaxSize()) {
            val current = phase
            if (current == null) { Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) { CircularProgressIndicator() }; return@Surface }
            val nav = rememberNavController()
            val start = when (current) { VaultPhase.NO_VAULT -> Route.Setup; VaultPhase.LOCKED -> Route.Lock; VaultPhase.UNLOCKED -> Route.Dashboard; VaultPhase.DATABASE_DAMAGED -> Route.Recovery }

            // Lock priority: whenever the vault locks (manual, idle, background, screen off) the whole stack is replaced by the lock screen.
            DisposableEffect(nav) {
                val listener: () -> Unit = { if (container.vaultExistsCached()) nav.resetTo(Route.Lock) }
                container.addLockListener(listener)
                onDispose { container.removeLockListener(listener) }
            }
            LaunchedEffect(Unit) { while (true) { delay(1000); container.enforceInactivityLock() } }

            NavHost(nav, startDestination = start.pattern) {
                composable(Route.Setup.pattern) { SetupScreen(container, onVaultReady = { nav.resetTo(Route.Dashboard) }, onVaultExists = { nav.resetTo(Route.Lock) }) }
                composable(Route.Lock.pattern) { LockScreen(container, onUnlocked = { nav.resetTo(Route.Dashboard) }, onRecovery = { nav.go(Route.Recovery) }) }
                composable(Route.Recovery.pattern) {
                    RecoveryScreen(container, if (current == VaultPhase.NO_VAULT) RecoveryReason.NO_VAULT else RecoveryReason.VAULT_DAMAGED, onBack = { if (!nav.popBackStack()) nav.resetTo(Route.Lock) }, onGoToSetup = { nav.resetTo(Route.Setup) }, onUnlocked = { nav.resetTo(Route.Dashboard) })
                }
                guardedRoute(container, nav, Route.Dashboard.pattern, title = null) { DashboardScreen(container, onAdd = { nav.go(Route.AddAccount) }, onOpen = { nav.go(Route.AccountDetail(it)) }, onSettings = { nav.go(Route.Settings) }) }
                guardedRoute(container, nav, Route.AddAccount.pattern, "Add account") { AddAccountScreen(container, onScan = { nav.go(Route.Scanner) }, onDone = { nav.popBackStack(Route.Dashboard.pattern, false) }, onOpenExisting = { nav.go(Route.AccountDetail(it)) }) }
                guardedRoute(container, nav, Route.Scanner.pattern, "Scan") { ScannerScreen(container, onScanned = { nav.go(Route.AddAccount) }, onManual = { nav.go(Route.AddAccount) }) }
                guardedRouteWithId(container, nav, Route.PATTERN_DETAIL, "Account") { id -> AccountDetailScreen(container, id, editing = false, onEdit = { nav.go(Route.EditAccount(id)) }, onClosed = { nav.popBackStack() }) }
                guardedRouteWithId(container, nav, Route.PATTERN_EDIT, "Edit") { id -> AccountDetailScreen(container, id, editing = true, onEdit = {}, onClosed = { nav.popBackStack() }) }
                guardedRoute(container, nav, Route.Settings.pattern, "Settings") {
                    SettingsScreen(container, onSecurity = { nav.go(Route.SecurityStatus) }, onChangePin = { nav.go(Route.ChangePin) }, onBackup = { nav.go(Route.BackupRestore) },
                        onAbout = { nav.go(Route.About) }, onLicenses = { nav.go(Route.Licenses) }, onPrivacy = { nav.go(Route.Privacy) })
                }
                guardedRoute(container, nav, Route.SecurityStatus.pattern, "Security") { SecurityStatusScreen(container) }
                guardedRoute(container, nav, Route.ChangePin.pattern, "Change PIN") { ChangePinScreen(container, onDone = { nav.popBackStack() }) }
                guardedRoute(container, nav, Route.BackupRestore.pattern, "Backup") { BackupScreen(container, onRestored = {}) }
                guardedRoute(container, nav, Route.About.pattern, "About") { AboutScreen(container) }
                guardedRoute(container, nav, Route.Licenses.pattern, "Licences") { LicensesScreen() }
                guardedRoute(container, nav, Route.Privacy.pattern, "Privacy") { PrivacyScreen() }
            }
        }
    }
}

/** A destination that requires an unlocked vault. After process death (vault locked) the restored destination immediately yields to the lock screen. */
@OptIn(ExperimentalMaterial3Api::class)
private fun androidx.navigation.NavGraphBuilder.guardedRoute(container: AppContainer, nav: NavHostController, pattern: String, title: String?, content: @Composable () -> Unit) =
    composable(pattern) { Guarded(container, nav, title) { content() } }

private fun androidx.navigation.NavGraphBuilder.guardedRouteWithId(container: AppContainer, nav: NavHostController, pattern: String, title: String, content: @Composable (UUID) -> Unit) =
    composable(pattern, arguments = listOf(navArgument("id") { type = NavType.StringType })) { entry ->
        val route = Route.fromPath(pattern.replace("{id}", entry.arguments?.getString("id").orEmpty()))
        val id = (route as? Route.AccountDetail)?.id ?: (route as? Route.EditAccount)?.id
        if (id == null) LaunchedEffect(Unit) { nav.popBackStack() } else Guarded(container, nav, title) { content(id) }
    }

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun Guarded(container: AppContainer, nav: NavHostController, title: String?, content: @Composable () -> Unit) {
    if (!container.isUnlocked()) { LaunchedEffect(Unit) { nav.resetTo(Route.Lock) }; return }
    if (title == null) { content(); return }
    Scaffold(topBar = { TopAppBar(title = { Text(title) }, navigationIcon = { IconButton(onClick = { nav.popBackStack() }) { Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Back") } }) }) { padding ->
        // F-04: Scaffold insets plus the keyboard (edge-to-edge on Android 15+ ignores adjustResize).
        Box(Modifier.fillMaxSize().padding(padding).consumeWindowInsets(padding).imePadding()) { content() }
    }
}

