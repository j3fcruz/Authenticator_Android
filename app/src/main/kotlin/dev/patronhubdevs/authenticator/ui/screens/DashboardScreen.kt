package dev.patronhubdevs.authenticator.ui.screens

import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.grid.GridCells
import androidx.compose.foundation.lazy.grid.GridItemSpan
import androidx.compose.foundation.lazy.grid.LazyVerticalGrid
import androidx.compose.foundation.lazy.grid.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.Sort
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.filled.Star
import androidx.compose.material.icons.outlined.Info
import androidx.compose.material.icons.outlined.StarBorder
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.ExtendedFloatingActionButton
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import dev.patronhubdevs.authenticator.AppContainer
import dev.patronhubdevs.authenticator.feature.common.TextKey
import dev.patronhubdevs.authenticator.feature.common.UiText
import dev.patronhubdevs.authenticator.feature.design.Accessibility
import dev.patronhubdevs.authenticator.feature.design.Dimens
import dev.patronhubdevs.authenticator.feature.settings.SortOrder
import dev.patronhubdevs.authenticator.feature.vault.AccountFilter
import dev.patronhubdevs.authenticator.feature.vault.AccountFilterKind
import dev.patronhubdevs.authenticator.feature.vault.AccountItem
import dev.patronhubdevs.authenticator.feature.vault.DashboardEffect
import dev.patronhubdevs.authenticator.feature.vault.DashboardPresenter
import dev.patronhubdevs.authenticator.ui.common.CollectEffects
import dev.patronhubdevs.authenticator.ui.common.PresenterViewModel
import dev.patronhubdevs.authenticator.ui.common.asString
import dev.patronhubdevs.authenticator.ui.common.observeAsState
import dev.patronhubdevs.authenticator.ui.components.AccountAvatar
import dev.patronhubdevs.authenticator.ui.components.CountdownRing
import dev.patronhubdevs.authenticator.ui.components.EmptyState
import dev.patronhubdevs.authenticator.ui.theme.CodeTextStyle
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import java.util.UUID

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun DashboardScreen(container: AppContainer, onAdd: () -> Unit, onOpen: (UUID) -> Unit, onSettings: () -> Unit) {
    val vm = viewModel(key = "dashboard") {
        val p = DashboardPresenter({ container.session }, container.vaultManager, container.clock, { container.settingsPresenter.current }, container.runner)
        PresenterViewModel(p, p.state) { it.onLocked() }
    }
    // Transfer to another authenticator (long-press). Disposing the ViewModel (e.g. on lock) wipes any shown QR.
    val transferVm = viewModel(key = "transfer") {
        val t = dev.patronhubdevs.authenticator.feature.transfer.TransferQrPresenter(container.vaultManager, container.unlockCoordinator, { container.session },
            { container.settingsPresenter.current.credentialKind }, container.clock, container.runner)
        PresenterViewModel(t, t.state) { it.dispose() }
    }
    TransferQrDialog(transferVm.presenter)
    val p = vm.presenter
    val state by vm.state.collectAsStateWithLifecycle()
    val settingsState by container.settingsPresenter.state.observeAsState()
    val settings = settingsState.settings   // SettingsState wraps AppSettings
    val snackbar = remember { SnackbarHostState() }
    val scope = rememberCoroutineScope()
    val copied = UiText(TextKey.CODE_COPIED).asString()
    CollectEffects(p.effects) { effect ->
        when (effect) {
            is DashboardEffect.CopyCode -> { container.clipboard.copy(effect.label, effect.code, effect.clearAfterSeconds); scope.launch { snackbar.showSnackbar(copied) } }
        }
    }
    LaunchedEffect(Unit) { p.refresh(); while (true) { delay(1000); p.tick() } }
    LaunchedEffect(settings) { p.refresh() }
    val message = state.message?.asString()
    LaunchedEffect(message) { if (message != null) { snackbar.showSnackbar(message); p.dismissMessage() } }

    Scaffold(
        topBar = {
            TopAppBar(title = { Text("Authenticator") }, actions = {
                SortMenu(settings.sortOrder) { container.settingsPresenter.setSortOrder(it) }
                IconButton(onClick = container::lockVault) { Icon(Icons.Filled.Lock, contentDescription = "Lock vault now") }
                IconButton(onClick = onSettings) { Icon(Icons.Filled.Settings, contentDescription = "Settings") }
            })
        },
        floatingActionButton = { ExtendedFloatingActionButton(onClick = onAdd, icon = { Icon(Icons.Filled.Add, contentDescription = null) }, text = { Text("Add account") }) },
        snackbarHost = { SnackbarHost(snackbar) },
    ) { padding ->
        if (state.isEmptyVault) {
            EmptyState("No accounts yet", "Add your first account by scanning the QR code a service shows when you turn on two-factor authentication, or enter its setup key.", Modifier.padding(padding)) {}
            return@Scaffold
        }
        BoxWithConstraints(Modifier.padding(padding).fillMaxSize()) {
            val columns = Dimens.gridColumns(maxWidth.value.toInt())
            LazyVerticalGrid(GridCells.Fixed(columns), contentPadding = PaddingValues(Dimens.SCREEN_PADDING_DP.dp), verticalArrangement = Arrangement.spacedBy(Dimens.CARD_GAP_DP.dp), horizontalArrangement = Arrangement.spacedBy(Dimens.CARD_GAP_DP.dp)) {
                item(span = { GridItemSpan(maxLineSpan) }) {
                    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        var query by remember { mutableStateOf("") } // search text is not saved across process death
                        OutlinedTextField(query, { query = it; p.setQuery(it) }, leadingIcon = { Icon(Icons.Filled.Search, contentDescription = null) }, placeholder = { Text("Search accounts") }, singleLine = true, modifier = Modifier.fillMaxWidth())
                        FilterRow(state.filter, state.categories, p::setFilter)
                    }
                }
                if (state.noResults) item(span = { GridItemSpan(maxLineSpan) }) { Text("No accounts match.", Modifier.padding(16.dp), color = MaterialTheme.colorScheme.onSurfaceVariant) }
                state.sections.forEach { section ->
                    section.title?.let { title -> item(span = { GridItemSpan(maxLineSpan) }) { Text(title, style = MaterialTheme.typography.titleSmall, color = MaterialTheme.colorScheme.primary, modifier = Modifier.padding(top = 8.dp)) } }
                    items(section.items, key = { it.id }) { item ->
                        AccountCard(item, settings.showIcons, onTap = { if (item.isHotp && item.code == null) p.generateHotp(item.id) else if (item.code == null) p.reveal(item.id) else p.copyCode(item.id) },
                            onCopy = { p.copyCode(item.id) }, onFavorite = { p.toggleFavorite(item.id) }, onOpen = { onOpen(item.id) }, onRefreshHotp = { p.generateHotp(item.id) },
                            onTransfer = { transferVm.presenter.begin(item.id) })
                    }
                }
            }
        }
    }
}

@Composable
private fun FilterRow(filter: AccountFilter, categories: List<String>, onFilter: (AccountFilter) -> Unit) {
    LazyRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        item { FilterChip(filter.kind == AccountFilterKind.ALL, { onFilter(AccountFilter()) }, label = { Text("All") }) }
        item { FilterChip(filter.kind == AccountFilterKind.FAVORITES, { onFilter(AccountFilter(AccountFilterKind.FAVORITES)) }, label = { Text("Favorites") }) }
        items(categories.size) { i -> val c = categories[i]; FilterChip(filter.kind == AccountFilterKind.CATEGORY && filter.category == c, { onFilter(AccountFilter(AccountFilterKind.CATEGORY, c)) }, label = { Text(c) }) }
        if (categories.isNotEmpty()) item { FilterChip(filter.kind == AccountFilterKind.UNCATEGORIZED, { onFilter(AccountFilter(AccountFilterKind.UNCATEGORIZED)) }, label = { Text("No category") }) }
    }
}

@Composable
private fun SortMenu(current: SortOrder, onSort: (SortOrder) -> Unit) {
    var open by remember { mutableStateOf(false) }
    IconButton(onClick = { open = true }) { Icon(Icons.AutoMirrored.Filled.Sort, contentDescription = "Sort accounts") }
    DropdownMenu(open, { open = false }) {
        listOf(SortOrder.ISSUER_AZ to "Service A–Z", SortOrder.ACCOUNT_AZ to "Account A–Z", SortOrder.NEWEST_FIRST to "Newest first", SortOrder.FAVORITES_FIRST to "Favorites first").forEach { (o, label) ->
            DropdownMenuItem(text = { Text(if (o == current) "✓ $label" else label) }, onClick = { onSort(o); open = false })
        }
    }
}

@OptIn(ExperimentalFoundationApi::class)
@Composable
internal fun AccountCard(item: AccountItem, showIcons: Boolean, onTap: () -> Unit, onCopy: () -> Unit, onFavorite: () -> Unit, onOpen: () -> Unit, onRefreshHotp: () -> Unit, onTransfer: () -> Unit = {}) {
    val description = Accessibility.describeAccount(item.title, item.subtitle, item.code, if (item.isHotp) null else item.secondsRemaining, item.isHotp, item.favorite)
    Card(
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
        modifier = Modifier.fillMaxWidth().combinedClickable(onClick = onTap, onLongClick = onTransfer, onClickLabel = if (item.code == null) "show code" else "copy code", onLongClickLabel = "show QR code to transfer this account")
            .semantics(mergeDescendants = true) { contentDescription = description },
    ) {
        Row(Modifier.padding(Dimens.CARD_PADDING_DP.dp), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            AccountAvatar(item.icon, showIcons)
            Column(Modifier.weight(1f)) {
                Text(item.title, style = MaterialTheme.typography.titleMedium, maxLines = 1, overflow = TextOverflow.Ellipsis)
                if (item.subtitle.isNotBlank()) Text(item.subtitle, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 1, overflow = TextOverflow.Ellipsis)
                Text(item.groupedCode ?: (if (item.isHotp) "••• •••  tap to generate" else "••• •••  tap to show"), style = if (item.code != null) CodeTextStyle else MaterialTheme.typography.bodyMedium,
                    color = if (item.code != null) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.clearAndSetSemantics { })
            }
            Column(horizontalAlignment = Alignment.CenterHorizontally) {
                if (item.isHotp) IconButton(onClick = onRefreshHotp) { Icon(Icons.Filled.Refresh, contentDescription = "Generate next code") }
                else CountdownRing(item.progress, item.secondsRemaining, item.warning)
                Row {
                    IconButton(onClick = onFavorite) { Icon(if (item.favorite) Icons.Filled.Star else Icons.Outlined.StarBorder, contentDescription = if (item.favorite) "Remove from favorites" else "Add to favorites") }
                    IconButton(onClick = onCopy, enabled = item.code != null || !item.isHotp) { Icon(Icons.Filled.ContentCopy, contentDescription = "Copy code") }
                    IconButton(onClick = onOpen) { Icon(Icons.Outlined.Info, contentDescription = "Account details") }
                }
            }
        }
    }
}
