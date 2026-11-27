package dev.patronhubdevs.authenticator.ui.screens

import androidx.core.net.toUri
import android.content.ActivityNotFoundException
import android.content.Intent
import androidx.compose.foundation.Image
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.OpenInNew
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import dev.patronhubdevs.authenticator.AppContainer
import dev.patronhubdevs.authenticator.R
import dev.patronhubdevs.authenticator.feature.about.AboutInfo
import dev.patronhubdevs.authenticator.feature.about.AboutPresenter
import dev.patronhubdevs.authenticator.feature.about.ChangelogEntry
import dev.patronhubdevs.authenticator.feature.about.SafeLinks
import dev.patronhubdevs.authenticator.ui.common.PresenterViewModel
import dev.patronhubdevs.authenticator.ui.components.ScreenTitle

/** Settings › About — PatronHubDevs Android About Signature v1.1. Fully offline; links open in the default browser (no WebView). */
@Composable
fun AboutScreen(container: AppContainer) {
    val vm = viewModel(key = "about") {
        val p = AboutPresenter(container::appIdentityInputs, container::sqliteVersion, container.clock, runner = container.runner)
        PresenterViewModel(p, p.state)
    }
    val info by vm.state.collectAsStateWithLifecycle()
    LaunchedEffect(Unit) { vm.presenter.load() }
    val context = LocalContext.current
    var linkError by remember { mutableStateOf(false) }
    val open: (String) -> Unit = { url ->
        if (SafeLinks.isAllowed(url)) {
            try {
                context.startActivity(Intent(Intent.ACTION_VIEW, url.toUri()).addCategory(Intent.CATEGORY_BROWSABLE))
                linkError = false
            } catch (_: ActivityNotFoundException) { linkError = true }
        }
    }
    info?.let { AboutContent(it, open, linkError) }
}

@Composable
fun AboutContent(info: AboutInfo, onOpenLink: (String) -> Unit, linkError: Boolean = false) {
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Image(painterResource(R.drawable.brand_logo), contentDescription = null, modifier = Modifier.size(88.dp).align(Alignment.CenterHorizontally))
        ScreenTitle(info.appName)
        Section("Application information") {
            Field("Version", info.versionName)
            Field("Build number", info.versionCode.toString())
            Field("Build type", info.buildType)
            Field("Application ID", info.applicationId, monospace = true)
            Field("Publisher", info.publisher)
        }
        Section("Device information") { Field("Android version", info.androidVersion) }
        if (info.technologies.isNotEmpty()) Section("Technology information") {
            info.technologies.forEach { Field(it.name, it.version) }
        }
        Section("What's new in ${info.versionName}") { Changes(info.changelog) }
        info.productWebsite?.let { url -> Section(info.productWebsiteLabel) { LinkRow(url, onOpenLink) } }
        Section(info.publisherWebsiteLabel) { LinkRow(info.publisherWebsite, onOpenLink) }
        if (linkError) Text("No browser is available to open this link.", color = MaterialTheme.colorScheme.error)
        Text(info.copyright, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.fillMaxWidth().padding(vertical = 16.dp))
    }
}

@Composable
private fun Section(title: String, content: @Composable () -> Unit) {
    Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer), modifier = Modifier.fillMaxWidth()) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text(title, style = MaterialTheme.typography.titleSmall, color = MaterialTheme.colorScheme.primary, modifier = Modifier.semantics { heading() })
            content()
        }
    }
}

@Composable
private fun Field(label: String, value: String, monospace: Boolean = false) {
    Row(Modifier.fillMaxWidth().semantics(mergeDescendants = true) { }, horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.Top) {
        Text(label, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.weight(0.42f))
        Text(value, style = if (monospace) MaterialTheme.typography.bodyMedium.copy(fontFamily = FontFamily.Monospace) else MaterialTheme.typography.bodyMedium, modifier = Modifier.weight(0.58f))
    }
}

@Composable
private fun Changes(entry: ChangelogEntry?) {
    if (entry == null) { Text("No release notes are recorded for this build."); return }
    Text("Released ${entry.releaseDate}", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
    listOf("New features" to entry.newFeatures, "Improvements" to entry.improvements, "Bug fixes" to entry.bugFixes,
        "Performance" to entry.performance, "Security" to entry.security).filter { it.second.isNotEmpty() }.forEach { (title, items) ->
        Text(title, style = MaterialTheme.typography.labelLarge)
        items.forEach { Text("• $it", style = MaterialTheme.typography.bodyMedium) }
    }
}

@Composable
private fun LinkRow(url: String, onOpen: (String) -> Unit) {
    Row(
        Modifier.fillMaxWidth().heightIn(min = 48.dp).clickable(role = Role.Button, onClickLabel = "open in browser") { onOpen(url) }.semantics { contentDescription = "$url, opens in your browser" },
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text(url, color = MaterialTheme.colorScheme.primary, style = MaterialTheme.typography.bodyLarge, modifier = Modifier.weight(1f))
        Icon(Icons.AutoMirrored.Filled.OpenInNew, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
    }
}
