package dev.patronhubdevs.authenticator.ui.common

import android.content.ActivityNotFoundException
import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.runtime.withFrameNanos
import dev.patronhubdevs.authenticator.AppContainer
import dev.patronhubdevs.authenticator.feature.common.PickerKind

/**
 * F-01: the ONLY place system pickers are launched. It lives in the root composition (always present, also right after activity or process
 * recreation), so a result is never lost because the requesting screen was torn down. Results go to [AppContainer.pickers]; anything no screen
 * claims within two frames is an orphan, and orphaned CREATE_BACKUP documents are deleted so no empty backup file is left behind.
 */
@Composable
fun ExternalPickerHost(container: AppContainer) {
    val pickers = container.pickers
    var results by remember { mutableIntStateOf(0) }
    fun deliver(kind: PickerKind, uri: Uri?) { pickers.onResult(kind, uri?.toString()); results++ }

    val createBackup = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/octet-stream")) { deliver(PickerKind.CREATE_BACKUP, it) }
    val openBackup = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { deliver(PickerKind.OPEN_BACKUP, it) }
    val openAegis = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { deliver(PickerKind.OPEN_AEGIS, it) }
    val openImage = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { deliver(PickerKind.OPEN_IMAGE, it) }

    DisposableEffect(Unit) {
        container.pickerLauncher = { kind, arg ->
            pickers.beforeLaunch(kind) // arms the bounded external-activity grace before the picker covers the app
            try {
                when (kind) {
                    PickerKind.CREATE_BACKUP -> createBackup.launch(arg)
                    PickerKind.OPEN_BACKUP -> openBackup.launch(arrayOf("*/*"))
                    PickerKind.OPEN_AEGIS -> openAegis.launch(arrayOf("application/json", "*/*"))
                    PickerKind.OPEN_IMAGE -> openImage.launch(arrayOf("image/*"))
                }
                true
            } catch (_: ActivityNotFoundException) {
                pickers.launchFailed(kind); false
            }
        }
        onDispose { container.pickerLauncher = null }
    }

    LaunchedEffect(results) {
        if (results == 0) return@LaunchedEffect
        withFrameNanos { }; withFrameNanos { } // let a (re)created destination screen register its handler first
        pickers.takeOrphans().forEach { orphan ->
            if (orphan.kind.createsDocument) container.runner.run({ container.deleteDocument(orphan.uri) }) { }
        }
    }
}
