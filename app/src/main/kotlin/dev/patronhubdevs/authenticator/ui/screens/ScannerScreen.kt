package dev.patronhubdevs.authenticator.ui.screens

import androidx.core.net.toUri
import android.Manifest
import android.content.pm.PackageManager
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.camera.core.CameraSelector
import androidx.camera.core.ImageAnalysis
import androidx.camera.core.Preview
import androidx.camera.lifecycle.ProcessCameraProvider
import androidx.camera.view.PreviewView
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Button
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import dev.patronhubdevs.authenticator.AppContainer
import dev.patronhubdevs.authenticator.core.qr.QrFrame
import dev.patronhubdevs.authenticator.core.qr.QrFrameDecoder
import dev.patronhubdevs.authenticator.feature.scanner.ScannerEffect
import dev.patronhubdevs.authenticator.feature.scanner.ScannerPresenter
import dev.patronhubdevs.authenticator.ui.common.CollectEffects
import dev.patronhubdevs.authenticator.ui.common.PresenterViewModel
import dev.patronhubdevs.authenticator.ui.components.MessageText
import dev.patronhubdevs.authenticator.ui.components.ScreenTitle
import java.util.concurrent.Executors

/**
 * QR enrolment, fully offline: CameraX frames are decoded by ZXing in-process; nothing is stored, uploaded or logged. The camera permission
 * is requested only when this screen opens. "Scan from image" uses the system picker (no storage permission) and decodes the picked file in memory.
 */
@Composable
fun ScannerScreen(container: AppContainer, onScanned: () -> Unit, onManual: () -> Unit) {
    val vm = viewModel(key = "scanner") { val p = ScannerPresenter(container.inbox, container.clock); PresenterViewModel(p, p.state) }
    val p = vm.presenter
    val state by vm.state.collectAsStateWithLifecycle()
    val context = LocalContext.current
    var granted by remember { mutableStateOf(ContextCompat.checkSelfPermission(context, Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED) }
    val permission = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { granted = it }
    // F-01: the image picker goes through the root ExternalPickerHost (vault stays unlocked within the bounded grace; result survives recreation).
    androidx.compose.runtime.DisposableEffect(p) {
        val onPicked: (String?) -> Unit = { uri ->
            if (uri != null) container.runner.run({ decodeImage(context, uri.toUri()) }) { r -> r.getOrNull()?.let { (px, w, h) -> p.onImage(px, w, h) } ?: p.onImage(IntArray(1), 1, 1) }
        }
        container.pickers.register(dev.patronhubdevs.authenticator.feature.common.PickerKind.OPEN_IMAGE, onPicked)
        onDispose { container.pickers.unregister(dev.patronhubdevs.authenticator.feature.common.PickerKind.OPEN_IMAGE, onPicked) }
    }
    CollectEffects(p.effects) { if (it == ScannerEffect.ProceedToAddAccount) onScanned() }
    LaunchedEffect(Unit) { p.reset(); if (!granted) permission.launch(Manifest.permission.CAMERA) }

    Column(Modifier.fillMaxSize().padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        ScreenTitle("Scan QR code")
        if (granted) CameraPreview(onText = p::onQrText, modifier = Modifier.fillMaxWidth().aspectRatio(1f).semantics { contentDescription = "Camera viewfinder. Point it at the QR code." })
        else Text("Camera access is needed to scan. You can also pick a screenshot of the QR code or enter the setup key manually.")
        MessageText(state.message, isError = true)
        OutlinedButton(onClick = { container.launchPicker(dev.patronhubdevs.authenticator.feature.common.PickerKind.OPEN_IMAGE) }, modifier = Modifier.fillMaxWidth()) { Text("Scan from an image") }
        Button(onClick = onManual, modifier = Modifier.fillMaxWidth()) { Text("Enter setup key manually") }
    }
}

private fun decodeImage(context: android.content.Context, uri: android.net.Uri): Triple<IntArray, Int, Int>? {
    val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
    context.contentResolver.openInputStream(uri)?.use { BitmapFactory.decodeStream(it, null, bounds) }
    if (bounds.outWidth <= 0 || bounds.outHeight <= 0) return null
    var sample = 1
    while (bounds.outWidth / sample > 2048 || bounds.outHeight / sample > 2048) sample *= 2
    val bitmap: Bitmap = context.contentResolver.openInputStream(uri)?.use { BitmapFactory.decodeStream(it, null, BitmapFactory.Options().apply { inSampleSize = sample }) } ?: return null
    return try {
        val px = IntArray(bitmap.width * bitmap.height)
        bitmap.getPixels(px, 0, bitmap.width, 0, 0, bitmap.width, bitmap.height)
        Triple(px, bitmap.width, bitmap.height)
    } finally { bitmap.recycle() }
}

@Composable
private fun CameraPreview(onText: (String?) -> Unit, modifier: Modifier = Modifier) {
    val context = LocalContext.current
    val lifecycleOwner = LocalLifecycleOwner.current
    val analysisExecutor = remember { Executors.newSingleThreadExecutor() }
    val main = remember { ContextCompat.getMainExecutor(context) }
    DisposableEffect(Unit) { onDispose { analysisExecutor.shutdown() } }
    Box(modifier) {
        AndroidView(factory = { ctx ->
            val view = PreviewView(ctx)
            val providerFuture = ProcessCameraProvider.getInstance(ctx)
            providerFuture.addListener({
                val provider = providerFuture.get()
                val preview = Preview.Builder().build().also { it.setSurfaceProvider(view.surfaceProvider) }
                val analysis = ImageAnalysis.Builder().setBackpressureStrategy(ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST).build()
                analysis.setAnalyzer(analysisExecutor) { image ->
                    try {
                        val plane = image.planes[0]
                        val buffer = plane.buffer
                        val bytes = ByteArray(buffer.remaining()).also { buffer.get(it) }
                        val text = QrFrameDecoder.decode(QrFrame(bytes, image.width, image.height, plane.rowStride))
                        if (text != null) main.execute { onText(text) }
                    } catch (_: IllegalArgumentException) { /* unusable frame */ } finally { image.close() }
                }
                provider.unbindAll()
                provider.bindToLifecycle(lifecycleOwner, CameraSelector.DEFAULT_BACK_CAMERA, preview, analysis)
            }, ContextCompat.getMainExecutor(ctx))
            view
        }, modifier = Modifier.fillMaxSize())
    }
}
