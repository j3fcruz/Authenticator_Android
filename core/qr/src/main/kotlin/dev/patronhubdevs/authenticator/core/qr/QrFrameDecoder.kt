package dev.patronhubdevs.authenticator.core.qr

import com.google.zxing.BarcodeFormat
import com.google.zxing.BinaryBitmap
import com.google.zxing.ChecksumException
import com.google.zxing.DecodeHintType
import com.google.zxing.FormatException
import com.google.zxing.LuminanceSource
import com.google.zxing.NotFoundException
import com.google.zxing.PlanarYUVLuminanceSource
import com.google.zxing.RGBLuminanceSource
import com.google.zxing.common.HybridBinarizer
import com.google.zxing.qrcode.QRCodeReader

/**
 * A camera frame's luminance (Y) plane. [rowStride] may exceed [width] (CameraX pads rows); only the first [width] bytes of each row are pixels.
 * Frames are processed in memory and never stored.
 */
class QrFrame(val luminance: ByteArray, val width: Int, val height: Int, val rowStride: Int = width) {
    init {
        require(width in 1..MAX_DIMENSION && height in 1..MAX_DIMENSION) { "unsupported frame size" }
        require(rowStride >= width) { "row stride smaller than width" }
        require(luminance.size.toLong() >= (height - 1).toLong() * rowStride + width) { "luminance buffer too small for the frame" }
    }

    companion object { const val MAX_DIMENSION = 8192 }
}

/**
 * Fully offline QR decoding (ZXing core, no network, no Play Services, no ML model download). Tries the frame as-is, then colour-inverted
 * (white-on-black codes), with TRY_HARDER. Returns the decoded text or null; never throws for bad pixels.
 */
object QrFrameDecoder {
    private val HINTS: Map<DecodeHintType, Any> = mapOf(
        DecodeHintType.POSSIBLE_FORMATS to listOf(BarcodeFormat.QR_CODE),
        DecodeHintType.TRY_HARDER to true,
        DecodeHintType.CHARACTER_SET to "UTF-8",
    )

    fun decode(frame: QrFrame): String? = decode(
        PlanarYUVLuminanceSource(frame.luminance, frame.rowStride, frame.luminance.size / frame.rowStride.coerceAtLeast(1), 0, 0, frame.width, frame.height, false),
    )

    /** For still images (picked via the system file picker): [argb] is `width * height` packed ARGB pixels. */
    fun decodeArgb(argb: IntArray, width: Int, height: Int): String? {
        require(width in 1..QrFrame.MAX_DIMENSION && height in 1..QrFrame.MAX_DIMENSION && argb.size >= width * height) { "invalid image" }
        return decode(RGBLuminanceSource(width, height, argb))
    }

    private fun decode(source: LuminanceSource): String? = attempt(source) ?: attempt(source.invert())

    private fun attempt(source: LuminanceSource): String? = try {
        QRCodeReader().decode(BinaryBitmap(HybridBinarizer(source)), HINTS).text
    } catch (_: NotFoundException) {
        null
    } catch (_: ChecksumException) {
        null
    } catch (_: FormatException) {
        null
    }
}

/** What a decoded QR string means for this app. The text itself (which contains a secret for otpauth) is never included in messages or logs. */
sealed interface QrPayload {
    data class OtpAuth(val uri: String) : QrPayload {
        override fun toString() = "OtpAuth" // the URI contains the secret
    }
    /** `otpauth-migration://` (Google Authenticator export): recognised so the user gets a precise message; not imported. */
    data object GoogleMigration : QrPayload
    data object Unsupported : QrPayload
    data object Empty : QrPayload
}

object QrPayloadClassifier {
    const val MAX_TEXT_LENGTH = 4096

    fun classify(text: String?): QrPayload {
        val t = text?.trim().orEmpty()
        if (t.isEmpty()) return QrPayload.Empty
        if (t.length > MAX_TEXT_LENGTH) return QrPayload.Unsupported
        return when {
            t.startsWith("otpauth://", ignoreCase = true) -> QrPayload.OtpAuth(t)
            t.startsWith("otpauth-migration://", ignoreCase = true) -> QrPayload.GoogleMigration
            else -> QrPayload.Unsupported
        }
    }
}
