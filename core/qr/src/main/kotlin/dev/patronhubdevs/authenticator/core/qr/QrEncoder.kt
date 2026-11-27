package dev.patronhubdevs.authenticator.core.qr

import com.google.zxing.BarcodeFormat
import com.google.zxing.EncodeHintType
import com.google.zxing.qrcode.QRCodeWriter
import com.google.zxing.qrcode.decoder.ErrorCorrectionLevel

/** QR modules (true = dark), without quiet zone. Draw at least [QUIET_ZONE] light modules around it. Wipe when no longer shown. */
class QrMatrix internal constructor(val size: Int, private val modules: BooleanArray) {
    operator fun get(x: Int, y: Int): Boolean = modules[y * size + x]
    fun wipe() = modules.fill(false)
    override fun toString() = "QrMatrix(size=$size)" // never the content

    companion object { const val QUIET_ZONE = 4 }
}

/** Offline QR generation with ZXing core (no network, no Android dependency). */
object QrEncoder {
    const val MAX_TEXT = 2048

    /** Error correction M: robust to glare on a phone screen while keeping the code small for a 2048-character URI. */
    fun encode(text: String): QrMatrix {
        require(text.isNotEmpty() && text.length <= MAX_TEXT) { "QR text must be 1..$MAX_TEXT characters" }
        val hints = mapOf(EncodeHintType.ERROR_CORRECTION to ErrorCorrectionLevel.M, EncodeHintType.MARGIN to 0, EncodeHintType.CHARACTER_SET to "UTF-8")
        val m = QRCodeWriter().encode(text, BarcodeFormat.QR_CODE, 0, 0, hints)
        check(m.width == m.height)
        return QrMatrix(m.width, BooleanArray(m.width * m.height) { m.get(it % m.width, it / m.width) })
    }
}
