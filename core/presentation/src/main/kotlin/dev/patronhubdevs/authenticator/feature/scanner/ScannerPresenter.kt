package dev.patronhubdevs.authenticator.feature.scanner

import dev.patronhubdevs.authenticator.core.otp.OtpAuthError
import dev.patronhubdevs.authenticator.core.otp.OtpAuthParseResult
import dev.patronhubdevs.authenticator.core.otp.OtpAuthUri
import dev.patronhubdevs.authenticator.core.qr.QrFrameDecoder
import dev.patronhubdevs.authenticator.core.qr.QrPayload
import dev.patronhubdevs.authenticator.core.qr.QrPayloadClassifier
import dev.patronhubdevs.authenticator.core.vault.VaultClock
import dev.patronhubdevs.authenticator.feature.accounts.EnrollmentInbox
import dev.patronhubdevs.authenticator.feature.common.Effects
import dev.patronhubdevs.authenticator.feature.common.StateHolder
import dev.patronhubdevs.authenticator.feature.common.TextKey
import dev.patronhubdevs.authenticator.feature.common.UiText

data class ScannerState(val message: UiText? = null, val finished: Boolean = false)

sealed interface ScannerEffect {
    /** A valid account was scanned; the form picks it up from the in-memory inbox (never from navigation arguments). */
    data object ProceedToAddAccount : ScannerEffect
}

/** Turns decoded QR text into either an enrolment hand-over or a precise, secret-free message. Repeated frames of the same code are ignored. */
class ScannerPresenter(private val inbox: EnrollmentInbox, private val clock: VaultClock) {
    val state = StateHolder(ScannerState())
    val effects = Effects<ScannerEffect>()

    private var lastHash = 0
    private var lastAt = Long.MIN_VALUE

    fun onQrText(text: String?) {
        if (state.value.finished) return
        val hash = text.hashCode()
        val now = clock.monotonicSeconds
        if (hash == lastHash && now - lastAt < REPEAT_SUPPRESS_SECONDS) return
        lastHash = hash; lastAt = now
        when (val payload = QrPayloadClassifier.classify(text)) {
            QrPayload.Empty -> Unit
            QrPayload.GoogleMigration -> say(TextKey.QR_GOOGLE_MIGRATION)
            QrPayload.Unsupported -> say(TextKey.QR_NOT_OTP)
            is QrPayload.OtpAuth -> when (val parsed = OtpAuthUri.parse(payload.uri)) {
                is OtpAuthParseResult.Failure -> say(messageFor(parsed.error))
                is OtpAuthParseResult.Success -> {
                    inbox.offer(parsed.value)
                    state.set(ScannerState(finished = true))
                    effects.emit(ScannerEffect.ProceedToAddAccount)
                }
            }
        }
    }

    /** A still image chosen with the system picker, already converted to ARGB pixels by the Android layer. */
    fun onImage(argb: IntArray, width: Int, height: Int) {
        val text = try { QrFrameDecoder.decodeArgb(argb, width, height) } catch (_: IllegalArgumentException) { null }
        if (text == null) { say(TextKey.QR_NO_CODE_IN_IMAGE); return }
        lastHash = 0
        onQrText(text)
    }

    fun reset() { state.set(ScannerState()); lastHash = 0; lastAt = Long.MIN_VALUE }

    private fun say(key: TextKey) = state.update { it.copy(message = UiText(key)) }

    companion object {
        const val REPEAT_SUPPRESS_SECONDS = 3L

        fun messageFor(error: OtpAuthError): TextKey = when (error) {
            OtpAuthError.TOO_LONG -> TextKey.QR_TOO_LONG
            OtpAuthError.INVALID_SCHEME -> TextKey.QR_INVALID_SCHEME
            OtpAuthError.UNSUPPORTED_TYPE -> TextKey.QR_UNSUPPORTED_TYPE
            OtpAuthError.INVALID_ENCODING, OtpAuthError.MISSING_LABEL, OtpAuthError.INVALID_LABEL -> TextKey.QR_INVALID_LABEL
            OtpAuthError.MISSING_SECRET, OtpAuthError.INVALID_SECRET -> TextKey.QR_INVALID_SECRET
            OtpAuthError.UNSUPPORTED_ALGORITHM -> TextKey.QR_UNSUPPORTED_ALGORITHM
            OtpAuthError.DUPLICATE_PARAMETER, OtpAuthError.INVALID_DIGITS, OtpAuthError.INVALID_PERIOD, OtpAuthError.MISSING_COUNTER, OtpAuthError.INVALID_COUNTER -> TextKey.QR_INVALID_PARAMETERS
        }
    }
}
