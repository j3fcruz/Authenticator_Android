package dev.patronhubdevs.authenticator.feature.accounts

import dev.patronhubdevs.authenticator.core.otp.ParsedOtpAuth

/**
 * In-memory hand-over of a scanned account from the scanner to the add-account form. This replaces navigation arguments (which must never
 * carry secrets). Holds at most one payload; closes its secret when replaced, taken or cleared (also on lock).
 */
class EnrollmentInbox {
    private var pending: ParsedOtpAuth? = null

    @Synchronized fun offer(parsed: ParsedOtpAuth) { pending?.parameters?.secret?.close(); pending = parsed }

    /** The caller owns the result and must close its secret. */
    @Synchronized fun take(): ParsedOtpAuth? = pending.also { pending = null }

    @Synchronized fun hasPending(): Boolean = pending != null

    @Synchronized fun clear() { pending?.parameters?.secret?.close(); pending = null }
}
