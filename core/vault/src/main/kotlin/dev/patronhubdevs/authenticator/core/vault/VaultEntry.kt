package dev.patronhubdevs.authenticator.core.vault

import dev.patronhubdevs.authenticator.core.otp.OtpParameters
import dev.patronhubdevs.authenticator.core.otp.OtpType
import java.util.UUID

/** One account in the vault. `toString()` is safe to log: [OtpParameters] never prints its secret. */
data class VaultEntry(
    val id: UUID,
    val issuer: String?,
    val accountName: String,
    val parameters: OtpParameters,
    val favorite: Boolean = false,
    val category: String? = null,
    val createdAtEpochSeconds: Long,
    /** Optional key of a built-in icon (see the UI icon catalog). Null = automatic letter avatar. Stored in payload format v2. */
    val iconKey: String? = null,
) {
    init {
        require(accountName.isNotBlank()) { "account name must not be blank" }
        require(accountName.length <= MAX_TEXT_CHARS && (issuer?.length ?: 0) <= MAX_TEXT_CHARS && (category?.length ?: 0) <= MAX_TEXT_CHARS) {
            "text field too long"
        }
        require(createdAtEpochSeconds >= 0) { "invalid creation time" }
        require(iconKey == null || ICON_KEY.matches(iconKey)) { "invalid icon key" }
    }

    /**
     * Same credential = same OTP type, secret, algorithm, digits (and period for TOTP). Labels are ignored on purpose:
     * enrolling the same secret twice under a different name is still a duplicate.
     */
    fun isSameCredentialAs(other: VaultEntry): Boolean {
        val a = parameters
        val b = other.parameters
        return a.type == b.type && a.secret == b.secret && a.algorithm == b.algorithm && a.digits == b.digits &&
            (a.type != OtpType.TOTP || a.periodSeconds == b.periodSeconds)
    }

    companion object {
        const val MAX_TEXT_CHARS: Int = 256
        private val ICON_KEY = Regex("[a-z0-9_-]{1,32}")
    }
}
