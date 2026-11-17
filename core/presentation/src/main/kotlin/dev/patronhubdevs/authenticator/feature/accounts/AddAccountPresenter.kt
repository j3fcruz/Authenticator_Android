package dev.patronhubdevs.authenticator.feature.accounts

import dev.patronhubdevs.authenticator.core.otp.Base32
import dev.patronhubdevs.authenticator.core.otp.OtpAlgorithm
import dev.patronhubdevs.authenticator.core.otp.OtpParameters
import dev.patronhubdevs.authenticator.core.otp.OtpSecret
import dev.patronhubdevs.authenticator.core.otp.OtpType
import dev.patronhubdevs.authenticator.core.otp.ParsedOtpAuth
import dev.patronhubdevs.authenticator.core.vault.AddResult
import dev.patronhubdevs.authenticator.core.vault.VaultClock
import dev.patronhubdevs.authenticator.core.vault.VaultEntry
import dev.patronhubdevs.authenticator.core.vault.VaultManager
import dev.patronhubdevs.authenticator.core.vault.VaultSession
import dev.patronhubdevs.authenticator.feature.common.AsyncRunner
import dev.patronhubdevs.authenticator.feature.common.Effects
import dev.patronhubdevs.authenticator.feature.common.ImmediateRunner
import dev.patronhubdevs.authenticator.feature.common.StateHolder
import dev.patronhubdevs.authenticator.feature.common.TextKey
import dev.patronhubdevs.authenticator.feature.common.UiText
import java.util.UUID

enum class AddField { ISSUER, ACCOUNT, SECRET, DIGITS, PERIOD, COUNTER, CATEGORY }
enum class FieldError { REQUIRED, TOO_LONG, INVALID_SECRET, OUT_OF_RANGE }

data class AddAccountForm(
    val type: OtpType = OtpType.TOTP,
    val issuer: String = "",
    val account: String = "",
    val secret: String = "",
    val algorithm: OtpAlgorithm = OtpAlgorithm.SHA1,
    val digits: Int = 6,
    val period: String = "30",
    val counter: String = "0",
    val category: String = "",
    val iconKey: String? = null,
    val favorite: Boolean = false,
) {
    /** The form contains the secret: never log it, never save it in instance state. */
    override fun toString() = "AddAccountForm(<redacted>)"
}

data class DuplicateInfo(val existingId: UUID, val existingTitle: String)

data class AddAccountState(
    val form: AddAccountForm = AddAccountForm(),
    val errors: Map<AddField, FieldError> = emptyMap(),
    val weakSecret: Boolean = false,
    val saving: Boolean = false,
    val duplicate: DuplicateInfo? = null,
    val fromQr: Boolean = false,
    val done: Boolean = false,
    val message: UiText? = null,
)

sealed interface AddAccountEffect {
    data class Added(val id: UUID) : AddAccountEffect
}

class AddAccountPresenter(
    private val sessionProvider: () -> VaultSession?,
    private val manager: VaultManager,
    private val clock: VaultClock,
    private val inbox: EnrollmentInbox,
    private val runner: AsyncRunner = ImmediateRunner,
) {
    val state = StateHolder(AddAccountState())
    val effects = Effects<AddAccountEffect>()

    private fun edit(f: (AddAccountForm) -> AddAccountForm) = state.update { it.copy(form = f(it.form), duplicate = null, message = null, errors = it.errors - allFields) }
    private val allFields = AddField.values().toSet()

    fun setType(type: OtpType) = edit { it.copy(type = type) }
    fun setIssuer(v: String) = edit { it.copy(issuer = v.take(LIMIT + 1)) }
    fun setAccount(v: String) = edit { it.copy(account = v.take(LIMIT + 1)) }
    fun setSecret(v: String) = edit { it.copy(secret = v.take(SECRET_INPUT_LIMIT)) }
    fun setAlgorithm(a: OtpAlgorithm) = edit { it.copy(algorithm = a) }
    fun setDigits(d: Int) = edit { it.copy(digits = d) }
    fun setPeriod(v: String) = edit { it.copy(period = v.filter { c -> c.isDigit() }.take(5)) }
    fun setCounter(v: String) = edit { it.copy(counter = v.filter { c -> c.isDigit() }.take(19)) }
    fun setCategory(v: String) = edit { it.copy(category = v.take(LIMIT + 1)) }
    fun setIcon(key: String?) = edit { it.copy(iconKey = key) }
    fun setFavorite(v: Boolean) = edit { it.copy(favorite = v) }

    /** Fills the form from a scanned/parsed account. The caller keeps ownership of [parsed]. */
    fun prefill(parsed: ParsedOtpAuth) {
        val p = parsed.parameters
        val secretBytes = p.secret.copyBytes()
        val b32 = try { Base32.encode(secretBytes) } finally { secretBytes.fill(0) }
        state.set(AddAccountState(form = AddAccountForm(p.type, parsed.issuer.orEmpty(), parsed.accountName, b32, p.algorithm, p.digits, p.periodSeconds.toString(), p.counter.toString()), fromQr = true))
    }

    /** Called when the add screen opens after a scan: moves the inbox payload into the form (and wipes the inbox secret). */
    fun consumeInbox(): Boolean {
        val parsed = inbox.take() ?: return false
        try { prefill(parsed) } finally { parsed.parameters.secret.close() }
        return true
    }

    fun validate(form: AddAccountForm = state.value.form): Map<AddField, FieldError> {
        val e = LinkedHashMap<AddField, FieldError>()
        if (form.account.isBlank()) e[AddField.ACCOUNT] = FieldError.REQUIRED else if (form.account.trim().length > LIMIT) e[AddField.ACCOUNT] = FieldError.TOO_LONG
        if (form.issuer.trim().length > LIMIT) e[AddField.ISSUER] = FieldError.TOO_LONG
        if (form.category.trim().length > LIMIT) e[AddField.CATEGORY] = FieldError.TOO_LONG
        if (form.secret.isBlank()) e[AddField.SECRET] = FieldError.REQUIRED
        else OtpSecret.fromBase32(form.secret)?.close() ?: run { e[AddField.SECRET] = FieldError.INVALID_SECRET }
        if (form.digits !in OtpParameters.MIN_DIGITS..OtpParameters.MAX_DIGITS) e[AddField.DIGITS] = FieldError.OUT_OF_RANGE
        if (form.type == OtpType.TOTP) {
            val period = form.period.toIntOrNull()
            if (form.period.isBlank()) e[AddField.PERIOD] = FieldError.REQUIRED
            else if (period == null || period !in OtpParameters.MIN_PERIOD_SECONDS..OtpParameters.MAX_PERIOD_SECONDS) e[AddField.PERIOD] = FieldError.OUT_OF_RANGE
        } else {
            if (form.counter.isBlank()) e[AddField.COUNTER] = FieldError.REQUIRED
            else if (form.counter.toLongOrNull() == null) e[AddField.COUNTER] = FieldError.OUT_OF_RANGE
        }
        return e
    }

    fun submit() {
        if (state.value.saving) return
        val session = sessionProvider()
        if (session == null || session.isLocked) { state.update { it.copy(message = UiText(TextKey.VAULT_LOCKED)) }; return }
        val form = state.value.form
        val errors = validate(form)
        if (errors.isNotEmpty()) { state.update { it.copy(errors = errors) }; return }
        val secret = OtpSecret.fromBase32(form.secret)!!
        val entry = try {
            VaultEntry(
                id = UUID.randomUUID(), issuer = form.issuer.trim().ifEmpty { null }, accountName = form.account.trim(),
                parameters = OtpParameters(form.type, secret, form.algorithm, form.digits, form.period.toIntOrNull() ?: OtpParameters.DEFAULT_PERIOD_SECONDS, form.counter.toLongOrNull() ?: 0L),
                favorite = form.favorite, category = form.category.trim().ifEmpty { null }, createdAtEpochSeconds = clock.epochSeconds, iconKey = form.iconKey,
            )
        } catch (_: IllegalArgumentException) { secret.close(); state.update { it.copy(message = UiText(TextKey.UNEXPECTED_ERROR)) }; return }

        val weak = secret.size < WEAK_SECRET_BYTES
        val added = try { session.add(entry) } catch (_: IllegalStateException) { secret.close(); state.update { it.copy(message = UiText(TextKey.VAULT_LOCKED)) }; return }
        when (added) {
            is AddResult.Duplicate -> {
                secret.close()
                val existing = session.get(added.existingId)
                state.update { it.copy(duplicate = DuplicateInfo(added.existingId, existing?.let { e -> e.issuer?.takeIf { i -> i.isNotBlank() } ?: e.accountName }.orEmpty()), message = UiText(TextKey.DUPLICATE_ACCOUNT)) }
            }
            AddResult.Added -> {
                state.update { it.copy(saving = true, weakSecret = weak) }
                runner.run({ manager.save(session) }) { result ->
                    result.fold(
                        onSuccess = { clearForm(); state.update { it.copy(done = true, saving = false, weakSecret = weak, message = UiText(TextKey.ACCOUNT_ADDED)) }; effects.emit(AddAccountEffect.Added(entry.id)) },
                        onFailure = {
                            runCatching { session.remove(entry.id) } // keep memory identical to disk
                            state.update { s -> s.copy(saving = false, message = UiText(TextKey.SAVE_FAILED)) }
                        },
                    )
                }
            }
        }
    }

    /** Forget everything typed (leaving the screen, locking, or after success). */
    fun clearForm() { inbox.clear(); state.set(AddAccountState()) }

    companion object {
        const val LIMIT = 256
        const val SECRET_INPUT_LIMIT = 2200
        const val WEAK_SECRET_BYTES = 10
    }
}
