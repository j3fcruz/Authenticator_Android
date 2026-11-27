package dev.patronhubdevs.authenticator.feature.accounts

import dev.patronhubdevs.authenticator.core.otp.OtpAlgorithm
import dev.patronhubdevs.authenticator.core.otp.OtpParameters
import dev.patronhubdevs.authenticator.core.otp.OtpSecret
import dev.patronhubdevs.authenticator.core.otp.OtpType
import dev.patronhubdevs.authenticator.core.vault.UpdateResult
import dev.patronhubdevs.authenticator.core.vault.VaultEntry
import dev.patronhubdevs.authenticator.core.vault.VaultManager
import dev.patronhubdevs.authenticator.core.vault.VaultSession
import dev.patronhubdevs.authenticator.feature.common.AsyncRunner
import dev.patronhubdevs.authenticator.feature.common.StateHolder
import dev.patronhubdevs.authenticator.feature.common.TextKey
import dev.patronhubdevs.authenticator.feature.common.UiText
import dev.patronhubdevs.authenticator.feature.common.ImmediateRunner
import dev.patronhubdevs.authenticator.core.auth.PinCheck
import dev.patronhubdevs.authenticator.core.auth.UnlockCoordinator
import dev.patronhubdevs.authenticator.feature.common.Reauth
import dev.patronhubdevs.authenticator.feature.common.SecretInput
import dev.patronhubdevs.authenticator.feature.settings.CredentialKind
import java.util.UUID

/** Read-only technical details (never the secret: there is deliberately no way to reveal it). */
data class AccountDetails(
    val id: UUID, val type: OtpType, val algorithm: OtpAlgorithm, val digits: Int, val periodSeconds: Int, val counter: Long, val createdAtEpochSeconds: Long,
)

data class EditorForm(val issuer: String = "", val account: String = "", val category: String = "", val iconKey: String? = null, val favorite: Boolean = false)

enum class EditorOutcome { NONE, SAVED, DELETED, NOT_FOUND }

/** Deleting an account: confirm → re-enter the vault PIN/passphrase → delete. */
enum class DeleteStep { NONE, CONFIRM, AUTHENTICATE, VERIFYING }

data class EditorState(
    val details: AccountDetails? = null,
    val form: EditorForm = EditorForm(),
    val errors: Map<AddField, FieldError> = emptyMap(),
    val deleteStep: DeleteStep = DeleteStep.NONE,
    val deleteKind: CredentialKind = CredentialKind.PIN,
    val deleteEnteredLength: Int = 0,
    val lockoutRemainingSeconds: Long = 0,
    val busy: Boolean = false,
    val dirty: Boolean = false,
    val outcome: EditorOutcome = EditorOutcome.NONE,
    val message: UiText? = null,
) {
    val confirmingDelete: Boolean get() = deleteStep == DeleteStep.CONFIRM
}

/** Account details, editing and deletion (with an explicit confirmation step and rollback if persisting fails). */
class AccountEditorPresenter(
    private val sessionProvider: () -> VaultSession?,
    private val manager: VaultManager,
    private val coordinator: UnlockCoordinator,
    private val credentialKind: () -> CredentialKind = { CredentialKind.PIN },
    private val runner: AsyncRunner = ImmediateRunner,
) {
    val state = StateHolder(EditorState())
    private var loaded: VaultEntry? = null

    fun load(id: UUID) {
        val session = sessionProvider()
        val entry = try { session?.get(id) } catch (_: IllegalStateException) { null }
        if (entry == null) { loaded = null; state.set(EditorState(outcome = EditorOutcome.NOT_FOUND)); return }
        loaded = entry
        val p = entry.parameters
        state.set(EditorState(
            details = AccountDetails(entry.id, p.type, p.algorithm, p.digits, p.periodSeconds, p.counter, entry.createdAtEpochSeconds),
            form = EditorForm(entry.issuer.orEmpty(), entry.accountName, entry.category.orEmpty(), entry.iconKey, entry.favorite),
        ))
    }

    private fun edit(f: (EditorForm) -> EditorForm) = state.update { it.copy(form = f(it.form), dirty = true, errors = emptyMap(), message = null) }
    fun setIssuer(v: String) = edit { it.copy(issuer = v.take(AddAccountPresenter.LIMIT + 1)) }
    fun setAccount(v: String) = edit { it.copy(account = v.take(AddAccountPresenter.LIMIT + 1)) }
    fun setCategory(v: String) = edit { it.copy(category = v.take(AddAccountPresenter.LIMIT + 1)) }
    fun setIcon(key: String?) = edit { it.copy(iconKey = key) }
    fun setFavorite(v: Boolean) = edit { it.copy(favorite = v) }

    fun save() {
        val old = loaded ?: return
        val session = sessionProvider() ?: return fail(TextKey.VAULT_LOCKED)
        val f = state.value.form
        val errors = LinkedHashMap<AddField, FieldError>()
        if (f.account.isBlank()) errors[AddField.ACCOUNT] = FieldError.REQUIRED else if (f.account.trim().length > AddAccountPresenter.LIMIT) errors[AddField.ACCOUNT] = FieldError.TOO_LONG
        if (f.issuer.trim().length > AddAccountPresenter.LIMIT) errors[AddField.ISSUER] = FieldError.TOO_LONG
        if (f.category.trim().length > AddAccountPresenter.LIMIT) errors[AddField.CATEGORY] = FieldError.TOO_LONG
        if (errors.isNotEmpty()) { state.update { it.copy(errors = errors) }; return }
        val updated = try {
            old.copy(issuer = f.issuer.trim().ifEmpty { null }, accountName = f.account.trim(), category = f.category.trim().ifEmpty { null }, iconKey = f.iconKey, favorite = f.favorite)
        } catch (_: IllegalArgumentException) { return fail(TextKey.UNEXPECTED_ERROR) }
        state.update { it.copy(busy = true) }
        val result = try { session.update(updated) } catch (_: IllegalStateException) { return fail(TextKey.VAULT_LOCKED) }
        when (result) {
            UpdateResult.Updated -> runner.run({ manager.save(session) }) { r ->
                r.fold(
                    onSuccess = { loaded = updated; state.update { it.copy(busy = false, dirty = false, outcome = EditorOutcome.SAVED, message = UiText(TextKey.ACCOUNT_SAVED)) } },
                    onFailure = { runCatching { session.update(old) }; fail(TextKey.SAVE_FAILED) },
                )
            }
            else -> { state.update { it.copy(busy = false, outcome = EditorOutcome.NOT_FOUND) } }
        }
    }

    private val deleteInput = SecretInput(128)

    /** Step 1: ask for confirmation. */
    fun requestDelete() { if (loaded != null) state.update { it.copy(deleteStep = DeleteStep.CONFIRM, deleteKind = credentialKind(), message = null) } }

    /** Abandons the deletion at any step; the typed credential is wiped. */
    fun cancelDelete() { deleteInput.clear(); state.update { it.copy(deleteStep = DeleteStep.NONE, deleteEnteredLength = 0) } }

    /** Step 2: confirmed — now the vault PIN/passphrase must be entered (nothing is deleted yet). */
    fun confirmDelete() {
        if (state.value.deleteStep != DeleteStep.CONFIRM) return
        state.update { it.copy(deleteStep = DeleteStep.AUTHENTICATE, deleteKind = credentialKind(), lockoutRemainingSeconds = manager.lockoutRemainingSeconds(), message = null) }
    }

    fun appendDeleteChar(c: Char) { if (state.value.deleteStep == DeleteStep.AUTHENTICATE && deleteInput.append(c)) typed() }
    fun backspaceDelete() { if (state.value.deleteStep == DeleteStep.AUTHENTICATE) { deleteInput.backspace(); typed() } }
    fun setDeleteSecret(text: CharSequence) { if (state.value.deleteStep != DeleteStep.AUTHENTICATE) return; deleteInput.clear(); text.forEach { deleteInput.append(it) }; typed() }
    private fun typed() = state.update { it.copy(deleteEnteredLength = deleteInput.length, message = null) }

    /**
     * Step 3: verifies the credential off the UI thread (same lockout as the lock screen; never writes the vault) and only then deletes.
     * Cancelling, locking or leaving while it runs means nothing is deleted.
     */
    fun submitDelete() {
        if (state.value.deleteStep != DeleteStep.AUTHENTICATE || deleteInput.length == 0 || loaded == null) return
        val chars = deleteInput.copyChars(); deleteInput.clear()
        val target = loaded!!.id
        state.update { it.copy(deleteStep = DeleteStep.VERIFYING, deleteEnteredLength = 0, message = null) }
        runner.run({ Reauth.verify(coordinator, chars) }) { r ->
            if (state.value.deleteStep != DeleteStep.VERIFYING || loaded?.id != target) return@run // cancelled, locked or another account meanwhile
            when (val check = r.getOrElse { PinCheck.Unavailable }) {
                PinCheck.Verified -> { state.update { it.copy(deleteStep = DeleteStep.NONE, lockoutRemainingSeconds = 0) }; performDelete() }
                PinCheck.Unavailable -> { state.update { it.copy(deleteStep = DeleteStep.NONE) }; fail(TextKey.VAULT_DAMAGED) }
                else -> state.update { it.copy(deleteStep = DeleteStep.AUTHENTICATE, message = Reauth.message(check), lockoutRemainingSeconds = Reauth.lockoutSeconds(check)) }
            }
        }
    }

    /** Removal wipes the in-memory secret, so a rollback re-adds a COPY made beforehand. Only reachable after [submitDelete] verified the credential. */
    private fun performDelete() {
        val old = loaded ?: return
        val session = sessionProvider() ?: return fail(TextKey.VAULT_LOCKED)
        state.update { it.copy(busy = true) }
        val secretCopy = try { old.parameters.secret.copyBytes() } catch (_: IllegalStateException) { return fail(TextKey.VAULT_LOCKED) }
        val spare = try {
            old.copy(parameters = OtpParameters(old.parameters.type, OtpSecret.fromBytes(secretCopy), old.parameters.algorithm, old.parameters.digits, old.parameters.periodSeconds, old.parameters.counter))
        } finally { secretCopy.fill(0) }
        val removed = try { session.remove(old.id) } catch (_: IllegalStateException) { spare.parameters.secret.close(); return fail(TextKey.VAULT_LOCKED) }
        if (!removed) { spare.parameters.secret.close(); state.update { it.copy(busy = false, outcome = EditorOutcome.NOT_FOUND) }; return }
        runner.run({ manager.save(session) }) { r ->
            r.fold(
                onSuccess = { spare.parameters.secret.close(); loaded = null; state.set(EditorState(outcome = EditorOutcome.DELETED, message = UiText(TextKey.ACCOUNT_DELETED))) },
                onFailure = { runCatching { session.add(spare) }; fail(TextKey.SAVE_FAILED) },
            )
        }
    }

    fun onLocked() { deleteInput.clear(); loaded = null; state.set(EditorState()) }

    private fun fail(key: TextKey) = state.update { it.copy(busy = false, message = UiText(key)) }
}
