package dev.patronhubdevs.authenticator.feature.backup

import dev.patronhubdevs.authenticator.core.backup.BackupCodec
import dev.patronhubdevs.authenticator.core.backup.BackupError
import dev.patronhubdevs.authenticator.core.backup.BackupInspection
import dev.patronhubdevs.authenticator.core.crypto.Argon2idLimits
import dev.patronhubdevs.authenticator.core.vault.RestoreConfirmation
import dev.patronhubdevs.authenticator.core.vault.RestoreFailure
import dev.patronhubdevs.authenticator.core.vault.RestoreMode
import dev.patronhubdevs.authenticator.core.vault.RestorePreview
import dev.patronhubdevs.authenticator.core.vault.RestorePreviewResult
import dev.patronhubdevs.authenticator.core.vault.RestoreResult
import dev.patronhubdevs.authenticator.core.vault.VaultClock
import dev.patronhubdevs.authenticator.core.vault.VaultManager
import dev.patronhubdevs.authenticator.core.vault.VaultSession
import dev.patronhubdevs.authenticator.feature.common.AsyncRunner
import dev.patronhubdevs.authenticator.feature.common.Effects
import dev.patronhubdevs.authenticator.feature.common.ImmediateRunner
import dev.patronhubdevs.authenticator.feature.common.SecretInput
import dev.patronhubdevs.authenticator.feature.common.StateHolder
import dev.patronhubdevs.authenticator.feature.common.TextKey
import dev.patronhubdevs.authenticator.feature.common.UiText
import dev.patronhubdevs.authenticator.feature.common.secretsEqual
import dev.patronhubdevs.authenticator.feature.common.wipe
import dev.patronhubdevs.authenticator.feature.onboarding.Strength
import java.time.Instant
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter

enum class CreateStep { IDLE, WORKING, AWAITING_WRITE, DONE }
enum class RestoreStep { IDLE, NEEDS_PASSWORD, CHECKING, PREVIEW, WORKING, DONE }

data class RestoreSummary(val added: Int, val skippedDuplicates: Int, val removed: Int)

data class BackupState(
    val createStep: CreateStep = CreateStep.IDLE,
    val passwordLength: Int = 0,
    val confirmLength: Int = 0,
    val passwordStrength: Strength? = null,
    val restoreStep: RestoreStep = RestoreStep.IDLE,
    val restorePasswordLength: Int = 0,
    val preview: RestorePreview? = null,
    val mode: RestoreMode? = null,
    val summary: RestoreSummary? = null,
    val message: UiText? = null,
    val messageIsError: Boolean = false,
)

sealed interface BackupEffect {
    /** Ask the system file picker (SAF CreateDocument) to write [bytes] as [suggestedName]; then call [BackupPresenter.onFileWritten] with a read-back. */
    class SaveFile(val suggestedName: String, val bytes: ByteArray) : BackupEffect
    /** Entries changed (restore): the dashboard must reload. */
    data object VaultChanged : BackupEffect
}

/**
 * Backup creation and restore flows. Passwords live in [SecretInput]s and short-lived char arrays (wiped after use), never in state.
 * Creation verifies the backup (decrypt + authenticate) BEFORE offering it for writing, and again after the system picker wrote it (read-back).
 * Restore: inspect header -> password -> preview -> merge, or replace after a typed confirmation bound to the current vault revision.
 */
class BackupPresenter(
    private val manager: VaultManager,
    private val sessionProvider: () -> VaultSession?,
    private val clock: VaultClock,
    private val limits: Argon2idLimits = Argon2idLimits.PRODUCTION,
    private val runner: AsyncRunner = ImmediateRunner,
) {
    val state = StateHolder(BackupState())
    val effects = Effects<BackupEffect>()

    private val password = SecretInput()
    private val confirm = SecretInput()
    private val restorePassword = SecretInput()
    private var pendingExport: ByteArray? = null
    private var restoreBytes: ByteArray? = null

    // ------------------------------------------------------------------ create

    fun setPassword(text: CharSequence) { password.clear(); text.forEach { password.append(it) }; passwordChanged() }
    fun setConfirm(text: CharSequence) { confirm.clear(); text.forEach { confirm.append(it) }; passwordChanged() }

    private fun passwordChanged() {
        val chars = password.copyChars()
        val strength = if (chars.isEmpty()) null else strengthOf(chars)
        chars.wipe()
        state.update { it.copy(passwordLength = password.length, confirmLength = confirm.length, passwordStrength = strength, message = null) }
    }

    /** Backup passwords may be any text of at least [BackupCodec.MIN_PASSWORD_LENGTH] characters; the meter only advises. */
    private fun strengthOf(c: CharArray): Strength {
        val classes = listOf(c.any { it.isLowerCase() }, c.any { it.isUpperCase() }, c.any { it.isDigit() }, c.any { !it.isLetterOrDigit() }).count { it }
        return when { c.size >= 16 || (c.size >= 12 && classes >= 3) -> Strength.STRONG; c.size >= 12 || (c.size >= 10 && classes >= 2) -> Strength.FAIR; else -> Strength.WEAK }
    }

    fun startCreate() {
        val s = state.value
        if (s.createStep == CreateStep.WORKING) return
        val session = sessionProvider()
        if (session == null || session.isLocked) return fail(TextKey.VAULT_LOCKED)
        val pw = password.copyChars(); val cf = confirm.copyChars()
        if (pw.size < BackupCodec.MIN_PASSWORD_LENGTH) { pw.wipe(); cf.wipe(); return fail(TextKey.BACKUP_PASSWORD_SHORT) }
        if (!secretsEqual(pw, cf)) { pw.wipe(); cf.wipe(); return fail(TextKey.BACKUP_PASSWORD_MISMATCH) }
        cf.wipe()
        state.update { it.copy(createStep = CreateStep.WORKING, message = null) }
        runner.run({
            try {
                val bytes = manager.exportBackup(session, pw)
                val problem = BackupCodec.verify(bytes, pw, limits) // never offer a backup that does not decrypt
                check(problem == null) { "freshly created backup failed verification" }
                bytes
            } finally { pw.wipe() }
        }) { r ->
            r.fold(
                onSuccess = { bytes ->
                    pendingExport = bytes
                    state.update { it.copy(createStep = CreateStep.AWAITING_WRITE) }
                    effects.emit(BackupEffect.SaveFile(suggestedFileName(), bytes.copyOf()))
                },
                onFailure = { state.update { it.copy(createStep = CreateStep.IDLE, message = UiText(TextKey.BACKUP_CREATE_FAILED), messageIsError = true) } },
            )
        }
    }

    fun suggestedFileName(): String =
        "patronhubdevs-backup-" + DateTimeFormatter.ofPattern("yyyyMMdd-HHmmss").withZone(ZoneOffset.UTC).format(Instant.ofEpochSecond(clock.epochSeconds)) + ".phdbackup"

    /** [readBack] = the bytes read from the file the user chose (null if it could not be read). Success only if they are identical. */
    fun onFileWritten(readBack: ByteArray?) {
        val expected = pendingExport ?: return
        val ok = readBack != null && readBack.contentEquals(expected)
        pendingExport?.fill(0); pendingExport = null
        if (ok) { password.clear(); confirm.clear(); state.set(BackupState(createStep = CreateStep.DONE, message = UiText(TextKey.BACKUP_CREATED_VERIFIED))) }
        else state.update { it.copy(createStep = CreateStep.IDLE, message = UiText(TextKey.BACKUP_WRITE_VERIFY_FAILED), messageIsError = true) }
    }

    /** The bytes to write to the location the user just chose (a copy), or null if the export was lost (e.g. the vault locked meanwhile). */
    fun bytesToWrite(): ByteArray? = pendingExport?.copyOf()

    /** The picker returned a location but the export no longer exists (process recreated or vault locked): the caller removed the empty file. */
    fun onExportInterrupted() { pendingExport?.fill(0); pendingExport = null; state.update { it.copy(createStep = CreateStep.IDLE, message = UiText(TextKey.BACKUP_INTERRUPTED), messageIsError = true) } }

    /** The user dismissed the system file picker. */
    fun onWriteCancelled() { pendingExport?.fill(0); pendingExport = null; state.update { it.copy(createStep = CreateStep.IDLE, message = null) } }

    // ------------------------------------------------------------------ restore

    fun onFileChosen(bytes: ByteArray?) {
        if (bytes == null || bytes.isEmpty()) return fail(TextKey.BACKUP_NOT_A_BACKUP)
        if (bytes.size > BackupCodec.MAX_PAYLOAD_BYTES + MAX_OVERHEAD) return fail(TextKey.BACKUP_TOO_LARGE)
        when (val inspection = BackupCodec.inspect(bytes, limits)) {
            is BackupInspection.Failure -> {
                // A common mix-up: an Aegis export picked in the PatronHubDevs restore picker.
                val isAegis = dev.patronhubdevs.authenticator.core.aegis.AegisImporter.inspect(bytes).let { it !is dev.patronhubdevs.authenticator.core.aegis.AegisInspection.Invalid || it.error != dev.patronhubdevs.authenticator.core.aegis.AegisFileError.NOT_AEGIS }
                return fail(if (inspection.error == BackupError.NOT_A_BACKUP && isAegis) TextKey.BACKUP_IS_AEGIS_FILE else messageFor(inspection.error))
            }
            is BackupInspection.Valid -> Unit
        }
        restoreBytes?.fill(0); restoreBytes = bytes.copyOf()
        restorePassword.clear()
        state.update { it.copy(restoreStep = RestoreStep.NEEDS_PASSWORD, restorePasswordLength = 0, preview = null, mode = null, summary = null, message = null) }
    }

    fun setRestorePassword(text: CharSequence) { restorePassword.clear(); text.forEach { restorePassword.append(it) }; state.update { it.copy(restorePasswordLength = restorePassword.length, message = null) } }

    fun submitRestorePassword() {
        val bytes = restoreBytes ?: return
        val session = sessionProvider()
        if (session == null || session.isLocked) return fail(TextKey.VAULT_LOCKED)
        if (state.value.restoreStep == RestoreStep.CHECKING || restorePassword.isEmpty()) return
        val pw = restorePassword.copyChars()
        state.update { it.copy(restoreStep = RestoreStep.CHECKING, message = null) }
        runner.run({ try { manager.previewRestore(session, bytes, pw) } finally { pw.wipe() } }) { r ->
            when (val preview = r.getOrNull()) {
                is RestorePreviewResult.Success -> state.update { it.copy(restoreStep = RestoreStep.PREVIEW, preview = preview.preview, message = null) }
                is RestorePreviewResult.Failure -> {
                    val wrongPassword = preview.reason == RestoreFailure.WRONG_PASSWORD_OR_TAMPERED
                    state.update { it.copy(restoreStep = if (wrongPassword) RestoreStep.NEEDS_PASSWORD else RestoreStep.IDLE, message = UiText(messageFor(preview.reason)), messageIsError = true) }
                    if (!wrongPassword) wipeRestoreMaterial()
                }
                null -> state.update { it.copy(restoreStep = RestoreStep.NEEDS_PASSWORD, message = UiText(TextKey.UNEXPECTED_ERROR), messageIsError = true) }
            }
        }
    }

    fun chooseMode(mode: RestoreMode) = state.update { it.copy(mode = mode, message = null) }

    fun confirmMerge() = runRestore(RestoreMode.MERGE, null)

    /** Replacing destroys the current accounts: requires typing [REPLACE_PHRASE]; the confirmation is bound to the CURRENT vault revision. */
    fun confirmReplace(typed: String) {
        if (typed.trim() != REPLACE_PHRASE) return state.update { it.copy(message = UiText(TextKey.TYPED_CONFIRMATION_MISMATCH), messageIsError = true) }
        val session = sessionProvider()
        if (session == null || session.isLocked) return fail(TextKey.VAULT_LOCKED)
        runRestore(RestoreMode.REPLACE, RestoreConfirmation.forReplacing(session))
    }

    private fun runRestore(mode: RestoreMode, confirmation: RestoreConfirmation?) {
        val bytes = restoreBytes ?: return
        val session = sessionProvider()
        if (session == null || session.isLocked) return fail(TextKey.VAULT_LOCKED)
        if (state.value.restoreStep != RestoreStep.PREVIEW) return
        val pw = restorePassword.copyChars()
        state.update { it.copy(restoreStep = RestoreStep.WORKING, message = null) }
        runner.run({ try { manager.restore(session, bytes, pw, mode, confirmation) } finally { pw.wipe() } }) { r ->
            when (val result = r.getOrNull()) {
                is RestoreResult.Restored -> {
                    wipeRestoreMaterial()
                    state.set(BackupState(restoreStep = RestoreStep.DONE, summary = RestoreSummary(result.added, result.skippedDuplicates, result.removed), message = UiText(TextKey.RESTORE_DONE)))
                    effects.emit(BackupEffect.VaultChanged)
                }
                is RestoreResult.Failure -> state.update { it.copy(restoreStep = RestoreStep.PREVIEW, message = UiText(messageFor(result.reason)), messageIsError = true) }
                null -> state.update { it.copy(restoreStep = RestoreStep.PREVIEW, message = UiText(TextKey.UNEXPECTED_ERROR), messageIsError = true) }
            }
        }
    }

    fun cancelRestore() { wipeRestoreMaterial(); state.update { it.copy(restoreStep = RestoreStep.IDLE, preview = null, mode = null, restorePasswordLength = 0, message = null) } }

    private fun wipeRestoreMaterial() { restoreBytes?.fill(0); restoreBytes = null; restorePassword.clear() }

    private fun fail(key: TextKey) = state.update { it.copy(message = UiText(key), messageIsError = true) }

    /** Leaving the screen or locking: drop every password and byte buffer. */
    fun dispose() {
        password.clear(); confirm.clear(); wipeRestoreMaterial(); pendingExport?.fill(0); pendingExport = null; effects.clear(); state.set(BackupState())
    }

    companion object {
        const val REPLACE_PHRASE = "REPLACE"
        private const val MAX_OVERHEAD = 1024

        fun messageFor(error: BackupError): TextKey = when (error) {
            BackupError.NOT_A_BACKUP -> TextKey.BACKUP_NOT_A_BACKUP
            BackupError.UNSUPPORTED_VERSION -> TextKey.BACKUP_UNSUPPORTED_VERSION
            BackupError.MALFORMED -> TextKey.BACKUP_DAMAGED
            BackupError.UNSUPPORTED_PARAMETERS -> TextKey.BACKUP_UNSUPPORTED_PARAMETERS
            BackupError.WRONG_PASSWORD_OR_TAMPERED -> TextKey.BACKUP_WRONG_PASSWORD
        }

        fun messageFor(reason: RestoreFailure): TextKey = when (reason) {
            RestoreFailure.NOT_A_BACKUP -> TextKey.BACKUP_NOT_A_BACKUP
            RestoreFailure.UNSUPPORTED_VERSION -> TextKey.BACKUP_UNSUPPORTED_VERSION
            RestoreFailure.MALFORMED -> TextKey.BACKUP_DAMAGED
            RestoreFailure.UNSUPPORTED_PARAMETERS -> TextKey.BACKUP_UNSUPPORTED_PARAMETERS
            RestoreFailure.WRONG_PASSWORD_OR_TAMPERED -> TextKey.BACKUP_WRONG_PASSWORD
            RestoreFailure.PAYLOAD_INVALID -> TextKey.BACKUP_PAYLOAD_INVALID
            RestoreFailure.CONFIRMATION_REQUIRED -> TextKey.RESTORE_CONFIRMATION_REQUIRED
            RestoreFailure.VAULT_LOCKED -> TextKey.VAULT_LOCKED
            RestoreFailure.WRITE_FAILED -> TextKey.RESTORE_WRITE_FAILED
        }
    }
}

/**
 * F-01: what happens when the CREATE_BACKUP picker returns. Shared by the Android screen and the tests.
 * Guarantees no empty or invalid backup file is left behind: the document is deleted when the export was lost, the write failed, or the read-back
 * does not match exactly. [write] stores the bytes and returns what reading the document back yields (runs on [runner]).
 */
object BackupSaveFlow {
    fun onLocationChosen(
        presenter: BackupPresenter,
        uri: String?,
        runner: dev.patronhubdevs.authenticator.feature.common.AsyncRunner,
        write: (uri: String, bytes: ByteArray) -> ByteArray?,
        delete: (uri: String) -> Unit,
    ) {
        if (uri == null) { presenter.onWriteCancelled(); return }
        val bytes = presenter.bytesToWrite()
        if (bytes == null) { runner.run({ delete(uri) }) { presenter.onExportInterrupted() }; return }
        runner.run({
            val readBack = try { write(uri, bytes) } catch (_: Exception) { null }
            if (readBack == null || !readBack.contentEquals(bytes)) runCatching { delete(uri) }
            readBack
        }) { r -> bytes.fill(0); presenter.onFileWritten(r.getOrNull()) }
    }
}
