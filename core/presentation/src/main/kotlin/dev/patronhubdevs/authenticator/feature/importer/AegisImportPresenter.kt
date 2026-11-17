package dev.patronhubdevs.authenticator.feature.importer

import dev.patronhubdevs.authenticator.core.aegis.AegisFileError
import dev.patronhubdevs.authenticator.core.aegis.AegisImport
import dev.patronhubdevs.authenticator.core.aegis.AegisImporter
import dev.patronhubdevs.authenticator.core.aegis.AegisInspection
import dev.patronhubdevs.authenticator.core.aegis.AegisResult
import dev.patronhubdevs.authenticator.core.aegis.RejectedRecord
import dev.patronhubdevs.authenticator.core.vault.ImportResult
import dev.patronhubdevs.authenticator.core.vault.VaultClock
import dev.patronhubdevs.authenticator.core.vault.VaultManager
import dev.patronhubdevs.authenticator.core.vault.VaultSession
import dev.patronhubdevs.authenticator.feature.backup.BackupEffect
import dev.patronhubdevs.authenticator.feature.common.AsyncRunner
import dev.patronhubdevs.authenticator.feature.common.Effects
import dev.patronhubdevs.authenticator.feature.common.ImmediateRunner
import dev.patronhubdevs.authenticator.feature.common.SecretInput
import dev.patronhubdevs.authenticator.feature.common.StateHolder
import dev.patronhubdevs.authenticator.feature.common.TextKey
import dev.patronhubdevs.authenticator.feature.common.UiText
import dev.patronhubdevs.authenticator.feature.common.wipe

enum class AegisStep { IDLE, NEEDS_PASSWORD, DECRYPTING, PREVIEW, IMPORTING, DONE }

/** What the user confirms. [rejected] lists every record that will NOT be imported, with its reason. */
data class AegisPreviewInfo(val inFile: Int, val newEntries: Int, val duplicates: Int, val rejected: List<RejectedRecord>, val notesNotImported: Int, val iconsNotImported: Int)

data class AegisImportState(
    val step: AegisStep = AegisStep.IDLE,
    val passwordLength: Int = 0,
    val preview: AegisPreviewInfo? = null,
    val added: Int? = null,
    val skipped: Int? = null,
    val message: UiText? = null,
    val isError: Boolean = false,
)

/**
 * Aegis import: inspect → (password) → preview with every rejected record listed → explicit confirmation → MERGE into the vault.
 * An import can never replace or remove existing accounts. Decryption and the vault write run off the UI thread.
 */
class AegisImportPresenter(
    private val manager: VaultManager,
    private val sessionProvider: () -> VaultSession?,
    private val clock: VaultClock,
    private val runner: AsyncRunner = ImmediateRunner,
) {
    val state = StateHolder(AegisImportState())
    /** Reuses [BackupEffect.VaultChanged] so the dashboard reloads after an import. */
    val effects = Effects<BackupEffect>()

    private val password = SecretInput(1024)
    private var fileBytes: ByteArray? = null
    private var pending: AegisImport? = null

    fun onFileChosen(bytes: ByteArray?) {
        cancel()
        if (bytes == null || bytes.isEmpty()) return fail(TextKey.AEGIS_NOT_AEGIS, AegisStep.IDLE)
        when (val inspection = AegisImporter.inspect(bytes)) {
            is AegisInspection.Invalid -> fail(messageFor(inspection.error), AegisStep.IDLE)
            AegisInspection.Plain -> { fileBytes = bytes.copyOf(); decode { AegisImporter.importPlain(bytes, clock.epochSeconds) } }
            is AegisInspection.Encrypted -> { fileBytes = bytes.copyOf(); state.set(AegisImportState(step = AegisStep.NEEDS_PASSWORD)) }
        }
    }

    fun setPassword(text: CharSequence) { password.clear(); text.forEach { password.append(it) }; state.update { it.copy(passwordLength = password.length, message = null) } }

    fun submitPassword() {
        val bytes = fileBytes ?: return
        if (state.value.step != AegisStep.NEEDS_PASSWORD || password.isEmpty()) return
        val pw = password.copyChars()
        decode { try { AegisImporter.importEncrypted(bytes, pw, clock.epochSeconds) } finally { pw.wipe() } }
    }

    private fun decode(work: () -> AegisResult) {
        state.update { it.copy(step = AegisStep.DECRYPTING, message = null) }
        runner.run(work) { r ->
            when (val result = r.getOrElse { AegisResult.Failure(AegisFileError.MALFORMED) }) {
                is AegisResult.Failure -> {
                    val retry = result.error == AegisFileError.WRONG_PASSWORD_OR_TAMPERED || result.error == AegisFileError.LEGACY_UNREPAIRED_SLOT
                    fail(messageFor(result.error), if (retry) AegisStep.NEEDS_PASSWORD else AegisStep.IDLE)
                    if (!retry) wipeAll()
                }
                is AegisResult.Success -> showPreview(result.import)
            }
        }
    }

    private fun showPreview(import: AegisImport) {
        val session = sessionProvider()
        if (session == null || session.isLocked) { import.close(); return fail(TextKey.VAULT_LOCKED, AegisStep.IDLE) }
        pending = import; password.clear()
        val p = manager.previewImport(session, import.entries)
        state.set(AegisImportState(step = AegisStep.PREVIEW, preview = AegisPreviewInfo(import.entries.size + import.rejected.size, p.newEntries, p.duplicates, import.rejected, import.notesNotImported, import.iconsNotImported),
            message = if (p.newEntries == 0) UiText(TextKey.AEGIS_NOTHING_TO_IMPORT) else null))
    }

    /** Explicit confirmation from the preview. Merge only. */
    fun confirmImport() {
        val import = pending ?: return
        if (state.value.step != AegisStep.PREVIEW || (state.value.preview?.newEntries ?: 0) == 0) return
        val session = sessionProvider()
        if (session == null || session.isLocked) return fail(TextKey.VAULT_LOCKED, AegisStep.PREVIEW)
        state.update { it.copy(step = AegisStep.IMPORTING, message = null) }
        runner.run({ manager.importEntries(session, import.entries) }) { r ->
            when (val result = r.getOrNull()) {
                is ImportResult.Imported -> {
                    pending = null; fileBytes?.fill(0); fileBytes = null
                    state.set(AegisImportState(step = AegisStep.DONE, added = result.added, skipped = result.skippedDuplicates, message = UiText(TextKey.AEGIS_IMPORT_DONE)))
                    effects.emit(BackupEffect.VaultChanged)
                }
                is ImportResult.Failure -> fail(if (result.reason == dev.patronhubdevs.authenticator.core.vault.RestoreFailure.VAULT_LOCKED) TextKey.VAULT_LOCKED else TextKey.RESTORE_WRITE_FAILED, AegisStep.PREVIEW)
                null -> fail(TextKey.UNEXPECTED_ERROR, AegisStep.PREVIEW)
            }
        }
    }

    /** Abandon: wipes the password, the file bytes and every decrypted secret. */
    fun cancel() { wipeAll(); state.set(AegisImportState()) }

    fun dispose() = cancel()

    private fun wipeAll() { password.clear(); fileBytes?.fill(0); fileBytes = null; pending?.close(); pending = null }

    private fun fail(key: TextKey, step: AegisStep) = state.update { it.copy(step = step, message = UiText(key), isError = true) }

    companion object {
        fun messageFor(error: AegisFileError): TextKey = when (error) {
            AegisFileError.NOT_AEGIS -> TextKey.AEGIS_NOT_AEGIS
            AegisFileError.UNSUPPORTED_VAULT_VERSION, AegisFileError.UNSUPPORTED_CONTENT_VERSION -> TextKey.AEGIS_UNSUPPORTED_VERSION
            AegisFileError.MALFORMED -> TextKey.AEGIS_MALFORMED
            AegisFileError.NO_PASSWORD_SLOT -> TextKey.AEGIS_NO_PASSWORD_SLOT
            AegisFileError.UNSUPPORTED_PARAMETERS -> TextKey.AEGIS_UNSUPPORTED_PARAMETERS
            AegisFileError.LEGACY_UNREPAIRED_SLOT -> TextKey.AEGIS_LEGACY_SLOT
            AegisFileError.WRONG_PASSWORD_OR_TAMPERED -> TextKey.AEGIS_WRONG_PASSWORD
            AegisFileError.TOO_LARGE -> TextKey.AEGIS_TOO_LARGE
        }
    }
}
