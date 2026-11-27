package dev.patronhubdevs.authenticator.feature.common

import java.util.concurrent.CopyOnWriteArrayList

/**
 * Minimal observable state (no Android, no coroutines): presenters are plain Kotlin so every screen's logic is unit-testable on the JVM.
 * The Android layer wraps a [StateHolder] in a ViewModel/StateFlow. State objects must never contain PINs, passwords, OTP secrets or backup bytes.
 */
class StateHolder<T>(initial: T) {
    @Volatile var value: T = initial
        private set
    private val listeners = CopyOnWriteArrayList<(T) -> Unit>()

    fun update(transform: (T) -> T) {
        val next = synchronized(this) { transform(value).also { value = it } }
        listeners.forEach { it(next) }
    }

    fun set(next: T) = update { next }

    /** Emits the current value immediately, then every change. Returns an unsubscribe function. */
    fun subscribe(listener: (T) -> Unit): () -> Unit {
        listeners += listener
        listener(value)
        return { listeners -= listener }
    }
}

/** One-shot events (navigate, show prompt, copy, save file). Buffered until a collector attaches, then delivered exactly once. */
class Effects<E> {
    private val buffer = ArrayDeque<E>()
    private var listener: ((E) -> Unit)? = null

    @Synchronized fun emit(effect: E) { val l = listener; if (l == null) buffer.addLast(effect) else l(effect) }

    @Synchronized fun collect(l: ((E) -> Unit)?) {
        listener = l
        if (l != null) while (buffer.isNotEmpty()) l(buffer.removeFirst())
    }

    @Synchronized fun clear() = buffer.clear()
}

/** Runs slow work (key derivation, database I/O) off the UI thread and delivers the result on the UI thread. Tests use [ImmediateRunner]. */
interface AsyncRunner {
    fun <T> run(work: () -> T, onDone: (Result<T>) -> Unit)
}

object ImmediateRunner : AsyncRunner {
    override fun <T> run(work: () -> T, onDone: (Result<T>) -> Unit) {
        onDone(try { Result.success(work()) } catch (e: Exception) { Result.failure(e) })
    }
}

/** A user-facing message as a key plus arguments; the Android layer maps keys to localisable strings. Arguments never contain secrets. */
data class UiText(val key: TextKey, val args: List<String> = emptyList())

enum class TextKey {
    // generic
    SAVE_FAILED, UNEXPECTED_ERROR, VAULT_LOCKED, NOT_FOUND,
    // credentials
    CREDENTIAL_TOO_SHORT, CREDENTIAL_TOO_LONG, CREDENTIAL_NOT_DIGITS, CREDENTIAL_ALL_SAME, CREDENTIAL_SEQUENTIAL, CREDENTIAL_COMMON, CREDENTIAL_PATTERN,
    CREDENTIAL_MISMATCH, VAULT_ALREADY_EXISTS, SETUP_FAILED,
    // lock
    WRONG_PIN, LOCKED_OUT, VAULT_DAMAGED, NO_VAULT, BIOMETRIC_REJECTED, BIOMETRIC_TEMP_LOCKED, BIOMETRIC_PERMANENT_LOCKED, BIOMETRIC_TOO_MANY_FAILURES,
    BIOMETRIC_KEY_INVALIDATED, BIOMETRIC_PIN_REQUIRED, BIOMETRIC_UNAVAILABLE, BIOMETRIC_ENABLED, BIOMETRIC_DISABLED, BIOMETRIC_ENROLL_FAILED, BIOMETRIC_REENROLL_HINT,
    PIN_CHANGED, PIN_CHANGED_BIOMETRIC_DROPPED,
    // accounts
    FIELD_REQUIRED, FIELD_TOO_LONG, SECRET_INVALID, SECRET_WEAK, OUT_OF_RANGE, DUPLICATE_ACCOUNT, ACCOUNT_ADDED, ACCOUNT_SAVED, ACCOUNT_DELETED,
    // scanner
    QR_NOT_OTP, QR_GOOGLE_MIGRATION, QR_NO_CODE_IN_IMAGE, QR_INVALID_SCHEME, QR_UNSUPPORTED_TYPE, QR_INVALID_LABEL, QR_INVALID_SECRET, QR_UNSUPPORTED_ALGORITHM, QR_INVALID_PARAMETERS,
    QR_TOO_LONG,
    // backup
    BACKUP_PASSWORD_SHORT, BACKUP_PASSWORD_MISMATCH, BACKUP_CREATED_VERIFIED, BACKUP_WRITE_VERIFY_FAILED, BACKUP_CREATE_FAILED, BACKUP_NOT_A_BACKUP,
    BACKUP_UNSUPPORTED_VERSION, BACKUP_DAMAGED, BACKUP_UNSUPPORTED_PARAMETERS, BACKUP_WRONG_PASSWORD, BACKUP_PAYLOAD_INVALID, BACKUP_TOO_LARGE, RESTORE_DONE,
    RESTORE_WRITE_FAILED, RESTORE_CONFIRMATION_REQUIRED, TYPED_CONFIRMATION_MISMATCH,
    // Aegis import
    AEGIS_NOT_AEGIS, AEGIS_UNSUPPORTED_VERSION, AEGIS_MALFORMED, AEGIS_NO_PASSWORD_SLOT, AEGIS_UNSUPPORTED_PARAMETERS, AEGIS_LEGACY_SLOT,
    AEGIS_WRONG_PASSWORD, AEGIS_TOO_LARGE, AEGIS_IMPORT_DONE, AEGIS_NOTHING_TO_IMPORT, BACKUP_IS_AEGIS_FILE, BACKUP_INTERRUPTED,
    // transfer to another app
    TRANSFER_ENTRY_GONE, TRANSFER_TOO_LONG, TRANSFER_NOTE_ALGORITHM, TRANSFER_NOTE_DIGITS, TRANSFER_NOTE_PERIOD, TRANSFER_NOTE_HOTP,
    // recovery
    VAULT_WIPED, RECOVERY_CODE_WRONG, RECOVERY_NOT_AVAILABLE, RECOVERY_CODES_CREATE_FAILED, RECOVERY_DONE, RECOVERY_CODES_REGENERATED,
    // clipboard
    CODE_COPIED,
}

/** In-memory secret entry (PIN pad / passphrase). Never part of observable state: UIs only see [length]. [clear] overwrites the buffer. */
class SecretInput(private val capacity: Int = 128) {
    private val buffer = CharArray(capacity)
    var length: Int = 0
        private set

    fun append(c: Char): Boolean {
        if (length >= capacity) return false
        buffer[length++] = c
        return true
    }

    fun backspace() { if (length > 0) buffer[--length] = '\u0000' }

    fun clear() { buffer.fill('\u0000'); length = 0 }

    /** A copy the caller must wipe. */
    fun copyChars(): CharArray = buffer.copyOf(length)

    fun isEmpty() = length == 0
}

internal fun CharArray.wipe() = fill('\u0000')

/** Constant-time comparison of two secrets. */
internal fun secretsEqual(a: CharArray, b: CharArray): Boolean {
    var diff = a.size xor b.size
    val n = minOf(a.size, b.size)
    for (i in 0 until n) diff = diff or (a[i].code xor b[i].code)
    return diff == 0
}
