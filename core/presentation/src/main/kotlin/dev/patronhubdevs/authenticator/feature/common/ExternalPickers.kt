package dev.patronhubdevs.authenticator.feature.common

/** System pickers that leave the app (Storage Access Framework). */
enum class PickerKind {
    /** Creates a document — the only kind that can leave an (empty) file behind if its result is not handled. */
    CREATE_BACKUP,
    OPEN_BACKUP,
    OPEN_AEGIS,
    OPEN_IMAGE;

    val createsDocument: Boolean get() = this == CREATE_BACKUP
}

/** A picker result nobody claimed (its screen is gone: vault locked meanwhile, or the process was recreated). */
data class OrphanedResult(val kind: PickerKind, val uri: String)

/**
 * F-01: owns system-picker results independently of the screen that asked for them.
 *
 * * [beforeLaunch] arms the lock tracker's external-activity grace, so opening the picker is not treated as leaving the app.
 * * Results are delivered to the handler registered for their kind. A result that arrives before its screen has (re)registered — e.g. after
 *   activity or process recreation — is buffered and delivered on [register].
 * * [takeOrphans] returns results no screen claimed; the app deletes orphaned CREATE_BACKUP documents so no empty backup file is left behind.
 *
 * Main-thread confined (called from Activity Result callbacks and composition).
 */
class PickerCoordinator(
    private val armExternalActivity: () -> Unit,
    private val externalActivityFinished: () -> Unit,
) {
    private val handlers = HashMap<PickerKind, (String?) -> Unit>()
    private val buffered = LinkedHashMap<PickerKind, String?>()

    var inFlight: PickerKind? = null
        private set

    fun register(kind: PickerKind, handler: (String?) -> Unit) {
        handlers[kind] = handler
        if (buffered.containsKey(kind)) handler(buffered.remove(kind))
    }

    /** Removes [handler] only if it is still the registered one (a newer screen instance may have replaced it). */
    fun unregister(kind: PickerKind, handler: (String?) -> Unit) { if (handlers[kind] === handler) handlers.remove(kind) }

    fun beforeLaunch(kind: PickerKind) { inFlight = kind; armExternalActivity() }

    /** The launch itself failed (no picker app): nothing is in flight any more. */
    fun launchFailed(kind: PickerKind) { if (inFlight == kind) inFlight = null; externalActivityFinished() }

    /** @param uri the chosen document, or null when the user cancelled. */
    fun onResult(kind: PickerKind, uri: String?) {
        if (inFlight == kind) inFlight = null
        externalActivityFinished()
        val handler = handlers[kind]
        if (handler != null) handler(uri) else buffered[kind] = uri
    }

    /** Buffered results still unclaimed; clears them. Cancelled (null) results need no cleanup and are dropped. */
    fun takeOrphans(): List<OrphanedResult> {
        val out = buffered.mapNotNull { (k, u) -> u?.let { OrphanedResult(k, it) } }
        buffered.clear()
        return out
    }
}
