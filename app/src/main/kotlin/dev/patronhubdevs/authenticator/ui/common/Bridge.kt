package dev.patronhubdevs.authenticator.ui.common

import android.os.Handler
import android.os.Looper
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.rememberUpdatedState
import androidx.lifecycle.ViewModel
import dev.patronhubdevs.authenticator.feature.common.AsyncRunner
import dev.patronhubdevs.authenticator.feature.common.Effects
import dev.patronhubdevs.authenticator.feature.common.StateHolder
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors

/**
 * Runs key derivation and database work on ONE background thread (serialising vault writes) and delivers results on the main thread,
 * so the UI never blocks during encryption or I/O.
 */
class AndroidAsyncRunner(private val executor: ExecutorService = Executors.newSingleThreadExecutor { r -> Thread(r, "phd-vault-io").apply { isDaemon = true } }) : AsyncRunner {
    private val main = Handler(Looper.getMainLooper())
    override fun <T> run(work: () -> T, onDone: (Result<T>) -> Unit) {
        executor.execute {
            val result = try { Result.success(work()) } catch (e: Exception) { Result.failure(e) }
            main.post { onDone(result) }
        }
    }
}

/**
 * ViewModel around a plain-Kotlin presenter: survives configuration changes, exposes the presenter state as a [StateFlow] (collected with
 * `collectAsStateWithLifecycle`), and calls [onCleared] hooks that wipe typed secrets. Nothing here is written to SavedStateHandle.
 */
class PresenterViewModel<P : Any, S>(val presenter: P, holder: StateHolder<S>, private val cleanup: (P) -> Unit = {}) : ViewModel() {
    private val _state = MutableStateFlow(holder.value)
    val state: StateFlow<S> = _state.asStateFlow()
    private val unsubscribe = holder.subscribe { _state.value = it }

    override fun onCleared() { unsubscribe(); cleanup(presenter) }
}

/** Delivers one-shot effects while the composable is in composition. */
@Composable
fun <E> CollectEffects(effects: Effects<E>, handler: (E) -> Unit) {
    val latest by rememberUpdatedState(handler)
    DisposableEffect(effects) {
        effects.collect { latest(it) }
        onDispose { effects.collect(null) }
    }
}

/** Observe a container-level [StateHolder] (settings) from composition. */
@Composable
fun <T> StateHolder<T>.observeAsState(): androidx.compose.runtime.State<T> {
    val state = androidx.compose.runtime.remember(this) { androidx.compose.runtime.mutableStateOf(value) }
    DisposableEffect(this) { val unsubscribe = subscribe { state.value = it }; onDispose { unsubscribe() } }
    return state
}

/** The hosting FragmentActivity (needed by BiometricPrompt). MainActivity is always one. */
@Composable
fun hostActivity(): androidx.fragment.app.FragmentActivity =
    androidx.activity.compose.LocalActivity.current as? androidx.fragment.app.FragmentActivity   // LocalActivity unwraps ContextWrappers (lint ContextCastToActivity)
        ?: error("The Compose UI must be hosted by a FragmentActivity (BiometricPrompt requirement); MainActivity is one")
