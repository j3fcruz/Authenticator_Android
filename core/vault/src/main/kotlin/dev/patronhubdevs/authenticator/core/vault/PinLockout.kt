package dev.patronhubdevs.authenticator.core.vault

/** Time source. Epoch seconds persist across restarts (lockouts); monotonic seconds drive in-memory auto-lock. */
interface VaultClock {
    val epochSeconds: Long
    val monotonicSeconds: Long
}

object SystemVaultClock : VaultClock {
    override val epochSeconds: Long get() = System.currentTimeMillis() / 1000
    override val monotonicSeconds: Long get() = System.nanoTime() / 1_000_000_000
}

data class LockoutPolicy(val freeAttempts: Int = 5, val baseDelaySeconds: Long = 30, val maxDelaySeconds: Long = 3600) {
    init { require(freeAttempts >= 1 && baseDelaySeconds >= 1 && maxDelaySeconds >= baseDelaySeconds) }

    /** Delay after the [failures]-th consecutive failure: none below [freeAttempts], then base, 2x base, 4x ... capped. */
    fun delayAfter(failures: Int): Long {
        if (failures < freeAttempts) return 0
        val exponent = minOf(failures - freeAttempts, 30)
        return minOf(baseDelaySeconds * (1L shl exponent), maxDelaySeconds)
    }
}

/** Persistable PIN-attempt state. The store must live somewhere an attacker with the vault file cannot reset (Phase 3: Keystore-backed). */
data class LockoutState(val failedAttempts: Int, val lockedUntilEpochSeconds: Long) {
    fun encode(): ByteArray = BinWriter().also { it.u32(failedAttempts.toLong()); it.i64(lockedUntilEpochSeconds) }.toByteArray()

    companion object {
        val CLEAR = LockoutState(0, 0)
        fun decode(bytes: ByteArray): LockoutState {
            val r = BinReader(bytes)
            val failed = r.u32(); val until = r.i64(); r.requireEnd()
            if (failed > Int.MAX_VALUE || until < 0) throw VaultFormatException()
            return LockoutState(failed.toInt(), until)
        }
    }
}

interface LockoutStore {
    fun load(): LockoutState
    fun save(state: LockoutState)
}

class InMemoryLockoutStore(private var state: LockoutState = LockoutState.CLEAR) : LockoutStore {
    override fun load(): LockoutState = state
    override fun save(state: LockoutState) { this.state = state }
}

class PinLockout(private val store: LockoutStore, private val policy: LockoutPolicy, private val clock: VaultClock) {
    fun remainingSeconds(): Long = maxOf(0, store.load().lockedUntilEpochSeconds - clock.epochSeconds)

    fun recordFailure() {
        val failures = store.load().failedAttempts.let { if (it == Int.MAX_VALUE) it else it + 1 }
        val delay = policy.delayAfter(failures)
        store.save(LockoutState(failures, if (delay == 0L) 0 else clock.epochSeconds + delay))
    }

    fun recordSuccess() = store.save(LockoutState.CLEAR)
}
