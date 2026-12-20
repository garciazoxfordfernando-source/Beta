package com.example.vault.storage

import android.os.CancellationSignal
import com.example.vault.crypto.KeyDerivationManager
import com.example.vault.model.LockMode
import com.example.vault.model.VaultId
import com.example.vault.model.VaultLockedException
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.io.Closeable
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArraySet
import java.util.concurrent.atomic.AtomicLong

data class VaultSession(
    val vaultId: VaultId,
    val sessionId: String,
    val generation: Long,
    val authorizedAtMs: Long
)

/**
 * Centralized session and volatile key manager per independent vault.
 *
 * Locking a vault immediately:
 * 1. Invalidates its session token and increments session generation.
 * 2. Cancels pending coroutine jobs and controlled Android CancellationSignals.
 * 3. Closes app-controlled streams/resources.
 * 4. Zeroizes the volatile VMK in memory.
 *
 * Important Android Platform Limitation:
 * Android does NOT guarantee instant revocation or closing of every ParcelFileDescriptor
 * already handed across binder boundaries to external apps. This manager minimizes exposure
 * by rejecting all new operations, cancelling controlled CancellationSignals, and wiping keys
 * immediately on lock.
 */
class VaultLockManager(
    private val onStateChanged: (VaultId, Boolean) -> Unit = { _, _ -> }
) {
    private val activeVmks = ConcurrentHashMap<VaultId, ByteArray>()
    private val activeSessions = ConcurrentHashMap<VaultId, VaultSession>()
    private val sessionGenerations = ConcurrentHashMap<VaultId, AtomicLong>().apply {
        VaultId.entries.forEach { put(it, AtomicLong(0L)) }
    }
    private val lastActivityMs = ConcurrentHashMap<VaultId, Long>()
    private val activeCloseables = ConcurrentHashMap<VaultId, CopyOnWriteArraySet<Closeable>>().apply {
        VaultId.entries.forEach { put(it, CopyOnWriteArraySet()) }
    }
    private val activeJobs = ConcurrentHashMap<VaultId, CopyOnWriteArraySet<Job>>().apply {
        VaultId.entries.forEach { put(it, CopyOnWriteArraySet()) }
    }
    private val activeSignals = ConcurrentHashMap<VaultId, CopyOnWriteArraySet<CancellationSignal>>().apply {
        VaultId.entries.forEach { put(it, CopyOnWriteArraySet()) }
    }

    // Track newly created documents in SECONDARY vault that have not yet received their initial write.
    private val pendingInitialImports = ConcurrentHashMap<VaultId, CopyOnWriteArraySet<String>>().apply {
        VaultId.entries.forEach { put(it, CopyOnWriteArraySet()) }
    }

    private val _unlockedVaults = MutableStateFlow<Set<VaultId>>(emptySet())
    val unlockedVaults: StateFlow<Set<VaultId>> = _unlockedVaults.asStateFlow()

    fun isUnlocked(vaultId: VaultId): Boolean =
        activeVmks.containsKey(vaultId) && activeSessions.containsKey(vaultId)

    fun sessionGeneration(vaultId: VaultId): Long = sessionGenerations[vaultId]?.get() ?: 0L

    fun currentSession(vaultId: VaultId): VaultSession? = activeSessions[vaultId]

    fun isSessionValid(session: VaultSession): Boolean {
        val active = activeSessions[session.vaultId] ?: return false
        return active.sessionId == session.sessionId &&
            active.generation == session.generation &&
            activeVmks.containsKey(session.vaultId)
    }

    fun requireValidSession(session: VaultSession) {
        if (!isSessionValid(session)) {
            throw VaultLockedException(session.vaultId)
        }
    }

    fun unlock(vaultId: VaultId, vmk: ByteArray): VaultSession {
        activeVmks[vaultId]?.let { KeyDerivationManager.zeroize(it) }
        val gen = sessionGenerations[vaultId]?.incrementAndGet() ?: 1L
        val session = VaultSession(
            vaultId = vaultId,
            sessionId = UUID.randomUUID().toString(),
            generation = gen,
            authorizedAtMs = System.currentTimeMillis()
        )
        activeVmks[vaultId] = vmk.copyOf()
        activeSessions[vaultId] = session
        lastActivityMs[vaultId] = session.authorizedAtMs
        updateStateFlow()
        onStateChanged(vaultId, true)
        return session
    }

    fun getActiveVmkCopy(vaultId: VaultId): ByteArray {
        val vmk = activeVmks[vaultId] ?: throw VaultLockedException(vaultId)
        if (!activeSessions.containsKey(vaultId)) throw VaultLockedException(vaultId)
        touch(vaultId)
        return vmk.copyOf()
    }

    fun touch(vaultId: VaultId) {
        if (activeVmks.containsKey(vaultId)) {
            lastActivityMs[vaultId] = System.currentTimeMillis()
        }
    }

    fun lastActivity(vaultId: VaultId): Long = lastActivityMs[vaultId] ?: 0L

    fun registerCloseable(vaultId: VaultId, closeable: Closeable) {
        activeCloseables[vaultId]?.add(closeable)
    }

    fun unregisterCloseable(vaultId: VaultId, closeable: Closeable) {
        activeCloseables[vaultId]?.remove(closeable)
    }

    fun registerCancellationSignal(vaultId: VaultId, signal: CancellationSignal?) {
        if (signal != null) activeSignals[vaultId]?.add(signal)
    }

    fun unregisterCancellationSignal(vaultId: VaultId, signal: CancellationSignal?) {
        if (signal != null) activeSignals[vaultId]?.remove(signal)
    }

    fun registerJob(vaultId: VaultId, job: Job) {
        activeJobs[vaultId]?.add(job)
        job.invokeOnCompletion { activeJobs[vaultId]?.remove(job) }
    }

    fun markPendingInitialImport(vaultId: VaultId, fileId: String) {
        pendingInitialImports[vaultId]?.add(fileId)
    }

    fun consumePendingInitialImport(vaultId: VaultId, fileId: String): Boolean =
        pendingInitialImports[vaultId]?.remove(fileId) ?: false

    fun hasPendingInitialImport(vaultId: VaultId, fileId: String): Boolean =
        pendingInitialImports[vaultId]?.contains(fileId) ?: false

    fun lock(vaultId: VaultId) {
        // 1. Invalidate active session & bump generation immediately.
        activeSessions.remove(vaultId)
        sessionGenerations[vaultId]?.incrementAndGet()

        // 2. Cancel controlled Android CancellationSignals.
        activeSignals[vaultId]?.forEach { signal ->
            runCatching { if (!signal.isCanceled) signal.cancel() }
        }
        activeSignals[vaultId]?.clear()

        // 3. Cancel pending asynchronous coroutine jobs.
        activeJobs[vaultId]?.forEach { job ->
            runCatching { job.cancel() }
        }
        activeJobs[vaultId]?.clear()

        // 4. Close app-controlled streams / pipes.
        activeCloseables[vaultId]?.forEach { closeable ->
            runCatching { closeable.close() }
        }
        activeCloseables[vaultId]?.clear()

        pendingInitialImports[vaultId]?.clear()

        // 5. Zeroize volatile VMK in memory.
        activeVmks.remove(vaultId)?.let { KeyDerivationManager.zeroize(it) }
        lastActivityMs.remove(vaultId)

        updateStateFlow()
        onStateChanged(vaultId, false)
    }

    fun lockAll() {
        VaultId.entries.forEach { lock(it) }
    }

    fun handleAppBackgrounded(policyProvider: (VaultId) -> LockMode) {
        VaultId.entries.forEach { vaultId ->
            if (isUnlocked(vaultId) && policyProvider(vaultId) == LockMode.LOCK_ON_EXIT) {
                lock(vaultId)
            }
        }
    }

    fun checkAutoLockTimeouts(
        policyProvider: (VaultId) -> Pair<LockMode, Int>,
        nowMs: Long = System.currentTimeMillis()
    ): List<VaultId> {
        val lockedNow = mutableListOf<VaultId>()
        VaultId.entries.forEach { vaultId ->
            if (!isUnlocked(vaultId)) return@forEach
            val (mode, timeoutMinutes) = policyProvider(vaultId)
            if (mode == LockMode.AUTO_TIMEOUT) {
                val elapsed = nowMs - lastActivity(vaultId)
                if (elapsed >= timeoutMinutes * 60_000L) {
                    lock(vaultId)
                    lockedNow.add(vaultId)
                }
            }
        }
        return lockedNow
    }

    private fun updateStateFlow() {
        _unlockedVaults.value = activeVmks.keys.toSet()
    }
}
