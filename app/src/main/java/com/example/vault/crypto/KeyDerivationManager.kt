package com.example.vault.crypto

import android.app.ActivityManager
import android.content.Context
import android.os.Looper
import android.util.Base64
import com.example.vault.model.Argon2Params
import org.bouncycastle.crypto.generators.Argon2BytesGenerator
import org.bouncycastle.crypto.params.Argon2Parameters
import java.nio.ByteBuffer
import java.nio.CharBuffer
import java.nio.charset.StandardCharsets
import java.security.SecureRandom
import java.util.concurrent.Semaphore

data class Argon2DerivationMetrics(
    val memoryKiB: Int,
    val iterations: Int,
    val parallelism: Int,
    val version: Int,
    val elapsedMs: Long,
    val ranOffMainThread: Boolean
)

/**
 * Memory-hard password key derivation using RFC 9106 Argon2id from the audited
 * BouncyCastle library (never hand-rolled).
 *
 * Safeguards:
 * - Serializes concurrent derivations via Semaphore(1) to prevent memory spikes / OOM.
 * - Dynamically checks device free RAM to pick safe production parameters on low-end phones.
 * - Measures derivation duration and memory budget.
 * - Never executes silently on Android's UI thread (protects against ANRs).
 * - Zeroizes intermediate character/byte arrays before returning.
 */
object KeyDerivationManager {

    const val KEY_LENGTH_BYTES = 32
    const val SALT_LENGTH_BYTES = 32

    // Production parameters tuned for strong memory-hardness without OOM on mid-range Android devices.
    const val DEFAULT_MEMORY_KIB = 32768 // 32 MiB
    const val LOW_RAM_MEMORY_KIB = 16384 // 16 MiB safe floor for low-RAM devices
    const val DEFAULT_ITERATIONS = 3
    const val LOW_RAM_ITERATIONS = 4
    const val DEFAULT_PARALLELISM = 1

    // Lightweight profile ONLY for explicit unit tests verifying cryptographic plumbing rapidly.
    const val TEST_MEMORY_KIB = 4096 // 4 MiB
    const val TEST_ITERATIONS = 1
    const val TEST_PARALLELISM = 1

    private val secureRandom = SecureRandom()
    // Prevent simultaneous Argon2id allocations from exhausting heap on low-RAM hardware.
    private val derivationSemaphore = Semaphore(1, true)

    @Volatile
    var defaultMemoryKiB: Int = DEFAULT_MEMORY_KIB

    @Volatile
    var defaultIterations: Int = DEFAULT_ITERATIONS

    @Volatile
    var defaultParallelism: Int = DEFAULT_PARALLELISM

    @Volatile
    var enforceOffMainThread: Boolean = true

    @Volatile
    var lastMetrics: Argon2DerivationMetrics? = null
        private set

    /**
     * Adjusts default derivation parameters based on available device RAM without compromising
     * the security floor (16 MiB / 4 iterations on low-memory devices; 32 MiB / 3 on standard).
     */
    fun calibrateForDevice(context: Context): Pair<Int, Int> {
        val am = context.getSystemService(Context.ACTIVITY_SERVICE) as? ActivityManager
        val isLowRam = am?.isLowRamDevice == true
        val availMiB = if (am != null) {
            val info = ActivityManager.MemoryInfo()
            am.getMemoryInfo(info)
            info.availMem / (1024L * 1024L)
        } else 1024L

        if (isLowRam || availMiB < 256L) {
            defaultMemoryKiB = LOW_RAM_MEMORY_KIB
            defaultIterations = LOW_RAM_ITERATIONS
        } else {
            defaultMemoryKiB = DEFAULT_MEMORY_KIB
            defaultIterations = DEFAULT_ITERATIONS
        }
        return defaultMemoryKiB to defaultIterations
    }

    fun generateSalt(length: Int = SALT_LENGTH_BYTES): ByteArray {
        val salt = ByteArray(length)
        secureRandom.nextBytes(salt)
        return salt
    }

    fun newParams(
        memoryKiB: Int = defaultMemoryKiB,
        iterations: Int = defaultIterations,
        parallelism: Int = defaultParallelism
    ): Argon2Params {
        val salt = generateSalt()
        return Argon2Params(
            memoryKiB = memoryKiB,
            iterations = iterations,
            parallelism = parallelism,
            saltBase64 = encodeBase64(salt)
        )
    }

    fun deriveKey(password: CharArray, params: Argon2Params): ByteArray {
        require(params.memoryKiB in 1024..262144) { "Parámetro de memoria Argon2id fuera de rango seguro: ${params.memoryKiB} KiB" }
        require(params.iterations in 1..20) { "Iteraciones Argon2id inválidas: ${params.iterations}" }
        require(params.parallelism in 1..8) { "Paralelismo Argon2id inválido: ${params.parallelism}" }

        val onMainThread = runCatching { Looper.getMainLooper() == Looper.myLooper() }.getOrDefault(false)
        if (enforceOffMainThread && onMainThread) {
            throw IllegalStateException("Argon2id debe ejecutarse fuera del hilo principal para evitar bloqueos de interfaz (ANR).")
        }

        val salt = decodeBase64(params.saltBase64)
        require(salt.size >= 16) { "Salt Argon2id demasiado corto (${salt.size} bytes)." }
        val passwordBytes = charsToUtf8Bytes(password)
        val derived = ByteArray(KEY_LENGTH_BYTES)
        val startNs = System.nanoTime()

        derivationSemaphore.acquire()
        try {
            val argonParams = Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
                .withSalt(salt)
                .withMemoryAsKB(params.memoryKiB)
                .withIterations(params.iterations)
                .withParallelism(params.parallelism)
                .withVersion(Argon2Parameters.ARGON2_VERSION_13)
                .build()
            val generator = Argon2BytesGenerator()
            generator.init(argonParams)
            generator.generateBytes(passwordBytes, derived, 0, derived.size)
            val elapsedMs = (System.nanoTime() - startNs) / 1_000_000L
            lastMetrics = Argon2DerivationMetrics(
                memoryKiB = params.memoryKiB,
                iterations = params.iterations,
                parallelism = params.parallelism,
                version = Argon2Parameters.ARGON2_VERSION_13,
                elapsedMs = elapsedMs,
                ranOffMainThread = !onMainThread
            )
            return derived
        } finally {
            derivationSemaphore.release()
            zeroize(passwordBytes)
            zeroize(salt)
        }
    }

    fun charsToUtf8Bytes(chars: CharArray): ByteArray {
        val charBuffer = CharBuffer.wrap(chars)
        val byteBuffer: ByteBuffer = StandardCharsets.UTF_8.encode(charBuffer)
        val bytes = ByteArray(byteBuffer.remaining())
        byteBuffer.get(bytes)
        if (byteBuffer.hasArray()) {
            zeroize(byteBuffer.array())
        }
        return bytes
    }

    fun zeroize(bytes: ByteArray?) {
        bytes?.fill(0)
    }

    fun zeroize(chars: CharArray?) {
        chars?.fill('\u0000')
    }

    fun encodeBase64(bytes: ByteArray): String =
        Base64.encodeToString(bytes, Base64.NO_WRAP)

    fun decodeBase64(encoded: String): ByteArray =
        Base64.decode(encoded, Base64.NO_WRAP)
}
