package com.example.vault.security

import com.example.vault.crypto.CryptoConstants
import com.example.vault.crypto.DecryptionEngine
import java.io.File
import java.io.FileInputStream
import java.util.Locale
import kotlin.math.ln

data class BlobDiskInspection(
    val existsOnDisk: Boolean,
    val storageName: String,
    val diskSizeBytes: Long,
    val hasEncryptedHeader: Boolean,
    val containerVersion: Int?,
    val firstBytesHex: String,
    val headerLabel: String,
    val shannonEntropyBitsPerByte: Double,
    val sampledBytes: Int
) {
    val formattedEntropy: String
        get() = String.format(Locale.US, "%.2f / 8.00", shannonEntropyBitsPerByte)
}

/**
 * Inspects the actual bytes stored on disk inside blobsDir without decrypting or modifying them.
 * Used to give honest, verifiable proof of whether a stored blob is encrypted (BVD2/BVD1) or plaintext.
 */
object BlobCryptoInspector {

    private const val SAMPLE_LIMIT_BYTES = 64 * 1024
    private const val PREVIEW_HEX_BYTES = 16

    fun inspect(file: File): BlobDiskInspection {
        if (!file.exists() || !file.isFile) {
            return BlobDiskInspection(
                existsOnDisk = false,
                storageName = file.name,
                diskSizeBytes = 0L,
                hasEncryptedHeader = false,
                containerVersion = null,
                firstBytesHex = "—",
                headerLabel = "No encontrado en disco",
                shannonEntropyBitsPerByte = 0.0,
                sampledBytes = 0
            )
        }

        val version = DecryptionEngine.detectContainerFormatVersion(file)
        val hasHeader = version != null
        val sample = ByteArray(minOf(file.length(), SAMPLE_LIMIT_BYTES.toLong()).toInt())
        var readTotal = 0
        FileInputStream(file).use { fis ->
            while (readTotal < sample.size) {
                val n = fis.read(sample, readTotal, sample.size - readTotal)
                if (n <= 0) break
                readTotal += n
            }
        }

        val effectiveBytes = if (readTotal == sample.size) sample else sample.copyOf(readTotal)
        val previewLen = minOf(effectiveBytes.size, PREVIEW_HEX_BYTES)
        val firstHex = if (previewLen == 0) {
            "(vacío)"
        } else {
            effectiveBytes.copyOf(previewLen).joinToString(" ") { b ->
                String.format(Locale.US, "%02X", b.toInt() and 0xFF)
            }
        }

        val entropy = computeShannonEntropy(effectiveBytes)
        val headerLabel = when {
            version == 2 -> "BVD2 (AES-256-GCM por bloques)"
            version == 1 -> "BVD1 (AES-256-GCM heredado)"
            effectiveBytes.size >= 3 &&
                effectiveBytes[0] == 0xFF.toByte() &&
                effectiveBytes[1] == 0xD8.toByte() &&
                effectiveBytes[2] == 0xFF.toByte() -> "SIN CIFRAR (firma JPEG detectada)"
            effectiveBytes.size >= 4 &&
                effectiveBytes[0] == 0x89.toByte() &&
                effectiveBytes[1] == 0x50.toByte() &&
                effectiveBytes[2] == 0x4E.toByte() &&
                effectiveBytes[3] == 0x47.toByte() -> "SIN CIFRAR (firma PNG detectada)"
            effectiveBytes.size >= 4 &&
                effectiveBytes[0] == 0x25.toByte() &&
                effectiveBytes[1] == 0x50.toByte() &&
                effectiveBytes[2] == 0x44.toByte() &&
                effectiveBytes[3] == 0x46.toByte() -> "SIN CIFRAR (firma PDF detectada)"
            effectiveBytes.size >= 2 &&
                effectiveBytes[0] == 0x50.toByte() &&
                effectiveBytes[1] == 0x4B.toByte() -> "SIN CIFRAR (firma ZIP/Office detectada)"
            else -> "SIN CIFRAR (sin cabecera BVD2/BVD1)"
        }

        return BlobDiskInspection(
            existsOnDisk = true,
            storageName = file.name,
            diskSizeBytes = file.length(),
            hasEncryptedHeader = hasHeader,
            containerVersion = version,
            firstBytesHex = firstHex,
            headerLabel = headerLabel,
            shannonEntropyBitsPerByte = entropy,
            sampledBytes = effectiveBytes.size
        )
    }

    fun computeShannonEntropy(bytes: ByteArray): Double {
        if (bytes.isEmpty()) return 0.0
        val counts = IntArray(256)
        for (b in bytes) {
            counts[b.toInt() and 0xFF]++
        }
        val total = bytes.size.toDouble()
        var entropy = 0.0
        val ln2 = ln(2.0)
        for (c in counts) {
            if (c > 0) {
                val p = c / total
                entropy -= p * (ln(p) / ln2)
            }
        }
        return entropy
    }
}
