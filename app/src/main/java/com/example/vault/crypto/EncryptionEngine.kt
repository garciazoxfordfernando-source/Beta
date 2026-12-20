package com.example.vault.crypto

import com.example.vault.model.EncryptedEnvelope
import java.io.BufferedOutputStream
import java.io.ByteArrayOutputStream
import java.io.DataOutputStream
import java.io.File
import java.io.FileOutputStream
import java.io.InputStream
import java.io.OutputStream
import java.nio.ByteBuffer
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

object CryptoConstants {
    const val AES_ALGORITHM = "AES"
    const val AES_GCM_TRANSFORMATION = "AES/GCM/NoPadding"
    const val AES_KEY_BYTES = 32
    const val GCM_NONCE_BYTES = 12
    const val GCM_TAG_BITS = 128
    const val GCM_TAG_BYTES = 16
    const val DEFAULT_CHUNK_SIZE = 64 * 1024 // 64 KiB streaming chunks
    const val ENCRYPTED_CONTAINER_EXTENSION = ".vlt"
    const val LEGACY_CONTAINER_EXTENSION = ".bvd"

    private val opaqueRandom = SecureRandom()

    /**
     * Generates a cryptographically random, non-sequential, lowercase hex identifier
     * with zero relation to the original filename, extension, or timestamp.
     */
    fun generateOpaqueFileId(byteLength: Int = 16): String {
        val bytes = ByteArray(byteLength)
        opaqueRandom.nextBytes(bytes)
        return bytesToHex(bytes)
    }

    // Legacy v1 container header (read-only backward compatibility)
    val MAGIC_HEADER_V1 = byteArrayOf('B'.code.toByte(), 'V'.code.toByte(), 'D'.code.toByte(), '1'.code.toByte())
    const val STREAM_FORMAT_VERSION_V1: Byte = 1

    // Hardened v2 container format (authenticated header + explicit chunk index/nonce + chain-authenticated trailer)
    val MAGIC_HEADER_V2 = byteArrayOf('B'.code.toByte(), 'V'.code.toByte(), 'D'.code.toByte(), '2'.code.toByte())
    val TRAILER_MAGIC_V2 = byteArrayOf('B'.code.toByte(), 'V'.code.toByte(), 'D'.code.toByte(), 'F'.code.toByte())
    const val STREAM_FORMAT_VERSION_V2: Byte = 2

    /**
     * Derives a unique 96-bit chunk nonce from the file's random 96-bit base nonce
     * and the monotonic 64-bit chunk index. Guarantees zero nonce reuse within a file.
     * Index -1L (all 1s) is reserved exclusively for the authenticated structural trailer.
     */
    fun deriveChunkNonce(baseNonce: ByteArray, chunkIndex: Long): ByteArray {
        require(baseNonce.size == GCM_NONCE_BYTES) { "Invalid base nonce length" }
        val nonce = baseNonce.copyOf()
        for (i in 0 until 8) {
            val shift = (7 - i) * 8
            val indexByte = ((chunkIndex ushr shift) and 0xFFL).toByte()
            nonce[4 + i] = (nonce[4 + i].toInt() xor indexByte.toInt()).toByte()
        }
        return nonce
    }

    /**
     * Derives a dedicated nonce for the authenticated BVD2 header seal (domain-separated via index -2L).
     */
    fun deriveHeaderNonce(baseNonce: ByteArray): ByteArray = deriveChunkNonce(baseNonce, -2L)

    /**
     * Derives a dedicated nonce for the authenticated BVD2 structural trailer (domain-separated via index -1L).
     */
    fun deriveTrailerNonce(baseNonce: ByteArray): ByteArray = deriveChunkNonce(baseNonce, -1L)

    /**
     * Legacy V1 chunk AAD.
     */
    fun buildChunkAad(fileId: String, chunkIndex: Long, isFinal: Boolean): ByteArray {
        val idBytes = fileId.toByteArray(StandardCharsets.UTF_8)
        val buffer = ByteBuffer.allocate(4 + idBytes.size + 8 + 1)
        buffer.putInt(idBytes.size)
        buffer.put(idBytes)
        buffer.putLong(chunkIndex)
        buffer.put(if (isFinal) 1.toByte() else 0.toByte())
        return buffer.array()
    }

    /**
     * Hardened V2 chunk AAD binding: header digest, fileId, chunkIndex, explicit chunk nonce, and finality flag.
     */
    fun buildChunkAadV2(
        headerDigest: ByteArray,
        fileId: String,
        chunkIndex: Long,
        chunkNonce: ByteArray,
        isFinal: Boolean
    ): ByteArray {
        val idBytes = fileId.toByteArray(StandardCharsets.UTF_8)
        val buffer = ByteBuffer.allocate(headerDigest.size + 4 + idBytes.size + 8 + chunkNonce.size + 1)
        buffer.put(headerDigest)
        buffer.putInt(idBytes.size)
        buffer.put(idBytes)
        buffer.putLong(chunkIndex)
        buffer.put(chunkNonce)
        buffer.put(if (isFinal) 1.toByte() else 0.toByte())
        return buffer.array()
    }

    fun sha256Bytes(bytes: ByteArray): ByteArray =
        MessageDigest.getInstance("SHA-256").digest(bytes)

    fun sha256Hex(bytes: ByteArray): String = bytesToHex(sha256Bytes(bytes))

    fun bytesToHex(bytes: ByteArray): String {
        val hex = CharArray(bytes.size * 2)
        val chars = "0123456789abcdef"
        for (i in bytes.indices) {
            val v = bytes[i].toInt() and 0xFF
            hex[i * 2] = chars[v ushr 4]
            hex[i * 2 + 1] = chars[v and 0x0F]
        }
        return String(hex)
    }

    fun hexToBytes(hex: String): ByteArray {
        val len = hex.length
        require(len % 2 == 0) { "Hex inválido" }
        val data = ByteArray(len / 2)
        var i = 0
        while (i < len) {
            data[i / 2] = ((Character.digit(hex[i], 16) shl 4) + Character.digit(hex[i + 1], 16)).toByte()
            i += 2
        }
        return data
    }
}

data class StreamEncryptionResult(
    val plaintextSizeBytes: Long,
    val chunkCount: Int,
    val chunkSizeBytes: Int,
    val baseNonceBase64: String,
    val plaintextSha256Hex: String,
    val containerFormatVersion: Int = CryptoConstants.STREAM_FORMAT_VERSION_V2.toInt()
)

/**
 * Centralized AES-256-GCM encryption engine emitting the hardened BVD2 block container format:
 *
 *   [HEADER]
 *     magic "BVD2" (4B) | version=2 (1B) | headerPayloadLen (4B) | headerPayload | headerAuthTag (16B)
 *     headerPayload = fileIdLen(4B) | fileId | chunkSize(4B) | baseNonce(12B) | flags(4B)
 *
 *   [BLOCKS] (for chunkIndex = 0 .. N-1)
 *     chunkIndex (8B BE) | chunkNonce (12B) | isFinal (1B) | encLen (4B BE) | ciphertext+GCMTag
 *     (AAD binds SHA256(headerPayload) || fileId || chunkIndex || chunkNonce || isFinal)
 *
 *   [AUTHENTICATED STRUCTURAL TRAILER]
 *     magic "BVDF" (4B) | trailerEncLen (4B BE) |
 *     AES-256-GCM(fileKey, trailerNonce, AAD=headerDigest,
 *       plaintext = originalSizeBytes(8B) || totalChunkCount(8B) || plaintextSha256(32B) || chainDigest(32B))
 *
 * Detects modified, deleted, duplicated, reordered blocks, repeated nonces, header tampering,
 * truncation, and trailing unauthorized bytes.
 */
object EncryptionEngine {

    private val secureRandom = SecureRandom()

    fun generateRandomBytes(length: Int): ByteArray {
        val bytes = ByteArray(length)
        secureRandom.nextBytes(bytes)
        return bytes
    }

    fun encryptBytes(
        key: ByteArray,
        plaintext: ByteArray,
        aad: ByteArray? = null
    ): EncryptedEnvelope {
        require(key.size == CryptoConstants.AES_KEY_BYTES) { "La clave AES debe tener 256 bits." }
        val nonce = generateRandomBytes(CryptoConstants.GCM_NONCE_BYTES)
        val cipher = Cipher.getInstance(CryptoConstants.AES_GCM_TRANSFORMATION)
        val keySpec = SecretKeySpec(key, CryptoConstants.AES_ALGORITHM)
        val gcmSpec = GCMParameterSpec(CryptoConstants.GCM_TAG_BITS, nonce)
        cipher.init(Cipher.ENCRYPT_MODE, keySpec, gcmSpec)
        if (aad != null && aad.isNotEmpty()) {
            cipher.updateAAD(aad)
        }
        val ciphertext = cipher.doFinal(plaintext)
        return EncryptedEnvelope(
            nonceBase64 = KeyDerivationManager.encodeBase64(nonce),
            ciphertextWithTagBase64 = KeyDerivationManager.encodeBase64(ciphertext)
        )
    }

    /**
     * Encrypts an arbitrary InputStream directly to an atomic destination File using BVD2 blocks.
     * Writes to a temporary file inside [tempDir], fsyncs, and atomically renames on success.
     */
    fun encryptStreamAtomic(
        input: InputStream,
        destination: File,
        tempDir: File,
        fileKey: ByteArray,
        fileId: String,
        chunkSizeBytes: Int = CryptoConstants.DEFAULT_CHUNK_SIZE,
        isCancelled: () -> Boolean = { false },
        onProgress: ((Long) -> Unit)? = null
    ): StreamEncryptionResult {
        if (!tempDir.exists()) tempDir.mkdirs()
        destination.parentFile?.let { if (!it.exists()) it.mkdirs() }

        val tempFile = File(tempDir, "t_${CryptoConstants.generateOpaqueFileId(8)}.tmp")
        var copiedToDestination = false
        try {
            val result = FileOutputStream(tempFile).use { fos ->
                val bos = BufferedOutputStream(fos, chunkSizeBytes)
                val encResult = encryptStream(
                    input = input,
                    output = bos,
                    fileKey = fileKey,
                    fileId = fileId,
                    chunkSizeBytes = chunkSizeBytes,
                    isCancelled = isCancelled,
                    onProgress = onProgress
                )
                bos.flush()
                fos.fd.sync()
                encResult
            }
            if (isCancelled()) {
                throw InterruptedException("Operación de cifrado cancelada.")
            }
            if (destination.exists() && !destination.delete()) {
                throw IllegalStateException("No se pudo reemplazar el archivo temporal de destino.")
            }
            if (!tempFile.renameTo(destination)) {
                copiedToDestination = true
                tempFile.copyTo(destination, overwrite = true)
                tempFile.delete()
            }
            return result
        } catch (t: Throwable) {
            tempFile.delete()
            if (copiedToDestination) {
                destination.delete()
            }
            throw t
        }
    }

    fun encryptStream(
        input: InputStream,
        output: OutputStream,
        fileKey: ByteArray,
        fileId: String,
        chunkSizeBytes: Int = CryptoConstants.DEFAULT_CHUNK_SIZE,
        isCancelled: () -> Boolean = { false },
        onProgress: ((Long) -> Unit)? = null
    ): StreamEncryptionResult {
        require(fileKey.size == CryptoConstants.AES_KEY_BYTES) { "La clave de archivo debe ser de 256 bits." }
        require(chunkSizeBytes >= 1024) { "Tamaño de bloque inválido." }
        require(fileId.isNotBlank()) { "El identificador de archivo no puede estar vacío." }

        val baseNonce = generateRandomBytes(CryptoConstants.GCM_NONCE_BYTES)
        val keySpec = SecretKeySpec(fileKey, CryptoConstants.AES_ALGORITHM)

        // Build structural header payload
        val headerBuf = ByteArrayOutputStream()
        DataOutputStream(headerBuf).use { h ->
            val idBytes = fileId.toByteArray(StandardCharsets.UTF_8)
            h.writeInt(idBytes.size)
            h.write(idBytes)
            h.writeInt(chunkSizeBytes)
            h.write(baseNonce)
            h.writeInt(0) // reserved flags
        }
        val headerPayload = headerBuf.toByteArray()
        val headerDigest = CryptoConstants.sha256Bytes(headerPayload)

        // Authenticate the header payload itself with dedicated domain-separated nonce (-2L)
        val headerNonce = CryptoConstants.deriveHeaderNonce(baseNonce)
        val headerTag = run {
            val c = Cipher.getInstance(CryptoConstants.AES_GCM_TRANSFORMATION)
            c.init(Cipher.ENCRYPT_MODE, keySpec, GCMParameterSpec(CryptoConstants.GCM_TAG_BITS, headerNonce))
            c.updateAAD(CryptoConstants.MAGIC_HEADER_V2)
            c.updateAAD(byteArrayOf(CryptoConstants.STREAM_FORMAT_VERSION_V2))
            c.updateAAD(headerPayload)
            c.doFinal(ByteArray(0)) // pure 16-byte authentication tag
        }
        KeyDerivationManager.zeroize(headerNonce)

        val dos = DataOutputStream(output)
        dos.write(CryptoConstants.MAGIC_HEADER_V2)
        dos.writeByte(CryptoConstants.STREAM_FORMAT_VERSION_V2.toInt())
        dos.writeInt(headerPayload.size)
        dos.write(headerPayload)
        dos.write(headerTag)

        val sha256 = MessageDigest.getInstance("SHA-256")
        val chainHash = MessageDigest.getInstance("SHA-256")
        chainHash.update(headerDigest)

        val currentBuffer = ByteArray(chunkSizeBytes)
        val nextBuffer = ByteArray(chunkSizeBytes)
        var totalBytes = 0L
        var chunkIndex = 0L
        var currentLen = readFully(input, currentBuffer)

        if (currentLen <= 0) {
            // Empty 0-byte file: emit single authenticated final chunk.
            writeEncryptedChunkV2(dos, keySpec, headerDigest, baseNonce, fileId, 0L, true, ByteArray(0), 0, chainHash)
            chunkIndex = 1L
        } else {
            while (currentLen > 0) {
                if (isCancelled()) {
                    throw InterruptedException("Cifrado cancelado por el usuario o bloqueo.")
                }
                val nextLen = readFully(input, nextBuffer)
                val isFinal = nextLen <= 0
                sha256.update(currentBuffer, 0, currentLen)
                writeEncryptedChunkV2(
                    dos, keySpec, headerDigest, baseNonce, fileId, chunkIndex, isFinal, currentBuffer, currentLen, chainHash
                )
                totalBytes += currentLen
                chunkIndex++
                onProgress?.invoke(totalBytes)
                if (isFinal) break
                System.arraycopy(nextBuffer, 0, currentBuffer, 0, nextLen)
                currentLen = nextLen
            }
        }

        val plaintextDigest = sha256.digest()
        val chainDigest = chainHash.digest()

        // Authenticated structural trailer binding original size, exact block count, plaintext SHA-256, and chain hash.
        val trailerPlain = ByteBuffer.allocate(8 + 8 + 32 + 32).apply {
            putLong(totalBytes)
            putLong(chunkIndex)
            put(plaintextDigest)
            put(chainDigest)
        }.array()

        val trailerNonce = CryptoConstants.deriveTrailerNonce(baseNonce)
        val trailerCiphertext = run {
            val c = Cipher.getInstance(CryptoConstants.AES_GCM_TRANSFORMATION)
            c.init(Cipher.ENCRYPT_MODE, keySpec, GCMParameterSpec(CryptoConstants.GCM_TAG_BITS, trailerNonce))
            c.updateAAD(headerDigest)
            c.updateAAD(CryptoConstants.TRAILER_MAGIC_V2)
            c.doFinal(trailerPlain)
        }
        KeyDerivationManager.zeroize(trailerNonce)
        KeyDerivationManager.zeroize(trailerPlain)

        dos.write(CryptoConstants.TRAILER_MAGIC_V2)
        dos.writeInt(trailerCiphertext.size)
        dos.write(trailerCiphertext)
        dos.flush()

        KeyDerivationManager.zeroize(currentBuffer)
        KeyDerivationManager.zeroize(nextBuffer)

        return StreamEncryptionResult(
            plaintextSizeBytes = totalBytes,
            chunkCount = chunkIndex.toInt(),
            chunkSizeBytes = chunkSizeBytes,
            baseNonceBase64 = KeyDerivationManager.encodeBase64(baseNonce),
            plaintextSha256Hex = CryptoConstants.bytesToHex(plaintextDigest),
            containerFormatVersion = CryptoConstants.STREAM_FORMAT_VERSION_V2.toInt()
        )
    }

    private fun writeEncryptedChunkV2(
        dos: DataOutputStream,
        keySpec: SecretKeySpec,
        headerDigest: ByteArray,
        baseNonce: ByteArray,
        fileId: String,
        chunkIndex: Long,
        isFinal: Boolean,
        plaintext: ByteArray,
        length: Int,
        chainHash: MessageDigest
    ) {
        val chunkNonce = CryptoConstants.deriveChunkNonce(baseNonce, chunkIndex)
        val aad = CryptoConstants.buildChunkAadV2(headerDigest, fileId, chunkIndex, chunkNonce, isFinal)
        val cipher = Cipher.getInstance(CryptoConstants.AES_GCM_TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, keySpec, GCMParameterSpec(CryptoConstants.GCM_TAG_BITS, chunkNonce))
        cipher.updateAAD(aad)
        val encrypted = cipher.doFinal(plaintext, 0, length)

        // Persist explicit block order, explicit nonce, finality flag, and authenticated ciphertext+tag
        dos.writeLong(chunkIndex)
        dos.write(chunkNonce)
        dos.writeByte(if (isFinal) 1 else 0)
        dos.writeInt(encrypted.size)
        dos.write(encrypted)

        // Update tamper-evident structural chain digest
        val idxBytes = ByteBuffer.allocate(8).putLong(chunkIndex).array()
        chainHash.update(idxBytes)
        chainHash.update(chunkNonce)
        chainHash.update(if (isFinal) 1.toByte() else 0.toByte())
        chainHash.update(encrypted)

        KeyDerivationManager.zeroize(chunkNonce)
    }

    private fun readFully(input: InputStream, buffer: ByteArray): Int {
        var offset = 0
        while (offset < buffer.size) {
            val read = input.read(buffer, offset, buffer.size - offset)
            if (read == -1) break
            offset += read
        }
        return offset
    }
}
