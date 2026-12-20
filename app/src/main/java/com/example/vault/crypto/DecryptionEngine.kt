package com.example.vault.crypto

import com.example.vault.model.CryptographicIntegrityException
import com.example.vault.model.EncryptedEnvelope
import java.io.BufferedInputStream
import java.io.DataInputStream
import java.io.EOFException
import java.io.File
import java.io.FileInputStream
import java.io.InputStream
import java.io.OutputStream
import java.nio.ByteBuffer
import java.nio.charset.StandardCharsets
import java.security.GeneralSecurityException
import java.security.MessageDigest
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

data class StreamVerificationResult(
    val totalPlaintextBytes: Long,
    val chunkCount: Int,
    val sha256Hex: String,
    val containerFormatVersion: Int = CryptoConstants.STREAM_FORMAT_VERSION_V2.toInt()
)

/**
 * Centralized AES-256-GCM decryption and structural integrity verification engine.
 * Supports hardened BVD2 containers and legacy BVD1 streams for seamless backward compatibility.
 * Rejects modified, deleted, duplicated, reordered blocks, repeated nonces, header tampering,
 * truncation, and trailing bytes.
 */
object DecryptionEngine {

    /**
     * Inspects actual file header bytes (never file name or extension) to determine whether
     * a file begins with an authenticated BVD2 or legacy BVD1 encrypted container header.
     */
    fun detectContainerFormatVersion(file: File): Int? {
        if (!file.exists() || !file.isFile || file.length() < 5L) return null
        return runCatching {
            FileInputStream(file).use { fis ->
                val header = ByteArray(5)
                var read = 0
                while (read < header.size) {
                    val n = fis.read(header, read, header.size - read)
                    if (n <= 0) return@use null
                    read += n
                }
                val magic = header.copyOfRange(0, 4)
                val version = header[4]
                when {
                    magic.contentEquals(CryptoConstants.MAGIC_HEADER_V2) &&
                        version == CryptoConstants.STREAM_FORMAT_VERSION_V2 -> 2
                    magic.contentEquals(CryptoConstants.MAGIC_HEADER_V1) &&
                        version == CryptoConstants.STREAM_FORMAT_VERSION_V1 -> 1
                    else -> null
                }
            }
        }.getOrNull()
    }

    fun hasEncryptedContainerHeader(file: File): Boolean = detectContainerFormatVersion(file) != null

    fun decryptBytes(
        key: ByteArray,
        envelope: EncryptedEnvelope,
        aad: ByteArray? = null
    ): ByteArray {
        if (key.size != CryptoConstants.AES_KEY_BYTES) {
            throw CryptographicIntegrityException("Tamaño de clave AES inválido.")
        }
        return try {
            val nonce = KeyDerivationManager.decodeBase64(envelope.nonceBase64)
            val ciphertext = KeyDerivationManager.decodeBase64(envelope.ciphertextWithTagBase64)
            val cipher = Cipher.getInstance(CryptoConstants.AES_GCM_TRANSFORMATION)
            cipher.init(
                Cipher.DECRYPT_MODE,
                SecretKeySpec(key, CryptoConstants.AES_ALGORITHM),
                GCMParameterSpec(CryptoConstants.GCM_TAG_BITS, nonce)
            )
            if (aad != null && aad.isNotEmpty()) {
                cipher.updateAAD(aad)
            }
            cipher.doFinal(ciphertext)
        } catch (e: AEADBadTagException) {
            throw CryptographicIntegrityException(
                "Error de autenticación criptográfica (clave incorrecta o datos alterados).",
                e
            )
        } catch (e: GeneralSecurityException) {
            throw CryptographicIntegrityException("No se pudo descifrar el bloque autenticado.", e)
        } catch (e: IllegalArgumentException) {
            throw CryptographicIntegrityException("Formato de sobre cifrado inválido.", e)
        }
    }

    fun decryptFileToStream(
        encryptedFile: File,
        output: OutputStream,
        fileKey: ByteArray,
        fileId: String,
        expectedSha256Hex: String? = null,
        expectedBaseNonceBase64: String? = null,
        isCancelled: () -> Boolean = { false },
        onProgress: ((Long) -> Unit)? = null
    ): StreamVerificationResult {
        if (!encryptedFile.exists()) {
            throw CryptographicIntegrityException("El archivo cifrado no existe en el almacenamiento.")
        }
        FileInputStream(encryptedFile).use { fis ->
            BufferedInputStream(fis, CryptoConstants.DEFAULT_CHUNK_SIZE).use { bis ->
                return decryptStream(
                    input = bis,
                    output = output,
                    fileKey = fileKey,
                    fileId = fileId,
                    expectedSha256Hex = expectedSha256Hex,
                    expectedBaseNonceBase64 = expectedBaseNonceBase64,
                    isCancelled = isCancelled,
                    onProgress = onProgress
                )
            }
        }
    }

    fun verifyFileIntegrity(
        encryptedFile: File,
        fileKey: ByteArray,
        fileId: String,
        expectedSha256Hex: String?,
        expectedBaseNonceBase64: String? = null,
        isCancelled: () -> Boolean = { false }
    ): StreamVerificationResult {
        val nullOut = object : OutputStream() {
            override fun write(b: Int) {}
            override fun write(b: ByteArray, off: Int, len: Int) {}
        }
        return decryptFileToStream(
            encryptedFile = encryptedFile,
            output = nullOut,
            fileKey = fileKey,
            fileId = fileId,
            expectedSha256Hex = expectedSha256Hex,
            expectedBaseNonceBase64 = expectedBaseNonceBase64,
            isCancelled = isCancelled
        )
    }

    fun decryptStream(
        input: InputStream,
        output: OutputStream,
        fileKey: ByteArray,
        fileId: String,
        expectedSha256Hex: String? = null,
        expectedBaseNonceBase64: String? = null,
        isCancelled: () -> Boolean = { false },
        onProgress: ((Long) -> Unit)? = null
    ): StreamVerificationResult {
        if (fileKey.size != CryptoConstants.AES_KEY_BYTES) {
            throw CryptographicIntegrityException("Clave de archivo inválida.")
        }
        val dis = DataInputStream(input)
        val magic = ByteArray(4)
        try {
            dis.readFully(magic)
        } catch (e: EOFException) {
            throw CryptographicIntegrityException("Cabecera de archivo cifrado truncada.", e)
        }

        return when {
            magic.contentEquals(CryptoConstants.MAGIC_HEADER_V2) -> decryptStreamV2(
                dis, output, fileKey, fileId, expectedSha256Hex, expectedBaseNonceBase64, isCancelled, onProgress
            )
            magic.contentEquals(CryptoConstants.MAGIC_HEADER_V1) -> decryptStreamV1(
                dis, output, fileKey, fileId, expectedSha256Hex, expectedBaseNonceBase64, isCancelled, onProgress
            )
            else -> throw CryptographicIntegrityException("Formato de archivo cifrado no reconocido.")
        }
    }

    private fun decryptStreamV2(
        dis: DataInputStream,
        output: OutputStream,
        fileKey: ByteArray,
        fileId: String,
        expectedSha256Hex: String?,
        expectedBaseNonceBase64: String?,
        isCancelled: () -> Boolean,
        onProgress: ((Long) -> Unit)?
    ): StreamVerificationResult {
        val version = dis.readByte()
        if (version != CryptoConstants.STREAM_FORMAT_VERSION_V2) {
            throw CryptographicIntegrityException("Versión BVD2 no compatible: $version")
        }
        val headerLen = dis.readInt()
        if (headerLen <= 0 || headerLen > 64 * 1024) {
            throw CryptographicIntegrityException("Tamaño de cabecera estructural inválido: $headerLen")
        }
        val headerPayload = ByteArray(headerLen)
        try {
            dis.readFully(headerPayload)
        } catch (e: EOFException) {
            throw CryptographicIntegrityException("Cabecera estructural truncada.", e)
        }
        val headerTag = ByteArray(CryptoConstants.GCM_TAG_BYTES)
        try {
            dis.readFully(headerTag)
        } catch (e: EOFException) {
            throw CryptographicIntegrityException("Etiqueta de autenticación de cabecera ausente.", e)
        }

        // Parse header metadata
        val hdrStream = DataInputStream(headerPayload.inputStream())
        val idLen = hdrStream.readInt()
        if (idLen <= 0 || idLen > 1024) {
            throw CryptographicIntegrityException("Identificador de archivo inválido en cabecera.")
        }
        val headerFileIdBytes = ByteArray(idLen)
        hdrStream.readFully(headerFileIdBytes)
        val headerFileId = String(headerFileIdBytes, StandardCharsets.UTF_8)
        if (headerFileId != fileId) {
            throw CryptographicIntegrityException("El identificador de archivo no coincide con los metadatos de la bóveda (posible intercambio).")
        }
        val chunkSize = hdrStream.readInt()
        if (chunkSize < 1024 || chunkSize > 16 * 1024 * 1024) {
            throw CryptographicIntegrityException("Tamaño de bloque fuera de rango seguro: $chunkSize")
        }
        val baseNonce = ByteArray(CryptoConstants.GCM_NONCE_BYTES)
        hdrStream.readFully(baseNonce)
        val flags = hdrStream.readInt()
        if (flags != 0) {
            throw CryptographicIntegrityException("Banderas estructurales desconocidas: $flags")
        }

        if (expectedBaseNonceBase64 != null) {
            val expectedNonce = KeyDerivationManager.decodeBase64(expectedBaseNonceBase64)
            if (!baseNonce.contentEquals(expectedNonce)) {
                throw CryptographicIntegrityException("El nonce base no coincide con el índice autenticado.")
            }
        }

        val keySpec = SecretKeySpec(fileKey, CryptoConstants.AES_ALGORITHM)

        // Verify structural header authentication tag BEFORE trusting any block
        val headerNonce = CryptoConstants.deriveHeaderNonce(baseNonce)
        try {
            val c = Cipher.getInstance(CryptoConstants.AES_GCM_TRANSFORMATION)
            c.init(Cipher.DECRYPT_MODE, keySpec, GCMParameterSpec(CryptoConstants.GCM_TAG_BITS, headerNonce))
            c.updateAAD(CryptoConstants.MAGIC_HEADER_V2)
            c.updateAAD(byteArrayOf(CryptoConstants.STREAM_FORMAT_VERSION_V2))
            c.updateAAD(headerPayload)
            c.doFinal(headerTag)
        } catch (e: AEADBadTagException) {
            throw CryptographicIntegrityException("La cabecera estructural del archivo fue alterada o la clave no es válida.", e)
        } finally {
            KeyDerivationManager.zeroize(headerNonce)
        }

        val headerDigest = CryptoConstants.sha256Bytes(headerPayload)
        val sha256 = MessageDigest.getInstance("SHA-256")
        val chainHash = MessageDigest.getInstance("SHA-256")
        chainHash.update(headerDigest)

        val seenNonces = HashSet<String>()
        var totalBytes = 0L
        var expectedIndex = 0L
        var sawFinalChunk = false

        while (!sawFinalChunk) {
            if (isCancelled()) {
                throw InterruptedException("Descifrado cancelado por bloqueo o solicitud del usuario.")
            }
            val blockIndex = try {
                dis.readLong()
            } catch (e: EOFException) {
                throw CryptographicIntegrityException("Archivo truncado antes del bloque final.", e)
            }
            if (blockIndex != expectedIndex) {
                throw CryptographicIntegrityException(
                    "Orden de bloques inválido: se esperaba #$expectedIndex y se recibió #$blockIndex (posible eliminación, duplicación o reordenación)."
                )
            }
            val chunkNonce = ByteArray(CryptoConstants.GCM_NONCE_BYTES)
            try {
                dis.readFully(chunkNonce)
            } catch (e: EOFException) {
                throw CryptographicIntegrityException("Nonce truncado en bloque #$blockIndex.", e)
            }
            val nonceHex = CryptoConstants.bytesToHex(chunkNonce)
            if (!seenNonces.add(nonceHex)) {
                throw CryptographicIntegrityException("Se detectó un nonce repetido en el bloque #$blockIndex.")
            }
            val expectedNonce = CryptoConstants.deriveChunkNonce(baseNonce, blockIndex)
            if (!chunkNonce.contentEquals(expectedNonce)) {
                KeyDerivationManager.zeroize(expectedNonce)
                throw CryptographicIntegrityException("El nonce del bloque #$blockIndex no coincide con la derivación autenticada.")
            }
            KeyDerivationManager.zeroize(expectedNonce)

            val isFinalByte = try {
                dis.readUnsignedByte()
            } catch (e: EOFException) {
                throw CryptographicIntegrityException("Indicador final truncado en bloque #$blockIndex.", e)
            }
            if (isFinalByte != 0 && isFinalByte != 1) {
                throw CryptographicIntegrityException("Indicador final inválido en bloque #$blockIndex.")
            }
            val isFinal = isFinalByte == 1

            val encLen = try {
                dis.readInt()
            } catch (e: EOFException) {
                throw CryptographicIntegrityException("Longitud truncada en bloque #$blockIndex.", e)
            }
            if (encLen < CryptoConstants.GCM_TAG_BYTES || encLen > chunkSize + CryptoConstants.GCM_TAG_BYTES) {
                throw CryptographicIntegrityException("Tamaño de bloque cifrado inválido: $encLen")
            }
            val encryptedChunk = ByteArray(encLen)
            try {
                dis.readFully(encryptedChunk)
            } catch (e: EOFException) {
                throw CryptographicIntegrityException("Contenido truncado en bloque #$blockIndex.", e)
            }

            val aad = CryptoConstants.buildChunkAadV2(headerDigest, fileId, blockIndex, chunkNonce, isFinal)
            val plaintext = try {
                val c = Cipher.getInstance(CryptoConstants.AES_GCM_TRANSFORMATION)
                c.init(Cipher.DECRYPT_MODE, keySpec, GCMParameterSpec(CryptoConstants.GCM_TAG_BITS, chunkNonce))
                c.updateAAD(aad)
                c.doFinal(encryptedChunk)
            } catch (e: AEADBadTagException) {
                throw CryptographicIntegrityException("Bloque #$blockIndex alterado o clave inválida.", e)
            } catch (e: GeneralSecurityException) {
                throw CryptographicIntegrityException("Error criptográfico en bloque #$blockIndex.", e)
            }

            // Advance structural chain digest
            chainHash.update(ByteBuffer.allocate(8).putLong(blockIndex).array())
            chainHash.update(chunkNonce)
            chainHash.update(if (isFinal) 1.toByte() else 0.toByte())
            chainHash.update(encryptedChunk)

            sha256.update(plaintext)
            output.write(plaintext)
            totalBytes += plaintext.size
            expectedIndex++
            KeyDerivationManager.zeroize(plaintext)
            onProgress?.invoke(totalBytes)

            if (isFinal) sawFinalChunk = true
        }

        // Verify authenticated structural trailer ("BVDF")
        val trailerMagic = ByteArray(4)
        try {
            dis.readFully(trailerMagic)
        } catch (e: EOFException) {
            throw CryptographicIntegrityException("Falta el cierre estructural autenticado (archivo truncado).", e)
        }
        if (!trailerMagic.contentEquals(CryptoConstants.TRAILER_MAGIC_V2)) {
            throw CryptographicIntegrityException("Marcador de cierre estructural inválido.")
        }
        val trailerLen = dis.readInt()
        if (trailerLen != 8 + 8 + 32 + 32 + CryptoConstants.GCM_TAG_BYTES) {
            throw CryptographicIntegrityException("Longitud de cierre estructural inválida: $trailerLen")
        }
        val trailerEnc = ByteArray(trailerLen)
        try {
            dis.readFully(trailerEnc)
        } catch (e: EOFException) {
            throw CryptographicIntegrityException("Cierre estructural truncado.", e)
        }

        val trailerNonce = CryptoConstants.deriveTrailerNonce(baseNonce)
        val trailerPlain = try {
            val c = Cipher.getInstance(CryptoConstants.AES_GCM_TRANSFORMATION)
            c.init(Cipher.DECRYPT_MODE, keySpec, GCMParameterSpec(CryptoConstants.GCM_TAG_BITS, trailerNonce))
            c.updateAAD(headerDigest)
            c.updateAAD(CryptoConstants.TRAILER_MAGIC_V2)
            c.doFinal(trailerEnc)
        } catch (e: AEADBadTagException) {
            throw CryptographicIntegrityException("Los metadatos estructurales finales fueron alterados.", e)
        } finally {
            KeyDerivationManager.zeroize(trailerNonce)
        }

        val tb = ByteBuffer.wrap(trailerPlain)
        val trailerOriginalSize = tb.getLong()
        val trailerChunkCount = tb.getLong()
        val trailerSha256 = ByteArray(32).also { tb.get(it) }
        val trailerChainDigest = ByteArray(32).also { tb.get(it) }

        val actualSha256 = sha256.digest()
        val actualChainDigest = chainHash.digest()

        if (trailerOriginalSize != totalBytes) {
            throw CryptographicIntegrityException("El tamaño original no coincide con la estructura autenticada.")
        }
        if (trailerChunkCount != expectedIndex) {
            throw CryptographicIntegrityException("La cantidad de bloques no coincide con la estructura autenticada.")
        }
        if (!trailerSha256.contentEquals(actualSha256)) {
            throw CryptographicIntegrityException("El resumen SHA-256 no coincide con el cierre autenticado.")
        }
        if (!trailerChainDigest.contentEquals(actualChainDigest)) {
            throw CryptographicIntegrityException("La cadena de bloques autenticada presenta inconsistencias.")
        }

        // Reject any unauthorized trailing bytes
        if (dis.read() != -1) {
            throw CryptographicIntegrityException("Se detectaron datos añadidos no autenticados tras el cierre del archivo.")
        }

        output.flush()
        val digestHex = CryptoConstants.bytesToHex(actualSha256)
        if (expectedSha256Hex != null && !digestHex.equals(expectedSha256Hex, ignoreCase = true)) {
            throw CryptographicIntegrityException("El resumen SHA-256 no coincide con el índice autenticado de la bóveda.")
        }
        return StreamVerificationResult(
            totalPlaintextBytes = totalBytes,
            chunkCount = expectedIndex.toInt(),
            sha256Hex = digestHex,
            containerFormatVersion = CryptoConstants.STREAM_FORMAT_VERSION_V2.toInt()
        )
    }

    private fun decryptStreamV1(
        dis: DataInputStream,
        output: OutputStream,
        fileKey: ByteArray,
        fileId: String,
        expectedSha256Hex: String?,
        expectedBaseNonceBase64: String?,
        isCancelled: () -> Boolean,
        onProgress: ((Long) -> Unit)?
    ): StreamVerificationResult {
        val version = dis.readByte()
        if (version != CryptoConstants.STREAM_FORMAT_VERSION_V1) {
            throw CryptographicIntegrityException("Versión de formato cifrado no compatible: $version")
        }
        val chunkSize = dis.readInt()
        if (chunkSize < 1024 || chunkSize > 16 * 1024 * 1024) {
            throw CryptographicIntegrityException("Tamaño de bloque fuera de rango seguro: $chunkSize")
        }
        val baseNonce = ByteArray(CryptoConstants.GCM_NONCE_BYTES)
        dis.readFully(baseNonce)

        if (expectedBaseNonceBase64 != null) {
            val expectedNonce = KeyDerivationManager.decodeBase64(expectedBaseNonceBase64)
            if (!baseNonce.contentEquals(expectedNonce)) {
                throw CryptographicIntegrityException("El nonce del archivo no coincide con los metadatos autenticados.")
            }
        }

        val keySpec = SecretKeySpec(fileKey, CryptoConstants.AES_ALGORITHM)
        val sha256 = MessageDigest.getInstance("SHA-256")
        val seenNonces = HashSet<String>()
        var totalBytes = 0L
        var chunkIndex = 0L
        var sawFinalChunk = false

        while (true) {
            if (isCancelled()) {
                throw InterruptedException("Descifrado cancelado por bloqueo o solicitud del usuario.")
            }
            val finalFlagByte = try {
                dis.readUnsignedByte()
            } catch (e: EOFException) {
                if (sawFinalChunk) break
                throw CryptographicIntegrityException("Archivo cifrado truncado: falta bloque final autenticado.", e)
            }
            val isFinal = finalFlagByte == 1
            if (finalFlagByte != 0 && finalFlagByte != 1) {
                throw CryptographicIntegrityException("Indicador de bloque inválido en el archivo cifrado.")
            }
            val encLen = dis.readInt()
            if (encLen < CryptoConstants.GCM_TAG_BYTES || encLen > chunkSize + CryptoConstants.GCM_TAG_BYTES) {
                throw CryptographicIntegrityException("Tamaño de bloque cifrado inválido: $encLen")
            }
            val encryptedChunk = ByteArray(encLen)
            dis.readFully(encryptedChunk)

            val nonce = CryptoConstants.deriveChunkNonce(baseNonce, chunkIndex)
            if (!seenNonces.add(CryptoConstants.bytesToHex(nonce))) {
                KeyDerivationManager.zeroize(nonce)
                throw CryptographicIntegrityException("Nonce repetido detectado en bloque #$chunkIndex.")
            }
            val aad = CryptoConstants.buildChunkAad(fileId, chunkIndex, isFinal)
            val plaintext = try {
                val cipher = Cipher.getInstance(CryptoConstants.AES_GCM_TRANSFORMATION)
                cipher.init(Cipher.DECRYPT_MODE, keySpec, GCMParameterSpec(CryptoConstants.GCM_TAG_BITS, nonce))
                cipher.updateAAD(aad)
                cipher.doFinal(encryptedChunk)
            } catch (e: AEADBadTagException) {
                throw CryptographicIntegrityException("Fallo de autenticidad en bloque #$chunkIndex.", e)
            } finally {
                KeyDerivationManager.zeroize(nonce)
            }
            sha256.update(plaintext)
            output.write(plaintext)
            totalBytes += plaintext.size
            chunkIndex++
            KeyDerivationManager.zeroize(plaintext)
            onProgress?.invoke(totalBytes)
            if (isFinal) {
                sawFinalChunk = true
                if (dis.read() != -1) {
                    throw CryptographicIntegrityException("Se detectaron datos añadidos no autenticados tras el bloque final.")
                }
                break
            }
        }

        output.flush()
        val digestHex = CryptoConstants.bytesToHex(sha256.digest())
        if (expectedSha256Hex != null && !digestHex.equals(expectedSha256Hex, ignoreCase = true)) {
            throw CryptographicIntegrityException("El resumen SHA-256 no coincide con el registro autenticado.")
        }
        return StreamVerificationResult(
            totalPlaintextBytes = totalBytes,
            chunkCount = chunkIndex.toInt(),
            sha256Hex = digestHex,
            containerFormatVersion = CryptoConstants.STREAM_FORMAT_VERSION_V1.toInt()
        )
    }
}
