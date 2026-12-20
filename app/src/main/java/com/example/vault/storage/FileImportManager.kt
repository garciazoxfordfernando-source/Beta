package com.example.vault.storage

import com.example.vault.crypto.CryptoConstants
import com.example.vault.crypto.DecryptionEngine
import com.example.vault.crypto.EncryptionEngine
import com.example.vault.crypto.FileKeyManager
import com.example.vault.crypto.KeyDerivationManager
import com.example.vault.model.CryptographicIntegrityException
import com.example.vault.model.EncryptedEnvelope
import com.example.vault.model.FileCategory
import com.example.vault.model.VaultFileEntry
import java.io.BufferedOutputStream
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.InputStream
import java.security.MessageDigest
import java.util.UUID

/**
 * Handles streaming binary import (encrypted on explicit opt-in OR unencrypted),
 * plus atomic, verified transitions between unencrypted and encrypted states.
 * Never depends solely on file extensions; never loads large files entirely into RAM.
 * Original files remain untouched on disk until the replacement is fully written, fsynced, and verified.
 */
class FileImportManager(
    private val config: VaultConfiguration
) {
    fun importBinaryStream(
        input: InputStream,
        displayName: String,
        mimeType: String,
        parentFolderId: String?,
        vmk: ByteArray,
        isCancelled: () -> Boolean = { false },
        onProgress: ((Long) -> Unit)? = null
    ): VaultFileEntry {
        val fileId = UUID.randomUUID().toString()
        val storageName = "${CryptoConstants.generateOpaqueFileId(16)}${CryptoConstants.ENCRYPTED_CONTAINER_EXTENSION}"
        val destination = config.blobFile(storageName)
        val fileKey = FileKeyManager.generateFileKey()
        val now = System.currentTimeMillis()
        val safeName = sanitizeDisplayName(displayName)
        val safeMime = mimeType.ifBlank { "application/octet-stream" }

        return try {
            val encResult = EncryptionEngine.encryptStreamAtomic(
                input = input,
                destination = destination,
                tempDir = config.tempDir,
                fileKey = fileKey,
                fileId = fileId,
                isCancelled = isCancelled,
                onProgress = onProgress
            )
            if (DecryptionEngine.detectContainerFormatVersion(destination) != CryptoConstants.STREAM_FORMAT_VERSION_V2.toInt()) {
                throw CryptographicIntegrityException("El archivo cifrado no generó una cabecera BVD2 válida.")
            }
            // Verify full structural, AES-256-GCM block/header/trailer, and SHA-256 integrity BEFORE registering as encrypted.
            DecryptionEngine.verifyFileIntegrity(
                encryptedFile = destination,
                fileKey = fileKey,
                fileId = fileId,
                expectedSha256Hex = encResult.plaintextSha256Hex,
                expectedBaseNonceBase64 = encResult.baseNonceBase64,
                isCancelled = isCancelled
            )
            if (isCancelled()) {
                throw InterruptedException("Importación cancelada por bloqueo de la bóveda.")
            }
            val wrappedKey = FileKeyManager.wrapFileKey(vmk, fileKey, config.vaultId, fileId)
            VaultFileEntry(
                id = fileId,
                parentFolderId = parentFolderId,
                displayName = safeName,
                originalMimeType = safeMime,
                category = FileCategory.detect(safeName, safeMime),
                sizeBytes = encResult.plaintextSizeBytes,
                encryptedChunkCount = encResult.chunkCount,
                chunkSizeBytes = encResult.chunkSizeBytes,
                encryptedStorageName = storageName,
                wrappedFileKey = wrappedKey,
                fileBaseNonceBase64 = encResult.baseNonceBase64,
                plaintextSha256Hex = encResult.plaintextSha256Hex,
                createdAt = now,
                updatedAt = now,
                isEncrypted = true
            )
        } catch (t: Throwable) {
            destination.delete()
            throw t
        } finally {
            KeyDerivationManager.zeroize(fileKey)
        }
    }

    /**
     * Imports a file without applying content encryption (only when explicitly chosen by the user).
     * Never executes any encryption cipher; stores a normal private copy preserving display name & MIME.
     */
    fun importUnencryptedStream(
        input: InputStream,
        displayName: String,
        mimeType: String,
        parentFolderId: String?,
        isCancelled: () -> Boolean = { false },
        onProgress: ((Long) -> Unit)? = null
    ): VaultFileEntry {
        val fileId = UUID.randomUUID().toString()
        val storageName = "${CryptoConstants.generateOpaqueFileId(16)}.raw"
        val destination = config.blobFile(storageName)
        val now = System.currentTimeMillis()
        val safeName = sanitizeDisplayName(displayName)
        val safeMime = mimeType.ifBlank { "application/octet-stream" }

        return try {
            val (totalBytes, sha256Hex) = writeRawStreamAtomic(
                input = input,
                destination = destination,
                isCancelled = isCancelled,
                onProgress = onProgress
            )
            if (isCancelled() || !destination.exists()) {
                throw InterruptedException("Importación sin cifrar interrumpida.")
            }
            VaultFileEntry(
                id = fileId,
                parentFolderId = parentFolderId,
                displayName = safeName,
                originalMimeType = safeMime,
                category = FileCategory.detect(safeName, safeMime),
                sizeBytes = totalBytes,
                encryptedChunkCount = 0,
                chunkSizeBytes = 0,
                encryptedStorageName = storageName,
                wrappedFileKey = EMPTY_ENVELOPE,
                fileBaseNonceBase64 = "",
                plaintextSha256Hex = sha256Hex,
                createdAt = now,
                updatedAt = now,
                isEncrypted = false
            )
        } catch (t: Throwable) {
            destination.delete()
            throw t
        }
    }

    /**
     * Stages a new authenticated BVD2 container for an existing unencrypted entry and verifies its
     * full integrity BEFORE returning. The caller MUST keep the original file until index.bvx is committed.
     */
    fun stageEncryptExisting(
        existing: VaultFileEntry,
        vmk: ByteArray,
        isCancelled: () -> Boolean = { false },
        onProgress: ((Long) -> Unit)? = null
    ): Pair<VaultFileEntry, File> {
        val source = config.blobFile(existing.encryptedStorageName)
        if (!source.exists()) {
            throw CryptographicIntegrityException("El archivo original no existe en el almacenamiento.")
        }
        if (DecryptionEngine.hasEncryptedContainerHeader(source)) {
            throw IllegalStateException("El archivo ya contiene una cabecera cifrada auténtica.")
        }
        val newStorageName = "${CryptoConstants.generateOpaqueFileId(16)}${CryptoConstants.ENCRYPTED_CONTAINER_EXTENSION}"
        val stagedDestination = config.blobFile(newStorageName)
        val fileKey = FileKeyManager.generateFileKey()
        return try {
            val encResult = FileInputStream(source).use { input ->
                EncryptionEngine.encryptStreamAtomic(
                    input = input,
                    destination = stagedDestination,
                    tempDir = config.tempDir,
                    fileKey = fileKey,
                    fileId = existing.id,
                    isCancelled = isCancelled,
                    onProgress = onProgress
                )
            }
            // Verify full structural and cryptographic integrity before trusting the new encrypted blob.
            DecryptionEngine.verifyFileIntegrity(
                encryptedFile = stagedDestination,
                fileKey = fileKey,
                fileId = existing.id,
                expectedSha256Hex = encResult.plaintextSha256Hex,
                expectedBaseNonceBase64 = encResult.baseNonceBase64,
                isCancelled = isCancelled
            )
            if (isCancelled()) {
                throw InterruptedException("Cifrado cancelado por bloqueo de la bóveda.")
            }
            val wrappedKey = FileKeyManager.wrapFileKey(vmk, fileKey, config.vaultId, existing.id)
            val updatedEntry = existing.copy(
                sizeBytes = encResult.plaintextSizeBytes,
                encryptedChunkCount = encResult.chunkCount,
                chunkSizeBytes = encResult.chunkSizeBytes,
                encryptedStorageName = newStorageName,
                wrappedFileKey = wrappedKey,
                fileBaseNonceBase64 = encResult.baseNonceBase64,
                plaintextSha256Hex = encResult.plaintextSha256Hex,
                updatedAt = System.currentTimeMillis(),
                isEncrypted = true
            )
            updatedEntry to stagedDestination
        } catch (t: Throwable) {
            stagedDestination.delete()
            throw t
        } finally {
            KeyDerivationManager.zeroize(fileKey)
        }
    }

    /**
     * Stages a verified plaintext copy for an existing encrypted entry into blobsDir without touching
     * the encrypted original. Throws CryptographicIntegrityException on any tamper/mismatch.
     */
    fun stageDecryptExisting(
        existing: VaultFileEntry,
        vmk: ByteArray,
        isCancelled: () -> Boolean = { false },
        onProgress: ((Long) -> Unit)? = null
    ): Pair<VaultFileEntry, File> {
        val source = config.blobFile(existing.encryptedStorageName)
        if (!source.exists()) {
            throw CryptographicIntegrityException("El archivo cifrado no existe en el almacenamiento.")
        }
        if (!DecryptionEngine.hasEncryptedContainerHeader(source)) {
            throw CryptographicIntegrityException(
                "El archivo no tiene formato de contenedor cifrado válido (BVD2/BVD1). No se descifrará."
            )
        }
        val fileKey = FileKeyManager.unwrapFileKey(vmk, existing.wrappedFileKey, config.vaultId, existing.id)
        val newStorageName = "${CryptoConstants.generateOpaqueFileId(16)}.raw"
        val tempFile = File(config.tempDir, "t_${CryptoConstants.generateOpaqueFileId(8)}.tmp")
        val stagedDestination = config.blobFile(newStorageName)
        return try {
            val verification = FileOutputStream(tempFile).use { fos ->
                val bos = BufferedOutputStream(fos, CryptoConstants.DEFAULT_CHUNK_SIZE)
                val res = DecryptionEngine.decryptFileToStream(
                    encryptedFile = source,
                    output = bos,
                    fileKey = fileKey,
                    fileId = existing.id,
                    expectedSha256Hex = existing.plaintextSha256Hex,
                    expectedBaseNonceBase64 = existing.fileBaseNonceBase64,
                    isCancelled = isCancelled,
                    onProgress = onProgress
                )
                bos.flush()
                fos.fd.sync()
                res
            }
            if (isCancelled()) {
                throw InterruptedException("Descifrado cancelado por bloqueo de la bóveda.")
            }
            if (!tempFile.renameTo(stagedDestination)) {
                tempFile.copyTo(stagedDestination, overwrite = true)
                tempFile.delete()
            }
            val updatedEntry = existing.copy(
                sizeBytes = verification.totalPlaintextBytes,
                encryptedChunkCount = 0,
                chunkSizeBytes = 0,
                encryptedStorageName = newStorageName,
                wrappedFileKey = EMPTY_ENVELOPE,
                fileBaseNonceBase64 = "",
                plaintextSha256Hex = verification.sha256Hex,
                updatedAt = System.currentTimeMillis(),
                isEncrypted = false
            )
            updatedEntry to stagedDestination
        } catch (t: Throwable) {
            tempFile.delete()
            stagedDestination.delete()
            throw t
        } finally {
            KeyDerivationManager.zeroize(fileKey)
        }
    }

    fun overwriteExistingBlob(
        existing: VaultFileEntry,
        input: InputStream,
        vmk: ByteArray,
        isCancelled: () -> Boolean = { false },
        onProgress: ((Long) -> Unit)? = null
    ): VaultFileEntry {
        val destination = config.blobFile(existing.encryptedStorageName)
        if (!existing.isEncrypted) {
            val newTempTarget = config.blobFile("${CryptoConstants.generateOpaqueFileId(16)}.raw")
            return try {
                val (totalBytes, sha256Hex) = writeRawStreamAtomic(input, newTempTarget, isCancelled, onProgress)
                destination.delete()
                existing.copy(
                    encryptedStorageName = newTempTarget.name,
                    sizeBytes = totalBytes,
                    plaintextSha256Hex = sha256Hex,
                    updatedAt = System.currentTimeMillis()
                )
            } catch (t: Throwable) {
                newTempTarget.delete()
                throw t
            }
        }
        val fileKey = FileKeyManager.generateFileKey()
        val newTempTarget = config.blobFile("${CryptoConstants.generateOpaqueFileId(16)}${CryptoConstants.ENCRYPTED_CONTAINER_EXTENSION}")
        return try {
            val encResult = EncryptionEngine.encryptStreamAtomic(
                input = input,
                destination = newTempTarget,
                tempDir = config.tempDir,
                fileKey = fileKey,
                fileId = existing.id,
                isCancelled = isCancelled,
                onProgress = onProgress
            )
            val wrappedKey = FileKeyManager.wrapFileKey(vmk, fileKey, config.vaultId, existing.id)
            // Only remove previous blob AFTER new encrypted blob succeeded and is fsynced.
            destination.delete()
            existing.copy(
                encryptedStorageName = newTempTarget.name,
                sizeBytes = encResult.plaintextSizeBytes,
                encryptedChunkCount = encResult.chunkCount,
                chunkSizeBytes = encResult.chunkSizeBytes,
                wrappedFileKey = wrappedKey,
                fileBaseNonceBase64 = encResult.baseNonceBase64,
                plaintextSha256Hex = encResult.plaintextSha256Hex,
                updatedAt = System.currentTimeMillis(),
                isEncrypted = true
            )
        } catch (t: Throwable) {
            newTempTarget.delete()
            throw t
        } finally {
            KeyDerivationManager.zeroize(fileKey)
        }
    }

    private fun writeRawStreamAtomic(
        input: InputStream,
        destination: File,
        isCancelled: () -> Boolean,
        onProgress: ((Long) -> Unit)?
    ): Pair<Long, String> {
        config.ensureDirectories()
        val tempFile = File(config.tempDir, "t_${CryptoConstants.generateOpaqueFileId(8)}.tmp")
        val md = MessageDigest.getInstance("SHA-256")
        var totalBytes = 0L
        try {
            FileOutputStream(tempFile).use { fos ->
                val bos = BufferedOutputStream(fos, CryptoConstants.DEFAULT_CHUNK_SIZE)
                val buf = ByteArray(CryptoConstants.DEFAULT_CHUNK_SIZE)
                while (true) {
                    if (isCancelled()) {
                        throw InterruptedException("Operación cancelada por bloqueo de la bóveda.")
                    }
                    val n = input.read(buf)
                    if (n <= 0) break
                    md.update(buf, 0, n)
                    bos.write(buf, 0, n)
                    totalBytes += n
                    onProgress?.invoke(totalBytes)
                }
                bos.flush()
                fos.fd.sync()
            }
            if (!tempFile.renameTo(destination)) {
                tempFile.copyTo(destination, overwrite = true)
                tempFile.delete()
            }
            return totalBytes to CryptoConstants.bytesToHex(md.digest())
        } catch (t: Throwable) {
            tempFile.delete()
            destination.delete()
            throw t
        }
    }

    private fun sanitizeDisplayName(name: String): String {
        val trimmed = name.trim().replace("/", "_").replace("\\", "_")
        return if (trimmed.isEmpty()) "archivo_${CryptoConstants.generateOpaqueFileId(4)}" else trimmed
    }

    companion object {
        val EMPTY_ENVELOPE = EncryptedEnvelope(nonceBase64 = "", ciphertextWithTagBase64 = "")
    }
}
