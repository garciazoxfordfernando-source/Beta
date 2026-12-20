package com.example.vault

import android.content.Context
import com.example.vault.crypto.DeviceRecoveryManager
import com.example.vault.crypto.KeyDerivationManager
import com.example.vault.crypto.MasterKeyManager
import com.example.vault.crypto.RecoveryManager
import com.example.vault.model.LockMode
import com.example.vault.model.VaultAccessDeniedException
import com.example.vault.model.VaultFileEntry
import com.example.vault.model.VaultFolderEntry
import com.example.vault.model.VaultId
import com.example.vault.model.VaultIndex
import com.example.vault.model.VaultManifest
import com.example.vault.model.VaultNotConfiguredException
import com.example.vault.model.VaultOperationRecord
import com.example.vault.model.VaultRecoveryException
import com.example.vault.model.VaultSummary
import com.example.vault.security.VaultIntegrityChecker
import com.example.vault.security.VaultIntegrityResult
import com.example.vault.storage.AccessControlManager
import com.example.vault.storage.BackupImportResult
import com.example.vault.storage.BackupManager
import com.example.vault.storage.FileExportManager
import com.example.vault.storage.FileImportManager
import com.example.vault.storage.FileMetadataManager
import com.example.vault.storage.OperationJournalManager
import com.example.vault.storage.OperationStage
import com.example.vault.storage.PrivateTrashManager
import com.example.vault.storage.VaultConfiguration
import com.example.vault.storage.VaultLockManager
import com.example.vault.storage.VaultOperation
import java.io.Closeable
import java.io.File
import java.io.FileOutputStream
import java.io.InputStream
import java.io.OutputStream
import java.io.RandomAccessFile
import java.util.UUID
import javax.crypto.Cipher

data class BatchCryptoResult(
    val succeeded: List<String>,
    val skipped: List<String>,
    val failed: Map<String, String>
)

/**
 * Ephemeral on-demand view handle for a single vault file.
 * Closing this session (or locking the vault) securely overwrites and deletes the temporary copy.
 */
class OnDemandFileSession(
    val entry: VaultFileEntry,
    val tempFile: File,
    val isTemporaryDecryptedCopy: Boolean,
    val textPreview: String?,
    val isBinaryOnly: Boolean,
    val imagePreview: android.graphics.Bitmap? = null,
    private val onRelease: () -> Unit
) : Closeable {
    @Volatile
    private var closed = false

    val isClosed: Boolean get() = closed

    override fun close() {
        if (closed) return
        closed = true
        runCatching {
            if (tempFile.exists() && isTemporaryDecryptedCopy) {
                val len = tempFile.length().coerceAtMost(2L * 1024L * 1024L)
                if (len > 0L) {
                    RandomAccessFile(tempFile, "rw").use { raf ->
                        val zeros = ByteArray(4096)
                        var remaining = len
                        raf.seek(0L)
                        while (remaining > 0L) {
                            val toWrite = minOf(remaining, zeros.size.toLong()).toInt()
                            raf.write(zeros, 0, toWrite)
                            remaining -= toWrite
                        }
                        raf.fd.sync()
                    }
                }
            }
        }
        runCatching {
            if (imagePreview != null && !imagePreview.isRecycled) {
                imagePreview.recycle()
            }
        }
        runCatching { if (tempFile.exists()) tempFile.delete() }
        onRelease()
    }
}

/**
 * Isolated repository for a SINGLE vault (either PRIMARY or SECONDARY).
 * Never shares keys, metadata, trash, or files with the other vault.
 */
class VaultRepository(
    context: Context,
    val vaultId: VaultId,
    private val lockManager: VaultLockManager,
    private val accessControl: AccessControlManager,
    val deviceRecoveryManager: DeviceRecoveryManager
) {
    val config = VaultConfiguration(context, vaultId)
    val metadataManager = FileMetadataManager(config)
    val importManager = FileImportManager(config)
    val exportManager = FileExportManager(config)
    val trashManager = PrivateTrashManager(config)
    val backupManager = BackupManager(config, metadataManager)
    val journalManager = OperationJournalManager(config)
    val integrityChecker = VaultIntegrityChecker(config)

    private val mutationLock = Any()

    fun isConfigured(): Boolean = config.isConfigured()
    fun isUnlocked(): Boolean = lockManager.isUnlocked(vaultId)
    fun loadManifest(): VaultManifest? = config.loadManifest()

    fun setupNewVault(
        masterPassword: CharArray,
        recoverySecret: CharArray? = null,
        normalizeRecoveryAsCode: Boolean = true
    ): VaultManifest = synchronized(mutationLock) {
        if (masterPassword.size < 8) {
            throw IllegalArgumentException("La contraseña maestra debe tener al menos 8 caracteres.")
        }
        config.ensureDirectories()
        val now = System.currentTimeMillis()
        val vmk = MasterKeyManager.generateVmk()
        val argonParams = KeyDerivationManager.newParams()
        val masterKek = KeyDerivationManager.deriveKey(masterPassword, argonParams)
        try {
            val wrappedVmk = MasterKeyManager.wrapVmkWithMasterKek(masterKek, vmk, vaultId)
            val fingerprint = MasterKeyManager.computeVmkFingerprintHex(vmk)
            var manifest = VaultManifest(
                vaultId = vaultId,
                createdAt = now,
                updatedAt = now,
                keyVersion = 1,
                allowModifyExisting = vaultId.allowModifyExisting,
                masterArgon2 = argonParams,
                masterWrappedVmk = wrappedVmk,
                vmkCheckFingerprintHex = fingerprint
            )
            if (recoverySecret != null && recoverySecret.isNotEmpty()) {
                manifest = RecoveryManager.configureRecoverySlot(
                    manifest = manifest,
                    vmk = vmk,
                    recoverySecret = recoverySecret,
                    normalizeAsCode = normalizeRecoveryAsCode
                )
            }
            config.saveManifestAtomic(manifest)
            metadataManager.saveIndexAtomic(VaultIndex(), vmk)
            lockManager.unlock(vaultId, vmk)
            manifest
        } finally {
            KeyDerivationManager.zeroize(masterKek)
            KeyDerivationManager.zeroize(vmk)
        }
    }

    fun unlockWithPassword(password: CharArray): Boolean = synchronized(mutationLock) {
        journalManager.recoverInterruptedOperations()
        val manifest = loadManifest() ?: throw VaultNotConfiguredException(vaultId)
        val vmk = try {
            MasterKeyManager.unwrapVmkWithMasterPassword(password, manifest)
        } catch (_: Throwable) {
            return false
        }
        return try {
            // Also verify encrypted metadata index decrypts cleanly before announcing unlocked.
            metadataManager.loadIndex(vmk)
            lockManager.unlock(vaultId, vmk)
            true
        } catch (_: Throwable) {
            false
        } finally {
            KeyDerivationManager.zeroize(vmk)
        }
    }

    fun unlockWithRecoverySecret(secret: CharArray): Boolean = synchronized(mutationLock) {
        val manifest = loadManifest() ?: throw VaultNotConfiguredException(vaultId)
        val vmk = try {
            RecoveryManager.unwrapVmkWithRecoverySecret(manifest, secret)
        } catch (_: Throwable) {
            return false
        }
        return try {
            metadataManager.loadIndex(vmk)
            lockManager.unlock(vaultId, vmk)
            true
        } catch (_: Throwable) {
            false
        } finally {
            KeyDerivationManager.zeroize(vmk)
        }
    }

    /**
     * Completes enabling Backup #2 (Android Keystore) after BiometricPrompt authorized [cipher].
     */
    fun enableDeviceRecoveryWithCipher(cipher: Cipher): VaultManifest = synchronized(mutationLock) {
        accessControl.requireOperation(vaultId, VaultOperation.READ, callerContext = "device_recovery_setup")
        val manifest = loadManifest() ?: throw VaultNotConfiguredException(vaultId)
        val vmk = lockManager.getActiveVmkCopy(vaultId)
        try {
            val envelope = deviceRecoveryManager.wrapVmkWithCipher(cipher, vmk, vaultId)
            val updated = manifest.copy(
                deviceRecoveryWrappedVmk = envelope,
                deviceRecoveryEnabled = true,
                deviceKeystoreAlias = vaultId.keystoreAlias,
                updatedAt = System.currentTimeMillis()
            )
            config.saveManifestAtomic(updated)
            updated
        } finally {
            KeyDerivationManager.zeroize(vmk)
        }
    }

    /**
     * Authorizes unlock or emergency reset via Backup #2 Android Keystore [cipher].
     */
    fun unwrapVmkWithDeviceCipher(cipher: Cipher): ByteArray = synchronized(mutationLock) {
        val manifest = loadManifest() ?: throw VaultNotConfiguredException(vaultId)
        val envelope = manifest.deviceRecoveryWrappedVmk
            ?: throw VaultRecoveryException("El respaldo vinculado al dispositivo no está activado.")
        val vmk = deviceRecoveryManager.unwrapVmkWithCipher(cipher, envelope, vaultId)
        MasterKeyManager.verifyVmkFingerprint(vmk, manifest.vmkCheckFingerprintHex)
        vmk
    }

    fun unlockWithDeviceCipher(cipher: Cipher): Boolean {
        return try {
            val vmk = unwrapVmkWithDeviceCipher(cipher)
            try {
                metadataManager.loadIndex(vmk)
                lockManager.unlock(vaultId, vmk)
                true
            } finally {
                KeyDerivationManager.zeroize(vmk)
            }
        } catch (_: Throwable) {
            false
        }
    }

    fun disableDeviceRecovery() = synchronized(mutationLock) {
        val manifest = loadManifest() ?: return
        deviceRecoveryManager.revokeDeviceKey(vaultId)
        config.saveManifestAtomic(
            manifest.copy(
                deviceRecoveryWrappedVmk = null,
                deviceRecoveryEnabled = false,
                deviceKeystoreAlias = null,
                updatedAt = System.currentTimeMillis()
            )
        )
    }

    fun configureUserRecoveryBackup(
        secret: CharArray,
        normalizeAsCode: Boolean = true
    ): VaultManifest = synchronized(mutationLock) {
        accessControl.requireOperation(vaultId, VaultOperation.READ, callerContext = "recovery_setup")
        val manifest = loadManifest() ?: throw VaultNotConfiguredException(vaultId)
        val vmk = lockManager.getActiveVmkCopy(vaultId)
        try {
            val updated = RecoveryManager.configureRecoverySlot(manifest, vmk, secret, normalizeAsCode)
            config.saveManifestAtomic(updated)
            updated
        } finally {
            KeyDerivationManager.zeroize(vmk)
        }
    }

    /**
     * Transactional Master Password Change — re-wraps VMK only (no re-encryption of file blobs!).
     */
    fun changeMasterPassword(currentPassword: CharArray, newPassword: CharArray): Boolean = synchronized(mutationLock) {
        if (newPassword.size < 8) {
            throw IllegalArgumentException("La nueva contraseña debe tener al menos 8 caracteres.")
        }
        val manifest = loadManifest() ?: throw VaultNotConfiguredException(vaultId)
        val vmk = try {
            MasterKeyManager.unwrapVmkWithMasterPassword(currentPassword, manifest)
        } catch (_: Throwable) {
            return false
        }
        try {
            commitTransactionalPasswordReset(manifest, vmk, newPassword)
            true
        } finally {
            KeyDerivationManager.zeroize(vmk)
        }
    }

    /**
     * Emergency Reset ("Restablecer llave maestra") using either verified device Keystore VMK
     * or verified Backup #1 recovery secret. Strictly transactional with automatic rollback on failure.
     */
    fun emergencyResetMasterPasswordWithAuthorizedVmk(
        authorizedVmk: ByteArray,
        newPassword: CharArray
    ) = synchronized(mutationLock) {
        if (newPassword.size < 8) {
            throw IllegalArgumentException("La nueva contraseña debe tener al menos 8 caracteres.")
        }
        val manifest = loadManifest() ?: throw VaultNotConfiguredException(vaultId)
        MasterKeyManager.verifyVmkFingerprint(authorizedVmk, manifest.vmkCheckFingerprintHex)
        commitTransactionalPasswordReset(manifest, authorizedVmk, newPassword)
        lockManager.unlock(vaultId, authorizedVmk)
    }

    private fun commitTransactionalPasswordReset(
        oldManifest: VaultManifest,
        vmk: ByteArray,
        newPassword: CharArray
    ) {
        val candidate = MasterKeyManager.rewrapManifestWithNewPassword(oldManifest, vmk, newPassword)
        // Verify candidate unwraps VMK cleanly before touching disk!
        val checkVmk = MasterKeyManager.unwrapVmkWithMasterPassword(newPassword, candidate)
        try {
            MasterKeyManager.verifyVmkFingerprint(checkVmk, oldManifest.vmkCheckFingerprintHex)
            // Verify index still decrypts cleanly with recovered VMK
            metadataManager.loadIndex(checkVmk)
        } finally {
            KeyDerivationManager.zeroize(checkVmk)
        }

        val jEntry = journalManager.begin("MASTER_PASSWORD_RESET")
        try {
            journalManager.updateStage(jEntry, OperationStage.VERIFYING)
            config.saveManifestAtomic(candidate)
            // Post-commit verification
            val reloaded = loadManifest() ?: throw IllegalStateException("Error al verificar manifiesto actualizado.")
            val postVmk = MasterKeyManager.unwrapVmkWithMasterPassword(newPassword, reloaded)
            KeyDerivationManager.zeroize(postVmk)
            journalManager.updateStage(jEntry, OperationStage.COMMITTED)
        } catch (t: Throwable) {
            config.restoreManifestBackup()
            journalManager.updateStage(jEntry, OperationStage.ROLLED_BACK)
            throw t
        }
    }

    fun updateSecuritySettings(
        lockMode: LockMode,
        autoLockTimeoutMinutes: Int,
        flagSecureEnabled: Boolean
    ): VaultManifest = synchronized(mutationLock) {
        val manifest = loadManifest() ?: throw VaultNotConfiguredException(vaultId)
        val updated = manifest.copy(
            lockMode = lockMode,
            autoLockTimeoutMinutes = autoLockTimeoutMinutes.coerceIn(1, 120),
            flagSecureEnabled = flagSecureEnabled,
            updatedAt = System.currentTimeMillis()
        )
        config.saveManifestAtomic(updated)
        updated
    }

    fun lock() = lockManager.lock(vaultId)

    fun loadIndex(callerContext: String = "ui"): VaultIndex {
        accessControl.requireOperation(vaultId, VaultOperation.LIST, callerContext = callerContext)
        val vmk = lockManager.getActiveVmkCopy(vaultId)
        return try {
            metadataManager.loadIndex(vmk)
        } finally {
            KeyDerivationManager.zeroize(vmk)
        }
    }

    fun recordRecentSearch(query: String) = synchronized(mutationLock) {
        val trimmed = query.trim()
        if (trimmed.isEmpty() || !isUnlocked()) return
        val vmk = lockManager.getActiveVmkCopy(vaultId)
        try {
            val idx = metadataManager.loadIndex(vmk)
            val updated = (listOf(trimmed) + idx.recentSearches.filterNot { it.equals(trimmed, ignoreCase = true) }).take(10)
            metadataManager.saveIndexAtomic(idx.copy(recentSearches = updated), vmk)
        } finally {
            KeyDerivationManager.zeroize(vmk)
        }
    }

    fun clearRecentSearches() = synchronized(mutationLock) {
        if (!isUnlocked()) return
        val vmk = lockManager.getActiveVmkCopy(vaultId)
        try {
            val idx = metadataManager.loadIndex(vmk)
            metadataManager.saveIndexAtomic(idx.copy(recentSearches = emptyList()), vmk)
        } finally {
            KeyDerivationManager.zeroize(vmk)
        }
    }

    fun createFolder(
        name: String,
        parentFolderId: String?,
        callerContext: String = "ui"
    ): VaultFolderEntry = synchronized(mutationLock) {
        accessControl.requireOperation(vaultId, VaultOperation.CREATE_FOLDER, callerContext = callerContext)
        val cleanName = name.trim().replace("/", "_").replace("\\", "_")
        require(cleanName.isNotEmpty()) { "El nombre de la carpeta no puede estar vacío." }
        val vmk = lockManager.getActiveVmkCopy(vaultId)
        try {
            val idx = metadataManager.loadIndex(vmk)
            val collision = idx.folders.any {
                !it.isTrashed && it.parentFolderId == parentFolderId && it.displayName.equals(cleanName, ignoreCase = true)
            }
            if (collision) throw IllegalArgumentException("Ya existe una carpeta llamada '$cleanName'.")
            val now = System.currentTimeMillis()
            val folder = VaultFolderEntry(
                id = UUID.randomUUID().toString(),
                parentFolderId = parentFolderId,
                displayName = cleanName,
                createdAt = now,
                updatedAt = now
            )
            metadataManager.saveIndexAtomic(idx.copy(folders = idx.folders + folder), vmk)
            folder
        } finally {
            KeyDerivationManager.zeroize(vmk)
        }
    }

    fun importFile(
        input: InputStream,
        displayName: String,
        mimeType: String,
        parentFolderId: String?,
        callerContext: String = "ui",
        encrypt: Boolean = true,
        onProgress: ((Long) -> Unit)? = null
    ): VaultFileEntry = importFileWithMode(
        input = input,
        displayName = displayName,
        mimeType = mimeType,
        parentFolderId = parentFolderId,
        mode = if (encrypt) com.example.vault.model.ImportMode.ENCRYPTED else com.example.vault.model.ImportMode.UNENCRYPTED,
        callerContext = callerContext,
        onProgress = onProgress
    )

    fun importFileWithMode(
        input: InputStream,
        displayName: String,
        mimeType: String,
        parentFolderId: String?,
        mode: com.example.vault.model.ImportMode,
        callerContext: String = "ui",
        onProgress: ((Long) -> Unit)? = null
    ): VaultFileEntry = synchronized(mutationLock) {
        accessControl.requireOperation(vaultId, VaultOperation.IMPORT_NEW, callerContext = callerContext)
        val generation = lockManager.sessionGeneration(vaultId)
        val vmk = lockManager.getActiveVmkCopy(vaultId)
        var stagedEntry: VaultFileEntry? = null
        val jEntry = journalManager.begin(
            when (mode) {
                com.example.vault.model.ImportMode.ENCRYPTED -> "IMPORT_ENCRYPTED"
                com.example.vault.model.ImportMode.UNENCRYPTED -> "IMPORT_UNENCRYPTED"
            }
        )
        try {
            val idx = metadataManager.loadIndex(vmk)
            val resolvedName = if (vaultId == VaultId.SECONDARY) {
                val exists = idx.files.any {
                    !it.isTrashed && it.parentFolderId == parentFolderId && it.displayName.equals(displayName, ignoreCase = true)
                }
                if (exists) {
                    throw VaultAccessDeniedException(
                        "La Segunda bóveda prohíbe sobrescribir '$displayName'. Importa el archivo con otro nombre."
                    )
                }
                displayName
            } else displayName

            val entry = when (mode) {
                com.example.vault.model.ImportMode.ENCRYPTED -> importManager.importBinaryStream(
                    input = input,
                    displayName = resolvedName,
                    mimeType = mimeType,
                    parentFolderId = parentFolderId,
                    vmk = vmk,
                    isCancelled = { lockManager.sessionGeneration(vaultId) != generation },
                    onProgress = onProgress
                )
                com.example.vault.model.ImportMode.UNENCRYPTED -> importManager.importUnencryptedStream(
                    input = input,
                    displayName = resolvedName,
                    mimeType = mimeType,
                    parentFolderId = parentFolderId,
                    isCancelled = { lockManager.sessionGeneration(vaultId) != generation },
                    onProgress = onProgress
                )
            }
            stagedEntry = entry
            journalManager.updateStage(jEntry, OperationStage.VERIFYING, targetStorageName = entry.encryptedStorageName)

            if (lockManager.sessionGeneration(vaultId) != generation) {
                throw InterruptedException("La bóveda fue bloqueada durante la importación.")
            }
            val (actionLabel, summaryText) = when (mode) {
                com.example.vault.model.ImportMode.ENCRYPTED ->
                    "IMPORT_ENCRYPTED" to "Importado y cifrado '${entry.displayName}'"
                com.example.vault.model.ImportMode.UNENCRYPTED ->
                    "IMPORT_UNENCRYPTED" to "Importado sin cifrar '${entry.displayName}'"
            }
            val hist = appendHistory(idx, actionLabel, summaryText, true)
            metadataManager.saveIndexAtomic(hist.copy(files = hist.files + entry), vmk)
            journalManager.updateStage(jEntry, OperationStage.COMMITTED, targetStorageName = entry.encryptedStorageName)
            entry
        } catch (t: Throwable) {
            stagedEntry?.let { runCatching { config.blobFile(it.encryptedStorageName).delete() } }
            journalManager.updateStage(jEntry, OperationStage.ROLLED_BACK)
            throw t
        } finally {
            KeyDerivationManager.zeroize(vmk)
        }
    }

    /**
     * Encrypts an existing unencrypted file atomically with AES-256-GCM (BVD2).
     * Keeps the original plaintext file completely intact until the new BVD2 container
     * is written, fsynced, verified end-to-end, and committed in index.bvx.
     */
    fun encryptExistingFile(
        fileId: String,
        callerContext: String = "ui",
        onProgress: ((Long) -> Unit)? = null
    ): VaultFileEntry = synchronized(mutationLock) {
        accessControl.requireOperation(vaultId, VaultOperation.MODIFY_EXISTING_CONTENT, callerContext = callerContext)
        val generation = lockManager.sessionGeneration(vaultId)
        val vmk = lockManager.getActiveVmkCopy(vaultId)
        var stagedFile: File? = null
        val jEntry = journalManager.begin("ENCRYPT_FILE")
        try {
            val idx = metadataManager.loadIndex(vmk)
            val existing = idx.files.firstOrNull { it.id == fileId && !it.isTrashed }
                ?: throw IllegalArgumentException("Archivo no encontrado.")
            val oldFile = config.blobFile(existing.encryptedStorageName)
            if (existing.isEncrypted && com.example.vault.crypto.DecryptionEngine.hasEncryptedContainerHeader(oldFile)) {
                journalManager.updateStage(jEntry, OperationStage.COMMITTED)
                return@synchronized existing
            }
            journalManager.updateStage(jEntry, OperationStage.STAGED)
            val (updatedEntry, staged) = importManager.stageEncryptExisting(
                existing = existing,
                vmk = vmk,
                isCancelled = { lockManager.sessionGeneration(vaultId) != generation },
                onProgress = onProgress
            )
            stagedFile = staged
            journalManager.updateStage(jEntry, OperationStage.VERIFYING, targetStorageName = updatedEntry.encryptedStorageName)
            if (lockManager.sessionGeneration(vaultId) != generation) {
                throw InterruptedException("La bóveda fue bloqueada durante el cifrado.")
            }
            val updatedFiles = idx.files.map { if (it.id == fileId) updatedEntry else it }
            val hist = appendHistory(idx, "ENCRYPT", "Cifrado '${updatedEntry.displayName}' (BVD2)", true)
            metadataManager.saveIndexAtomic(hist.copy(files = updatedFiles), vmk)
            journalManager.updateStage(jEntry, OperationStage.COMMITTED, targetStorageName = updatedEntry.encryptedStorageName)
            // Only remove original unencrypted file AFTER index commit succeeded.
            if (oldFile.name != updatedEntry.encryptedStorageName) {
                oldFile.delete()
            }
            updatedEntry
        } catch (t: Throwable) {
            stagedFile?.delete()
            journalManager.updateStage(jEntry, OperationStage.ROLLED_BACK)
            throw t
        } finally {
            KeyDerivationManager.zeroize(vmk)
        }
    }

    /**
     * Permanently decrypts an encrypted file by creating a NEW verified unencrypted copy inside the vault.
     * The original encrypted file is ALWAYS preserved untouched (never overwritten or automatically deleted)
     * until the user explicitly decides what to do with it.
     */
    fun decryptExistingFile(
        fileId: String,
        callerContext: String = "ui",
        onProgress: ((Long) -> Unit)? = null
    ): VaultFileEntry = synchronized(mutationLock) {
        accessControl.requireOperation(vaultId, VaultOperation.MODIFY_EXISTING_CONTENT, callerContext = callerContext)
        val generation = lockManager.sessionGeneration(vaultId)
        val vmk = lockManager.getActiveVmkCopy(vaultId)
        var stagedFile: File? = null
        val jEntry = journalManager.begin("DECRYPT_COPY")
        try {
            val idx = metadataManager.loadIndex(vmk)
            val existing = idx.files.firstOrNull { it.id == fileId && !it.isTrashed }
                ?: throw IllegalArgumentException("Archivo no encontrado.")
            val oldFile = config.blobFile(existing.encryptedStorageName)
            if (!existing.isEncrypted) {
                if (com.example.vault.crypto.DecryptionEngine.hasEncryptedContainerHeader(oldFile)) {
                    throw com.example.vault.model.CryptographicIntegrityException(
                        "El archivo contiene cabecera cifrada aunque figura sin cifrar. Verifica su integridad."
                    )
                }
                journalManager.updateStage(jEntry, OperationStage.COMMITTED)
                return@synchronized existing
            }
            journalManager.updateStage(jEntry, OperationStage.STAGED)
            val (stagedPlainEntry, staged) = importManager.stageDecryptExisting(
                existing = existing,
                vmk = vmk,
                isCancelled = { lockManager.sessionGeneration(vaultId) != generation },
                onProgress = onProgress
            )
            stagedFile = staged
            val now = System.currentTimeMillis()
            val copyName = uniqueDecryptedCopyName(existing.displayName, idx.files, existing.parentFolderId)
            val plainCopyEntry = stagedPlainEntry.copy(
                id = UUID.randomUUID().toString(),
                displayName = copyName,
                createdAt = now,
                updatedAt = now,
                isEncrypted = false
            )
            journalManager.updateStage(jEntry, OperationStage.VERIFYING, targetStorageName = plainCopyEntry.encryptedStorageName)
            if (lockManager.sessionGeneration(vaultId) != generation) {
                throw InterruptedException("La bóveda fue bloqueada durante el descifrado.")
            }
            val hist = appendHistory(
                idx,
                "DECRYPT_COPY",
                "Copia sin cifrar '${plainCopyEntry.displayName}' creada desde '${existing.displayName}' (original cifrado conservado)",
                true
            )
            // Keep the original encrypted entry AND blob completely intact; append the new normal copy.
            metadataManager.saveIndexAtomic(hist.copy(files = hist.files + plainCopyEntry), vmk)
            journalManager.updateStage(jEntry, OperationStage.COMMITTED, targetStorageName = plainCopyEntry.encryptedStorageName)
            plainCopyEntry
        } catch (t: Throwable) {
            stagedFile?.delete()
            journalManager.updateStage(jEntry, OperationStage.ROLLED_BACK)
            throw t
        } finally {
            KeyDerivationManager.zeroize(vmk)
        }
    }

    private fun uniqueDecryptedCopyName(
        originalName: String,
        existingFiles: List<VaultFileEntry>,
        parentFolderId: String?
    ): String {
        val dot = originalName.lastIndexOf('.')
        val base = if (dot > 0) originalName.substring(0, dot) else originalName
        val ext = if (dot > 0) originalName.substring(dot) else ""
        val activeNames = existingFiles
            .filter { !it.isTrashed && it.parentFolderId == parentFolderId }
            .map { it.displayName.lowercase() }
            .toSet()
        val firstCandidate = "${base}_descifrado$ext"
        if (firstCandidate.lowercase() !in activeNames) return firstCandidate
        var counter = 2
        while (true) {
            val candidate = "${base}_descifrado_${counter}$ext"
            if (candidate.lowercase() !in activeNames) return candidate
            counter++
        }
    }

    fun batchEncryptFiles(
        fileIds: Set<String>,
        onFileProgress: (String, com.example.vault.model.FileEncryptionState, String?) -> Unit = { _, _, _ -> }
    ): BatchCryptoResult {
        val succeeded = mutableListOf<String>()
        val skipped = mutableListOf<String>()
        val failed = mutableMapOf<String, String>()
        fileIds.forEach { fileId ->
            val current = runCatching { loadIndex("batch_encrypt").files.firstOrNull { it.id == fileId } }.getOrNull()
            if (current == null || current.isTrashed) {
                skipped.add(fileId)
                return@forEach
            }
            if (current.isEncrypted) {
                skipped.add(fileId)
                onFileProgress(fileId, com.example.vault.model.FileEncryptionState.ENCRYPTED, null)
                return@forEach
            }
            onFileProgress(fileId, com.example.vault.model.FileEncryptionState.ENCRYPTING, null)
            try {
                encryptExistingFile(fileId, callerContext = "ui_batch_encrypt")
                succeeded.add(fileId)
                onFileProgress(fileId, com.example.vault.model.FileEncryptionState.ENCRYPTED, null)
            } catch (t: Throwable) {
                val msg = t.message ?: "Error al cifrar archivo."
                failed[fileId] = msg
                onFileProgress(fileId, com.example.vault.model.FileEncryptionState.ERROR, msg)
            }
        }
        return BatchCryptoResult(succeeded, skipped, failed)
    }

    fun batchDecryptFiles(
        fileIds: Set<String>,
        onFileProgress: (String, com.example.vault.model.FileEncryptionState, String?) -> Unit = { _, _, _ -> }
    ): BatchCryptoResult {
        val succeeded = mutableListOf<String>()
        val skipped = mutableListOf<String>()
        val failed = mutableMapOf<String, String>()
        fileIds.forEach { fileId ->
            val current = runCatching { loadIndex("batch_decrypt").files.firstOrNull { it.id == fileId } }.getOrNull()
            if (current == null || current.isTrashed) {
                skipped.add(fileId)
                return@forEach
            }
            if (!current.isEncrypted) {
                skipped.add(fileId)
                onFileProgress(fileId, com.example.vault.model.FileEncryptionState.UNENCRYPTED, null)
                return@forEach
            }
            onFileProgress(fileId, com.example.vault.model.FileEncryptionState.DECRYPTING, null)
            try {
                val copy = decryptExistingFile(fileId, callerContext = "ui_batch_decrypt")
                succeeded.add(copy.id)
                // Original encrypted file remains intact and ENCRYPTED; new copy is UNENCRYPTED.
                onFileProgress(fileId, com.example.vault.model.FileEncryptionState.ENCRYPTED, null)
                onFileProgress(copy.id, com.example.vault.model.FileEncryptionState.UNENCRYPTED, null)
            } catch (t: Throwable) {
                val msg = t.message ?: "Error al descifrar archivo."
                failed[fileId] = msg
                onFileProgress(fileId, com.example.vault.model.FileEncryptionState.ERROR, msg)
            }
        }
        return BatchCryptoResult(succeeded, skipped, failed)
    }

    /**
     * Opens a file strictly on demand into an ephemeral temporary session inside tempDir.
     * Verifies full AES-256-GCM + SHA-256 integrity before exposing content.
     * Automatically registered in VaultLockManager so locking the vault wipes and deletes the temp copy.
     */
    fun openFileOnDemand(
        fileId: String,
        callerContext: String = "ui_preview"
    ): OnDemandFileSession {
        accessControl.requireOperation(vaultId, VaultOperation.READ, callerContext = callerContext)
        val generation = lockManager.sessionGeneration(vaultId)
        val vmk = lockManager.getActiveVmkCopy(vaultId)
        var tempFile: File? = null
        try {
            val entry = metadataManager.loadIndex(vmk).files.firstOrNull { it.id == fileId && !it.isTrashed }
                ?: throw IllegalArgumentException("Archivo no encontrado.")
            config.ensureDirectories()
            val targetTemp = File(config.tempDir, "t_${com.example.vault.crypto.CryptoConstants.generateOpaqueFileId(12)}.tmp")
            tempFile = targetTemp
            val isTempDecrypted = entry.isEncrypted
            FileOutputStream(targetTemp).use { fos ->
                exportManager.exportDecrypted(
                    entry = entry,
                    output = fos,
                    vmk = vmk,
                    isCancelled = { lockManager.sessionGeneration(vaultId) != generation }
                )
                fos.flush()
                fos.fd.sync()
            }
            val ext = entry.displayName.substringAfterLast('.', "").lowercase()
            val looksText = entry.originalMimeType.startsWith("text/") ||
                entry.originalMimeType in setOf("application/json", "application/xml", "application/javascript") ||
                ext in setOf("txt", "md", "json", "xml", "csv", "log", "yaml", "yml", "ini", "conf", "kt", "java")
            val previewText = if (looksText && targetTemp.length() <= 128L * 1024L) {
                targetTemp.readText(Charsets.UTF_8)
            } else null

            val looksImage = entry.originalMimeType.startsWith("image/") ||
                ext in setOf("jpg", "jpeg", "png", "webp", "gif", "bmp")
            val imageBitmap = if (previewText == null && looksImage && targetTemp.length() in 1L..(20L * 1024L * 1024L)) {
                decodeBoundedBitmap(targetTemp, maxDimensionPx = 1600)
            } else null

            lateinit var session: OnDemandFileSession
            session = OnDemandFileSession(
                entry = entry,
                tempFile = targetTemp,
                isTemporaryDecryptedCopy = isTempDecrypted,
                textPreview = previewText,
                isBinaryOnly = previewText == null && imageBitmap == null,
                imagePreview = imageBitmap,
                onRelease = { lockManager.unregisterCloseable(vaultId, session) }
            )
            lockManager.registerCloseable(vaultId, session)
            return session
        } catch (t: Throwable) {
            tempFile?.delete()
            throw t
        } finally {
            KeyDerivationManager.zeroize(vmk)
        }
    }

    private fun decodeBoundedBitmap(file: File, maxDimensionPx: Int): android.graphics.Bitmap? {
        return runCatching {
            val bounds = android.graphics.BitmapFactory.Options().apply { inJustDecodeBounds = true }
            android.graphics.BitmapFactory.decodeFile(file.absolutePath, bounds)
            if (bounds.outWidth <= 0 || bounds.outHeight <= 0) return@runCatching null
            var sample = 1
            while (bounds.outWidth / sample > maxDimensionPx || bounds.outHeight / sample > maxDimensionPx) {
                sample *= 2
            }
            val opts = android.graphics.BitmapFactory.Options().apply { inSampleSize = sample }
            android.graphics.BitmapFactory.decodeFile(file.absolutePath, opts)
        }.getOrNull()
    }

    /**
     * Used by DocumentsProvider createDocument() to reserve a brand-new empty entry.
     * In SECONDARY vault, this entry allows exactly ONE initial write before becoming immutable!
     */
    fun createPlaceholderFile(
        displayName: String,
        mimeType: String,
        parentFolderId: String?,
        callerContext: String = "documents_provider"
    ): VaultFileEntry = synchronized(mutationLock) {
        accessControl.requireOperation(vaultId, VaultOperation.IMPORT_NEW, callerContext = callerContext)
        val vmk = lockManager.getActiveVmkCopy(vaultId)
        try {
            val idx = metadataManager.loadIndex(vmk)
            val exists = idx.files.any {
                !it.isTrashed && it.parentFolderId == parentFolderId && it.displayName.equals(displayName, ignoreCase = true)
            }
            if (exists && vaultId == VaultId.SECONDARY) {
                throw VaultAccessDeniedException(
                    "La Segunda bóveda no permite reemplazar o sobrescribir '$displayName'."
                )
            }
            val entry = importManager.importBinaryStream(
                input = java.io.ByteArrayInputStream(ByteArray(0)),
                displayName = displayName,
                mimeType = mimeType,
                parentFolderId = parentFolderId,
                vmk = vmk
            )
            metadataManager.saveIndexAtomic(idx.copy(files = idx.files + entry), vmk)
            if (vaultId == VaultId.SECONDARY) {
                lockManager.markPendingInitialImport(vaultId, entry.id)
            }
            entry
        } finally {
            KeyDerivationManager.zeroize(vmk)
        }
    }

    fun overwriteFileContent(
        fileId: String,
        input: InputStream,
        callerContext: String = "documents_provider"
    ): VaultFileEntry = synchronized(mutationLock) {
        val isPendingImport = lockManager.hasPendingInitialImport(vaultId, fileId)
        accessControl.requireOperation(
            vaultId = vaultId,
            operation = VaultOperation.MODIFY_EXISTING_CONTENT,
            isPendingNewImport = isPendingImport,
            callerContext = callerContext
        )
        val generation = lockManager.sessionGeneration(vaultId)
        val vmk = lockManager.getActiveVmkCopy(vaultId)
        try {
            val idx = metadataManager.loadIndex(vmk)
            val existing = idx.files.firstOrNull { it.id == fileId && !it.isTrashed }
                ?: throw IllegalArgumentException("Archivo no encontrado.")
            val updatedEntry = importManager.overwriteExistingBlob(
                existing = existing,
                input = input,
                vmk = vmk,
                isCancelled = { lockManager.sessionGeneration(vaultId) != generation }
            )
            if (isPendingImport) {
                lockManager.consumePendingInitialImport(vaultId, fileId)
            }
            val updatedFiles = idx.files.map { if (it.id == fileId) updatedEntry else it }
            metadataManager.saveIndexAtomic(idx.copy(files = updatedFiles), vmk)
            updatedEntry
        } finally {
            KeyDerivationManager.zeroize(vmk)
        }
    }

    fun exportFileDecrypted(
        fileId: String,
        output: OutputStream,
        callerContext: String = "ui",
        extraCancelled: () -> Boolean = { false },
        onProgress: ((Long) -> Unit)? = null
    ) {
        accessControl.requireOperation(vaultId, VaultOperation.EXPORT, callerContext = callerContext)
        val generation = lockManager.sessionGeneration(vaultId)
        val vmk = lockManager.getActiveVmkCopy(vaultId)
        try {
            val entry = metadataManager.loadIndex(vmk).files.firstOrNull { it.id == fileId }
                ?: throw IllegalArgumentException("Archivo no encontrado.")
            exportManager.exportDecrypted(
                entry = entry,
                output = output,
                vmk = vmk,
                isCancelled = { lockManager.sessionGeneration(vaultId) != generation || extraCancelled() },
                onProgress = onProgress
            )
        } finally {
            KeyDerivationManager.zeroize(vmk)
        }
    }

    /**
     * Reads the actual raw blob bytes on disk (without decrypting) to report real container header,
     * hex preview, and Shannon entropy for honest user verification.
     */
    fun inspectBlobOnDisk(
        fileId: String,
        callerContext: String = "ui_disk_inspect"
    ): com.example.vault.security.BlobDiskInspection {
        accessControl.requireOperation(vaultId, VaultOperation.READ, callerContext = callerContext)
        val vmk = lockManager.getActiveVmkCopy(vaultId)
        try {
            val entry = metadataManager.loadIndex(vmk).files.firstOrNull { it.id == fileId }
                ?: throw IllegalArgumentException("Archivo no encontrado.")
            val blob = config.blobFile(entry.encryptedStorageName)
            return com.example.vault.security.BlobCryptoInspector.inspect(blob)
        } finally {
            KeyDerivationManager.zeroize(vmk)
        }
    }

    /**
     * Streams the exact raw stored blob file (e.g. opaque .vlt ciphertext container) directly to [output]
     * without decrypting, wrapping, or modifying a single byte.
     */
    fun exportRawBlob(
        fileId: String,
        output: OutputStream,
        callerContext: String = "ui_raw_export",
        extraCancelled: () -> Boolean = { false }
    ) {
        accessControl.requireOperation(vaultId, VaultOperation.EXPORT, callerContext = callerContext)
        val generation = lockManager.sessionGeneration(vaultId)
        val vmk = lockManager.getActiveVmkCopy(vaultId)
        try {
            val entry = metadataManager.loadIndex(vmk).files.firstOrNull { it.id == fileId }
                ?: throw IllegalArgumentException("Archivo no encontrado.")
            val blob = config.blobFile(entry.encryptedStorageName)
            if (!blob.exists()) {
                throw com.example.vault.model.CryptographicIntegrityException("El archivo físico no existe en el almacenamiento.")
            }
            blob.inputStream().use { input ->
                val buf = ByteArray(64 * 1024)
                while (true) {
                    if (lockManager.sessionGeneration(vaultId) != generation || extraCancelled()) {
                        throw InterruptedException("Exportación cancelada por bloqueo de la bóveda.")
                    }
                    val n = input.read(buf)
                    if (n <= 0) break
                    output.write(buf, 0, n)
                }
            }
            output.flush()
        } finally {
            KeyDerivationManager.zeroize(vmk)
        }
    }

    private fun appendHistory(index: VaultIndex, action: String, summary: String, success: Boolean): VaultIndex {
        val record = VaultOperationRecord(
            id = UUID.randomUUID().toString(),
            timestamp = System.currentTimeMillis(),
            action = action,
            summary = summary,
            success = success
        )
        return index.copy(operationHistory = (listOf(record) + index.operationHistory).take(100))
    }

    fun exportFileEncryptedPackage(
        fileId: String,
        output: OutputStream,
        transferPassphrase: CharArray
    ) {
        accessControl.requireOperation(vaultId, VaultOperation.EXPORT, callerContext = "ui_encrypted_export")
        val generation = lockManager.sessionGeneration(vaultId)
        val vmk = lockManager.getActiveVmkCopy(vaultId)
        try {
            val entry = metadataManager.loadIndex(vmk).files.firstOrNull { it.id == fileId }
                ?: throw IllegalArgumentException("Archivo no encontrado.")
            exportManager.exportEncryptedPackage(
                entry = entry,
                output = output,
                vmk = vmk,
                transferPassphrase = transferPassphrase,
                isCancelled = { lockManager.sessionGeneration(vaultId) != generation }
            )
        } finally {
            KeyDerivationManager.zeroize(vmk)
        }
    }

    fun importEncryptedPackage(
        input: InputStream,
        transferPassphrase: CharArray,
        parentFolderId: String?
    ): VaultFileEntry = synchronized(mutationLock) {
        accessControl.requireOperation(vaultId, VaultOperation.IMPORT_NEW, callerContext = "ui_package_import")
        val vmk = lockManager.getActiveVmkCopy(vaultId)
        try {
            val entry = exportManager.importEncryptedPackage(
                input = input,
                transferPassphrase = transferPassphrase,
                parentFolderId = parentFolderId,
                vmk = vmk,
                importManager = importManager
            )
            val idx = metadataManager.loadIndex(vmk)
            metadataManager.saveIndexAtomic(idx.copy(files = idx.files + entry), vmk)
            entry
        } finally {
            KeyDerivationManager.zeroize(vmk)
        }
    }

    fun renameFile(fileId: String, newName: String, callerContext: String = "ui") = synchronized(mutationLock) {
        accessControl.requireOperation(vaultId, VaultOperation.ORGANIZE_METADATA, callerContext = callerContext)
        val clean = newName.trim().replace("/", "_").replace("\\", "_")
        require(clean.isNotEmpty()) { "El nombre no puede estar vacío." }
        val vmk = lockManager.getActiveVmkCopy(vaultId)
        try {
            val idx = metadataManager.loadIndex(vmk)
            val updated = idx.files.map {
                if (it.id == fileId) it.copy(displayName = clean, updatedAt = System.currentTimeMillis()) else it
            }
            metadataManager.saveIndexAtomic(idx.copy(files = updated), vmk)
        } finally {
            KeyDerivationManager.zeroize(vmk)
        }
    }

    fun renameFolder(folderId: String, newName: String, callerContext: String = "ui") = synchronized(mutationLock) {
        accessControl.requireOperation(vaultId, VaultOperation.ORGANIZE_METADATA, callerContext = callerContext)
        val clean = newName.trim().replace("/", "_").replace("\\", "_")
        require(clean.isNotEmpty()) { "El nombre no puede estar vacío." }
        val vmk = lockManager.getActiveVmkCopy(vaultId)
        try {
            val idx = metadataManager.loadIndex(vmk)
            val updated = idx.folders.map {
                if (it.id == folderId) it.copy(displayName = clean, updatedAt = System.currentTimeMillis()) else it
            }
            metadataManager.saveIndexAtomic(idx.copy(folders = updated), vmk)
        } finally {
            KeyDerivationManager.zeroize(vmk)
        }
    }

    fun moveFile(fileId: String, targetFolderId: String?, callerContext: String = "ui") = synchronized(mutationLock) {
        accessControl.requireOperation(vaultId, VaultOperation.ORGANIZE_METADATA, callerContext = callerContext)
        val vmk = lockManager.getActiveVmkCopy(vaultId)
        try {
            val idx = metadataManager.loadIndex(vmk)
            val updated = idx.files.map {
                if (it.id == fileId) it.copy(parentFolderId = targetFolderId, updatedAt = System.currentTimeMillis()) else it
            }
            metadataManager.saveIndexAtomic(idx.copy(files = updated), vmk)
        } finally {
            KeyDerivationManager.zeroize(vmk)
        }
    }

    fun moveFilesToTrash(fileIds: Set<String>, callerContext: String = "ui") = synchronized(mutationLock) {
        accessControl.requireOperation(vaultId, VaultOperation.DELETE, callerContext = callerContext)
        val vmk = lockManager.getActiveVmkCopy(vaultId)
        try {
            var idx = metadataManager.loadIndex(vmk)
            fileIds.forEach { id -> idx = trashManager.moveFileToTrash(idx, id) }
            metadataManager.saveIndexAtomic(idx, vmk)
        } finally {
            KeyDerivationManager.zeroize(vmk)
        }
    }

    fun moveFolderToTrash(folderId: String, callerContext: String = "ui") = synchronized(mutationLock) {
        accessControl.requireOperation(vaultId, VaultOperation.DELETE, callerContext = callerContext)
        val vmk = lockManager.getActiveVmkCopy(vaultId)
        try {
            val idx = metadataManager.loadIndex(vmk)
            metadataManager.saveIndexAtomic(trashManager.moveFolderToTrash(idx, folderId), vmk)
        } finally {
            KeyDerivationManager.zeroize(vmk)
        }
    }

    fun restoreFilesFromTrash(fileIds: Set<String>) = synchronized(mutationLock) {
        accessControl.requireOperation(vaultId, VaultOperation.ORGANIZE_METADATA, callerContext = "trash_restore")
        val vmk = lockManager.getActiveVmkCopy(vaultId)
        try {
            var idx = metadataManager.loadIndex(vmk)
            fileIds.forEach { id -> idx = trashManager.restoreFile(idx, id) }
            metadataManager.saveIndexAtomic(idx, vmk)
        } finally {
            KeyDerivationManager.zeroize(vmk)
        }
    }

    fun restoreFolderFromTrash(folderId: String) = synchronized(mutationLock) {
        accessControl.requireOperation(vaultId, VaultOperation.ORGANIZE_METADATA, callerContext = "trash_restore")
        val vmk = lockManager.getActiveVmkCopy(vaultId)
        try {
            val idx = metadataManager.loadIndex(vmk)
            metadataManager.saveIndexAtomic(trashManager.restoreFolder(idx, folderId), vmk)
        } finally {
            KeyDerivationManager.zeroize(vmk)
        }
    }

    fun deleteFilesPermanently(fileIds: Set<String>) = synchronized(mutationLock) {
        accessControl.requireOperation(vaultId, VaultOperation.DELETE, callerContext = "trash_purge")
        val vmk = lockManager.getActiveVmkCopy(vaultId)
        try {
            val idx = metadataManager.loadIndex(vmk)
            metadataManager.saveIndexAtomic(trashManager.deleteFilesPermanently(idx, fileIds), vmk)
        } finally {
            KeyDerivationManager.zeroize(vmk)
        }
    }

    fun deleteFoldersPermanently(folderIds: Set<String>) = synchronized(mutationLock) {
        accessControl.requireOperation(vaultId, VaultOperation.DELETE, callerContext = "trash_purge")
        val vmk = lockManager.getActiveVmkCopy(vaultId)
        try {
            val idx = metadataManager.loadIndex(vmk)
            metadataManager.saveIndexAtomic(trashManager.deleteFoldersPermanently(idx, folderIds), vmk)
        } finally {
            KeyDerivationManager.zeroize(vmk)
        }
    }

    fun emptyTrash() = synchronized(mutationLock) {
        accessControl.requireOperation(vaultId, VaultOperation.DELETE, callerContext = "trash_empty")
        val vmk = lockManager.getActiveVmkCopy(vaultId)
        try {
            val idx = metadataManager.loadIndex(vmk)
            metadataManager.saveIndexAtomic(trashManager.emptyTrash(idx), vmk)
        } finally {
            KeyDerivationManager.zeroize(vmk)
        }
    }

    fun exportFullRecoveryBackup(output: OutputStream) {
        val manifest = loadManifest() ?: throw VaultNotConfiguredException(vaultId)
        backupManager.exportVaultRecoveryPackage(output, manifest)
    }

    fun importFullRecoveryBackup(
        input: InputStream,
        credential: CharArray,
        useRecoverySecret: Boolean
    ): BackupImportResult = synchronized(mutationLock) {
        val (result, vmk) = backupManager.importVaultRecoveryPackage(input, credential, useRecoverySecret)
        try {
            lockManager.unlock(vaultId, vmk)
        } finally {
            KeyDerivationManager.zeroize(vmk)
        }
        result
    }

    fun runIntegrityCheck(): VaultIntegrityResult {
        accessControl.requireOperation(vaultId, VaultOperation.READ, callerContext = "integrity_check")
        val vmk = lockManager.getActiveVmkCopy(vaultId)
        return try {
            val idx = metadataManager.loadIndex(vmk)
            integrityChecker.verifyVault(idx, vmk)
        } finally {
            KeyDerivationManager.zeroize(vmk)
        }
    }

    fun verifySingleFile(fileId: String) = run {
        accessControl.requireOperation(vaultId, VaultOperation.READ, callerContext = "single_file_verify")
        val vmk = lockManager.getActiveVmkCopy(vaultId)
        try {
            val entry = metadataManager.loadIndex(vmk).files.firstOrNull { it.id == fileId }
                ?: throw IllegalArgumentException("Archivo no encontrado.")
            integrityChecker.verifySingleFile(entry, vmk)
        } finally {
            KeyDerivationManager.zeroize(vmk)
        }
    }

    fun summary(): VaultSummary {
        val manifest = loadManifest()
        val unlocked = isUnlocked()
        var fileCount = 0
        var folderCount = 0
        var trashCount = 0
        var totalSize = 0L
        if (unlocked) {
            runCatching {
                val idx = loadIndex("summary")
                fileCount = idx.files.count { !it.isTrashed }
                folderCount = idx.folders.count { !it.isTrashed }
                trashCount = idx.files.count { it.isTrashed } + idx.folders.count { it.isTrashed }
                totalSize = idx.files.filter { !it.isTrashed }.sumOf { it.sizeBytes }
            }
        }
        return VaultSummary(
            vaultId = vaultId,
            isConfigured = manifest != null,
            isUnlocked = unlocked,
            allowModifyExisting = vaultId.allowModifyExisting,
            hasRecoveryBackup = manifest?.recoveryWrappedVmk != null && manifest.recoveryArgon2 != null,
            hasDeviceBackup = manifest?.deviceRecoveryEnabled == true &&
                manifest.deviceRecoveryWrappedVmk != null &&
                deviceRecoveryManager.hasDeviceKey(vaultId),
            lockMode = manifest?.lockMode ?: LockMode.LOCK_ON_EXIT,
            autoLockTimeoutMinutes = manifest?.autoLockTimeoutMinutes ?: 5,
            flagSecureEnabled = manifest?.flagSecureEnabled ?: false,
            keyVersion = manifest?.keyVersion ?: 0,
            vmkFingerprintShort = manifest?.vmkCheckFingerprintHex?.take(12)?.uppercase(),
            fileCount = fileCount,
            folderCount = folderCount,
            trashCount = trashCount,
            totalSizeBytes = totalSize
        )
    }
}
