package com.example.vault.security

import com.example.vault.crypto.DecryptionEngine
import com.example.vault.crypto.FileKeyManager
import com.example.vault.crypto.KeyDerivationManager
import com.example.vault.model.VaultFileEntry
import com.example.vault.model.VaultIndex
import com.example.vault.storage.VaultConfiguration

data class FileIntegrityStatus(
    val fileId: String,
    val displayName: String,
    val isHealthy: Boolean,
    val message: String
)

data class VaultIntegrityResult(
    val checkedCount: Int,
    val healthyCount: Int,
    val corrupted: List<FileIntegrityStatus>,
    val orphanBlobNames: List<String>,
    val tempFilesCount: Int
)

/**
 * Read-only cryptographic integrity verifier.
 * NEVER modifies, repairs, or deletes user files automatically.
 */
class VaultIntegrityChecker(
    private val config: VaultConfiguration
) {
    fun verifySingleFile(entry: VaultFileEntry, vmk: ByteArray): FileIntegrityStatus {
        val blob = config.blobFile(entry.encryptedStorageName)
        if (!blob.exists()) {
            return FileIntegrityStatus(entry.id, entry.displayName, false, "Archivo ausente en el almacenamiento.")
        }
        val detectedVersion = DecryptionEngine.detectContainerFormatVersion(blob)
        if (!entry.isEncrypted) {
            if (detectedVersion != null) {
                return FileIntegrityStatus(
                    entry.id,
                    entry.displayName,
                    false,
                    "Inconsistencia: el archivo figura sin cifrar pero contiene cabecera cifrada BVD$detectedVersion."
                )
            }
            return try {
                val digest = com.example.vault.crypto.CryptoConstants.bytesToHex(sha256File(blob))
                if (digest.equals(entry.plaintextSha256Hex, ignoreCase = true)) {
                    FileIntegrityStatus(entry.id, entry.displayName, true, "Sin cifrar · Integridad SHA-256 verificada.")
                } else {
                    FileIntegrityStatus(entry.id, entry.displayName, false, "El archivo sin cifrar fue alterado (SHA-256 distinto).")
                }
            } catch (t: Throwable) {
                FileIntegrityStatus(entry.id, entry.displayName, false, t.message ?: "Error al verificar archivo sin cifrar.")
            }
        }
        if (detectedVersion == null) {
            return FileIntegrityStatus(
                entry.id,
                entry.displayName,
                false,
                "Formato inválido: el archivo no posee cabecera cifrada auténtica (no se confía solo en la extensión)."
            )
        }
        val fileKey = try {
            FileKeyManager.unwrapFileKey(vmk, entry.wrappedFileKey, config.vaultId, entry.id)
        } catch (t: Throwable) {
            return FileIntegrityStatus(entry.id, entry.displayName, false, "Clave individual inválida o dañada.")
        }
        return try {
            DecryptionEngine.verifyFileIntegrity(
                encryptedFile = blob,
                fileKey = fileKey,
                fileId = entry.id,
                expectedSha256Hex = entry.plaintextSha256Hex,
                expectedBaseNonceBase64 = entry.fileBaseNonceBase64
            )
            FileIntegrityStatus(entry.id, entry.displayName, true, "Autenticidad AES-256-GCM (BVD$detectedVersion) y SHA-256 verificadas.")
        } catch (t: Throwable) {
            FileIntegrityStatus(entry.id, entry.displayName, false, t.message ?: "Error de integridad criptográfica.")
        } finally {
            KeyDerivationManager.zeroize(fileKey)
        }
    }

    private fun sha256File(file: java.io.File): ByteArray {
        val md = java.security.MessageDigest.getInstance("SHA-256")
        file.inputStream().use { input ->
            val buf = ByteArray(64 * 1024)
            while (true) {
                val n = input.read(buf)
                if (n <= 0) break
                md.update(buf, 0, n)
            }
        }
        return md.digest()
    }

    fun verifyVault(index: VaultIndex, vmk: ByteArray): VaultIntegrityResult {
        val corrupted = mutableListOf<FileIntegrityStatus>()
        var healthy = 0
        index.files.forEach { file ->
            val status = verifySingleFile(file, vmk)
            if (status.isHealthy) healthy++ else corrupted.add(status)
        }
        val referenced = index.files.map { it.encryptedStorageName }.toSet()
        val orphans = config.blobsDir.listFiles()
            ?.filter {
                it.isFile &&
                    (it.name.endsWith(".vlt") || it.name.endsWith(".bvd") || it.name.endsWith(".raw")) &&
                    it.name !in referenced
            }
            ?.map { it.name }
            ?: emptyList()

        return VaultIntegrityResult(
            checkedCount = index.files.size,
            healthyCount = healthy,
            corrupted = corrupted,
            orphanBlobNames = orphans,
            tempFilesCount = config.countTempFiles()
        )
    }
}
