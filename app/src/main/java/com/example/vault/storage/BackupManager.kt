package com.example.vault.storage

import com.example.vault.crypto.CryptoConstants
import com.example.vault.crypto.DecryptionEngine
import com.example.vault.crypto.FileKeyManager
import com.example.vault.crypto.KeyDerivationManager
import com.example.vault.crypto.MasterKeyManager
import com.example.vault.crypto.RecoveryManager
import com.example.vault.model.CryptographicIntegrityException
import com.example.vault.model.VaultId
import com.example.vault.model.VaultManifest
import com.example.vault.model.VaultRecoveryException
import org.json.JSONObject
import java.io.BufferedInputStream
import java.io.BufferedOutputStream
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.InputStream
import java.io.OutputStream
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.util.zip.ZipEntry
import java.util.zip.ZipInputStream
import java.util.zip.ZipOutputStream

data class BackupImportResult(
    val vaultId: VaultId,
    val filesRestored: Int,
    val filesVerified: Int,
    val requiresNewDeviceBackupSetup: Boolean
)

/**
 * Exports and imports full encrypted vault recovery packages (.bvdbackup) for changing phones.
 * Strips the device-bound Android Keystore backup slot (non-transferable by design)
 * and never includes plaintext passwords.
 */
class BackupManager(
    private val config: VaultConfiguration,
    private val metadataManager: FileMetadataManager
) {
    fun exportVaultRecoveryPackage(
        output: OutputStream,
        manifest: VaultManifest
    ) {
        // Never claim the device-bound Keystore slot is transferable!
        val portableManifest = manifest.copy(
            deviceRecoveryWrappedVmk = null,
            deviceRecoveryEnabled = false,
            deviceKeystoreAlias = null
        )
        val manifestBytes = VaultConfiguration.serializeManifest(portableManifest)
            .toByteArray(StandardCharsets.UTF_8)

        val checksums = JSONObject()
        val digestMap = linkedMapOf<String, String>()
        digestMap["manifest.json"] = CryptoConstants.sha256Hex(manifestBytes)

        val blobFiles = config.blobsDir.listFiles()
            ?.filter {
                it.isFile && (it.name.endsWith(".vlt") || it.name.endsWith(".bvd") || it.name.endsWith(".raw"))
            }
            ?.sortedBy { it.name }
            ?: emptyList()

        ZipOutputStream(BufferedOutputStream(output)).use { zos ->
            // 1. Portable manifest (without Android Keystore slot)
            writeZipEntry(zos, "manifest.json", manifestBytes)

            // 2. Encrypted index.bvx
            if (config.indexFile.exists()) {
                val idxHash = writeZipFileStreaming(zos, "index.bvx", config.indexFile)
                digestMap["index.bvx"] = idxHash
            }

            // 3. All encrypted blob files
            blobFiles.forEach { blob ->
                val path = "blobs/${blob.name}"
                val hash = writeZipFileStreaming(zos, path, blob)
                digestMap[path] = hash
            }

            // 4. Integrity manifest over all entries
            digestMap.forEach { (k, v) -> checksums.put(k, v) }
            val integrityObj = JSONObject().apply {
                put("format", "BOVEDA_TRANSFER_PACKAGE")
                put("version", 1)
                put("vaultId", manifest.vaultId.name)
                put("createdAt", System.currentTimeMillis())
                put("includesDeviceKeystoreBackup", false)
                put("entries", checksums)
            }
            writeZipEntry(zos, "integrity.json", integrityObj.toString(2).toByteArray(StandardCharsets.UTF_8))
        }
    }

    /**
     * Imports a full encrypted recovery package into this vault using either the master password
     * or Backup #1 recovery secret. Verifies package integrity AND verifies every restored file
     * can be decrypted before committing!
     */
    fun importVaultRecoveryPackage(
        input: InputStream,
        credential: CharArray,
        useRecoverySecret: Boolean
    ): Pair<BackupImportResult, ByteArray> {
        config.ensureDirectories()
        val stagingDir = File(config.tempDir, "r_${CryptoConstants.generateOpaqueFileId(8)}").apply { mkdirs() }
        val stagingBlobs = File(stagingDir, "blobs").apply { mkdirs() }
        try {
            // 1. Extract safely with zip-slip protection
            val extractedDigests = mutableMapOf<String, String>()
            var integrityJson: JSONObject? = null
            ZipInputStream(BufferedInputStream(input)).use { zis ->
                var entry: ZipEntry? = zis.nextEntry
                while (entry != null) {
                    val name = entry.name
                    if (name.contains("..") || name.startsWith("/") || name.contains("\\")) {
                        throw CryptographicIntegrityException("El paquete de recuperación contiene rutas inseguras.")
                    }
                    when {
                        name == "manifest.json" || name == "index.bvx" || name == "integrity.json" -> {
                            val outFile = File(stagingDir, name)
                            val hash = copyAndHash(zis, outFile)
                            if (name == "integrity.json") {
                                integrityJson = JSONObject(outFile.readText(StandardCharsets.UTF_8))
                            } else {
                                extractedDigests[name] = hash
                            }
                        }
                        name.startsWith("blobs/") && (name.endsWith(".vlt") || name.endsWith(".bvd") || name.endsWith(".raw")) -> {
                            val fileName = name.removePrefix("blobs/")
                            if (fileName.contains("/")) {
                                throw CryptographicIntegrityException("Estructura inválida de blobs en el respaldo.")
                            }
                            val outFile = File(stagingBlobs, fileName)
                            val hash = copyAndHash(zis, outFile)
                            extractedDigests[name] = hash
                        }
                    }
                    zis.closeEntry()
                    entry = zis.nextEntry
                }
            }

            // 2. Verify package integrity checksums
            val integrity = integrityJson
                ?: throw CryptographicIntegrityException("Falta integrity.json en el paquete de recuperación.")
            val expectedEntries = integrity.getJSONObject("entries")
            val keys = expectedEntries.keys()
            while (keys.hasNext()) {
                val k = keys.next()
                val expectedHash = expectedEntries.getString(k)
                val actualHash = extractedDigests[k]
                    ?: throw CryptographicIntegrityException("Falta el elemento '$k' en el paquete de recuperación.")
                if (!expectedHash.equals(actualHash, ignoreCase = true)) {
                    throw CryptographicIntegrityException("La verificación de integridad falló en '$k'.")
                }
            }

            // 3. Load portable manifest and verify user credentials
            val manifestFile = File(stagingDir, "manifest.json")
            if (!manifestFile.exists()) {
                throw CryptographicIntegrityException("Falta manifest.json en el paquete de recuperación.")
            }
            val importedManifest = VaultConfiguration.deserializeManifest(
                manifestFile.readText(StandardCharsets.UTF_8)
            ).copy(
                vaultId = config.vaultId,
                allowModifyExisting = config.vaultId.allowModifyExisting,
                deviceRecoveryWrappedVmk = null,
                deviceRecoveryEnabled = false,
                deviceKeystoreAlias = null
            )

            // Wait: if original package was from a different VaultId, verify VMK using original AAD then re-wrap!
            val rawManifest = VaultConfiguration.deserializeManifest(manifestFile.readText(StandardCharsets.UTF_8))
            val vmk = if (useRecoverySecret) {
                RecoveryManager.unwrapVmkWithRecoverySecret(rawManifest, credential)
            } else {
                MasterKeyManager.unwrapVmkWithMasterPassword(credential, rawManifest)
            }

            // 4. Verify encrypted index decrypts cleanly (using source vaultId AAD)
            val stagedIndexFile = File(stagingDir, "index.bvx")
            val sourceConfig = VaultConfigurationStubIndexLoader(rawManifest.vaultId, stagedIndexFile)
            val recoveredIndex = sourceConfig.load(vmk)

            // 5. Verify every file blob decrypts and matches SHA-256
            var verifiedCount = 0
            recoveredIndex.files.forEach { fileEntry ->
                val blob = File(stagingBlobs, fileEntry.encryptedStorageName)
                if (!blob.exists()) {
                    KeyDerivationManager.zeroize(vmk)
                    throw CryptographicIntegrityException("Falta el bloque cifrado de '${fileEntry.displayName}'.")
                }
                if (!fileEntry.isEncrypted) {
                    if (DecryptionEngine.hasEncryptedContainerHeader(blob)) {
                        KeyDerivationManager.zeroize(vmk)
                        throw CryptographicIntegrityException("Inconsistencia de cabecera en '${fileEntry.displayName}'.")
                    }
                    val actualHash = CryptoConstants.sha256Hex(blob.readBytes())
                    if (!actualHash.equals(fileEntry.plaintextSha256Hex, ignoreCase = true)) {
                        KeyDerivationManager.zeroize(vmk)
                        throw CryptographicIntegrityException("Integridad SHA-256 inválida en '${fileEntry.displayName}'.")
                    }
                    verifiedCount++
                } else {
                    val fileKey = FileKeyManager.unwrapFileKey(vmk, fileEntry.wrappedFileKey, rawManifest.vaultId, fileEntry.id)
                    try {
                        DecryptionEngine.verifyFileIntegrity(
                            encryptedFile = blob,
                            fileKey = fileKey,
                            fileId = fileEntry.id,
                            expectedSha256Hex = fileEntry.plaintextSha256Hex,
                            expectedBaseNonceBase64 = fileEntry.fileBaseNonceBase64
                        )
                        verifiedCount++
                    } finally {
                        KeyDerivationManager.zeroize(fileKey)
                    }
                }
            }

            // 6. Commit atomically into this vault (re-wrapping keys for target vaultId if needed)
            val normalizedManifest = if (rawManifest.vaultId == config.vaultId) {
                importedManifest
            } else {
                // Re-wrap master VMK under target vaultId AAD
                val kek = KeyDerivationManager.deriveKey(credential, rawManifest.masterArgon2)
                try {
                    if (!useRecoverySecret) {
                        importedManifest.copy(
                            masterWrappedVmk = MasterKeyManager.wrapVmkWithMasterKek(kek, vmk, config.vaultId),
                            recoveryArgon2 = null,
                            recoveryWrappedVmk = null
                        )
                    } else {
                        throw VaultRecoveryException(
                            "Restaura este paquete en la '${rawManifest.vaultId.title}' para preservar su aislamiento."
                        )
                    }
                } finally {
                    KeyDerivationManager.zeroize(kek)
                }
            }

            // Clear old blobs only after everything verified!
            config.blobsDir.listFiles()?.forEach { it.delete() }
            stagingBlobs.listFiles()?.forEach { blob ->
                blob.copyTo(config.blobFile(blob.name), overwrite = true)
            }
            config.saveManifestAtomic(normalizedManifest)
            metadataManager.saveIndexAtomic(recoveredIndex, vmk)

            return BackupImportResult(
                vaultId = config.vaultId,
                filesRestored = recoveredIndex.files.size,
                filesVerified = verifiedCount,
                requiresNewDeviceBackupSetup = true
            ) to vmk
        } finally {
            stagingDir.deleteRecursively()
        }
    }

    private fun writeZipEntry(zos: ZipOutputStream, name: String, bytes: ByteArray) {
        zos.putNextEntry(ZipEntry(name))
        zos.write(bytes)
        zos.closeEntry()
    }

    private fun writeZipFileStreaming(zos: ZipOutputStream, name: String, file: File): String {
        val digest = MessageDigest.getInstance("SHA-256")
        val buffer = ByteArray(64 * 1024)
        zos.putNextEntry(ZipEntry(name))
        FileInputStream(file).use { fis ->
            var read = fis.read(buffer)
            while (read > 0) {
                digest.update(buffer, 0, read)
                zos.write(buffer, 0, read)
                read = fis.read(buffer)
            }
        }
        zos.closeEntry()
        return CryptoConstants.bytesToHex(digest.digest())
    }

    private fun copyAndHash(input: InputStream, output: File): String {
        val digest = MessageDigest.getInstance("SHA-256")
        val buffer = ByteArray(64 * 1024)
        FileOutputStream(output).use { fos ->
            var read = input.read(buffer)
            while (read > 0) {
                digest.update(buffer, 0, read)
                fos.write(buffer, 0, read)
                read = input.read(buffer)
            }
            fos.fd.sync()
        }
        return CryptoConstants.bytesToHex(digest.digest())
    }

    private class VaultConfigurationStubIndexLoader(
        private val vaultId: VaultId,
        private val indexFile: File
    ) {
        fun load(vmk: ByteArray): com.example.vault.model.VaultIndex {
            if (!indexFile.exists()) return com.example.vault.model.VaultIndex()
            val obj = JSONObject(indexFile.readText(StandardCharsets.UTF_8))
            val env = com.example.vault.model.EncryptedEnvelope(
                nonceBase64 = obj.getString("nonceBase64"),
                ciphertextWithTagBase64 = obj.getString("ciphertextWithTagBase64")
            )
            val aad = "VAULT_INDEX_V1|${vaultId.name}".toByteArray(StandardCharsets.UTF_8)
            val plaintext = DecryptionEngine.decryptBytes(vmk, env, aad)
            return try {
                FileMetadataManager.deserializeIndex(String(plaintext, StandardCharsets.UTF_8))
            } finally {
                plaintext.fill(0)
            }
        }
    }
}
