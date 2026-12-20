package com.example.vault.storage

import android.content.Context
import com.example.vault.model.Argon2Params
import com.example.vault.model.EncryptedEnvelope
import com.example.vault.model.LockMode
import com.example.vault.model.VaultId
import com.example.vault.model.VaultManifest
import org.json.JSONObject
import java.io.File
import java.io.FileOutputStream
import java.nio.charset.StandardCharsets

/**
 * Isolated filesystem layout and atomic JSON manifest persistence for a single vault.
 * No plaintext filenames, folder structures, or passwords are ever stored here.
 */
class VaultConfiguration(
    private val context: Context,
    val vaultId: VaultId
) {
    val rootDir: File = File(context.filesDir, "vaults/${vaultId.dirName}")
    val blobsDir: File = File(rootDir, "blobs")
    val tempDir: File = File(rootDir, "temp")
    val manifestFile: File = File(rootDir, "manifest.json")
    val manifestBackupFile: File = File(rootDir, "manifest.json.bak")
    val indexFile: File = File(rootDir, "index.bvx")
    val indexBackupFile: File = File(rootDir, "index.bvx.bak")

    fun ensureDirectories() {
        if (!rootDir.exists()) rootDir.mkdirs()
        if (!blobsDir.exists()) blobsDir.mkdirs()
        if (!tempDir.exists()) tempDir.mkdirs()
    }

    fun isConfigured(): Boolean = manifestFile.exists() && manifestFile.length() > 0L

    fun blobFile(encryptedStorageName: String): File {
        require(!encryptedStorageName.contains("/") && !encryptedStorageName.contains("\\") && !encryptedStorageName.contains("..")) {
            "Nombre de almacenamiento inválido."
        }
        return File(blobsDir, encryptedStorageName)
    }

    fun cleanTempDirectory(): Int {
        if (!tempDir.exists()) return 0
        var removed = 0
        tempDir.listFiles()?.forEach { file ->
            if (file.deleteRecursively()) removed++
        }
        return removed
    }

    fun countTempFiles(): Int {
        if (!tempDir.exists()) return 0
        return tempDir.listFiles()?.size ?: 0
    }

    fun saveManifestAtomic(manifest: VaultManifest) {
        ensureDirectories()
        val json = serializeManifest(manifest).toByteArray(StandardCharsets.UTF_8)
        val tmp = File(tempDir, "manifest.${System.nanoTime()}.tmp")
        try {
            FileOutputStream(tmp).use { fos ->
                fos.write(json)
                fos.flush()
                fos.fd.sync()
            }
            if (manifestFile.exists()) {
                manifestFile.copyTo(manifestBackupFile, overwrite = true)
            }
            if (manifestFile.exists() && !manifestFile.delete()) {
                throw IllegalStateException("No se pudo actualizar el manifiesto de la bóveda.")
            }
            if (!tmp.renameTo(manifestFile)) {
                tmp.copyTo(manifestFile, overwrite = true)
                tmp.delete()
            }
        } catch (t: Throwable) {
            tmp.delete()
            throw t
        }
    }

    fun restoreManifestBackup(): Boolean {
        return if (manifestBackupFile.exists() && manifestBackupFile.length() > 0L) {
            manifestBackupFile.copyTo(manifestFile, overwrite = true)
            true
        } else {
            false
        }
    }

    fun loadManifest(): VaultManifest? {
        if (!manifestFile.exists()) return null
        val text = manifestFile.readText(StandardCharsets.UTF_8)
        return deserializeManifest(text)
    }

    companion object {
        fun serializeManifest(m: VaultManifest): String {
            val obj = JSONObject()
            obj.put("formatVersion", m.formatVersion)
            obj.put("vaultId", m.vaultId.name)
            obj.put("createdAt", m.createdAt)
            obj.put("updatedAt", m.updatedAt)
            obj.put("keyVersion", m.keyVersion)
            obj.put("allowModifyExisting", m.allowModifyExisting)
            obj.put("masterArgon2", encodeArgon2(m.masterArgon2))
            obj.put("masterWrappedVmk", encodeEnvelope(m.masterWrappedVmk))
            m.recoveryArgon2?.let { obj.put("recoveryArgon2", encodeArgon2(it)) }
            m.recoveryWrappedVmk?.let { obj.put("recoveryWrappedVmk", encodeEnvelope(it)) }
            m.deviceRecoveryWrappedVmk?.let { obj.put("deviceRecoveryWrappedVmk", encodeEnvelope(it)) }
            obj.put("deviceRecoveryEnabled", m.deviceRecoveryEnabled)
            m.deviceKeystoreAlias?.let { obj.put("deviceKeystoreAlias", it) }
            obj.put("vmkCheckFingerprintHex", m.vmkCheckFingerprintHex)
            obj.put("lockMode", m.lockMode.name)
            obj.put("autoLockTimeoutMinutes", m.autoLockTimeoutMinutes)
            obj.put("flagSecureEnabled", m.flagSecureEnabled)
            return obj.toString(2)
        }

        fun deserializeManifest(json: String): VaultManifest {
            val obj = JSONObject(json)
            val vaultId = VaultId.valueOf(obj.getString("vaultId"))
            return VaultManifest(
                formatVersion = obj.optInt("formatVersion", 1),
                vaultId = vaultId,
                createdAt = obj.getLong("createdAt"),
                updatedAt = obj.getLong("updatedAt"),
                keyVersion = obj.optInt("keyVersion", 1),
                allowModifyExisting = if (vaultId == VaultId.SECONDARY) false else obj.optBoolean("allowModifyExisting", true),
                masterArgon2 = decodeArgon2(obj.getJSONObject("masterArgon2")),
                masterWrappedVmk = decodeEnvelope(obj.getJSONObject("masterWrappedVmk")),
                recoveryArgon2 = obj.optJSONObject("recoveryArgon2")?.let { decodeArgon2(it) },
                recoveryWrappedVmk = obj.optJSONObject("recoveryWrappedVmk")?.let { decodeEnvelope(it) },
                deviceRecoveryWrappedVmk = obj.optJSONObject("deviceRecoveryWrappedVmk")?.let { decodeEnvelope(it) },
                deviceRecoveryEnabled = obj.optBoolean("deviceRecoveryEnabled", false),
                deviceKeystoreAlias = obj.optString("deviceKeystoreAlias").takeIf { it.isNotEmpty() },
                vmkCheckFingerprintHex = obj.getString("vmkCheckFingerprintHex"),
                lockMode = runCatching { LockMode.valueOf(obj.getString("lockMode")) }.getOrDefault(LockMode.LOCK_ON_EXIT),
                autoLockTimeoutMinutes = obj.optInt("autoLockTimeoutMinutes", 5).coerceIn(1, 120),
                flagSecureEnabled = obj.optBoolean("flagSecureEnabled", false)
            )
        }

        private fun encodeArgon2(p: Argon2Params): JSONObject = JSONObject().apply {
            put("memoryKiB", p.memoryKiB)
            put("iterations", p.iterations)
            put("parallelism", p.parallelism)
            put("saltBase64", p.saltBase64)
        }

        private fun decodeArgon2(o: JSONObject): Argon2Params = Argon2Params(
            memoryKiB = o.getInt("memoryKiB"),
            iterations = o.getInt("iterations"),
            parallelism = o.getInt("parallelism"),
            saltBase64 = o.getString("saltBase64")
        )

        private fun encodeEnvelope(e: EncryptedEnvelope): JSONObject = JSONObject().apply {
            put("nonceBase64", e.nonceBase64)
            put("ciphertextWithTagBase64", e.ciphertextWithTagBase64)
        }

        private fun decodeEnvelope(o: JSONObject): EncryptedEnvelope = EncryptedEnvelope(
            nonceBase64 = o.getString("nonceBase64"),
            ciphertextWithTagBase64 = o.getString("ciphertextWithTagBase64")
        )
    }
}
