package com.example.vault.storage

import com.example.vault.crypto.DecryptionEngine
import com.example.vault.crypto.EncryptionEngine
import com.example.vault.model.CryptographicIntegrityException
import com.example.vault.model.EncryptedEnvelope
import com.example.vault.model.FileCategory
import com.example.vault.model.VaultFileEntry
import com.example.vault.model.VaultFolderEntry
import com.example.vault.model.VaultIndex
import com.example.vault.model.VaultOperationRecord
import org.json.JSONArray
import org.json.JSONObject
import java.io.FileOutputStream
import java.nio.charset.StandardCharsets

/**
 * Encrypts and stores the entire vault metadata index (file names, folder names, directory tree,
 * MIME types, thumbnails references, search history, operation history, trash state, and wrapped
 * per-file keys) inside a single AES-256-GCM authenticated blob (index.bvx).
 * Decrypted structures live strictly in volatile memory while unlocked.
 */
class FileMetadataManager(
    private val config: VaultConfiguration
) {
    private fun indexAad(): ByteArray =
        "VAULT_INDEX_V1|${config.vaultId.name}".toByteArray(StandardCharsets.UTF_8)

    fun saveIndexAtomic(index: VaultIndex, vmk: ByteArray) {
        config.ensureDirectories()
        val plaintext = serializeIndex(index.copy(updatedAt = System.currentTimeMillis()))
            .toByteArray(StandardCharsets.UTF_8)
        val envelope = EncryptionEngine.encryptBytes(vmk, plaintext, indexAad())
        val payload = JSONObject().apply {
            put("v", 2)
            put("nonceBase64", envelope.nonceBase64)
            put("ciphertextWithTagBase64", envelope.ciphertextWithTagBase64)
        }.toString().toByteArray(StandardCharsets.UTF_8)

        val tmp = java.io.File(config.tempDir, "t_${com.example.vault.crypto.CryptoConstants.generateOpaqueFileId(8)}.tmp")
        try {
            FileOutputStream(tmp).use { fos ->
                fos.write(payload)
                fos.flush()
                fos.fd.sync()
            }
            if (config.indexFile.exists()) {
                config.indexFile.copyTo(config.indexBackupFile, overwrite = true)
            }
            if (config.indexFile.exists() && !config.indexFile.delete()) {
                throw IllegalStateException("No se pudo actualizar el índice cifrado.")
            }
            if (!tmp.renameTo(config.indexFile)) {
                tmp.copyTo(config.indexFile, overwrite = true)
                tmp.delete()
            }
        } catch (t: Throwable) {
            tmp.delete()
            throw t
        } finally {
            plaintext.fill(0)
        }
    }

    fun loadIndex(vmk: ByteArray): VaultIndex {
        if (!config.indexFile.exists()) {
            return VaultIndex()
        }
        val raw = config.indexFile.readText(StandardCharsets.UTF_8)
        val obj = try {
            JSONObject(raw)
        } catch (e: Exception) {
            throw CryptographicIntegrityException("El contenedor del índice cifrado está corrupto.", e)
        }
        val envelope = EncryptedEnvelope(
            nonceBase64 = obj.getString("nonceBase64"),
            ciphertextWithTagBase64 = obj.getString("ciphertextWithTagBase64")
        )
        val plaintext = DecryptionEngine.decryptBytes(vmk, envelope, indexAad())
        return try {
            deserializeIndex(String(plaintext, StandardCharsets.UTF_8))
        } finally {
            plaintext.fill(0)
        }
    }

    companion object {
        private const val MAX_HISTORY_ENTRIES = 100

        fun serializeIndex(index: VaultIndex): String {
            val root = JSONObject()
            root.put("version", index.version)
            root.put("updatedAt", index.updatedAt)

            val foldersArr = JSONArray()
            index.folders.forEach { f ->
                foldersArr.put(JSONObject().apply {
                    put("id", f.id)
                    if (f.parentFolderId != null) put("parentFolderId", f.parentFolderId)
                    put("displayName", f.displayName)
                    put("createdAt", f.createdAt)
                    put("updatedAt", f.updatedAt)
                    put("isTrashed", f.isTrashed)
                    if (f.trashedAt != null) put("trashedAt", f.trashedAt)
                    if (f.originalParentId != null) put("originalParentId", f.originalParentId)
                })
            }
            root.put("folders", foldersArr)

            val filesArr = JSONArray()
            index.files.forEach { f ->
                filesArr.put(JSONObject().apply {
                    put("id", f.id)
                    if (f.parentFolderId != null) put("parentFolderId", f.parentFolderId)
                    put("displayName", f.displayName)
                    put("originalMimeType", f.originalMimeType)
                    put("category", f.category.name)
                    put("sizeBytes", f.sizeBytes)
                    put("encryptedChunkCount", f.encryptedChunkCount)
                    put("chunkSizeBytes", f.chunkSizeBytes)
                    put("encryptedStorageName", f.encryptedStorageName)
                    put("wrappedFileKey", JSONObject().apply {
                        put("nonceBase64", f.wrappedFileKey.nonceBase64)
                        put("ciphertextWithTagBase64", f.wrappedFileKey.ciphertextWithTagBase64)
                    })
                    put("fileBaseNonceBase64", f.fileBaseNonceBase64)
                    put("plaintextSha256Hex", f.plaintextSha256Hex)
                    put("createdAt", f.createdAt)
                    put("updatedAt", f.updatedAt)
                    put("isTrashed", f.isTrashed)
                    if (f.trashedAt != null) put("trashedAt", f.trashedAt)
                    if (f.originalParentId != null) put("originalParentId", f.originalParentId)
                    put("isEncrypted", f.isEncrypted)
                })
            }
            root.put("files", filesArr)

            val searchesArr = JSONArray()
            index.recentSearches.take(15).forEach { searchesArr.put(it) }
            root.put("recentSearches", searchesArr)

            val historyArr = JSONArray()
            index.operationHistory.take(MAX_HISTORY_ENTRIES).forEach { rec ->
                historyArr.put(JSONObject().apply {
                    put("id", rec.id)
                    put("timestamp", rec.timestamp)
                    put("action", rec.action)
                    put("summary", rec.summary)
                    put("success", rec.success)
                })
            }
            root.put("operationHistory", historyArr)

            val thumbsObj = JSONObject()
            index.encryptedThumbnailRefs.forEach { (k, v) -> thumbsObj.put(k, v) }
            root.put("encryptedThumbnailRefs", thumbsObj)

            return root.toString()
        }

        fun deserializeIndex(json: String): VaultIndex {
            val root = JSONObject(json)
            val folders = mutableListOf<VaultFolderEntry>()
            val foldersArr = root.optJSONArray("folders") ?: JSONArray()
            for (i in 0 until foldersArr.length()) {
                val o = foldersArr.getJSONObject(i)
                folders.add(
                    VaultFolderEntry(
                        id = o.getString("id"),
                        parentFolderId = o.optString("parentFolderId").takeIf { it.isNotEmpty() },
                        displayName = o.getString("displayName"),
                        createdAt = o.getLong("createdAt"),
                        updatedAt = o.getLong("updatedAt"),
                        isTrashed = o.optBoolean("isTrashed", false),
                        trashedAt = if (o.has("trashedAt")) o.getLong("trashedAt") else null,
                        originalParentId = o.optString("originalParentId").takeIf { it.isNotEmpty() }
                    )
                )
            }

            val files = mutableListOf<VaultFileEntry>()
            val filesArr = root.optJSONArray("files") ?: JSONArray()
            for (i in 0 until filesArr.length()) {
                val o = filesArr.getJSONObject(i)
                val wObj = o.getJSONObject("wrappedFileKey")
                files.add(
                    VaultFileEntry(
                        id = o.getString("id"),
                        parentFolderId = o.optString("parentFolderId").takeIf { it.isNotEmpty() },
                        displayName = o.getString("displayName"),
                        originalMimeType = o.getString("originalMimeType"),
                        category = runCatching { FileCategory.valueOf(o.getString("category")) }.getOrDefault(FileCategory.OTHER),
                        sizeBytes = o.getLong("sizeBytes"),
                        encryptedChunkCount = o.getInt("encryptedChunkCount"),
                        chunkSizeBytes = o.getInt("chunkSizeBytes"),
                        encryptedStorageName = o.getString("encryptedStorageName"),
                        wrappedFileKey = EncryptedEnvelope(
                            nonceBase64 = wObj.getString("nonceBase64"),
                            ciphertextWithTagBase64 = wObj.getString("ciphertextWithTagBase64")
                        ),
                        fileBaseNonceBase64 = o.getString("fileBaseNonceBase64"),
                        plaintextSha256Hex = o.getString("plaintextSha256Hex"),
                        createdAt = o.getLong("createdAt"),
                        updatedAt = o.getLong("updatedAt"),
                        isTrashed = o.optBoolean("isTrashed", false),
                        trashedAt = if (o.has("trashedAt")) o.getLong("trashedAt") else null,
                        originalParentId = o.optString("originalParentId").takeIf { it.isNotEmpty() },
                        isEncrypted = o.optBoolean("isEncrypted", true)
                    )
                )
            }

            val searches = mutableListOf<String>()
            val searchesArr = root.optJSONArray("recentSearches") ?: JSONArray()
            for (i in 0 until searchesArr.length()) {
                searches.add(searchesArr.getString(i))
            }

            val history = mutableListOf<VaultOperationRecord>()
            val historyArr = root.optJSONArray("operationHistory") ?: JSONArray()
            for (i in 0 until historyArr.length()) {
                val o = historyArr.getJSONObject(i)
                history.add(
                    VaultOperationRecord(
                        id = o.getString("id"),
                        timestamp = o.getLong("timestamp"),
                        action = o.getString("action"),
                        summary = o.getString("summary"),
                        success = o.optBoolean("success", true)
                    )
                )
            }

            val thumbs = mutableMapOf<String, String>()
            root.optJSONObject("encryptedThumbnailRefs")?.let { tObj ->
                val keys = tObj.keys()
                while (keys.hasNext()) {
                    val k = keys.next()
                    thumbs[k] = tObj.getString(k)
                }
            }

            return VaultIndex(
                version = root.optInt("version", 1),
                updatedAt = root.optLong("updatedAt", System.currentTimeMillis()),
                folders = folders,
                files = files,
                recentSearches = searches,
                operationHistory = history,
                encryptedThumbnailRefs = thumbs
            )
        }
    }
}
