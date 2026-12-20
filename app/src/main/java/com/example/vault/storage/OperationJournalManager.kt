package com.example.vault.storage

import com.example.vault.model.VaultId
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.FileOutputStream
import java.nio.charset.StandardCharsets
import java.util.UUID

enum class OperationStage {
    STARTED,
    STAGED,
    VERIFYING,
    COMMITTED,
    FAILED,
    ROLLED_BACK
}

data class JournalEntry(
    val operationId: String,
    val vaultId: VaultId,
    val type: String,
    val stage: OperationStage,
    val tempFileName: String? = null,
    val targetStorageName: String? = null,
    val timestamp: Long = System.currentTimeMillis()
)

data class JournalRecoveryReport(
    val recoveredEntries: Int,
    val tempFilesRemoved: Int,
    val manifestRestoredFromBackup: Boolean,
    val indexRestoredFromBackup: Boolean
)

/**
 * Lightweight, opaque transactional operation journal stored per vault.
 * Never records plaintext filenames, folder names, or passwords.
 * Enables deterministic recovery from interrupted writes, out-of-space errors,
 * process death, or device restarts while preserving previous valid state.
 */
class OperationJournalManager(
    private val config: VaultConfiguration
) {
    private val journalFile: File = File(config.rootDir, "journal.json")
    private val journalTempFile: File = File(config.rootDir, "journal.json.tmp")
    private val lock = Any()

    fun begin(
        type: String,
        tempFileName: String? = null,
        targetStorageName: String? = null
    ): JournalEntry = synchronized(lock) {
        config.ensureDirectories()
        val entry = JournalEntry(
            operationId = UUID.randomUUID().toString(),
            vaultId = config.vaultId,
            type = type,
            stage = OperationStage.STARTED,
            tempFileName = tempFileName,
            targetStorageName = targetStorageName
        )
        upsert(entry)
        entry
    }

    fun updateStage(
        entry: JournalEntry,
        stage: OperationStage,
        tempFileName: String? = entry.tempFileName,
        targetStorageName: String? = entry.targetStorageName
    ): JournalEntry = synchronized(lock) {
        val updated = entry.copy(
            stage = stage,
            tempFileName = tempFileName,
            targetStorageName = targetStorageName,
            timestamp = System.currentTimeMillis()
        )
        if (stage == OperationStage.COMMITTED || stage == OperationStage.ROLLED_BACK) {
            remove(entry.operationId)
        } else {
            upsert(updated)
        }
        updated
    }

    fun loadAll(): List<JournalEntry> = synchronized(lock) {
        if (!journalFile.exists()) return emptyList()
        return runCatching {
            val arr = JSONArray(journalFile.readText(StandardCharsets.UTF_8))
            buildList {
                for (i in 0 until arr.length()) {
                    val o = arr.getJSONObject(i)
                    add(
                        JournalEntry(
                            operationId = o.getString("operationId"),
                            vaultId = VaultId.valueOf(o.getString("vaultId")),
                            type = o.getString("type"),
                            stage = runCatching { OperationStage.valueOf(o.getString("stage")) }.getOrDefault(OperationStage.FAILED),
                            tempFileName = o.optString("tempFileName").takeIf { it.isNotEmpty() },
                            targetStorageName = o.optString("targetStorageName").takeIf { it.isNotEmpty() },
                            timestamp = o.getLong("timestamp")
                        )
                    )
                }
            }
        }.getOrDefault(emptyList())
    }

    fun pendingCount(): Int = loadAll().count {
        it.stage != OperationStage.COMMITTED && it.stage != OperationStage.ROLLED_BACK
    }

    /**
     * Safely rolls back incomplete operations after crash/restart without touching committed blobs.
     */
    fun recoverInterruptedOperations(): JournalRecoveryReport = synchronized(lock) {
        val entries = loadAll()
        var tempRemoved = 0
        var manifestRestored = false
        var indexRestored = false

        // 1. Restore manifest.json from .bak if missing or unreadable (empty/truncated)
        if ((!config.manifestFile.exists() || config.manifestFile.length() == 0L) &&
            config.manifestBackupFile.exists() && config.manifestBackupFile.length() > 0L
        ) {
            config.manifestBackupFile.copyTo(config.manifestFile, overwrite = true)
            manifestRestored = true
        }

        // 2. Restore index.bvx from .bak if missing or empty while backup exists
        if ((!config.indexFile.exists() || config.indexFile.length() == 0L) &&
            config.indexBackupFile.exists() && config.indexBackupFile.length() > 0L
        ) {
            config.indexBackupFile.copyTo(config.indexFile, overwrite = true)
            indexRestored = true
        }

        // 3. Clean staged temp files and uncommitted staged target blobs from incomplete operations
        entries.forEach { entry ->
            if (entry.stage != OperationStage.COMMITTED) {
                entry.tempFileName?.let { tmpName ->
                    val candidate = File(config.tempDir, tmpName)
                    if (candidate.exists() && candidate.delete()) {
                        tempRemoved++
                    }
                }
                if (entry.stage in setOf(OperationStage.STARTED, OperationStage.STAGED, OperationStage.VERIFYING) &&
                    entry.type in setOf("IMPORT_ENCRYPTED", "IMPORT_UNENCRYPTED", "ENCRYPT_FILE", "DECRYPT_COPY")
                ) {
                    entry.targetStorageName?.let { blobName ->
                        val orphan = runCatching { config.blobFile(blobName) }.getOrNull()
                        if (orphan != null && orphan.exists()) {
                            orphan.delete()
                        }
                    }
                }
            }
        }

        // Clear journal once pending entries are safely cleaned
        if (entries.isNotEmpty()) {
            saveAll(emptyList())
        }

        JournalRecoveryReport(
            recoveredEntries = entries.size,
            tempFilesRemoved = tempRemoved,
            manifestRestoredFromBackup = manifestRestored,
            indexRestoredFromBackup = indexRestored
        )
    }

    private fun upsert(entry: JournalEntry) {
        val current = loadAll().filterNot { it.operationId == entry.operationId } + entry
        saveAll(current)
    }

    private fun remove(operationId: String) {
        val remaining = loadAll().filterNot { it.operationId == operationId }
        saveAll(remaining)
    }

    private fun saveAll(entries: List<JournalEntry>) {
        config.ensureDirectories()
        val arr = JSONArray()
        entries.forEach { e ->
            arr.put(JSONObject().apply {
                put("operationId", e.operationId)
                put("vaultId", e.vaultId.name)
                put("type", e.type)
                put("stage", e.stage.name)
                if (e.tempFileName != null) put("tempFileName", e.tempFileName)
                if (e.targetStorageName != null) put("targetStorageName", e.targetStorageName)
                put("timestamp", e.timestamp)
            })
        }
        val bytes = arr.toString().toByteArray(StandardCharsets.UTF_8)
        FileOutputStream(journalTempFile).use { fos ->
            fos.write(bytes)
            fos.flush()
            fos.fd.sync()
        }
        if (journalFile.exists()) journalFile.delete()
        if (!journalTempFile.renameTo(journalFile)) {
            journalTempFile.copyTo(journalFile, overwrite = true)
            journalTempFile.delete()
        }
    }
}
