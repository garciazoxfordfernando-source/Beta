package com.example.vault.storage

import com.example.vault.model.VaultIndex

/**
 * Per-vault private encrypted trash.
 * Items moved to trash remain fully encrypted on disk with their original opaque .bvd blob.
 * Permanent deletion removes both metadata, wrapped file keys, and encrypted blob files.
 */
class PrivateTrashManager(
    private val config: VaultConfiguration
) {
    fun moveFileToTrash(index: VaultIndex, fileId: String): VaultIndex {
        val now = System.currentTimeMillis()
        val updated = index.files.map { f ->
            if (f.id == fileId && !f.isTrashed) {
                f.copy(
                    isTrashed = true,
                    trashedAt = now,
                    originalParentId = f.parentFolderId,
                    parentFolderId = null
                )
            } else f
        }
        return index.copy(files = updated)
    }

    fun moveFolderToTrash(index: VaultIndex, folderId: String): VaultIndex {
        val now = System.currentTimeMillis()
        val descendantFolders = collectDescendantFolderIds(index, folderId) + folderId
        val updatedFolders = index.folders.map { folder ->
            if (folder.id == folderId && !folder.isTrashed) {
                folder.copy(isTrashed = true, trashedAt = now, originalParentId = folder.parentFolderId, parentFolderId = null)
            } else if (folder.id in descendantFolders && !folder.isTrashed) {
                folder.copy(isTrashed = true, trashedAt = now, originalParentId = folder.parentFolderId)
            } else folder
        }
        val updatedFiles = index.files.map { file ->
            if (file.parentFolderId in descendantFolders && !file.isTrashed) {
                file.copy(isTrashed = true, trashedAt = now, originalParentId = file.parentFolderId)
            } else file
        }
        return index.copy(folders = updatedFolders, files = updatedFiles)
    }

    fun restoreFile(index: VaultIndex, fileId: String): VaultIndex {
        val activeFolderIds = index.folders.filter { !it.isTrashed }.map { it.id }.toSet()
        val updated = index.files.map { f ->
            if (f.id == fileId && f.isTrashed) {
                val targetParent = f.originalParentId?.takeIf { it in activeFolderIds }
                f.copy(isTrashed = false, trashedAt = null, parentFolderId = targetParent, originalParentId = null)
            } else f
        }
        return index.copy(files = updated)
    }

    fun restoreFolder(index: VaultIndex, folderId: String): VaultIndex {
        val descendantFolders = collectDescendantFolderIds(index, folderId) + folderId
        val activeFolderIds = index.folders.filter { !it.isTrashed }.map { it.id }.toSet()
        val updatedFolders = index.folders.map { folder ->
            when {
                folder.id == folderId && folder.isTrashed -> {
                    val targetParent = folder.originalParentId?.takeIf { it in activeFolderIds }
                    folder.copy(isTrashed = false, trashedAt = null, parentFolderId = targetParent, originalParentId = null)
                }
                folder.id in descendantFolders && folder.isTrashed -> {
                    folder.copy(isTrashed = false, trashedAt = null, parentFolderId = folder.originalParentId, originalParentId = null)
                }
                else -> folder
            }
        }
        val updatedFiles = index.files.map { file ->
            if (file.originalParentId in descendantFolders && file.isTrashed) {
                file.copy(isTrashed = false, trashedAt = null, parentFolderId = file.originalParentId, originalParentId = null)
            } else file
        }
        return index.copy(folders = updatedFolders, files = updatedFiles)
    }

    fun deleteFilesPermanently(index: VaultIndex, fileIds: Set<String>): VaultIndex {
        val toRemove = index.files.filter { it.id in fileIds }
        toRemove.forEach { file ->
            runCatching { config.blobFile(file.encryptedStorageName).delete() }
        }
        return index.copy(files = index.files.filterNot { it.id in fileIds })
    }

    fun deleteFoldersPermanently(index: VaultIndex, folderIds: Set<String>): VaultIndex {
        val allFolders = mutableSetOf<String>()
        folderIds.forEach { id ->
            allFolders.add(id)
            allFolders.addAll(collectDescendantFolderIds(index, id))
        }
        val filesToDelete = index.files.filter {
            it.parentFolderId in allFolders || (it.isTrashed && it.originalParentId in allFolders)
        }.map { it.id }.toSet()
        val afterFiles = deleteFilesPermanently(index, filesToDelete)
        return afterFiles.copy(folders = afterFiles.folders.filterNot { it.id in allFolders })
    }

    fun emptyTrash(index: VaultIndex): VaultIndex {
        val trashedFileIds = index.files.filter { it.isTrashed }.map { it.id }.toSet()
        val trashedFolderIds = index.folders.filter { it.isTrashed }.map { it.id }.toSet()
        val afterFiles = deleteFilesPermanently(index, trashedFileIds)
        return afterFiles.copy(folders = afterFiles.folders.filterNot { it.id in trashedFolderIds })
    }

    private fun collectDescendantFolderIds(index: VaultIndex, rootId: String): Set<String> {
        val result = mutableSetOf<String>()
        val queue = ArrayDeque<String>()
        queue.add(rootId)
        while (queue.isNotEmpty()) {
            val current = queue.removeFirst()
            index.folders.filter {
                it.parentFolderId == current || (it.isTrashed && it.originalParentId == current)
            }.forEach { child ->
                if (result.add(child.id)) {
                    queue.add(child.id)
                }
            }
        }
        return result
    }
}
