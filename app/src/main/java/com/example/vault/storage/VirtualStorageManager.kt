package com.example.vault.storage

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.provider.DocumentsContract
import com.example.vault.model.VaultId

/**
 * Helper for exposing and opening the Bóveda virtual storage drive via Android SAF / DocumentsContract.
 */
object VirtualStorageManager {

    fun authority(context: Context): String = "${context.packageName}.documents"

    fun rootsUri(context: Context): Uri = DocumentsContract.buildRootsUri(authority(context))

    fun rootUri(context: Context, vaultId: VaultId): Uri =
        DocumentsContract.buildRootUri(authority(context), vaultId.rootId)

    fun treeUri(context: Context, vaultId: VaultId): Uri =
        DocumentsContract.buildTreeDocumentUri(authority(context), rootDocumentId(vaultId))

    fun childDocumentsUri(context: Context, parentDocumentId: String): Uri =
        DocumentsContract.buildChildDocumentsUri(authority(context), parentDocumentId)

    fun rootDocumentId(vaultId: VaultId): String = "${vaultId.name}:ROOT"

    fun folderDocumentId(vaultId: VaultId, folderId: String): String = "${vaultId.name}:DIR:$folderId"

    fun fileDocumentId(vaultId: VaultId, fileId: String): String = "${vaultId.name}:FILE:$fileId"

    data class ParsedDocumentId(
        val vaultId: VaultId,
        val kind: Kind,
        val itemId: String?
    ) {
        enum class Kind { ROOT, FOLDER, FILE }
    }

    fun parseDocumentId(documentId: String): ParsedDocumentId? {
        val parts = documentId.split(":", limit = 3)
        if (parts.size < 2) return null
        val vaultId = runCatching { VaultId.valueOf(parts[0]) }.getOrNull() ?: return null
        return when (parts[1]) {
            "ROOT" -> ParsedDocumentId(vaultId, ParsedDocumentId.Kind.ROOT, null)
            "DIR" -> parts.getOrNull(2)?.takeIf { it.isNotEmpty() }?.let {
                ParsedDocumentId(vaultId, ParsedDocumentId.Kind.FOLDER, it)
            }
            "FILE" -> parts.getOrNull(2)?.takeIf { it.isNotEmpty() }?.let {
                ParsedDocumentId(vaultId, ParsedDocumentId.Kind.FILE, it)
            }
            else -> null
        }
    }

    fun notifyRootsChanged(context: Context) {
        runCatching {
            context.contentResolver.notifyChange(rootsUri(context), null, false)
        }
    }

    fun notifyFolderChanged(context: Context, vaultId: VaultId, folderId: String?) {
        runCatching {
            val parentDocId = if (folderId == null) rootDocumentId(vaultId) else folderDocumentId(vaultId, folderId)
            context.contentResolver.notifyChange(childDocumentsUri(context, parentDocId), null, false)
        }
    }

    fun buildOpenSystemFilesIntent(context: Context, vaultId: VaultId): Intent {
        return Intent(Intent.ACTION_VIEW).apply {
            setDataAndType(
                DocumentsContract.buildDocumentUri(authority(context), rootDocumentId(vaultId)),
                DocumentsContract.Document.MIME_TYPE_DIR
            )
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
    }
}
