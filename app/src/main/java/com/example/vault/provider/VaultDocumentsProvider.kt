package com.example.vault.provider

import android.content.ContentValues
import android.database.Cursor
import android.database.MatrixCursor
import android.net.Uri
import android.os.CancellationSignal
import android.os.ParcelFileDescriptor
import android.provider.DocumentsContract
import android.provider.DocumentsProvider
import com.example.R
import com.example.vault.VaultManager
import com.example.vault.model.VaultId
import com.example.vault.storage.VaultOperation
import com.example.vault.storage.VirtualStorageManager
import java.io.FileNotFoundException
import java.util.concurrent.Executors

/**
 * Android Storage Access Framework (SAF) DocumentsProvider exposing the virtual drive "Bóveda".
 *
 * Security guarantees enforced per operation:
 * 1. Locked vaults expose zero readable/writable access and throw VaultLockedException/SecurityException
 *    on every entry point (query, queryRoots, queryDocument, queryChildDocuments, openDocument,
 *    openFile, insert, update, delete, createDocument, deleteDocument, renameDocument, moveDocument,
 *    copyDocument, removeDocument).
 * 2. Registers controlled CancellationSignals and app-side pipe handles in VaultLockManager so locking
 *    cancels in-flight work.
 *    Limitation: Android does NOT guarantee instant forced closure of every ParcelFileDescriptor already
 *    transferred across binder IPC to an external process; keys are wiped immediately to minimize exposure.
 * 3. Strictly enforces Second Vault immutability regardless of calling package name.
 */
class VaultDocumentsProvider : DocumentsProvider() {

    private val ioExecutor = Executors.newCachedThreadPool()

    private val vaultManager: VaultManager
        get() = VaultManager.getInstance(requireNotNull(context) { "Provider context is null" })

    override fun onCreate(): Boolean = true

    override fun queryRoots(projection: Array<out String>?): Cursor {
        val cols = projection ?: DEFAULT_ROOT_PROJECTION
        val cursor = MatrixCursor(cols)
        val ctx = context ?: return cursor

        VaultId.entries.forEach { vaultId ->
            if (vaultManager.lockManager.isUnlocked(vaultId)) {
                val repo = vaultManager.repository(vaultId)
                val summary = repo.summary()
                val title = when (vaultId) {
                    VaultId.PRIMARY -> ctx.getString(R.string.doc_provider_root_primary)
                    VaultId.SECONDARY -> ctx.getString(R.string.doc_provider_root_secondary)
                }
                val flags = DocumentsContract.Root.FLAG_LOCAL_ONLY or
                    DocumentsContract.Root.FLAG_SUPPORTS_CREATE or
                    DocumentsContract.Root.FLAG_SUPPORTS_SEARCH
                cursor.newRow().apply {
                    add(DocumentsContract.Root.COLUMN_ROOT_ID, vaultId.rootId)
                    add(DocumentsContract.Root.COLUMN_DOCUMENT_ID, VirtualStorageManager.rootDocumentId(vaultId))
                    add(DocumentsContract.Root.COLUMN_TITLE, title)
                    add(
                        DocumentsContract.Root.COLUMN_SUMMARY,
                        if (vaultId == VaultId.SECONDARY) "Solo anexión · ${summary.fileCount} archivo(s)"
                        else "Cifrado BVD2 · ${summary.fileCount} archivo(s)"
                    )
                    add(DocumentsContract.Root.COLUMN_FLAGS, flags)
                    add(DocumentsContract.Root.COLUMN_ICON, R.mipmap.ic_launcher)
                    add(DocumentsContract.Root.COLUMN_MIME_TYPES, "*/*")
                }
            }
        }
        return cursor
    }

    override fun queryDocument(documentId: String, projection: Array<out String>?): Cursor {
        val parsed = VirtualStorageManager.parseDocumentId(documentId)
            ?: throw FileNotFoundException("Documento inválido: $documentId")
        val repo = vaultManager.repository(parsed.vaultId)
        val session = vaultManager.lockManager.currentSession(parsed.vaultId)
        vaultManager.accessControl.requireOperation(parsed.vaultId, VaultOperation.READ, callerContext = callingPackage ?: "saf")
        if (session != null) vaultManager.lockManager.requireValidSession(session)

        val cursor = MatrixCursor(projection ?: DEFAULT_DOCUMENT_PROJECTION)
        when (parsed.kind) {
            VirtualStorageManager.ParsedDocumentId.Kind.ROOT -> {
                addRootRow(cursor, parsed.vaultId)
            }
            VirtualStorageManager.ParsedDocumentId.Kind.FOLDER -> {
                val idx = repo.loadIndex(callingPackage ?: "saf")
                val folder = idx.folders.firstOrNull { it.id == parsed.itemId && !it.isTrashed }
                    ?: throw FileNotFoundException("Carpeta no encontrada.")
                addFolderRow(cursor, parsed.vaultId, folder.id, folder.displayName, folder.updatedAt)
            }
            VirtualStorageManager.ParsedDocumentId.Kind.FILE -> {
                val idx = repo.loadIndex(callingPackage ?: "saf")
                val file = idx.files.firstOrNull { it.id == parsed.itemId && !it.isTrashed }
                    ?: throw FileNotFoundException("Archivo no encontrado.")
                val isPending = vaultManager.lockManager.hasPendingInitialImport(parsed.vaultId, file.id)
                addFileRow(cursor, parsed.vaultId, file.id, file.displayName, file.originalMimeType, file.sizeBytes, file.updatedAt, isPending)
            }
        }
        return cursor
    }

    override fun queryChildDocuments(
        parentDocumentId: String,
        projection: Array<out String>?,
        sortOrder: String?
    ): Cursor {
        val parsed = VirtualStorageManager.parseDocumentId(parentDocumentId)
            ?: throw FileNotFoundException("Directorio inválido: $parentDocumentId")
        val repo = vaultManager.repository(parsed.vaultId)
        vaultManager.accessControl.requireOperation(parsed.vaultId, VaultOperation.LIST, callerContext = callingPackage ?: "saf")

        val parentFolderId = when (parsed.kind) {
            VirtualStorageManager.ParsedDocumentId.Kind.ROOT -> null
            VirtualStorageManager.ParsedDocumentId.Kind.FOLDER -> parsed.itemId
            VirtualStorageManager.ParsedDocumentId.Kind.FILE -> throw FileNotFoundException("No es una carpeta.")
        }

        val idx = repo.loadIndex(callingPackage ?: "saf")
        val cursor = MatrixCursor(projection ?: DEFAULT_DOCUMENT_PROJECTION)
        idx.folders.filter { !it.isTrashed && it.parentFolderId == parentFolderId }.forEach { folder ->
            addFolderRow(cursor, parsed.vaultId, folder.id, folder.displayName, folder.updatedAt)
        }
        idx.files.filter { !it.isTrashed && it.parentFolderId == parentFolderId }.forEach { file ->
            val isPending = vaultManager.lockManager.hasPendingInitialImport(parsed.vaultId, file.id)
            addFileRow(cursor, parsed.vaultId, file.id, file.displayName, file.originalMimeType, file.sizeBytes, file.updatedAt, isPending)
        }
        context?.let {
            cursor.setNotificationUri(it.contentResolver, VirtualStorageManager.childDocumentsUri(it, parentDocumentId))
        }
        return cursor
    }

    override fun openDocument(
        documentId: String,
        mode: String,
        signal: CancellationSignal?
    ): ParcelFileDescriptor {
        val parsed = VirtualStorageManager.parseDocumentId(documentId)
            ?: throw FileNotFoundException("Documento inválido.")
        if (parsed.kind != VirtualStorageManager.ParsedDocumentId.Kind.FILE || parsed.itemId == null) {
            throw FileNotFoundException("Solo se pueden abrir archivos.")
        }
        val caller = callingPackage ?: "external_saf"
        val repo = vaultManager.repository(parsed.vaultId)
        val isWrite = vaultManager.accessControl.isWriteMode(mode)

        if (signal?.isCanceled == true) {
            throw InterruptedException("Operación cancelada antes de abrir el documento.")
        }

        if (isWrite) {
            val isPendingNewImport = vaultManager.lockManager.hasPendingInitialImport(parsed.vaultId, parsed.itemId)
            vaultManager.accessControl.requireOperation(
                vaultId = parsed.vaultId,
                operation = VaultOperation.MODIFY_EXISTING_CONTENT,
                isPendingNewImport = isPendingNewImport,
                callerContext = caller
            )
            val session = vaultManager.lockManager.currentSession(parsed.vaultId)
                ?: throw SecurityException("Sesión no autorizada.")
            val pipe = ParcelFileDescriptor.createReliablePipe()
            val readEnd = pipe[0]
            val writeEnd = pipe[1]
            vaultManager.lockManager.registerCloseable(parsed.vaultId, readEnd)
            vaultManager.lockManager.registerCloseable(parsed.vaultId, writeEnd)
            vaultManager.lockManager.registerCancellationSignal(parsed.vaultId, signal)
            signal?.setOnCancelListener {
                runCatching { readEnd.close() }
                runCatching { writeEnd.close() }
            }
            ioExecutor.execute {
                try {
                    vaultManager.lockManager.requireValidSession(session)
                    ParcelFileDescriptor.AutoCloseInputStream(readEnd).use { input ->
                        repo.overwriteFileContent(parsed.itemId, input, callerContext = caller)
                    }
                    context?.let { VirtualStorageManager.notifyFolderChanged(it, parsed.vaultId, null) }
                } catch (_: Throwable) {
                    runCatching { readEnd.closeWithError("Operación cancelada o error al cifrar.") }
                } finally {
                    vaultManager.lockManager.unregisterCancellationSignal(parsed.vaultId, signal)
                    vaultManager.lockManager.unregisterCloseable(parsed.vaultId, readEnd)
                    vaultManager.lockManager.unregisterCloseable(parsed.vaultId, writeEnd)
                }
            }
            return writeEnd
        } else {
            vaultManager.accessControl.requireOperation(parsed.vaultId, VaultOperation.READ, callerContext = caller)
            val session = vaultManager.lockManager.currentSession(parsed.vaultId)
                ?: throw SecurityException("Sesión no autorizada.")
            val pipe = ParcelFileDescriptor.createReliablePipe()
            val readEnd = pipe[0]
            val writeEnd = pipe[1]
            vaultManager.lockManager.registerCloseable(parsed.vaultId, readEnd)
            vaultManager.lockManager.registerCloseable(parsed.vaultId, writeEnd)
            vaultManager.lockManager.registerCancellationSignal(parsed.vaultId, signal)
            signal?.setOnCancelListener {
                runCatching { readEnd.close() }
                runCatching { writeEnd.close() }
            }
            ioExecutor.execute {
                try {
                    vaultManager.lockManager.requireValidSession(session)
                    ParcelFileDescriptor.AutoCloseOutputStream(writeEnd).use { output ->
                        repo.exportFileDecrypted(
                            fileId = parsed.itemId,
                            output = output,
                            callerContext = caller,
                            extraCancelled = { signal?.isCanceled == true || !vaultManager.lockManager.isSessionValid(session) }
                        )
                    }
                } catch (t: Throwable) {
                    runCatching { writeEnd.closeWithError(t.message ?: "Error de descifrado o bloqueo.") }
                } finally {
                    vaultManager.lockManager.unregisterCancellationSignal(parsed.vaultId, signal)
                    vaultManager.lockManager.unregisterCloseable(parsed.vaultId, readEnd)
                    vaultManager.lockManager.unregisterCloseable(parsed.vaultId, writeEnd)
                }
            }
            return readEnd
        }
    }

    override fun createDocument(parentDocumentId: String, mimeType: String, displayName: String): String {
        val parsed = VirtualStorageManager.parseDocumentId(parentDocumentId)
            ?: throw FileNotFoundException("Carpeta padre inválida.")
        val parentFolderId = when (parsed.kind) {
            VirtualStorageManager.ParsedDocumentId.Kind.ROOT -> null
            VirtualStorageManager.ParsedDocumentId.Kind.FOLDER -> parsed.itemId
            VirtualStorageManager.ParsedDocumentId.Kind.FILE -> throw FileNotFoundException("El padre no es una carpeta.")
        }
        val caller = callingPackage ?: "external_saf"
        val repo = vaultManager.repository(parsed.vaultId)
        val docId = if (mimeType == DocumentsContract.Document.MIME_TYPE_DIR) {
            val folder = repo.createFolder(displayName, parentFolderId, callerContext = caller)
            VirtualStorageManager.folderDocumentId(parsed.vaultId, folder.id)
        } else {
            val file = repo.createPlaceholderFile(displayName, mimeType, parentFolderId, callerContext = caller)
            VirtualStorageManager.fileDocumentId(parsed.vaultId, file.id)
        }
        context?.let { VirtualStorageManager.notifyFolderChanged(it, parsed.vaultId, parentFolderId) }
        return docId
    }

    override fun deleteDocument(documentId: String) {
        val parsed = VirtualStorageManager.parseDocumentId(documentId)
            ?: throw FileNotFoundException("Documento inválido.")
        val caller = callingPackage ?: "external_saf"
        val repo = vaultManager.repository(parsed.vaultId)
        when (parsed.kind) {
            VirtualStorageManager.ParsedDocumentId.Kind.ROOT ->
                throw SecurityException("No se puede eliminar la raíz de la bóveda.")
            VirtualStorageManager.ParsedDocumentId.Kind.FOLDER ->
                repo.moveFolderToTrash(parsed.itemId ?: return, callerContext = caller)
            VirtualStorageManager.ParsedDocumentId.Kind.FILE ->
                repo.moveFilesToTrash(setOf(parsed.itemId ?: return), callerContext = caller)
        }
        context?.let { VirtualStorageManager.notifyRootsChanged(it) }
    }

    override fun renameDocument(documentId: String, displayName: String): String {
        val parsed = VirtualStorageManager.parseDocumentId(documentId)
            ?: throw FileNotFoundException("Documento inválido.")
        val caller = callingPackage ?: "external_saf"
        val repo = vaultManager.repository(parsed.vaultId)
        when (parsed.kind) {
            VirtualStorageManager.ParsedDocumentId.Kind.ROOT ->
                throw SecurityException("No se puede renombrar la raíz de la bóveda.")
            VirtualStorageManager.ParsedDocumentId.Kind.FOLDER ->
                repo.renameFolder(parsed.itemId ?: throw FileNotFoundException(), displayName, callerContext = caller)
            VirtualStorageManager.ParsedDocumentId.Kind.FILE ->
                repo.renameFile(parsed.itemId ?: throw FileNotFoundException(), displayName, callerContext = caller)
        }
        context?.let { VirtualStorageManager.notifyRootsChanged(it) }
        return documentId
    }

    override fun moveDocument(
        sourceDocumentId: String,
        sourceParentDocumentId: String,
        targetParentDocumentId: String
    ): String {
        val src = VirtualStorageManager.parseDocumentId(sourceDocumentId)
            ?: throw FileNotFoundException("Documento origen inválido.")
        val dst = VirtualStorageManager.parseDocumentId(targetParentDocumentId)
            ?: throw FileNotFoundException("Carpeta destino inválida.")
        if (src.vaultId != dst.vaultId) {
            throw SecurityException("No se permite mover elementos directamente entre las dos bóvedas independientes.")
        }
        val targetFolderId = if (dst.kind == VirtualStorageManager.ParsedDocumentId.Kind.ROOT) null else dst.itemId
        if (src.kind == VirtualStorageManager.ParsedDocumentId.Kind.FILE && src.itemId != null) {
            vaultManager.repository(src.vaultId).moveFile(src.itemId, targetFolderId, callerContext = callingPackage ?: "external_saf")
        } else {
            throw SecurityException("Movimiento no permitido para este tipo de elemento.")
        }
        context?.let { VirtualStorageManager.notifyRootsChanged(it) }
        return sourceDocumentId
    }

    override fun copyDocument(sourceDocumentId: String, targetParentDocumentId: String): String {
        val src = VirtualStorageManager.parseDocumentId(sourceDocumentId)
            ?: throw FileNotFoundException("Documento origen inválido.")
        val dst = VirtualStorageManager.parseDocumentId(targetParentDocumentId)
            ?: throw FileNotFoundException("Carpeta destino inválida.")
        if (src.kind != VirtualStorageManager.ParsedDocumentId.Kind.FILE || src.itemId == null) {
            throw UnsupportedOperationException("Solo se admite copiar archivos individuales.")
        }
        val caller = callingPackage ?: "external_saf"
        val srcRepo = vaultManager.repository(src.vaultId)
        val dstRepo = vaultManager.repository(dst.vaultId)
        val targetFolderId = if (dst.kind == VirtualStorageManager.ParsedDocumentId.Kind.ROOT) null else dst.itemId
        val entry = srcRepo.loadIndex(caller).files.firstOrNull { it.id == src.itemId }
            ?: throw FileNotFoundException("Archivo no encontrado.")

        val pis = java.io.PipedInputStream(128 * 1024)
        val pos = java.io.PipedOutputStream(pis)
        var exportErr: Throwable? = null
        ioExecutor.execute {
            try {
                srcRepo.exportFileDecrypted(entry.id, pos, callerContext = caller)
            } catch (t: Throwable) {
                exportErr = t
            } finally {
                runCatching { pos.close() }
            }
        }
        val copyName = if (src.vaultId == dst.vaultId && entry.parentFolderId == targetFolderId) {
            "copia_${entry.displayName}"
        } else entry.displayName
        val created = try {
            dstRepo.importFile(
                input = pis,
                displayName = copyName,
                mimeType = entry.originalMimeType,
                parentFolderId = targetFolderId,
                callerContext = caller,
                encrypt = entry.isEncrypted
            )
        } finally {
            runCatching { pis.close() }
        }
        exportErr?.let { throw it }
        return VirtualStorageManager.fileDocumentId(dst.vaultId, created.id)
    }

    override fun removeDocument(documentId: String, parentDocumentId: String) {
        deleteDocument(documentId)
    }

    private fun addRootRow(cursor: MatrixCursor, vaultId: VaultId) {
        cursor.newRow().apply {
            add(DocumentsContract.Document.COLUMN_DOCUMENT_ID, VirtualStorageManager.rootDocumentId(vaultId))
            add(DocumentsContract.Document.COLUMN_DISPLAY_NAME, vaultId.title)
            add(DocumentsContract.Document.COLUMN_MIME_TYPE, DocumentsContract.Document.MIME_TYPE_DIR)
            add(DocumentsContract.Document.COLUMN_FLAGS, DocumentsContract.Document.FLAG_DIR_SUPPORTS_CREATE)
            add(DocumentsContract.Document.COLUMN_SIZE, null)
            add(DocumentsContract.Document.COLUMN_LAST_MODIFIED, System.currentTimeMillis())
        }
    }

    private fun addFolderRow(cursor: MatrixCursor, vaultId: VaultId, folderId: String, name: String, updatedAt: Long) {
        val flags = DocumentsContract.Document.FLAG_DIR_SUPPORTS_CREATE or
            DocumentsContract.Document.FLAG_SUPPORTS_DELETE or
            DocumentsContract.Document.FLAG_SUPPORTS_RENAME
        cursor.newRow().apply {
            add(DocumentsContract.Document.COLUMN_DOCUMENT_ID, VirtualStorageManager.folderDocumentId(vaultId, folderId))
            add(DocumentsContract.Document.COLUMN_DISPLAY_NAME, name)
            add(DocumentsContract.Document.COLUMN_MIME_TYPE, DocumentsContract.Document.MIME_TYPE_DIR)
            add(DocumentsContract.Document.COLUMN_FLAGS, flags)
            add(DocumentsContract.Document.COLUMN_SIZE, null)
            add(DocumentsContract.Document.COLUMN_LAST_MODIFIED, updatedAt)
        }
    }

    private fun addFileRow(
        cursor: MatrixCursor,
        vaultId: VaultId,
        fileId: String,
        name: String,
        mimeType: String,
        size: Long,
        updatedAt: Long,
        isPendingNewImport: Boolean
    ) {
        val allowWrite = vaultId.allowModifyExisting || isPendingNewImport
        var flags = DocumentsContract.Document.FLAG_SUPPORTS_DELETE or
            DocumentsContract.Document.FLAG_SUPPORTS_RENAME or
            DocumentsContract.Document.FLAG_SUPPORTS_MOVE or
            DocumentsContract.Document.FLAG_SUPPORTS_COPY
        if (allowWrite) {
            flags = flags or DocumentsContract.Document.FLAG_SUPPORTS_WRITE
        }
        cursor.newRow().apply {
            add(DocumentsContract.Document.COLUMN_DOCUMENT_ID, VirtualStorageManager.fileDocumentId(vaultId, fileId))
            add(DocumentsContract.Document.COLUMN_DISPLAY_NAME, name)
            add(DocumentsContract.Document.COLUMN_MIME_TYPE, mimeType)
            add(DocumentsContract.Document.COLUMN_FLAGS, flags)
            add(DocumentsContract.Document.COLUMN_SIZE, size)
            add(DocumentsContract.Document.COLUMN_LAST_MODIFIED, updatedAt)
        }
    }

    companion object {
        private val DEFAULT_ROOT_PROJECTION = arrayOf(
            DocumentsContract.Root.COLUMN_ROOT_ID,
            DocumentsContract.Root.COLUMN_DOCUMENT_ID,
            DocumentsContract.Root.COLUMN_TITLE,
            DocumentsContract.Root.COLUMN_SUMMARY,
            DocumentsContract.Root.COLUMN_FLAGS,
            DocumentsContract.Root.COLUMN_ICON,
            DocumentsContract.Root.COLUMN_MIME_TYPES
        )

        private val DEFAULT_DOCUMENT_PROJECTION = arrayOf(
            DocumentsContract.Document.COLUMN_DOCUMENT_ID,
            DocumentsContract.Document.COLUMN_DISPLAY_NAME,
            DocumentsContract.Document.COLUMN_MIME_TYPE,
            DocumentsContract.Document.COLUMN_FLAGS,
            DocumentsContract.Document.COLUMN_SIZE,
            DocumentsContract.Document.COLUMN_LAST_MODIFIED
        )
    }
}
