package com.example.ui

import com.example.vault.model.FileEncryptionState
import com.example.vault.model.SecurityAuditReport
import com.example.vault.model.SortOption
import com.example.vault.model.VaultFileEntry
import com.example.vault.model.VaultFolderEntry
import com.example.vault.model.VaultId
import com.example.vault.model.VaultSummary

enum class WorkspaceTab(val label: String) {
    FILES("Archivos"),
    TRASH("Papelera"),
    AUDIT("Verificación"),
    SETTINGS("Ajustes")
}

sealed interface ActiveDialog {
    data class SetupVault(val vaultId: VaultId) : ActiveDialog
    data class UnlockVault(val vaultId: VaultId) : ActiveDialog
    data class ChangePassword(val vaultId: VaultId) : ActiveDialog
    data class EmergencyReset(val vaultId: VaultId) : ActiveDialog
    data class ConfigureRecoveryBackup(val vaultId: VaultId) : ActiveDialog
    data object CreateFolder : ActiveDialog
    data class RenameFile(val file: VaultFileEntry) : ActiveDialog
    data class RenameFolder(val folder: VaultFolderEntry) : ActiveDialog
    data class MoveFile(val file: VaultFileEntry) : ActiveDialog
    data class FileDetails(val file: VaultFileEntry) : ActiveDialog
    data class ImportChoice(
        val uriString: String,
        val displayName: String,
        val sizeBytes: Long?,
        val mimeType: String = "application/octet-stream",
        val errorMessage: String? = null
    ) : ActiveDialog
    data class ConfirmDecryptFiles(val fileIds: Set<String>, val sampleName: String?) : ActiveDialog
    data class TempFileViewer(
        val file: VaultFileEntry,
        val isTemporaryDecryptedCopy: Boolean,
        val textPreview: String?,
        val isBinaryOnly: Boolean,
        val imagePreview: android.graphics.Bitmap? = null
    ) : ActiveDialog
    data class ExportEncryptedPassphrase(val file: VaultFileEntry) : ActiveDialog
    data class ImportEncryptedPackage(val uriString: String) : ActiveDialog
    data class ImportFullBackup(val vaultId: VaultId, val uriString: String) : ActiveDialog
    data class ConfirmPermanentDelete(val fileIds: Set<String>, val folderIds: Set<String>) : ActiveDialog
    data object ConfirmEmptyTrash : ActiveDialog
}

data class VaultUiState(
    val selectedVaultId: VaultId? = null,
    val activeTab: WorkspaceTab = WorkspaceTab.FILES,
    val summaries: Map<VaultId, VaultSummary> = emptyMap(),
    val currentFolderId: String? = null,
    val breadcrumbs: List<Pair<String?, String>> = listOf(null to "Raíz"),
    val folders: List<VaultFolderEntry> = emptyList(),
    val files: List<VaultFileEntry> = emptyList(),
    val trashedFolders: List<VaultFolderEntry> = emptyList(),
    val trashedFiles: List<VaultFileEntry> = emptyList(),
    val recentSearches: List<String> = emptyList(),
    val searchQuery: String = "",
    val sortOption: SortOption = SortOption.DATE_DESC,
    val selectedFileIds: Set<String> = emptySet(),
    val selectedFolderIds: Set<String> = emptySet(),
    val fileOperationStates: Map<String, FileEncryptionState> = emptyMap(),
    val fileOperationErrors: Map<String, String> = emptyMap(),
    val auditReport: SecurityAuditReport? = null,
    val isBusy: Boolean = false,
    val busyMessage: String? = null,
    val activeDialog: ActiveDialog? = null,
    val lastFileIntegrityMessage: Map<String, Pair<Boolean, String>> = emptyMap(),
    val lastBlobInspection: Map<String, com.example.vault.security.BlobDiskInspection> = emptyMap(),
    val snackbarMessage: String? = null,
    val deviceBiometricAvailable: Boolean = false,
    val flagSecureActive: Boolean = false,
    val virtualDriveAuthority: String = ""
) {
    val activeSummary: VaultSummary? get() = selectedVaultId?.let { summaries[it] }
    val isMultiSelectActive: Boolean get() = selectedFileIds.isNotEmpty() || selectedFolderIds.isNotEmpty()

    fun encryptionStateFor(file: VaultFileEntry): FileEncryptionState =
        fileOperationStates[file.id]
            ?: if (file.isEncrypted) FileEncryptionState.ENCRYPTED else FileEncryptionState.UNENCRYPTED

    val filteredFolders: List<VaultFolderEntry>
        get() = folders.filter {
            searchQuery.isBlank() || it.displayName.contains(searchQuery, ignoreCase = true)
        }.sortedBy { it.displayName.lowercase() }

    val filteredFiles: List<VaultFileEntry>
        get() {
            val base = files.filter {
                searchQuery.isBlank() ||
                    it.displayName.contains(searchQuery, ignoreCase = true) ||
                    it.category.label.contains(searchQuery, ignoreCase = true)
            }
            return when (sortOption) {
                SortOption.NAME_ASC -> base.sortedBy { it.displayName.lowercase() }
                SortOption.NAME_DESC -> base.sortedByDescending { it.displayName.lowercase() }
                SortOption.DATE_DESC -> base.sortedByDescending { it.updatedAt }
                SortOption.SIZE_DESC -> base.sortedByDescending { it.sizeBytes }
                SortOption.CATEGORY -> base.sortedBy { "${it.category.name}_${it.displayName.lowercase()}" }
            }
        }
}
