package com.example.ui.screens

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBars
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.Delete
import androidx.compose.material.icons.rounded.Folder
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.LockOpen
import androidx.compose.material.icons.rounded.RestoreFromTrash
import androidx.compose.material.icons.rounded.Security
import androidx.compose.material.icons.rounded.Settings
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.example.ui.ActiveDialog
import com.example.ui.VaultUiState
import com.example.ui.WorkspaceTab
import com.example.ui.components.StatusPill
import com.example.ui.components.vaultAccentColor
import com.example.vault.model.LockMode
import com.example.vault.model.SortOption
import com.example.vault.model.VaultFileEntry
import com.example.vault.model.VaultId

@Composable
fun VaultWorkspaceScreen(
    uiState: VaultUiState,
    onBackToHub: () -> Unit,
    onLockVault: () -> Unit,
    onSelectTab: (WorkspaceTab) -> Unit,
    onNavigateFolder: (String?) -> Unit,
    onSearchChange: (String) -> Unit,
    onSearchSubmit: (String) -> Unit,
    onClearRecentSearches: () -> Unit,
    onSortChange: (SortOption) -> Unit,
    onToggleFileSelection: (String) -> Unit,
    onToggleFolderSelection: (String) -> Unit,
    onClearSelection: () -> Unit,
    onDeleteSelected: () -> Unit,
    onEncryptSelected: () -> Unit,
    onDecryptSelected: () -> Unit,
    onFileClick: (VaultFileEntry) -> Unit,
    onFileView: (VaultFileEntry) -> Unit,
    onFileEncrypt: (VaultFileEntry) -> Unit,
    onFileDecrypt: (VaultFileEntry) -> Unit,
    onImportFile: () -> Unit,
    onImportEncryptedPackage: () -> Unit,
    onCreateFolder: () -> Unit,
    onFolderLongClick: (String) -> Unit,
    onFolderRename: (com.example.vault.model.VaultFolderEntry) -> Unit,
    onFolderTrash: (String) -> Unit,
    onRestoreFile: (String) -> Unit,
    onRestoreFolder: (String) -> Unit,
    onDeletePermanentRequest: (Set<String>, Set<String>) -> Unit,
    onEmptyTrashRequest: () -> Unit,
    onRunAudit: () -> Unit,
    onCleanTempFiles: () -> Unit,
    onUpdateSettings: (LockMode, Int, Boolean) -> Unit,
    onToggleScreenCaptureProtection: (Boolean) -> Unit,
    onEnableDeviceBackup: () -> Unit,
    onDisableDeviceBackup: () -> Unit,
    onExportFullBackup: () -> Unit,
    onImportFullBackup: () -> Unit,
    onOpenSystemFiles: () -> Unit,
    onShowDialog: (ActiveDialog) -> Unit,
    modifier: Modifier = Modifier
) {
    val vaultId = uiState.selectedVaultId ?: return
    val accent = vaultAccentColor(vaultId)

    BackHandler {
        when {
            uiState.isMultiSelectActive -> onClearSelection()
            uiState.activeTab == WorkspaceTab.FILES && uiState.currentFolderId != null -> {
                val parent = uiState.breadcrumbs.dropLast(1).lastOrNull()?.first
                onNavigateFolder(parent)
            }
            else -> onBackToHub()
        }
    }

    Scaffold(
        modifier = modifier.fillMaxSize(),
        containerColor = MaterialTheme.colorScheme.background,
        topBar = {
            Surface(
                color = MaterialTheme.colorScheme.surface,
                tonalElevation = 2.dp
            ) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .statusBarsPadding()
                        .padding(horizontal = 12.dp, vertical = 10.dp)
                ) {
                    if (uiState.isMultiSelectActive) {
                        val totalSel = uiState.selectedFileIds.size + uiState.selectedFolderIds.size
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                IconButton(onClick = onClearSelection) {
                                    Icon(Icons.Rounded.Close, contentDescription = "Cancelar selección")
                                }
                                Text(
                                    text = "$totalSel seleccionado(s)",
                                    style = MaterialTheme.typography.titleMedium
                                )
                            }
                            val selectedFiles = uiState.files.filter { it.id in uiState.selectedFileIds }
                            val hasUnencrypted = selectedFiles.any { !it.isEncrypted }
                            val hasEncrypted = selectedFiles.any { it.isEncrypted }
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                if (vaultId.allowModifyExisting && hasUnencrypted) {
                                    IconButton(
                                        onClick = onEncryptSelected,
                                        modifier = Modifier.testTag("multi_encrypt_button")
                                    ) {
                                        Icon(
                                            Icons.Rounded.Lock,
                                            contentDescription = "Cifrar archivos seleccionados",
                                            tint = MaterialTheme.colorScheme.primary
                                        )
                                    }
                                }
                                if (vaultId.allowModifyExisting && hasEncrypted) {
                                    IconButton(
                                        onClick = onDecryptSelected,
                                        modifier = Modifier.testTag("multi_decrypt_button")
                                    ) {
                                        Icon(
                                            Icons.Rounded.LockOpen,
                                            contentDescription = "Descifrar archivos seleccionados",
                                            tint = MaterialTheme.colorScheme.secondary
                                        )
                                    }
                                }
                                IconButton(
                                    onClick = onDeleteSelected,
                                    modifier = Modifier.testTag("multi_delete_button")
                                ) {
                                    Icon(
                                        Icons.Rounded.Delete,
                                        contentDescription = "Mover seleccionados a la papelera",
                                        tint = MaterialTheme.colorScheme.error
                                    )
                                }
                            }
                        }
                    } else {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                modifier = Modifier.weight(1f)
                            ) {
                                IconButton(
                                    onClick = onBackToHub,
                                    modifier = Modifier.testTag("workspace_back_button")
                                ) {
                                    Icon(
                                        Icons.AutoMirrored.Rounded.ArrowBack,
                                        contentDescription = "Volver a bóvedas"
                                    )
                                }
                                Column {
                                    Text(
                                        text = vaultId.title,
                                        style = MaterialTheme.typography.titleLarge,
                                        color = MaterialTheme.colorScheme.onSurface
                                    )
                                    if (vaultId == VaultId.SECONDARY) {
                                        Text(
                                            text = "Solo anexión · Bloqueo solo controla acceso",
                                            style = MaterialTheme.typography.labelSmall,
                                            color = accent
                                        )
                                    } else {
                                        Text(
                                            text = "Cifrado manual · Bloqueo solo controla acceso",
                                            style = MaterialTheme.typography.labelSmall,
                                            color = accent
                                        )
                                    }
                                }
                            }

                            // Permanent BLOQUEAR BÓVEDA button mandated by specification
                            Button(
                                onClick = onLockVault,
                                shape = RoundedCornerShape(12.dp),
                                colors = ButtonDefaults.buttonColors(
                                    containerColor = MaterialTheme.colorScheme.errorContainer,
                                    contentColor = MaterialTheme.colorScheme.error
                                ),
                                border = BorderStroke(1.dp, MaterialTheme.colorScheme.error.copy(alpha = 0.4f)),
                                modifier = Modifier
                                    .height(48.dp)
                                    .testTag("lock_vault_button")
                            ) {
                                Icon(Icons.Rounded.Lock, null, modifier = Modifier.size(16.dp))
                                Spacer(modifier = Modifier.width(6.dp))
                                Text(
                                    text = "BLOQUEAR",
                                    style = MaterialTheme.typography.labelMedium,
                                    fontWeight = FontWeight.Bold
                                )
                            }
                        }
                    }
                }
            }
        },
        bottomBar = {
            NavigationBar(
                modifier = Modifier.windowInsetsPadding(WindowInsets.navigationBars),
                containerColor = MaterialTheme.colorScheme.surfaceContainer
            ) {
                WorkspaceTab.entries.forEach { tab ->
                    val icon = when (tab) {
                        WorkspaceTab.FILES -> Icons.Rounded.Folder
                        WorkspaceTab.TRASH -> Icons.Rounded.RestoreFromTrash
                        WorkspaceTab.AUDIT -> Icons.Rounded.Security
                        WorkspaceTab.SETTINGS -> Icons.Rounded.Settings
                    }
                    NavigationBarItem(
                        selected = uiState.activeTab == tab,
                        onClick = { onSelectTab(tab) },
                        icon = { Icon(icon, contentDescription = tab.label) },
                        label = { Text(tab.label, maxLines = 1) },
                        modifier = Modifier.testTag("nav_tab_${tab.name.lowercase()}")
                    )
                }
            }
        }
    ) { innerPadding ->
        Box(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding),
            contentAlignment = Alignment.TopCenter
        ) {
            Box(
                modifier = Modifier
                    .fillMaxSize()
                    .widthIn(max = 760.dp)
            ) {
                when (uiState.activeTab) {
                    WorkspaceTab.FILES -> FilesTab(
                        uiState = uiState,
                        vaultId = vaultId,
                        onNavigateFolder = onNavigateFolder,
                        onSearchChange = onSearchChange,
                        onSearchSubmit = onSearchSubmit,
                        onClearRecentSearches = onClearRecentSearches,
                        onSortChange = onSortChange,
                        onToggleFileSelection = onToggleFileSelection,
                        onToggleFolderSelection = onToggleFolderSelection,
                        onFileClick = onFileClick,
                        onFileView = onFileView,
                        onFileEncrypt = onFileEncrypt,
                        onFileDecrypt = onFileDecrypt,
                        onImportFile = onImportFile,
                        onImportEncryptedPackage = onImportEncryptedPackage,
                        onCreateFolder = onCreateFolder,
                        onFolderRename = onFolderRename,
                        onFolderTrash = onFolderTrash,
                        onFolderLongClick = onFolderLongClick
                    )
                    WorkspaceTab.TRASH -> TrashTab(
                        uiState = uiState,
                        vaultId = vaultId,
                        onRestoreFile = onRestoreFile,
                        onRestoreFolder = onRestoreFolder,
                        onDeletePermanent = onDeletePermanentRequest,
                        onEmptyTrash = onEmptyTrashRequest
                    )
                    WorkspaceTab.AUDIT -> AuditTab(
                        uiState = uiState,
                        onRunAudit = onRunAudit,
                        onCleanTempFiles = onCleanTempFiles
                    )
                    WorkspaceTab.SETTINGS -> SettingsTab(
                        uiState = uiState,
                        vaultId = vaultId,
                        onUpdateSettings = onUpdateSettings,
                        onToggleScreenCaptureProtection = onToggleScreenCaptureProtection,
                        onEnableDeviceBackup = onEnableDeviceBackup,
                        onDisableDeviceBackup = onDisableDeviceBackup,
                        onExportFullBackup = onExportFullBackup,
                        onImportFullBackup = onImportFullBackup,
                        onOpenSystemFiles = onOpenSystemFiles,
                        onShowDialog = onShowDialog,
                        onLockVault = onLockVault
                    )
                }
            }
        }
    }
}
