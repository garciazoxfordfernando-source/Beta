package com.example.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.ChevronRight
import androidx.compose.material.icons.rounded.CleaningServices
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.CreateNewFolder
import androidx.compose.material.icons.rounded.DeleteForever
import androidx.compose.material.icons.rounded.EnhancedEncryption
import androidx.compose.material.icons.rounded.ErrorOutline
import androidx.compose.material.icons.rounded.FileUpload
import androidx.compose.material.icons.rounded.Fingerprint
import androidx.compose.material.icons.rounded.Folder
import androidx.compose.material.icons.rounded.FolderShared
import androidx.compose.material.icons.rounded.Info
import androidx.compose.material.icons.rounded.Key
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.LockOpen
import androidx.compose.material.icons.rounded.MoreVert
import androidx.compose.material.icons.rounded.RestoreFromTrash
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material.icons.rounded.Security
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.Sort
import androidx.compose.material.icons.rounded.SyncLock
import androidx.compose.material.icons.rounded.UploadFile
import androidx.compose.material.icons.rounded.VerifiedUser
import androidx.compose.material.icons.rounded.Visibility
import androidx.compose.material3.AssistChip
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FloatingActionButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.example.ui.ActiveDialog
import com.example.ui.VaultUiState
import com.example.ui.components.EmptyStateCard
import com.example.ui.components.StatusPill
import com.example.ui.components.categoryIcon
import com.example.ui.components.formatTimestamp
import com.example.ui.components.severityColor
import com.example.ui.components.severityIcon
import com.example.ui.components.vaultAccentColor
import com.example.vault.crypto.RecoveryManager
import com.example.vault.model.FileEncryptionState
import com.example.vault.model.LockMode
import com.example.vault.model.SortOption
import com.example.vault.model.VaultFileEntry
import com.example.vault.model.VaultFolderEntry
import com.example.vault.model.VaultId

@OptIn(ExperimentalFoundationApi::class)
@Composable
fun FilesTab(
    uiState: VaultUiState,
    vaultId: VaultId,
    onNavigateFolder: (String?) -> Unit,
    onSearchChange: (String) -> Unit,
    onSearchSubmit: (String) -> Unit,
    onClearRecentSearches: () -> Unit,
    onSortChange: (SortOption) -> Unit,
    onToggleFileSelection: (String) -> Unit,
    onToggleFolderSelection: (String) -> Unit,
    onFileClick: (VaultFileEntry) -> Unit,
    onFileView: (VaultFileEntry) -> Unit,
    onFileEncrypt: (VaultFileEntry) -> Unit,
    onFileDecrypt: (VaultFileEntry) -> Unit,
    onImportFile: () -> Unit,
    onImportEncryptedPackage: () -> Unit,
    onCreateFolder: () -> Unit,
    onFolderRename: (VaultFolderEntry) -> Unit,
    onFolderTrash: (String) -> Unit,
    onFolderLongClick: (String) -> Unit
) {
    val accent = vaultAccentColor(vaultId)
    var showSortMenu by remember { mutableStateOf(false) }
    var showAddMenu by remember { mutableStateOf(false) }

    Box(modifier = Modifier.fillMaxSize()) {
        LazyColumn(
            modifier = Modifier.fillMaxSize(),
            contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 12.dp, bottom = 96.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            // Search + Sort bar
            item {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    OutlinedTextField(
                        value = uiState.searchQuery,
                        onValueChange = onSearchChange,
                        placeholder = { Text("Buscar en índice cifrado...") },
                        leadingIcon = { Icon(Icons.Rounded.Search, contentDescription = null) },
                        trailingIcon = {
                            if (uiState.searchQuery.isNotEmpty()) {
                                IconButton(onClick = { onSearchChange("") }) {
                                    Icon(Icons.Rounded.Close, contentDescription = "Limpiar búsqueda")
                                }
                            }
                        },
                        singleLine = true,
                        keyboardOptions = KeyboardOptions(imeAction = ImeAction.Search),
                        keyboardActions = KeyboardActions(onSearch = { onSearchSubmit(uiState.searchQuery) }),
                        modifier = Modifier
                            .weight(1f)
                            .testTag("vault_search_input")
                    )
                    Box {
                        Surface(
                            shape = RoundedCornerShape(12.dp),
                            color = MaterialTheme.colorScheme.surfaceContainerHigh,
                            border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline)
                        ) {
                            IconButton(
                                onClick = { showSortMenu = true },
                                modifier = Modifier.testTag("sort_menu_button")
                            ) {
                                Icon(Icons.Rounded.Sort, contentDescription = "Ordenar archivos")
                            }
                        }
                        DropdownMenu(expanded = showSortMenu, onDismissRequest = { showSortMenu = false }) {
                            SortOption.entries.forEach { opt ->
                                DropdownMenuItem(
                                    text = { Text(opt.label) },
                                    onClick = {
                                        onSortChange(opt)
                                        showSortMenu = false
                                    }
                                )
                            }
                        }
                    }
                }
            }

            // Recent encrypted searches chips
            if (uiState.searchQuery.isBlank() && uiState.recentSearches.isNotEmpty()) {
                item {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        uiState.recentSearches.take(5).forEach { term ->
                            AssistChip(
                                onClick = { onSearchChange(term) },
                                label = { Text(term, style = MaterialTheme.typography.labelSmall) }
                            )
                        }
                        TextButton(onClick = onClearRecentSearches) {
                            Text("Limpiar", style = MaterialTheme.typography.labelSmall)
                        }
                    }
                }
            }

            // Breadcrumbs
            item {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .horizontalScroll(rememberScrollState()),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    uiState.breadcrumbs.forEachIndexed { index, (id, name) ->
                        if (index > 0) {
                            Icon(
                                Icons.Rounded.ChevronRight,
                                contentDescription = null,
                                tint = MaterialTheme.colorScheme.onSurfaceVariant,
                                modifier = Modifier.size(16.dp)
                            )
                        }
                        TextButton(onClick = { onNavigateFolder(id) }) {
                            Text(
                                text = name,
                                color = if (index == uiState.breadcrumbs.lastIndex) accent else MaterialTheme.colorScheme.onSurfaceVariant,
                                fontWeight = if (index == uiState.breadcrumbs.lastIndex) FontWeight.SemiBold else FontWeight.Normal
                            )
                        }
                    }
                }
            }

            // Quick Import Bar
            item {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    OutlinedButton(
                        onClick = onImportFile,
                        modifier = Modifier
                            .weight(1f)
                            .height(48.dp)
                            .testTag("import_file_button")
                    ) {
                        Icon(Icons.Rounded.FileUpload, null, modifier = Modifier.size(18.dp))
                        Spacer(modifier = Modifier.width(6.dp))
                        Text("Importar")
                    }
                    OutlinedButton(
                        onClick = onCreateFolder,
                        modifier = Modifier
                            .weight(1f)
                            .height(48.dp)
                            .testTag("create_folder_button")
                    ) {
                        Icon(Icons.Rounded.CreateNewFolder, null, modifier = Modifier.size(18.dp))
                        Spacer(modifier = Modifier.width(6.dp))
                        Text("Carpeta")
                    }
                }
            }

            val folders = uiState.filteredFolders
            val files = uiState.filteredFiles

            if (folders.isEmpty() && files.isEmpty()) {
                item {
                    EmptyStateCard(
                        icon = Icons.Rounded.EnhancedEncryption,
                        title = if (uiState.searchQuery.isNotBlank()) "Sin resultados" else "Bóveda lista para proteger archivos",
                        subtitle = if (uiState.searchQuery.isNotBlank()) {
                            "No hay elementos que coincidan con '${uiState.searchQuery}'."
                        } else {
                            "Importa archivos y decide manualmente si cifrarlos con AES-256-GCM o conservarlos sin cifrar. Bloquear la bóveda solo controla el acceso."
                        },
                        accent = accent
                    )
                }
            }

            // Folders
            items(folders, key = { "dir_${it.id}" }) { folder ->
                var menuExpanded by remember { mutableStateOf(false) }
                val selected = folder.id in uiState.selectedFolderIds
                Surface(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(MaterialTheme.shapes.medium)
                        .combinedClickable(
                            onClick = {
                                if (uiState.isMultiSelectActive) onToggleFolderSelection(folder.id)
                                else onNavigateFolder(folder.id)
                            },
                            onLongClick = { onFolderLongClick(folder.id) }
                        ),
                    shape = MaterialTheme.shapes.medium,
                    color = if (selected) accent.copy(alpha = 0.14f) else MaterialTheme.colorScheme.surfaceContainer,
                    border = BorderStroke(
                        1.dp,
                        if (selected) accent else MaterialTheme.colorScheme.outlineVariant
                    )
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(start = 14.dp, top = 10.dp, bottom = 10.dp, end = 4.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Icon(
                            imageVector = if (selected) Icons.Rounded.CheckCircle else Icons.Rounded.Folder,
                            contentDescription = "Carpeta",
                            tint = accent,
                            modifier = Modifier.size(28.dp)
                        )
                        Spacer(modifier = Modifier.width(12.dp))
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                folder.displayName,
                                style = MaterialTheme.typography.titleMedium,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                            Text(
                                "Carpeta cifrada · ${formatTimestamp(folder.updatedAt)}",
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                        Box {
                            IconButton(onClick = { menuExpanded = true }) {
                                Icon(Icons.Rounded.MoreVert, contentDescription = "Opciones de carpeta")
                            }
                            DropdownMenu(expanded = menuExpanded, onDismissRequest = { menuExpanded = false }) {
                                DropdownMenuItem(
                                    text = { Text("Renombrar") },
                                    onClick = {
                                        menuExpanded = false
                                        onFolderRename(folder)
                                    }
                                )
                                DropdownMenuItem(
                                    text = { Text("Mover a la papelera") },
                                    onClick = {
                                        menuExpanded = false
                                        onFolderTrash(folder.id)
                                    }
                                )
                            }
                        }
                    }
                }
            }

            // Files (NO media players — pure management, manual crypto control, verification & export)
            items(files, key = { "file_${it.id}" }) { file ->
                val selected = file.id in uiState.selectedFileIds
                val opState = uiState.encryptionStateFor(file)
                val opError = uiState.fileOperationErrors[file.id]
                val statusColor = when (opState) {
                    FileEncryptionState.ENCRYPTED -> MaterialTheme.colorScheme.primary
                    FileEncryptionState.UNENCRYPTED -> MaterialTheme.colorScheme.secondary
                    FileEncryptionState.ENCRYPTING -> MaterialTheme.colorScheme.primary
                    FileEncryptionState.DECRYPTING -> MaterialTheme.colorScheme.secondary
                    FileEncryptionState.ERROR -> MaterialTheme.colorScheme.error
                }
                val statusIcon = when (opState) {
                    FileEncryptionState.ENCRYPTED -> Icons.Rounded.Lock
                    FileEncryptionState.UNENCRYPTED -> Icons.Rounded.LockOpen
                    FileEncryptionState.ENCRYPTING -> Icons.Rounded.SyncLock
                    FileEncryptionState.DECRYPTING -> Icons.Rounded.SyncLock
                    FileEncryptionState.ERROR -> Icons.Rounded.ErrorOutline
                }
                Surface(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(MaterialTheme.shapes.medium)
                        .combinedClickable(
                            onClick = {
                                if (uiState.isMultiSelectActive) onToggleFileSelection(file.id)
                                else onFileClick(file)
                            },
                            onLongClick = { onToggleFileSelection(file.id) }
                        )
                        .testTag("file_item_${file.id}"),
                    shape = MaterialTheme.shapes.medium,
                    color = if (selected) accent.copy(alpha = 0.14f) else MaterialTheme.colorScheme.surfaceContainer,
                    border = BorderStroke(
                        1.dp,
                        if (selected) accent else MaterialTheme.colorScheme.outlineVariant
                    )
                ) {
                    var fileMenuExpanded by remember { mutableStateOf(false) }
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(start = 14.dp, top = 12.dp, bottom = 12.dp, end = 4.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Box(
                            modifier = Modifier
                                .size(42.dp)
                                .clip(RoundedCornerShape(10.dp))
                                .background(accent.copy(alpha = 0.12f)),
                            contentAlignment = Alignment.Center
                        ) {
                            Icon(
                                imageVector = if (selected) Icons.Rounded.CheckCircle else categoryIcon(file.category),
                                contentDescription = file.category.label,
                                tint = accent,
                                modifier = Modifier.size(22.dp)
                            )
                        }
                        Spacer(modifier = Modifier.width(12.dp))
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = file.displayName,
                                style = MaterialTheme.typography.titleMedium,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                            Spacer(modifier = Modifier.height(2.dp))
                            Text(
                                text = "${RecoveryManager.formatByteSize(file.sizeBytes)} · ${file.category.label} · ${file.plaintextSha256Hex.take(8)}",
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                maxLines = 1
                            )
                            Spacer(modifier = Modifier.height(5.dp))
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(6.dp)
                            ) {
                                StatusPill(
                                    text = opState.label,
                                    color = statusColor,
                                    icon = statusIcon,
                                    modifier = Modifier.testTag("file_status_${file.id}")
                                )
                                if (vaultId == VaultId.SECONDARY) {
                                    Text(
                                        text = "Inmutable",
                                        style = MaterialTheme.typography.labelSmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant
                                    )
                                }
                            }
                            if (opState == FileEncryptionState.ERROR && !opError.isNullOrBlank()) {
                                Spacer(modifier = Modifier.height(2.dp))
                                Text(
                                    text = opError,
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.error,
                                    maxLines = 2,
                                    overflow = TextOverflow.Ellipsis
                                )
                            }
                        }
                        Box {
                            IconButton(
                                onClick = { fileMenuExpanded = true },
                                modifier = Modifier.testTag("file_actions_menu_${file.id}")
                            ) {
                                Icon(Icons.Rounded.MoreVert, contentDescription = "Acciones del archivo")
                            }
                            DropdownMenu(
                                expanded = fileMenuExpanded,
                                onDismissRequest = { fileMenuExpanded = false }
                            ) {
                                DropdownMenuItem(
                                    text = { Text("Visualizar") },
                                    leadingIcon = { Icon(Icons.Rounded.Visibility, null) },
                                    onClick = {
                                        fileMenuExpanded = false
                                        onFileView(file)
                                    }
                                )
                                if (vaultId.allowModifyExisting) {
                                    if (!file.isEncrypted) {
                                        DropdownMenuItem(
                                            text = { Text("Cifrar") },
                                            leadingIcon = { Icon(Icons.Rounded.Lock, null) },
                                            onClick = {
                                                fileMenuExpanded = false
                                                onFileEncrypt(file)
                                            }
                                        )
                                    } else {
                                        DropdownMenuItem(
                                            text = { Text("Descifrar") },
                                            leadingIcon = { Icon(Icons.Rounded.LockOpen, null) },
                                            onClick = {
                                                fileMenuExpanded = false
                                                onFileDecrypt(file)
                                            }
                                        )
                                    }
                                }
                                DropdownMenuItem(
                                    text = { Text("Detalles y opciones") },
                                    leadingIcon = { Icon(Icons.Rounded.Info, null) },
                                    onClick = {
                                        fileMenuExpanded = false
                                        onFileClick(file)
                                    }
                                )
                            }
                        }
                    }
                }
            }
        }

        // FAB menu for importing files / packages / creating folders
        Box(
            modifier = Modifier
                .align(Alignment.BottomEnd)
                .padding(16.dp)
        ) {
            FloatingActionButton(
                onClick = { showAddMenu = true },
                containerColor = accent,
                contentColor = MaterialTheme.colorScheme.onPrimary,
                modifier = Modifier.testTag("workspace_fab")
            ) {
                Icon(Icons.Rounded.Add, contentDescription = "Añadir a la bóveda")
            }
            DropdownMenu(expanded = showAddMenu, onDismissRequest = { showAddMenu = false }) {
                DropdownMenuItem(
                    text = { Text("Importar archivo") },
                    leadingIcon = { Icon(Icons.Rounded.FileUpload, null) },
                    onClick = {
                        showAddMenu = false
                        onImportFile()
                    }
                )
                DropdownMenuItem(
                    text = { Text("Importar paquete cifrado (.bvdpack)") },
                    leadingIcon = { Icon(Icons.Rounded.UploadFile, null) },
                    onClick = {
                        showAddMenu = false
                        onImportEncryptedPackage()
                    }
                )
                DropdownMenuItem(
                    text = { Text("Nueva carpeta") },
                    leadingIcon = { Icon(Icons.Rounded.CreateNewFolder, null) },
                    onClick = {
                        showAddMenu = false
                        onCreateFolder()
                    }
                )
            }
        }
    }
}

@Composable
fun TrashTab(
    uiState: VaultUiState,
    vaultId: VaultId,
    onRestoreFile: (String) -> Unit,
    onRestoreFolder: (String) -> Unit,
    onDeletePermanent: (Set<String>, Set<String>) -> Unit,
    onEmptyTrash: () -> Unit
) {
    val accent = vaultAccentColor(vaultId)
    val folders = uiState.trashedFolders
    val files = uiState.trashedFiles

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        item {
            Surface(
                color = MaterialTheme.colorScheme.surfaceContainer,
                shape = MaterialTheme.shapes.medium,
                border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant)
            ) {
                Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text(
                            text = "Papelera privada (${folders.size + files.size})",
                            style = MaterialTheme.typography.titleMedium
                        )
                        if (folders.isNotEmpty() || files.isNotEmpty()) {
                            TextButton(
                                onClick = onEmptyTrash,
                                colors = ButtonDefaults.textButtonColors(contentColor = MaterialTheme.colorScheme.error)
                            ) {
                                Text("Vaciar")
                            }
                        }
                    }
                    Text(
                        text = "Los elementos permanecen cifrados mientras están en la papelera. Al eliminar definitivamente se borran el bloque y su clave envuelta. Nota: en memorias flash Android no puede garantizar un borrado físico irrecuperable.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }
        }

        if (folders.isEmpty() && files.isEmpty()) {
            item {
                EmptyStateCard(
                    icon = Icons.Rounded.RestoreFromTrash,
                    title = "Papelera vacía",
                    subtitle = "No hay archivos ni carpetas eliminados en ${vaultId.title}.",
                    accent = accent
                )
            }
        }

        items(folders, key = { "tdir_${it.id}" }) { folder ->
            Surface(
                color = MaterialTheme.colorScheme.surfaceContainer,
                shape = MaterialTheme.shapes.medium,
                border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant)
            ) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(start = 14.dp, top = 8.dp, bottom = 8.dp, end = 4.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Icon(Icons.Rounded.Folder, null, tint = MaterialTheme.colorScheme.onSurfaceVariant)
                    Spacer(modifier = Modifier.width(12.dp))
                    Column(modifier = Modifier.weight(1f)) {
                        Text(folder.displayName, style = MaterialTheme.typography.titleMedium, maxLines = 1)
                        Text("Carpeta cifrada", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                    IconButton(onClick = { onRestoreFolder(folder.id) }) {
                        Icon(Icons.Rounded.RestoreFromTrash, contentDescription = "Restaurar carpeta", tint = accent)
                    }
                    IconButton(onClick = { onDeletePermanent(emptySet(), setOf(folder.id)) }) {
                        Icon(Icons.Rounded.DeleteForever, contentDescription = "Eliminar definitivamente", tint = MaterialTheme.colorScheme.error)
                    }
                }
            }
        }

        items(files, key = { "tfile_${it.id}" }) { file ->
            Surface(
                color = MaterialTheme.colorScheme.surfaceContainer,
                shape = MaterialTheme.shapes.medium,
                border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant)
            ) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(start = 14.dp, top = 8.dp, bottom = 8.dp, end = 4.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Icon(categoryIcon(file.category), null, tint = MaterialTheme.colorScheme.onSurfaceVariant)
                    Spacer(modifier = Modifier.width(12.dp))
                    Column(modifier = Modifier.weight(1f)) {
                        Text(file.displayName, style = MaterialTheme.typography.titleMedium, maxLines = 1)
                        Text(
                            "${RecoveryManager.formatByteSize(file.sizeBytes)} · Cifrado",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                    IconButton(onClick = { onRestoreFile(file.id) }) {
                        Icon(Icons.Rounded.RestoreFromTrash, contentDescription = "Restaurar archivo", tint = accent)
                    }
                    IconButton(onClick = { onDeletePermanent(setOf(file.id), emptySet()) }) {
                        Icon(Icons.Rounded.DeleteForever, contentDescription = "Eliminar definitivamente", tint = MaterialTheme.colorScheme.error)
                    }
                }
            }
        }
    }
}

@Composable
fun AuditTab(
    uiState: VaultUiState,
    onRunAudit: () -> Unit,
    onCleanTempFiles: () -> Unit
) {
    val report = uiState.auditReport
    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        item {
            Surface(
                color = MaterialTheme.colorScheme.surfaceContainerHigh,
                shape = MaterialTheme.shapes.large,
                border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline)
            ) {
                Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(Icons.Rounded.VerifiedUser, null, tint = MaterialTheme.colorScheme.primary)
                        Spacer(modifier = Modifier.width(8.dp))
                        Text("Verificación de seguridad", style = MaterialTheme.typography.titleLarge)
                    }
                    Text(
                        "Comprueba autenticidad AES-256-GCM, SHA-256, claves, respaldos, temporales, bloqueo, permisos y aislamiento. Nunca modifica ni borra archivos automáticamente.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    Button(
                        onClick = onRunAudit,
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(48.dp)
                            .testTag("run_security_audit_button")
                    ) {
                        Icon(Icons.Rounded.Security, null, modifier = Modifier.size(18.dp))
                        Spacer(modifier = Modifier.width(8.dp))
                        Text("Ejecutar análisis completo")
                    }
                    if (report != null && report.tempFilesFound > 0) {
                        OutlinedButton(
                            onClick = onCleanTempFiles,
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(48.dp)
                        ) {
                            Icon(Icons.Rounded.CleaningServices, null, modifier = Modifier.size(18.dp))
                            Spacer(modifier = Modifier.width(8.dp))
                            Text("Limpiar ${report.tempFilesFound} temporal(es) manualmente")
                        }
                    }
                }
            }
        }

        if (report != null) {
            item {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    MetricChip("Correctos", report.passCount.toString(), MaterialTheme.colorScheme.primary, Modifier.weight(1f))
                    MetricChip("Avisos", report.warningCount.toString(), MaterialTheme.colorScheme.secondary, Modifier.weight(1f))
                    MetricChip("Críticos", report.criticalCount.toString(), MaterialTheme.colorScheme.error, Modifier.weight(1f))
                }
            }

            items(report.findings, key = { it.id }) { finding ->
                val color = severityColor(finding.severity)
                Surface(
                    color = MaterialTheme.colorScheme.surfaceContainer,
                    shape = MaterialTheme.shapes.medium,
                    border = BorderStroke(1.dp, color.copy(alpha = 0.3f))
                ) {
                    Row(modifier = Modifier.padding(14.dp), verticalAlignment = Alignment.Top) {
                        Icon(severityIcon(finding.severity), null, tint = color, modifier = Modifier.size(20.dp))
                        Spacer(modifier = Modifier.width(12.dp))
                        Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                            Text(finding.title, style = MaterialTheme.typography.titleSmall)
                            Text(
                                finding.detail,
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                            finding.recommendation?.let {
                                Text(
                                    "Recomendación: $it",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = color
                                )
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun MetricChip(label: String, value: String, color: androidx.compose.ui.graphics.Color, modifier: Modifier = Modifier) {
    Surface(
        modifier = modifier,
        color = color.copy(alpha = 0.12f),
        shape = MaterialTheme.shapes.medium,
        border = BorderStroke(1.dp, color.copy(alpha = 0.3f))
    ) {
        Column(modifier = Modifier.padding(12.dp), horizontalAlignment = Alignment.CenterHorizontally) {
            Text(value, style = MaterialTheme.typography.headlineSmall, color = color)
            Text(label, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
}

@Composable
fun SettingsTab(
    uiState: VaultUiState,
    vaultId: VaultId,
    onUpdateSettings: (LockMode, Int, Boolean) -> Unit,
    onToggleScreenCaptureProtection: (Boolean) -> Unit,
    onEnableDeviceBackup: () -> Unit,
    onDisableDeviceBackup: () -> Unit,
    onExportFullBackup: () -> Unit,
    onImportFullBackup: () -> Unit,
    onOpenSystemFiles: () -> Unit,
    onShowDialog: (ActiveDialog) -> Unit,
    onLockVault: () -> Unit
) {
    val summary = uiState.activeSummary ?: return
    var selectedMode by remember(summary.lockMode) { mutableStateOf(summary.lockMode) }
    var timeoutMinutes by remember(summary.autoLockTimeoutMinutes) { mutableIntStateOf(summary.autoLockTimeoutMinutes) }
    val flagSecure = uiState.flagSecureActive

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        // Lock policy
        item {
            SectionCard("Bloqueo personalizable", Icons.Rounded.Lock) {
                LockMode.entries.forEach { mode ->
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable {
                                selectedMode = mode
                                onUpdateSettings(mode, timeoutMinutes, flagSecure)
                            }
                            .padding(vertical = 6.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        RadioButton(
                            selected = selectedMode == mode,
                            onClick = {
                                selectedMode = mode
                                onUpdateSettings(mode, timeoutMinutes, flagSecure)
                            }
                        )
                        Column {
                            Text(mode.title, style = MaterialTheme.typography.titleSmall)
                            Text(mode.description, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                    }
                }
                if (selectedMode == LockMode.AUTO_TIMEOUT) {
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        listOf(1, 5, 15, 30).forEach { mins ->
                            FilterChip(
                                selected = timeoutMinutes == mins,
                                onClick = {
                                    timeoutMinutes = mins
                                    onUpdateSettings(selectedMode, mins, flagSecure)
                                },
                                label = { Text("${mins}m") }
                            )
                        }
                    }
                }
                Spacer(modifier = Modifier.height(6.dp))
                Button(
                    onClick = onLockVault,
                    colors = ButtonDefaults.buttonColors(
                        containerColor = MaterialTheme.colorScheme.errorContainer,
                        contentColor = MaterialTheme.colorScheme.error
                    ),
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(48.dp)
                        .testTag("settings_lock_vault_button")
                ) {
                    Icon(Icons.Rounded.Lock, null, modifier = Modifier.size(18.dp))
                    Spacer(modifier = Modifier.width(8.dp))
                    Text("BLOQUEAR BÓVEDA")
                }
            }
        }

        // Optional screenshot and screen recording protection (DataStore, OFF by default)
        item {
            SectionCard("Protección de pantalla", Icons.Rounded.Shield) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable { onToggleScreenCaptureProtection(!flagSecure) }
                        .padding(vertical = 4.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Column(modifier = Modifier.weight(1f).padding(end = 12.dp)) {
                        Text(
                            text = "Bloquear capturas y grabaciones de pantalla",
                            style = MaterialTheme.typography.titleSmall
                        )
                        Spacer(modifier = Modifier.height(2.dp))
                        Text(
                            text = "Impide realizar capturas de pantalla y grabaciones de vídeo mientras se muestran contenidos protegidos de la bóveda.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                    Switch(
                        checked = flagSecure,
                        onCheckedChange = onToggleScreenCaptureProtection,
                        modifier = Modifier.testTag("settings_block_screenshots_switch")
                    )
                }
                Text(
                    text = "Desactivarlo no reduce el cifrado de tus archivos. No protege frente a cámaras externas u otros métodos de grabación.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        }

        // Master Key & Emergency Reset
        item {
            SectionCard("Llave maestra (v${summary.keyVersion})", Icons.Rounded.Key) {
                summary.vmkFingerprintShort?.let {
                    Text("Huella VMK: $it", style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.primary)
                }
                OutlinedButton(
                    onClick = { onShowDialog(ActiveDialog.ChangePassword(vaultId)) },
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(48.dp)
                ) {
                    Text("Cambiar contraseña maestra")
                }
                OutlinedButton(
                    onClick = { onShowDialog(ActiveDialog.EmergencyReset(vaultId)) },
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(48.dp)
                        .testTag("settings_emergency_reset_button")
                ) {
                    Icon(Icons.Rounded.SyncLock, null, modifier = Modifier.size(18.dp))
                    Spacer(modifier = Modifier.width(8.dp))
                    Text("Restablecer llave maestra")
                }
            }
        }

        // Dual Independent Backups
        item {
            SectionCard("Respaldos y recuperación", Icons.Rounded.Fingerprint) {
                StatusPill(
                    text = if (summary.hasRecoveryBackup) "RESPALDO 1: CONFIGURADO" else "RESPALDO 1: PENDIENTE",
                    color = if (summary.hasRecoveryBackup) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.secondary
                )
                OutlinedButton(
                    onClick = { onShowDialog(ActiveDialog.ConfigureRecoveryBackup(vaultId)) },
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(48.dp)
                ) {
                    Text(if (summary.hasRecoveryBackup) "Reconfigurar primer respaldo" else "Configurar primer respaldo")
                }

                HorizontalDivider()

                StatusPill(
                    text = if (summary.hasDeviceBackup) "RESPALDO 2 (KEYSTORE): ACTIVO" else "RESPALDO 2 (KEYSTORE): PENDIENTE",
                    color = if (summary.hasDeviceBackup) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.secondary
                )
                Text(
                    "Vinculado exclusivamente al chip de seguridad de este dispositivo Android. No puede trasladarse directamente a otro teléfono.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                if (summary.hasDeviceBackup) {
                    OutlinedButton(
                        onClick = onDisableDeviceBackup,
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(48.dp)
                    ) { Text("Desactivar respaldo del dispositivo") }
                } else {
                    Button(
                        onClick = onEnableDeviceBackup,
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(48.dp)
                            .testTag("enable_device_backup_button")
                    ) {
                        Icon(Icons.Rounded.Fingerprint, null, modifier = Modifier.size(18.dp))
                        Spacer(modifier = Modifier.width(8.dp))
                        Text("Vincular con Biometría / Credencial")
                    }
                }
            }
        }

        // Device Transfer & Virtual Drive
        item {
            SectionCard("Cambio de teléfono y unidad virtual", Icons.Rounded.FolderShared) {
                Text(
                    "El paquete .bvdbackup contiene el manifiesto portable (sin la clave Keystore local), el índice cifrado y los bloques verificados por SHA-256.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                OutlinedButton(
                    onClick = onExportFullBackup,
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(48.dp)
                ) { Text("Exportar paquete de recuperación (.bvdbackup)") }
                OutlinedButton(
                    onClick = onImportFullBackup,
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(48.dp)
                ) { Text("Importar paquete de recuperación") }
                OutlinedButton(
                    onClick = onOpenSystemFiles,
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(48.dp)
                ) { Text("Abrir unidad 'Bóveda' en Archivos") }
            }
        }
    }
}

@Composable
private fun SectionCard(
    title: String,
    icon: androidx.compose.ui.graphics.vector.ImageVector,
    content: @Composable () -> Unit
) {
    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = MaterialTheme.shapes.large,
        color = MaterialTheme.colorScheme.surfaceContainer,
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant)
    ) {
        Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(icon, null, tint = MaterialTheme.colorScheme.primary, modifier = Modifier.size(20.dp))
                Spacer(modifier = Modifier.width(8.dp))
                Text(title, style = MaterialTheme.typography.titleMedium)
            }
            content()
        }
    }
}
