package com.example.ui

import android.app.Application
import android.content.Context
import android.net.Uri
import android.provider.OpenableColumns
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.example.vault.OnDemandFileSession
import com.example.vault.VaultManager
import com.example.vault.crypto.KeyDerivationManager
import com.example.vault.model.FileEncryptionState
import com.example.vault.model.ImportMode
import com.example.vault.model.LockMode
import com.example.vault.model.SortOption
import com.example.vault.model.VaultFileEntry
import com.example.vault.model.VaultId
import com.example.vault.model.VaultIndex
import com.example.vault.storage.VirtualStorageManager
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import javax.crypto.Cipher

class VaultViewModel(application: Application) : AndroidViewModel(application) {

    val vaultManager: VaultManager = VaultManager.getInstance(application)

    private val _uiState = MutableStateFlow(
        VaultUiState(
            virtualDriveAuthority = VirtualStorageManager.authority(application)
        )
    )
    val uiState: StateFlow<VaultUiState> = _uiState.asStateFlow()

    // Cached full index of currently selected unlocked vault (cleared immediately on lock!)
    private var currentIndex: VaultIndex? = null

    // Ephemeral on-demand preview handle (wiped and deleted immediately on close or vault lock).
    private var activeTempSession: OnDemandFileSession? = null

    init {
        observeSecurityPreferences()
        refreshSummaries()
        startAutoLockTicker()
    }

    private fun observeSecurityPreferences() {
        viewModelScope.launch {
            vaultManager.securityPreferences.blockScreenshotsFlow.collect { enabled ->
                _uiState.update { it.copy(flagSecureActive = enabled) }
            }
        }
    }

    private fun startAutoLockTicker() {
        viewModelScope.launch {
            while (true) {
                delay(15_000L)
                val lockedNow = vaultManager.checkAutoLockTimeouts()
                if (lockedNow.isNotEmpty()) {
                    val selected = _uiState.value.selectedVaultId
                    if (selected in lockedNow) {
                        closeTempPreview()
                        currentIndex = null
                        _uiState.update {
                            it.copy(
                                selectedVaultId = null,
                                folders = emptyList(),
                                files = emptyList(),
                                trashedFiles = emptyList(),
                                trashedFolders = emptyList(),
                                selectedFileIds = emptySet(),
                                selectedFolderIds = emptySet(),
                                fileOperationStates = emptyMap(),
                                fileOperationErrors = emptyMap(),
                                activeDialog = null,
                                snackbarMessage = "Bóveda bloqueada automáticamente por inactividad."
                            )
                        }
                    }
                    refreshSummaries()
                }
            }
        }
    }

    fun setBiometricAvailable(available: Boolean) {
        _uiState.update { it.copy(deviceBiometricAvailable = available) }
    }

    fun refreshSummaries() {
        val map = VaultId.entries.associateWith { vaultManager.repository(it).summary() }
        _uiState.update { it.copy(summaries = map) }
    }

    fun onVaultClicked(vaultId: VaultId) {
        val repo = vaultManager.repository(vaultId)
        when {
            !repo.isConfigured() -> _uiState.update { it.copy(activeDialog = ActiveDialog.SetupVault(vaultId)) }
            !repo.isUnlocked() -> _uiState.update { it.copy(activeDialog = ActiveDialog.UnlockVault(vaultId)) }
            else -> openWorkspace(vaultId)
        }
    }

    fun openWorkspace(vaultId: VaultId) {
        _uiState.update {
            it.copy(
                selectedVaultId = vaultId,
                activeTab = WorkspaceTab.FILES,
                currentFolderId = null,
                breadcrumbs = listOf(null to "Raíz"),
                searchQuery = "",
                selectedFileIds = emptySet(),
                selectedFolderIds = emptySet(),
                activeDialog = null
            )
        }
        reloadActiveVaultData()
        runSecurityAudit(isAutomatic = true, quiet = true)
    }

    fun backToHub() {
        closeTempPreview()
        currentIndex = null
        _uiState.update {
            it.copy(
                selectedVaultId = null,
                folders = emptyList(),
                files = emptyList(),
                trashedFolders = emptyList(),
                trashedFiles = emptyList(),
                selectedFileIds = emptySet(),
                selectedFolderIds = emptySet(),
                fileOperationStates = emptyMap(),
                fileOperationErrors = emptyMap(),
                searchQuery = "",
                activeDialog = null
            )
        }
        refreshSummaries()
    }

    fun selectTab(tab: WorkspaceTab) {
        _uiState.update {
            it.copy(
                activeTab = tab,
                selectedFileIds = emptySet(),
                selectedFolderIds = emptySet()
            )
        }
        if (tab == WorkspaceTab.AUDIT && _uiState.value.auditReport == null) {
            runSecurityAudit(isAutomatic = true, quiet = true)
        }
    }

    fun dismissDialog() {
        _uiState.update { it.copy(activeDialog = null) }
    }

    fun showDialog(dialog: ActiveDialog) {
        _uiState.update { it.copy(activeDialog = dialog) }
    }

    fun consumeSnackbar() {
        _uiState.update { it.copy(snackbarMessage = null) }
    }

    fun showMessage(msg: String) {
        _uiState.update { it.copy(snackbarMessage = msg) }
    }

    fun onAppBackgrounded() {
        vaultManager.onAppBackgrounded()
        val selected = _uiState.value.selectedVaultId
        if (selected != null && !vaultManager.repository(selected).isUnlocked()) {
            closeTempPreview()
            currentIndex = null
            _uiState.update {
                it.copy(
                    selectedVaultId = null,
                    folders = emptyList(),
                    files = emptyList(),
                    trashedFiles = emptyList(),
                    trashedFolders = emptyList(),
                    selectedFileIds = emptySet(),
                    selectedFolderIds = emptySet(),
                    fileOperationStates = emptyMap(),
                    fileOperationErrors = emptyMap(),
                    lastBlobInspection = emptyMap(),
                    activeDialog = null
                )
            }
        }
        refreshSummaries()
    }

    fun lockActiveVault() {
        closeTempPreview()
        val id = _uiState.value.selectedVaultId
        if (id != null) {
            vaultManager.repository(id).lock()
        } else {
            vaultManager.lockAll()
        }
        currentIndex = null
        _uiState.update {
            it.copy(
                selectedVaultId = null,
                currentFolderId = null,
                breadcrumbs = listOf(null to "Raíz"),
                folders = emptyList(),
                files = emptyList(),
                trashedFiles = emptyList(),
                trashedFolders = emptyList(),
                recentSearches = emptyList(),
                searchQuery = "",
                selectedFileIds = emptySet(),
                selectedFolderIds = emptySet(),
                fileOperationStates = emptyMap(),
                fileOperationErrors = emptyMap(),
                activeDialog = null,
                lastFileIntegrityMessage = emptyMap(),
                lastBlobInspection = emptyMap(),
                auditReport = null,
                snackbarMessage = "Bóveda bloqueada. Sesión invalidada y claves temporales eliminadas de memoria."
            )
        }
        refreshSummaries()
    }

    fun setupVault(
        vaultId: VaultId,
        password: CharArray,
        recoverySecret: CharArray?,
        normalizeRecoveryAsCode: Boolean
    ) {
        runBusy("Derivando llave con Argon2id y creando bóveda...") {
            try {
                vaultManager.repository(vaultId).setupNewVault(password, recoverySecret, normalizeRecoveryAsCode)
                refreshSummaries()
                openWorkspace(vaultId)
                showMessage("${vaultId.title} configurada con cifrado independiente AES-256-GCM.")
            } finally {
                KeyDerivationManager.zeroize(password)
                KeyDerivationManager.zeroize(recoverySecret)
            }
        }
    }

    fun unlockWithPassword(vaultId: VaultId, password: CharArray) {
        runBusy("Verificando llave maestra con Argon2id...") {
            val ok = try {
                vaultManager.repository(vaultId).unlockWithPassword(password)
            } finally {
                KeyDerivationManager.zeroize(password)
            }
            if (ok) {
                refreshSummaries()
                openWorkspace(vaultId)
            } else {
                showMessage("Contraseña incorrecta o verificación de integridad fallida.")
            }
        }
    }

    fun unlockWithRecoverySecret(vaultId: VaultId, secret: CharArray) {
        runBusy("Verificando respaldo de recuperación...") {
            val ok = try {
                vaultManager.repository(vaultId).unlockWithRecoverySecret(secret)
            } finally {
                KeyDerivationManager.zeroize(secret)
            }
            if (ok) {
                refreshSummaries()
                openWorkspace(vaultId)
                showMessage("Acceso recuperado mediante el primer respaldo.")
            } else {
                showMessage("La clave de recuperación no es válida.")
            }
        }
    }

    fun enableDeviceRecoveryWithCipher(vaultId: VaultId, cipher: Cipher) {
        runBusy("Vinculando respaldo a Android Keystore...") {
            vaultManager.repository(vaultId).enableDeviceRecoveryWithCipher(cipher)
            refreshSummaries()
            showMessage("Respaldo vinculado al dispositivo activado correctamente.")
        }
    }

    fun disableDeviceRecovery(vaultId: VaultId) {
        runBusy("Revocando clave del dispositivo...") {
            vaultManager.repository(vaultId).disableDeviceRecovery()
            refreshSummaries()
            showMessage("Respaldo vinculado al dispositivo desactivado.")
        }
    }

    fun unlockWithDeviceCipher(vaultId: VaultId, cipher: Cipher) {
        runBusy("Autorizando acceso mediante Android Keystore...") {
            val ok = vaultManager.repository(vaultId).unlockWithDeviceCipher(cipher)
            if (ok) {
                refreshSummaries()
                openWorkspace(vaultId)
                showMessage("Bóveda desbloqueada con credencial del dispositivo.")
            } else {
                showMessage("No se pudo verificar la autorización del dispositivo.")
            }
        }
    }

    fun emergencyResetWithDeviceCipher(vaultId: VaultId, cipher: Cipher, newPassword: CharArray) {
        runBusy("Restableciendo llave maestra de forma transaccional...") {
            val vmk = try {
                vaultManager.repository(vaultId).unwrapVmkWithDeviceCipher(cipher)
            } catch (t: Throwable) {
                KeyDerivationManager.zeroize(newPassword)
                throw t
            }
            try {
                vaultManager.repository(vaultId).emergencyResetMasterPasswordWithAuthorizedVmk(vmk, newPassword)
                refreshSummaries()
                openWorkspace(vaultId)
                showMessage("Llave maestra restablecida sin recifrar los archivos.")
            } finally {
                KeyDerivationManager.zeroize(vmk)
                KeyDerivationManager.zeroize(newPassword)
            }
        }
    }

    fun emergencyResetWithRecoverySecret(vaultId: VaultId, secret: CharArray, newPassword: CharArray) {
        runBusy("Restableciendo llave maestra de forma transaccional...") {
            val repo = vaultManager.repository(vaultId)
            val manifest = repo.loadManifest()
                ?: throw IllegalStateException("Bóveda no configurada.")
            val vmk = try {
                com.example.vault.crypto.RecoveryManager.unwrapVmkWithRecoverySecret(manifest, secret)
            } finally {
                KeyDerivationManager.zeroize(secret)
            }
            try {
                repo.emergencyResetMasterPasswordWithAuthorizedVmk(vmk, newPassword)
                refreshSummaries()
                openWorkspace(vaultId)
                showMessage("Llave maestra restablecida y verificada.")
            } finally {
                KeyDerivationManager.zeroize(vmk)
                KeyDerivationManager.zeroize(newPassword)
            }
        }
    }

    fun changeMasterPassword(vaultId: VaultId, currentPassword: CharArray, newPassword: CharArray) {
        runBusy("Re-protegiendo llaves con nueva contraseña maestra...") {
            val ok = try {
                vaultManager.repository(vaultId).changeMasterPassword(currentPassword, newPassword)
            } finally {
                KeyDerivationManager.zeroize(currentPassword)
                KeyDerivationManager.zeroize(newPassword)
            }
            if (ok) {
                dismissDialog()
                refreshSummaries()
                showMessage("Contraseña maestra actualizada. Todos los archivos mantienen sus claves individuales.")
            } else {
                showMessage("La contraseña actual no es correcta.")
            }
        }
    }

    fun configureUserRecoveryBackup(vaultId: VaultId, secret: CharArray, normalizeAsCode: Boolean) {
        runBusy("Configurando primer respaldo de recuperación...") {
            try {
                vaultManager.repository(vaultId).configureUserRecoveryBackup(secret, normalizeAsCode)
                dismissDialog()
                refreshSummaries()
                showMessage("Primer respaldo de recuperación guardado de forma segura.")
            } finally {
                KeyDerivationManager.zeroize(secret)
            }
        }
    }

    fun setScreenCaptureProtection(enabled: Boolean) {
        _uiState.update { it.copy(flagSecureActive = enabled) }
        viewModelScope.launch(Dispatchers.IO) {
            vaultManager.securityPreferences.setBlockScreenshotsEnabled(enabled)
        }
        showMessage(
            if (enabled) {
                "Bloqueo de capturas y grabaciones activado."
            } else {
                "Bloqueo de capturas y grabaciones desactivado. El cifrado sigue intacto."
            }
        )
    }

    fun updateSecuritySettings(
        vaultId: VaultId,
        lockMode: LockMode,
        timeoutMinutes: Int,
        flagSecure: Boolean
    ) {
        _uiState.update { it.copy(flagSecureActive = flagSecure) }
        runBusy("Guardando configuración de seguridad...") {
            vaultManager.securityPreferences.setBlockScreenshotsEnabled(flagSecure)
            vaultManager.repository(vaultId).updateSecuritySettings(lockMode, timeoutMinutes, flagSecure)
            refreshSummaries()
            showMessage("Configuración de seguridad actualizada.")
        }
    }

    fun reloadActiveVaultData() {
        val vaultId = _uiState.value.selectedVaultId ?: return
        val repo = vaultManager.repository(vaultId)
        if (!repo.isUnlocked()) {
            backToHub()
            return
        }
        viewModelScope.launch {
            val idx = withContext(Dispatchers.IO) {
                runCatching { repo.loadIndex("ui") }.getOrNull()
            } ?: return@launch
            currentIndex = idx
            applyFolderView(idx, _uiState.value.currentFolderId)
            refreshSummaries()
        }
    }

    private fun applyFolderView(idx: VaultIndex, folderId: String?) {
        val validFolderId = folderId?.takeIf { id -> idx.folders.any { it.id == id && !it.isTrashed } }
        val crumbs = buildBreadcrumbs(idx, validFolderId)
        val isSearching = _uiState.value.searchQuery.isNotBlank()
        val visibleFolders = if (isSearching) {
            idx.folders.filter { !it.isTrashed }
        } else {
            idx.folders.filter { !it.isTrashed && it.parentFolderId == validFolderId }
        }
        val visibleFiles = if (isSearching) {
            idx.files.filter { !it.isTrashed }
        } else {
            idx.files.filter { !it.isTrashed && it.parentFolderId == validFolderId }
        }
        _uiState.update {
            it.copy(
                currentFolderId = validFolderId,
                breadcrumbs = crumbs,
                folders = visibleFolders,
                files = visibleFiles,
                trashedFolders = idx.folders.filter { f -> f.isTrashed },
                trashedFiles = idx.files.filter { f -> f.isTrashed },
                recentSearches = idx.recentSearches
            )
        }
    }

    private fun buildBreadcrumbs(idx: VaultIndex, folderId: String?): List<Pair<String?, String>> {
        val result = mutableListOf<Pair<String?, String>>()
        var cursor = folderId
        val visited = mutableSetOf<String>()
        while (cursor != null && visited.add(cursor)) {
            val f = idx.folders.firstOrNull { it.id == cursor && !it.isTrashed } ?: break
            result.add(0, f.id to f.displayName)
            cursor = f.parentFolderId
        }
        result.add(0, null to "Raíz")
        return result
    }

    fun navigateToFolder(folderId: String?) {
        val idx = currentIndex ?: return
        _uiState.update { it.copy(selectedFileIds = emptySet(), selectedFolderIds = emptySet(), searchQuery = "") }
        applyFolderView(idx, folderId)
    }

    fun updateSearchQuery(query: String) {
        _uiState.update { it.copy(searchQuery = query) }
        currentIndex?.let { applyFolderView(it, _uiState.value.currentFolderId) }
    }

    fun submitSearch(query: String) {
        val vaultId = _uiState.value.selectedVaultId ?: return
        updateSearchQuery(query)
        if (query.trim().isNotEmpty()) {
            viewModelScope.launch(Dispatchers.IO) {
                runCatching { vaultManager.repository(vaultId).recordRecentSearch(query) }
            }
        }
    }

    fun clearRecentSearches() {
        val vaultId = _uiState.value.selectedVaultId ?: return
        viewModelScope.launch(Dispatchers.IO) {
            runCatching { vaultManager.repository(vaultId).clearRecentSearches() }
            reloadActiveVaultData()
        }
    }

    fun setSortOption(option: SortOption) {
        _uiState.update { it.copy(sortOption = option) }
    }

    fun toggleFileSelection(fileId: String) {
        _uiState.update { state ->
            val updated = if (fileId in state.selectedFileIds) state.selectedFileIds - fileId else state.selectedFileIds + fileId
            state.copy(selectedFileIds = updated)
        }
    }

    fun toggleFolderSelection(folderId: String) {
        _uiState.update { state ->
            val updated = if (folderId in state.selectedFolderIds) state.selectedFolderIds - folderId else state.selectedFolderIds + folderId
            state.copy(selectedFolderIds = updated)
        }
    }

    fun clearSelection() {
        _uiState.update { it.copy(selectedFileIds = emptySet(), selectedFolderIds = emptySet()) }
    }

    fun allActiveFolders(): List<com.example.vault.model.VaultFolderEntry> =
        currentIndex?.folders?.filter { !it.isTrashed } ?: emptyList()

    fun createFolder(name: String) {
        val vaultId = _uiState.value.selectedVaultId ?: return
        val parent = _uiState.value.currentFolderId
        runBusy("Creando carpeta cifrada...") {
            vaultManager.repository(vaultId).createFolder(name, parent)
            dismissDialog()
            reloadActiveVaultData()
            showMessage("Carpeta creada y protegida en el índice cifrado.")
        }
    }

    fun requestImportChoice(context: Context, uri: Uri) {
        if (_uiState.value.selectedVaultId == null) return
        val (name, mime) = resolveDisplayNameAndMime(context, uri)
        val sizeBytes = resolveFileSize(context, uri)
        showDialog(ActiveDialog.ImportChoice(uri.toString(), name, sizeBytes, mimeType = mime))
    }

    fun importFileFromUri(
        context: Context,
        uri: Uri,
        mode: ImportMode,
        preferredDisplayName: String? = null,
        preferredMimeType: String? = null
    ) {
        val vaultId = _uiState.value.selectedVaultId ?: return
        val parent = _uiState.value.currentFolderId
        val statusMsg = when (mode) {
            ImportMode.ENCRYPTED -> "Cifrando copia en flujo AES-256-GCM y verificando integridad..."
            ImportMode.UNENCRYPTED -> "Importando copia privada sin cifrar..."
        }
        runBusy(statusMsg) {
            try {
                val (queriedName, queriedMime) = resolveDisplayNameAndMime(context, uri)
                val name = preferredDisplayName?.takeIf { it.isNotBlank() } ?: queriedName
                val mime = preferredMimeType?.takeIf { it.isNotBlank() && it != "application/octet-stream" } ?: queriedMime
                val stream = context.contentResolver.openInputStream(uri)
                    ?: throw IllegalStateException("No se pudo abrir el archivo seleccionado.")
                val entry = stream.use { input ->
                    vaultManager.repository(vaultId).importFileWithMode(
                        input = input,
                        displayName = name,
                        mimeType = mime,
                        parentFolderId = parent,
                        mode = mode
                    )
                }
                dismissDialog()
                updateFileOpState(
                    entry.id,
                    if (entry.isEncrypted) FileEncryptionState.ENCRYPTED else FileEncryptionState.UNENCRYPTED,
                    null
                )
                reloadActiveVaultData()
                showMessage(
                    when (mode) {
                        ImportMode.ENCRYPTED -> "Copia '$name' cifrada y verificada (${entry.encryptedStorageName})."
                        ImportMode.UNENCRYPTED -> "Copia '$name' guardada sin cifrar."
                    }
                )
            } catch (t: Throwable) {
                val errMsg = t.message ?: "Error al importar el archivo."
                _uiState.update { state ->
                    val current = state.activeDialog
                    if (current is ActiveDialog.ImportChoice) {
                        state.copy(activeDialog = current.copy(errorMessage = errMsg))
                    } else {
                        state
                    }
                }
                throw t
            }
        }
    }

    fun encryptFile(fileId: String) {
        val vaultId = _uiState.value.selectedVaultId ?: return
        updateFileOpState(fileId, FileEncryptionState.ENCRYPTING, null)
        runBusy("Cifrando archivo con AES-256-GCM (BVD2)...") {
            try {
                val updated = vaultManager.repository(vaultId).encryptExistingFile(fileId)
                updateFileOpState(fileId, FileEncryptionState.ENCRYPTED, null)
                dismissDialog()
                reloadActiveVaultData()
                showMessage("Archivo '${updated.displayName}' cifrado y verificado.")
            } catch (t: Throwable) {
                val msg = t.message ?: "Error al cifrar archivo."
                updateFileOpState(fileId, FileEncryptionState.ERROR, msg)
                throw t
            }
        }
    }

    fun decryptFile(fileId: String) {
        val vaultId = _uiState.value.selectedVaultId ?: return
        updateFileOpState(fileId, FileEncryptionState.DECRYPTING, null)
        runBusy("Verificando integridad y creando copia sin cifrar...") {
            try {
                val copy = vaultManager.repository(vaultId).decryptExistingFile(fileId)
                // Original encrypted file remains intact and encrypted.
                updateFileOpState(fileId, FileEncryptionState.ENCRYPTED, null)
                updateFileOpState(copy.id, FileEncryptionState.UNENCRYPTED, null)
                dismissDialog()
                reloadActiveVaultData()
                showMessage("Copia sin cifrar '${copy.displayName}' creada. El original cifrado se conservó intacto.")
            } catch (t: Throwable) {
                val msg = t.message ?: "Error al descifrar archivo."
                updateFileOpState(fileId, FileEncryptionState.ERROR, msg)
                throw t
            }
        }
    }

    fun encryptSelectedFiles() {
        val vaultId = _uiState.value.selectedVaultId ?: return
        val ids = _uiState.value.selectedFileIds
        if (ids.isEmpty()) return
        clearSelection()
        runBusy("Cifrando ${ids.size} archivo(s) seleccionado(s)...") {
            val result = vaultManager.repository(vaultId).batchEncryptFiles(ids) { fId, state, err ->
                updateFileOpState(fId, state, err)
            }
            reloadActiveVaultData()
            val summary = buildString {
                append("${result.succeeded.size} cifrado(s)")
                if (result.skipped.isNotEmpty()) append(" · ${result.skipped.size} omitido(s)")
                if (result.failed.isNotEmpty()) append(" · ${result.failed.size} con error")
            }
            showMessage("Lote completado: $summary.")
        }
    }

    fun decryptSelectedFiles(fileIds: Set<String>) {
        val vaultId = _uiState.value.selectedVaultId ?: return
        if (fileIds.isEmpty()) return
        clearSelection()
        dismissDialog()
        runBusy("Verificando y creando copias sin cifrar (${fileIds.size})...") {
            val result = vaultManager.repository(vaultId).batchDecryptFiles(fileIds) { fId, state, err ->
                updateFileOpState(fId, state, err)
            }
            reloadActiveVaultData()
            val summary = buildString {
                append("${result.succeeded.size} copia(s) creada(s)")
                if (result.skipped.isNotEmpty()) append(" · ${result.skipped.size} omitido(s)")
                if (result.failed.isNotEmpty()) append(" · ${result.failed.size} con error")
            }
            showMessage("Originales cifrados conservados · $summary.")
        }
    }

    fun openFileOnDemand(file: VaultFileEntry) {
        val vaultId = _uiState.value.selectedVaultId ?: return
        closeTempPreview()
        runBusy(if (file.isEncrypted) "Verificando y descifrando temporalmente..." else "Verificando integridad SHA-256...") {
            val session = vaultManager.repository(vaultId).openFileOnDemand(file.id)
            activeTempSession = session
            showDialog(
                ActiveDialog.TempFileViewer(
                    file = session.entry,
                    isTemporaryDecryptedCopy = session.isTemporaryDecryptedCopy,
                    textPreview = session.textPreview,
                    isBinaryOnly = session.isBinaryOnly,
                    imagePreview = session.imagePreview
                )
            )
        }
    }

    fun closeTempPreview() {
        val existing = activeTempSession
        activeTempSession = null
        existing?.close()
        if (_uiState.value.activeDialog is ActiveDialog.TempFileViewer) {
            _uiState.update { it.copy(activeDialog = null) }
        }
    }

    private fun updateFileOpState(fileId: String, state: FileEncryptionState, error: String?) {
        _uiState.update { current ->
            val nextStates = current.fileOperationStates + (fileId to state)
            val nextErrors = if (error != null) {
                current.fileOperationErrors + (fileId to error)
            } else {
                current.fileOperationErrors - fileId
            }
            current.copy(fileOperationStates = nextStates, fileOperationErrors = nextErrors)
        }
    }

    fun importEncryptedPackageFromUri(context: Context, uri: Uri, passphrase: CharArray) {
        val vaultId = _uiState.value.selectedVaultId ?: return
        val parent = _uiState.value.currentFolderId
        runBusy("Verificando e importando paquete cifrado...") {
            try {
                val stream = context.contentResolver.openInputStream(uri)
                    ?: throw IllegalStateException("No se pudo abrir el paquete .bvdpack.")
                val entry = stream.use { input ->
                    vaultManager.repository(vaultId).importEncryptedPackage(input, passphrase, parent)
                }
                dismissDialog()
                reloadActiveVaultData()
                showMessage("Paquete '${entry.displayName}' verificado e importado.")
            } finally {
                KeyDerivationManager.zeroize(passphrase)
            }
        }
    }

    fun exportFileDecryptedToUri(context: Context, file: VaultFileEntry, targetUri: Uri) {
        val vaultId = _uiState.value.selectedVaultId ?: return
        runBusy("Verificando autenticidad y exportando original...") {
            val out = context.contentResolver.openOutputStream(targetUri)
                ?: throw IllegalStateException("No se pudo abrir el destino de exportación.")
            out.use { output ->
                vaultManager.repository(vaultId).exportFileDecrypted(file.id, output)
            }
            dismissDialog()
            showMessage("Exportación original completada y verificada.")
        }
    }

    fun exportFileEncryptedToUri(context: Context, file: VaultFileEntry, targetUri: Uri, passphrase: CharArray) {
        val vaultId = _uiState.value.selectedVaultId ?: return
        runBusy("Generando paquete cifrado portátil...") {
            try {
                val out = context.contentResolver.openOutputStream(targetUri)
                    ?: throw IllegalStateException("No se pudo abrir el destino.")
                out.use { output ->
                    vaultManager.repository(vaultId).exportFileEncryptedPackage(file.id, output, passphrase)
                }
                dismissDialog()
                showMessage("Paquete cifrado .bvdpack exportado correctamente.")
            } finally {
                KeyDerivationManager.zeroize(passphrase)
            }
        }
    }

    fun exportRawBlobToUri(context: Context, file: VaultFileEntry, targetUri: Uri) {
        val vaultId = _uiState.value.selectedVaultId ?: return
        runBusy("Exportando contenedor cifrado bruto (.vlt)...") {
            val out = context.contentResolver.openOutputStream(targetUri)
                ?: throw IllegalStateException("No se pudo abrir el destino de exportación.")
            out.use { output ->
                vaultManager.repository(vaultId).exportRawBlob(file.id, output)
            }
            dismissDialog()
            showMessage("Contenedor bruto '${file.encryptedStorageName}' exportado sin descifrar.")
        }
    }

    fun inspectFileOnDisk(fileId: String) {
        val vaultId = _uiState.value.selectedVaultId ?: return
        runBusy("Leyendo bytes reales en disco...") {
            val report = vaultManager.repository(vaultId).inspectBlobOnDisk(fileId)
            _uiState.update {
                it.copy(lastBlobInspection = it.lastBlobInspection + (fileId to report))
            }
            showMessage(
                if (report.hasEncryptedHeader) {
                    "Verificado en disco: ${report.headerLabel} · Entropía ${report.formattedEntropy}"
                } else {
                    "Aviso en disco: ${report.headerLabel}"
                }
            )
        }
    }

    fun exportFullBackupToUri(context: Context, vaultId: VaultId, targetUri: Uri) {
        runBusy("Creando paquete de recuperación cifrado...") {
            val out = context.contentResolver.openOutputStream(targetUri)
                ?: throw IllegalStateException("No se pudo abrir el destino del respaldo.")
            out.use { output ->
                vaultManager.repository(vaultId).exportFullRecoveryBackup(output)
            }
            showMessage("Paquete de recuperación exportado (sin el respaldo Keystore del dispositivo).")
        }
    }

    fun importFullBackupFromUri(
        context: Context,
        vaultId: VaultId,
        uri: Uri,
        credential: CharArray,
        useRecoverySecret: Boolean
    ) {
        runBusy("Verificando integridad y descifrado de respaldo...") {
            try {
                val stream = context.contentResolver.openInputStream(uri)
                    ?: throw IllegalStateException("No se pudo abrir el archivo de respaldo.")
                val res = stream.use { input ->
                    vaultManager.repository(vaultId).importFullRecoveryBackup(input, credential, useRecoverySecret)
                }
                dismissDialog()
                refreshSummaries()
                openWorkspace(vaultId)
                showMessage("Respaldo restaurado: ${res.filesVerified}/${res.filesRestored} verificados. Configura el nuevo respaldo del dispositivo.")
            } finally {
                KeyDerivationManager.zeroize(credential)
            }
        }
    }

    fun verifySingleFile(fileId: String) {
        val vaultId = _uiState.value.selectedVaultId ?: return
        runBusy("Verificando autenticidad AES-256-GCM y SHA-256...") {
            val status = vaultManager.repository(vaultId).verifySingleFile(fileId)
            _uiState.update {
                it.copy(lastFileIntegrityMessage = it.lastFileIntegrityMessage + (fileId to (status.isHealthy to status.message)))
            }
            showMessage(if (status.isHealthy) "Integridad verificada." else "Alerta: ${status.message}")
        }
    }

    fun renameFile(fileId: String, newName: String) {
        val vaultId = _uiState.value.selectedVaultId ?: return
        runBusy("Actualizando nombre cifrado...") {
            vaultManager.repository(vaultId).renameFile(fileId, newName)
            dismissDialog()
            reloadActiveVaultData()
            showMessage("Nombre actualizado.")
        }
    }

    fun renameFolder(folderId: String, newName: String) {
        val vaultId = _uiState.value.selectedVaultId ?: return
        runBusy("Actualizando carpeta...") {
            vaultManager.repository(vaultId).renameFolder(folderId, newName)
            dismissDialog()
            reloadActiveVaultData()
            showMessage("Carpeta renombrada.")
        }
    }

    fun moveFile(fileId: String, targetFolderId: String?) {
        val vaultId = _uiState.value.selectedVaultId ?: return
        runBusy("Moviendo elemento...") {
            vaultManager.repository(vaultId).moveFile(fileId, targetFolderId)
            dismissDialog()
            reloadActiveVaultData()
            showMessage("Archivo movido sin alterar su contenido cifrado.")
        }
    }

    fun moveSelectedToTrash() {
        val vaultId = _uiState.value.selectedVaultId ?: return
        val fIds = _uiState.value.selectedFileIds
        val dIds = _uiState.value.selectedFolderIds
        runBusy("Moviendo a la papelera privada...") {
            val repo = vaultManager.repository(vaultId)
            if (fIds.isNotEmpty()) repo.moveFilesToTrash(fIds)
            dIds.forEach { repo.moveFolderToTrash(it) }
            clearSelection()
            reloadActiveVaultData()
            showMessage("Elementos movidos a la papelera cifrada.")
        }
    }

    fun moveFileToTrash(fileId: String) {
        val vaultId = _uiState.value.selectedVaultId ?: return
        runBusy("Moviendo a la papelera privada...") {
            vaultManager.repository(vaultId).moveFilesToTrash(setOf(fileId))
            dismissDialog()
            reloadActiveVaultData()
            showMessage("Archivo movido a la papelera cifrada.")
        }
    }

    fun moveFolderToTrash(folderId: String) {
        val vaultId = _uiState.value.selectedVaultId ?: return
        runBusy("Moviendo carpeta a la papelera...") {
            vaultManager.repository(vaultId).moveFolderToTrash(folderId)
            reloadActiveVaultData()
            showMessage("Carpeta movida a la papelera cifrada.")
        }
    }

    fun restoreFile(fileId: String) {
        val vaultId = _uiState.value.selectedVaultId ?: return
        runBusy("Restaurando archivo...") {
            vaultManager.repository(vaultId).restoreFilesFromTrash(setOf(fileId))
            reloadActiveVaultData()
            showMessage("Archivo restaurado.")
        }
    }

    fun restoreFolder(folderId: String) {
        val vaultId = _uiState.value.selectedVaultId ?: return
        runBusy("Restaurando carpeta...") {
            vaultManager.repository(vaultId).restoreFolderFromTrash(folderId)
            reloadActiveVaultData()
            showMessage("Carpeta y su contenido restaurados.")
        }
    }

    fun deletePermanently(fileIds: Set<String>, folderIds: Set<String>) {
        val vaultId = _uiState.value.selectedVaultId ?: return
        runBusy("Eliminando elementos y claves definitivamente...") {
            val repo = vaultManager.repository(vaultId)
            if (fileIds.isNotEmpty()) repo.deleteFilesPermanently(fileIds)
            if (folderIds.isNotEmpty()) repo.deleteFoldersPermanently(folderIds)
            clearSelection()
            dismissDialog()
            reloadActiveVaultData()
            showMessage("Eliminados definitivamente de la bóveda.")
        }
    }

    fun emptyTrash() {
        val vaultId = _uiState.value.selectedVaultId ?: return
        runBusy("Vaciando papelera cifrada...") {
            vaultManager.repository(vaultId).emptyTrash()
            dismissDialog()
            reloadActiveVaultData()
            showMessage("Papelera vaciada.")
        }
    }

    fun runSecurityAudit(isAutomatic: Boolean = false, quiet: Boolean = false) {
        viewModelScope.launch {
            if (!quiet) _uiState.update { it.copy(isBusy = true, busyMessage = "Analizando seguridad e integridad...") }
            val report = withContext(Dispatchers.IO) {
                vaultManager.auditManager.runAudit(isAutomatic = isAutomatic)
            }
            _uiState.update {
                it.copy(
                    auditReport = report,
                    isBusy = false,
                    busyMessage = null,
                    snackbarMessage = if (!quiet) "Análisis completado (sin modificar archivos)." else it.snackbarMessage
                )
            }
        }
    }

    fun cleanTempFilesManually() {
        runBusy("Limpiando archivos temporales interrumpidos...") {
            var removed = 0
            VaultId.entries.forEach { id -> removed += vaultManager.repository(id).config.cleanTempDirectory() }
            runSecurityAudit(isAutomatic = false, quiet = true)
            showMessage("Se eliminaron $removed archivo(s) temporal(es).")
        }
    }

    private fun runBusy(message: String, block: suspend () -> Unit) {
        if (_uiState.value.isBusy) return
        viewModelScope.launch {
            _uiState.update { it.copy(isBusy = true, busyMessage = message) }
            try {
                withContext(Dispatchers.IO) { block() }
            } catch (t: Throwable) {
                showMessage(t.message ?: "Error al ejecutar la operación segura.")
            } finally {
                _uiState.update { it.copy(isBusy = false, busyMessage = null) }
            }
        }
    }

    override fun onCleared() {
        closeTempPreview()
        super.onCleared()
    }

    private fun resolveDisplayNameAndMime(context: Context, uri: Uri): Pair<String, String> {
        var name: String? = null
        val contentMime = runCatching { context.contentResolver.getType(uri) }.getOrNull()
        runCatching {
            context.contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { cursor ->
                if (cursor.moveToFirst()) {
                    val idx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                    if (idx >= 0) {
                        name = cursor.getString(idx)?.takeIf { it.isNotBlank() }
                    }
                }
            }
        }
        val finalName = name
            ?: uri.lastPathSegment?.substringAfterLast('/')?.takeIf { it.isNotBlank() }
            ?: "archivo_${System.currentTimeMillis()}.bin"
        val ext = finalName.substringAfterLast('.', "").lowercase()
        val inferredMime = if (ext.isNotBlank()) {
            android.webkit.MimeTypeMap.getSingleton().getMimeTypeFromExtension(ext)
                ?: when (ext) {
                    "txt", "md", "csv", "log" -> "text/plain"
                    "pdf" -> "application/pdf"
                    "jpg", "jpeg" -> "image/jpeg"
                    "png" -> "image/png"
                    "webp" -> "image/webp"
                    "json" -> "application/json"
                    else -> null
                }
        } else null
        val resolvedMime = when {
            !contentMime.isNullOrBlank() && contentMime != "application/octet-stream" -> contentMime
            !inferredMime.isNullOrBlank() -> inferredMime
            else -> contentMime ?: "application/octet-stream"
        }
        return finalName to resolvedMime
    }

    private fun resolveFileSize(context: Context, uri: Uri): Long? {
        val queried = runCatching {
            context.contentResolver.query(uri, arrayOf(OpenableColumns.SIZE), null, null, null)?.use { cursor ->
                if (cursor.moveToFirst()) {
                    val idx = cursor.getColumnIndex(OpenableColumns.SIZE)
                    if (idx >= 0 && !cursor.isNull(idx)) cursor.getLong(idx) else null
                } else null
            }
        }.getOrNull()
        if (queried != null) return queried
        if (uri.scheme == "file") {
            val path = uri.path ?: return null
            val f = java.io.File(path)
            if (f.exists() && f.isFile) return f.length()
        }
        return null
    }
}
