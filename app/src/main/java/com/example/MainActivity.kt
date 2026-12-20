package com.example

import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Bundle
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.example.ui.ActiveDialog
import com.example.ui.VaultViewModel
import com.example.ui.components.BusyOverlay
import com.example.ui.components.ChangePasswordDialog
import com.example.ui.components.ConfigureRecoveryBackupDialog
import com.example.ui.components.ConfirmDangerDialog
import com.example.ui.components.ConfirmDecryptInVaultDialog
import com.example.ui.components.EmergencyResetDialog
import com.example.ui.components.FileDetailsSheet
import com.example.ui.components.ImportChoiceDialog
import com.example.ui.components.ImportFullBackupDialog
import com.example.ui.components.MoveFileDialog
import com.example.ui.components.PassphrasePromptDialog
import com.example.ui.components.SetupVaultDialog
import com.example.ui.components.SimpleTextInputDialog
import com.example.ui.components.TempFileViewerDialog
import com.example.ui.components.UnlockVaultDialog
import com.example.ui.screens.VaultHubScreen
import com.example.ui.screens.VaultWorkspaceScreen
import com.example.ui.theme.BovedaTheme
import com.example.vault.crypto.KeyDerivationManager
import com.example.vault.model.ImportMode
import com.example.vault.model.VaultFileEntry
import com.example.vault.model.VaultId
import com.example.vault.security.SecureWindowManager
import com.example.vault.storage.VirtualStorageManager
import javax.crypto.Cipher

class MainActivity : FragmentActivity() {

    private var viewModelRef: VaultViewModel? = null
    internal var isSafPickerActive: Boolean = false

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        val vm = ViewModelProvider(this)[VaultViewModel::class.java]
        viewModelRef = vm

        // Disabled by default on fresh install; preserves persisted opt-in state across recreation.
        SecureWindowManager.applySecureFlag(this, vm.uiState.value.flagSecureActive)

        setContent {
            val uiState by vm.uiState.collectAsStateWithLifecycle()

            LaunchedEffect(uiState.flagSecureActive) {
                SecureWindowManager.applySecureFlag(this@MainActivity, uiState.flagSecureActive)
            }

            LaunchedEffect(Unit) {
                val bm = BiometricManager.from(this@MainActivity)
                val authenticators = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                    BiometricManager.Authenticators.BIOMETRIC_STRONG or BiometricManager.Authenticators.DEVICE_CREDENTIAL
                } else {
                    BiometricManager.Authenticators.BIOMETRIC_STRONG
                }
                vm.setBiometricAvailable(bm.canAuthenticate(authenticators) == BiometricManager.BIOMETRIC_SUCCESS)
            }

            BovedaTheme {
                BovedaApp(
                    vm = vm,
                    activity = this@MainActivity,
                    onPromptBiometric = { title, subtitle, cipher, onSuccess, onError ->
                        showBiometricPrompt(title, subtitle, cipher, onSuccess, onError)
                    }
                )
            }
        }
    }

    override fun onResume() {
        super.onResume()
        SecureWindowManager.applySecureFlag(this, viewModelRef?.uiState?.value?.flagSecureActive == true)
    }

    override fun onStop() {
        super.onStop()
        // Do not trigger LOCK_ON_EXIT while the user is actively selecting a file in the system SAF picker.
        if (!isSafPickerActive) {
            viewModelRef?.onAppBackgrounded()
        }
    }

    private fun showBiometricPrompt(
        title: String,
        subtitle: String,
        cipher: Cipher,
        onSuccess: (Cipher) -> Unit,
        onError: (String) -> Unit
    ) {
        val executor = ContextCompat.getMainExecutor(this)
        val callback = object : BiometricPrompt.AuthenticationCallback() {
            override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                val authedCipher = result.cryptoObject?.cipher ?: cipher
                onSuccess(authedCipher)
            }

            override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                if (errorCode != BiometricPrompt.ERROR_USER_CANCELED &&
                    errorCode != BiometricPrompt.ERROR_NEGATIVE_BUTTON
                ) {
                    onError(errString.toString())
                }
            }

            override fun onAuthenticationFailed() {
                onError("Autenticación no reconocida.")
            }
        }
        val prompt = BiometricPrompt(this, executor, callback)
        val infoBuilder = BiometricPrompt.PromptInfo.Builder()
            .setTitle(title)
            .setSubtitle(subtitle)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            infoBuilder.setAllowedAuthenticators(
                BiometricManager.Authenticators.BIOMETRIC_STRONG or
                    BiometricManager.Authenticators.DEVICE_CREDENTIAL
            )
        } else {
            infoBuilder.setNegativeButtonText("Cancelar")
        }
        prompt.authenticate(infoBuilder.build(), BiometricPrompt.CryptoObject(cipher))
    }
}

@Composable
private fun BovedaApp(
    vm: VaultViewModel,
    activity: MainActivity,
    onPromptBiometric: (String, String, Cipher, (Cipher) -> Unit, (String) -> Unit) -> Unit
) {
    val uiState by vm.uiState.collectAsStateWithLifecycle()
    val snackbarHostState = remember { SnackbarHostState() }

    var pendingExportDecrypted by remember { mutableStateOf<VaultFileEntry?>(null) }
    var pendingExportRaw by remember { mutableStateOf<VaultFileEntry?>(null) }
    var pendingExportEncrypted by remember { mutableStateOf<Pair<VaultFileEntry, CharArray>?>(null) }
    var pendingExportFullBackupVault by remember { mutableStateOf<VaultId?>(null) }
    var pendingImportFullBackupVault by remember { mutableStateOf<VaultId?>(null) }

    fun launchSafSafely(block: () -> Unit) {
        activity.isSafPickerActive = true
        runCatching { block() }.onFailure { err ->
            activity.isSafPickerActive = false
            vm.showMessage(err.message ?: "No se pudo abrir el selector de archivos del sistema.")
        }
    }

    // Zero-permission Android Storage Access Framework launchers
    val importFileLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument()
    ) { uri: Uri? ->
        activity.isSafPickerActive = false
        if (uri != null) {
            runCatching {
                activity.contentResolver.takePersistableUriPermission(
                    uri,
                    Intent.FLAG_GRANT_READ_URI_PERMISSION
                )
            }
            vm.requestImportChoice(activity, uri)
        }
    }

    val importPackageLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument()
    ) { uri: Uri? ->
        activity.isSafPickerActive = false
        if (uri != null) {
            runCatching {
                activity.contentResolver.takePersistableUriPermission(
                    uri,
                    Intent.FLAG_GRANT_READ_URI_PERMISSION
                )
            }
            vm.showDialog(ActiveDialog.ImportEncryptedPackage(uri.toString()))
        }
    }

    val importBackupLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument()
    ) { uri: Uri? ->
        activity.isSafPickerActive = false
        val vaultId = pendingImportFullBackupVault ?: uiState.selectedVaultId
        pendingImportFullBackupVault = null
        if (uri != null && vaultId != null) {
            runCatching {
                activity.contentResolver.takePersistableUriPermission(
                    uri,
                    Intent.FLAG_GRANT_READ_URI_PERMISSION
                )
            }
            vm.showDialog(ActiveDialog.ImportFullBackup(vaultId, uri.toString()))
        }
    }

    val exportDecryptedLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.CreateDocument("*/*")
    ) { uri: Uri? ->
        activity.isSafPickerActive = false
        val file = pendingExportDecrypted
        pendingExportDecrypted = null
        if (uri != null && file != null) {
            vm.exportFileDecryptedToUri(activity, file, uri)
        }
    }

    val exportRawLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.CreateDocument("application/octet-stream")
    ) { uri: Uri? ->
        activity.isSafPickerActive = false
        val file = pendingExportRaw
        pendingExportRaw = null
        if (uri != null && file != null) {
            vm.exportRawBlobToUri(activity, file, uri)
        }
    }

    val exportEncryptedLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.CreateDocument("application/octet-stream")
    ) { uri: Uri? ->
        activity.isSafPickerActive = false
        val pending = pendingExportEncrypted
        pendingExportEncrypted = null
        if (uri != null && pending != null) {
            vm.exportFileEncryptedToUri(activity, pending.first, uri, pending.second)
        } else if (pending != null) {
            KeyDerivationManager.zeroize(pending.second)
        }
    }

    val exportFullBackupLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.CreateDocument("application/octet-stream")
    ) { uri: Uri? ->
        activity.isSafPickerActive = false
        val vaultId = pendingExportFullBackupVault
        pendingExportFullBackupVault = null
        if (uri != null && vaultId != null) {
            vm.exportFullBackupToUri(activity, vaultId, uri)
        }
    }

    LaunchedEffect(uiState.snackbarMessage) {
        uiState.snackbarMessage?.let { msg ->
            snackbarHostState.showSnackbar(msg)
            vm.consumeSnackbar()
        }
    }

    val openSystemFiles: () -> Unit = {
        val targetVault = uiState.selectedVaultId
            ?: uiState.summaries.values.firstOrNull { it.isUnlocked }?.vaultId
        if (targetVault != null) {
            runCatching {
                activity.startActivity(VirtualStorageManager.buildOpenSystemFilesIntent(activity, targetVault))
            }.onFailure {
                vm.showMessage("Unidad virtual activa (${VirtualStorageManager.authority(activity)}). Ábrela desde el selector de archivos del sistema.")
            }
        }
    }

    Box(modifier = Modifier.fillMaxSize()) {
        Scaffold(
            snackbarHost = { SnackbarHost(snackbarHostState) }
        ) { _ ->
            if (uiState.selectedVaultId == null) {
                VaultHubScreen(
                    uiState = uiState,
                    onOpenVault = { vm.onVaultClicked(it) },
                    onLockAll = { vm.lockActiveVault() },
                    onRunQuickAudit = { vm.runSecurityAudit(isAutomatic = false) },
                    onOpenSystemFiles = openSystemFiles
                )
            } else {
                VaultWorkspaceScreen(
                    uiState = uiState,
                    onBackToHub = { vm.backToHub() },
                    onLockVault = { vm.lockActiveVault() },
                    onSelectTab = { vm.selectTab(it) },
                    onNavigateFolder = { vm.navigateToFolder(it) },
                    onSearchChange = { vm.updateSearchQuery(it) },
                    onSearchSubmit = { vm.submitSearch(it) },
                    onClearRecentSearches = { vm.clearRecentSearches() },
                    onSortChange = { vm.setSortOption(it) },
                    onToggleFileSelection = { vm.toggleFileSelection(it) },
                    onToggleFolderSelection = { vm.toggleFolderSelection(it) },
                    onClearSelection = { vm.clearSelection() },
                    onDeleteSelected = { vm.moveSelectedToTrash() },
                    onEncryptSelected = { vm.encryptSelectedFiles() },
                    onDecryptSelected = {
                        val encIds = uiState.files
                            .filter { it.id in uiState.selectedFileIds && it.isEncrypted }
                            .map { it.id }
                            .toSet()
                        if (encIds.isNotEmpty()) {
                            val sample = uiState.files.firstOrNull { it.id == encIds.first() }?.displayName
                            vm.showDialog(ActiveDialog.ConfirmDecryptFiles(encIds, sample))
                        }
                    },
                    onFileClick = { vm.showDialog(ActiveDialog.FileDetails(it)) },
                    onFileView = { vm.openFileOnDemand(it) },
                    onFileEncrypt = { vm.encryptFile(it.id) },
                    onFileDecrypt = {
                        vm.showDialog(ActiveDialog.ConfirmDecryptFiles(setOf(it.id), it.displayName))
                    },
                    onImportFile = { launchSafSafely { importFileLauncher.launch(arrayOf("*/*")) } },
                    onImportEncryptedPackage = { launchSafSafely { importPackageLauncher.launch(arrayOf("*/*")) } },
                    onCreateFolder = { vm.showDialog(ActiveDialog.CreateFolder) },
                    onFolderLongClick = { vm.toggleFolderSelection(it) },
                    onFolderRename = { vm.showDialog(ActiveDialog.RenameFolder(it)) },
                    onFolderTrash = { vm.moveFolderToTrash(it) },
                    onRestoreFile = { vm.restoreFile(it) },
                    onRestoreFolder = { vm.restoreFolder(it) },
                    onDeletePermanentRequest = { fIds, dIds ->
                        vm.showDialog(ActiveDialog.ConfirmPermanentDelete(fIds, dIds))
                    },
                    onEmptyTrashRequest = { vm.showDialog(ActiveDialog.ConfirmEmptyTrash) },
                    onRunAudit = { vm.runSecurityAudit(isAutomatic = false) },
                    onCleanTempFiles = { vm.cleanTempFilesManually() },
                    onUpdateSettings = { mode, mins, sec ->
                        uiState.selectedVaultId?.let { vm.updateSecuritySettings(it, mode, mins, sec) }
                    },
                    onToggleScreenCaptureProtection = { enabled ->
                        vm.setScreenCaptureProtection(enabled)
                    },
                    onEnableDeviceBackup = {
                        val vId = uiState.selectedVaultId ?: return@VaultWorkspaceScreen
                        val mgr = vm.vaultManager.deviceRecoveryManager
                        if (!mgr.prepareDeviceKey(vId, requireUserAuth = true)) {
                            vm.showMessage("Configura un bloqueo de pantalla seguro en Android para activar Android Keystore.")
                            return@VaultWorkspaceScreen
                        }
                        runCatching { mgr.getEncryptCipher(vId) }
                            .onSuccess { cipher ->
                                onPromptBiometric(
                                    "Vincular ${vId.title}",
                                    "Protege el segundo respaldo en Android Keystore",
                                    cipher,
                                    { authed -> vm.enableDeviceRecoveryWithCipher(vId, authed) },
                                    { err -> vm.showMessage(err) }
                                )
                            }
                            .onFailure { vm.showMessage(it.message ?: "No se pudo preparar Android Keystore.") }
                    },
                    onDisableDeviceBackup = {
                        uiState.selectedVaultId?.let { vm.disableDeviceRecovery(it) }
                    },
                    onExportFullBackup = {
                        val vId = uiState.selectedVaultId ?: return@VaultWorkspaceScreen
                        pendingExportFullBackupVault = vId
                        launchSafSafely { exportFullBackupLauncher.launch("${vId.dirName}_respaldo.bvdbackup") }
                    },
                    onImportFullBackup = {
                        pendingImportFullBackupVault = uiState.selectedVaultId
                        launchSafSafely { importBackupLauncher.launch(arrayOf("*/*")) }
                    },
                    onOpenSystemFiles = openSystemFiles,
                    onShowDialog = { vm.showDialog(it) }
                )
            }
        }

        // Active modal dialogs & bottom sheets
        when (val dialog = uiState.activeDialog) {
            is ActiveDialog.SetupVault -> SetupVaultDialog(
                vaultId = dialog.vaultId,
                onDismiss = { vm.dismissDialog() },
                onConfirm = { pass, rec, norm -> vm.setupVault(dialog.vaultId, pass, rec, norm) }
            )
            is ActiveDialog.UnlockVault -> UnlockVaultDialog(
                vaultId = dialog.vaultId,
                summary = uiState.summaries[dialog.vaultId],
                onDismiss = { vm.dismissDialog() },
                onUnlockPassword = { vm.unlockWithPassword(dialog.vaultId, it) },
                onUnlockRecovery = { vm.unlockWithRecoverySecret(dialog.vaultId, it) },
                onUnlockBiometric = {
                    val repo = vm.vaultManager.repository(dialog.vaultId)
                    val env = repo.loadManifest()?.deviceRecoveryWrappedVmk
                    if (env == null) {
                        vm.showMessage("Respaldo vinculado no configurado.")
                        return@UnlockVaultDialog
                    }
                    runCatching { vm.vaultManager.deviceRecoveryManager.getDecryptCipher(dialog.vaultId, env) }
                        .onSuccess { cipher ->
                            onPromptBiometric(
                                "Desbloquear ${dialog.vaultId.title}",
                                "Usa tu biometría o credencial del dispositivo",
                                cipher,
                                { authed -> vm.unlockWithDeviceCipher(dialog.vaultId, authed) },
                                { err -> vm.showMessage(err) }
                            )
                        }
                        .onFailure { vm.showMessage(it.message ?: "Error al acceder a Android Keystore.") }
                },
                onOpenEmergencyReset = { vm.showDialog(ActiveDialog.EmergencyReset(dialog.vaultId)) }
            )
            is ActiveDialog.ChangePassword -> ChangePasswordDialog(
                vaultId = dialog.vaultId,
                onDismiss = { vm.dismissDialog() },
                onConfirm = { cur, next -> vm.changeMasterPassword(dialog.vaultId, cur, next) }
            )
            is ActiveDialog.EmergencyReset -> {
                val sum = uiState.summaries[dialog.vaultId]
                EmergencyResetDialog(
                    vaultId = dialog.vaultId,
                    hasDeviceBackup = sum?.hasDeviceBackup == true,
                    hasRecoveryBackup = sum?.hasRecoveryBackup == true,
                    onDismiss = { vm.dismissDialog() },
                    onResetWithDevice = { newPass ->
                        val env = vm.vaultManager.repository(dialog.vaultId).loadManifest()?.deviceRecoveryWrappedVmk
                        if (env == null) {
                            KeyDerivationManager.zeroize(newPass)
                            vm.showMessage("No hay respaldo Keystore activo.")
                            return@EmergencyResetDialog
                        }
                        runCatching { vm.vaultManager.deviceRecoveryManager.getDecryptCipher(dialog.vaultId, env) }
                            .onSuccess { cipher ->
                                onPromptBiometric(
                                    "Restablecer llave maestra",
                                    "Autoriza el cambio en ${dialog.vaultId.title}",
                                    cipher,
                                    { authed -> vm.emergencyResetWithDeviceCipher(dialog.vaultId, authed, newPass) },
                                    { err ->
                                        KeyDerivationManager.zeroize(newPass)
                                        vm.showMessage(err)
                                    }
                                )
                            }
                            .onFailure {
                                KeyDerivationManager.zeroize(newPass)
                                vm.showMessage(it.message ?: "No se pudo iniciar la autorización.")
                            }
                    },
                    onResetWithRecovery = { secret, newPass ->
                        vm.emergencyResetWithRecoverySecret(dialog.vaultId, secret, newPass)
                    }
                )
            }
            is ActiveDialog.ConfigureRecoveryBackup -> ConfigureRecoveryBackupDialog(
                vaultId = dialog.vaultId,
                onDismiss = { vm.dismissDialog() },
                onSave = { secret, norm -> vm.configureUserRecoveryBackup(dialog.vaultId, secret, norm) }
            )
            ActiveDialog.CreateFolder -> SimpleTextInputDialog(
                title = "Nueva carpeta cifrada",
                label = "Nombre de carpeta",
                confirmLabel = "Crear",
                onDismiss = { vm.dismissDialog() },
                onConfirm = { vm.createFolder(it) }
            )
            is ActiveDialog.RenameFile -> SimpleTextInputDialog(
                title = "Renombrar archivo",
                label = "Nuevo nombre",
                initialValue = dialog.file.displayName,
                confirmLabel = "Guardar",
                onDismiss = { vm.dismissDialog() },
                onConfirm = { vm.renameFile(dialog.file.id, it) }
            )
            is ActiveDialog.RenameFolder -> SimpleTextInputDialog(
                title = "Renombrar carpeta",
                label = "Nuevo nombre",
                initialValue = dialog.folder.displayName,
                confirmLabel = "Guardar",
                onDismiss = { vm.dismissDialog() },
                onConfirm = { vm.renameFolder(dialog.folder.id, it) }
            )
            is ActiveDialog.MoveFile -> MoveFileDialog(
                file = dialog.file,
                folders = vm.allActiveFolders(),
                onDismiss = { vm.dismissDialog() },
                onMoveTo = { vm.moveFile(dialog.file.id, it) }
            )
            is ActiveDialog.ImportChoice -> ImportChoiceDialog(
                displayName = dialog.displayName,
                sizeBytes = dialog.sizeBytes,
                isAppendOnlyVault = uiState.selectedVaultId == VaultId.SECONDARY,
                errorMessage = dialog.errorMessage,
                onDismiss = { vm.dismissDialog() },
                onImportEncrypted = {
                    vm.importFileFromUri(
                        context = activity,
                        uri = Uri.parse(dialog.uriString),
                        mode = ImportMode.ENCRYPTED,
                        preferredDisplayName = dialog.displayName,
                        preferredMimeType = dialog.mimeType
                    )
                },
                onImportUnencrypted = {
                    vm.importFileFromUri(
                        context = activity,
                        uri = Uri.parse(dialog.uriString),
                        mode = ImportMode.UNENCRYPTED,
                        preferredDisplayName = dialog.displayName,
                        preferredMimeType = dialog.mimeType
                    )
                }
            )
            is ActiveDialog.ConfirmDecryptFiles -> ConfirmDecryptInVaultDialog(
                fileCount = dialog.fileIds.size,
                sampleName = dialog.sampleName,
                onDismiss = { vm.dismissDialog() },
                onConfirm = {
                    if (dialog.fileIds.size == 1) {
                        vm.decryptFile(dialog.fileIds.first())
                    } else {
                        vm.decryptSelectedFiles(dialog.fileIds)
                    }
                }
            )
            is ActiveDialog.TempFileViewer -> TempFileViewerDialog(
                entry = dialog.file,
                isTemporaryDecryptedCopy = dialog.isTemporaryDecryptedCopy,
                textPreview = dialog.textPreview,
                isBinaryOnly = dialog.isBinaryOnly,
                imagePreview = dialog.imagePreview,
                onDismiss = { vm.closeTempPreview() },
                onExportCopy = {
                    vm.closeTempPreview()
                    pendingExportDecrypted = dialog.file
                    launchSafSafely { exportDecryptedLauncher.launch(dialog.file.displayName) }
                }
            )
            is ActiveDialog.FileDetails -> {
                val activeVault = uiState.selectedVaultId ?: VaultId.PRIMARY
                FileDetailsSheet(
                    file = dialog.file,
                    vaultId = activeVault,
                    encryptionState = uiState.encryptionStateFor(dialog.file),
                    operationError = uiState.fileOperationErrors[dialog.file.id],
                    integrityMessage = uiState.lastFileIntegrityMessage[dialog.file.id],
                    diskInspection = uiState.lastBlobInspection[dialog.file.id],
                    onDismiss = { vm.dismissDialog() },
                    onOpenOnDemand = { vm.openFileOnDemand(dialog.file) },
                    onEncryptFile = { vm.encryptFile(dialog.file.id) },
                    onDecryptFile = {
                        vm.showDialog(ActiveDialog.ConfirmDecryptFiles(setOf(dialog.file.id), dialog.file.displayName))
                    },
                    onExportDecrypted = {
                        pendingExportDecrypted = dialog.file
                        launchSafSafely { exportDecryptedLauncher.launch(dialog.file.displayName) }
                    },
                    onExportEncrypted = {
                        vm.showDialog(ActiveDialog.ExportEncryptedPassphrase(dialog.file))
                    },
                    onExportRawContainer = {
                        pendingExportRaw = dialog.file
                        launchSafSafely { exportRawLauncher.launch(dialog.file.encryptedStorageName) }
                    },
                    onInspectDisk = { vm.inspectFileOnDisk(dialog.file.id) },
                    onVerifyIntegrity = { vm.verifySingleFile(dialog.file.id) },
                    onRename = { vm.showDialog(ActiveDialog.RenameFile(dialog.file)) },
                    onMove = { vm.showDialog(ActiveDialog.MoveFile(dialog.file)) },
                    onDelete = { vm.moveFileToTrash(dialog.file.id) }
                )
            }
            is ActiveDialog.ExportEncryptedPassphrase -> PassphrasePromptDialog(
                title = "Exportar cifrado (.bvdpack)",
                description = "Define una frase independiente para proteger este paquete portátil. Nunca incluye la contraseña maestra de tu bóveda.",
                confirmLabel = "Elegir destino",
                onDismiss = { vm.dismissDialog() },
                onConfirm = { phrase ->
                    pendingExportEncrypted = dialog.file to phrase
                    launchSafSafely { exportEncryptedLauncher.launch("${dialog.file.displayName}.bvdpack") }
                }
            )
            is ActiveDialog.ImportEncryptedPackage -> PassphrasePromptDialog(
                title = "Importar paquete cifrado",
                description = "Introduce la frase con la que se protegió el archivo .bvdpack.",
                confirmLabel = "Verificar e importar",
                onDismiss = { vm.dismissDialog() },
                onConfirm = { phrase ->
                    vm.importEncryptedPackageFromUri(activity, Uri.parse(dialog.uriString), phrase)
                }
            )
            is ActiveDialog.ImportFullBackup -> ImportFullBackupDialog(
                vaultId = dialog.vaultId,
                onDismiss = { vm.dismissDialog() },
                onConfirm = { cred, useRec ->
                    vm.importFullBackupFromUri(activity, dialog.vaultId, Uri.parse(dialog.uriString), cred, useRec)
                }
            )
            is ActiveDialog.ConfirmPermanentDelete -> ConfirmDangerDialog(
                title = "Eliminar definitivamente",
                message = "Se retirarán los elementos seleccionados y sus claves envueltas. Esta acción no se puede deshacer.",
                confirmLabel = "Eliminar definitivamente",
                onDismiss = { vm.dismissDialog() },
                onConfirm = { vm.deletePermanently(dialog.fileIds, dialog.folderIds) }
            )
            ActiveDialog.ConfirmEmptyTrash -> ConfirmDangerDialog(
                title = "Vaciar papelera",
                message = "Se eliminarán definitivamente todos los archivos y carpetas en la papelera de esta bóveda.",
                confirmLabel = "Vaciar papelera",
                onDismiss = { vm.dismissDialog() },
                onConfirm = { vm.emptyTrash() }
            )
            null -> Unit
        }

        if (uiState.isBusy) {
            BusyOverlay(uiState.busyMessage)
        }
    }
}
