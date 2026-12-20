package com.example.ui.components

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.Delete
import androidx.compose.material.icons.rounded.DriveFileMove
import androidx.compose.material.icons.rounded.DriveFileRenameOutline
import androidx.compose.material.icons.rounded.EnhancedEncryption
import androidx.compose.material.icons.rounded.ErrorOutline
import androidx.compose.material.icons.rounded.FileDownload
import androidx.compose.material.icons.rounded.Fingerprint
import androidx.compose.material.icons.rounded.Folder
import androidx.compose.material.icons.rounded.Key
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.LockOpen
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.VerifiedUser
import androidx.compose.material.icons.rounded.Visibility
import androidx.compose.material.icons.rounded.VisibilityOff
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Tab
import androidx.compose.material3.TabRow
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import com.example.vault.crypto.RecoveryManager
import com.example.vault.model.VaultFileEntry
import com.example.vault.model.VaultFolderEntry
import com.example.vault.model.VaultId
import com.example.vault.model.VaultSummary

@Composable
fun PasswordField(
    value: String,
    onValueChange: (String) -> Unit,
    label: String,
    testTag: String,
    modifier: Modifier = Modifier
) {
    var visible by remember { mutableStateOf(false) }
    OutlinedTextField(
        value = value,
        onValueChange = onValueChange,
        label = { Text(label) },
        singleLine = true,
        visualTransformation = if (visible) VisualTransformation.None else PasswordVisualTransformation(),
        trailingIcon = {
            IconButton(onClick = { visible = !visible }) {
                Icon(
                    imageVector = if (visible) Icons.Rounded.VisibilityOff else Icons.Rounded.Visibility,
                    contentDescription = if (visible) "Ocultar contraseña" else "Mostrar contraseña"
                )
            }
        },
        modifier = modifier
            .fillMaxWidth()
            .testTag(testTag)
    )
}

@Composable
fun SetupVaultDialog(
    vaultId: VaultId,
    onDismiss: () -> Unit,
    onConfirm: (password: CharArray, recoveryCode: CharArray?, normalize: Boolean) -> Unit
) {
    val clipboard = LocalClipboardManager.current
    var password by remember { mutableStateOf("") }
    var confirm by remember { mutableStateOf("") }
    var configureBackupNow by remember { mutableStateOf(true) }
    var generatedCode by remember { mutableStateOf(RecoveryManager.generateRecoveryCode()) }
    var codeSavedAck by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }
    val (score, strengthLabel) = remember(password) { RecoveryManager.evaluatePasswordStrength(password) }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Configurar ${vaultId.title}") },
        text = {
            Column(
                modifier = Modifier.verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Text(
                    text = if (vaultId == VaultId.PRIMARY) {
                        "Se creará una llave maestra independiente y cifrado por archivo AES-256-GCM."
                    } else {
                        "Segunda bóveda aislada: prohíbe modificar o sobrescribir archivos existentes."
                    },
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                PasswordField(password, { password = it; error = null }, "Contraseña maestra (mín. 8)", "setup_password_input")
                if (password.isNotEmpty()) {
                    LinearProgressIndicator(
                        progress = { (score / 5f).coerceIn(0.1f, 1f) },
                        modifier = Modifier.fillMaxWidth(),
                        color = when {
                            score <= 2 -> MaterialTheme.colorScheme.error
                            score == 3 -> MaterialTheme.colorScheme.secondary
                            else -> MaterialTheme.colorScheme.primary
                        }
                    )
                    Text(
                        text = "Seguridad: $strengthLabel",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
                PasswordField(confirm, { confirm = it; error = null }, "Confirmar contraseña", "setup_confirm_input")

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Checkbox(
                        checked = configureBackupNow,
                        onCheckedChange = { configureBackupNow = it }
                    )
                    Text(
                        text = "Generar primer respaldo ahora",
                        style = MaterialTheme.typography.bodySmall
                    )
                }
                if (configureBackupNow) {
                    Surface(
                        color = MaterialTheme.colorScheme.surfaceContainer,
                        shape = MaterialTheme.shapes.small,
                        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline)
                    ) {
                        Column(modifier = Modifier.padding(10.dp)) {
                            Text(
                                text = "CLAVE DE RECUPERACIÓN (RESPALDO 1)",
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.primary
                            )
                            Spacer(modifier = Modifier.height(6.dp))
                            Text(
                                text = generatedCode,
                                style = MaterialTheme.typography.labelMedium,
                                color = MaterialTheme.colorScheme.onSurface
                            )
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.End
                            ) {
                                IconButton(onClick = { generatedCode = RecoveryManager.generateRecoveryCode() }) {
                                    Icon(Icons.Rounded.Refresh, contentDescription = "Regenerar clave")
                                }
                                IconButton(onClick = { clipboard.setText(AnnotatedString(generatedCode)) }) {
                                    Icon(Icons.Rounded.ContentCopy, contentDescription = "Copiar clave")
                                }
                            }
                        }
                    }
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Checkbox(checked = codeSavedAck, onCheckedChange = { codeSavedAck = it })
                        Text(
                            text = "Guardé esta clave en un lugar seguro fuera de la app.",
                            style = MaterialTheme.typography.bodySmall
                        )
                    }
                }
                error?.let {
                    Text(it, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
                }
            }
        },
        confirmButton = {
            Button(
                onClick = {
                    when {
                        password.length < 8 -> error = "Usa al menos 8 caracteres."
                        password != confirm -> error = "Las contraseñas no coinciden."
                        configureBackupNow && !codeSavedAck -> error = "Confirma que guardaste la clave de recuperación."
                        else -> onConfirm(
                            password.toCharArray(),
                            if (configureBackupNow) generatedCode.toCharArray() else null,
                            true
                        )
                    }
                },
                modifier = Modifier.testTag("setup_vault_confirm_button")
            ) {
                Text("Crear bóveda")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("Cancelar") }
        }
    )
}

@Composable
fun UnlockVaultDialog(
    vaultId: VaultId,
    summary: VaultSummary?,
    onDismiss: () -> Unit,
    onUnlockPassword: (CharArray) -> Unit,
    onUnlockRecovery: (CharArray) -> Unit,
    onUnlockBiometric: () -> Unit,
    onOpenEmergencyReset: () -> Unit
) {
    var tabIndex by remember { mutableIntStateOf(0) }
    var password by remember { mutableStateOf("") }
    var recovery by remember { mutableStateOf("") }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Desbloquear ${vaultId.title}") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                TabRow(selectedTabIndex = tabIndex) {
                    Tab(selected = tabIndex == 0, onClick = { tabIndex = 0 }, text = { Text("Contraseña") })
                    Tab(selected = tabIndex == 1, onClick = { tabIndex = 1 }, text = { Text("Respaldo 1") })
                }
                if (tabIndex == 0) {
                    PasswordField(password, { password = it }, "Contraseña maestra", "unlock_password_input")
                    if (summary?.hasDeviceBackup == true) {
                        OutlinedButton(
                            onClick = onUnlockBiometric,
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(48.dp)
                                .testTag("unlock_biometric_button")
                        ) {
                            Icon(Icons.Rounded.Fingerprint, null, modifier = Modifier.size(20.dp))
                            Spacer(modifier = Modifier.width(8.dp))
                            Text("Usar respaldo del dispositivo")
                        }
                    }
                    TextButton(
                        onClick = onOpenEmergencyReset,
                        modifier = Modifier.testTag("unlock_emergency_reset_button")
                    ) {
                        Text("Restablecer llave maestra")
                    }
                } else {
                    Text(
                        text = "Introduce tu clave de recuperación de 24 caracteres o frase de respaldo.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    OutlinedTextField(
                        value = recovery,
                        onValueChange = { recovery = it },
                        label = { Text("Clave de recuperación") },
                        singleLine = true,
                        modifier = Modifier
                            .fillMaxWidth()
                            .testTag("unlock_recovery_input")
                    )
                }
            }
        },
        confirmButton = {
            Button(
                onClick = {
                    if (tabIndex == 0 && password.isNotEmpty()) {
                        onUnlockPassword(password.toCharArray())
                    } else if (tabIndex == 1 && recovery.isNotBlank()) {
                        onUnlockRecovery(recovery.toCharArray())
                    }
                },
                modifier = Modifier.testTag("unlock_confirm_button")
            ) {
                Text("Desbloquear")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("Cancelar") }
        }
    )
}

@Composable
fun ChangePasswordDialog(
    vaultId: VaultId,
    onDismiss: () -> Unit,
    onConfirm: (current: CharArray, newPass: CharArray) -> Unit
) {
    var current by remember { mutableStateOf("") }
    var newPass by remember { mutableStateOf("") }
    var confirm by remember { mutableStateOf("") }
    var error by remember { mutableStateOf<String?>(null) }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Cambiar llave maestra") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text(
                    text = "Solo se re-protegen las claves de ${vaultId.title}. No se recifra el contenido de los archivos.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                PasswordField(current, { current = it; error = null }, "Contraseña actual", "change_current_password")
                PasswordField(newPass, { newPass = it; error = null }, "Nueva contraseña (mín. 8)", "change_new_password")
                PasswordField(confirm, { confirm = it; error = null }, "Confirmar nueva contraseña", "change_confirm_password")
                error?.let { Text(it, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall) }
            }
        },
        confirmButton = {
            Button(onClick = {
                when {
                    current.isEmpty() -> error = "Introduce la contraseña actual."
                    newPass.length < 8 -> error = "Mínimo 8 caracteres."
                    newPass != confirm -> error = "Las contraseñas no coinciden."
                    else -> onConfirm(current.toCharArray(), newPass.toCharArray())
                }
            }) { Text("Actualizar") }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text("Cancelar") } }
    )
}

@Composable
fun EmergencyResetDialog(
    vaultId: VaultId,
    hasDeviceBackup: Boolean,
    hasRecoveryBackup: Boolean,
    onDismiss: () -> Unit,
    onResetWithDevice: (newPass: CharArray) -> Unit,
    onResetWithRecovery: (secret: CharArray, newPass: CharArray) -> Unit
) {
    var recovery by remember { mutableStateOf("") }
    var newPass by remember { mutableStateOf("") }
    var confirm by remember { mutableStateOf("") }
    var error by remember { mutableStateOf<String?>(null) }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Restablecer llave maestra") },
        text = {
            Column(
                modifier = Modifier.verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Text(
                    text = "Operación transaccional para ${vaultId.title}. La credencial del teléfono nunca se guarda ni se convierte en tu nueva contraseña.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                PasswordField(newPass, { newPass = it; error = null }, "Nueva contraseña maestra (mín. 8)", "reset_new_password")
                PasswordField(confirm, { confirm = it; error = null }, "Confirmar nueva contraseña", "reset_confirm_password")

                if (hasDeviceBackup) {
                    Button(
                        onClick = {
                            when {
                                newPass.length < 8 -> error = "Mínimo 8 caracteres."
                                newPass != confirm -> error = "Las contraseñas no coinciden."
                                else -> onResetWithDevice(newPass.toCharArray())
                            }
                        },
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(48.dp)
                            .testTag("reset_with_device_button")
                    ) {
                        Icon(Icons.Rounded.Fingerprint, null, modifier = Modifier.size(18.dp))
                        Spacer(modifier = Modifier.width(8.dp))
                        Text("Autorizar con credencial del dispositivo")
                    }
                }
                if (hasRecoveryBackup) {
                    HorizontalDivider()
                    OutlinedTextField(
                        value = recovery,
                        onValueChange = { recovery = it; error = null },
                        label = { Text("O usar clave de recuperación (Respaldo 1)") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                    OutlinedButton(
                        onClick = {
                            when {
                                recovery.isBlank() -> error = "Introduce la clave de recuperación."
                                newPass.length < 8 -> error = "Mínimo 8 caracteres."
                                newPass != confirm -> error = "Las contraseñas no coinciden."
                                else -> onResetWithRecovery(recovery.toCharArray(), newPass.toCharArray())
                            }
                        },
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(48.dp)
                    ) {
                        Icon(Icons.Rounded.Key, null, modifier = Modifier.size(18.dp))
                        Spacer(modifier = Modifier.width(8.dp))
                        Text("Restablecer con Respaldo 1")
                    }
                }
                if (!hasDeviceBackup && !hasRecoveryBackup) {
                    Text(
                        text = "No hay ningún respaldo de recuperación configurado para esta bóveda.",
                        color = MaterialTheme.colorScheme.error,
                        style = MaterialTheme.typography.bodySmall
                    )
                }
                error?.let { Text(it, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall) }
            }
        },
        confirmButton = {},
        dismissButton = { TextButton(onClick = onDismiss) { Text("Cerrar") } }
    )
}

@Composable
fun ConfigureRecoveryBackupDialog(
    vaultId: VaultId,
    onDismiss: () -> Unit,
    onSave: (secret: CharArray, normalizeAsCode: Boolean) -> Unit
) {
    val clipboard = LocalClipboardManager.current
    var useGenerated by remember { mutableStateOf(true) }
    var generatedCode by remember { mutableStateOf(RecoveryManager.generateRecoveryCode()) }
    var customPassphrase by remember { mutableStateOf("") }
    var acknowledged by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Primer respaldo — ${vaultId.shortTitle}") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text(
                    text = "Permite recuperar la bóveda sin almacenar la contraseña maestra en texto plano.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(
                        onClick = { useGenerated = true; error = null },
                        modifier = Modifier.weight(1f)
                    ) { Text(if (useGenerated) "• Código" else "Código") }
                    OutlinedButton(
                        onClick = { useGenerated = false; error = null },
                        modifier = Modifier.weight(1f)
                    ) { Text(if (!useGenerated) "• Frase" else "Frase") }
                }
                if (useGenerated) {
                    Surface(
                        color = MaterialTheme.colorScheme.surfaceContainer,
                        shape = MaterialTheme.shapes.small,
                        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline)
                    ) {
                        Column(modifier = Modifier.padding(12.dp)) {
                            Text(generatedCode, style = MaterialTheme.typography.labelMedium)
                            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.End) {
                                IconButton(onClick = { generatedCode = RecoveryManager.generateRecoveryCode() }) {
                                    Icon(Icons.Rounded.Refresh, "Regenerar")
                                }
                                IconButton(onClick = { clipboard.setText(AnnotatedString(generatedCode)) }) {
                                    Icon(Icons.Rounded.ContentCopy, "Copiar")
                                }
                            }
                        }
                    }
                } else {
                    PasswordField(customPassphrase, { customPassphrase = it; error = null }, "Frase de recuperación (mín. 10)", "custom_recovery_input")
                }
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Checkbox(checked = acknowledged, onCheckedChange = { acknowledged = it })
                    Text("Confirmo que la guardé fuera del dispositivo.", style = MaterialTheme.typography.bodySmall)
                }
                error?.let { Text(it, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall) }
            }
        },
        confirmButton = {
            Button(onClick = {
                val secret = if (useGenerated) generatedCode else customPassphrase
                when {
                    secret.length < 10 -> error = "Usa al menos 10 caracteres."
                    !acknowledged -> error = "Marca la confirmación."
                    else -> onSave(secret.toCharArray(), useGenerated)
                }
            }) { Text("Guardar respaldo") }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text("Cancelar") } }
    )
}

@Composable
fun SimpleTextInputDialog(
    title: String,
    label: String,
    initialValue: String = "",
    confirmLabel: String = "Guardar",
    onDismiss: () -> Unit,
    onConfirm: (String) -> Unit
) {
    var text by remember { mutableStateOf(initialValue) }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(title) },
        text = {
            OutlinedTextField(
                value = text,
                onValueChange = { text = it },
                label = { Text(label) },
                singleLine = true,
                modifier = Modifier
                    .fillMaxWidth()
                    .testTag("simple_text_input")
            )
        },
        confirmButton = {
            Button(
                onClick = { if (text.isNotBlank()) onConfirm(text.trim()) },
                modifier = Modifier.testTag("simple_dialog_confirm")
            ) { Text(confirmLabel) }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text("Cancelar") } }
    )
}

@Composable
fun MoveFileDialog(
    file: VaultFileEntry,
    folders: List<VaultFolderEntry>,
    onDismiss: () -> Unit,
    onMoveTo: (String?) -> Unit
) {
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Mover '${file.displayName}'") },
        text = {
            LazyColumn(modifier = Modifier.heightIn(max = 280.dp)) {
                item {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable { onMoveTo(null) }
                            .padding(vertical = 12.dp, horizontal = 8.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Icon(Icons.Rounded.Folder, null, tint = MaterialTheme.colorScheme.primary)
                        Spacer(modifier = Modifier.width(12.dp))
                        Text("Raíz de la bóveda", style = MaterialTheme.typography.bodyLarge)
                    }
                    HorizontalDivider()
                }
                items(folders.filter { !it.isTrashed }) { folder ->
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable { onMoveTo(folder.id) }
                            .padding(vertical = 12.dp, horizontal = 8.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Icon(Icons.Rounded.Folder, null, tint = MaterialTheme.colorScheme.onSurfaceVariant)
                        Spacer(modifier = Modifier.width(12.dp))
                        Text(folder.displayName, style = MaterialTheme.typography.bodyLarge)
                    }
                }
            }
        },
        confirmButton = {},
        dismissButton = { TextButton(onClick = onDismiss) { Text("Cancelar") } }
    )
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun FileDetailsSheet(
    file: VaultFileEntry,
    vaultId: VaultId,
    encryptionState: com.example.vault.model.FileEncryptionState,
    operationError: String?,
    integrityMessage: Pair<Boolean, String>?,
    diskInspection: com.example.vault.security.BlobDiskInspection? = null,
    onDismiss: () -> Unit,
    onOpenOnDemand: () -> Unit,
    onEncryptFile: () -> Unit,
    onDecryptFile: () -> Unit,
    onExportDecrypted: () -> Unit,
    onExportEncrypted: () -> Unit,
    onExportRawContainer: () -> Unit = {},
    onInspectDisk: () -> Unit = {},
    onVerifyIntegrity: () -> Unit,
    onRename: () -> Unit,
    onMove: () -> Unit,
    onDelete: () -> Unit
) {
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    ModalBottomSheet(onDismissRequest = onDismiss, sheetState = sheetState) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 20.dp)
                .padding(bottom = 28.dp)
                .verticalScroll(rememberScrollState()),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(
                    imageVector = categoryIcon(file.category),
                    contentDescription = null,
                    tint = vaultAccentColor(vaultId),
                    modifier = Modifier.size(32.dp)
                )
                Spacer(modifier = Modifier.width(12.dp))
                Column(modifier = Modifier.weight(1f)) {
                    Text(file.displayName, style = MaterialTheme.typography.titleLarge)
                    Text(
                        "${file.category.label} · ${RecoveryManager.formatByteSize(file.sizeBytes)}",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }

            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                val stateColor = when (encryptionState) {
                    com.example.vault.model.FileEncryptionState.ENCRYPTED -> MaterialTheme.colorScheme.primary
                    com.example.vault.model.FileEncryptionState.UNENCRYPTED -> MaterialTheme.colorScheme.secondary
                    com.example.vault.model.FileEncryptionState.ENCRYPTING -> MaterialTheme.colorScheme.primary
                    com.example.vault.model.FileEncryptionState.DECRYPTING -> MaterialTheme.colorScheme.secondary
                    com.example.vault.model.FileEncryptionState.ERROR -> MaterialTheme.colorScheme.error
                }
                val stateIcon = when (encryptionState) {
                    com.example.vault.model.FileEncryptionState.ENCRYPTED -> Icons.Rounded.Lock
                    com.example.vault.model.FileEncryptionState.UNENCRYPTED -> Icons.Rounded.LockOpen
                    com.example.vault.model.FileEncryptionState.ERROR -> Icons.Rounded.ErrorOutline
                    else -> Icons.Rounded.Refresh
                }
                StatusPill(text = encryptionState.label, color = stateColor, icon = stateIcon)
                if (vaultId == VaultId.SECONDARY) {
                    StatusPill(
                        text = "PROTEGIDO CONTRA MODIFICACIÓN",
                        color = MaterialTheme.colorScheme.secondary,
                        icon = Icons.Rounded.Lock
                    )
                }
            }

            if (!operationError.isNullOrBlank()) {
                Text(
                    text = operationError,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.error
                )
            }

            Surface(
                color = MaterialTheme.colorScheme.surfaceContainer,
                shape = MaterialTheme.shapes.medium,
                border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant)
            ) {
                Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    DetailRow("MIME original", file.originalMimeType)
                    if (file.isEncrypted) {
                        DetailRow("Bloques AES-256-GCM", "${file.encryptedChunkCount} × ${file.chunkSizeBytes / 1024} KB")
                    } else {
                        DetailRow("Almacenamiento", "Sin cifrar (permanece así incluso al bloquear)")
                    }
                    DetailRow("Actualizado", formatTimestamp(file.updatedAt))
                    DetailRow("SHA-256", "${file.plaintextSha256Hex.take(20)}…")
                    DetailRow(
                        if (file.isEncrypted) "Contenedor opaco (.vlt)" else "ID en disco (opaco)",
                        file.encryptedStorageName
                    )
                    if (file.isEncrypted) {
                        DetailRow("Metadatos", "Cifrados y autenticados en index.bvx")
                    }
                }
            }

            integrityMessage?.let { (healthy, msg) ->
                StatusPill(
                    text = msg,
                    color = if (healthy) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.error,
                    icon = if (healthy) Icons.Rounded.VerifiedUser else Icons.Rounded.Lock
                )
            }

            diskInspection?.let { insp ->
                val inspColor = if (insp.hasEncryptedHeader) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.error
                Surface(
                    color = inspColor.copy(alpha = 0.08f),
                    shape = MaterialTheme.shapes.medium,
                    border = BorderStroke(1.dp, inspColor.copy(alpha = 0.45f)),
                    modifier = Modifier.testTag("disk_inspection_card")
                ) {
                    Column(
                        modifier = Modifier.padding(12.dp),
                        verticalArrangement = Arrangement.spacedBy(5.dp)
                    ) {
                        Text(
                            text = "INSPECCIÓN REAL EN DISCO",
                            style = MaterialTheme.typography.labelSmall,
                            fontWeight = FontWeight.Bold,
                            color = inspColor
                        )
                        DetailRow("Cabecera real", insp.headerLabel)
                        DetailRow("Tamaño en disco", RecoveryManager.formatByteSize(insp.diskSizeBytes))
                        DetailRow("Entropía (muestra)", insp.formattedEntropy)
                        Text(
                            text = "Primeros bytes (HEX):",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        Text(
                            text = insp.firstBytesHex,
                            style = MaterialTheme.typography.labelSmall,
                            fontFamily = androidx.compose.ui.text.font.FontFamily.Monospace,
                            color = MaterialTheme.colorScheme.onSurface
                        )
                    }
                }
            }

            // 1. Visualizar / abrir temporalmente bajo demanda (sin modificar el original)
            Button(
                onClick = onOpenOnDemand,
                modifier = Modifier
                    .fillMaxWidth()
                    .height(48.dp)
                    .testTag("open_file_on_demand_button")
            ) {
                Icon(Icons.Rounded.Visibility, null, modifier = Modifier.size(18.dp))
                Spacer(modifier = Modifier.width(8.dp))
                Text(if (file.isEncrypted) "Visualizar (descifrado temporal)" else "Visualizar")
            }

            // 2. Acción manual explícita: Cifrar o Descifrar (conservando el original cifrado)
            if (vaultId.allowModifyExisting) {
                if (file.isEncrypted) {
                    OutlinedButton(
                        onClick = onDecryptFile,
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(48.dp)
                            .testTag("decrypt_file_button")
                    ) {
                        Icon(Icons.Rounded.LockOpen, null, modifier = Modifier.size(18.dp))
                        Spacer(modifier = Modifier.width(8.dp))
                        Text("Descifrar (crear copia sin cifrar)")
                    }
                } else {
                    Button(
                        onClick = onEncryptFile,
                        colors = ButtonDefaults.buttonColors(
                            containerColor = MaterialTheme.colorScheme.primaryContainer,
                            contentColor = MaterialTheme.colorScheme.onPrimaryContainer
                        ),
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(48.dp)
                            .testTag("encrypt_file_button")
                    ) {
                        Icon(Icons.Rounded.Lock, null, modifier = Modifier.size(18.dp))
                        Spacer(modifier = Modifier.width(8.dp))
                        Text("Cifrar (AES-256-GCM)")
                    }
                }
            }

            // 3. Exportaciones independientes
            OutlinedButton(
                onClick = onExportDecrypted,
                modifier = Modifier
                    .fillMaxWidth()
                    .height(48.dp)
                    .testTag("export_decrypted_button")
            ) {
                Icon(Icons.Rounded.FileDownload, null, modifier = Modifier.size(18.dp))
                Spacer(modifier = Modifier.width(8.dp))
                Text("Exportar copia descifrada (original)")
            }

            if (file.isEncrypted) {
                OutlinedButton(
                    onClick = onExportRawContainer,
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(48.dp)
                        .testTag("export_raw_container_button")
                ) {
                    Icon(Icons.Rounded.Lock, null, modifier = Modifier.size(18.dp))
                    Spacer(modifier = Modifier.width(8.dp))
                    Text("Exportar contenedor cifrado (.vlt)")
                }

                OutlinedButton(
                    onClick = onExportEncrypted,
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(48.dp)
                        .testTag("export_encrypted_button")
                ) {
                    Icon(Icons.Rounded.EnhancedEncryption, null, modifier = Modifier.size(18.dp))
                    Spacer(modifier = Modifier.width(8.dp))
                    Text("Exportar paquete portátil (.bvdpack)")
                }
            }

            OutlinedButton(
                onClick = onInspectDisk,
                modifier = Modifier
                    .fillMaxWidth()
                    .height(48.dp)
                    .testTag("inspect_disk_button")
            ) {
                Icon(Icons.Rounded.Visibility, null, modifier = Modifier.size(18.dp))
                Spacer(modifier = Modifier.width(8.dp))
                Text("Inspeccionar bytes reales en disco")
            }

            OutlinedButton(
                onClick = onVerifyIntegrity,
                modifier = Modifier
                    .fillMaxWidth()
                    .height(48.dp)
                    .testTag("verify_single_file_button")
            ) {
                Icon(Icons.Rounded.VerifiedUser, null, modifier = Modifier.size(18.dp))
                Spacer(modifier = Modifier.width(8.dp))
                Text("Verificar integridad criptográfica")
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                OutlinedButton(
                    onClick = onRename,
                    modifier = Modifier
                        .weight(1f)
                        .height(48.dp)
                ) {
                    Icon(Icons.Rounded.DriveFileRenameOutline, null, modifier = Modifier.size(16.dp))
                    Spacer(modifier = Modifier.width(4.dp))
                    Text("Renombrar")
                }
                OutlinedButton(
                    onClick = onMove,
                    modifier = Modifier
                        .weight(1f)
                        .height(48.dp)
                ) {
                    Icon(Icons.Rounded.DriveFileMove, null, modifier = Modifier.size(16.dp))
                    Spacer(modifier = Modifier.width(4.dp))
                    Text("Mover")
                }
            }

            TextButton(
                onClick = onDelete,
                colors = ButtonDefaults.textButtonColors(contentColor = MaterialTheme.colorScheme.error),
                modifier = Modifier
                    .fillMaxWidth()
                    .height(48.dp)
            ) {
                Icon(Icons.Rounded.Delete, null, modifier = Modifier.size(18.dp))
                Spacer(modifier = Modifier.width(6.dp))
                Text("Mover a la papelera")
            }
        }
    }
}

@Composable
private fun DetailRow(label: String, value: String) {
    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
        Text(label, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        Spacer(modifier = Modifier.width(12.dp))
        Text(
            value,
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurface,
            textAlign = androidx.compose.ui.text.style.TextAlign.End,
            modifier = Modifier.weight(1f)
        )
    }
}

@Composable
fun PassphrasePromptDialog(
    title: String,
    description: String,
    confirmLabel: String,
    onDismiss: () -> Unit,
    onConfirm: (CharArray) -> Unit
) {
    var phrase by remember { mutableStateOf("") }
    var error by remember { mutableStateOf<String?>(null) }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(title) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text(description, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                PasswordField(phrase, { phrase = it; error = null }, "Frase de protección (mín. 8)", "passphrase_prompt_input")
                error?.let { Text(it, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall) }
            }
        },
        confirmButton = {
            Button(onClick = {
                if (phrase.length < 8) error = "Introduce al menos 8 caracteres."
                else onConfirm(phrase.toCharArray())
            }) { Text(confirmLabel) }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text("Cancelar") } }
    )
}

@Composable
fun ImportFullBackupDialog(
    vaultId: VaultId,
    onDismiss: () -> Unit,
    onConfirm: (credential: CharArray, useRecoverySecret: Boolean) -> Unit
) {
    var tab by remember { mutableIntStateOf(0) }
    var credential by remember { mutableStateOf("") }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Importar respaldo en ${vaultId.shortTitle}") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text(
                    "Se verificará la integridad del paquete, se recuperarán las claves y se comprobará el descifrado de los archivos. El respaldo Keystore del teléfono anterior no se transfiere.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                TabRow(selectedTabIndex = tab) {
                    Tab(selected = tab == 0, onClick = { tab = 0 }, text = { Text("Contraseña") })
                    Tab(selected = tab == 1, onClick = { tab = 1 }, text = { Text("Respaldo 1") })
                }
                PasswordField(
                    credential,
                    { credential = it },
                    if (tab == 0) "Contraseña maestra del respaldo" else "Clave de recuperación",
                    "import_backup_credential_input"
                )
            }
        },
        confirmButton = {
            Button(onClick = {
                if (credential.isNotEmpty()) onConfirm(credential.toCharArray(), tab == 1)
            }) { Text("Verificar y restaurar") }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text("Cancelar") } }
    )
}

@Composable
fun ConfirmDangerDialog(
    title: String,
    message: String,
    confirmLabel: String,
    onDismiss: () -> Unit,
    onConfirm: () -> Unit
) {
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(title) },
        text = { Text(message, style = MaterialTheme.typography.bodyMedium) },
        confirmButton = {
            Button(
                onClick = onConfirm,
                colors = ButtonDefaults.buttonColors(
                    containerColor = MaterialTheme.colorScheme.error,
                    contentColor = MaterialTheme.colorScheme.onError
                )
            ) { Text(confirmLabel, fontWeight = FontWeight.SemiBold) }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text("Cancelar") } }
    )
}
