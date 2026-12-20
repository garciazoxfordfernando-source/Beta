package com.example.ui.components

import androidx.compose.foundation.BorderStroke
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
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.LockOpen
import androidx.compose.material.icons.rounded.VerifiedUser
import androidx.compose.material.icons.rounded.Visibility
import androidx.compose.material.icons.rounded.WarningAmber
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.compose.foundation.Image
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.layout.ContentScale
import com.example.vault.crypto.RecoveryManager
import com.example.vault.model.VaultFileEntry

/**
 * Prompts the user before importing ANY file so encryption never runs automatically without authorization.
 * Both options are presented neutrally; locking the vault remains completely independent from file encryption.
 */
@Composable
fun ImportChoiceDialog(
    displayName: String,
    sizeBytes: Long?,
    isAppendOnlyVault: Boolean = false,
    errorMessage: String? = null,
    onDismiss: () -> Unit,
    onImportEncrypted: () -> Unit,
    onImportUnencrypted: () -> Unit
) {
    AlertDialog(
        onDismissRequest = onDismiss,
        icon = { Icon(Icons.Rounded.VerifiedUser, contentDescription = null, tint = MaterialTheme.colorScheme.primary) },
        title = { Text("Importar copia a la bóveda") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text(
                    text = displayName,
                    style = MaterialTheme.typography.titleSmall,
                    color = MaterialTheme.colorScheme.onSurface
                )
                if (sizeBytes != null && sizeBytes >= 0L) {
                    Text(
                        text = "Tamaño: ${RecoveryManager.formatByteSize(sizeBytes)}",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
                Text(
                    text = "Se importará una copia. El archivo original en Galería o Descargas no se borra automáticamente. Bloquear la bóveda nunca cifra ni descifra archivos.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                if (!errorMessage.isNullOrBlank()) {
                    Surface(
                        color = MaterialTheme.colorScheme.errorContainer.copy(alpha = 0.7f),
                        shape = MaterialTheme.shapes.small,
                        border = BorderStroke(1.dp, MaterialTheme.colorScheme.error.copy(alpha = 0.5f))
                    ) {
                        Text(
                            text = "No se completó la importación: $errorMessage. Puedes reintentar ahora; el archivo original sigue intacto.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onErrorContainer,
                            modifier = Modifier.padding(10.dp)
                        )
                    }
                }
                Button(
                    onClick = onImportEncrypted,
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(48.dp)
                        .testTag("import_choice_encrypt_button")
                ) {
                    Icon(Icons.Rounded.Lock, null, modifier = Modifier.size(18.dp))
                    Spacer(modifier = Modifier.width(8.dp))
                    Text("Importar y cifrar (.vlt)")
                }
                Text(
                    text = "Cifra el contenido con AES-256-GCM y oculta su nombre y extensión en disco.",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                OutlinedButton(
                    onClick = onImportUnencrypted,
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(48.dp)
                        .testTag("import_choice_plain_button")
                ) {
                    Icon(Icons.Rounded.LockOpen, null, modifier = Modifier.size(18.dp))
                    Spacer(modifier = Modifier.width(8.dp))
                    Text("Importar sin cifrar (.raw)")
                }
                Text(
                    text = if (isAppendOnlyVault) {
                        "Solo guarda una copia oculta sin cifrar sus bytes. En la Segunda bóveda no podrás cifrarla después porque prohíbe modificar archivos."
                    } else {
                        "Solo guarda una copia oculta dentro de la app sin cifrar sus bytes."
                    },
                    style = MaterialTheme.typography.labelSmall,
                    color = if (isAppendOnlyVault) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        },
        confirmButton = {},
        dismissButton = {
            TextButton(
                onClick = onDismiss,
                modifier = Modifier.testTag("import_choice_cancel_button")
            ) {
                Text("Cancelar")
            }
        }
    )
}

/**
 * Requires explicit confirmation before creating a permanent unencrypted copy inside the vault.
 * Warns that the resulting copy is no longer protected by vault encryption and guarantees
 * that the original encrypted file is preserved untouched.
 */
@Composable
fun ConfirmDecryptInVaultDialog(
    fileCount: Int,
    sampleName: String?,
    onDismiss: () -> Unit,
    onConfirm: () -> Unit
) {
    val label = if (fileCount == 1 && sampleName != null) {
        "Se creará una copia normal sin cifrar de '$sampleName' dentro de la bóveda."
    } else {
        "Se creará una copia normal sin cifrar por cada uno de los $fileCount archivo(s) cifrado(s) seleccionado(s)."
    }
    AlertDialog(
        onDismissRequest = onDismiss,
        icon = { Icon(Icons.Rounded.WarningAmber, contentDescription = null, tint = MaterialTheme.colorScheme.secondary) },
        title = { Text("¿Crear copia sin cifrar?") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text(label, style = MaterialTheme.typography.bodyMedium)
                Surface(
                    color = MaterialTheme.colorScheme.secondaryContainer.copy(alpha = 0.5f),
                    shape = MaterialTheme.shapes.small,
                    border = BorderStroke(1.dp, MaterialTheme.colorScheme.secondary.copy(alpha = 0.4f))
                ) {
                    Text(
                        text = "Advertencia: la copia resultante dejará de estar protegida por el cifrado de la bóveda, incluso cuando la bóveda esté bloqueada.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurface,
                        modifier = Modifier.padding(10.dp)
                    )
                }
                Text(
                    text = "El archivo cifrado original se conservará intacto y no se sobrescribirá ni eliminará automáticamente. Si solo necesitas leerlo temporalmente sin crear una copia permanente, usa «Visualizar».",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        },
        confirmButton = {
            Button(
                onClick = onConfirm,
                colors = ButtonDefaults.buttonColors(
                    containerColor = MaterialTheme.colorScheme.secondary,
                    contentColor = MaterialTheme.colorScheme.onSecondary
                ),
                modifier = Modifier.testTag("confirm_decrypt_button")
            ) {
                Text("Crear copia sin cifrar")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("Cancelar") }
        }
    )
}

/**
 * Ephemeral on-demand content viewer. Temporary decrypted data is securely wiped on close or vault lock.
 */
@Composable
fun TempFileViewerDialog(
    entry: VaultFileEntry,
    isTemporaryDecryptedCopy: Boolean,
    textPreview: String?,
    isBinaryOnly: Boolean,
    imagePreview: android.graphics.Bitmap? = null,
    onDismiss: () -> Unit,
    onExportCopy: () -> Unit
) {
    AlertDialog(
        onDismissRequest = onDismiss,
        icon = { Icon(Icons.Rounded.Visibility, contentDescription = null, tint = MaterialTheme.colorScheme.primary) },
        title = { Text(entry.displayName) },
        text = {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(max = 420.dp)
                    .verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                StatusPill(
                    text = if (isTemporaryDecryptedCopy) {
                        "Descifrado temporal · Sin caché en disco"
                    } else {
                        "Vista directa (sin cifrar)"
                    },
                    color = if (isTemporaryDecryptedCopy) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.secondary,
                    icon = if (isTemporaryDecryptedCopy) Icons.Rounded.VerifiedUser else Icons.Rounded.LockOpen
                )
                if (imagePreview != null && !imagePreview.isRecycled) {
                    val ratio = (imagePreview.width.toFloat() / imagePreview.height.coerceAtLeast(1).toFloat())
                        .coerceIn(0.4f, 2.5f)
                    Surface(
                        color = MaterialTheme.colorScheme.surfaceContainer,
                        shape = MaterialTheme.shapes.medium,
                        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Image(
                            bitmap = imagePreview.asImageBitmap(),
                            contentDescription = "Vista previa temporal de ${entry.displayName}",
                            contentScale = ContentScale.Fit,
                            modifier = Modifier
                                .fillMaxWidth()
                                .aspectRatio(ratio)
                                .heightIn(max = 280.dp)
                                .testTag("temp_viewer_image_preview")
                        )
                    }
                } else if (textPreview != null) {
                    Surface(
                        color = MaterialTheme.colorScheme.surfaceContainer,
                        shape = MaterialTheme.shapes.medium,
                        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text(
                            text = textPreview.ifEmpty { "(Archivo de texto vacío)" },
                            style = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                            color = MaterialTheme.colorScheme.onSurface,
                            modifier = Modifier.padding(12.dp)
                        )
                    }
                } else if (isBinaryOnly) {
                    Surface(
                        color = MaterialTheme.colorScheme.surfaceContainer,
                        shape = MaterialTheme.shapes.medium,
                        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Column(
                            modifier = Modifier.padding(14.dp),
                            verticalArrangement = Arrangement.spacedBy(6.dp)
                        ) {
                            Text(
                                text = "Contenido binario verificado",
                                style = MaterialTheme.typography.titleSmall
                            )
                            Text(
                                text = "Integridad verificada (${RecoveryManager.formatByteSize(entry.sizeBytes)} · ${entry.originalMimeType}). " +
                                    "Bóveda no incluye reproductores multimedia ni visores de terceros. " +
                                    "Puedes exportar una copia original si necesitas abrirlo con otra aplicación.",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Text(
                                    text = "SHA-256: ${entry.plaintextSha256Hex.take(16)}…",
                                    style = MaterialTheme.typography.labelSmall.copy(fontFamily = FontFamily.Monospace),
                                    color = MaterialTheme.colorScheme.primary
                                )
                            }
                        }
                    }
                }
                OutlinedButton(
                    onClick = onExportCopy,
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(48.dp)
                        .testTag("viewer_export_copy_button")
                ) {
                    Text("Exportar copia original")
                }
            }
        },
        confirmButton = {
            Button(
                onClick = onDismiss,
                modifier = Modifier.testTag("close_temp_viewer_button")
            ) {
                Text("Cerrar y limpiar")
            }
        }
    )
}
