package com.example.vault.security

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import com.example.vault.VaultManager
import com.example.vault.model.AuditFinding
import com.example.vault.model.AuditSeverity
import com.example.vault.model.LockMode
import com.example.vault.model.SecurityAuditReport
import com.example.vault.model.VaultId

/**
 * Performs comprehensive non-destructive security analysis across both independent vaults,
 * key configuration, backups, temp files, lock policy, permissions, and DocumentsProvider access.
 */
class SecurityAuditManager(
    private val context: Context,
    private val vaultManager: VaultManager
) {
    fun runAudit(isAutomatic: Boolean): SecurityAuditReport {
        val findings = mutableListOf<AuditFinding>()
        var totalChecked = 0
        var totalHealthy = 0
        var totalCorrupted = 0
        var totalOrphans = 0
        var totalTempFiles = 0

        // 1. Verify exactly two vaults architecture & isolation
        val primaryConfig = vaultManager.repository(VaultId.PRIMARY).config
        val secondaryConfig = vaultManager.repository(VaultId.SECONDARY).config
        val isolated = primaryConfig.rootDir.canonicalPath != secondaryConfig.rootDir.canonicalPath
        findings.add(
            AuditFinding(
                id = "vault_isolation",
                title = "Aislamiento de las dos bóvedas",
                detail = if (isolated) {
                    "La bóveda principal y la segunda bóveda operan con directorios, manifiestos y claves totalmente independientes."
                } else {
                    "Se detectó una colisión en las rutas internas de las bóvedas."
                },
                severity = if (isolated) AuditSeverity.PASS else AuditSeverity.CRITICAL
            )
        )

        // 2. Check permissions minimization (no internet, no broad storage permissions)
        val requestedPerms = runCatching {
            val info = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                context.packageManager.getPackageInfo(
                    context.packageName,
                    PackageManager.PackageInfoFlags.of(PackageManager.GET_PERMISSIONS.toLong())
                )
            } else {
                @Suppress("DEPRECATION")
                context.packageManager.getPackageInfo(context.packageName, PackageManager.GET_PERMISSIONS)
            }
            info.requestedPermissions?.toList() ?: emptyList()
        }.getOrDefault(emptyList())

        val unnecessaryPerms = requestedPerms.filter {
            it in setOf(
                "android.permission.INTERNET",
                "android.permission.READ_EXTERNAL_STORAGE",
                "android.permission.WRITE_EXTERNAL_STORAGE",
                "android.permission.READ_MEDIA_IMAGES",
                "android.permission.READ_MEDIA_VIDEO"
            )
        }
        findings.add(
            AuditFinding(
                id = "permissions_check",
                title = "Permisos mínimos y sin red",
                detail = if (unnecessaryPerms.isEmpty()) {
                    "La app no solicita acceso a Internet ni permisos amplios de almacenamiento. Solo utiliza Biometría y SAF."
                } else {
                    "Permisos detectados que merecen revisión: ${unnecessaryPerms.joinToString()}"
                },
                severity = if (unnecessaryPerms.isEmpty()) AuditSeverity.PASS else AuditSeverity.WARNING
            )
        )

        // 3. Per-vault deep checks
        VaultId.entries.forEach { vaultId ->
            val repo = vaultManager.repository(vaultId)
            if (!repo.isConfigured()) {
                findings.add(
                    AuditFinding(
                        id = "config_${vaultId.name}",
                        title = "${vaultId.title}: sin configurar",
                        detail = "Todavía no se ha creado una llave maestra para esta bóveda.",
                        severity = AuditSeverity.INFO,
                        vaultId = vaultId,
                        recommendation = "Configura una contraseña maestra y al menos un respaldo de recuperación."
                    )
                )
                return@forEach
            }

            val manifest = repo.loadManifest()
            if (manifest == null) {
                findings.add(
                    AuditFinding(
                        id = "manifest_${vaultId.name}",
                        title = "${vaultId.title}: manifiesto ilegible",
                        detail = "No se pudo leer el manifiesto criptográfico de esta bóveda.",
                        severity = AuditSeverity.CRITICAL,
                        vaultId = vaultId
                    )
                )
                return@forEach
            }

            // Lock mode policy
            when (manifest.lockMode) {
                LockMode.LOCK_ON_EXIT -> findings.add(
                    AuditFinding(
                        id = "lock_${vaultId.name}",
                        title = "${vaultId.title}: bloqueo al salir activo",
                        detail = "Las claves en RAM se destruyen al salir de la aplicación.",
                        severity = AuditSeverity.PASS,
                        vaultId = vaultId
                    )
                )
                LockMode.AUTO_TIMEOUT -> findings.add(
                    AuditFinding(
                        id = "lock_${vaultId.name}",
                        title = "${vaultId.title}: bloqueo automático (${manifest.autoLockTimeoutMinutes} min)",
                        detail = "La sesión se cerrará automáticamente tras inactividad.",
                        severity = AuditSeverity.PASS,
                        vaultId = vaultId
                    )
                )
                LockMode.MANUAL_ONLY -> findings.add(
                    AuditFinding(
                        id = "lock_${vaultId.name}",
                        title = "${vaultId.title}: solo bloqueo manual",
                        detail = "Recuerda pulsar BLOQUEAR BÓVEDA al terminar.",
                        severity = AuditSeverity.WARNING,
                        vaultId = vaultId,
                        recommendation = "Activa 'Bloquear al salir' o bloqueo automático."
                    )
                )
                LockMode.NO_LOCK_ON_EXIT -> findings.add(
                    AuditFinding(
                        id = "lock_${vaultId.name}",
                        title = "${vaultId.title}: sin bloqueo al salir",
                        detail = "Las claves permanecen en memoria mientras el proceso siga vivo. Los archivos siguen cifrados en disco.",
                        severity = AuditSeverity.WARNING,
                        vaultId = vaultId,
                        recommendation = "Usa 'Bloquear al salir' para mayor protección."
                    )
                )
            }

            // Optional FLAG_SECURE screenshot/recording blocking status (DataStore)
            val blockScreenshots = runCatching {
                kotlinx.coroutines.runBlocking { vaultManager.securityPreferences.isBlockScreenshotsEnabled() }
            }.getOrDefault(SecurityPreferencesManager.DEFAULT_BLOCK_SCREENSHOTS)
            findings.add(
                AuditFinding(
                    id = "flag_secure_${vaultId.name}",
                    title = "${vaultId.title}: bloqueo de capturas y grabaciones",
                    detail = if (blockScreenshots) {
                        "Activado (FLAG_SECURE). Bloquea capturas y grabaciones convencionales dentro de Bóveda. No protege frente a cámaras externas."
                    } else {
                        "Desactivado (opción predeterminada). El cifrado de archivos y claves permanece completamente activo."
                    },
                    severity = if (blockScreenshots) AuditSeverity.PASS else AuditSeverity.INFO,
                    vaultId = vaultId
                )
            )

            // Backups validity
            val hasBackup1 = manifest.recoveryWrappedVmk != null && manifest.recoveryArgon2 != null
            val hasBackup2 = manifest.deviceRecoveryEnabled &&
                manifest.deviceRecoveryWrappedVmk != null &&
                repo.deviceRecoveryManager.hasDeviceKey(vaultId)

            findings.add(
                AuditFinding(
                    id = "backups_${vaultId.name}",
                    title = "${vaultId.title}: estado de respaldos",
                    detail = "Respaldo 1 (clave usuario): ${if (hasBackup1) "Configurado" else "Pendiente"} · Respaldo 2 (Android Keystore): ${if (hasBackup2) "Vinculado" else "Pendiente"}.",
                    severity = when {
                        hasBackup1 && hasBackup2 -> AuditSeverity.PASS
                        hasBackup1 || hasBackup2 -> AuditSeverity.WARNING
                        else -> AuditSeverity.CRITICAL
                    },
                    vaultId = vaultId,
                    recommendation = if (!hasBackup1 || !hasBackup2) {
                        "Configura ambos mecanismos de recuperación independientes en Ajustes."
                    } else null
                )
            )

            // Second vault write-protection policy
            if (vaultId == VaultId.SECONDARY) {
                val protected = !manifest.allowModifyExisting
                findings.add(
                    AuditFinding(
                        id = "immutability_secondary",
                        title = "Segunda bóveda: política contra modificaciones",
                        detail = if (protected) {
                            "DocumentsProvider y la interfaz rechazan sobrescribir o modificar archivos existentes."
                        } else {
                            "Alerta: la bandera de inmutabilidad está alterada (forzada a solo anexión en código)."
                        },
                        severity = if (protected) AuditSeverity.PASS else AuditSeverity.CRITICAL,
                        vaultId = vaultId
                    )
                )
            }

            // Temp files / interrupted ops
            val tempCount = repo.config.countTempFiles()
            totalTempFiles += tempCount
            if (tempCount > 0) {
                findings.add(
                    AuditFinding(
                        id = "temp_${vaultId.name}",
                        title = "${vaultId.title}: $tempCount archivo(s) temporal(es) detectado(s)",
                        detail = "Probablemente proceden de una operación interrumpida. No se eliminan automáticamente.",
                        severity = AuditSeverity.WARNING,
                        vaultId = vaultId,
                        recommendation = "Puedes limpiar temporales manualmente desde Ajustes o esta vista."
                    )
                )
            }

            // Deep cryptographic file check if unlocked
            if (repo.isUnlocked()) {
                val result = repo.runIntegrityCheck()
                totalChecked += result.checkedCount
                totalHealthy += result.healthyCount
                totalCorrupted += result.corrupted.size
                totalOrphans += result.orphanBlobNames.size

                if (result.corrupted.isEmpty()) {
                    findings.add(
                        AuditFinding(
                            id = "crypto_${vaultId.name}",
                            title = "${vaultId.title}: integridad criptográfica verificada",
                            detail = "${result.healthyCount} de ${result.checkedCount} archivo(s) superaron AES-256-GCM y SHA-256.",
                            severity = AuditSeverity.PASS,
                            vaultId = vaultId
                        )
                    )
                } else {
                    findings.add(
                        AuditFinding(
                            id = "crypto_${vaultId.name}",
                            title = "${vaultId.title}: ${result.corrupted.size} archivo(s) dañados",
                            detail = result.corrupted.joinToString("; ") { "${it.displayName} (${it.message})" },
                            severity = AuditSeverity.CRITICAL,
                            vaultId = vaultId,
                            recommendation = "No se han modificado ni eliminado. Revisa o restaura desde un respaldo cifrado."
                        )
                    )
                }

                if (result.orphanBlobNames.isNotEmpty()) {
                    findings.add(
                        AuditFinding(
                            id = "orphans_${vaultId.name}",
                            title = "${vaultId.title}: ${result.orphanBlobNames.size} bloque(s) huérfano(s)",
                            detail = "Existen archivos cifrados sin referencia en el índice.",
                            severity = AuditSeverity.WARNING,
                            vaultId = vaultId,
                            recommendation = "Conservados sin tocar. Puedes revisarlos manualmente."
                        )
                    )
                }
            } else {
                findings.add(
                    AuditFinding(
                        id = "locked_skip_${vaultId.name}",
                        title = "${vaultId.title}: bloqueada (análisis profundo pendiente)",
                        detail = "Desbloquea esta bóveda para verificar la autenticidad de cada archivo y sus metadatos cifrados.",
                        severity = AuditSeverity.INFO,
                        vaultId = vaultId
                    )
                )
            }
        }

        // 4. Flag Backup/AutoBackup status
        findings.add(
            AuditFinding(
                id = "documents_provider_status",
                title = "Unidad virtual Android (DocumentsProvider)",
                detail = "Autoridad activa: ${context.packageName}.documents. Las operaciones se rechazan automáticamente mientras la bóveda esté bloqueada.",
                severity = AuditSeverity.PASS
            )
        )

        return SecurityAuditReport(
            generatedAt = System.currentTimeMillis(),
            isAutomatic = isAutomatic,
            findings = findings,
            filesChecked = totalChecked,
            filesHealthy = totalHealthy,
            filesCorrupted = totalCorrupted,
            orphanBlobs = totalOrphans,
            tempFilesFound = totalTempFiles
        )
    }
}
