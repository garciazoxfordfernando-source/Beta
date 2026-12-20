package com.example.vault.model

import java.util.Locale

/**
 * Strictly two independent vaults. Creation of additional vaults is disallowed by design.
 */
enum class VaultId(
    val dirName: String,
    val rootId: String,
    val title: String,
    val shortTitle: String,
    val allowModifyExisting: Boolean,
    val keystoreAlias: String
) {
    PRIMARY(
        dirName = "vault_primary",
        rootId = "boveda_root_primary",
        title = "Bóveda principal",
        shortTitle = "Principal",
        allowModifyExisting = true,
        keystoreAlias = "boveda_device_recovery_primary"
    ),
    SECONDARY(
        dirName = "vault_secondary",
        rootId = "boveda_root_secondary",
        title = "Segunda bóveda",
        shortTitle = "Segunda",
        allowModifyExisting = false,
        keystoreAlias = "boveda_device_recovery_secondary"
    );

    companion object {
        fun fromRootId(rootId: String): VaultId? = entries.firstOrNull { it.rootId == rootId }
        fun fromDirName(dirName: String): VaultId? = entries.firstOrNull { it.dirName == dirName }
    }
}

enum class LockMode(val title: String, val description: String) {
    LOCK_ON_EXIT(
        title = "Bloquear al salir",
        description = "Cierra y limpia las claves al pasar la app a segundo plano."
    ),
    AUTO_TIMEOUT(
        title = "Bloqueo automático por inactividad",
        description = "Bloquea la bóveda tras el tiempo de espera configurado."
    ),
    MANUAL_ONLY(
        title = "Solo bloqueo manual",
        description = "Permanece abierta hasta pulsar BLOQUEAR BÓVEDA o reiniciar el proceso."
    ),
    NO_LOCK_ON_EXIT(
        title = "No bloquear al salir",
        description = "Mantiene la sesión en RAM al salir. Cada archivo conserva su estado criptográfico."
    )
}

enum class FileCategory(val label: String) {
    IMAGE("Imagen"),
    VIDEO("Vídeo"),
    AUDIO("Audio"),
    DOCUMENT("Documento"),
    ARCHIVE("Comprimido"),
    OTHER("Otro");

    companion object {
        fun detect(fileName: String, mimeType: String?): FileCategory {
            val ext = fileName.substringAfterLast('.', "").lowercase(Locale.ROOT)
            return when {
                ext in setOf("jpg", "jpeg", "png", "webp", "gif", "bmp", "tiff", "tif", "svg") -> IMAGE
                ext in setOf("mp4", "mkv", "webm", "mov", "avi", "3gp") -> VIDEO
                ext in setOf("mp3", "wav", "flac", "aac", "ogg", "m4a", "opus") -> AUDIO
                ext in setOf("pdf", "txt", "docx", "doc", "xlsx", "xls", "pptx", "ppt", "csv", "json", "xml", "md") -> DOCUMENT
                ext in setOf("zip", "7z", "tar", "gz", "gzip", "bz2", "xz") -> ARCHIVE
                mimeType?.startsWith("image/") == true -> IMAGE
                mimeType?.startsWith("video/") == true -> VIDEO
                mimeType?.startsWith("audio/") == true -> AUDIO
                mimeType?.startsWith("text/") == true || mimeType == "application/pdf" -> DOCUMENT
                mimeType?.contains("zip") == true || mimeType?.contains("compressed") == true -> ARCHIVE
                else -> OTHER
            }
        }
    }
}

enum class SortOption(val label: String) {
    NAME_ASC("Nombre (A-Z)"),
    NAME_DESC("Nombre (Z-A)"),
    DATE_DESC("Más recientes"),
    SIZE_DESC("Mayor tamaño"),
    CATEGORY("Categoría")
}

enum class AuditSeverity(val label: String) {
    PASS("Correcto"),
    INFO("Info"),
    WARNING("Aviso"),
    CRITICAL("Crítico")
}

data class Argon2Params(
    val memoryKiB: Int,
    val iterations: Int,
    val parallelism: Int,
    val saltBase64: String
)

data class EncryptedEnvelope(
    val nonceBase64: String,
    val ciphertextWithTagBase64: String
)

data class VaultManifest(
    val formatVersion: Int = 1,
    val vaultId: VaultId,
    val createdAt: Long,
    val updatedAt: Long,
    val keyVersion: Int = 1,
    val allowModifyExisting: Boolean,
    val masterArgon2: Argon2Params,
    val masterWrappedVmk: EncryptedEnvelope,
    val recoveryArgon2: Argon2Params? = null,
    val recoveryWrappedVmk: EncryptedEnvelope? = null,
    val deviceRecoveryWrappedVmk: EncryptedEnvelope? = null,
    val deviceRecoveryEnabled: Boolean = false,
    val deviceKeystoreAlias: String? = null,
    val vmkCheckFingerprintHex: String,
    val lockMode: LockMode = LockMode.LOCK_ON_EXIT,
    val autoLockTimeoutMinutes: Int = 5,
    val flagSecureEnabled: Boolean = false
)

enum class FileEncryptionState(val label: String) {
    ENCRYPTED("Cifrado"),
    UNENCRYPTED("Sin cifrar"),
    ENCRYPTING("Cifrando"),
    DECRYPTING("Descifrando"),
    ERROR("Error de operación")
}

enum class ImportMode(val isEncrypted: Boolean) {
    ENCRYPTED(true),
    UNENCRYPTED(false)
}

data class VaultFileEntry(
    val id: String,
    val parentFolderId: String? = null,
    val displayName: String,
    val originalMimeType: String,
    val category: FileCategory,
    val sizeBytes: Long,
    val encryptedChunkCount: Int,
    val chunkSizeBytes: Int,
    val encryptedStorageName: String,
    val wrappedFileKey: EncryptedEnvelope,
    val fileBaseNonceBase64: String,
    val plaintextSha256Hex: String,
    val createdAt: Long,
    val updatedAt: Long,
    val isTrashed: Boolean = false,
    val trashedAt: Long? = null,
    val originalParentId: String? = null,
    val isEncrypted: Boolean = true
)

data class VaultFolderEntry(
    val id: String,
    val parentFolderId: String? = null,
    val displayName: String,
    val createdAt: Long,
    val updatedAt: Long,
    val isTrashed: Boolean = false,
    val trashedAt: Long? = null,
    val originalParentId: String? = null
)

data class VaultOperationRecord(
    val id: String,
    val timestamp: Long,
    val action: String,
    val summary: String,
    val success: Boolean
)

data class VaultIndex(
    val version: Int = 2,
    val updatedAt: Long = System.currentTimeMillis(),
    val folders: List<VaultFolderEntry> = emptyList(),
    val files: List<VaultFileEntry> = emptyList(),
    val recentSearches: List<String> = emptyList(),
    val operationHistory: List<VaultOperationRecord> = emptyList(),
    val encryptedThumbnailRefs: Map<String, String> = emptyMap()
)

data class AuditFinding(
    val id: String,
    val title: String,
    val detail: String,
    val severity: AuditSeverity,
    val vaultId: VaultId? = null,
    val recommendation: String? = null
)

data class SecurityAuditReport(
    val generatedAt: Long,
    val isAutomatic: Boolean,
    val findings: List<AuditFinding>,
    val filesChecked: Int,
    val filesHealthy: Int,
    val filesCorrupted: Int,
    val orphanBlobs: Int,
    val tempFilesFound: Int
) {
    val criticalCount: Int get() = findings.count { it.severity == AuditSeverity.CRITICAL }
    val warningCount: Int get() = findings.count { it.severity == AuditSeverity.WARNING }
    val passCount: Int get() = findings.count { it.severity == AuditSeverity.PASS }
    val overallHealthy: Boolean get() = criticalCount == 0
}

data class VaultSummary(
    val vaultId: VaultId,
    val isConfigured: Boolean,
    val isUnlocked: Boolean,
    val allowModifyExisting: Boolean,
    val hasRecoveryBackup: Boolean,
    val hasDeviceBackup: Boolean,
    val lockMode: LockMode,
    val autoLockTimeoutMinutes: Int,
    val flagSecureEnabled: Boolean,
    val keyVersion: Int,
    val vmkFingerprintShort: String?,
    val fileCount: Int,
    val folderCount: Int,
    val trashCount: Int,
    val totalSizeBytes: Long
)

class CryptographicIntegrityException(message: String, cause: Throwable? = null) :
    SecurityException(message, cause)

class VaultLockedException(vaultId: VaultId) :
    SecurityException("La bóveda '${vaultId.title}' está bloqueada. Operación rechazada.")

class VaultAccessDeniedException(message: String) :
    SecurityException(message)

class VaultRecoveryException(message: String, cause: Throwable? = null) :
    Exception(message, cause)

class VaultNotConfiguredException(vaultId: VaultId) :
    IllegalStateException("La bóveda '${vaultId.title}' aún no ha sido configurada.")
