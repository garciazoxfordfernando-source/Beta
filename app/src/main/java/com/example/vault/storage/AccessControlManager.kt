package com.example.vault.storage

import com.example.vault.model.VaultAccessDeniedException
import com.example.vault.model.VaultId
import com.example.vault.model.VaultLockedException

enum class VaultOperation {
    READ,
    LIST,
    IMPORT_NEW,
    EXPORT,
    CREATE_FOLDER,
    ORGANIZE_METADATA, // Rename/move without altering file bytes
    DELETE,
    MODIFY_EXISTING_CONTENT,
    OVERWRITE_EXISTING,
    REPLACE_EXISTING
}

/**
 * Single centralized access-control policy gate for BOTH the Compose UI and VaultDocumentsProvider.
 * Never trusts caller package names alone. Strictly enforces lock state and Second Vault immutability.
 */
class AccessControlManager(
    private val lockManager: VaultLockManager
) {
    fun isAllowed(
        vaultId: VaultId,
        operation: VaultOperation,
        isPendingNewImport: Boolean = false
    ): Boolean {
        if (!lockManager.isUnlocked(vaultId)) return false
        if (vaultId == VaultId.SECONDARY) {
            return when (operation) {
                VaultOperation.READ,
                VaultOperation.LIST,
                VaultOperation.IMPORT_NEW,
                VaultOperation.EXPORT,
                VaultOperation.CREATE_FOLDER,
                VaultOperation.ORGANIZE_METADATA,
                VaultOperation.DELETE -> true

                VaultOperation.MODIFY_EXISTING_CONTENT -> isPendingNewImport
                VaultOperation.OVERWRITE_EXISTING,
                VaultOperation.REPLACE_EXISTING -> false
            }
        }
        return true
    }

    fun requireOperation(
        vaultId: VaultId,
        operation: VaultOperation,
        isPendingNewImport: Boolean = false,
        callerContext: String = "internal"
    ) {
        if (!lockManager.isUnlocked(vaultId)) {
            throw VaultLockedException(vaultId)
        }
        if (!isAllowed(vaultId, operation, isPendingNewImport)) {
            throw VaultAccessDeniedException(
                "Operación '$operation' rechazada por la política de protección de '${vaultId.title}' (origen: $callerContext). No se permite modificar archivos existentes."
            )
        }
    }

    fun isWriteMode(mode: String?): Boolean {
        if (mode == null) return false
        val normalized = mode.lowercase()
        return normalized.contains('w') || normalized.contains('t') || normalized.contains('a')
    }
}
