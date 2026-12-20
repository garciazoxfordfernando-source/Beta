package com.example.vault

import android.content.Context
import com.example.vault.crypto.DeviceKeyBackend
import com.example.vault.crypto.DeviceRecoveryManager
import com.example.vault.model.LockMode
import com.example.vault.model.VaultId
import com.example.vault.security.SecurityAuditManager
import com.example.vault.security.SecurityPreferencesManager
import com.example.vault.storage.AccessControlManager
import com.example.vault.storage.VaultLockManager
import com.example.vault.storage.VirtualStorageManager

/**
 * Process-wide coordinator for strictly TWO independent vaults (PRIMARY & SECONDARY).
 * Centralizes lock lifecycle, access control, DocumentsProvider notifications, and security audit.
 */
class VaultManager private constructor(
    context: Context,
    deviceKeyBackend: DeviceKeyBackend? = null
) {
    private val appContext = context.applicationContext

    val securityPreferences = SecurityPreferencesManager.fromContext(appContext)

    val lockManager = VaultLockManager { _, _ ->
        VirtualStorageManager.notifyRootsChanged(appContext)
    }

    val accessControl = AccessControlManager(lockManager)

    val deviceRecoveryManager = if (deviceKeyBackend != null) {
        DeviceRecoveryManager(deviceKeyBackend)
    } else {
        DeviceRecoveryManager()
    }

    private val repositories: Map<VaultId, VaultRepository> = mapOf(
        VaultId.PRIMARY to VaultRepository(appContext, VaultId.PRIMARY, lockManager, accessControl, deviceRecoveryManager),
        VaultId.SECONDARY to VaultRepository(appContext, VaultId.SECONDARY, lockManager, accessControl, deviceRecoveryManager)
    )

    val auditManager = SecurityAuditManager(appContext, this)

    init {
        if (deviceKeyBackend == null) {
            com.example.vault.crypto.KeyDerivationManager.calibrateForDevice(appContext)
        }
        VaultId.entries.forEach { id ->
            runCatching { repository(id).journalManager.recoverInterruptedOperations() }
        }
    }

    fun repository(vaultId: VaultId): VaultRepository = repositories.getValue(vaultId)

    fun onAppBackgrounded() {
        lockManager.handleAppBackgrounded { vaultId ->
            repository(vaultId).loadManifest()?.lockMode ?: LockMode.LOCK_ON_EXIT
        }
    }

    fun checkAutoLockTimeouts(): List<VaultId> {
        return lockManager.checkAutoLockTimeouts({ vaultId ->
            val m = repository(vaultId).loadManifest()
            (m?.lockMode ?: LockMode.LOCK_ON_EXIT) to (m?.autoLockTimeoutMinutes ?: 5)
        })
    }

    fun lockAll() = lockManager.lockAll()

    companion object {
        @Volatile
        private var INSTANCE: VaultManager? = null

        fun getInstance(context: Context): VaultManager {
            return INSTANCE ?: synchronized(this) {
                INSTANCE ?: VaultManager(context).also { INSTANCE = it }
            }
        }

        /**
         * Test helper to reset singleton with an isolated backend in Robolectric unit tests.
         */
        fun createForTesting(context: Context, deviceKeyBackend: DeviceKeyBackend? = null): VaultManager {
            return VaultManager(context, deviceKeyBackend).also { INSTANCE = it }
        }
    }
}
