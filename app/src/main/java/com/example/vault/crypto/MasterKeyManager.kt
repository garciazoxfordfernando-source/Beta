package com.example.vault.crypto

import com.example.vault.model.CryptographicIntegrityException
import com.example.vault.model.EncryptedEnvelope
import com.example.vault.model.VaultId
import com.example.vault.model.VaultManifest
import java.nio.charset.StandardCharsets

/**
 * Manages Vault Metadata Keys (VMK) and Master Key Wrapping.
 * Never persists passwords in plaintext and never uses the password directly to encrypt files.
 */
object MasterKeyManager {

    fun generateVmk(): ByteArray = EncryptionEngine.generateRandomBytes(CryptoConstants.AES_KEY_BYTES)

    fun computeVmkFingerprintHex(vmk: ByteArray): String {
        val domainTagged = "BOVEDA_VMK_CHECK_V1|".toByteArray(StandardCharsets.UTF_8) + vmk
        return try {
            CryptoConstants.sha256Hex(domainTagged)
        } finally {
            KeyDerivationManager.zeroize(domainTagged)
        }
    }

    fun wrapVmkWithMasterKek(
        masterKek: ByteArray,
        vmk: ByteArray,
        vaultId: VaultId
    ): EncryptedEnvelope = EncryptionEngine.encryptBytes(
        key = masterKek,
        plaintext = vmk,
        aad = masterVmkAad(vaultId)
    )

    fun unwrapVmkWithMasterPassword(
        password: CharArray,
        manifest: VaultManifest
    ): ByteArray {
        val kek = KeyDerivationManager.deriveKey(password, manifest.masterArgon2)
        return try {
            val vmk = DecryptionEngine.decryptBytes(
                key = kek,
                envelope = manifest.masterWrappedVmk,
                aad = masterVmkAad(manifest.vaultId)
            )
            verifyVmkFingerprint(vmk, manifest.vmkCheckFingerprintHex)
            vmk
        } finally {
            KeyDerivationManager.zeroize(kek)
        }
    }

    /**
     * Re-wraps the existing VMK with a brand-new Master Password KEK.
     * Files stay encrypted under their individual DEKs and do NOT need re-encryption.
     */
    fun rewrapManifestWithNewPassword(
        existingManifest: VaultManifest,
        vmk: ByteArray,
        newPassword: CharArray
    ): VaultManifest {
        verifyVmkFingerprint(vmk, existingManifest.vmkCheckFingerprintHex)
        val newParams = KeyDerivationManager.newParams()
        val newKek = KeyDerivationManager.deriveKey(newPassword, newParams)
        return try {
            val wrapped = wrapVmkWithMasterKek(newKek, vmk, existingManifest.vaultId)
            existingManifest.copy(
                masterArgon2 = newParams,
                masterWrappedVmk = wrapped,
                keyVersion = existingManifest.keyVersion + 1,
                updatedAt = System.currentTimeMillis()
            )
        } finally {
            KeyDerivationManager.zeroize(newKek)
        }
    }

    fun verifyVmkFingerprint(vmk: ByteArray, expectedHex: String) {
        val actual = computeVmkFingerprintHex(vmk)
        if (!actual.equals(expectedHex, ignoreCase = true)) {
            KeyDerivationManager.zeroize(vmk)
            throw CryptographicIntegrityException("La llave maestra recuperada no supera la verificación de huella.")
        }
    }

    fun masterVmkAad(vaultId: VaultId): ByteArray =
        "VMK|${vaultId.name}|MASTER".toByteArray(StandardCharsets.UTF_8)
}
