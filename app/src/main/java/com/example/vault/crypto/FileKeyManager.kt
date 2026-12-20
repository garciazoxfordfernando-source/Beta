package com.example.vault.crypto

import com.example.vault.model.EncryptedEnvelope
import com.example.vault.model.VaultId
import java.nio.charset.StandardCharsets

/**
 * Generates and protects unique per-file random 256-bit AES keys (DEKs).
 * Each DEK is wrapped by the vault's VMK with AAD binding both vaultId and fileId.
 */
object FileKeyManager {

    fun generateFileKey(): ByteArray = EncryptionEngine.generateRandomBytes(CryptoConstants.AES_KEY_BYTES)

    fun wrapFileKey(
        vmk: ByteArray,
        fileKey: ByteArray,
        vaultId: VaultId,
        fileId: String
    ): EncryptedEnvelope = EncryptionEngine.encryptBytes(
        key = vmk,
        plaintext = fileKey,
        aad = fileKeyAad(vaultId, fileId)
    )

    fun unwrapFileKey(
        vmk: ByteArray,
        envelope: EncryptedEnvelope,
        vaultId: VaultId,
        fileId: String
    ): ByteArray = DecryptionEngine.decryptBytes(
        key = vmk,
        envelope = envelope,
        aad = fileKeyAad(vaultId, fileId)
    )

    private fun fileKeyAad(vaultId: VaultId, fileId: String): ByteArray =
        "FILEKEY|${vaultId.name}|$fileId".toByteArray(StandardCharsets.UTF_8)
}
