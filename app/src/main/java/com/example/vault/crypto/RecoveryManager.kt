package com.example.vault.crypto

import com.example.vault.model.EncryptedEnvelope
import com.example.vault.model.VaultId
import com.example.vault.model.VaultManifest
import com.example.vault.model.VaultRecoveryException
import java.nio.charset.StandardCharsets
import java.security.SecureRandom
import java.util.Locale

/**
 * Manages Backup #1 (user-configured recovery code/passphrase) independently from the master password
 * and from Android Keystore device recovery (Backup #2).
 */
object RecoveryManager {

    // Unambiguous Base32 alphabet (no 0/O, 1/I/L)
    private const val CODE_ALPHABET = "23456789ABCDEFGHJKMNPQRSTUVWXYZ"
    private val secureRandom = SecureRandom()

    /**
     * Generates a 120-bit formatted recovery code: XXXX-XXXX-XXXX-XXXX-XXXX-XXXX
     */
    fun generateRecoveryCode(): String {
        val sb = StringBuilder(29)
        for (i in 0 until 24) {
            if (i > 0 && i % 4 == 0) sb.append('-')
            sb.append(CODE_ALPHABET[secureRandom.nextInt(CODE_ALPHABET.length)])
        }
        return sb.toString()
    }

    fun normalizeRecoveryInput(raw: CharArray): CharArray {
        val cleaned = raw
            .filter { !it.isWhitespace() && it != '-' }
            .map { it.uppercaseChar() }
            .toCharArray()
        return cleaned
    }

    fun isValidRecoverySecret(secret: CharArray): Boolean {
        val normalized = normalizeRecoveryInput(secret)
        val ok = normalized.size >= 10
        KeyDerivationManager.zeroize(normalized)
        return ok
    }

    fun configureRecoverySlot(
        manifest: VaultManifest,
        vmk: ByteArray,
        recoverySecret: CharArray,
        normalizeAsCode: Boolean = true
    ): VaultManifest {
        MasterKeyManager.verifyVmkFingerprint(vmk, manifest.vmkCheckFingerprintHex)
        val input = if (normalizeAsCode) normalizeRecoveryInput(recoverySecret) else recoverySecret.copyOf()
        if (input.size < 10) {
            KeyDerivationManager.zeroize(input)
            throw VaultRecoveryException("La clave de recuperación debe tener al menos 10 caracteres.")
        }
        val params = KeyDerivationManager.newParams()
        val recoveryKek = KeyDerivationManager.deriveKey(input, params)
        return try {
            val wrapped = EncryptionEngine.encryptBytes(
                key = recoveryKek,
                plaintext = vmk,
                aad = recoveryAad(manifest.vaultId)
            )
            manifest.copy(
                recoveryArgon2 = params,
                recoveryWrappedVmk = wrapped,
                updatedAt = System.currentTimeMillis()
            )
        } finally {
            KeyDerivationManager.zeroize(input)
            KeyDerivationManager.zeroize(recoveryKek)
        }
    }

    fun unwrapVmkWithRecoverySecret(
        manifest: VaultManifest,
        recoverySecret: CharArray,
        tryNormalizedToo: Boolean = true
    ): ByteArray {
        val params = manifest.recoveryArgon2
            ?: throw VaultRecoveryException("El primer respaldo de recuperación no está configurado.")
        val envelope = manifest.recoveryWrappedVmk
            ?: throw VaultRecoveryException("Falta el sobre de recuperación del primer respaldo.")

        // Try exact input first (supports custom passphrases), then normalized code form.
        val exactAttempt = runCatching {
            decryptRecoveryEnvelope(recoverySecret, params, envelope, manifest.vaultId, manifest.vmkCheckFingerprintHex)
        }
        if (exactAttempt.isSuccess) return exactAttempt.getOrThrow()

        if (tryNormalizedToo) {
            val normalized = normalizeRecoveryInput(recoverySecret)
            try {
                val normalizedAttempt = runCatching {
                    decryptRecoveryEnvelope(normalized, params, envelope, manifest.vaultId, manifest.vmkCheckFingerprintHex)
                }
                if (normalizedAttempt.isSuccess) return normalizedAttempt.getOrThrow()
            } finally {
                KeyDerivationManager.zeroize(normalized)
            }
        }
        throw VaultRecoveryException("La clave de recuperación no es válida para esta bóveda.")
    }

    private fun decryptRecoveryEnvelope(
        secret: CharArray,
        params: com.example.vault.model.Argon2Params,
        envelope: EncryptedEnvelope,
        vaultId: VaultId,
        expectedFingerprint: String
    ): ByteArray {
        val kek = KeyDerivationManager.deriveKey(secret, params)
        return try {
            val vmk = DecryptionEngine.decryptBytes(
                key = kek,
                envelope = envelope,
                aad = recoveryAad(vaultId)
            )
            MasterKeyManager.verifyVmkFingerprint(vmk, expectedFingerprint)
            vmk
        } finally {
            KeyDerivationManager.zeroize(kek)
        }
    }

    fun recoveryAad(vaultId: VaultId): ByteArray =
        "VMK|${vaultId.name}|RECOVERY_BACKUP_1".toByteArray(StandardCharsets.UTF_8)

    fun evaluatePasswordStrength(password: String): Pair<Int, String> {
        var score = 0
        if (password.length >= 8) score++
        if (password.length >= 12) score++
        if (password.any { it.isUpperCase() } && password.any { it.isLowerCase() }) score++
        if (password.any { it.isDigit() }) score++
        if (password.any { !it.isLetterOrDigit() }) score++
        val label = when {
            password.length < 8 -> "Muy corta (mín. 8)"
            score <= 2 -> "Débil"
            score == 3 -> "Media"
            score == 4 -> "Fuerte"
            else -> "Muy fuerte"
        }
        return score to label
    }

    fun formatByteSize(bytes: Long): String {
        if (bytes < 1024L) return "$bytes B"
        val kb = bytes / 1024.0
        if (kb < 1024.0) return String.format(Locale.ROOT, "%.1f KB", kb)
        val mb = kb / 1024.0
        if (mb < 1024.0) return String.format(Locale.ROOT, "%.2f MB", mb)
        val gb = mb / 1024.0
        return String.format(Locale.ROOT, "%.2f GB", gb)
    }
}
