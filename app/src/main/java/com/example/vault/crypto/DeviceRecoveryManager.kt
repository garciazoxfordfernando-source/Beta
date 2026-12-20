package com.example.vault.crypto

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import com.example.vault.model.CryptographicIntegrityException
import com.example.vault.model.EncryptedEnvelope
import com.example.vault.model.VaultId
import java.nio.charset.StandardCharsets
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Abstraction for the device-bound backup key (Android Keystore).
 * Allows hardware-backed Keystore in production and deterministic unit tests in Robolectric.
 */
interface DeviceKeyBackend {
    fun isAvailable(): Boolean
    fun hasKey(alias: String): Boolean
    fun createOrReplaceKey(alias: String, requireUserAuth: Boolean): Boolean
    fun deleteKey(alias: String)
    fun getEncryptCipher(alias: String): Cipher
    fun getDecryptCipher(alias: String, iv: ByteArray): Cipher
    fun wrapVmk(cipher: Cipher, vmk: ByteArray, vaultId: VaultId): EncryptedEnvelope
    fun unwrapVmk(cipher: Cipher, envelope: EncryptedEnvelope, vaultId: VaultId): ByteArray
}

/**
 * Real Android Keystore backend for the second, device-bound recovery mechanism.
 * Private keys never leave the Android Keystore hardware/TEE and cannot be transferred to another phone.
 */
class AndroidKeystoreBackend : DeviceKeyBackend {

    private fun keyStore(): KeyStore = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }

    override fun isAvailable(): Boolean = runCatching { keyStore() }.isSuccess

    override fun hasKey(alias: String): Boolean = runCatching {
        keyStore().containsAlias(alias)
    }.getOrDefault(false)

    override fun createOrReplaceKey(alias: String, requireUserAuth: Boolean): Boolean {
        return try {
            deleteKey(alias)
            val keyGenerator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE_PROVIDER)
            val builder = KeyGenParameterSpec.Builder(
                alias,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
            )
                .setKeySize(256)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setRandomizedEncryptionRequired(true)

            if (requireUserAuth) {
                builder.setUserAuthenticationRequired(true)
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                    builder.setUserAuthenticationParameters(
                        0, // Require per-use authentication on every cryptographic operation
                        KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL
                    )
                } else {
                    @Suppress("DEPRECATION")
                    builder.setUserAuthenticationValidityDurationSeconds(-1)
                }
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
                    builder.setInvalidatedByBiometricEnrollment(false)
                }
            }

            keyGenerator.init(builder.build())
            keyGenerator.generateKey()
            true
        } catch (_: Throwable) {
            false
        }
    }

    override fun deleteKey(alias: String) {
        runCatching {
            val ks = keyStore()
            if (ks.containsAlias(alias)) {
                ks.deleteEntry(alias)
            }
        }
    }

    override fun getEncryptCipher(alias: String): Cipher {
        val secretKey = getSecretKey(alias)
        return Cipher.getInstance(CryptoConstants.AES_GCM_TRANSFORMATION).apply {
            init(Cipher.ENCRYPT_MODE, secretKey)
        }
    }

    override fun getDecryptCipher(alias: String, iv: ByteArray): Cipher {
        val secretKey = getSecretKey(alias)
        return Cipher.getInstance(CryptoConstants.AES_GCM_TRANSFORMATION).apply {
            init(Cipher.DECRYPT_MODE, secretKey, GCMParameterSpec(CryptoConstants.GCM_TAG_BITS, iv))
        }
    }

    override fun wrapVmk(cipher: Cipher, vmk: ByteArray, vaultId: VaultId): EncryptedEnvelope {
        cipher.updateAAD(deviceAad(vaultId))
        val ciphertext = cipher.doFinal(vmk)
        return EncryptedEnvelope(
            nonceBase64 = KeyDerivationManager.encodeBase64(cipher.iv),
            ciphertextWithTagBase64 = KeyDerivationManager.encodeBase64(ciphertext)
        )
    }

    override fun unwrapVmk(cipher: Cipher, envelope: EncryptedEnvelope, vaultId: VaultId): ByteArray {
        return try {
            cipher.updateAAD(deviceAad(vaultId))
            val ciphertext = KeyDerivationManager.decodeBase64(envelope.ciphertextWithTagBase64)
            cipher.doFinal(ciphertext)
        } catch (t: Throwable) {
            throw CryptographicIntegrityException("No se pudo autorizar la clave vinculada al dispositivo.", t)
        }
    }

    private fun getSecretKey(alias: String): SecretKey {
        val entry = keyStore().getEntry(alias, null) as? KeyStore.SecretKeyEntry
            ?: throw CryptographicIntegrityException("No existe la clave de recuperación en Android Keystore.")
        return entry.secretKey
    }

    companion object {
        const val KEYSTORE_PROVIDER = "AndroidKeyStore"

        fun deviceAad(vaultId: VaultId): ByteArray =
            "VMK|${vaultId.name}|DEVICE_KEYSTORE".toByteArray(StandardCharsets.UTF_8)
    }
}

class DeviceRecoveryManager(
    val backend: DeviceKeyBackend = AndroidKeystoreBackend()
) {
    fun isDeviceKeyAvailable(): Boolean = backend.isAvailable()

    fun hasDeviceKey(vaultId: VaultId): Boolean = backend.hasKey(vaultId.keystoreAlias)

    fun prepareDeviceKey(vaultId: VaultId, requireUserAuth: Boolean = true): Boolean =
        backend.createOrReplaceKey(vaultId.keystoreAlias, requireUserAuth)

    fun getEncryptCipher(vaultId: VaultId): Cipher = backend.getEncryptCipher(vaultId.keystoreAlias)

    fun getDecryptCipher(vaultId: VaultId, envelope: EncryptedEnvelope): Cipher =
        backend.getDecryptCipher(vaultId.keystoreAlias, KeyDerivationManager.decodeBase64(envelope.nonceBase64))

    fun wrapVmkWithCipher(cipher: Cipher, vmk: ByteArray, vaultId: VaultId): EncryptedEnvelope =
        backend.wrapVmk(cipher, vmk, vaultId)

    fun unwrapVmkWithCipher(cipher: Cipher, envelope: EncryptedEnvelope, vaultId: VaultId): ByteArray =
        backend.unwrapVmk(cipher, envelope, vaultId)

    fun revokeDeviceKey(vaultId: VaultId) = backend.deleteKey(vaultId.keystoreAlias)
}
