package com.example.vault.storage

import com.example.vault.crypto.DecryptionEngine
import com.example.vault.crypto.EncryptionEngine
import com.example.vault.crypto.FileKeyManager
import com.example.vault.crypto.KeyDerivationManager
import com.example.vault.model.Argon2Params
import com.example.vault.model.CryptographicIntegrityException
import com.example.vault.model.EncryptedEnvelope
import com.example.vault.model.VaultFileEntry
import org.json.JSONObject
import java.io.BufferedInputStream
import java.io.BufferedOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.InputStream
import java.io.OutputStream
import java.nio.charset.StandardCharsets

/**
 * Supports two independent export modes:
 * 1) Exportar descifrado: streams exact authenticated original bytes without recompression or conversion.
 * 2) Exportar cifrado: writes a versioned portable BVDPACK2 container (read-compatible with BVDPACK1)
 *    protected solely by a user-supplied transfer passphrase via Argon2id + AES-256-GCM.
 *    Never includes master passwords or Android Keystore private keys!
 */
class FileExportManager(
    private val config: VaultConfiguration
) {
    fun exportDecrypted(
        entry: VaultFileEntry,
        output: OutputStream,
        vmk: ByteArray,
        isCancelled: () -> Boolean = { false },
        onProgress: ((Long) -> Unit)? = null
    ) {
        val blob = config.blobFile(entry.encryptedStorageName)
        if (!blob.exists()) {
            throw CryptographicIntegrityException("El archivo no existe en el almacenamiento.")
        }
        val detectedVersion = DecryptionEngine.detectContainerFormatVersion(blob)
        if (!entry.isEncrypted) {
            if (detectedVersion != null) {
                throw CryptographicIntegrityException(
                    "Inconsistencia: el archivo figura sin cifrar pero contiene cabecera cifrada BVD$detectedVersion."
                )
            }
            val md = java.security.MessageDigest.getInstance("SHA-256")
            var total = 0L
            blob.inputStream().use { input ->
                val buf = ByteArray(64 * 1024)
                while (true) {
                    if (isCancelled()) throw InterruptedException("Exportación cancelada por bloqueo de la bóveda.")
                    val n = input.read(buf)
                    if (n <= 0) break
                    md.update(buf, 0, n)
                    output.write(buf, 0, n)
                    total += n
                    onProgress?.invoke(total)
                }
            }
            output.flush()
            val actualHex = com.example.vault.crypto.CryptoConstants.bytesToHex(md.digest())
            if (!actualHex.equals(entry.plaintextSha256Hex, ignoreCase = true)) {
                throw CryptographicIntegrityException("El archivo sin cifrar fue alterado (SHA-256 no coincide).")
            }
            return
        }
        if (detectedVersion == null) {
            throw CryptographicIntegrityException(
                "Formato inválido: el archivo no contiene cabecera cifrada auténtica (BVD2/BVD1)."
            )
        }
        val fileKey = FileKeyManager.unwrapFileKey(vmk, entry.wrappedFileKey, config.vaultId, entry.id)
        try {
            DecryptionEngine.decryptFileToStream(
                encryptedFile = blob,
                output = output,
                fileKey = fileKey,
                fileId = entry.id,
                expectedSha256Hex = entry.plaintextSha256Hex,
                expectedBaseNonceBase64 = entry.fileBaseNonceBase64,
                isCancelled = isCancelled,
                onProgress = onProgress
            )
        } finally {
            KeyDerivationManager.zeroize(fileKey)
        }
    }

    /**
     * Exports a portable encrypted single-file package (BVDPACK2) that can be verified and restored
     * on another device without depending on the original device's Android Keystore.
     */
    fun exportEncryptedPackage(
        entry: VaultFileEntry,
        output: OutputStream,
        vmk: ByteArray,
        transferPassphrase: CharArray,
        isCancelled: () -> Boolean = { false }
    ) {
        if (!entry.isEncrypted || !DecryptionEngine.hasEncryptedContainerHeader(config.blobFile(entry.encryptedStorageName))) {
            throw IllegalStateException("Cifra primero este archivo antes de exportarlo como paquete .bvdpack.")
        }
        require(transferPassphrase.size >= 8) {
            "La frase de transferencia debe tener al menos 8 caracteres."
        }
        val fileKey = FileKeyManager.unwrapFileKey(vmk, entry.wrappedFileKey, config.vaultId, entry.id)
        val argonParams = KeyDerivationManager.newParams()
        val transferKek = KeyDerivationManager.deriveKey(transferPassphrase, argonParams)
        val packageFileId = entry.id
        try {
            val metaJson = JSONObject().apply {
                put("fileId", packageFileId)
                put("displayName", entry.displayName)
                put("mimeType", entry.originalMimeType)
                put("plaintextSize", entry.sizeBytes)
                put("sha256", entry.plaintextSha256Hex)
                put("exportedAt", System.currentTimeMillis())
            }.toString().toByteArray(StandardCharsets.UTF_8)

            val encryptedMeta = EncryptionEngine.encryptBytes(transferKek, metaJson, PACKAGE_META_AAD_V2)
            val wrappedFileKey = EncryptionEngine.encryptBytes(transferKek, fileKey, PACKAGE_KEY_AAD_V2)

            val headerObj = JSONObject().apply {
                put("format", "BOVEDA_PORTABLE_FILE")
                put("version", CURRENT_PACKAGE_VERSION)
                put("minReaderVersion", 2)
                put("kdf", "Argon2id")
                put("cipher", "AES-256-GCM")
                put("containerFormat", "BVD2")
                put("includesDeviceKeystoreKeys", false)
                put("argon2", JSONObject().apply {
                    put("memoryKiB", argonParams.memoryKiB)
                    put("iterations", argonParams.iterations)
                    put("parallelism", argonParams.parallelism)
                    put("saltBase64", argonParams.saltBase64)
                    put("keyLengthBytes", KeyDerivationManager.KEY_LENGTH_BYTES)
                })
                put("metaEnvelope", JSONObject().apply {
                    put("nonceBase64", encryptedMeta.nonceBase64)
                    put("ciphertextWithTagBase64", encryptedMeta.ciphertextWithTagBase64)
                })
                put("keyEnvelope", JSONObject().apply {
                    put("nonceBase64", wrappedFileKey.nonceBase64)
                    put("ciphertextWithTagBase64", wrappedFileKey.ciphertextWithTagBase64)
                })
            }
            val headerBytes = headerObj.toString().toByteArray(StandardCharsets.UTF_8)
            // Separate header authentication envelope to detect any tampering of version, KDF params, or JSON keys.
            val headerAuth = EncryptionEngine.encryptBytes(transferKek, ByteArray(0), headerBytes)

            val dos = DataOutputStream(BufferedOutputStream(output))
            dos.write(PACKAGE_MAGIC_V2)
            dos.writeInt(headerBytes.size)
            dos.write(headerBytes)
            val authJson = JSONObject().apply {
                put("nonceBase64", headerAuth.nonceBase64)
                put("ciphertextWithTagBase64", headerAuth.ciphertextWithTagBase64)
            }.toString().toByteArray(StandardCharsets.UTF_8)
            dos.writeInt(authJson.size)
            dos.write(authJson)

            // Stream decrypt original blob -> re-encrypt as authenticated BVD2 stream into the portable package
            val blob = config.blobFile(entry.encryptedStorageName)
            val pis = java.io.PipedInputStream(128 * 1024)
            val pos = java.io.PipedOutputStream(pis)
            var decryptError: Throwable? = null
            val decryptThread = Thread {
                try {
                    DecryptionEngine.decryptFileToStream(
                        encryptedFile = blob,
                        output = pos,
                        fileKey = fileKey,
                        fileId = entry.id,
                        expectedSha256Hex = entry.plaintextSha256Hex,
                        expectedBaseNonceBase64 = entry.fileBaseNonceBase64,
                        isCancelled = isCancelled
                    )
                } catch (t: Throwable) {
                    decryptError = t
                } finally {
                    runCatching { pos.close() }
                }
            }
            decryptThread.start()
            try {
                EncryptionEngine.encryptStream(
                    input = pis,
                    output = dos,
                    fileKey = fileKey,
                    fileId = packageFileId,
                    isCancelled = isCancelled
                )
            } finally {
                runCatching { pis.close() }
                decryptThread.join()
            }
            decryptError?.let { throw it }
            dos.flush()
        } finally {
            KeyDerivationManager.zeroize(fileKey)
            KeyDerivationManager.zeroize(transferKek)
        }
    }

    /**
     * Imports a portable BVDPACK2 or legacy BVDPACK1 package into this vault after validating
     * format version, structure, header authentication tag, passphrase, and full stream integrity.
     * Re-encrypts locally with a brand-new random file key independent of the source device.
     */
    fun importEncryptedPackage(
        input: InputStream,
        transferPassphrase: CharArray,
        parentFolderId: String?,
        vmk: ByteArray,
        importManager: FileImportManager
    ): VaultFileEntry {
        val dis = DataInputStream(BufferedInputStream(input))
        val magic = ByteArray(PACKAGE_MAGIC_V2.size)
        dis.readFully(magic)

        val isV2 = magic.contentEquals(PACKAGE_MAGIC_V2)
        val isV1 = magic.contentEquals(PACKAGE_MAGIC_V1)
        if (!isV2 && !isV1) {
            throw CryptographicIntegrityException("El archivo no es un paquete cifrado válido de Bóveda (.bvdpack).")
        }

        val headerLen = dis.readInt()
        if (headerLen <= 0 || headerLen > 1024 * 1024) {
            throw CryptographicIntegrityException("Cabecera de paquete portátil inválida.")
        }
        val headerBytes = ByteArray(headerLen)
        dis.readFully(headerBytes)

        val header = try {
            JSONObject(String(headerBytes, StandardCharsets.UTF_8))
        } catch (e: Exception) {
            throw CryptographicIntegrityException("La cabecera JSON del paquete portátil está alterada o corrupta.", e)
        }
        val formatVersion = header.optInt("version", 1)
        if (formatVersion > CURRENT_PACKAGE_VERSION) {
            throw CryptographicIntegrityException(
                "Versión de paquete portátil no soportada (v$formatVersion). Actualiza Bóveda para importarlo."
            )
        }

        val authEnvelope = if (isV2) {
            val authLen = dis.readInt()
            if (authLen <= 0 || authLen > 16 * 1024) {
                throw CryptographicIntegrityException("Etiqueta de cabecera de paquete portátil inválida.")
            }
            val authBytes = ByteArray(authLen)
            dis.readFully(authBytes)
            val aObj = try {
                JSONObject(String(authBytes, StandardCharsets.UTF_8))
            } catch (e: Exception) {
                throw CryptographicIntegrityException("La etiqueta de autenticación de cabecera está corrupta.", e)
            }
            EncryptedEnvelope(aObj.getString("nonceBase64"), aObj.getString("ciphertextWithTagBase64"))
        } else null

        val aObj = header.getJSONObject("argon2")
        val argonParams = Argon2Params(
            memoryKiB = aObj.getInt("memoryKiB"),
            iterations = aObj.getInt("iterations"),
            parallelism = aObj.getInt("parallelism"),
            saltBase64 = aObj.getString("saltBase64")
        )
        val mObj = header.getJSONObject("metaEnvelope")
        val metaEnvelope = EncryptedEnvelope(mObj.getString("nonceBase64"), mObj.getString("ciphertextWithTagBase64"))
        val kObj = header.getJSONObject("keyEnvelope")
        val keyEnvelope = EncryptedEnvelope(kObj.getString("nonceBase64"), kObj.getString("ciphertextWithTagBase64"))

        val transferKek = KeyDerivationManager.deriveKey(transferPassphrase, argonParams)
        if (authEnvelope != null) {
            try {
                DecryptionEngine.decryptBytes(transferKek, authEnvelope, headerBytes)
            } catch (t: Throwable) {
                KeyDerivationManager.zeroize(transferKek)
                throw CryptographicIntegrityException("La estructura del paquete BVDPACK2 fue alterada o la frase es incorrecta.", t)
            }
        }

        val keyAad = if (isV2) PACKAGE_KEY_AAD_V2 else PACKAGE_KEY_AAD_V1
        val metaAad = if (isV2) PACKAGE_META_AAD_V2 else PACKAGE_META_AAD_V1

        val packageFileKey = try {
            DecryptionEngine.decryptBytes(transferKek, keyEnvelope, keyAad)
        } catch (t: Throwable) {
            KeyDerivationManager.zeroize(transferKek)
            throw CryptographicIntegrityException("Frase de transferencia incorrecta o paquete alterado.", t)
        }
        val metaBytes = try {
            DecryptionEngine.decryptBytes(transferKek, metaEnvelope, metaAad)
        } finally {
            KeyDerivationManager.zeroize(transferKek)
        }
        val meta = JSONObject(String(metaBytes, StandardCharsets.UTF_8))
        val packageFileId = meta.getString("fileId")
        val displayName = meta.getString("displayName")
        val mimeType = meta.getString("mimeType")
        val expectedSha256 = meta.getString("sha256")

        // Stream decrypt from package -> stream re-encrypt locally with brand-new DEK
        val pis = java.io.PipedInputStream(128 * 1024)
        val pos = java.io.PipedOutputStream(pis)
        var decryptError: Throwable? = null
        val decryptThread = Thread {
            try {
                DecryptionEngine.decryptStream(
                    input = dis,
                    output = pos,
                    fileKey = packageFileKey,
                    fileId = packageFileId,
                    expectedSha256Hex = expectedSha256
                )
            } catch (t: Throwable) {
                decryptError = t
            } finally {
                runCatching { pos.close() }
                KeyDerivationManager.zeroize(packageFileKey)
            }
        }
        decryptThread.start()
        val entry = try {
            importManager.importBinaryStream(
                input = pis,
                displayName = displayName,
                mimeType = mimeType,
                parentFolderId = parentFolderId,
                vmk = vmk
            )
        } finally {
            runCatching { pis.close() }
            decryptThread.join()
        }
        decryptError?.let {
            config.blobFile(entry.encryptedStorageName).delete()
            throw it
        }
        return entry
    }

    companion object {
        const val CURRENT_PACKAGE_VERSION = 2
        val PACKAGE_MAGIC_V1 = "BVDPACK1".toByteArray(StandardCharsets.US_ASCII)
        val PACKAGE_MAGIC_V2 = "BVDPACK2".toByteArray(StandardCharsets.US_ASCII)
        val PACKAGE_META_AAD_V1 = "BVDPACK|META|V1".toByteArray(StandardCharsets.UTF_8)
        val PACKAGE_KEY_AAD_V1 = "BVDPACK|FILEKEY|V1".toByteArray(StandardCharsets.UTF_8)
        val PACKAGE_META_AAD_V2 = "BVDPACK|META|V2".toByteArray(StandardCharsets.UTF_8)
        val PACKAGE_KEY_AAD_V2 = "BVDPACK|FILEKEY|V2".toByteArray(StandardCharsets.UTF_8)
    }
}
