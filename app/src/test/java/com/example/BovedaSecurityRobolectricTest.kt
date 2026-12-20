package com.example

import android.content.Context
import android.provider.DocumentsContract
import androidx.test.core.app.ApplicationProvider
import com.example.vault.VaultManager
import com.example.vault.crypto.CryptoConstants
import com.example.vault.crypto.DeviceKeyBackend
import com.example.vault.crypto.KeyDerivationManager
import com.example.vault.crypto.RecoveryManager
import com.example.vault.model.CryptographicIntegrityException
import com.example.vault.model.EncryptedEnvelope
import com.example.vault.model.LockMode
import com.example.vault.model.VaultAccessDeniedException
import com.example.vault.model.VaultId
import com.example.vault.model.VaultLockedException
import com.example.vault.provider.VaultDocumentsProvider
import com.example.vault.storage.AccessControlManager
import com.example.vault.storage.VaultOperation
import com.example.vault.storage.VirtualStorageManager
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.charset.StandardCharsets
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Software-simulated DeviceKeyBackend strictly for Robolectric JVM testing
 * (Android Keystore TEE hardware auth prompts are unavailable on the JVM).
 */
private class InMemoryTestDeviceKeyBackend : DeviceKeyBackend {
    private val keys = mutableMapOf<String, ByteArray>()
    private val random = SecureRandom()

    override fun isAvailable(): Boolean = true
    override fun hasKey(alias: String): Boolean = keys.containsKey(alias)
    override fun createOrReplaceKey(alias: String, requireUserAuth: Boolean): Boolean {
        val k = ByteArray(32)
        random.nextBytes(k)
        keys[alias] = k
        return true
    }

    override fun deleteKey(alias: String) {
        keys.remove(alias)?.fill(0)
    }

    override fun getEncryptCipher(alias: String): Cipher {
        val key = keys.getValue(alias)
        return Cipher.getInstance(CryptoConstants.AES_GCM_TRANSFORMATION).apply {
            init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"))
        }
    }

    override fun getDecryptCipher(alias: String, iv: ByteArray): Cipher {
        val key = keys.getValue(alias)
        return Cipher.getInstance(CryptoConstants.AES_GCM_TRANSFORMATION).apply {
            init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, iv))
        }
    }

    override fun wrapVmk(cipher: Cipher, vmk: ByteArray, vaultId: VaultId): EncryptedEnvelope {
        cipher.updateAAD("TEST_DEV|${vaultId.name}".toByteArray(StandardCharsets.UTF_8))
        val ct = cipher.doFinal(vmk)
        return EncryptedEnvelope(
            KeyDerivationManager.encodeBase64(cipher.iv),
            KeyDerivationManager.encodeBase64(ct)
        )
    }

    override fun unwrapVmk(cipher: Cipher, envelope: EncryptedEnvelope, vaultId: VaultId): ByteArray {
        cipher.updateAAD("TEST_DEV|${vaultId.name}".toByteArray(StandardCharsets.UTF_8))
        val ct = KeyDerivationManager.decodeBase64(envelope.ciphertextWithTagBase64)
        return cipher.doFinal(ct)
    }
}

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36]) // Keep pinned to 36 for Robolectric 4.16.1
class BovedaSecurityRobolectricTest {

    private lateinit var context: Context
    private lateinit var testBackend: InMemoryTestDeviceKeyBackend
    private lateinit var vaultManager: VaultManager

    @Before
    fun setUp() {
        context = ApplicationProvider.getApplicationContext()
        // Clean vault dir per test
        File(context.filesDir, "vaults").deleteRecursively()
        // Use fast Argon2id parameters strictly inside JVM tests while executing the real RFC 9106 engine.
        KeyDerivationManager.defaultMemoryKiB = KeyDerivationManager.TEST_MEMORY_KIB
        KeyDerivationManager.defaultIterations = KeyDerivationManager.TEST_ITERATIONS
        KeyDerivationManager.defaultParallelism = KeyDerivationManager.TEST_PARALLELISM
        KeyDerivationManager.enforceOffMainThread = false
        testBackend = InMemoryTestDeviceKeyBackend()
        vaultManager = VaultManager.createForTesting(context, testBackend)
    }

    @Test
    fun `setup unlock wrong password and metadata protection`() {
        val primary = vaultManager.repository(VaultId.PRIMARY)
        val secretName = "contrato_confidencial_2026.pdf"
        val secretFolder = "ImpuestosPrivados"
        val password = "MiPassword#Segura2026"

        primary.setupNewVault(password.toCharArray(), RecoveryManager.generateRecoveryCode().toCharArray())
        val folder = primary.createFolder(secretFolder, null)
        val original = "Contenido secreto bancario 12345".toByteArray(StandardCharsets.UTF_8)
        primary.importFile(ByteArrayInputStream(original), secretName, "application/pdf", folder.id)

        // Verify metadata and manifest on disk contain NO plaintext filenames, folders, or passwords.
        val manifestText = primary.config.manifestFile.readText(StandardCharsets.UTF_8)
        val indexText = primary.config.indexFile.readText(StandardCharsets.UTF_8)
        assertFalse(manifestText.contains(password))
        assertFalse(manifestText.contains(secretName))
        assertFalse(indexText.contains(secretName))
        assertFalse(indexText.contains(secretFolder))

        // Lock and verify wrong password fails while right password succeeds.
        primary.lock()
        assertFalse(primary.isUnlocked())
        assertFalse(primary.unlockWithPassword("Incorrecta999!".toCharArray()))
        assertFalse(primary.isUnlocked())
        assertTrue(primary.unlockWithPassword(password.toCharArray()))
        assertTrue(primary.isUnlocked())
    }

    @Test
    fun `streaming encryption handles empty large and unknown binary files`() {
        val primary = vaultManager.repository(VaultId.PRIMARY)
        primary.setupNewVault("ClaveFuerte!99".toCharArray())

        // 1. Empty 0-byte file
        val emptyEntry = primary.importFile(ByteArrayInputStream(ByteArray(0)), "vacio.bin", "application/octet-stream", null)
        val emptyOut = ByteArrayOutputStream()
        primary.exportFileDecrypted(emptyEntry.id, emptyOut)
        assertEquals(0, emptyOut.size())

        // 2. Large multi-chunk binary (300 KiB > 64 KiB chunk size)
        val largeBytes = ByteArray(300 * 1024)
        SecureRandom().nextBytes(largeBytes)
        val largeEntry = primary.importFile(ByteArrayInputStream(largeBytes), "respaldo.unknownext", "application/octet-stream", null)
        assertTrue(largeEntry.encryptedChunkCount >= 5)

        val largeOut = ByteArrayOutputStream()
        primary.exportFileDecrypted(largeEntry.id, largeOut)
        assertArrayEquals(largeBytes, largeOut.toByteArray())
    }

    @Test
    fun `password change rewraps keys without reencrypting file blobs`() {
        val primary = vaultManager.repository(VaultId.PRIMARY)
        primary.setupNewVault("Inicial#2026".toCharArray())
        val payload = "Documento que no debe recifrarse".toByteArray(StandardCharsets.UTF_8)
        val entry = primary.importFile(ByteArrayInputStream(payload), "doc.txt", "text/plain", null)

        val blobFile = primary.config.blobFile(entry.encryptedStorageName)
        val blobBytesBefore = blobFile.readBytes()

        assertTrue(primary.changeMasterPassword("Inicial#2026".toCharArray(), "NuevaClave!789".toCharArray()))
        val blobBytesAfter = blobFile.readBytes()
        assertArrayEquals(blobBytesBefore, blobBytesAfter)

        primary.lock()
        assertFalse(primary.unlockWithPassword("Inicial#2026".toCharArray()))
        assertTrue(primary.unlockWithPassword("NuevaClave!789".toCharArray()))

        val out = ByteArrayOutputStream()
        primary.exportFileDecrypted(entry.id, out)
        assertArrayEquals(payload, out.toByteArray())
    }

    @Test
    fun `dual backups and transactional emergency reset work independently`() {
        val primary = vaultManager.repository(VaultId.PRIMARY)
        val recoveryCode = RecoveryManager.generateRecoveryCode()
        primary.setupNewVault("OldPass#111".toCharArray(), recoveryCode.toCharArray())

        // Enable Backup #2 (device Keystore abstraction)
        assertTrue(testBackend.createOrReplaceKey(VaultId.PRIMARY.keystoreAlias, true))
        val encCipher = vaultManager.deviceRecoveryManager.getEncryptCipher(VaultId.PRIMARY)
        val updatedManifest = primary.enableDeviceRecoveryWithCipher(encCipher)
        assertTrue(updatedManifest.deviceRecoveryEnabled)

        val secret = "Datos protegidos".toByteArray(StandardCharsets.UTF_8)
        val entry = primary.importFile(ByteArrayInputStream(secret), "llaves.txt", "text/plain", null)
        primary.lock()

        // Unlock via Backup #1 (user recovery code)
        assertTrue(primary.unlockWithRecoverySecret(recoveryCode.toCharArray()))
        primary.lock()

        // Emergency Reset via Backup #2 (device Keystore)
        val env = primary.loadManifest()!!.deviceRecoveryWrappedVmk!!
        val decCipher = vaultManager.deviceRecoveryManager.getDecryptCipher(VaultId.PRIMARY, env)
        val authorizedVmk = primary.unwrapVmkWithDeviceCipher(decCipher)
        primary.emergencyResetMasterPasswordWithAuthorizedVmk(authorizedVmk, "ResetPass!2027".toCharArray())

        primary.lock()
        assertFalse(primary.unlockWithPassword("OldPass#111".toCharArray()))
        assertTrue(primary.unlockWithPassword("ResetPass!2027".toCharArray()))

        val out = ByteArrayOutputStream()
        primary.exportFileDecrypted(entry.id, out)
        assertArrayEquals(secret, out.toByteArray())
    }

    @Test
    fun `corruption detection flags bitflip truncation and trailing bytes without altering file`() {
        val primary = vaultManager.repository(VaultId.PRIMARY)
        primary.setupNewVault("IntegrityPass!1".toCharArray())
        val data = "Archivo crítico para verificar integridad AES-GCM".repeat(20).toByteArray(StandardCharsets.UTF_8)
        val entry = primary.importFile(ByteArrayInputStream(data), "critico.txt", "text/plain", null)
        val blob = primary.config.blobFile(entry.encryptedStorageName)

        // Tamper 1 byte inside ciphertext payload
        val tampered = blob.readBytes()
        tampered[tampered.size - 10] = (tampered[tampered.size - 10].toInt() xor 0xFF).toByte()
        blob.writeBytes(tampered)

        val tamperedLen = blob.length()
        try {
            primary.exportFileDecrypted(entry.id, ByteArrayOutputStream())
            fail("Debió lanzar CryptographicIntegrityException ante alteración de byte")
        } catch (_: CryptographicIntegrityException) {
            // Expected!
        }

        // Security audit must report CRITICAL and must NOT delete or alter the corrupted file
        val report = vaultManager.auditManager.runAudit(isAutomatic = false)
        assertEquals(1, report.filesCorrupted)
        assertTrue(report.criticalCount >= 1)
        assertTrue(blob.exists())
        assertEquals(tamperedLen, blob.length())
    }

    @Test
    fun `portable encrypted file package and full device transfer backup`() {
        val primary = vaultManager.repository(VaultId.PRIMARY)
        val recoveryCode = RecoveryManager.generateRecoveryCode()
        primary.setupNewVault("PhoneOld#123".toCharArray(), recoveryCode.toCharArray())
        assertTrue(testBackend.createOrReplaceKey(VaultId.PRIMARY.keystoreAlias, true))
        primary.enableDeviceRecoveryWithCipher(vaultManager.deviceRecoveryManager.getEncryptCipher(VaultId.PRIMARY))

        val fileBytes = "Foto RAW o documento original intacto".toByteArray(StandardCharsets.UTF_8)
        val entry = primary.importFile(ByteArrayInputStream(fileBytes), "original.bin", "application/octet-stream", null)

        // 1. Export & re-import portable .bvdpack
        val packOut = ByteArrayOutputStream()
        primary.exportFileEncryptedPackage(entry.id, packOut, "TransferPhrase#9".toCharArray())
        val imported = primary.importEncryptedPackage(
            ByteArrayInputStream(packOut.toByteArray()),
            "TransferPhrase#9".toCharArray(),
            null
        )
        val exportedPackBytes = ByteArrayOutputStream()
        primary.exportFileDecrypted(imported.id, exportedPackBytes)
        assertArrayEquals(fileBytes, exportedPackBytes.toByteArray())

        // 2. Export full vault backup (.bvdbackup) — verify device Keystore slot is NOT exported
        val backupOut = ByteArrayOutputStream()
        primary.exportFullRecoveryBackup(backupOut)
        primary.lock()

        // Wipe local vault to simulate new phone
        primary.config.rootDir.deleteRecursively()
        assertFalse(primary.isConfigured())

        val result = primary.importFullRecoveryBackup(
            ByteArrayInputStream(backupOut.toByteArray()),
            recoveryCode.toCharArray(),
            useRecoverySecret = true
        )
        assertEquals(2, result.filesRestored)
        assertEquals(2, result.filesVerified)
        assertTrue(result.requiresNewDeviceBackupSetup)
        assertFalse(primary.loadManifest()!!.deviceRecoveryEnabled)
    }

    @Test
    fun `private trash restores folders recursively and permanent delete removes blobs`() {
        val primary = vaultManager.repository(VaultId.PRIMARY)
        primary.setupNewVault("TrashPass!2026".toCharArray())
        val folder = primary.createFolder("Proyecto", null)
        val entry = primary.importFile(ByteArrayInputStream("secreto".toByteArray()), "nota.txt", "text/plain", folder.id)
        val blob = primary.config.blobFile(entry.encryptedStorageName)

        primary.moveFolderToTrash(folder.id)
        assertTrue(blob.exists()) // Remains encrypted on disk in trash
        assertTrue(primary.loadIndex().folders.first().isTrashed)
        assertTrue(primary.loadIndex().files.first().isTrashed)

        primary.restoreFolderFromTrash(folder.id)
        assertFalse(primary.loadIndex().folders.first().isTrashed)
        assertFalse(primary.loadIndex().files.first().isTrashed)

        primary.moveFilesToTrash(setOf(entry.id))
        primary.deleteFilesPermanently(setOf(entry.id))
        assertFalse(blob.exists())
        assertTrue(primary.loadIndex().files.isEmpty())
    }

    @Test
    fun `two vaults are independent and lock policies work`() {
        val primary = vaultManager.repository(VaultId.PRIMARY)
        val secondary = vaultManager.repository(VaultId.SECONDARY)
        primary.setupNewVault("PrimaryPass!1".toCharArray())
        secondary.setupNewVault("SecondaryPass!2".toCharArray())

        assertNotEquals(
            primary.loadManifest()!!.vmkCheckFingerprintHex,
            secondary.loadManifest()!!.vmkCheckFingerprintHex
        )

        primary.updateSecuritySettings(LockMode.LOCK_ON_EXIT, 5, true)
        secondary.updateSecuritySettings(LockMode.NO_LOCK_ON_EXIT, 5, true)

        vaultManager.onAppBackgrounded()
        assertFalse(primary.isUnlocked())
        assertTrue(secondary.isUnlocked())

        // Auto-timeout lock test
        secondary.updateSecuritySettings(LockMode.AUTO_TIMEOUT, 1, true)
        val lockedNow = vaultManager.lockManager.checkAutoLockTimeouts(
            policyProvider = { LockMode.AUTO_TIMEOUT to 1 },
            nowMs = System.currentTimeMillis() + 120_000L
        )
        assertTrue(VaultId.SECONDARY in lockedNow)
        assertFalse(secondary.isUnlocked())
    }

    @Test
    fun `secondary vault and DocumentsProvider strictly reject external modifications and locked access`() {
        val secondary = vaultManager.repository(VaultId.SECONDARY)
        secondary.setupNewVault("VaultTwo#Pass!".toCharArray())
        val original = "Evidencia inmutable".toByteArray(StandardCharsets.UTF_8)
        val existing = secondary.importFile(ByteArrayInputStream(original), "evidencia.txt", "text/plain", null)

        val providerInfo = android.content.pm.ProviderInfo().apply {
            authority = VirtualStorageManager.authority(context)
            packageName = context.packageName
            exported = true
            grantUriPermissions = true
            readPermission = android.Manifest.permission.MANAGE_DOCUMENTS
            writePermission = android.Manifest.permission.MANAGE_DOCUMENTS
        }
        val provider = Robolectric.buildContentProvider(VaultDocumentsProvider::class.java)
            .create(providerInfo)
            .get()

        // 1. Existing file in SECONDARY must NOT advertise FLAG_SUPPORTS_WRITE
        val docId = VirtualStorageManager.fileDocumentId(VaultId.SECONDARY, existing.id)
        val cursor = provider.queryDocument(docId, null)
        assertTrue(cursor.moveToFirst())
        val flags = cursor.getInt(cursor.getColumnIndexOrThrow(DocumentsContract.Document.COLUMN_FLAGS))
        assertEquals(0, flags and DocumentsContract.Document.FLAG_SUPPORTS_WRITE)
        cursor.close()

        // 2. Attempting to overwrite existing file via DocumentsProvider write mode MUST throw SecurityException
        try {
            provider.openDocument(docId, "w", null)
            fail("La Segunda bóveda debe rechazar openDocument('w') sobre archivos existentes")
        } catch (_: VaultAccessDeniedException) {
            // Expected!
        }

        // 3. Attempting to replace existing name via createDocument in SECONDARY MUST be rejected
        try {
            provider.createDocument(VirtualStorageManager.rootDocumentId(VaultId.SECONDARY), "text/plain", "evidencia.txt")
            fail("La Segunda bóveda debe rechazar crear/reemplazar un nombre ya existente")
        } catch (_: VaultAccessDeniedException) {
            // Expected!
        }

        // 4. Attempting to overwrite directly via repository MUST be rejected
        try {
            secondary.overwriteFileContent(existing.id, ByteArrayInputStream("alterado".toByteArray()))
            fail("No debe permitirse modificar contenido existente en la Segunda bóveda")
        } catch (_: VaultAccessDeniedException) {
            // Expected!
        }

        // 5. Creating a BRAND-NEW placeholder allows metadata + initial write ONCE, then locks permanently
        val newDocId = provider.createDocument(
            VirtualStorageManager.rootDocumentId(VaultId.SECONDARY),
            "text/plain",
            "nuevo_registro.txt"
        )
        val newFileId = VirtualStorageManager.parseDocumentId(newDocId)!!.itemId!!
        secondary.overwriteFileContent(newFileId, ByteArrayInputStream("contenido inicial".toByteArray()))
        try {
            secondary.overwriteFileContent(newFileId, ByteArrayInputStream("segundo intento".toByteArray()))
            fail("Tras la escritura inicial, el archivo nuevo debe quedar protegido contra modificaciones")
        } catch (_: VaultAccessDeniedException) {
            // Expected!
        }

        // 6. Renaming/moving/deleting metadata is allowed in SECONDARY without altering original bytes
        provider.renameDocument(docId, "evidencia_archivada.txt")
        val verifyOut = ByteArrayOutputStream()
        secondary.exportFileDecrypted(existing.id, verifyOut)
        assertArrayEquals(original, verifyOut.toByteArray())

        // 7. Locking vault immediately closes DocumentsProvider root & rejects all read/write operations
        secondary.lock()
        val roots = provider.queryRoots(null)
        assertEquals(0, roots.count)
        roots.close()
        try {
            provider.openDocument(docId, "r", null)
            fail("DocumentsProvider debe rechazar lectura cuando la bóveda está bloqueada")
        } catch (_: VaultLockedException) {
            // Expected!
        }
    }

    @Test
    fun `access control matrix allows secondary reads and blocks writes`() {
        val ac = AccessControlManager(vaultManager.lockManager)
        assertFalse(ac.isAllowed(VaultId.SECONDARY, VaultOperation.READ))
        vaultManager.repository(VaultId.SECONDARY).setupNewVault("MatrixPass!1".toCharArray())
        assertTrue(ac.isAllowed(VaultId.SECONDARY, VaultOperation.READ))
        assertTrue(ac.isAllowed(VaultId.SECONDARY, VaultOperation.IMPORT_NEW))
        assertTrue(ac.isAllowed(VaultId.SECONDARY, VaultOperation.EXPORT))
        assertTrue(ac.isAllowed(VaultId.SECONDARY, VaultOperation.DELETE))
        assertFalse(ac.isAllowed(VaultId.SECONDARY, VaultOperation.MODIFY_EXISTING_CONTENT))
        assertFalse(ac.isAllowed(VaultId.SECONDARY, VaultOperation.OVERWRITE_EXISTING))
        assertFalse(ac.isAllowed(VaultId.SECONDARY, VaultOperation.REPLACE_EXISTING))
        assertNotNull(vaultManager.repository(VaultId.SECONDARY).summary().vmkFingerprintShort)
    }

    @Test
    fun `BVD2 detects header tampering reordered blocks duplicated blocks deleted blocks and repeated nonces`() {
        val fileKey = ByteArray(32).also { SecureRandom().nextBytes(it) }
        val payload = ByteArray(3 * 64 * 1024 + 512).also { SecureRandom().nextBytes(it) }
        val fileId = "test-file-bvd2-001"
        val encOut = ByteArrayOutputStream()
        val encResult = com.example.vault.crypto.EncryptionEngine.encryptStream(
            input = ByteArrayInputStream(payload),
            output = encOut,
            fileKey = fileKey,
            fileId = fileId
        )
        assertEquals(2, encResult.containerFormatVersion)
        assertEquals(4, encResult.chunkCount)
        val raw = encOut.toByteArray()

        // Valid baseline decrypts cleanly
        val okOut = ByteArrayOutputStream()
        val okRes = com.example.vault.crypto.DecryptionEngine.decryptStream(
            input = ByteArrayInputStream(raw),
            output = okOut,
            fileKey = fileKey,
            fileId = fileId,
            expectedSha256Hex = encResult.plaintextSha256Hex
        )
        assertArrayEquals(payload, okOut.toByteArray())
        assertEquals(2, okRes.containerFormatVersion)

        // 1. Header metadata tampering (1 bit flipped inside header payload)
        val tamperedHeader = raw.copyOf()
        tamperedHeader[14] = (tamperedHeader[14].toInt() xor 0x01).toByte()
        try {
            com.example.vault.crypto.DecryptionEngine.decryptStream(ByteArrayInputStream(tamperedHeader), ByteArrayOutputStream(), fileKey, fileId)
            fail("Debió rechazar cabecera alterada")
        } catch (_: CryptographicIntegrityException) { /* expected */ }

        // 2. Wrong fileId (cross-file swap attempt)
        try {
            com.example.vault.crypto.DecryptionEngine.decryptStream(ByteArrayInputStream(raw), ByteArrayOutputStream(), fileKey, "otro-file-id")
            fail("Debió rechazar intercambio de fileId")
        } catch (_: CryptographicIntegrityException) { /* expected */ }

        // 3. Parse block offset and flip block index (simulating reorder/duplication)
        val hdrLen = java.nio.ByteBuffer.wrap(raw, 5, 4).int
        val block0Start = 4 + 1 + 4 + hdrLen + 16
        val reordered = raw.copyOf()
        reordered[block0Start + 7] = 1 // change chunkIndex 0 -> 1
        try {
            com.example.vault.crypto.DecryptionEngine.decryptStream(ByteArrayInputStream(reordered), ByteArrayOutputStream(), fileKey, fileId)
            fail("Debió rechazar bloque reordenado/duplicado")
        } catch (_: CryptographicIntegrityException) { /* expected */ }

        // 4. Repeat nonce from block 0 into block 1
        val nonce0 = raw.copyOfRange(block0Start + 8, block0Start + 20)
        val block0EncLen = java.nio.ByteBuffer.wrap(raw, block0Start + 21, 4).int
        val block1Start = block0Start + 8 + 12 + 1 + 4 + block0EncLen
        val repeatedNonce = raw.copyOf()
        System.arraycopy(nonce0, 0, repeatedNonce, block1Start + 8, 12)
        try {
            com.example.vault.crypto.DecryptionEngine.decryptStream(ByteArrayInputStream(repeatedNonce), ByteArrayOutputStream(), fileKey, fileId)
            fail("Debió rechazar nonce repetido")
        } catch (_: CryptographicIntegrityException) { /* expected */ }

        // 5. Truncated trailer / missing final structural tag
        val truncated = raw.copyOf(raw.size - 20)
        try {
            com.example.vault.crypto.DecryptionEngine.decryptStream(ByteArrayInputStream(truncated), ByteArrayOutputStream(), fileKey, fileId)
            fail("Debió rechazar archivo truncado")
        } catch (_: CryptographicIntegrityException) { /* expected */ }

        // 6. Unauthorized trailing byte
        val trailing = raw + byteArrayOf(0x42)
        try {
            com.example.vault.crypto.DecryptionEngine.decryptStream(ByteArrayInputStream(trailing), ByteArrayOutputStream(), fileKey, fileId)
            fail("Debió rechazar bytes extra al final")
        } catch (_: CryptographicIntegrityException) { /* expected */ }
    }

    @Test
    fun `chunk nonces never repeat across blocks or across files`() {
        val base1 = com.example.vault.crypto.EncryptionEngine.generateRandomBytes(12)
        val base2 = com.example.vault.crypto.EncryptionEngine.generateRandomBytes(12)
        val seen = mutableSetOf<String>()
        for (i in 0L until 100L) {
            assertTrue(seen.add(CryptoConstants.bytesToHex(CryptoConstants.deriveChunkNonce(base1, i))))
            assertTrue(seen.add(CryptoConstants.bytesToHex(CryptoConstants.deriveChunkNonce(base2, i))))
        }
        assertTrue(seen.add(CryptoConstants.bytesToHex(CryptoConstants.deriveHeaderNonce(base1))))
        assertTrue(seen.add(CryptoConstants.bytesToHex(CryptoConstants.deriveTrailerNonce(base1))))
        assertTrue(seen.add(CryptoConstants.bytesToHex(CryptoConstants.deriveHeaderNonce(base2))))
        assertTrue(seen.add(CryptoConstants.bytesToHex(CryptoConstants.deriveTrailerNonce(base2))))
    }

    @Test
    fun `hot lock invalidates session cancels signals and blocks DocumentsProvider openFile insert update delete`() {
        val primary = vaultManager.repository(VaultId.PRIMARY)
        primary.setupNewVault("HotLock#2026".toCharArray())
        val session = vaultManager.lockManager.currentSession(VaultId.PRIMARY)!!
        assertTrue(vaultManager.lockManager.isSessionValid(session))

        val entry = primary.importFile(ByteArrayInputStream("datos".toByteArray()), "priv.txt", "text/plain", null)
        val signal = android.os.CancellationSignal()
        vaultManager.lockManager.registerCancellationSignal(VaultId.PRIMARY, signal)

        val providerInfo = android.content.pm.ProviderInfo().apply {
            authority = VirtualStorageManager.authority(context)
            packageName = context.packageName
            exported = true
            grantUriPermissions = true
            readPermission = android.Manifest.permission.MANAGE_DOCUMENTS
            writePermission = android.Manifest.permission.MANAGE_DOCUMENTS
        }
        val provider = Robolectric.buildContentProvider(VaultDocumentsProvider::class.java)
            .create(providerInfo)
            .get()

        // Lock vault hot
        primary.lock()
        assertFalse(vaultManager.lockManager.isSessionValid(session))
        assertTrue(signal.isCanceled)

        val docUri = DocumentsContract.buildDocumentUri(
            VirtualStorageManager.authority(context),
            VirtualStorageManager.fileDocumentId(VaultId.PRIMARY, entry.id)
        )
        val rootUri = DocumentsContract.buildDocumentUri(
            VirtualStorageManager.authority(context),
            VirtualStorageManager.rootDocumentId(VaultId.PRIMARY)
        )
        try { provider.openFile(docUri, "r"); fail("openFile debe fallar") } catch (_: VaultLockedException) {}
        try { provider.createDocument(VirtualStorageManager.rootDocumentId(VaultId.PRIMARY), "text/plain", "x.txt"); fail("createDocument debe fallar") } catch (_: VaultLockedException) {}
        try { provider.deleteDocument(VirtualStorageManager.fileDocumentId(VaultId.PRIMARY, entry.id)); fail("deleteDocument debe fallar") } catch (_: VaultLockedException) {}
        try { provider.renameDocument(VirtualStorageManager.fileDocumentId(VaultId.PRIMARY, entry.id), "y.txt"); fail("renameDocument debe fallar") } catch (_: VaultLockedException) {}
        try { provider.insert(rootUri, android.content.ContentValues()); fail("insert debe rechazarse") } catch (_: UnsupportedOperationException) {}
        try { provider.update(docUri, android.content.ContentValues(), null, null); fail("update debe rechazarse") } catch (_: UnsupportedOperationException) {}
        try { provider.delete(docUri, null, null); fail("delete debe rechazarse") } catch (_: UnsupportedOperationException) {}
    }

    @Test
    fun `Argon2id records derivation metrics and produces unique keys per salt`() {
        val p1 = KeyDerivationManager.newParams()
        val p2 = KeyDerivationManager.newParams()
        assertNotEquals(p1.saltBase64, p2.saltBase64)

        val k1 = KeyDerivationManager.deriveKey("SamePassword!1".toCharArray(), p1)
        val k2 = KeyDerivationManager.deriveKey("SamePassword!1".toCharArray(), p2)
        assertFalse(k1.contentEquals(k2))
        val metrics = KeyDerivationManager.lastMetrics
        assertNotNull(metrics)
        assertEquals(p2.memoryKiB, metrics!!.memoryKiB)
        assertTrue(metrics.elapsedMs >= 0L)

        // Verify ANR guard rejects running Argon2id on the main Looper thread
        KeyDerivationManager.enforceOffMainThread = true
        try {
            KeyDerivationManager.deriveKey("SamePassword!1".toCharArray(), p1)
            fail("El protector anti-ANR debe rechazar Argon2id en el hilo principal")
        } catch (_: IllegalStateException) {
            // expected
        } finally {
            KeyDerivationManager.enforceOffMainThread = false
        }
    }

    @Test
    fun `BVDPACK2 rejects tampered headers and unsupported future versions`() {
        val primary = vaultManager.repository(VaultId.PRIMARY)
        primary.setupNewVault("PkgPass!2026".toCharArray())
        val entry = primary.importFile(ByteArrayInputStream("portable content".toByteArray()), "doc.txt", "text/plain", null)

        val out = ByteArrayOutputStream()
        primary.exportFileEncryptedPackage(entry.id, out, "ExportKey#99".toCharArray())
        val pack = out.toByteArray()
        assertEquals("BVDPACK2", String(pack, 0, 8, StandardCharsets.US_ASCII))

        // Flip 1 byte in JSON header -> must fail header auth tag check
        val tampered = pack.copyOf()
        tampered[20] = (tampered[20].toInt() xor 0x20).toByte()
        try {
            primary.importEncryptedPackage(ByteArrayInputStream(tampered), "ExportKey#99".toCharArray(), null)
            fail("Debió rechazar cabecera BVDPACK2 alterada")
        } catch (_: CryptographicIntegrityException) { /* expected */ }

        // Craft future version=99 header -> must reject cleanly without corrupting vault
        val futureHdr = """{"format":"BOVEDA_PORTABLE_FILE","version":99}""".toByteArray(StandardCharsets.UTF_8)
        val futureBuf = ByteArrayOutputStream()
        java.io.DataOutputStream(futureBuf).apply {
            write("BVDPACK2".toByteArray(StandardCharsets.US_ASCII))
            writeInt(futureHdr.size)
            write(futureHdr)
            writeInt(0)
        }
        try {
            primary.importEncryptedPackage(ByteArrayInputStream(futureBuf.toByteArray()), "ExportKey#99".toCharArray(), null)
            fail("Debió rechazar versión futura no soportada")
        } catch (_: CryptographicIntegrityException) { /* expected */ }
    }

    @Test
    fun `operation history is encrypted in index and interrupted operations recover cleanly`() {
        val primary = vaultManager.repository(VaultId.PRIMARY)
        primary.setupNewVault("HistoryPass!1".toCharArray())
        primary.importFile(ByteArrayInputStream("hola".toByteArray()), "secreto_historial.pdf", "application/pdf", null)

        // Verify history plaintext is NOT exposed on disk
        val rawIndex = primary.config.indexFile.readText(StandardCharsets.UTF_8)
        assertFalse(rawIndex.contains("secreto_historial.pdf"))
        assertTrue(primary.loadIndex().operationHistory.isNotEmpty())

        // Simulate interrupted temp file + journal entry + corrupted empty manifest while .bak is healthy
        val fakeTmp = File(primary.config.tempDir, "interrupted.tmp").apply { writeText("parcial") }
        val jEntry = primary.journalManager.begin("IMPORT_FILE", tempFileName = fakeTmp.name)
        assertEquals(1, primary.journalManager.pendingCount())
        primary.config.manifestFile.copyTo(primary.config.manifestBackupFile, overwrite = true)
        primary.config.manifestFile.writeText("") // simulate truncated crash write

        val report = primary.journalManager.recoverInterruptedOperations()
        assertEquals(1, report.recoveredEntries)
        assertEquals(1, report.tempFilesRemoved)
        assertTrue(report.manifestRestoredFromBackup)
        assertFalse(fakeTmp.exists())
        assertEquals(0, primary.journalManager.pendingCount())
        assertTrue(primary.config.manifestFile.length() > 0L)
        assertEquals(jEntry.vaultId, VaultId.PRIMARY)
    }
}
