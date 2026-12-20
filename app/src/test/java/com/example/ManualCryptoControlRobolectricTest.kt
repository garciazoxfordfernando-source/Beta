package com.example

import android.app.Application
import android.content.Context
import android.net.Uri
import android.os.Looper
import androidx.test.core.app.ApplicationProvider
import com.example.ui.ActiveDialog
import com.example.ui.VaultViewModel
import com.example.vault.VaultManager
import com.example.vault.crypto.DecryptionEngine
import com.example.vault.crypto.KeyDerivationManager
import com.example.vault.model.CryptographicIntegrityException
import com.example.vault.model.FileEncryptionState
import com.example.vault.model.VaultAccessDeniedException
import com.example.vault.model.VaultId
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.charset.StandardCharsets

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class ManualCryptoControlRobolectricTest {

    private lateinit var app: Application
    private lateinit var context: Context

    @Before
    fun setUp() {
        app = ApplicationProvider.getApplicationContext()
        context = app
        File(context.filesDir, "vaults").deleteRecursively()
        KeyDerivationManager.defaultMemoryKiB = KeyDerivationManager.TEST_MEMORY_KIB
        KeyDerivationManager.defaultIterations = KeyDerivationManager.TEST_ITERATIONS
        KeyDerivationManager.defaultParallelism = KeyDerivationManager.TEST_PARALLELISM
        KeyDerivationManager.enforceOffMainThread = false
        VaultManager.createForTesting(context)
    }

    @After
    fun tearDown() {
        shadowOf(Looper.getMainLooper()).idle()
    }

    @Test
    fun `unencrypted import stores plain file without container header and passes integrity check`() {
        val primary = VaultManager.getInstance(context).repository(VaultId.PRIMARY)
        primary.setupNewVault("ManualCtrl!2026".toCharArray())

        val rawBytes = "Documento importado sin cifrar por decisión del usuario.".toByteArray(StandardCharsets.UTF_8)
        val entry = primary.importFile(
            input = ByteArrayInputStream(rawBytes),
            displayName = "nota_plana.txt",
            mimeType = "text/plain",
            parentFolderId = null,
            encrypt = false
        )

        assertFalse("Debe registrarse como sin cifrar", entry.isEncrypted)
        val storedFile = primary.config.blobFile(entry.encryptedStorageName)
        assertTrue(storedFile.exists())
        assertFalse(
            "No debe contener cabecera BVD2/BVD1",
            DecryptionEngine.hasEncryptedContainerHeader(storedFile)
        )
        assertArrayEquals(rawBytes, storedFile.readBytes())

        val status = primary.verifySingleFile(entry.id)
        assertTrue("Integridad SHA-256 debe ser válida: ${status.message}", status.isHealthy)

        val out = ByteArrayOutputStream()
        primary.exportFileDecrypted(entry.id, out)
        assertArrayEquals(rawBytes, out.toByteArray())
    }

    @Test
    fun `unlocking vault keeps already encrypted files encrypted on disk without background decryption`() {
        val manager = VaultManager.getInstance(context)
        val primary = manager.repository(VaultId.PRIMARY)
        val password = "KeepEncrypted!2026".toCharArray()
        primary.setupNewVault(password.copyOf())

        val secret = "Información confidencial que jamás debe descifrarse sola.".toByteArray(StandardCharsets.UTF_8)
        val entry = primary.importFile(
            input = ByteArrayInputStream(secret),
            displayName = "secreto.txt",
            mimeType = "text/plain",
            parentFolderId = null,
            encrypt = true
        )
        val blobBeforeLock = primary.config.blobFile(entry.encryptedStorageName)
        val bytesBeforeLock = blobBeforeLock.readBytes()
        assertTrue(DecryptionEngine.hasEncryptedContainerHeader(blobBeforeLock))

        primary.lock()
        assertFalse(primary.isUnlocked())

        // Re-unlock vault -> file MUST remain encrypted on disk with zero temp decrypted copies
        assertTrue(primary.unlockWithPassword(password))
        val reloaded = primary.loadIndex().files.first { it.id == entry.id }
        assertTrue(reloaded.isEncrypted)
        assertEquals(entry.encryptedStorageName, reloaded.encryptedStorageName)
        val blobAfterUnlock = primary.config.blobFile(reloaded.encryptedStorageName)
        assertTrue(DecryptionEngine.hasEncryptedContainerHeader(blobAfterUnlock))
        assertArrayEquals(bytesBeforeLock, blobAfterUnlock.readBytes())
        assertEquals(0, primary.config.countTempFiles())
    }

    @Test
    fun `manual encrypt converts atomically and manual decrypt creates normal copy keeping original encrypted`() {
        val primary = VaultManager.getInstance(context).repository(VaultId.PRIMARY)
        primary.setupNewVault("RoundTrip!2026".toCharArray())

        val payload = "Contenido de prueba para cifrar y descifrar manualmente.".repeat(8).toByteArray(StandardCharsets.UTF_8)
        val plainEntry = primary.importFile(
            input = ByteArrayInputStream(payload),
            displayName = "contrato.txt",
            mimeType = "text/plain",
            parentFolderId = null,
            encrypt = false
        )
        val oldPlainBlob = primary.config.blobFile(plainEntry.encryptedStorageName)
        assertTrue(oldPlainBlob.exists())
        assertFalse(DecryptionEngine.hasEncryptedContainerHeader(oldPlainBlob))

        // Manual encrypt -> creates verified BVD2 container, deletes old .raw only after commit
        val encryptedEntry = primary.encryptExistingFile(plainEntry.id)
        assertTrue(encryptedEntry.isEncrypted)
        val newEncryptedBlob = primary.config.blobFile(encryptedEntry.encryptedStorageName)
        assertTrue(newEncryptedBlob.exists())
        assertTrue(DecryptionEngine.hasEncryptedContainerHeader(newEncryptedBlob))
        assertFalse("El archivo .raw anterior debió eliminarse tras confirmar", oldPlainBlob.exists())
        assertEquals(0, primary.journalManager.pendingCount())
        assertTrue(primary.verifySingleFile(encryptedEntry.id).isHealthy)

        // Manual decrypt -> creates NEW verified plain copy and CONSERVES original encrypted entry & .bvd blob
        val copy1 = primary.decryptExistingFile(encryptedEntry.id)
        assertFalse(copy1.isEncrypted)
        assertEquals("contrato_descifrado.txt", copy1.displayName)
        val plainCopyBlob = primary.config.blobFile(copy1.encryptedStorageName)
        assertTrue(plainCopyBlob.exists())
        assertFalse(DecryptionEngine.hasEncryptedContainerHeader(plainCopyBlob))
        assertArrayEquals(payload, plainCopyBlob.readBytes())

        // Original encrypted entry and blob MUST remain untouched!
        assertTrue("El archivo .bvd original debe conservarse intacto", newEncryptedBlob.exists())
        assertTrue(DecryptionEngine.hasEncryptedContainerHeader(newEncryptedBlob))
        val stillEncrypted = primary.loadIndex().files.first { it.id == encryptedEntry.id }
        assertTrue(stillEncrypted.isEncrypted)
        assertEquals(encryptedEntry.encryptedStorageName, stillEncrypted.encryptedStorageName)
        assertEquals(0, primary.journalManager.pendingCount())
        assertTrue(primary.verifySingleFile(copy1.id).isHealthy)
        assertTrue(primary.verifySingleFile(encryptedEntry.id).isHealthy)

        // Second decrypt creates deduplicated copy without overwriting first copy or original
        val copy2 = primary.decryptExistingFile(encryptedEntry.id)
        assertEquals("contrato_descifrado_2.txt", copy2.displayName)
        assertEquals(3, primary.loadIndex().files.size)
        assertTrue(newEncryptedBlob.exists())
    }

    @Test
    fun `locking vault never encrypts plain files and blocks access to encrypted keys`() {
        val primary = VaultManager.getInstance(context).repository(VaultId.PRIMARY)
        val password = "LockIndep!2026".toCharArray()
        primary.setupNewVault(password.copyOf())

        val plainBytes = "Debe seguir sin cifrar aunque la bóveda se bloquee.".toByteArray(StandardCharsets.UTF_8)
        val plainEntry = primary.importFile(
            input = ByteArrayInputStream(plainBytes),
            displayName = "libre.txt",
            mimeType = "text/plain",
            parentFolderId = null,
            encrypt = false
        )
        val encEntry = primary.importFile(
            input = ByteArrayInputStream("Secreto cifrado".toByteArray(StandardCharsets.UTF_8)),
            displayName = "sellado.txt",
            mimeType = "text/plain",
            parentFolderId = null,
            encrypt = true
        )
        val plainBlob = primary.config.blobFile(plainEntry.encryptedStorageName)
        val encBlob = primary.config.blobFile(encEntry.encryptedStorageName)

        // Lock vault -> plain file stays unencrypted, encrypted keys become inaccessible
        primary.lock()
        assertFalse(primary.isUnlocked())
        assertFalse("Bloquear NO debe cifrar archivos sin cifrar", DecryptionEngine.hasEncryptedContainerHeader(plainBlob))
        assertArrayEquals(plainBytes, plainBlob.readBytes())
        assertTrue("El archivo cifrado debe seguir cifrado", DecryptionEngine.hasEncryptedContainerHeader(encBlob))
        try {
            primary.openFileOnDemand(encEntry.id)
            fail("Bloquear debe impedir descifrar o acceder a claves")
        } catch (_: com.example.vault.model.VaultLockedException) {
            // Expected
        }

        // Unlock vault -> both files retain their exact cryptographic states
        assertTrue(primary.unlockWithPassword(password))
        assertFalse(primary.loadIndex().files.first { it.id == plainEntry.id }.isEncrypted)
        assertTrue(primary.loadIndex().files.first { it.id == encEntry.id }.isEncrypted)
        assertEquals("Sin cifrar", FileEncryptionState.UNENCRYPTED.label)
        assertEquals("Cifrado", FileEncryptionState.ENCRYPTED.label)
        assertEquals("Cifrando", FileEncryptionState.ENCRYPTING.label)
        assertEquals("Descifrando", FileEncryptionState.DECRYPTING.label)
        assertEquals("Error de operación", FileEncryptionState.ERROR.label)
    }

    @Test
    fun `tampered encrypted file fails decryption leaves original intact and rolls back journal`() {
        val primary = VaultManager.getInstance(context).repository(VaultId.PRIMARY)
        primary.setupNewVault("TamperGuard!2026".toCharArray())

        val entry = primary.importFile(
            input = ByteArrayInputStream("Datos protegidos contra manipulación.".toByteArray(StandardCharsets.UTF_8)),
            displayName = "protegido.bin",
            mimeType = "application/octet-stream",
            parentFolderId = null,
            encrypt = true
        )
        val blob = primary.config.blobFile(entry.encryptedStorageName)
        val bytes = blob.readBytes()
        // Flip a byte near the end inside encrypted chunk/tag payload
        bytes[bytes.lastIndex - 2] = (bytes[bytes.lastIndex - 2].toInt() xor 0xFF).toByte()
        blob.writeBytes(bytes)

        try {
            primary.decryptExistingFile(entry.id)
            fail("Debió rechazar un archivo cifrado manipulado")
        } catch (_: CryptographicIntegrityException) {
            // Expected
        }

        val stillEntry = primary.loadIndex().files.first { it.id == entry.id }
        assertTrue("El archivo original debe seguir marcado como cifrado", stillEntry.isEncrypted)
        assertEquals(entry.encryptedStorageName, stillEntry.encryptedStorageName)
        assertTrue("El archivo cifrado original no debe borrarse ante un fallo", blob.exists())
        assertEquals(0, primary.journalManager.pendingCount())
        assertEquals(0, primary.config.countTempFiles())
    }

    @Test
    fun `verification and crypto never trust filename or extension over real container header`() {
        val primary = VaultManager.getInstance(context).repository(VaultId.PRIMARY)
        primary.setupNewVault("HeaderCheck!2026".toCharArray())

        // Case 1: Entry claims encrypted (and even has .bvd name), but disk bytes are plaintext
        val encEntry = primary.importFile(
            input = ByteArrayInputStream("Archivo original cifrado".toByteArray(StandardCharsets.UTF_8)),
            displayName = "falso_cifrado.bvd",
            mimeType = "application/octet-stream",
            parentFolderId = null,
            encrypt = true
        )
        val encBlob = primary.config.blobFile(encEntry.encryptedStorageName)
        encBlob.writeBytes("ESTO NO ES UN CONTENEDOR BVD2".toByteArray(StandardCharsets.UTF_8))

        val spoofStatus1 = primary.verifySingleFile(encEntry.id)
        assertFalse("Debe detectar cabecera faltante pese a la extensión .bvd", spoofStatus1.isHealthy)
        try {
            primary.decryptExistingFile(encEntry.id)
            fail("No debe descifrar si la cabecera real no es BVD1/BVD2")
        } catch (_: CryptographicIntegrityException) {
            // Expected
        }

        // Case 2: Entry claims unencrypted, but disk bytes actually start with a BVD2 header
        val plainEntry = primary.importFile(
            input = ByteArrayInputStream("Texto plano legítimo".toByteArray(StandardCharsets.UTF_8)),
            displayName = "disfrazado.txt",
            mimeType = "text/plain",
            parentFolderId = null,
            encrypt = false
        )
        val realBvdBytes = primary.importFile(
            input = ByteArrayInputStream("Carga real cifrada".toByteArray(StandardCharsets.UTF_8)),
            displayName = "fuente.bin",
            mimeType = "application/octet-stream",
            parentFolderId = null,
            encrypt = true
        ).let { primary.config.blobFile(it.encryptedStorageName).readBytes() }

        primary.config.blobFile(plainEntry.encryptedStorageName).writeBytes(realBvdBytes)

        val spoofStatus2 = primary.verifySingleFile(plainEntry.id)
        assertFalse("Debe detectar cabecera BVD2 aunque figure sin cifrar", spoofStatus2.isHealthy)
        try {
            primary.exportFileDecrypted(plainEntry.id, ByteArrayOutputStream())
            fail("No debe entregar bytes cifrados como texto plano")
        } catch (_: CryptographicIntegrityException) {
            // Expected
        }
    }

    @Test
    fun `batch encrypt and batch decrypt handle multiple files and isolate individual failures`() {
        val primary = VaultManager.getInstance(context).repository(VaultId.PRIMARY)
        primary.setupNewVault("BatchOps!2026".toCharArray())

        val a = primary.importFile(ByteArrayInputStream("A".toByteArray()), "a.txt", "text/plain", null, encrypt = false)
        val b = primary.importFile(ByteArrayInputStream("B".toByteArray()), "b.txt", "text/plain", null, encrypt = false)
        val alreadyEnc = primary.importFile(ByteArrayInputStream("C".toByteArray()), "c.txt", "text/plain", null, encrypt = true)

        val encEvents = mutableListOf<Pair<String, FileEncryptionState>>()
        val encResult = primary.batchEncryptFiles(setOf(a.id, b.id, alreadyEnc.id)) { id, state, _ ->
            encEvents.add(id to state)
        }
        assertEquals(setOf(a.id, b.id), encResult.succeeded.toSet())
        assertEquals(setOf(alreadyEnc.id), encResult.skipped.toSet())
        assertTrue(encResult.failed.isEmpty())
        assertTrue(encEvents.any { it.first == a.id && it.second == FileEncryptionState.ENCRYPTING })
        assertTrue(encEvents.any { it.first == a.id && it.second == FileEncryptionState.ENCRYPTED })

        // Corrupt 'b' before batch decrypt -> 'a' and 'alreadyEnc' must succeed, 'b' must fail cleanly
        val updatedB = primary.loadIndex().files.first { it.id == b.id }
        val bBlob = primary.config.blobFile(updatedB.encryptedStorageName)
        val bBytes = bBlob.readBytes()
        bBytes[bBytes.lastIndex] = (bBytes[bBytes.lastIndex].toInt() xor 0xAA).toByte()
        bBlob.writeBytes(bBytes)

        val decEvents = mutableListOf<Pair<String, FileEncryptionState>>()
        val decResult = primary.batchDecryptFiles(setOf(a.id, b.id, alreadyEnc.id)) { id, state, _ ->
            decEvents.add(id to state)
        }
        assertEquals(2, decResult.succeeded.size)
        assertTrue(decResult.failed.containsKey(b.id))
        assertTrue(decEvents.any { it.first == b.id && it.second == FileEncryptionState.ERROR })
        // Originals 'a', 'b', and 'alreadyEnc' ALL remain encrypted and intact; 2 new plain copies were added
        assertTrue(primary.loadIndex().files.first { it.id == a.id }.isEncrypted)
        assertTrue(primary.loadIndex().files.first { it.id == b.id }.isEncrypted)
        assertTrue(primary.loadIndex().files.first { it.id == alreadyEnc.id }.isEncrypted)
        assertEquals(2, primary.loadIndex().files.count { !it.isEncrypted })
        assertTrue(decResult.succeeded.all { copyId ->
            !primary.loadIndex().files.first { it.id == copyId }.isEncrypted
        })
    }

    @Test
    fun `on demand decryption cleans temp file on close and immediately on vault lock`() {
        val primary = VaultManager.getInstance(context).repository(VaultId.PRIMARY)
        primary.setupNewVault("TempClean!2026".toCharArray())

        val text = "Vista previa efímera segura"
        val entry = primary.importFile(
            input = ByteArrayInputStream(text.toByteArray(StandardCharsets.UTF_8)),
            displayName = "efimero.txt",
            mimeType = "text/plain",
            parentFolderId = null,
            encrypt = true
        )

        // 1. Closing session wipes and deletes temporary decrypted file
        val session1 = primary.openFileOnDemand(entry.id)
        val temp1 = session1.tempFile
        assertTrue(temp1.exists())
        assertTrue(session1.isTemporaryDecryptedCopy)
        assertEquals(text, session1.textPreview)
        // Stored vault file remains encrypted
        assertTrue(DecryptionEngine.hasEncryptedContainerHeader(primary.config.blobFile(entry.encryptedStorageName)))
        session1.close()
        assertFalse("El archivo temporal debe eliminarse al cerrar", temp1.exists())

        // 2. Locking vault wipes and deletes any open temporary session automatically
        val session2 = primary.openFileOnDemand(entry.id)
        val temp2 = session2.tempFile
        assertTrue(temp2.exists())
        primary.lock()
        assertFalse("El archivo temporal debe eliminarse al bloquear la bóveda", temp2.exists())
        assertEquals(0, primary.config.countTempFiles())
    }

    @Test
    fun `secondary vault allows choosing encryption on import and on-demand view but blocks modifying existing files`() {
        val secondary = VaultManager.getInstance(context).repository(VaultId.SECONDARY)
        secondary.setupNewVault("SecondaryImm!2026".toCharArray())

        val plainEntry = secondary.importFile(
            input = ByteArrayInputStream("Registro sin cifrar".toByteArray(StandardCharsets.UTF_8)),
            displayName = "reg_plain.txt",
            mimeType = "text/plain",
            parentFolderId = null,
            encrypt = false
        )
        val encEntry = secondary.importFile(
            input = ByteArrayInputStream("Registro cifrado".toByteArray(StandardCharsets.UTF_8)),
            displayName = "reg_enc.txt",
            mimeType = "text/plain",
            parentFolderId = null,
            encrypt = true
        )

        // On-demand viewing and exporting are allowed
        secondary.openFileOnDemand(encEntry.id).use { session ->
            assertEquals("Registro cifrado", session.textPreview)
        }

        // In-place encrypt/decrypt of existing entries is strictly blocked by immutability
        try {
            secondary.encryptExistingFile(plainEntry.id)
            fail("La Segunda bóveda no debe permitir modificar archivos existentes")
        } catch (_: VaultAccessDeniedException) {
            // Expected
        }
        try {
            secondary.decryptExistingFile(encEntry.id)
            fail("La Segunda bóveda no debe permitir descifrar/sobrescribir archivos existentes")
        } catch (_: VaultAccessDeniedException) {
            // Expected
        }

        // Original states remain completely unchanged
        assertFalse(secondary.loadIndex().files.first { it.id == plainEntry.id }.isEncrypted)
        assertTrue(secondary.loadIndex().files.first { it.id == encEntry.id }.isEncrypted)
    }

    @Test
    fun `requestImportChoice asks user before importing and cancelling leaves vault empty`() {
        val vm = VaultViewModel(app)
        val primary = vm.vaultManager.repository(VaultId.PRIMARY)
        primary.setupNewVault("ChoiceDialog!2026".toCharArray())
        vm.openWorkspace(VaultId.PRIMARY)

        val tempSrc = File(context.cacheDir, "elegir.txt")
        tempSrc.writeText("Contenido pendiente de decisión del usuario")
        val uri = Uri.fromFile(tempSrc)

        vm.requestImportChoice(context, uri)
        val dialog = vm.uiState.value.activeDialog
        assertTrue("Debe abrir ImportChoice en vez de cifrar automáticamente", dialog is ActiveDialog.ImportChoice)
        val choice = dialog as ActiveDialog.ImportChoice
        assertEquals("elegir.txt", choice.displayName)
        assertEquals(0, primary.loadIndex().files.size)

        // Cancelling leaves vault completely empty
        vm.dismissDialog()
        assertNull(vm.uiState.value.activeDialog)
        assertEquals(0, primary.loadIndex().files.size)
        tempSrc.delete()
    }

    @Test
    fun `encrypting hides original name extension mime and metadata in opaque vlt container and restores exactly`() {
        val primary = VaultManager.getInstance(context).repository(VaultId.PRIMARY)
        primary.setupNewVault("PrivacyVlt!2026".toCharArray())

        // Simulated JPEG header + identifiable secret marker bytes
        val originalName = "FMG 1992.jpg"
        val originalMime = "image/jpeg"
        val marker = "SECRET_MARKER_FMG_1992_PHOTO_DATA".toByteArray(StandardCharsets.UTF_8)
        val originalBytes = byteArrayOf(0xFF.toByte(), 0xD8.toByte(), 0xFF.toByte(), 0xE0.toByte()) + marker + ByteArray(256) { (it * 7).toByte() }

        val entry = primary.importFile(
            input = ByteArrayInputStream(originalBytes),
            displayName = originalName,
            mimeType = originalMime,
            parentFolderId = null,
            encrypt = true
        )

        // 1. Opaque SecureRandom .vlt storage filename with zero name/extension leakage
        val storageName = entry.encryptedStorageName
        assertTrue(
            "El archivo cifrado debe usar nombre hexadecimal opaco con extensión .vlt (actual: $storageName)",
            Regex("^[0-9a-f]{32}\\.vlt$").matches(storageName)
        )
        assertFalse(storageName.contains("FMG", ignoreCase = true))
        assertFalse(storageName.contains("1992"))
        assertFalse(storageName.contains("jpg", ignoreCase = true))

        // 2. Encrypted blob content is authentic BVD2 ciphertext — not JPEG bytes and no plaintext marker
        val blobFile = primary.config.blobFile(storageName)
        assertTrue(blobFile.exists())
        assertTrue(DecryptionEngine.hasEncryptedContainerHeader(blobFile))
        val blobBytes = blobFile.readBytes()
        val blobAscii = String(blobBytes, StandardCharsets.ISO_8859_1)
        assertFalse("El contenido cifrado no debe exponer datos originales", blobAscii.contains("SECRET_MARKER_FMG_1992"))
        assertFalse("La cabecera no debe ser JPEG FF D8 FF", blobBytes[0] == 0xFF.toByte() && blobBytes[1] == 0xD8.toByte())

        // 3. Even renaming a copy to .jpg leaves it unrecognizable ciphertext (still BVD2 header, no JPEG magic)
        val renamedCopy = File(context.cacheDir, "fake_recovered.jpg")
        blobFile.copyTo(renamedCopy, overwrite = true)
        assertTrue(DecryptionEngine.hasEncryptedContainerHeader(renamedCopy))
        val renamedBytes = renamedCopy.readBytes()
        assertFalse(
            "Cambiar la extensión a .jpg no debe restaurar cabecera JPEG",
            renamedBytes[0] == 0xFF.toByte() && renamedBytes[1] == 0xD8.toByte()
        )
        assertFalse(
            "Cambiar la extensión a .jpg no debe exponer bytes originales",
            String(renamedBytes, StandardCharsets.ISO_8859_1).contains("SECRET_MARKER_FMG_1992")
        )
        renamedCopy.delete()

        // 4. Zero metadata leakage anywhere on disk outside encrypted index.bvx
        primary.config.rootDir.walkTopDown().filter { it.isFile }.forEach { f ->
            val raw = String(f.readBytes(), StandardCharsets.ISO_8859_1)
            assertFalse("Filtración de nombre en ${f.name}", raw.contains("FMG 1992"))
            assertFalse("Filtración de MIME en ${f.name}", raw.contains("image/jpeg"))
            assertFalse("Filtración de contenido en ${f.name}", raw.contains("SECRET_MARKER_FMG_1992"))
        }

        // 5. On-demand temp file uses opaque random name (no original name/extension) and deletes on close
        val session = primary.openFileOnDemand(entry.id)
        val tempName = session.tempFile.name
        assertTrue("El temporal debe tener nombre opaco (actual: $tempName)", Regex("^t_[0-9a-f]{24}\\.tmp$").matches(tempName))
        assertFalse(tempName.contains("FMG", ignoreCase = true))
        assertFalse(tempName.contains("jpg", ignoreCase = true))
        val tempFile = session.tempFile
        session.close()
        assertFalse(tempFile.exists())

        // 6. Export restores exact original bytes and metadata intact
        val exported = ByteArrayOutputStream()
        primary.exportFileDecrypted(entry.id, exported)
        assertArrayEquals(originalBytes, exported.toByteArray())
        val reloaded = primary.loadIndex().files.first { it.id == entry.id }
        assertEquals(originalName, reloaded.displayName)
        assertEquals(originalMime, reloaded.originalMimeType)
        assertEquals(originalBytes.size.toLong(), reloaded.sizeBytes)

        // 7. Integrity checker detects orphan .vlt files cleanly
        val orphanVlt = File(primary.config.blobsDir, "${com.example.vault.crypto.CryptoConstants.generateOpaqueFileId(16)}.vlt")
        orphanVlt.writeBytes(byteArrayOf(1, 2, 3, 4))
        val integrity = primary.runIntegrityCheck()
        assertTrue("Debe detectar huérfanos .vlt", orphanVlt.name in integrity.orphanBlobNames)
        orphanVlt.delete()
    }
}
