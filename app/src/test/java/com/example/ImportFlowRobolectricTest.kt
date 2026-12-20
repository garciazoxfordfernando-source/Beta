package com.example

import android.app.Application
import android.content.Context
import android.net.Uri
import android.os.Looper
import androidx.activity.result.contract.ActivityResultContracts
import androidx.test.core.app.ApplicationProvider
import com.example.ui.VaultViewModel
import com.example.vault.VaultManager
import com.example.vault.crypto.KeyDerivationManager
import com.example.vault.model.VaultId
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.charset.StandardCharsets

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class ImportFlowRobolectricTest {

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
    fun `MainActivity ActivityResultLauncher accepts request codes above 16 bits without crashing`() {
        val controller = Robolectric.buildActivity(MainActivity::class.java).setup()
        val activity = controller.get()

        var receivedUri: Uri? = Uri.parse("content://sentinel/unset")
        val launcher = activity.activityResultRegistry.register(
            "test_open_doc_high_request_code",
            ActivityResultContracts.OpenDocument()
        ) { uri ->
            receivedUri = uri
        }

        // Launch OpenDocument via ActivityResultRegistry (uses 32-bit random requestCode > 65535)
        launcher.launch(arrayOf("*/*"))

        val startedIntent = shadowOf(activity).nextStartedActivityForResult
        assertNotNull("Debió lanzarse el selector ACTION_OPEN_DOCUMENT", startedIntent)
        assertEquals("android.intent.action.OPEN_DOCUMENT", startedIntent.intent.action)
        assertEquals("*/*", startedIntent.intent.type)

        // Simulate user cancelling the picker -> returns null URI without altering state
        activity.activityResultRegistry.dispatchResult(
            startedIntent.requestCode,
            android.app.Activity.RESULT_CANCELED,
            null
        )
        assertEquals(null, receivedUri)
    }

    @Test
    fun `importing valid file URI encrypts into vault and cancelling or invalid URI stays safe`() {
        val vm = VaultViewModel(app)
        val primary = vm.vaultManager.repository(VaultId.PRIMARY)
        primary.setupNewVault("ImportTest!2026".toCharArray())
        vm.openWorkspace(VaultId.PRIMARY)

        // 1. Valid file imported via file URI
        val sampleFile = File(context.cacheDir, "nota_importada.txt")
        val expectedBytes = "Contenido real importado desde selector SAF".toByteArray(StandardCharsets.UTF_8)
        sampleFile.writeBytes(expectedBytes)

        val validUri = Uri.fromFile(sampleFile)
        vm.importFileFromUri(context, validUri, com.example.vault.model.ImportMode.ENCRYPTED)
        waitUntilIdle(vm)

        val importedFiles = primary.loadIndex().files
        assertEquals(1, importedFiles.size)
        assertTrue(importedFiles.first().isEncrypted)
        val out = ByteArrayOutputStream()
        primary.exportFileDecrypted(importedFiles.first().id, out)
        assertEquals(String(expectedBytes, StandardCharsets.UTF_8), out.toString(StandardCharsets.UTF_8.name()))

        // 2. Invalid/missing URI produces controlled error message and does NOT crash or alter vault
        val invalidUri = Uri.parse("file:///ruta/inexistente/no_existe_12345.bin")
        vm.importFileFromUri(context, invalidUri, com.example.vault.model.ImportMode.ENCRYPTED)
        waitUntilIdle(vm)
        assertEquals(1, primary.loadIndex().files.size)
        assertNotNull(vm.uiState.value.snackbarMessage)

        // 3. Cancellation simulation leaves vault untouched
        sampleFile.delete()
        assertEquals(1, primary.loadIndex().files.size)
    }

    @Test
    fun `mandatory import modality separation matrix PDF image doc large cancelled interrupted and original preservation`() {
        val vm = VaultViewModel(app)
        val primary = vm.vaultManager.repository(VaultId.PRIMARY)
        primary.setupNewVault("MatrixImport!2026".toCharArray())
        vm.openWorkspace(VaultId.PRIMARY)

        // 1. Encrypted PDF import: original SHA-256 before/after intact, .vlt + BVD2 on disk, unreadable externally, exact SHA-256 recovery
        val pdfBytes = "%PDF-1.7\n1 0 obj\n(Contrato Confidencial Boveda)\nendobj\n%%EOF".repeat(8).toByteArray(StandardCharsets.UTF_8)
        val pdfOriginal = File(context.cacheDir, "contrato_original.pdf").apply { writeBytes(pdfBytes) }
        val pdfOrigShaBefore = com.example.vault.crypto.CryptoConstants.sha256Hex(pdfOriginal.readBytes())

        vm.importFileFromUri(context, Uri.fromFile(pdfOriginal), com.example.vault.model.ImportMode.ENCRYPTED)
        waitUntilIdle(vm)
        val pdfOrigShaAfter = com.example.vault.crypto.CryptoConstants.sha256Hex(pdfOriginal.readBytes())
        assertEquals("El PDF original no debe modificarse ni eliminarse", pdfOrigShaBefore, pdfOrigShaAfter)

        val pdfEntry = primary.loadIndex().files.first { it.displayName == "contrato_original.pdf" }
        assertTrue(pdfEntry.isEncrypted)
        assertTrue(pdfEntry.encryptedStorageName.endsWith(".vlt"))
        val pdfBlob = primary.config.blobFile(pdfEntry.encryptedStorageName)
        assertTrue(com.example.vault.crypto.DecryptionEngine.hasEncryptedContainerHeader(pdfBlob))
        assertFalse(String(pdfBlob.readBytes(), StandardCharsets.ISO_8859_1).contains("%PDF-1.7"))

        // Rename raw copy to .pdf -> still BVD2 ciphertext, no PDF magic
        val spoofedPdf = File(context.cacheDir, "reconstruido.pdf")
        pdfBlob.copyTo(spoofedPdf, overwrite = true)
        assertFalse(String(spoofedPdf.readBytes(), StandardCharsets.ISO_8859_1).contains("%PDF-1.7"))
        assertTrue(com.example.vault.crypto.DecryptionEngine.hasEncryptedContainerHeader(spoofedPdf))
        spoofedPdf.delete()

        val pdfRecovered = ByteArrayOutputStream()
        primary.exportFileDecrypted(pdfEntry.id, pdfRecovered)
        assertEquals(pdfOrigShaBefore, com.example.vault.crypto.CryptoConstants.sha256Hex(pdfRecovered.toByteArray()))
        pdfOriginal.delete()

        // 2. Encrypted image import -> BVD2 ciphertext, no JPEG header, exact recovery
        val imgBytes = byteArrayOf(0xFF.toByte(), 0xD8.toByte(), 0xFF.toByte(), 0xE0.toByte()) +
            "IMG_SECRETA_REAL".repeat(32).toByteArray(StandardCharsets.UTF_8)
        val imgOriginal = File(context.cacheDir, "foto_real.jpg").apply { writeBytes(imgBytes) }
        val imgOrigSha = com.example.vault.crypto.CryptoConstants.sha256Hex(imgOriginal.readBytes())

        vm.importFileFromUri(context, Uri.fromFile(imgOriginal), com.example.vault.model.ImportMode.ENCRYPTED)
        waitUntilIdle(vm)
        assertEquals(imgOrigSha, com.example.vault.crypto.CryptoConstants.sha256Hex(imgOriginal.readBytes()))

        val imgEntry = primary.loadIndex().files.first { it.displayName == "foto_real.jpg" }
        assertTrue(imgEntry.isEncrypted)
        val imgBlob = primary.config.blobFile(imgEntry.encryptedStorageName)
        assertTrue(com.example.vault.crypto.DecryptionEngine.hasEncryptedContainerHeader(imgBlob))
        assertFalse(imgBlob.readBytes().copyOf(3).contentEquals(byteArrayOf(0xFF.toByte(), 0xD8.toByte(), 0xFF.toByte())))

        val imgRecovered = ByteArrayOutputStream()
        primary.exportFileDecrypted(imgEntry.id, imgRecovered)
        assertEquals(imgOrigSha, com.example.vault.crypto.CryptoConstants.sha256Hex(imgRecovered.toByteArray()))
        imgOriginal.delete()

        // 3. Unencrypted document import -> preserves content, marked explicitly unencrypted, never runs encryption
        val docText = "Documento de consulta abierta sin cifrar."
        val docOriginal = File(context.cacheDir, "abierto.txt").apply { writeText(docText) }
        vm.importFileFromUri(context, Uri.fromFile(docOriginal), com.example.vault.model.ImportMode.UNENCRYPTED)
        waitUntilIdle(vm)

        val docEntry = primary.loadIndex().files.first { it.displayName == "abierto.txt" }
        assertFalse("Modalidad sin cifrar debe marcarse isEncrypted=false", docEntry.isEncrypted)
        assertEquals("text/plain", docEntry.originalMimeType)
        val docBlob = primary.config.blobFile(docEntry.encryptedStorageName)
        assertFalse("No debe ejecutarse cifrado BVD2 al elegir sin cifrar", com.example.vault.crypto.DecryptionEngine.hasEncryptedContainerHeader(docBlob))
        assertEquals(docText, docBlob.readText())
        docOriginal.delete()

        // 4. Large file encrypted (> 5 chunks of 64 KiB)
        val largeBytes = ByteArray(400 * 1024) { ((it * 31) and 0xFF).toByte() }
        val largeSha = com.example.vault.crypto.CryptoConstants.sha256Hex(largeBytes)
        val largeFile = File(context.cacheDir, "grande.bin").apply { writeBytes(largeBytes) }
        vm.importFileFromUri(context, Uri.fromFile(largeFile), com.example.vault.model.ImportMode.ENCRYPTED)
        waitUntilIdle(vm)

        val largeEntry = primary.loadIndex().files.first { it.displayName == "grande.bin" }
        assertTrue(largeEntry.isEncrypted)
        assertTrue(largeEntry.encryptedChunkCount >= 7)
        val largeRecovered = ByteArrayOutputStream()
        primary.exportFileDecrypted(largeEntry.id, largeRecovered)
        assertEquals(largeSha, com.example.vault.crypto.CryptoConstants.sha256Hex(largeRecovered.toByteArray()))
        largeFile.delete()

        // 5. Cancelled import via ImportChoice dismiss leaves file count unchanged
        val cancelSrc = File(context.cacheDir, "cancelado.txt").apply { writeText("no importar") }
        vm.requestImportChoice(context, Uri.fromFile(cancelSrc))
        assertTrue(vm.uiState.value.activeDialog is com.example.ui.ActiveDialog.ImportChoice)
        vm.dismissDialog()
        assertEquals(4, primary.loadIndex().files.size)
        cancelSrc.delete()

        // 6. Interrupted encrypted stream leaves zero index entry, zero orphan blob, zero temp files, original intact
        val filesBeforeInterrupt = primary.loadIndex().files.size
        val blobsBeforeInterrupt = primary.config.blobsDir.listFiles()?.size ?: 0
        val failingStream = object : java.io.InputStream() {
            var count = 0
            override fun read(): Int {
                if (count++ >= 70_000) throw java.io.IOException("Corte simulado a mitad de lectura")
                return 0x41
            }
        }
        try {
            primary.importFileWithMode(
                input = failingStream,
                displayName = "interrumpido.bin",
                mimeType = "application/octet-stream",
                parentFolderId = null,
                mode = com.example.vault.model.ImportMode.ENCRYPTED
            )
            org.junit.Assert.fail("Debió fallar ante corte de flujo")
        } catch (_: java.io.IOException) {
            // Expected
        }
        assertEquals(filesBeforeInterrupt, primary.loadIndex().files.size)
        assertEquals("No debe quedar blob huérfano tras fallo", blobsBeforeInterrupt, primary.config.blobsDir.listFiles()?.size ?: 0)
        assertEquals("No deben quedar temporales tras fallo", 0, primary.config.countTempFiles())
        assertEquals(0, primary.journalManager.pendingCount())
    }

    @Test
    fun `spoofed vlt file without valid BVD2 header is rejected and never trusted by extension`() {
        val primary = VaultManager.getInstance(context).repository(VaultId.PRIMARY)
        primary.setupNewVault("SpoofVlt!2026".toCharArray())

        // Write a plaintext file with .vlt extension and inspect/verify
        val fakeVlt = File(context.cacheDir, "falso.vlt").apply { writeText("TEXTO PLANO DISFRAZADO") }
        assertNull(com.example.vault.crypto.DecryptionEngine.detectContainerFormatVersion(fakeVlt))
        val insp = com.example.vault.security.BlobCryptoInspector.inspect(fakeVlt)
        assertFalse("Un .vlt sin cabecera BVD2 nunca debe marcarse cifrado", insp.hasEncryptedHeader)
        fakeVlt.delete()
    }

    @Test
    fun `isSafPickerActive preserves vault only during system picker and resumes LOCK_ON_EXIT afterward`() {
        val controller = Robolectric.buildActivity(MainActivity::class.java).setup()
        val activity = controller.get()
        val manager = VaultManager.getInstance(context)
        val primary = manager.repository(VaultId.PRIMARY)
        primary.setupNewVault("PickerLock!2026".toCharArray())

        // Verify manifest defaults to LOCK_ON_EXIT
        org.junit.Assert.assertEquals(
            com.example.vault.model.LockMode.LOCK_ON_EXIT,
            primary.loadManifest()?.lockMode
        )

        // 1. Simulate launching internal SAF picker -> onStop must NOT lock vault yet
        activity.isSafPickerActive = true
        controller.pause().stop()
        shadowOf(Looper.getMainLooper()).idle()
        assertTrue("Mientras el selector SAF está abierto no debe bloquearse la bóveda", primary.isUnlocked())

        // 2. Picker closed -> leaving the app without an active SAF picker MUST lock the vault
        val controller2 = Robolectric.buildActivity(MainActivity::class.java).setup()
        controller2.get().isSafPickerActive = false
        controller2.pause().stop()
        shadowOf(Looper.getMainLooper()).idle()
        assertFalse(
            "Al salir de la app sin selector SAF activo debe bloquearse (unlocked=${primary.isUnlocked()}, lockMode=${primary.loadManifest()?.lockMode})",
            primary.isUnlocked()
        )
    }

    private fun waitUntilIdle(vm: VaultViewModel, timeoutMs: Long = 5000L) {
        val start = System.currentTimeMillis()
        do {
            shadowOf(Looper.getMainLooper()).idle()
            Thread.sleep(25)
            shadowOf(Looper.getMainLooper()).idle()
        } while (vm.uiState.value.isBusy && System.currentTimeMillis() - start < timeoutMs)
        shadowOf(Looper.getMainLooper()).idle()
    }
}
