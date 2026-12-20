package com.example

import android.content.Context
import android.os.Looper
import androidx.test.core.app.ApplicationProvider
import com.example.vault.VaultManager
import com.example.vault.crypto.DecryptionEngine
import com.example.vault.crypto.KeyDerivationManager
import com.example.vault.model.CryptographicIntegrityException
import com.example.vault.model.VaultId
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertFalse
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
import kotlin.math.log2

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class CryptoProofRobolectricTest {

    private lateinit var context: Context

    @Before
    fun setUp() {
        context = ApplicationProvider.getApplicationContext()
        File(context.filesDir, "vaults").deleteRecursively()
        // Explicitly use PRODUCTION Argon2id parameters (32 MiB, 3 iterations, parallelism 1)
        KeyDerivationManager.defaultMemoryKiB = KeyDerivationManager.DEFAULT_MEMORY_KIB
        KeyDerivationManager.defaultIterations = KeyDerivationManager.DEFAULT_ITERATIONS
        KeyDerivationManager.defaultParallelism = KeyDerivationManager.DEFAULT_PARALLELISM
        KeyDerivationManager.enforceOffMainThread = false
        VaultManager.createForTesting(context)
    }

    @After
    fun tearDown() {
        shadowOf(Looper.getMainLooper()).idle()
    }

    @Test
    fun `production Argon2id and multi-chunk AES-256-GCM genuinely encrypt bytes and reject wrong key`() {
        val manager = VaultManager.getInstance(context)
        val primary = manager.repository(VaultId.PRIMARY)
        val password = "VerificacionReal!2026".toCharArray()

        val setupStart = System.currentTimeMillis()
        primary.setupNewVault(password.copyOf())
        val setupMs = System.currentTimeMillis() - setupStart

        val metrics = KeyDerivationManager.lastMetrics
        println("PROOF_ARGON2: memKiB=${metrics?.memoryKiB}, iter=${metrics?.iterations}, par=${metrics?.parallelism}, elapsedMs=${metrics?.elapsedMs}, totalSetupMs=$setupMs")
        assertTrue("Debe usar al menos 16 MiB en producción", (metrics?.memoryKiB ?: 0) >= KeyDerivationManager.LOW_RAM_MEMORY_KIB)

        // Create highly repetitive 200 KiB plaintext (> 3 AES-256-GCM 64 KiB chunks) -> very low entropy (~2 bits/byte)
        val pattern = "DATOS_ORIGINALES_CONFIDENCIALES_FMG_1992_CONFIRMACION_REAL_".toByteArray(StandardCharsets.UTF_8)
        val plaintext = ByteArray(200 * 1024) { pattern[it % pattern.size] }
        val plainEntropy = shannonEntropy(plaintext)

        // 1. Encrypted import -> real ciphertext with near-maximum entropy (~8 bits/byte)
        val encEntry = primary.importFile(
            input = ByteArrayInputStream(plaintext),
            displayName = "prueba_real.txt",
            mimeType = "text/plain",
            parentFolderId = null,
            encrypt = true
        )
        val encFile = primary.config.blobFile(encEntry.encryptedStorageName)
        val cipherBytes = encFile.readBytes()
        val cipherEntropy = shannonEntropy(cipherBytes)

        println("PROOF_ENCRYPTED: file=${encEntry.encryptedStorageName}, plainSize=${plaintext.size}, cipherSize=${cipherBytes.size}, plainEntropy=${"%.3f".format(plainEntropy)}, cipherEntropy=${"%.3f".format(cipherEntropy)}, chunks=${encEntry.encryptedChunkCount}")

        assertTrue("Debe ser archivo .vlt opaco", encEntry.encryptedStorageName.endsWith(".vlt"))
        assertTrue("Debe contener cabecera BVD2 auténtica", DecryptionEngine.hasEncryptedContainerHeader(encFile))
        assertTrue("Entropía del cifrado debe superar 7.9 bits/byte (actual: $cipherEntropy)", cipherEntropy > 7.9)
        assertFalse(
            "El archivo cifrado no debe contener texto plano reconocible",
            String(cipherBytes, StandardCharsets.ISO_8859_1).contains("DATOS_ORIGINALES_CONFIDENCIALES")
        )

        // 2. Unencrypted import -> explicitly NOT encrypted (entropy matches plaintext, no BVD2 header)
        val plainEntry = primary.importFile(
            input = ByteArrayInputStream(plaintext),
            displayName = "prueba_plana.txt",
            mimeType = "text/plain",
            parentFolderId = null,
            encrypt = false
        )
        val plainFile = primary.config.blobFile(plainEntry.encryptedStorageName)
        val plainDiskBytes = plainFile.readBytes()
        val plainDiskEntropy = shannonEntropy(plainDiskBytes)
        println("PROOF_UNENCRYPTED: file=${plainEntry.encryptedStorageName}, diskSize=${plainDiskBytes.size}, diskEntropy=${"%.3f".format(plainDiskEntropy)}")
        assertFalse(DecryptionEngine.hasEncryptedContainerHeader(plainFile))
        assertArrayEquals(plaintext, plainDiskBytes)

        // 3. Wrong password fails unlock; right password restores 100% identical plaintext
        primary.lock()
        assertFalse("Contraseña incorrecta debe fallar", primary.unlockWithPassword("Incorrecta!9999".toCharArray()))
        assertTrue("Contraseña correcta debe desbloquear", primary.unlockWithPassword(password))

        val exported = ByteArrayOutputStream()
        primary.exportFileDecrypted(encEntry.id, exported)
        assertArrayEquals(plaintext, exported.toByteArray())

        // 4. Direct decryption with wrong 32-byte key must throw CryptographicIntegrityException
        val wrongKey = ByteArray(32) { 0x42 }
        try {
            DecryptionEngine.decryptFileToStream(
                encryptedFile = encFile,
                output = ByteArrayOutputStream(),
                fileKey = wrongKey,
                fileId = encEntry.id
            )
            fail("Clave incorrecta debió ser rechazada por AES-256-GCM")
        } catch (_: CryptographicIntegrityException) {
            println("PROOF_WRONG_KEY: REJECTED as expected (CryptographicIntegrityException)")
        }
    }

    @Test
    fun `disk inspector and raw export distinguish encrypted vlt from unencrypted raw jpeg copy`() {
        val manager = VaultManager.getInstance(context)
        val primary = manager.repository(VaultId.PRIMARY)
        primary.setupNewVault("InspectorReal!2026".toCharArray())

        // Construct a synthetic JPEG-like payload starting with real JPEG SOI/APP0 header
        val jpegData = ByteArray(100 * 1024) { (it % 16).toByte() }
        jpegData[0] = 0xFF.toByte()
        jpegData[1] = 0xD8.toByte()
        jpegData[2] = 0xFF.toByte()
        jpegData[3] = 0xE0.toByte()

        // Import unencrypted copy -> inspector must honestly flag JPEG signature and unencrypted state
        val rawEntry = primary.importFile(
            input = ByteArrayInputStream(jpegData),
            displayName = "foto.jpg",
            mimeType = "image/jpeg",
            parentFolderId = null,
            encrypt = false
        )
        val rawReport = primary.inspectBlobOnDisk(rawEntry.id)
        assertFalse("Copia .raw no debe reportarse como cifrada", rawReport.hasEncryptedHeader)
        assertTrue("Debe detectar firma JPEG real en disco", rawReport.headerLabel.contains("JPEG"))
        assertTrue("Primeros bytes deben mostrar FF D8 FF E0", rawReport.firstBytesHex.startsWith("FF D8 FF E0"))

        // Manually encrypt that existing copy -> inspector must report BVD2 and high entropy
        val encEntry = primary.encryptExistingFile(rawEntry.id)
        val encReport = primary.inspectBlobOnDisk(encEntry.id)
        assertTrue("Copia cifrada .vlt debe reportar cabecera BVD2", encReport.hasEncryptedHeader)
        assertTrue("Cabecera debe mencionar BVD2", encReport.headerLabel.contains("BVD2"))
        assertTrue("Primeros bytes deben ser 42 56 44 32 02 (BVD2)", encReport.firstBytesHex.startsWith("42 56 44 32 02"))
        assertTrue("Entropía debe superar 7.9 bits/byte (actual: ${encReport.shannonEntropyBitsPerByte})", encReport.shannonEntropyBitsPerByte > 7.9)

        // Raw export must stream exact untouched ciphertext bytes
        val rawExportOut = ByteArrayOutputStream()
        primary.exportRawBlob(encEntry.id, rawExportOut)
        val exportedBytes = rawExportOut.toByteArray()
        assertArrayEquals(primary.config.blobFile(encEntry.encryptedStorageName).readBytes(), exportedBytes)
        assertFalse(
            "El .vlt exportado en bruto no debe conservar la firma JPEG FF D8 FF",
            exportedBytes.size >= 3 && exportedBytes[0] == 0xFF.toByte() && exportedBytes[1] == 0xD8.toByte() && exportedBytes[2] == 0xFF.toByte()
        )
    }

    private fun shannonEntropy(bytes: ByteArray): Double {
        if (bytes.isEmpty()) return 0.0
        val counts = IntArray(256)
        bytes.forEach { counts[it.toInt() and 0xFF]++ }
        var entropy = 0.0
        val total = bytes.size.toDouble()
        for (c in counts) {
            if (c > 0) {
                val p = c / total
                entropy -= p * log2(p)
            }
        }
        return entropy
    }
}
