package com.example

import android.app.Application
import android.content.Context
import android.net.Uri
import android.os.Looper
import android.view.WindowManager
import androidx.lifecycle.ViewModelProvider
import androidx.test.core.app.ApplicationProvider
import com.example.ui.VaultViewModel
import com.example.ui.WorkspaceTab
import com.example.vault.VaultManager
import com.example.vault.crypto.KeyDerivationManager
import com.example.vault.model.AuditSeverity
import com.example.vault.model.VaultId
import com.example.vault.security.SecureWindowManager
import com.example.vault.security.SecurityPreferencesManager
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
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
class ScreenCaptureProtectionRobolectricTest {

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
        val mgr = VaultManager.createForTesting(context)
        runBlocking {
            mgr.securityPreferences.setBlockScreenshotsEnabled(false)
        }
    }

    @After
    fun tearDown() {
        shadowOf(Looper.getMainLooper()).idle()
    }

    @Test
    fun `fresh install setup and vault open keep screenshot protection disabled by default`() {
        // Delete DataStore file to simulate strictly fresh install state
        val dsFile = File(context.filesDir, "datastore/${SecurityPreferencesManager.PREFS_FILE_NAME}.preferences_pb")
        dsFile.delete()
        val mgr = VaultManager.createForTesting(context)

        val enabled = runBlocking { mgr.securityPreferences.isBlockScreenshotsEnabled() }
        assertFalse("Debe estar desactivado en instalación nueva", enabled)

        val controller = Robolectric.buildActivity(MainActivity::class.java).setup()
        val activity = controller.get()
        val vm = ViewModelProvider(activity)[VaultViewModel::class.java]
        shadowOf(Looper.getMainLooper()).idle()

        assertFalse("VaultUiState.flagSecureActive debe iniciar en false", vm.uiState.value.flagSecureActive)
        assertFalse("FLAG_SECURE no debe estar aplicado por defecto", SecureWindowManager.isSecureFlagActive(activity))

        // Configure and open both vaults -> must NOT auto-enable screenshot blocking
        val primary = mgr.repository(VaultId.PRIMARY)
        val manifest = primary.setupNewVault("FreshTest!2026".toCharArray())
        assertFalse("VaultManifest.flagSecureEnabled debe ser false por defecto", manifest.flagSecureEnabled)

        vm.openWorkspace(VaultId.PRIMARY)
        shadowOf(Looper.getMainLooper()).idle()
        assertFalse("Abrir la bóveda no debe activar FLAG_SECURE automáticamente", SecureWindowManager.isSecureFlagActive(activity))

        // Security audit reports INFO (not CRITICAL/WARNING) while file encryption remains intact
        val report = mgr.auditManager.runAudit(isAutomatic = false)
        val finding = report.findings.first { it.id == "flag_secure_${VaultId.PRIMARY.name}" }
        assertEquals(AuditSeverity.INFO, finding.severity)
    }

    @Test
    fun `enabling blocks conventional screenshots and disabling restores normal window without weakening encryption`() {
        val controller = Robolectric.buildActivity(MainActivity::class.java).setup()
        val activity = controller.get()
        val vm = ViewModelProvider(activity)[VaultViewModel::class.java]
        val mgr = VaultManager.getInstance(context)
        val primary = mgr.repository(VaultId.PRIMARY)
        primary.setupNewVault("ToggleTest!2026".toCharArray())

        // Import encrypted file before toggling
        val sampleFile = File(context.cacheDir, "secreto.txt")
        val secretBytes = "Datos cifrados protegidos con BVD2".toByteArray(StandardCharsets.UTF_8)
        sampleFile.writeBytes(secretBytes)
        val entry = context.contentResolver.openInputStream(Uri.fromFile(sampleFile))!!.use { input ->
            primary.importFile(
                input = input,
                displayName = "secreto.txt",
                mimeType = "text/plain",
                parentFolderId = null
            )
        }

        vm.openWorkspace(VaultId.PRIMARY)
        shadowOf(Looper.getMainLooper()).idle()
        assertFalse(SecureWindowManager.isSecureFlagActive(activity))

        // Enable screenshot & recording blocking
        vm.setScreenCaptureProtection(true)
        awaitPreference(mgr.securityPreferences, expected = true)
        shadowOf(Looper.getMainLooper()).idle()

        assertTrue("Debe activarse flagSecureActive", vm.uiState.value.flagSecureActive)
        assertTrue(
            "FLAG_SECURE debe estar presente en la ventana protegida",
            (activity.window.attributes.flags and WindowManager.LayoutParams.FLAG_SECURE) != 0
        )

        // Disable screenshot & recording blocking
        vm.setScreenCaptureProtection(false)
        awaitPreference(mgr.securityPreferences, expected = false)
        shadowOf(Looper.getMainLooper()).idle()

        assertFalse("Debe desactivarse flagSecureActive", vm.uiState.value.flagSecureActive)
        assertFalse(
            "FLAG_SECURE debe limpiarse al desactivar la opción",
            (activity.window.attributes.flags and WindowManager.LayoutParams.FLAG_SECURE) != 0
        )

        // Verify disabling FLAG_SECURE does NOT alter encrypted file or integrity
        val out = ByteArrayOutputStream()
        primary.exportFileDecrypted(entry.id, out)
        assertEquals(String(secretBytes, StandardCharsets.UTF_8), out.toString(StandardCharsets.UTF_8.name()))
        sampleFile.delete()
    }

    @Test
    fun `preference persists in DataStore across simulated app restarts and activity recreation`() {
        // Session 1: enable and wait for DataStore persistence
        val c1 = Robolectric.buildActivity(MainActivity::class.java).setup()
        val vm1 = ViewModelProvider(c1.get())[VaultViewModel::class.java]
        val mgr1 = VaultManager.getInstance(context)

        vm1.setScreenCaptureProtection(true)
        awaitPreference(mgr1.securityPreferences, expected = true)
        shadowOf(Looper.getMainLooper()).idle()
        assertTrue(SecureWindowManager.isSecureFlagActive(c1.get()))
        c1.pause().stop().destroy()

        // Session 2 (simulated process restart): new VaultManager + MainActivity reads DataStore
        val mgr2 = VaultManager.createForTesting(context)
        assertTrue(
            "DataStore debe conservar true tras reinicio",
            runBlocking { mgr2.securityPreferences.isBlockScreenshotsEnabled() }
        )

        val c2 = Robolectric.buildActivity(MainActivity::class.java).setup()
        val activity2 = c2.get()
        val vm2 = ViewModelProvider(activity2)[VaultViewModel::class.java]
        awaitUiFlag(vm2, expected = true)
        shadowOf(Looper.getMainLooper()).idle()
        assertTrue("FLAG_SECURE debe reaplicarse automáticamente tras reiniciar si estaba activado", SecureWindowManager.isSecureFlagActive(activity2))

        // Disable and simulate another restart
        vm2.setScreenCaptureProtection(false)
        awaitPreference(mgr2.securityPreferences, expected = false)
        shadowOf(Looper.getMainLooper()).idle()
        assertFalse(SecureWindowManager.isSecureFlagActive(activity2))
        c2.pause().stop().destroy()

        val mgr3 = VaultManager.createForTesting(context)
        assertFalse(
            "DataStore debe conservar false tras reinicio",
            runBlocking { mgr3.securityPreferences.isBlockScreenshotsEnabled() }
        )
        val c3 = Robolectric.buildActivity(MainActivity::class.java).setup()
        shadowOf(Looper.getMainLooper()).idle()
        assertFalse(SecureWindowManager.isSecureFlagActive(c3.get()))
    }

    @Test
    fun `flag stays synchronized across hub primary secondary tabs and resume lifecycle`() {
        val controller = Robolectric.buildActivity(MainActivity::class.java).setup()
        val activity = controller.get()
        val vm = ViewModelProvider(activity)[VaultViewModel::class.java]
        val mgr = VaultManager.getInstance(context)
        mgr.repository(VaultId.PRIMARY).setupNewVault("NavSync1!2026".toCharArray())
        mgr.repository(VaultId.SECONDARY).setupNewVault("NavSync2!2026".toCharArray())

        vm.setScreenCaptureProtection(true)
        awaitPreference(mgr.securityPreferences, expected = true)
        shadowOf(Looper.getMainLooper()).idle()

        // Navigate across Hub, Primary, all tabs, Secondary, and back
        vm.openWorkspace(VaultId.PRIMARY)
        WorkspaceTab.entries.forEach { tab ->
            vm.selectTab(tab)
            shadowOf(Looper.getMainLooper()).idle()
            assertTrue("FLAG_SECURE debe seguir activo en PRIMARY/$tab", SecureWindowManager.isSecureFlagActive(activity))
        }
        vm.backToHub()
        shadowOf(Looper.getMainLooper()).idle()
        assertTrue("FLAG_SECURE debe seguir activo en Hub", SecureWindowManager.isSecureFlagActive(activity))

        vm.openWorkspace(VaultId.SECONDARY)
        vm.selectTab(WorkspaceTab.SETTINGS)
        shadowOf(Looper.getMainLooper()).idle()
        assertTrue("FLAG_SECURE debe seguir activo en SECONDARY/SETTINGS", SecureWindowManager.isSecureFlagActive(activity))

        // Even if something externally cleared the flag while paused, onResume re-synchronizes it
        activity.window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
        assertFalse(SecureWindowManager.isSecureFlagActive(activity))
        controller.pause().resume()
        shadowOf(Looper.getMainLooper()).idle()
        assertTrue("onResume debe resincronizar FLAG_SECURE con DataStore", SecureWindowManager.isSecureFlagActive(activity))
    }

    private fun awaitPreference(prefs: SecurityPreferencesManager, expected: Boolean, timeoutMs: Long = 3000L) {
        val start = System.currentTimeMillis()
        while (System.currentTimeMillis() - start < timeoutMs) {
            if (runBlocking { prefs.isBlockScreenshotsEnabled() } == expected) return
            Thread.sleep(20)
        }
    }

    private fun awaitUiFlag(vm: VaultViewModel, expected: Boolean, timeoutMs: Long = 3000L) {
        val start = System.currentTimeMillis()
        while (System.currentTimeMillis() - start < timeoutMs) {
            shadowOf(Looper.getMainLooper()).idle()
            if (vm.uiState.value.flagSecureActive == expected) return
            Thread.sleep(20)
        }
    }
}
