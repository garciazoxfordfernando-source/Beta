package com.example.vault.security

import android.content.Context
import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.PreferenceDataStoreFactory
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.booleanPreferencesKey
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.emptyPreferences
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.catch
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.map
import java.io.File
import java.io.IOException
import java.util.concurrent.ConcurrentHashMap

/**
 * Persistent user preference store backed by Jetpack DataStore Preferences.
 *
 * Screenshot and screen recording blocking (FLAG_SECURE) is strictly OFF by default
 * and never enabled automatically during install, initial setup, or vault opening.
 * Disabling it does NOT affect file encryption or cryptographic storage guarantees.
 */
class SecurityPreferencesManager internal constructor(
    private val dataStore: DataStore<Preferences>
) {
    val blockScreenshotsFlow: Flow<Boolean> = dataStore.data
        .catch { err ->
            if (err is IOException) {
                emit(emptyPreferences())
            } else {
                throw err
            }
        }
        .map { prefs -> prefs[KEY_BLOCK_SCREENSHOTS] ?: DEFAULT_BLOCK_SCREENSHOTS }

    suspend fun isBlockScreenshotsEnabled(): Boolean = blockScreenshotsFlow.first()

    suspend fun setBlockScreenshotsEnabled(enabled: Boolean) {
        dataStore.edit { prefs ->
            prefs[KEY_BLOCK_SCREENSHOTS] = enabled
        }
    }

    companion object {
        const val PREFS_FILE_NAME = "boveda_security_prefs"
        const val DEFAULT_BLOCK_SCREENSHOTS = false

        val KEY_BLOCK_SCREENSHOTS = booleanPreferencesKey("block_screenshots_and_recordings")

        private val dataStoresByPath = ConcurrentHashMap<String, DataStore<Preferences>>()

        fun fromContext(context: Context): SecurityPreferencesManager {
            val appContext = context.applicationContext
            val targetFile = File(appContext.filesDir, "datastore/$PREFS_FILE_NAME.preferences_pb")
            val key = targetFile.canonicalPath
            val store = dataStoresByPath.computeIfAbsent(key) {
                targetFile.parentFile?.mkdirs()
                PreferenceDataStoreFactory.create(
                    scope = CoroutineScope(Dispatchers.IO + SupervisorJob()),
                    produceFile = { targetFile }
                )
            }
            return SecurityPreferencesManager(store)
        }
    }
}
