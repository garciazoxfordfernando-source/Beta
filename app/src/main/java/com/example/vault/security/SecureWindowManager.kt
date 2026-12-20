package com.example.vault.security

import android.app.Activity
import android.view.WindowManager

/**
 * Applies or clears WindowManager.LayoutParams.FLAG_SECURE on Bóveda windows based on the
 * user's optional DataStore preference (OFF by default).
 *
 * When enabled, prevents conventional screenshots, screen recordings, and Android recents
 * previews on the host Activity window. Compose AlertDialog and ModalBottomSheet windows
 * use SecureFlagPolicy.Inherit by default, keeping protection synchronized.
 *
 * Disabling FLAG_SECURE never weakens file encryption. Enabling it cannot prevent external
 * physical cameras or third-party capture methods outside Android's window compositor.
 */
object SecureWindowManager {
    fun applySecureFlag(activity: Activity, enabled: Boolean) {
        if (enabled) {
            activity.window.setFlags(
                WindowManager.LayoutParams.FLAG_SECURE,
                WindowManager.LayoutParams.FLAG_SECURE
            )
        } else {
            activity.window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
        }
    }

    fun isSecureFlagActive(activity: Activity): Boolean =
        (activity.window.attributes.flags and WindowManager.LayoutParams.FLAG_SECURE) != 0
}
