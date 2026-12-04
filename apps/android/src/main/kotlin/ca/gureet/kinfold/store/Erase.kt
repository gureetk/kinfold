// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.store

import android.app.ActivityManager
import android.app.NotificationManager
import android.content.Context
import android.os.Process
import java.io.File
import java.security.KeyStore

/**
 * Erases everything Kinfold keeps on this phone, once the person's account is deleted: every key
 * it made in the Keystore, its notifications, then all of the app's data, its files, settings,
 * log and map, which Android does by closing the app. Opened again, Kinfold starts as on a phone
 * that was never set up.
 */
object Erase {
    fun everything(context: Context) {
        runCatching {
            val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
            // Every entry here is the app's own: the Keystore keeps each app's apart.
            for (alias in ks.aliases().toList()) runCatching { ks.deleteEntry(alias) }
        }
        runCatching { context.getSystemService(NotificationManager::class.java)?.cancelAll() }
        if (context.getSystemService(ActivityManager::class.java)?.clearApplicationUserData() == true) return
        // Android said no, which it shouldn't: the same by hand, files, settings and caches all
        // being in the app's data directory, and the app closes itself.
        File(context.applicationInfo.dataDir).listFiles()?.forEach { if (it.name != "lib") it.deleteRecursively() }
        Process.killProcess(Process.myPid())
    }
}
