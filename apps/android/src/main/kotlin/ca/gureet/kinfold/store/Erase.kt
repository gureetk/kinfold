// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.store

import android.app.ActivityManager
import android.app.NotificationManager
import android.content.Context
import android.os.Process
import java.io.File
import java.io.FileOutputStream
import java.security.KeyStore

/**
 * Erases everything Kinfold keeps on this phone, once the person's account is deleted: every key
 * it made in the Keystore, its notifications, then all of the app's data, its files, settings,
 * log and map, which Android does by closing the app. Opened again, Kinfold starts as on a phone
 * that was never set up.
 *
 * An erase that is cut short, by the app or the phone going down in the middle of it, would leave
 * files that no key opens any more, and the app couldn't start on them. So it leaves a mark
 * before it begins ([DataDirectory]), and the app [finish]es a marked erase when it next starts.
 */
object Erase {
    /** Whether this process is erasing: what is still at work in it keeps nothing more. */
    @Volatile
    var begun = false
        private set

    fun everything(context: Context) {
        begin(context)
        if (context.getSystemService(ActivityManager::class.java)?.clearApplicationUserData() == true) return
        // Android said no, which it shouldn't: the same by hand, and the app closes itself.
        data(context).empty()
        Process.killProcess(Process.myPid())
    }

    /** What goes before the files: the mark, then the keys and the notifications. */
    internal fun begin(context: Context) {
        begun = true
        runCatching { data(context).mark() }
        deleteKeys()
        runCatching { context.getSystemService(NotificationManager::class.java)?.cancelAll() }
    }

    /**
     * At the app's start, before anything reads its files: finishes an erase that was cut short.
     * Whether there was one.
     */
    fun finish(context: Context): Boolean {
        val data = data(context)
        if (!data.marked) return false
        deleteKeys()
        data.empty()
        return true
    }

    private fun data(context: Context) = DataDirectory(File(context.applicationInfo.dataDir))

    private fun deleteKeys() {
        runCatching {
            val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
            // Every entry here is the app's own: the Keystore keeps each app's apart.
            for (alias in ks.aliases().toList()) runCatching { ks.deleteEntry(alias) }
        }
    }
}

/** The app's data directory, which holds its files, settings and caches, as an erase empties it. */
internal class DataDirectory(private val dir: File) {
    private val mark = File(dir, "erasing")

    /** Whether an erase was begun here and not finished. */
    val marked: Boolean get() = mark.exists()

    /** Says, for as long as it takes to [empty] the directory, that everything in it is to go. */
    fun mark() = FileOutputStream(mark).use { it.fd.sync() }

    /** Deletes everything but the app's own code, the mark last. */
    fun empty() {
        dir.listFiles()?.forEach { if (it.name != "lib" && it != mark) it.deleteRecursively() }
        mark.delete()
    }
}
