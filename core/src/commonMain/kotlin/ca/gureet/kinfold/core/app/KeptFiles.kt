// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.app

import ca.gureet.kinfold.core.client.Names
import ca.gureet.kinfold.core.client.Storage
import ca.gureet.kinfold.core.client.StorageDamagedException
import ca.gureet.kinfold.core.client.StorageKeyException

/**
 * Reads the files of the app's own records. One that can't be read is put aside, under its name
 * with [ASIDE] after it, and counts as not there, so that its record starts afresh: with a damaged
 * file in place the app would end at every start, or write an empty record over it without a word.
 * The last one put aside is kept, for whoever looks into what happened. [damaged] hears of each.
 */
internal class KeptFiles(private val storage: Storage, private val damaged: (file: String, bytes: Int, why: String) -> Unit = { _, _, _ -> }) {
    /**
     * What [name] holds as [decode] reads it, or null if there is none or it can't be read. [decode]
     * gives null for what it can't make out. While the phone is locked this throws as [Storage.read]
     * does, and when the key that seals its files is gone, [StorageKeyException]; nothing is moved.
     * [lost] is called once the file is put aside.
     */
    fun <T : Any> read(name: String, aside: String = name + ASIDE, lost: () -> Unit = {}, decode: (ByteArray) -> T?): T? {
        val data = try {
            storage.read(name) ?: return null
        } catch (e: StorageDamagedException) {
            if (!keysOpen()) throw StorageKeyException(name, e)
            return putAside(name, aside, e.bytes, "seal", lost)
        }
        val made = try {
            decode(data)
        } catch (_: Exception) {
            null
        }
        return made ?: putAside(name, aside, data.size, "content", lost)
    }

    /** Whether the device's own keys open. If not even they do, no file is at fault but the key that seals them all. */
    private fun keysOpen(): Boolean = try {
        storage.read(Names.DEVICE)
        true
    } catch (_: StorageDamagedException) {
        false
    }

    private fun putAside(name: String, aside: String, bytes: Int, why: String, lost: () -> Unit): Nothing? {
        storage.move(name, aside)
        damaged(name, bytes, why)
        lost()
        return null
    }

    companion object {
        const val ASIDE = "-damaged"
    }
}

/** What the app tells its person of records it couldn't read ([KeptFiles]). */
internal object DamageWords {
    const val TITLE = "Kinfold lost something it kept"
    private const val WHAT = "Kinfold couldn't read part of what this phone keeps about your family, and started it afresh."

    /** What [WHAT] means for the records in [files], and what the person can do about it. */
    fun text(files: Collection<String>): String = (listOf(WHAT) + files.map { meaning(it) }.distinct()).joinToString(" ")

    private fun meaning(file: String): String = when {
        file == Family.FILE -> "Names and the list of alerts are gone, and so are your choices: check your name, how you share your location and what notifications show."
        file == Chat.FILE || file == ChatFiles.OLDER -> "Messages in the chat are gone from this phone."
        file == Walks.FILE -> "It no longer follows a safe walk that was under way."
        file == Places.FILE -> "Check which places tell you when someone arrives, and whether this phone tells of yours."
        file == Drives.FILE -> "Your drives are gone from this phone. If you shared them, turn that on again."
        file == ArrivalChecks.FILE -> "It no longer checks that someone is somewhere by a time you set: set those checks again."
        file == CheckInAsks.FILE -> "If you muted someone's requests to check in, they ring again."
        file == HomeAssistant.FILE -> "Check what your family's Home Assistant may see of you."
        file == EmergencyContacts.FILE -> "Your emergency contacts are gone: add them again."
        file == CrashDetection.FILE -> "Crash detection is off: turn it on again if you use it."
        file == Owed.FILE -> "Something your family still had to hear from this phone, such as the end of an SOS or a walk, may not have reached them."
        else -> "Part of the history of where everyone was is gone."
    }
}
