// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.app

import ca.gureet.kinfold.core.client.Storage
import ca.gureet.kinfold.core.client.StorageKeyException
import ca.gureet.kinfold.core.client.StorageLockedException
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

/**
 * The lock around one of the app's records: what a class keeps in memory, and whole in the file
 * [file]. An iPhone's two push extensions keep the same records, each in a process of its own, and
 * a record written from the memory of one would undo what another wrote. So [withLock] keeps the
 * file from the other processes too, and has [read] take in the file first if one of them has
 * written it since. Whatever changes a record so starts from the newest, and has saved it before
 * another process looks.
 *
 * On a phone where one process has the files to itself, it is a lock like any other.
 */
internal class RecordLock(private val storage: Storage, val file: String, private val read: () -> Unit) {
    private val mutex = Mutex()

    /** The file's version when this process last read or wrote it; null before that. */
    private var seen: ULong? = null

    init {
        // For whatever looks at the record without the lock. On a phone not unlocked yet since it
        // started, or that lost its files' key, there is nothing to see: the app must still start,
        // to say so. The first [withLock] that can reads the file; one that can't fails.
        try {
            // Nobody writes a file without giving it a version first, so 0 needs no wait, and leaves no lock behind.
            if (storage.version(file) == 0UL) {
                read()
                seen = 0UL
            } else {
                storage.alone(file) { catchUp() }
            }
        } catch (_: StorageLockedException) {
        } catch (_: StorageKeyException) {
        }
    }

    /**
     * [block], with the record as the file has it. It can't suspend: an app that iOS suspends while
     * it holds a file its extensions share is ended, and they would wait for it.
     */
    suspend fun <T> withLock(block: () -> T): T = mutex.withLock { now(block) }

    /** [withLock] without waiting for anyone in this process: for what a class does as it is made, before anyone else can use it. */
    fun <T> now(block: () -> T): T = storage.alone(file) {
        catchUp()
        try {
            block()
        } finally {
            seen = storage.version(file)
        }
    }

    private fun catchUp() {
        val now = storage.version(file)
        if (now == seen) return
        read()
        seen = now
    }
}
