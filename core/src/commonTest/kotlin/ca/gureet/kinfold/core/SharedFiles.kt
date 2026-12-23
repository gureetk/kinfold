// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core

import ca.gureet.kinfold.core.client.IdentityVault
import ca.gureet.kinfold.core.client.Storage
import ca.gureet.kinfold.core.client.StorageLockedException

/**
 * One phone's files, which several processes share, as an iPhone's app and its push extensions do:
 * each [process] gets a [Storage] of its own on them, and learns from it alone what another wrote.
 */
class SharedFiles {
    private val files = HashMap<String, ByteArray>()
    private val changes = HashMap<String, ULong>()

    /** Who holds which file now ([Storage.alone]). */
    private val held = HashMap<String, Storage>()

    /** Set while the phone hasn't been unlocked since it started: a file that is there can't be read, and none can be changed. */
    var locked = false

    /** What another process does the next time the file it names is let go of: once, and at once. */
    var whenLetGo: Pair<String, () -> Unit>? = null

    fun process(vault: IdentityVault = IdentityVault.NONE): Storage = Process(vault)

    private inner class Process(override val identityVault: IdentityVault) : Storage {
        override val shared: Boolean get() = true

        override fun read(name: String): ByteArray? {
            if (locked && name in files) throw StorageLockedException()
            return files[name]?.copyOf()
        }

        override fun write(name: String, data: ByteArray) = changing(name) { files[name] = data.copyOf() }

        override fun append(name: String, data: ByteArray) = changing(name) { files[name] = (files[name] ?: ByteArray(0)) + data }

        override fun delete(name: String) {
            if (name in files) changing(name) { files.remove(name) }
        }

        override fun update(name: String, change: (ByteArray?) -> ByteArray?) = alone(name) { super.update(name, change) }

        override fun next(name: String, first: ULong): ULong = alone(name) { super.next(name, first) }

        override fun version(name: String): ULong {
            if (locked && name in changes) throw StorageLockedException()
            return changes[name] ?: 0UL
        }

        /** A test runs its processes on one thread, so one that finds a file held would wait for ever. */
        override fun <T> alone(name: String, block: () -> T): T {
            if (locked) throw StorageLockedException()
            if (held[name] === this) return block()
            check(name !in held) { "$name is another process's now" }
            held[name] = this
            try {
                return block()
            } finally {
                held.remove(name)
                whenLetGo?.takeIf { it.first == name }?.let {
                    whenLetGo = null
                    it.second()
                }
            }
        }

        private fun changing(name: String, block: () -> Unit) = alone(name) {
            changes[name] = (changes[name] ?: 0UL) + 1UL
            block()
        }
    }
}
