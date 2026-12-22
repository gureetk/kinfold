// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.client

import ca.gureet.kinfold.core.wire.encode
import ca.gureet.kinfold.core.wire.readAll

/**
 * Where a [Client] keeps what a device knows between runs: its keys, the server it trusts, each
 * circle's verified log and epoch secrets, its place in the inbox. Each platform decides how the
 * files are protected; the keys must stay out of backups and off other devices.
 *
 * Names are 1 to 80 lower-case letters, digits and hyphens, which every platform can use as a
 * file name as it is ([STORAGE_NAME]). A client calls these one at a time, never two at once.
 */
interface Storage {
    /** The whole content of [name], or null if there is none. [StorageDamagedException] if it is sealed and doesn't open. */
    fun read(name: String): ByteArray?

    /**
     * [name]'s content from byte [from] on, or null if it is shorter or there is none: what a file
     * that is only [append]ed to gained since it was last read. For the names the platforms keep
     * as they are, not sealed. Storage that has nothing faster can keep this default.
     */
    fun readFrom(name: String, from: Int): ByteArray? = read(name)?.takeIf { it.size >= from }?.let { it.copyOfRange(from, it.size) }

    /** Replaces [name]'s content: after a crash it holds the old content or the new, never part of either. */
    fun write(name: String, data: ByteArray)

    /**
     * Adds [data] at the end of [name], creating it if needed. After a crash the end may hold part
     * of the last addition, which readers of the name must notice.
     */
    fun append(name: String, data: ByteArray)

    fun delete(name: String)

    /**
     * Puts what [name] holds, readable or not, under the name [to] instead, in place of what that
     * held. A sealed file belongs to its name, so it opens again only once it is back under it.
     * Storage that seals nothing can keep this default.
     */
    fun move(name: String, to: String) {
        read(name)?.let { write(to, it) }
        delete(name)
    }

    /**
     * Replaces [name]'s content with what [change] makes of it (null if there is none), as one
     * step: where other processes share the files, as an iPhone's app extensions share the app's,
     * no write or addition by another lands between the read and the write, and none is lost.
     * [change] returning null leaves the content as it is. Storage used by one process at a time
     * can keep this default.
     */
    fun update(name: String, change: (ByteArray?) -> ByteArray?) {
        change(read(name))?.let { write(name, it) }
    }

    /**
     * [block] with [name] kept from every other process that shares the files: none changes it, nor
     * reads it to change it, until [block] is done. Short, as another may be waiting. Storage used
     * by one process at a time can keep this default.
     */
    fun <T> alone(name: String, block: () -> T): T = block()

    /**
     * A number that goes up whenever a process that shares the files changes [name], which tells one
     * that keeps the content in memory that another has changed it since. Always 0 in storage used
     * by one process at a time, which can keep this default.
     */
    fun version(name: String): ULong = 0UL

    /** Whether other processes may change the files while this one runs. */
    val shared: Boolean get() = false

    /**
     * What seals the identity key that the device's keys (`device`) hold (PROTOCOL.md §4.1).
     * It belongs with the storage because it decides how one of the stored keys is kept.
     */
    val identityVault: IdentityVault get() = IdentityVault.NONE

    /**
     * The counter [name] holds, or [first] if it holds none, after storing that value plus one.
     * Where other processes share the files, as an iPhone's app extensions share the app's, the
     * read and the write happen as one, so that no two processes get the same value. Storage used
     * by one process at a time can keep this default.
     */
    fun next(name: String, first: ULong): ULong {
        val value = read(name)?.let { readAll(it) { u64() } } ?: first
        write(name, encode { u64(value + 1UL) })
        return value
    }
}

/**
 * The files can't be read or written yet: an iPhone keeps them locked from when it starts until its
 * person first unlocks it. What needs them waits, and takes nothing for lost meanwhile.
 */
class StorageLockedException : IllegalStateException("the phone hasn't been unlocked since it started")

/**
 * [name] is there, all [bytes] of it, and its seal doesn't open, though the phone's storage key could
 * be used: the file is damaged, or was sealed under another key. That the phone is still locked, or
 * its key store has no answer, is never this.
 */
class StorageDamagedException(val name: String, val bytes: Int, cause: Throwable? = null) : IllegalStateException("$name doesn't open", cause)

/**
 * [name] can't be read, and nothing else that is sealed: the key that sealed this phone's files is
 * gone, or isn't the one there now. The app asks its person to start again; until then nothing is
 * written or moved, as a restart of the phone may bring the key back.
 */
class StorageKeyException(name: String, cause: Throwable? = null) : IllegalStateException("can't open $name without the phone's storage key", cause)

/** A [Storage] in memory, for tests and for devices that keep nothing. */
class MemoryStorage : Storage {
    private val files = HashMap<String, ByteArray>()

    override fun read(name: String): ByteArray? = files[checked(name)]?.copyOf()

    override fun write(name: String, data: ByteArray) {
        files[checked(name)] = data.copyOf()
    }

    override fun append(name: String, data: ByteArray) {
        files[checked(name)] = (files[name] ?: ByteArray(0)) + data
    }

    override fun delete(name: String) {
        files.remove(checked(name))
    }

    /** Refuses a name the platforms' storage would refuse, so that tests find it first. */
    private fun checked(name: String): String {
        require(STORAGE_NAME.matches(name)) { "a storage name is lower-case letters, digits and hyphens" }
        return name
    }
}

/** What a storage name may be: what the apps' storage on Android and iOS accepts. */
val STORAGE_NAME = Regex("[a-z0-9-]{1,80}")
