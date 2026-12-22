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
    /** The whole content of [name], or null if there is none. */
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
