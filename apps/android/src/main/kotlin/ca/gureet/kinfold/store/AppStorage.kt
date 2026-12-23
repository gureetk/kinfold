// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.store

import ca.gureet.kinfold.core.client.IdentityVault
import ca.gureet.kinfold.core.client.Storage
import ca.gureet.kinfold.core.client.DeviceKeys
import ca.gureet.kinfold.core.client.StorageDamagedException
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.io.RandomAccessFile
import javax.crypto.AEADBadTagException

/**
 * The client's [Storage], and the app's own files, in the app's private files: no other app can
 * read them, and no backup or transfer to a new phone takes them (the manifest's backup rules).
 * One file per name; a write goes to a new file that replaces the old one once it is on disk.
 *
 * The files that hold secrets are sealed by [sealer]: the device's keys (`device`), each circle's
 * epoch secrets (`secrets-…`), the keys of the phone's open share links (`links`, once `shares`), the app's own
 * records (`app-…`), which hold names and the family's latest positions, open invites
 * (`invite-…`), a registration token not yet used (`pending-token`), and the objects being written
 * or held (`objstate-…`). Copied off the phone, they are unreadable without the key in this
 * phone's Keystore. Accepted objects (`objects-…`) are kept as they came, sealed under the circle's
 * secret. The rest (the verified logs, the replay record, the messages not finished with, which are
 * kept as they came, the inbox cursor, the sequence number) are what the server already holds or
 * could work out, and stay plain.
 *
 * Inside `device`, the account's identity key is sealed once more, by [identityVault], under a key
 * that asks for the fingerprint, face or screen lock on every use (PROTOCOL.md §4.1).
 */
class AppStorage(private val dir: File, private val sealer: Sealer, override val identityVault: IdentityVault = IdentityVault.NONE) : Storage {
    init {
        if (!dir.isDirectory && !dir.mkdirs()) throw IOException("can't make $dir")
    }

    override fun read(name: String): ByteArray? {
        val f = file(name)
        if (!f.exists()) return null
        val data = f.readBytes()
        if (!sealed(name)) return data
        return try {
            sealer.open(data, name.encodeToByteArray())
        } catch (e: AEADBadTagException) {
            throw StorageDamagedException(name, data.size, e)
        }
    }

    override fun readFrom(name: String, from: Int): ByteArray? {
        require(!sealed(name)) { "a sealed file is read whole" }
        val f = file(name)
        if (!f.exists()) return null
        RandomAccessFile(f, "r").use {
            val n = it.length() - from
            if (n < 0) return null
            it.seek(from.toLong())
            return ByteArray(n.toInt()).also(it::readFully)
        }
    }

    override fun write(name: String, data: ByteArray) {
        val bytes = if (sealed(name)) sealer.seal(data, name.encodeToByteArray()) else data
        val tmp = File(dir, ".$name.new")
        FileOutputStream(tmp).use {
            it.write(bytes)
            it.fd.sync()
        }
        if (!tmp.renameTo(file(name))) throw IOException("can't replace $name")
    }

    override fun append(name: String, data: ByteArray) {
        // The client appends only to its logs and replay records, which aren't sealed.
        require(!sealed(name)) { "a sealed file is written whole" }
        FileOutputStream(file(name), true).use {
            it.write(data)
            it.fd.sync()
        }
    }

    override fun move(name: String, to: String) {
        val from = file(name)
        if (from.exists() && !from.renameTo(file(to))) throw IOException("can't move $name")
    }

    override fun delete(name: String) {
        file(name).delete()
    }

    /**
     * Whether a device has been set up here: its keys, and the server they are for, which a new
     * device writes last. Keys alone are what a recovery that stopped before its end left.
     */
    fun hasDevice(): Boolean = file(DEVICE).exists() && file(SERVER).exists()

    /**
     * Whether the device's own keys open, and are this version's. If they don't open, the key in the
     * Keystore that seals every secret file is gone; either way what this phone keeps can't be read.
     */
    fun keysOpen(): Boolean = try {
        read(DEVICE)?.let { DeviceKeys.isReadable(it) } ?: true
    } catch (_: StorageDamagedException) {
        false
    }

    private fun file(name: String): File {
        require(NAME.matches(name)) { "a storage name is lower-case letters, digits and hyphens" }
        return File(dir, name)
    }

    companion object {
        private val NAME = Regex("[a-z0-9-]{1,80}")
        private const val DEVICE = "device"
        private const val SERVER = "server"
        private const val LINKS = "links"
        private const val PENDING_TOKEN = "pending-token"

        /**
         * Epoch secrets, the app's records, open invites (their secret and registration token)
         * and the objects being written or held (places, in the clear).
         */
        private val SEALED_PREFIXES = listOf("secrets-", "app-", "invite-", "objstate-")

        /** The names whose content is secret. */
        fun sealed(name: String): Boolean =
            name == DEVICE || name == LINKS || name == PENDING_TOKEN || SEALED_PREFIXES.any { name.startsWith(it) }
    }
}
