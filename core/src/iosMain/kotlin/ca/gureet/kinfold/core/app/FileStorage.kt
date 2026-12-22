// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.app

import ca.gureet.kinfold.core.client.IdentityLockedException
import ca.gureet.kinfold.core.client.IdentityUse
import ca.gureet.kinfold.core.client.IdentityVault
import ca.gureet.kinfold.core.client.Storage
import ca.gureet.kinfold.core.crypto.toByteArray
import ca.gureet.kinfold.core.crypto.toNSData
import platform.Foundation.NSData
import platform.Foundation.NSDataWritingAtomic
import platform.Foundation.NSDataWritingFileProtectionCompleteUntilFirstUserAuthentication
import platform.Foundation.NSFileHandle
import platform.Foundation.NSFileManager
import platform.Foundation.NSFileProtectionCompleteUntilFirstUserAuthentication
import platform.Foundation.NSFileProtectionKey
import platform.Foundation.closeFile
import platform.Foundation.dataWithContentsOfFile
import platform.Foundation.fileHandleForReadingAtPath
import platform.Foundation.fileHandleForWritingAtPath
import platform.Foundation.readDataToEndOfFile
import platform.Foundation.seekToEndOfFile
import platform.Foundation.seekToFileOffset
import platform.Foundation.synchronizeFile
import platform.Foundation.writeData
import platform.Foundation.writeToFile
import platform.posix.LOCK_EX
import platform.posix.O_CLOEXEC
import platform.posix.O_CREAT
import platform.posix.O_RDWR
import platform.posix.close
import platform.posix.flock
import platform.posix.open
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException

/**
 * The identity key's vault on iOS (PROTOCOL.md §4.1), which the app gives: a key in the Secure
 * Enclave that asks for Face ID, Touch ID or the passcode on every use.
 */
interface IosIdentityVault {
    /** [seed] sealed, asking nobody; null where the phone has no passcode or no Secure Enclave. */
    fun seal(seed: NSData): NSData?

    /**
     * Opens [sealed] once the person passes the phone's check, which gives [reason]. [done] gets
     * the seed, or null and why not: `cancelled`, `no_lock`, `lost` or `not_now`.
     */
    fun open(sealed: NSData, reason: String, done: (NSData?, String?) -> Unit)
}

/** [IosIdentityVault] as the core takes it. */
private class IosVault(private val vault: IosIdentityVault) : IdentityVault {
    override fun seal(seed: ByteArray): ByteArray? = vault.seal(seed.toNSData())?.toByteArray()

    override suspend fun open(sealed: ByteArray, use: IdentityUse): ByteArray = suspendCancellableCoroutine { cont ->
        vault.open(sealed.toNSData(), reason(use)) { seed, why ->
            if (!cont.isActive) {
                // Answered once already, or no longer wanted.
            } else if (seed != null) {
                cont.resume(seed.toByteArray())
            } else {
                val w = when (why) {
                    "no_lock" -> IdentityLockedException.Why.NO_LOCK
                    "lost" -> IdentityLockedException.Why.LOST
                    "not_now" -> IdentityLockedException.Why.NOT_NOW
                    else -> IdentityLockedException.Why.CANCELLED
                }
                cont.resumeWithException(IdentityLockedException(w))
            }
        }
    }

    private fun reason(use: IdentityUse): String = when (use) {
        IdentityUse.ADD_DEVICE -> "Add a device to your account"
        IdentityUse.RECOVERY_KIT -> "Make a recovery kit"
        IdentityUse.NEW_KEY -> "Replace your account's key"
        IdentityUse.JOIN -> "Join the family"
    }
}

/** Seals and opens what [FileStorage] keeps secret. The iOS app gives it: AES-GCM under a key in the Keychain. */
interface IosSealer {
    /** [data] sealed, bound to [name], or null if it can't be. */
    fun seal(data: NSData, name: String): NSData?

    /** [data] opened, or null if it wasn't sealed under this phone's key for [name]. */
    fun open(data: NSData, name: String): NSData?
}

/**
 * The client's [Storage] and the app's own records on iOS: one file per name in [dir], inside the
 * app group's container, which only the app and its extensions read and which iCloud and iTunes
 * backups leave out (the app marks the directory). Each file is protected until the phone is first unlocked after it starts, so
 * that sharing works while it is locked. A write replaces the file whole, atomically.
 *
 * The files that hold secrets are sealed by [sealer]: the device's keys (`device`), each circle's
 * epoch secrets (`secrets-…`), the keys of the phone's open share links (`links`, once `shares`), the app's own
 * records (`app-…`), which hold names and the family's latest positions, open invites
 * (`invite-…`), a registration token not yet used (`pending-token`), and the objects being written
 * or held (`objstate-…`). Accepted objects (`objects-…`) are kept as they came, sealed under the
 * circle's secret. The rest (the verified logs, the replay record, the messages not finished with,
 * which are kept as they came, the inbox cursor, the sequence number) are what the server already
 * holds or could work out, and stay plain.
 *
 * The app's extensions open the same directory, in the app group's container, from processes of
 * their own; [next] is what keeps them from taking the same envelope sequence number.
 */
class FileStorage(private val dir: String, private val sealer: IosSealer, vault: IosIdentityVault? = null) : Storage {
    private val fm = NSFileManager.defaultManager

    /**
     * The app's vault. The extensions have none: they never use the identity key, and a key that
     * one takes from another phone stays as it is until the app seals it.
     */
    override val identityVault: IdentityVault = vault?.let { IosVault(it) } ?: IdentityVault.NONE

    init {
        fm.createDirectoryAtPath(dir, withIntermediateDirectories = true, attributes = PROTECTED, error = null)
    }

    override fun read(name: String): ByteArray? {
        val data = NSData.dataWithContentsOfFile(path(name)) ?: return null
        val plain = if (sealed(name)) sealer.open(data, name) ?: throw IllegalStateException("can't open $name") else data
        return plain.toByteArray()
    }

    override fun readFrom(name: String, from: Int): ByteArray? {
        require(!sealed(name)) { "a sealed file is read whole" }
        val h = NSFileHandle.fileHandleForReadingAtPath(path(name)) ?: return null
        try {
            if (h.seekToEndOfFile() < from.toULong()) return null
            h.seekToFileOffset(from.toULong())
            return h.readDataToEndOfFile().toByteArray()
        } finally {
            h.closeFile()
        }
    }

    override fun write(name: String, data: ByteArray) {
        val bytes = data.toNSData()
        val out = if (sealed(name)) sealer.seal(bytes, name) ?: throw IllegalStateException("can't seal $name") else bytes
        if (!out.writeToFile(path(name), NSDataWritingAtomic or NSDataWritingFileProtectionCompleteUntilFirstUserAuthentication, null)) {
            throw IllegalStateException("can't write $name")
        }
    }

    /**
     * Adds to the end of [name] under the same lock as [next], so that the app's and an
     * extension's additions to one file never interleave. Each may still add what the other just
     * added; the client skips an entry it holds already when it reads the file back.
     */
    override fun append(name: String, data: ByteArray) {
        // The client appends only to its logs, replay records and objects, which aren't sealed.
        require(!sealed(name)) { "a sealed file is written whole" }
        val p = path(name)
        locked(name) {
            if (!fm.fileExistsAtPath(p) && !fm.createFileAtPath(p, null, PROTECTED)) throw IllegalStateException("can't create $name")
            val h = NSFileHandle.fileHandleForWritingAtPath(p) ?: throw IllegalStateException("can't open $name")
            try {
                h.seekToEndOfFile()
                h.writeData(data.toNSData())
                h.synchronizeFile()
            } finally {
                h.closeFile()
            }
        }
    }

    override fun delete(name: String) {
        fm.removeItemAtPath(path(name), null)
    }

    /** Read, changed and written under the lock that [append] takes, so that no addition by another process is lost. */
    override fun update(name: String, change: (ByteArray?) -> ByteArray?) {
        path(name)
        locked(name) { super.update(name, change) }
    }

    /**
     * The counter, read and written under an exclusive lock on a file of its own, which the app
     * and its extensions all take: the counter itself is replaced whole on each write, and a lock
     * on a file that is replaced would lock nothing.
     */
    override fun next(name: String, first: ULong): ULong {
        path(name)
        return locked(name) { super.next(name, first) }
    }

    /** [block], holding an exclusive lock on a file of [name]'s own that the app and its extensions all take. */
    private fun <T> locked(name: String, block: () -> T): T {
        val fd = open("$dir/.lock-$name", O_RDWR or O_CREAT or O_CLOEXEC, LOCK_MODE)
        if (fd < 0) throw IllegalStateException("can't open the lock for $name")
        try {
            if (flock(fd, LOCK_EX) != 0) throw IllegalStateException("can't lock $name")
            return block()
        } finally {
            close(fd) // which also lets go of the lock
        }
    }

    /**
     * Whether a device has been set up here: its keys, and the server they are for, which a new
     * device writes last. Keys alone are what a recovery that stopped before its end left. It asks
     * whether the files are there and not what they hold, which can't be read before the phone is
     * first unlocked.
     */
    fun hasDevice(): Boolean = fm.fileExistsAtPath(path(DEVICE)) && fm.fileExistsAtPath(path(SERVER))

    private fun path(name: String): String {
        require(NAME.matches(name)) { "a storage name is lower-case letters, digits and hyphens" }
        return "$dir/$name"
    }

    companion object {
        private val NAME = Regex("[a-z0-9-]{1,80}")

        /** Read and write for this app alone (0600). */
        private const val LOCK_MODE = 0x180
        private const val DEVICE = "device"
        private const val SERVER = "server"
        private const val LINKS = "links"
        private const val SHARES = "shares"
        private const val PENDING_TOKEN = "pending-token"

        /**
         * Epoch secrets, the app's records, open invites (their secret and registration token)
         * and the objects being written or held (places, in the clear).
         */
        private val SEALED_PREFIXES = listOf("secrets-", "app-", "invite-", "objstate-")
        private val PROTECTED: Map<Any?, *> = mapOf(NSFileProtectionKey to NSFileProtectionCompleteUntilFirstUserAuthentication)

        /** The names whose content is secret. */
        fun sealed(name: String): Boolean =
            name == DEVICE || name == LINKS || name == SHARES || name == PENDING_TOKEN || SEALED_PREFIXES.any { name.startsWith(it) }
    }
}
