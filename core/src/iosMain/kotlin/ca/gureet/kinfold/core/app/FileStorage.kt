// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.app

import ca.gureet.kinfold.core.client.DeviceKeys
import ca.gureet.kinfold.core.client.IdentityLockedException
import ca.gureet.kinfold.core.client.IdentityUse
import ca.gureet.kinfold.core.client.IdentityVault
import ca.gureet.kinfold.core.client.Storage
import ca.gureet.kinfold.core.client.StorageDamagedException
import ca.gureet.kinfold.core.client.StorageKeyException
import ca.gureet.kinfold.core.client.StorageLockedException
import ca.gureet.kinfold.core.crypto.toByteArray
import ca.gureet.kinfold.core.crypto.toNSData
import platform.Foundation.NSData
import platform.Foundation.NSDataWritingAtomic
import platform.Foundation.NSDataWritingFileProtectionCompleteUntilFirstUserAuthentication
import platform.Foundation.NSError
import platform.Foundation.NSFileHandle
import platform.Foundation.NSFileManager
import platform.Foundation.NSFileProtectionCompleteUntilFirstUserAuthentication
import platform.Foundation.NSFileProtectionKey
import platform.Foundation.dataWithContentsOfFile
import platform.Foundation.fileHandleForReadingAtPath
import platform.Foundation.fileHandleForWritingAtPath
import platform.Foundation.writeData
import platform.Foundation.writeToFile
import platform.posix.EACCES
import platform.posix.EINTR
import platform.posix.ENOENT
import platform.posix.EPERM
import platform.posix.LOCK_EX
import platform.posix.O_CLOEXEC
import platform.posix.O_CREAT
import platform.posix.O_RDONLY
import platform.posix.O_RDWR
import platform.posix.close
import platform.posix.errno
import platform.posix.flock
import platform.posix.open
import platform.posix.pread
import platform.posix.pwrite
import platform.posix.rename
import kotlinx.cinterop.CPointer
import kotlinx.cinterop.ObjCObjectVar
import kotlinx.cinterop.ULongVar
import kotlinx.cinterop.alloc
import kotlinx.cinterop.convert
import kotlinx.cinterop.memScoped
import kotlinx.cinterop.ptr
import kotlinx.cinterop.sizeOf
import kotlinx.cinterop.value
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException
import kotlin.native.concurrent.ThreadLocal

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

    /** [data] opened, or null if it wasn't sealed under this phone's key for [name], or there is no key now ([hasKey]). */
    fun open(data: NSData, name: String): NSData?

    /** Whether the Keychain gives the key: not before the phone is first unlocked, for one. */
    fun hasKey(): Boolean
}

/** The locks this thread holds, by path, and the open file each is on: a call inside [FileStorage.alone] doesn't wait for its own. */
@ThreadLocal
private val held = HashMap<String, Int>()

/** iOS couldn't do something with a file: [what], and its error's [domain] and [code], for the log. A full phone is NSCocoaErrorDomain 640. */
class StorageFailedException(what: String, val domain: String, val code: Long) : IllegalStateException("can't $what: $domain $code")

/** Runs [call], which gives false and an error when iOS couldn't do it, and then throws. Foundation's older calls raise an Objective-C exception instead, which ends the app. */
private fun asked(what: String, call: (CPointer<ObjCObjectVar<NSError?>>) -> Boolean) = memScoped {
    val error = alloc<ObjCObjectVar<NSError?>>()
    if (!call(error.ptr)) throw StorageFailedException(what, error.value?.domain ?: "unknown", error.value?.code ?: 0)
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
 * The app's two push extensions open the same directory, in the app group's container, from
 * processes of their own. So each name has a file beside it, `.lock-<name>`, which every process
 * locks while it changes the name's content ([alone]) and which counts the changes ([version]).
 * [next] is what keeps the processes from taking the same envelope sequence number.
 *
 * From when the phone starts until it is first unlocked, none of the files can be read. A file that
 * is there and can't be read is then a [StorageLockedException], never one that isn't there.
 */
class FileStorage private constructor(private val dir: String, private val sealer: IosSealer, override val identityVault: IdentityVault) : Storage {
    /** The app's storage. Without a [vault], as in the simulator, the identity key is kept as the phone's other keys are. */
    constructor(dir: String, sealer: IosSealer, vault: IosIdentityVault? = null) : this(dir, sealer, vault?.let { IosVault(it) } ?: IdentityVault.NONE)

    private val fm = NSFileManager.defaultManager

    init {
        fm.createDirectoryAtPath(dir, withIntermediateDirectories = true, attributes = PROTECTED, error = null)
    }

    override fun read(name: String): ByteArray? {
        val data = NSData.dataWithContentsOfFile(path(name)) ?: return missing(name)
        if (!sealed(name)) return data.toByteArray()
        val plain = sealer.open(data, name)
            ?: throw if (sealer.hasKey()) StorageDamagedException(name, data.length.toInt()) else StorageKeyException(name)
        return plain.toByteArray()
    }

    override fun readFrom(name: String, from: Int): ByteArray? {
        require(!sealed(name)) { "a sealed file is read whole" }
        val h = NSFileHandle.fileHandleForReadingAtPath(path(name)) ?: return missing(name)
        try {
            if (h.end(name) < from.toULong()) return null
            asked("read $name") { h.seekToOffset(from.toULong(), it) }
            var data: NSData? = null
            asked("read $name") { error -> h.readDataToEndOfFileAndReturnError(error).also { data = it } != null }
            return data!!.toByteArray()
        } finally {
            h.closeAndReturnError(null)
        }
    }

    /** Null for a file that isn't there; one that is, and couldn't be read, is locked with the phone. */
    private fun missing(name: String): Nothing? = if (fm.fileExistsAtPath(path(name))) throw StorageLockedException() else null

    override fun write(name: String, data: ByteArray) {
        // The app keeps its keys in memory, and would go on with those it has.
        check(name != DEVICE || identityVault !== IdentityVault.IN_THE_APP) { "only the app changes the device's keys" }
        val bytes = data.toNSData()
        val out = if (sealed(name)) sealer.seal(bytes, name) ?: throw IllegalStateException("can't seal $name") else bytes
        changing(name) {
            asked("write $name") { out.writeToFile(path(name), NSDataWritingAtomic or NSDataWritingFileProtectionCompleteUntilFirstUserAuthentication, it) }
        }
    }

    /**
     * Adds to the end of [name] under its lock, so that the app's and an extension's additions to
     * one file never interleave. Each may still add what the other just added; the client skips an
     * entry it holds already when it reads the file back. What was added only in part, as on a full
     * phone, is taken off again, so that the next addition doesn't follow half an entry.
     */
    override fun append(name: String, data: ByteArray) {
        // The client appends only to its logs, replay records and objects, which aren't sealed.
        require(!sealed(name)) { "a sealed file is written whole" }
        val p = path(name)
        changing(name) {
            if (!fm.fileExistsAtPath(p) && !fm.createFileAtPath(p, null, PROTECTED)) throw IllegalStateException("can't create $name")
            val h = NSFileHandle.fileHandleForWritingAtPath(p) ?: throw IllegalStateException("can't open $name")
            try {
                val end = h.end(name)
                try {
                    asked("add to $name") { h.writeData(data.toNSData(), it) && h.synchronizeAndReturnError(it) }
                } catch (e: StorageFailedException) {
                    h.truncateAtOffset(end, null)
                    throw e
                }
            } finally {
                h.closeAndReturnError(null)
            }
        }
    }

    override fun delete(name: String) {
        // One that isn't there needs no lock, which would leave a file behind.
        if (!fm.fileExistsAtPath(path(name))) return
        changing(name) {
            // The other process may have deleted it meanwhile.
            if (fm.fileExistsAtPath(path(name))) asked("delete $name") { fm.removeItemAtPath(path(name), it) }
        }
    }

    override fun move(name: String, to: String) = changing(name) {
        changing(to) {
            if (rename(path(name), path(to)) != 0 && errno != ENOENT) throw StorageFailedException("move $name", "POSIX", errno.toLong())
        }
    }

    /** Read, changed and written under the file's lock, so that nothing another process wrote or added is lost. */
    override fun update(name: String, change: (ByteArray?) -> ByteArray?) = alone(name) { super.update(name, change) }

    /** The counter, read and written under the file's lock. */
    override fun next(name: String, first: ULong): ULong = alone(name) { super.next(name, first) }

    /**
     * [block], holding an exclusive lock on [name]'s lock file, which the app and its extensions
     * all take. It is a file of its own because the content is replaced whole on each write, and a
     * lock on a file that is replaced would lock nothing.
     */
    override fun <T> alone(name: String, block: () -> T): T {
        val lock = lockOf(name)
        if (lock in held) return block()
        val fd = open(lock, O_RDWR or O_CREAT or O_CLOEXEC, LOCK_MODE)
        if (fd < 0) throw cantOpen(name)
        try {
            while (flock(fd, LOCK_EX) != 0) if (errno != EINTR) throw IllegalStateException("can't lock $name")
            held[lock] = fd
            try {
                return block()
            } finally {
                held.remove(lock)
            }
        } finally {
            close(fd) // which also lets go of the lock
        }
    }

    /** The count of [name]'s changes, which its lock file holds. */
    override fun version(name: String): ULong {
        val lock = lockOf(name)
        held[lock]?.let { return count(it) }
        val fd = open(lock, O_RDONLY or O_CLOEXEC)
        if (fd < 0) return if (errno == ENOENT) 0UL else throw cantOpen(name)
        try {
            return count(fd)
        } finally {
            close(fd)
        }
    }

    override val shared: Boolean get() = true

    /** [block], which changes [name], under its lock and counted: first, so that no process stopped halfway leaves a change uncounted. */
    private fun changing(name: String, block: () -> Unit) = alone(name) {
        val fd = held.getValue(lockOf(name))
        memScoped {
            val next = alloc<ULongVar>()
            next.value = count(fd) + 1UL
            if (pwrite(fd, next.ptr, sizeOf<ULongVar>().convert(), 0) != sizeOf<ULongVar>()) throw StorageFailedException("count a change of $name", "POSIX", errno.toLong())
        }
        block()
    }

    /** The count in the lock file [fd]: 0 in one that never counted. */
    private fun count(fd: Int): ULong = memScoped {
        val n = alloc<ULongVar>()
        if (pread(fd, n.ptr, sizeOf<ULongVar>().convert(), 0) == sizeOf<ULongVar>()) n.value else 0UL
    }

    private fun lockOf(name: String): String {
        path(name)
        return "$dir/.lock-$name"
    }

    private fun cantOpen(name: String): IllegalStateException =
        if (errno == EPERM || errno == EACCES) StorageLockedException() else IllegalStateException("can't open the lock for $name")

    /**
     * Whether a device has been set up here: its keys, and the server they are for, which a new
     * device writes last. Keys alone are what a recovery that stopped before its end left. It asks
     * whether the files are there and not what they hold, which can't be read before the phone is
     * first unlocked.
     */
    fun hasDevice(): Boolean = fm.fileExistsAtPath(path(DEVICE)) && fm.fileExistsAtPath(path(SERVER))

    /**
     * Whether the device's own keys open, and are this version's. If they don't open, though the
     * phone gives a key, that isn't the key that sealed them; either way what this phone keeps can't
     * be read. True while it can't be told, as before the phone is first unlocked.
     */
    fun keysOpen(): Boolean = try {
        read(DEVICE)?.let { DeviceKeys.isReadable(it) } ?: true
    } catch (_: StorageDamagedException) {
        false
    } catch (_: IllegalStateException) {
        true
    }

    /** How long the open file is, which is where it then stands. */
    private fun NSFileHandle.end(name: String): ULong = memScoped {
        val end = alloc<ULongVar>()
        asked("read $name") { seekToEndReturningOffset(end.ptr, it) }
        end.value
    }

    private fun path(name: String): String {
        require(NAME.matches(name)) { "a storage name is lower-case letters, digits and hyphens" }
        return "$dir/$name"
    }

    companion object {
        /** The same files for one of the app's push extensions, which leaves the device's keys to the app ([IdentityVault.IN_THE_APP]). */
        fun forExtension(dir: String, sealer: IosSealer): FileStorage = FileStorage(dir, sealer, IdentityVault.IN_THE_APP)

        private val NAME = Regex("[a-z0-9-]{1,80}")

        /** Read and write for this app alone (0600). */
        private const val LOCK_MODE = 0x180
        private const val DEVICE = "device"
        private const val SERVER = "server"
        private const val LINKS = "links"
        private const val PENDING_TOKEN = "pending-token"

        /**
         * Epoch secrets, the app's records, open invites (their secret and registration token)
         * and the objects being written or held (places, in the clear).
         */
        private val SEALED_PREFIXES = listOf("secrets-", "app-", "invite-", "objstate-")
        private val PROTECTED: Map<Any?, *> = mapOf(NSFileProtectionKey to NSFileProtectionCompleteUntilFirstUserAuthentication)

        /** The names whose content is secret. */
        fun sealed(name: String): Boolean =
            name == DEVICE || name == LINKS || name == PENDING_TOKEN || SEALED_PREFIXES.any { name.startsWith(it) }
    }
}
