// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core

import ca.gureet.kinfold.core.app.FileStorage
import ca.gureet.kinfold.core.app.IosSealer
import ca.gureet.kinfold.core.crypto.toByteArray
import ca.gureet.kinfold.core.crypto.toNSData
import ca.gureet.kinfold.core.wire.encode
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import platform.Foundation.NSData
import platform.Foundation.NSFileManager
import platform.Foundation.NSTemporaryDirectory
import platform.Foundation.NSUUID
import platform.Foundation.create
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** The iOS app's files, which its extensions share from processes of their own. */
class FileStorageTest {
    /** Not a seal: the tests check the files, not the Keychain. */
    private object Plain : IosSealer {
        override fun seal(data: NSData, name: String): NSData = (byteArrayOf(7) + data.toByteArray()).toNSData()

        override fun open(data: NSData, name: String): NSData? = data.toByteArray().takeIf { it.firstOrNull() == 7.toByte() }?.copyOfRange(1, data.length.toInt())?.toNSData()

        override fun hasKey(): Boolean = true
    }

    private fun dir(): String = NSTemporaryDirectory() + "kinfold-test-" + NSUUID().UUIDString

    /**
     * Two storages on one directory, as the app and an extension hold it, never hand out the same
     * number, even when they ask at once: each takes the lock on its own open file, as two
     * processes would.
     */
    @Test
    fun countersAreSharedAndNeverRepeat() {
        val d = dir()
        val app = FileStorage(d, Plain)
        val ext = FileStorage(d, Plain)
        app.write("seq", encode { u64(5UL) })
        val got = runBlocking(Dispatchers.Default) {
            (0 until 8).map { i -> async { (0 until 25).map { (if (i % 2 == 0) app else ext).next("seq", 1UL) } } }.awaitAll().flatten()
        }
        assertEquals((5UL until 205UL).toList(), got.sorted())
        assertContentEquals(encode { u64(205UL) }, ext.read("seq"))
        NSFileManager.defaultManager.removeItemAtPath(d, null)
    }

    @Test
    fun secretsAreSealedAndTheRestIsNot() {
        val d = dir()
        val s = FileStorage(d, Plain)
        s.write("device", byteArrayOf(1, 2))
        s.write("cursor", byteArrayOf(3))
        assertContentEquals(byteArrayOf(1, 2), s.read("device"))
        assertContentEquals(byteArrayOf(7, 1, 2), NSData.create(contentsOfFile = "$d/device")?.toByteArray())
        for (links in listOf("links", "shares")) {
            s.write(links, byteArrayOf(5))
            assertContentEquals(byteArrayOf(7, 5), NSData.create(contentsOfFile = "$d/$links")?.toByteArray())
            assertContentEquals(byteArrayOf(5), s.read(links))
        }
        assertContentEquals(byteArrayOf(3), NSData.create(contentsOfFile = "$d/cursor")?.toByteArray())
        s.append("cursor", byteArrayOf(4))
        assertContentEquals(byteArrayOf(3, 4), s.read("cursor"))
        s.delete("cursor")
        assertNull(s.read("cursor"))
        NSFileManager.defaultManager.removeItemAtPath(d, null)
    }

    /** What the app's replay record gained while an extension ran. */
    @Test
    fun whatTheOtherProcessAddedIsReadAlone() {
        val d = dir()
        val app = FileStorage(d, Plain)
        val ext = FileStorage(d, Plain)
        assertNull(app.readFrom("replay-ab", 0))
        app.append("replay-ab", byteArrayOf(1, 2, 3))
        ext.append("replay-ab", byteArrayOf(4))
        assertContentEquals(byteArrayOf(3, 4), app.readFrom("replay-ab", 2))
        assertContentEquals(byteArrayOf(), app.readFrom("replay-ab", 4))
        assertNull(app.readFrom("replay-ab", 5), "shorter than that")
        NSFileManager.defaultManager.removeItemAtPath(d, null)
    }

    /** Each change counts once, whoever makes it and however, and reading counts for nothing. */
    @Test
    fun everyChangeIsCounted() {
        val d = dir()
        val app = FileStorage(d, Plain)
        val ext = FileStorage.forExtension(d, Plain)
        assertTrue(app.shared)
        assertEquals(0UL, app.version("app-family"))
        app.delete("app-family")
        assertEquals(emptyList<Any?>(), NSFileManager.defaultManager.contentsOfDirectoryAtPath(d, null), "looking leaves nothing behind")
        app.write("app-family", byteArrayOf(1))
        assertEquals(1UL, ext.version("app-family"))
        ext.write("app-family", byteArrayOf(2))
        ext.update("app-family") { it!! + 3 }
        ext.update("app-family") { null }
        assertEquals(3UL, app.version("app-family"), "an update that changes nothing isn't one")
        assertContentEquals(byteArrayOf(2, 3), app.read("app-family"))
        ext.delete("app-family")
        assertEquals(4UL, app.version("app-family"), "one made again later isn't taken for the one before")
        app.append("log-ab", byteArrayOf(1))
        app.next("seq", 1UL)
        assertEquals(listOf(1UL, 1UL, 4UL), listOf("log-ab", "seq", "app-family").map { ext.version(it) })
        NSFileManager.defaultManager.removeItemAtPath(d, null)
    }

    /** What is read and written inside [FileStorage.alone] stays as one step, and the calls inside it don't wait for it. */
    @Test
    fun nobodyChangesAFileThatOneHasToItself() {
        val d = dir()
        val app = FileStorage(d, Plain)
        val ext = FileStorage.forExtension(d, Plain)
        app.write("app-family", byteArrayOf(0))
        runBlocking(Dispatchers.Default) {
            listOf(app, ext).flatMap { s ->
                (0 until 4).map {
                    async {
                        repeat(25) {
                            s.alone("app-family") {
                                val before = s.version("app-family")
                                val n = s.read("app-family")!!.single()
                                s.write("app-family", byteArrayOf((n + 1).toByte()))
                                check(s.version("app-family") == before + 1UL) { "someone else changed it" }
                            }
                            delay(1)
                        }
                    }
                }
            }.awaitAll()
        }
        assertContentEquals(byteArrayOf(200.toByte()), app.read("app-family"))
        assertEquals(201UL, app.version("app-family"))
        // One that fails lets go of the file.
        assertFailsWith<IllegalStateException> { ext.alone("app-family") { error("stopped") } }
        assertEquals(1, app.alone("app-family") { 1 })
        NSFileManager.defaultManager.removeItemAtPath(d, null)
    }

    /** The app keeps the device's keys in memory, so an extension that changed them would only see it undone. */
    @Test
    fun anExtensionLeavesTheDevicesKeysAlone() {
        val d = dir()
        val app = FileStorage(d, Plain)
        val ext = FileStorage.forExtension(d, Plain)
        app.write("device", byteArrayOf(1))
        assertFailsWith<IllegalStateException> { ext.write("device", byteArrayOf(2)) }
        assertContentEquals(byteArrayOf(1), ext.read("device"))
        assertFalse(ext.hasDevice(), "no server yet")
        ext.write("server", byteArrayOf(3))
        assertTrue(ext.hasDevice())
        NSFileManager.defaultManager.removeItemAtPath(d, null)
    }
}
