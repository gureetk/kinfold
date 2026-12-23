// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.store

import ca.gureet.kinfold.core.client.StorageDamagedException
import java.io.File
import java.io.IOException
import java.nio.file.Files
import java.security.SecureRandom
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.spec.GCMParameterSpec
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

class AppStorageTest {
    /** The Keystore's AES-GCM, played by the JDK's, with the same file format. */
    private class JdkSealer : Sealer {
        private val key = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()

        override fun seal(plain: ByteArray, aad: ByteArray): ByteArray {
            val iv = ByteArray(Sealer.NONCE).also { SecureRandom().nextBytes(it) }
            val c = Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.ENCRYPT_MODE, key, GCMParameterSpec(Sealer.TAG_BITS, iv)) }
            c.updateAAD(aad)
            return byteArrayOf(Sealer.FORMAT) + iv + c.doFinal(plain)
        }

        override fun open(sealed: ByteArray, aad: ByteArray): ByteArray {
            if (sealed.size < 1 + Sealer.NONCE + Sealer.TAG_BITS / 8 || sealed[0] != Sealer.FORMAT) throw AEADBadTagException("not a sealed file")
            val c = Cipher.getInstance("AES/GCM/NoPadding")
            c.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(Sealer.TAG_BITS, sealed, 1, Sealer.NONCE))
            c.updateAAD(aad)
            return c.doFinal(sealed, 1 + Sealer.NONCE, sealed.size - 1 - Sealer.NONCE)
        }
    }

    @Test
    fun writesAppendsAndDeletes() {
        val dir = Files.createTempDirectory("storage").toFile()
        val s = AppStorage(dir, JdkSealer())
        assertNull(s.read("device"))
        assertFalse(s.hasDevice())
        s.write("device", byteArrayOf(1, 2))
        s.write("device", byteArrayOf(3))
        assertContentEquals(byteArrayOf(3), s.read("device"))
        assertFalse(s.hasDevice(), "keys without a server are what a recovery that stopped left")
        s.write("server", byteArrayOf(4))
        assertTrue(s.hasDevice())
        s.delete("server")
        s.append("replay-ab", byteArrayOf(1))
        s.append("replay-ab", byteArrayOf(2))
        assertContentEquals(byteArrayOf(1, 2), s.read("replay-ab"))
        s.delete("device")
        assertNull(s.read("device"))
        assertEquals(listOf("replay-ab"), dir.list()!!.toList(), "no file is left half-written")
        assertFailsWith<IllegalArgumentException> { s.read("../device") }
    }

    /** As after an update of the phone that lost the Keystore's key: what was sealed under it is known not to open. */
    @Test
    fun knowsWhenTheKeyIsGone() {
        val dir = Files.createTempDirectory("storage").toFile()
        val before = AppStorage(dir, JdkSealer())
        assertTrue(before.keysOpen(), "a phone that was never set up has lost nothing")
        before.write("device", byteArrayOf(1))
        assertTrue(before.keysOpen())
        assertFalse(AppStorage(dir, JdkSealer()).keysOpen())
        before.write("device", byteArrayOf(5))
        assertFalse(before.keysOpen(), "keys in another version's format open, and can't be read")
    }

    @Test
    fun sealsTheSecretFilesOnly() {
        val dir = Files.createTempDirectory("storage").toFile()
        val s = AppStorage(dir, JdkSealer())
        val secret = "the device's keys".encodeToByteArray()
        for (name in listOf("device", "secrets-00ff", "links", "app-family")) {
            s.write(name, secret)
            val onDisk = File(dir, name).readBytes()
            assertFalse(onDisk.toList().windowed(secret.size).any { it == secret.toList() }, "$name is sealed on disk")
            assertContentEquals(secret, s.read(name))
        }
        s.write("cursor", secret)
        assertContentEquals(secret, File(dir, "cursor").readBytes(), "the inbox cursor isn't secret")
        assertFailsWith<IllegalArgumentException> { s.append("secrets-00ff", secret) }
    }

    @Test
    fun readsWhatAFileGained() {
        val dir = Files.createTempDirectory("storage").toFile()
        val s = AppStorage(dir, JdkSealer())
        assertNull(s.readFrom("replay-ab", 0))
        s.append("replay-ab", byteArrayOf(1, 2, 3))
        s.append("replay-ab", byteArrayOf(4))
        assertContentEquals(byteArrayOf(3, 4), s.readFrom("replay-ab", 2))
        assertContentEquals(byteArrayOf(), s.readFrom("replay-ab", 4))
        assertNull(s.readFrom("replay-ab", 5), "shorter than that")
        assertFailsWith<IllegalArgumentException> { s.readFrom("secrets-00ff", 0) }
    }

    @Test
    fun aSealedFileOpensOnlyUnderItsOwnName() {
        val dir = Files.createTempDirectory("storage").toFile()
        val s = AppStorage(dir, JdkSealer())
        s.write("secrets-aa", byteArrayOf(1))
        s.write("secrets-bb", byteArrayOf(2))
        File(dir, "secrets-aa").copyTo(File(dir, "secrets-bb"), overwrite = true)
        assertFailsWith<StorageDamagedException> { s.read("secrets-bb") }
        File(dir, "secrets-aa").writeBytes(byteArrayOf(1, 2, 3))
        assertEquals(3, assertFailsWith<StorageDamagedException> { s.read("secrets-aa") }.bytes)
    }

    /** A damaged file is told apart from a key store that has no answer now, and can be put aside as it is. */
    @Test
    fun aDamagedFileIsMovedUnread() {
        val dir = Files.createTempDirectory("storage").toFile()
        val sealer = JdkSealer()
        val s = AppStorage(dir, sealer)
        s.write("app-family", byteArrayOf(1, 2, 3))
        val file = File(dir, "app-family")
        val whole = file.readBytes()
        val damaged = whole.copyOf().also { it[whole.size / 2] = (it[whole.size / 2] + 1).toByte() }
        file.writeBytes(damaged)
        assertFailsWith<StorageDamagedException> { s.read("app-family") }
        s.move("app-family", "app-family-damaged")
        assertNull(s.read("app-family"))
        assertContentEquals(damaged, File(dir, "app-family-damaged").readBytes())
        s.move("app-family", "app-family-damaged")
        assertContentEquals(damaged, File(dir, "app-family-damaged").readBytes(), "there was nothing to move")

        file.writeBytes(whole)
        val busy = AppStorage(dir, object : Sealer by sealer {
            override fun open(sealed: ByteArray, aad: ByteArray): ByteArray = throw IOException("the key store is busy")
        })
        assertFailsWith<IOException> { busy.read("app-family") }
        assertContentEquals(byteArrayOf(1, 2, 3), s.read("app-family"))
    }
}
