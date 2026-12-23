// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.app

import ca.gureet.kinfold.core.blocking
import ca.gureet.kinfold.core.client.Client
import ca.gureet.kinfold.core.client.Delivery
import ca.gureet.kinfold.core.client.MemoryStorage
import ca.gureet.kinfold.core.client.Names
import ca.gureet.kinfold.core.client.Storage
import ca.gureet.kinfold.core.client.StorageDamagedException
import ca.gureet.kinfold.core.client.StorageKeyException
import ca.gureet.kinfold.core.identity.DeviceKind
import ca.gureet.kinfold.core.log.Device
import ca.gureet.kinfold.core.payload.Json
import ca.gureet.kinfold.core.wire.Bytes
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** Files of the app's records that can't be read back: kept aside, and their person told, never lost without a word. */
class KeptFilesTest {
    /** Sealed files as the platforms keep them: one in [broken] is there and doesn't open. */
    private class Sealed(val under: MemoryStorage = MemoryStorage()) : Storage by under {
        val broken = HashSet<String>()
        var keyGone = false

        override fun read(name: String): ByteArray? = under.read(name)?.also {
            if (keyGone) throw StorageKeyException(name)
            if (name in broken) throw StorageDamagedException(name, it.size)
        }

        override fun write(name: String, data: ByteArray) {
            broken.remove(name)
            under.write(name, data)
        }

        override fun move(name: String, to: String) {
            if (broken.remove(name)) broken.add(to) else broken.remove(to)
            under.move(name, to)
        }
    }

    private class Host(override val storage: Storage) : FamilyHost {
        val lines = ArrayList<String>()

        override suspend fun client(): Client? = null

        override fun hasDevice(): Boolean = false

        override fun deviceName(): String = "Test phone"

        override var watchConsent: Boolean? = null

        override fun log(event: String, fields: List<Pair<String, Any?>>) {
            lines.add(LogLines.format(0UL, event, fields))
        }

        override fun now(): ULong = NOW.toULong()

        override fun timeOfDay(ms: Long): String = "noon"
    }

    private val alice = Bytes.of(ByteArray(16) { 2 })
    private val alicePhone = Device(Bytes.of(ByteArray(16) { 3 }), alice, Bytes.of(ByteArray(32)), DeviceKind.PHONE, null, null, alice)
    private var seq = 0UL

    private suspend fun Family.gets(vararg fields: Pair<String, Json>) =
        onDelivery(Delivery(Bytes.of(ByteArray(16) { 1 }), alicePhone, 0, Json.Obj(linkedMapOf(*fields)), host.now(), ++seq, host.now(), host.now()), sharing = false)

    private suspend fun Family.isHeard() = gets("t" to Json.Str("profile"), "name" to Json.Str("Alice"))

    /** Every record the app keeps in a file of its own. */
    private val files = listOf(
        Family.FILE, Chat.FILE, ChatFiles.OLDER, Walks.FILE, Places.FILE, Drives.FILE, ArrivalChecks.FILE,
        CheckInAsks.FILE, HomeAssistant.FILE, EmergencyContacts.FILE, CrashDetection.FILE, Owed.FILE,
    )

    @Test
    fun aRecordThatCantBeReadIsPutAsideAndSaid() = blocking {
        for (file in files) for (seal in listOf(true, false)) {
            val storage = Sealed()
            val held = "{\"v\":1,\"half\":".encodeToByteArray()
            storage.write(file, held)
            if (seal) storage.broken.add(file)
            val host = Host(storage)
            val family = Family(host)
            assertNull(storage.under.read(file), "$file is out of the way")
            assertContentEquals(held, storage.under.read(file + KeptFiles.ASIDE), "$file is kept as it was")
            assertTrue(host.lines.any { "\"$file\"" in it && "\"bytes\":${held.size}" in it }, "the log says so: ${host.lines}")

            family.isHeard()
            family.isHeard()
            val told = family.ui.value.alerts.filter { it.kind == AlertKind.DAMAGED }
            assertEquals(listOf(DamageWords.text(listOf(file))), told.map { it.text }, "$file, once")

            // What starts afresh works, and the next start finds nothing wrong.
            family.flush()
            val lines = Host(storage).also { Family(it) }.lines
            assertTrue(lines.none { "damaged" in it }, "$lines")
        }
        assertEquals(files.size - 1, files.map { DamageWords.text(listOf(it)) }.toSet().size, "each says what it means, and the chat's two the same")
    }

    @Test
    fun whatTheSameFileHeldBeforeIsReplaced() {
        val storage = Sealed()
        for (n in 1..2) {
            storage.write(Walks.FILE, "damage $n".encodeToByteArray())
            Family(Host(storage))
        }
        assertEquals("damage 2", storage.read(Walks.FILE + KeptFiles.ASIDE)?.decodeToString())
    }

    /**
     * With the storage key gone, or another in its place, nothing opens, the device's own keys
     * neither. No file is at fault, and none is moved. The app starts all the same, to ask its
     * person to start again, and what needs a record fails instead of writing an empty one over it.
     */
    @Test
    fun withoutTheStorageKeyTheAppStartsAndNothingIsMoved() = blocking {
        val names = listOf(Names.DEVICE, Family.FILE, Chat.FILE, Owed.FILE)
        for (another in listOf(false, true)) {
            val storage = Sealed()
            for (name in names) {
                storage.write(name, byteArrayOf(1))
                if (another) storage.broken.add(name)
            }
            storage.keyGone = !another
            val family = Family(Host(storage))
            assertEquals(emptyList(), family.ui.value.people)
            assertFailsWith<StorageKeyException> { family.lock.withLock { } }
            assertFailsWith<StorageKeyException> { family.refresh() }
            for (name in names) assertContentEquals(byteArrayOf(1), storage.under.read(name), name)
        }
    }

    @Test
    fun aDayThatCantBeReadStartsAfresh() = blocking {
        val storage = Sealed()
        val name = History.nameOf(alice.hex, NOW / History.DAY_MS)
        fun loc(ts: Long) = arrayOf("t" to Json.Str("loc"), "ts" to Json.Num(ts), "lat" to Json.Num(1), "lon" to Json.Num(2), "acc" to Json.Num(3))
        Family(Host(storage)).run {
            gets(*loc(NOW - 2_000))
            flush()
        }
        storage.broken.add(name)
        val family = Family(Host(storage))
        family.gets(*loc(NOW - 1_000))
        family.flush()
        family.isHeard()
        assertEquals(1, family.ui.value.alerts.count { it.kind == AlertKind.DAMAGED })
        assertEquals(listOf(NOW - 1_000), History(storage) { NOW }.points(alice.hex, 0, Long.MAX_VALUE).map { it.ts })
    }

    /** The list of the day files is lost, and the days are not: they are found again, so that they go once they are too old. */
    @Test
    fun daysWhoseListIsLostAreFoundAgain() = blocking {
        val storage = Sealed()
        var t = NOW
        val points = listOf(t - 20 * History.DAY_MS, t).map { Point(it, 1, 2, 3, false) }
        History(storage) { t }.run {
            add(alice.hex, points)
            flush()
        }
        storage.broken.add(History.INDEX)
        val history = History(storage) { t }
        assertEquals(emptyList(), history.points(alice.hex, 0, Long.MAX_VALUE))
        history.findLost(listOf(alice.hex))
        assertEquals(points, history.points(alice.hex, 0, Long.MAX_VALUE))
        t += 15 * History.DAY_MS
        assertEquals(1, history.prune { 30 })
        assertNull(storage.under.read(History.nameOf(alice.hex, NOW / History.DAY_MS - 20)))
    }

    private companion object {
        const val NOW = 1_800_000_000_000L
    }
}
