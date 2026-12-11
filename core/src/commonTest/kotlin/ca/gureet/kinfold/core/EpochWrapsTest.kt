// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core

import ca.gureet.kinfold.core.client.EpochWraps
import ca.gureet.kinfold.core.crypto.DeviceKey
import ca.gureet.kinfold.core.crypto.Primitives
import ca.gureet.kinfold.core.log.Body
import ca.gureet.kinfold.core.log.Details
import ca.gureet.kinfold.core.log.EntryType
import ca.gureet.kinfold.core.log.LogEntry
import ca.gureet.kinfold.core.log.MemberLog
import ca.gureet.kinfold.core.log.Outcome
import ca.gureet.kinfold.core.log.Result
import ca.gureet.kinfold.core.wire.Bytes
import ca.gureet.kinfold.core.wire.hexBytes
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertTrue

/**
 * Epoch wraps (PROTOCOL.md §5.6): every device the vectors' new epochs are wrapped to opens its
 * wrap to the vectors' secret with its own keys, and nobody else finds one; and wraps this client
 * seals cover what §6.4 requires, so the log takes them.
 */
class EpochWrapsTest {
    private val crypto = platformCrypto()
    private val p = Primitives(crypto)
    private val log = Vectors.group("log")
    private val entries = log.list("entries")
    private val secrets: Map<Long, ByteArray> =
        log.getAsJsonObject("epoch_secrets").entrySet().associate { it.key.toLong() to hexBytes(it.value.asString) }

    /** Each of the vectors' receiving devices: its ID, and its encryption keys by key ID. */
    private suspend fun devices(): Map<Bytes, Map<Bytes, DeviceKey>> {
        val out = LinkedHashMap<Bytes, Map<Bytes, DeviceKey>>()
        for ((_, identity) in Vectors.group("identities").entrySet()) {
            for ((_, d) in identity.asJsonObject.getAsJsonObject("devices").entrySet()) {
                val deks = d.asJsonObject.list("deks")
                if (deks.isEmpty()) continue
                out[Bytes.of(d.asJsonObject.hex("device_id"))] = deks.associate { Bytes.of(it.hex("key_id")) to deviceKey(crypto, it) }
            }
        }
        return out
    }

    private fun wrapsOf(raw: ByteArray) = LogEntry.parse(raw).let { e ->
        when (val b = Body.parse(EntryType.of(e.header.typeCode)!!, e.body)) {
            is Body.RemoveMember -> b.wraps
            is Body.RemoveDevice -> b.wraps
            is Body.Rekey -> b.wraps
            else -> emptyList()
        }
    }

    @Test
    fun theVectorsWrapsOpen() = sync {
        val devices = devices()
        val starts = entries.filter { it.has("new_epoch") }
        assertEquals(listOf(7, 10), starts.map { it.int("seq") })
        for (e in starts) {
            val raw = e.hex("raw")
            val secret = e.hex("new_epoch_secret")
            val wraps = wrapsOf(raw)
            assertTrue(wraps.isNotEmpty())
            var opened = 0
            for ((id, keys) in devices) {
                when (val o = EpochWraps.open(p, raw, id, keys)) {
                    is EpochWraps.Opened.Secret -> {
                        assertContentEquals(secret, o.secret, "entry ${e.int("seq")}, device ${id.hex}")
                        opened++
                    }
                    EpochWraps.Opened.NotARecipient -> assertTrue(wraps.none { it.recipient == id }, "device ${id.hex} has a wrap")
                    EpochWraps.Opened.Failed -> error("device ${id.hex}'s wrap in entry ${e.int("seq")} didn't open")
                }
            }
            assertEquals(wraps.size, opened, "every wrap opens for its own device")

            // A recipient without the key its wrap names, or with another key under that ID, is locked out.
            val w = wraps.first()
            assertEquals(EpochWraps.Opened.Failed, EpochWraps.open(p, raw, w.recipient, emptyMap()))
            val other = devices.entries.first { it.key != w.recipient }.value.values.first()
            assertEquals(EpochWraps.Opened.Failed, EpochWraps.open(p, raw, w.recipient, mapOf(w.keyId to other)))
        }
        // Entries that start no epoch carry no wraps for anyone.
        val (id, keys) = devices.entries.first()
        assertEquals(EpochWraps.Opened.NotARecipient, EpochWraps.open(p, entries[8].hex("raw"), id, keys))
    }

    @Test
    fun wrapsThisClientSealsAreTaken() = sync {
        // Entry 7 again, Jordan's phone removing the tablet, with a new secret this client wraps.
        val before = MemberLog.replay(p, entries.take(7).map { it.hex("raw") }, secrets).first
        val old = LogEntry.parse(entries[7].hex("raw"))
        val target = (Body.parse(EntryType.REMOVE_DEVICE, old.body) as Body.RemoveDevice).deviceId
        val secret = p.random(32)
        val wraps = EpochWraps.seal(p, before, old.header, before.receivingDevices().filter { it.id != target }, secret)
        val body = Body.RemoveDevice(target, Details.epochCommit(p, 1, secret), wraps)
        val jordanPhone = Vectors.group("identities").getAsJsonObject("jordan").getAsJsonObject("devices").getAsJsonObject("phone")
        val raw = LogEntry.build(p, crypto.ed25519(jordanPhone.hex("dsk_seed")), old.header, body.encode())

        val applied = assertIs<Outcome.Applied>(MemberLog.apply(p, before, raw, secrets))
        assertEquals(Result.ACCEPTED, applied.result)
        assertEquals(1L, applied.state.epoch)
        assertEquals(Details.epochCommit(p, 1, secret), applied.state.commits[1])
        // Each device that stays opens the secret with its own keys.
        val devices = devices()
        for (d in applied.state.receivingDevices()) {
            val opened = assertIs<EpochWraps.Opened.Secret>(EpochWraps.open(p, raw, d.id, devices.getValue(d.id)))
            assertContentEquals(secret, opened.secret)
        }

        // Leaving a device out, or wrapping to one that goes, breaks the log.
        for (bad in listOf(wraps.drop(1), EpochWraps.seal(p, before, old.header, before.receivingDevices(), secret))) {
            val r = LogEntry.build(p, crypto.ed25519(jordanPhone.hex("dsk_seed")), old.header, Body.RemoveDevice(target, body.epochCommit, bad).encode())
            assertEquals("bad_wraps", assertIs<Outcome.Fatal>(MemberLog.apply(p, before, r, secrets)).reason.code)
        }
    }

    /**
     * The post-quantum log's new epochs (§17): each wrap has the suite its author and recipient
     * call for, and opens to the secret. A platform without X-Wing skips the suite 0x0002 wraps.
     */
    @Test
    fun postQuantumWraps() = sync {
        val pq = Vectors.group("post_quantum").getAsJsonObject("log")
        val pqEntries = pq.list("entries")
        val pqSecrets = pq.getAsJsonObject("epoch_secrets").entrySet().associate { it.key.toLong() to hexBytes(it.value.asString) }
        val devices = devices()
        val starts = pqEntries.filter { it.has("new_epoch") }
        assertEquals(listOf(2, 8, 10, 12, 14), starts.map { it.int("seq") })
        val suites = mutableSetOf<Int>()
        for (e in starts) {
            val seq = e.int("seq")
            val raw = e.hex("raw")
            val before = MemberLog.replay(p, pqEntries.take(seq).map { it.hex("raw") }, pqSecrets).first
            val authorPq = before.authorPq(checkNotNull(before.device(LogEntry.parse(raw).header.author)))
            for (w in wrapsOf(raw)) {
                val receiver = checkNotNull(before.device(w.recipient))
                assertEquals(Protocol.wrapSuite(authorPq, receiver.pq), w.suite, "entry $seq, device ${w.recipient.hex}: the suite")
                suites += w.suite
                if (w.suite == Protocol.SUITE_XWING && !p.hasXWing) continue
                val opened = EpochWraps.open(p, raw, w.recipient, devices.getValue(w.recipient))
                assertContentEquals(e.hex("new_epoch_secret"), assertIs<EpochWraps.Opened.Secret>(opened, "entry $seq, device ${w.recipient.hex}").secret)
            }
        }
        assertEquals(setOf(Protocol.SUITE, Protocol.SUITE_XWING), suites, "both suites, side by side in entry 8")
    }
}
