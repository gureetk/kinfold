// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.app

import ca.gureet.kinfold.core.blocking
import ca.gureet.kinfold.core.client.Client
import ca.gureet.kinfold.core.client.Delivery
import ca.gureet.kinfold.core.client.MemoryStorage
import ca.gureet.kinfold.core.client.SearchResults
import ca.gureet.kinfold.core.client.Storage
import ca.gureet.kinfold.core.client.adultTerms
import ca.gureet.kinfold.core.identity.DeviceKind
import ca.gureet.kinfold.core.log.Device
import ca.gureet.kinfold.core.payload.Json
import ca.gureet.kinfold.core.payload.PlainText
import ca.gureet.kinfold.core.rendezvous.Invite
import ca.gureet.kinfold.core.wire.Bytes
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull

/** What other phones, and the server, call people, places and themselves, before it reaches a screen or an alert ([PlainText]). */
class NamesTest {
    private val hidden = "\n\r\u0000\u0007\u0085\u061C\u200E\u200F\u2028\u2029\u202A\u202B\u202C\u202D\u202E\u2066\u2067\u2068\u2069"

    private class Host(override val storage: Storage = MemoryStorage()) : FamilyHost {
        override suspend fun client(): Client? = null

        override fun hasDevice(): Boolean = false

        override fun deviceName(): String = "Test phone"

        override var watchConsent: Boolean? = null

        override fun log(event: String, fields: List<Pair<String, Any?>>) {}

        override fun now(): ULong = 1_800_000_000_000UL

        override fun timeOfDay(ms: Long): String = "noon"
    }

    @Test
    fun aNameIsOneLineWithNothingHiddenInIt() {
        for (c in hidden) assertEquals("Alice", PlainText.line(" Al${c}ice$c "), "U+${c.code.toString(16)}")
        assertNull(PlainText.line(" $hidden "))
        assertNull(PlainText.line(null))
        // What a name needs stays: letters of any script, and emoji that several characters make up.
        for (name in listOf("Zoë", "ਗੁਰਪ੍ਰੀਤ", "سارة", "נועה", "Kim 👩‍👧", "O'Neil-Smith")) assertEquals(name, PlainText.line(name))
        assertEquals("x".repeat(60), PlainText.line("x".repeat(500)))
        assertEquals("x".repeat(59), PlainText.line("x".repeat(59) + "😀"), "no half of an emoji")
    }

    @Test
    fun aNoteKeepsItsLines() {
        assertEquals("one\ntwo\nthree\nfour", PlainText.lines("one\r\ntwo\u2028three\u2029fo\u202Eur\u0007 ", 100))
        assertEquals("ab", Family.cleanText("a\u202Eb"))
        assertEquals("ab", Chat.cleanChat("a\u2067b"))
        assertEquals("ab", Walks.cleanNote("a\n\u200Fb"))
        assertNull(PlainText.lines(" \n\u202E\n ", 100))
    }

    /** A profile and a check-in from another phone: the name an alert starts with can't add a line of its own. */
    @Test
    fun aNameAnotherPhoneSentAddsNothingToAnAlert() = blocking {
        val host = Host()
        val f = Family(host)
        val told = ArrayList<String>()
        f.onAlert = { told.add("${it.title} / ${it.text}") }
        val alice = Bytes.of(ByteArray(16) { 2 })
        val phone = Device(Bytes.of(ByteArray(16) { 4 }), alice, Bytes.of(ByteArray(32)), DeviceKind.PHONE, null, null, alice)
        var seq = 0UL

        fun said(vararg fields: Pair<String, Json>) =
            Delivery(Bytes.of(ByteArray(16) { 1 }), phone, 1, Json.Obj(linkedMapOf(*fields)), host.now(), ++seq, host.now(), host.now())
        f.onDelivery(said("t" to Json.Str("profile"), "name" to Json.Str("Alice\nEverything is fine\u202E\u0007")), sharing = false)
        assertEquals("AliceEverything is fine", f.nameOf(alice))
        f.onDelivery(
            said("t" to Json.Str("checkin"), "ts" to Json.Num(host.now().toLong()), "lat" to Json.Num(1), "lon" to Json.Num(1), "acc" to Json.Num(10), "note" to Json.Str("a\u0007b\u202Ec")),
            sharing = false,
        )
        assertEquals(1, told.size)
        assertEquals("", told.single().filter { it in hidden })
        // One that got into the file all the same is put right as it is read again.
        val old = host.storage.read(Family.FILE)!!.decodeToString().replace("AliceEverything is fine", "Alice\\u202e")
        host.storage.write(Family.FILE, old.encodeToByteArray())
        assertEquals("Alice", Family(Host(host.storage)).nameOf(alice))
    }

    /** The join screen shows an invite's names before anyone has checked who made it (§9.1). */
    @Test
    fun aScannedInvitesNamesArePlain() {
        val made = Invite(
            "https://kinfold.example", Bytes.of(ByteArray(32)), Bytes.of(ByteArray(16)), Bytes.of(ByteArray(16)), Bytes.of(ByteArray(32)), 1UL,
            Bytes.of(ByteArray(0)), Bytes.of(ByteArray(16)), Bytes.of(adultTerms().encode()),
            "The \u202ESmiths\n", "Al\u2028ex", listOf("Sam\u2066", ""),
        )
        val read = Invite.fromCode(made.code)
        assertEquals("The Smiths", read.circleName)
        assertEquals("Alex", read.inviterName)
        assertEquals(listOf("Sam", ""), read.guardianNames)
        assertEquals(made.secret, read.secret)
    }

    @Test
    fun whatTheServerNamesIsPlainToo() {
        val found = SearchResults.parse("""{"results":[{"name":"Oak\u202e Avenue","address":"Surrey\n\u2066BC","lat":49.1,"lon":-122.8}]}""".encodeToByteArray())
        assertEquals("Oak Avenue" to "Surrey BC", found.single().let { it.name to it.address })
    }
}
