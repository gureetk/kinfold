// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.app

import ca.gureet.kinfold.core.client.Client
import ca.gureet.kinfold.core.client.ClientException
import ca.gureet.kinfold.core.client.Delivery
import ca.gureet.kinfold.core.envelope.Envelopes
import ca.gureet.kinfold.core.log.CircleState
import ca.gureet.kinfold.core.payload.Json
import ca.gureet.kinfold.core.wire.Base64Url
import ca.gureet.kinfold.core.wire.Bytes

/**
 * A Home Assistant install's owner chose a place for it, and this phone's person hasn't said yet
 * whether it may see them there (PROTOCOL.md §8.2). The apps ask with [owner] and [place] named,
 * and say that the install sees whether they are there, and their name.
 */
data class PresenceAsk(
    val installId: Bytes,
    /** The install's owner, as the family knows them. */
    val owner: String,
    /** Whether it is this person's own install. */
    val ownerIsMe: Boolean,
    /** The place it sits at, by name. */
    val place: String,
)

/** A Home Assistant install this phone's person lets see them, for Settings, each with a way to stop. */
data class PresenceShare(
    val installId: Bytes,
    val owner: String,
    val ownerIsMe: Boolean,
    val place: String,
    /** Whether it gets the person's name too. */
    val withName: Boolean,
)

/** One of this person's own Home Assistant installs: the place it sits at, if they chose one. */
data class MyInstall(
    val installId: Bytes,
    val placeId: Bytes?,
    val place: String?,
    /** Its key ran out more than 30 days ago: the install has stopped, and the person may remove it (§8.2). */
    val keyRanOut: Boolean,
)

/** What the screens show about Home Assistant. */
data class HomeAssistantView(
    /** An install to ask the person about now, if any: one at a time. */
    val ask: PresenceAsk? = null,
    /** The installs the person lets see them. */
    val shares: List<PresenceShare> = emptyList(),
    /** The person's own installs. */
    val mine: List<MyInstall> = emptyList(),
)

/**
 * Home Assistant installs (PROTOCOL.md §8.2 *Home Assistant*): presence devices that learn only
 * whether each person who allows them is at one place, the one the install's owner chose.
 *
 * - **Its place.** The owner picks one of the family's places, which goes to the family in the
 *   owner's `profile`, as `homes`. Each phone keeps the newest choice for each install, and the
 *   owner's other phones send it on in their own profiles.
 * - **Each person decides,** on the phone they share their location from, once it has both the
 *   choice and the place; a teen for themselves. The answer covers the place as it stands, so
 *   moving it, resizing it, deleting it or choosing another asks again. The phone asks about an
 *   install at most once a day, and not again about a place the person said no to as it stands.
 * - **When it goes.** With this phone's own arrival at or departure from that place, right after
 *   the `evt` that tells the family; otherwise with the first circle upload once 15 minutes have
 *   passed since the last `presence` to that install. A `presence` that fails is dropped.
 * - **What it says.** `home` or `away` by the same reckoning as arrivals, with when that began or
 *   when the person allowed it, whichever is later; `unknown` while undecided, paused, sharing
 *   approximately without arrivals, or with location off. Stopping, or a lapse, sends one
 *   `unknown`, at the next moment, and nothing after.
 *
 * What it keeps goes in the sealed `app-presence` file; the log gets only that something was sent.
 */
class HomeAssistant internal constructor(private val f: Family) {
    private var rec = PresenceRecords()
    private val lock = f.records(FILE) { rec = f.files.read(FILE) { PresenceRecords.decode(it) } ?: PresenceRecords() }

    // ---- an install's place ----

    /**
     * Puts one of this person's installs at [placeId], one of the family's places. The family
     * hears of it in this phone's profile, sent now.
     */
    suspend fun setPlace(installId: Bytes, placeId: Bytes) {
        val c = f.client() ?: throw ClientException("this phone isn't set up")
        val id = c.circles().firstOrNull() ?: throw ClientException("this phone isn't in a family")
        val st = c.state(id) ?: throw ClientException("this phone isn't in a family")
        st.device(installId)?.takeIf { it.accountId == c.keys.accountId && it.kind.isPresence }
            ?: throw ClientException("that isn't one of your Home Assistant installs")
        if (f.places.list(c, id, st).none { it.id == placeId }) throw ClientException("that place was deleted")
        lock.withLock {
            rec.homes[Family.b64(installId)] = InstallHome(Family.b64(placeId), f.host.now().toLong())
            rec.dirty = true
            save()
        }
        f.log("home_assistant", "state" to "placed")
        f.maintain("home assistant placed")
        f.refresh()
    }

    /**
     * `homes` for this phone's profile: each of its person's installs that has a place, or null
     * when none has. Entries adopted from the person's other phones go too (§8.2).
     */
    internal suspend fun homesToSend(st: CircleState, me: Bytes): Json.Obj? = lock.withLock {
        val mine = rec.homes.filter { (k, _) -> installOf(st, k)?.accountId == me }
        if (mine.isEmpty()) null else Json.Obj(LinkedHashMap(mine.mapValues { Json.Str(it.value.place) }))
    }

    /** Whether this phone's person chose a place since its last profile went. */
    internal suspend fun profileDue(): Boolean = lock.withLock { rec.dirty }

    internal suspend fun profileSent() = lock.withLock {
        if (rec.dirty) {
            rec.dirty = false
            save()
        }
    }

    /**
     * `homes` from someone's profile (§8.2): taken only for the sender's own installs, and for
     * each install the entry from the profile sent last wins.
     */
    internal suspend fun profile(d: Delivery, st: CircleState?) {
        val homes = (d.payload.fields["homes"] as? Json.Obj)?.fields ?: return
        if (st == null) return
        val at = d.sentAt.toLong()
        lock.withLock {
            var changed = false
            for ((k, v) in homes) {
                val install = Base64Url.decode(k)?.let { Bytes.of(it) } ?: continue
                if (st.device(install)?.takeIf { it.accountId == d.sender.accountId && it.kind.isPresence } == null) continue
                val place = (v as? Json.Str)?.value?.let { Base64Url.decode(it) }?.takeIf { it.size == 8 } ?: continue
                val key = Family.b64(install)
                if ((rec.homes[key]?.at ?: -1) >= at) continue
                rec.homes[key] = InstallHome(Base64Url.encode(place), at)
                changed = true
            }
            if (changed) save()
        }
    }

    /** Puts right what lies ahead of now ([Family.mendTimes]). */
    internal suspend fun mend(m: Mend) = lock.withLock {
        val before = rec.encode()
        for ((k, h) in rec.homes.entries.toList()) rec.homes[k] = h.copy(at = m.atMost(h.at))
        for ((k, c) in rec.consents.entries.toList()) rec.consents[k] = c.copy(at = m.atMost(c.at))
        m.limits(rec.asked)
        if (!before.contentEquals(rec.encode())) save()
    }

    // ---- each person decides ----

    /**
     * The person's answer about [ask]: whether the install may see them at its place as it stands,
     * and if so whether with their name. Either way the phone doesn't ask again about it until the
     * place or the owner's choice changes.
     */
    suspend fun answer(ask: PresenceAsk, allow: Boolean, withName: Boolean = true) {
        val (st, places) = here() ?: return
        val key = Family.b64(ask.installId)
        val now = f.host.now().toLong()
        val answered = lock.withLock {
            val terms = termsOf(st, places, key) ?: return@withLock false
            rec.asked[key] = now
            if (allow) {
                rec.consents[key] = Consent(terms, now, withName)
                rec.declined.remove(key)
            } else {
                rec.declined[key] = terms.key
            }
            save()
            true
        }
        if (!answered) return
        f.log("home_assistant", "state" to if (allow) "allowed" else "declined")
        f.refresh()
    }

    /** Not now: the phone asks again in a day. */
    suspend fun later(ask: PresenceAsk) {
        lock.withLock {
            rec.asked[Family.b64(ask.installId)] = f.host.now().toLong()
            save()
        }
        f.refresh()
    }

    /** Stops [installId] seeing this person: it gets one last `unknown`, at the next moment, and then nothing (§8.2). */
    suspend fun stop(installId: Bytes) {
        val key = Family.b64(installId)
        val stopped = lock.withLock {
            val consent = rec.consents.remove(key) ?: return@withLock false
            rec.owed.add(key)
            rec.declined[key] = consent.terms.key
            save()
            true
        }
        if (!stopped) return
        f.log("home_assistant", "state" to "stopped")
        f.refresh()
    }

    /**
     * What the screens show, and the bookkeeping that goes with the log and the places as they are
     * now: entries for installs that left are forgotten, and a consent whose terms changed lapses
     * (§8.2). [shares] says whether this phone shares its location, so it may ask.
     */
    internal suspend fun view(c: Client, st: CircleState, places: List<Place>, shares: Boolean, nameOf: (Bytes) -> String): HomeAssistantView {
        val me = c.keys.accountId
        val now = f.host.now().toLong()
        val lapsed = ArrayList<String>()
        val view = lock.withLock {
            var changed = false
            val gone = { k: String -> installOf(st, k) == null }
            for (m in listOf(rec.homes, rec.consents, rec.declined, rec.asked, rec.sentAt)) {
                if (m.keys.removeAll { gone(it) }) changed = true
            }
            if (rec.owed.removeAll { gone(it) }) changed = true
            for ((k, consent) in rec.consents.entries.toList()) {
                if (termsOf(st, places, k) == consent.terms) continue
                rec.consents.remove(k)
                rec.owed.add(k)
                lapsed.add(k)
                changed = true
            }
            if (changed) save()

            fun placeName(k: String): String? = rec.homes[k]?.let { h -> places.firstOrNull { Family.b64(it.id) == h.place }?.name }
            val shown = rec.consents.mapNotNull { (k, consent) ->
                val install = installOf(st, k) ?: return@mapNotNull null
                PresenceShare(install.id, nameOf(install.accountId), install.accountId == me, placeName(k) ?: return@mapNotNull null, consent.withName)
            }
            val ask = if (!shares || !c.keys.kind.isPhoneOrTablet) {
                null
            } else {
                rec.homes.keys.sorted().firstNotNullOfOrNull { k ->
                    val terms = termsOf(st, places, k) ?: return@firstNotNullOfOrNull null
                    if (k in rec.consents || rec.declined[k] == terms.key) return@firstNotNullOfOrNull null
                    if (now - (rec.asked[k] ?: Long.MIN_VALUE / 2) < ASK_EVERY_MS) return@firstNotNullOfOrNull null
                    val install = installOf(st, k) ?: return@firstNotNullOfOrNull null
                    PresenceAsk(install.id, nameOf(install.accountId), install.accountId == me, placeName(k) ?: return@firstNotNullOfOrNull null)
                }
            }
            val mine = st.activeDevices().filter { it.kind.isPresence && it.accountId == me }.map { d ->
                val k = Family.b64(d.id)
                val placeId = rec.homes[k]?.place?.takeIf { p -> places.any { Family.b64(it.id) == p } }
                MyInstall(
                    d.id,
                    placeId?.let { Base64Url.decode(it) }?.let { Bytes.of(it) },
                    placeName(k),
                    d.bundle?.let { b -> now - b.notAfter.toLong() > STALE_MS } ?: false,
                )
            }
            HomeAssistantView(ask, shown, mine)
        }
        if (lapsed.isNotEmpty()) f.log("home_assistant", "state" to "lapsed", "installs" to lapsed.size)
        return view
    }

    // ---- when it goes ----

    /**
     * A circle envelope from this phone went up: each install it tells that has had no `presence`
     * for 15 minutes gets one now (§8.2). [sharing] is whether the phone shares its location.
     */
    internal suspend fun uploaded(circleId: Bytes, sharing: Boolean) {
        val c = f.client() ?: return
        if (c.circles().firstOrNull() != circleId) return
        val st = c.state(circleId) ?: return
        if (!c.keys.kind.isPhoneOrTablet) return
        val now = f.host.now().toLong()
        val due = lock.withLock {
            (rec.consents.keys + rec.owed).filter { k ->
                val last = rec.sentAt[k]
                last == null || now - last >= EVERY_MS || now < last
            }.also { keys ->
                if (keys.isEmpty()) return@withLock keys
                keys.forEach { rec.sentAt[it] = now }
                save()
            }
        }
        for (k in due) send(c, circleId, st, k, sharing)
    }

    /** This phone's arrival at or departure from [placeId] went to the family: each install there hears of it now (§8.2). */
    internal suspend fun arrivedOrLeft(c: Client, circleId: Bytes, st: CircleState, placeId: Bytes) {
        val place = Family.b64(placeId)
        val now = f.host.now().toLong()
        val due = lock.withLock {
            rec.consents.filter { (k, consent) -> consent.terms.place == place && rec.homes[k]?.place == place }.keys.toList().also { keys ->
                if (keys.isEmpty()) return@withLock keys
                keys.forEach { rec.sentAt[it] = now }
                save()
            }
        }
        for (k in due) send(c, circleId, st, k, sharing = true)
    }

    private suspend fun send(c: Client, circleId: Bytes, st: CircleState, key: String, sharing: Boolean) {
        val install = installOf(st, key) ?: return
        // An install whose key ran out long ago has stopped; nothing more goes to it (§8.2).
        val bundle = install.bundle ?: return
        if (f.host.now().toLong() - bundle.notAfter.toLong() > STALE_MS) return
        val consent = lock.withLock {
            val consent = rec.consents[key]
            if (rec.owed.remove(key)) save()
            consent
        }
        val payload = if (consent == null) unknown() else presence(consent, sharing)
        val sent = f.attemptSend("telling Home Assistant") {
            c.send(circleId, payload, to = listOf(install.id), ttlS = Envelopes.PRESENCE_TTL_S)
        }
        f.log("home_assistant", "state" to if (sent) "sent" else "not_sent", "last" to (consent == null))
    }

    /** A `presence` for an install the person allowed: where this phone is, by the reckoning of its arrivals. */
    private suspend fun presence(consent: Consent, sharing: Boolean): Json.Obj {
        val placeId = Base64Url.decode(consent.terms.place)?.let { Bytes.of(it) } ?: return unknown()
        val (inside, since) = f.places.fenceOf(placeId)
        val precision = f.teens.sharingNow().precision
        val known = sharing && inside != null && precision != Precision.PAUSED &&
            (precision != Precision.APPROX || f.places.keptWhileApprox())
        val fields = linkedMapOf<String, Json>("t" to Json.Str("presence"))
        if (known) {
            fields["state"] = Json.Str(if (inside == true) "home" else "away")
            fields["ts"] = Json.Num(maxOf(since, consent.at))
        } else {
            fields["state"] = Json.Str("unknown")
        }
        if (consent.withName) f.rec.myName?.let { fields["name"] = Json.Str(it) }
        return Json.Obj(fields)
    }

    private fun unknown(): Json.Obj = Json.Obj(linkedMapOf("t" to Json.Str("presence"), "state" to Json.Str("unknown")))

    // ---- the rest ----

    /** Forgets everything: the phone left the family. */
    internal suspend fun forget() {
        lock.withLock {
            rec = PresenceRecords()
            save()
        }
    }

    private suspend fun here(): Pair<CircleState, List<Place>>? {
        val c = f.client() ?: return null
        val id = c.circles().firstOrNull() ?: return null
        val st = c.state(id) ?: return null
        return st to f.places.list(c, id, st)
    }

    /** The terms an answer about install [key] covers now: its owner's choice of place, and that place as it stands. Under [lock]. */
    private fun termsOf(st: CircleState, places: List<Place>, key: String): Terms? {
        if (installOf(st, key) == null) return null
        val home = rec.homes[key] ?: return null
        val place = places.firstOrNull { Family.b64(it.id) == home.place } ?: return null
        return Terms(home.place, place.latE7, place.lonE7, place.radiusM)
    }

    private fun save() {
        f.host.storage.write(FILE, rec.encode())
    }

    companion object {
        const val FILE = "app-presence"

        /** A `presence` rides with an upload once this long has passed since the last to an install (§8.2). */
        const val EVERY_MS = 900_000L

        /** How often the phone may ask about one install. */
        const val ASK_EVERY_MS = 86_400_000L

        /** An install whose key ran out longer ago than this gets nothing more (§8.2). */
        const val STALE_MS = 30 * 86_400_000L

        /** The active install [key] names in [st], if it is one. */
        internal fun installOf(st: CircleState, key: String) =
            Base64Url.decode(key)?.let { st.device(Bytes.of(it)) }?.takeIf { it.kind.isPresence }
    }
}

/** What an answer covers (§8.2): the place's `id`, centre and radius, as they stood. */
internal data class Terms(val place: String, val latE7: Long, val lonE7: Long, val radiusM: Long) {
    val key: String get() = "$place/$latE7/$lonE7/$radiusM"

    companion object {
        fun of(key: String): Terms? {
            val p = key.split('/')
            if (p.size != 4) return null
            return Terms(p[0], p[1].toLongOrNull() ?: return null, p[2].toLongOrNull() ?: return null, p[3].toLongOrNull() ?: return null)
        }
    }
}

/** An install's place, by the `id` of the place, as the profile sent at [at] gave it. */
internal data class InstallHome(val place: String, val at: Long)

/** The person's yes to an install: the [terms] it covers, when they said it, and whether their name goes too. */
internal data class Consent(val terms: Terms, val at: Long, val withName: Boolean)

/** What [HomeAssistant] keeps, by install, its device ID in base64url. */
internal class PresenceRecords {
    val homes = LinkedHashMap<String, InstallHome>()
    val consents = LinkedHashMap<String, Consent>()

    /** The terms the person said no to, as they stood. */
    val declined = LinkedHashMap<String, String>()

    /** When the phone last asked about each install. */
    val asked = LinkedHashMap<String, Long>()

    /** When the last `presence` went to each install. */
    val sentAt = LinkedHashMap<String, Long>()

    /** Installs owed one last `unknown`. */
    val owed = LinkedHashSet<String>()

    /** This phone's person chose a place that their profile hasn't carried yet. */
    var dirty = false

    fun encode(): ByteArray = Json.Obj(
        linkedMapOf(
            "v" to Json.Num(1),
            "homes" to Json.Obj(LinkedHashMap(homes.mapValues { (_, h) -> Json.Arr(listOf(Json.Str(h.place), Json.Num(h.at))) })),
            "consents" to Json.Obj(
                LinkedHashMap(consents.mapValues { (_, c) -> Json.Arr(listOf(Json.Str(c.terms.key), Json.Num(c.at), Json.Bool(c.withName))) }),
            ),
            "declined" to Json.Obj(LinkedHashMap(declined.mapValues { Json.Str(it.value) })),
            "asked" to Json.Obj(LinkedHashMap(asked.mapValues { Json.Num(it.value) })),
            "sent" to Json.Obj(LinkedHashMap(sentAt.mapValues { Json.Num(it.value) })),
            "owed" to Json.Arr(owed.map { Json.Str(it) }),
            "dirty" to Json.Bool(dirty),
        ),
    ).encode()

    companion object {
        fun decode(data: ByteArray?): PresenceRecords? {
            val o = data?.let { Json.parseObject(it, Json.Limits.MESSAGE) } ?: return null
            val r = PresenceRecords()
            fun fields(name: String) = (o[name] as? Json.Obj)?.fields.orEmpty().filterKeys { Base64Url.decode(it) != null }
            fun num(j: Json?): Long? = (j as? Json.Num)?.value
            fun str(j: Json?): String? = (j as? Json.Str)?.value
            for ((k, v) in fields("homes")) {
                val a = (v as? Json.Arr)?.items ?: continue
                r.homes[k] = InstallHome(str(a.getOrNull(0)) ?: continue, num(a.getOrNull(1)) ?: continue)
            }
            for ((k, v) in fields("consents")) {
                val a = (v as? Json.Arr)?.items ?: continue
                val terms = str(a.getOrNull(0))?.let { Terms.of(it) } ?: continue
                r.consents[k] = Consent(terms, num(a.getOrNull(1)) ?: continue, (a.getOrNull(2) as? Json.Bool)?.value ?: true)
            }
            for ((k, v) in fields("declined")) str(v)?.let { r.declined[k] = it }
            for ((k, v) in fields("asked")) num(v)?.let { r.asked[k] = it }
            for ((k, v) in fields("sent")) num(v)?.let { r.sentAt[k] = it }
            (o["owed"] as? Json.Arr)?.items?.forEach { str(it)?.takeIf { s -> Base64Url.decode(s) != null }?.let { s -> r.owed.add(s) } }
            r.dirty = (o["dirty"] as? Json.Bool)?.value ?: false
            return r
        }
    }
}
