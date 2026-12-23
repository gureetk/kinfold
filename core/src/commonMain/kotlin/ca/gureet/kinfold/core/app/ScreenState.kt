// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.app

import ca.gureet.kinfold.core.client.Client
import ca.gureet.kinfold.core.client.KitLeft
import ca.gureet.kinfold.core.client.PendingInvite
import ca.gureet.kinfold.core.client.PostQuantum
import ca.gureet.kinfold.core.client.kitIsOld
import ca.gureet.kinfold.core.client.kitLeft
import ca.gureet.kinfold.core.client.olderDevicesUntil
import ca.gureet.kinfold.core.client.olderNeedsAdmin
import ca.gureet.kinfold.core.client.onlyPresenceWithoutPostQuantum
import ca.gureet.kinfold.core.client.requiresPostQuantum
import ca.gureet.kinfold.core.client.stillIn
import ca.gureet.kinfold.core.client.waitingFor
import ca.gureet.kinfold.core.client.withoutPostQuantum
import ca.gureet.kinfold.core.client.withoutPresence
import ca.gureet.kinfold.core.log.CircleState
import ca.gureet.kinfold.core.log.Member
import ca.gureet.kinfold.core.log.Options
import ca.gureet.kinfold.core.log.Role
import ca.gureet.kinfold.core.log.Window
import ca.gureet.kinfold.core.payload.PlainText
import ca.gureet.kinfold.core.wire.Base64Url
import ca.gureet.kinfold.core.wire.Bytes
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlin.concurrent.Volatile
import kotlin.math.abs

/** What the screens show. */
data class FamilyState(
    val setUp: Boolean = false,
    val circleId: Bytes? = null,
    val circleName: String? = null,
    val myName: String? = null,
    val people: List<Person> = emptyList(),
    val invite: PendingInvite? = null,
    val asks: List<Ask> = emptyList(),
    val liveAsks: List<LiveAsk> = emptyList(),
    /** Who this phone lets know when it goes quiet, by account. */
    val watchers: List<Bytes> = emptyList(),
    /** The alerts list (plan §10), newest first, and how many the person hasn't seen yet. */
    val alerts: List<Alert> = emptyList(),
    val unseenAlerts: Int = 0,
    /** How precisely this phone shares now (§8.3, §8.4), and whether the person may choose freely: adults may; a teen within their rules ([teen]). */
    val precision: Precision = Precision.EXACT,
    val canChoosePrecision: Boolean = true,
    /** This phone's person's teen settings and asks, if they are a teen. */
    val teen: TeenView? = null,
    /** As a guardian: the teens' asks waiting for an answer, oldest first (§8.4). */
    val pauseAsks: List<PauseAsk> = emptyList(),
    /** When this phone's own SOS started, while it lasts, and whether the server has its start. */
    val mySos: Long? = null,
    val mySosSent: Boolean = false,

    /** Whether the server has the start of this phone's SOS and woke nobody's phone for it: those that are asleep may not have rung ([Client.send]). */
    val mySosUnwoken: Boolean = false,

    /** Whether this phone doesn't know where it is during its SOS, so that neither does the family. */
    val mySosNoPlace: Boolean = false,

    /** Whether this phone's SOS ended and the family hasn't been told yet: to them it still goes on ([Owed]). */
    val mySosEndOwed: Boolean = false,
    /** This phone's open share links, oldest first, and what their screen says about them all ([LinkWords.notes]). */
    val links: List<SharedLink> = emptyList(),
    val linkNotes: List<String> = emptyList(),
    /** How many days this phone keeps the family's history, and whether the person may choose: a teen's guardians decide (§5.5 `history_days`). */
    val historyDays: Int = History.DEFAULT_DAYS,
    val canChooseHistory: Boolean = true,
    /** This person's devices in the family, this phone first (§6.4). */
    val myDevices: List<MyDevice> = emptyList(),
    /** Whether notifications leave out names, places and notes (plan §10, lock-screen privacy); the alerts list keeps them. */
    val hideNames: Boolean = false,
    /** How distances and speeds read (plan §11). */
    val units: Units = Units.METRIC,
    /** An adult's own schedule ([Schedules]): its windows and the zone they're read in. */
    val schedule: List<Window> = emptyList(),
    val scheduleTz: String = "",
    /** When the window of the schedule that decides how this phone shares now ends; null while none does. */
    val scheduledUntil: Long? = null,
    /**
     * This phone's own latest position, for what it sends or saves as where the person is: never
     * another of their devices', which may be somewhere else.
     */
    val myPosition: Seen? = null,
    /** Whether this person may leave now: not while they are the only admin and others stay (§6.4 `last_admin`). */
    val canLeave: Boolean = true,
    /** Whether the family allows web browsers as devices (§16.7), which its admins choose. */
    val webDevices: Boolean = false,
    /** Whether the family lets Home Assistant installs in (§16.7), which its admins choose. */
    val homeAssistant: Boolean = false,
    /** While it doesn't: those whose devices need a newer Kinfold before it can (§4.7), by name. */
    val homeAssistantWaitsFor: List<String> = emptyList(),
    /** Whether the family's server takes Home Assistant installs at all, which its operator chooses (API.md). */
    val serverTakesHomeAssistant: Boolean = false,
    /** Where this phone stands with post-quantum encryption (PROTOCOL.md §4.4); null before it is set up. Words for it are in [PostQuantumWords]. */
    val postQuantum: PostQuantum? = null,
    /** Whether the family requires post-quantum encryption (§16.7), which an admin's phone sets once every device can use it. */
    val requiresPostQuantum: Boolean = false,
    /** While it doesn't: those with a device that can't use it yet, by name. */
    val postQuantumWaitsFor: List<String> = emptyList(),
    /** Whether each of those devices is a Home Assistant install, which is sent only whether people are at one place (§4.7). */
    val postQuantumWaitsForPresence: Boolean = false,
    /**
     * Whether a device that can't use post-quantum encryption is added only if an admin allows
     * it, and never by a recovery kit ([olderNeedsAdmin], §16.7): the family requires it, or
     * every device in it uses it and no day for older devices is under way.
     */
    val olderNeedsAdmin: Boolean = false,
    /**
     * While an admin has let in devices that can't use it (§16.7): when that day ends, in ms. Until
     * then anyone in the family can add one, and admins' phones don't make the family require it.
     */
    val olderDevicesUntil: Long? = null,
    /**
     * Whether this person can end that day now ([Family.requirePostQuantumNow]): they are an admin,
     * every device in the family can use post-quantum encryption, and so can this phone.
     */
    val canRequireNow: Boolean = false,
    /**
     * Whether the family's server mints registration tokens with invites (`member_tokens`, API.md
     * §9). An invite made without one on such a server is past the day's tokens for this account.
     */
    val serverMintsTokens: Boolean = false,
    /** Home Assistant: an install to ask this person about, those that see them, and their own ([HomeAssistant]). */
    val presence: HomeAssistantView = HomeAssistantView(),
    /** The family's places, by name (§8.2 `place`). */
    val places: List<Place> = emptyList(),
    /** Whether this phone tells the family when its person arrives at a place or leaves, and whether the person may choose: a teen's always does. */
    val placeArrivals: Boolean = true,
    val canChoosePlaceArrivals: Boolean = true,
    /** Whether it does so while sharing approximately too (§8.3). */
    val placeArrivalsWhileApprox: Boolean = false,
    /** The family's chat, oldest first, and how many messages from others are unread ([Chat]). */
    val chat: List<ChatMessage> = emptyList(),
    val chatUnread: Int = 0,
    /** Whether the family's server offers address search (API.md §13). */
    val canSearch: Boolean = false,
    /** This phone's drives and those shared with it, newest first. */
    val drives: List<DriveCard> = emptyList(),
    /** How this phone shares its drives. */
    val driveSharing: DriveSharing = DriveSharing(),
    /** A drive is under way on this phone: the apps listen to the motion sensor and the screen while it is. */
    val driving: Boolean = false,
    /** This person's own safe walk while it is under way: the phone shares exactly, and the engine never stops. */
    val myWalk: WalkView? = null,
    /** The family's safe walks this phone follows, the soonest due first. */
    val walks: List<WalkView> = emptyList(),
    /** Those in the family whose phones don't follow safe walks, so won't alert if a walker is late (§8.2). */
    val walkUnfollowed: List<String> = emptyList(),
    /** This phone's "not there by" checks ([ArrivalChecks]), by person and time. */
    val arrivalChecks: List<ArrivalCheck> = emptyList(),
    /** The person's emergency contacts outside the family ([EmergencyContacts]), in the order they were added. */
    val emergencyContacts: List<EmergencyContact> = emptyList(),
    /** Whether the person turned crash detection on ([CrashDetection]), and while it counts down to an SOS, when that starts. */
    val crashDetection: Boolean = false,
    val crashUntil: Long? = null,
    /** What this phone means to check, and when ([Deadline]), the soonest first. */
    val deadlines: List<Deadline> = emptyList(),
    /**
     * While the server seems to show this phone another history of the family than a member's
     * (PROTOCOL.md §7.7): whose device, such as "Alex's phone". This phone sends nothing to the
     * family meanwhile; [Family.sendAgain] lets it, once the person has checked.
     */
    val forkedBy: String? = null,
    /**
     * Whether the server is serving this phone less of the family's log than it served before
     * (PROTOCOL.md §6.7): a rollback, or a server restored from an old backup. This phone sends
     * nothing to the family until the server serves the rest.
     */
    val cutBack: Boolean = false,
    /**
     * Whether the server's log of the family has branched from the one this phone checked
     * (PROTOCOL.md §6.7): a server restored from a backup that took new changes in place of
     * those it lost, or one showing this phone another history. This phone sends nothing to the
     * family until the server serves its history again.
     */
    val branched: Boolean = false,
    /**
     * While this phone, recovered with a kit, waits for its family to confirm the list of people
     * and devices the server gave it (PROTOCOL.md §10.4): whom it waits for. It sends the family
     * nothing but an SOS meanwhile, so this is not one of the reasons in [stopped];
     * [Family.sendAnyway] ends the wait, once the person has checked.
     */
    val waiting: Waiting? = null,
    /** Whether the person's recovery kit is due for replacing (§10.4, [Client.kitIsOld]). */
    val kitOld: Boolean = false,
    /** What is left of a recovery kit this phone began and nobody said they have; [KitWords.left] says it. */
    val kitLeft: KitLeft? = null,
) {
    /** Whether this phone has stopped sending to the family, an SOS included: [forkedBy], [cutBack] or [branched]. */
    val stopped: Boolean get() = forkedBy != null || cutBack || branched

    /** Whose safety code (PROTOCOL.md §11) [alert] asks to compare, while they are in the family: the alert leads there. */
    fun toCompare(alert: Alert): Person? {
        if (alert.kind != AlertKind.SAFETY_CODE && alert.kind != AlertKind.OLD_KEY) return null
        return people.firstOrNull { it.accountId == alert.account && !it.isMe }
    }
}

/** What the screens call each person: this phone's own by the name they gave themselves, everyone else by the name in their profile. */
internal data class ScreenNames(val me: Bytes, val myName: String?, val names: Map<String, String>) : (Bytes) -> String {
    override fun invoke(account: Bytes): String = if (account == me) myName ?: "You" else names[Family.b64(account)] ?: "Someone"
}

/** What was last worked out, kept while what it was made from stays the same. Its owner's lock guards it. */
internal class Remembered<T : Any> {
    private var from: Any? = null
    private var made: T? = null

    fun of(from: Any, make: () -> T): T {
        made?.takeIf { this.from == from }?.let { return it }
        return make().also {
            this.from = from
            made = it
        }
    }

    fun forget() {
        from = null
        made = null
    }
}

/**
 * Keeps [ui], what the screens show, in step with the circle's verified log and [f]'s records:
 * whatever changes one of them calls [refresh] afterwards.
 */
internal class ScreenState(private val f: Family) {
    private val state = MutableStateFlow(FamilyState(setUp = f.host.hasDevice(), myName = f.rec.myName, historyDays = f.rec.historyDays))
    val ui: StateFlow<FamilyState> get() = state

    /** Held by the one refresh that runs. */
    private val running = Mutex()

    /** How many refreshes have begun, and the number of the last that finished. Both change only under [running]. */
    @Volatile
    var begun = 0L
        private set
    private var finished = 0L

    /** Whether something changed that no refresh has shown yet ([later]). */
    @Volatile
    private var owed = false

    /** The invite whose code is on the screen, or null for none. */
    fun showInvite(pending: PendingInvite?) = state.update { it.copy(invite = pending) }

    /** Those who wait to be let in. */
    fun showAsks(asks: List<Ask>) = state.update { it.copy(asks = asks) }

    /** Nobody waits on [pending] any more, and its code shows no longer. */
    fun answered(pending: PendingInvite) = state.update { s ->
        s.copy(asks = s.asks.filter { it.pending.inviteId != pending.inviteId }, invite = null)
    }

    /**
     * Works out [ui] anew. On return it shows whatever the caller changed before the call: one
     * refresh runs at a time, and those who call during it share the one that comes next.
     */
    suspend fun refresh() {
        val before = begun
        running.withLock {
            if (finished > before) return
            val number = begun + 1
            begun = number
            val putOff = owed
            owed = false
            try {
                workOut()
                finished = number
            } finally {
                // One that was cut short has shown nothing.
                if (putOff && finished != number) later()
            }
        }
    }

    /** As [refresh], but soon rather than now: what waited for a phone comes in message after message, and one refresh shows many. */
    fun later() {
        if (owed) return
        owed = true
        f.background.launch {
            delay(LATER_MS)
            f.attempt("showing what came in") { settle() }
        }
    }

    /** Shows what [later] put off, if anything. */
    suspend fun settle() {
        if (owed) refresh()
    }

    /**
     * Everything is worked out before any of it is set, and nothing of the state is read for it:
     * what changes meanwhile by another way, as the invite and those who ask to join do, stays.
     */
    private suspend fun workOut() {
        val next = f.client()?.let { of(it) } ?: return withoutClient()
        state.update { next.copy(invite = it.invite, asks = it.asks) }
    }

    /** Before the phone is set up there is no family, only what the person chose and did themselves. */
    private suspend fun withoutClient() {
        val setUp = f.host.hasDevice()
        val endOwed = f.owed.owes(Owed.SOS)
        val own = f.lock.withLock { ownChoices(FamilyState(), f.adultSharing(f.host.now().toLong())) }
        state.update {
            it.copy(
                setUp = setUp,
                myName = own.myName,
                alerts = own.alerts,
                unseenAlerts = own.unseenAlerts,
                precision = own.precision,
                mySos = own.mySos,
                mySosSent = own.mySosSent,
                mySosUnwoken = own.mySosUnwoken,
                mySosNoPlace = own.mySosNoPlace,
                mySosEndOwed = endOwed,
                historyDays = own.historyDays,
                hideNames = own.hideNames,
                units = own.units,
                schedule = own.schedule,
                scheduleTz = own.scheduleTz,
                scheduledUntil = own.scheduledUntil,
            )
        }
    }

    /** [s] with what the family's record holds of this phone's own person, who shares as [sharing] says. Under the record's lock. */
    private fun ownChoices(s: FamilyState, sharing: TeenRules.Effective): FamilyState {
        val rec = f.rec
        return s.copy(
            myName = rec.myName,
            alerts = rec.alerts.toList().asReversed(),
            unseenAlerts = rec.alerts.count { it.id > rec.alertsSeen },
            precision = sharing.precision,
            mySos = rec.mySos?.startedAt,
            mySosSent = rec.mySos?.delivered == true,
            mySosUnwoken = rec.mySos?.let { it.delivered && !it.woken } == true,
            mySosNoPlace = rec.mySos?.let { it.last == null } == true,
            historyDays = rec.historyDays,
            hideNames = rec.hideNames,
            units = rec.units,
            schedule = rec.schedule,
            scheduleTz = rec.scheduleTz,
            scheduledUntil = sharing.until,
        )
    }

    /** The whole state of a phone that is set up: what the log says ([ofLog]), what the family's record holds ([ofRecord]), then the parts that keep records of their own. */
    private suspend fun of(c: Client): FamilyState {
        val id = if (f.joining) null else c.circles().firstOrNull()
        val st = id?.let { c.state(it) }
        val me = c.keys.accountId
        val now = f.host.now().toLong()
        val forkedDevice = id?.let { c.forkedBy(it) }
        val asks = if (st != null) f.checkInAsks.view(st, me, now) else emptyMap()
        // A teen's phone shares as their rules allow, which can change with the clock alone.
        val exactly = f.walks.sharingExactly(f.moment())
        val leaving = c.stillIn(id)
        val (names, own) = f.lock.withLock {
            ScreenNames(me, f.rec.myName, f.rec.names.toMap()) to ofRecord(c, st, now, exactly, asks, leaving, forked = forkedDevice != null)
        }
        val places = if (id != null && st != null) f.places.list(c, id, st) else emptyList()
        return ofParts(ofLog(own, c, id, st, forkedDevice, names), c, st, places, names)
    }

    /** What the family's record holds: the people, where they are, the alerts, and what the person chose. Under its lock. */
    private fun ofRecord(
        c: Client,
        st: CircleState?,
        now: Long,
        exactly: Boolean,
        asks: Map<String, CheckInAsk>,
        leaving: Set<Bytes>,
        forked: Boolean,
    ): FamilyState {
        val rec = f.rec
        val me = c.keys.accountId
        val thisPhone = c.keys.deviceId
        val mine = st?.members?.get(me)
        val teen = mine?.role == Role.TEEN
        if (st != null) {
            f.forgetGoneDevices(st)
            f.trimDrivingAlerts(st, me)
        }
        if (!forked && rec.forkTold.isNotEmpty()) {
            rec.forkTold.clear()
            f.save()
        }
        val adult = f.adultSharing(now)
        val precision = when {
            exactly -> Precision.EXACT
            mine != null && teen -> TeenRules.effective(mine, rec.precision, rec.teens.choiceAt, now).precision
            else -> adult.precision
        }
        val people = st?.members?.values?.map { person(it, me, thisPhone, now, precision, asks) }
            ?.sortedWith(compareBy({ !it.isMe }, { it.name?.lowercase() ?: "\uFFFF" })) ?: emptyList()
        val labels = people.firstOrNull { it.isMe }?.byDevice?.associate { it.id to it.label } ?: emptyMap()
        return ownChoices(FamilyState(), adult).copy(
            people = people,
            liveAsks = rec.live.toList().asReversed(),
            watchers = rec.grants.keys.mapNotNull { k -> Base64Url.decode(k)?.let { Bytes.of(it) } },
            precision = precision,
            canChoosePrecision = !teen,
            teen = if (st != null && mine != null) f.teens.view(st, mine, now) else null,
            pauseAsks = f.teens.waiting(me),
            historyDays = f.myHistoryDays(st, me),
            canChooseHistory = !teen,
            scheduledUntil = adult.until.takeIf { !teen },
            // Records from before devices were kept apart don't say where the person's position came from.
            myPosition = rec.seenBy[Family.b64(thisPhone)] ?: rec.seen[Family.b64(me)]?.takeIf { rec.seenFrom[Family.b64(me)] == null },
            myDevices = mine?.devices?.values?.map { d -> MyDevice(d.id, d.kind, d.id == thisPhone, labels[d.id], d.id in leaving) }
                ?.sortedBy { !it.thisPhone } ?: emptyList(),
        )
    }

    /** [m]'s row. Under the lock of the family's record. */
    private fun person(m: Member, me: Bytes, thisPhone: Bytes, now: Long, precision: Precision, asks: Map<String, CheckInAsk>): Person {
        val rec = f.rec
        val key = Family.b64(m.accountId)
        val isMe = m.accountId == me
        val bat = rec.battery[key]
        val byDevice = f.devicesOf(m, thisPhone)
        val from = rec.seenFrom[key]?.let { k -> byDevice.firstOrNull { Family.b64(it.id) == k } }
        val withPosition = byDevice.filter { it.seen != null }
        val pins = if (m.role == Role.TEEN && withPosition.size > 1) {
            withPosition.map { Pin(it.seen!!, it) }
        } else {
            listOfNotNull(rec.seen[key]?.let { Pin(it, from?.takeIf { byDevice.size > 1 }) })
        }
        return Person(
            m.accountId,
            if (isMe) rec.myName else rec.names[key],
            isMe,
            m.admin,
            m.devices.size,
            rec.seen[key],
            rec.heard[key],
            key in rec.watching,
            bat?.pct ?: rec.seen[key]?.bat?.toInt(),
            bat?.charging ?: rec.seen[key]?.charging,
            if (isMe) precision.flag else rec.sharing[key]?.how,
            rec.sos[key]?.takeIf { it.goesOn(now) }?.let { Sos(it.startedAt, it.position, it.note, it.crash) },
            f.teens.info(m, me, now),
            byDevice,
            from,
            pins,
            asks[key] ?: CheckInAsk(),
            if (isMe) emptyList() else f.phone.words(m, rec.seenFrom[key]),
        )
    }

    /** [s] with what the family's log says, and how this phone stands with it and with the server. */
    private suspend fun ofLog(s: FamilyState, c: Client, id: Bytes?, st: CircleState?, forkedDevice: Bytes?, names: ScreenNames): FamilyState {
        val mine = st?.members?.get(names.me)
        val requires = st != null && requiresPostQuantum(st)
        val older = if (st == null || requires) emptySet() else withoutPostQuantum(st)
        val homeAssistant = st != null && st.options and Options.HOME_ASSISTANT != 0L
        val olderUntil = id?.let { c.olderDevicesUntil(it) }
        return s.copy(
            setUp = true,
            circleId = id,
            circleName = PlainText.line(st?.name, PlainText.MAX_CIRCLE_NAME),
            canLeave = st == null || mine?.admin != true || st.members.size == 1 || st.members.values.count { it.admin } > 1,
            webDevices = st != null && st.options and Options.WEB != 0L,
            homeAssistant = homeAssistant,
            homeAssistantWaitsFor = if (st == null || homeAssistant) emptyList() else withoutPresence(st).map(names).sorted(),
            serverTakesHomeAssistant = "presence_devices" in c.features,
            serverMintsTokens = "member_tokens" in c.features,
            canSearch = "search" in c.features,
            postQuantum = c.postQuantum(),
            requiresPostQuantum = requires,
            postQuantumWaitsFor = older.map(names).sorted(),
            postQuantumWaitsForPresence = st != null && !requires && onlyPresenceWithoutPostQuantum(st),
            olderNeedsAdmin = id != null && c.olderNeedsAdmin(id),
            olderDevicesUntil = olderUntil?.let { if (it > Long.MAX_VALUE.toULong()) Long.MAX_VALUE else it.toLong() },
            // The conditions of [Client.requirePostQuantumNow], shown only while a day is under way.
            canRequireNow = id != null && olderUntil != null && mine?.admin == true && older.isEmpty() && c.sealsPostQuantum(id),
            linkNotes = LinkWords.notes(
                stopped = id != null && c.stoppedSending(),
                clocksApart = c.clock.wallDriftMs()?.let { abs(it) > PhoneSettings.CLOCK_OFF_MS } == true,
            ),
            forkedBy = forkedDevice?.let { d -> st?.device(d)?.let { "${names(it.accountId)}'s ${f.deviceWord(it.kind)}" } ?: "A device in your family" },
            cutBack = id?.let { c.behind(it) } == true,
            branched = id?.let { c.branched(it) } == true,
            waiting = id?.let { c.waitingFor(it) }?.let { Waiting(it.accounts, it.devices) },
            kitOld = id != null && st != null && kitOld(c, id, st),
            kitLeft = c.kitLeft(),
        )
    }

    /** [s] with what each part of the app keeps in a record of its own. */
    private suspend fun ofParts(s: FamilyState, c: Client, st: CircleState?, places: List<Place>, names: ScreenNames): FamilyState {
        val teen = st?.members?.get(names.me)?.role == Role.TEEN
        val (arrivals, whileApprox) = f.places.sharing()
        val (messages, unread) = f.chat.shown(names.me, names)
        val (drives, driveSharing) = f.drives.shown(c, st, places, names)
        val (myWalk, walks, unfollowed) = f.walks.shown(c, st, places, names)
        return s.copy(
            mySosEndOwed = f.owed.owes(Owed.SOS),
            links = f.openLinks(c),
            presence = if (st != null) f.homeAssistant.view(c, st, places, f.places.lastFixAt() > 0, names) else HomeAssistantView(),
            places = places,
            placeArrivals = arrivals || teen,
            canChoosePlaceArrivals = !teen,
            placeArrivalsWhileApprox = whileApprox,
            chat = messages,
            chatUnread = unread,
            drives = drives,
            driveSharing = driveSharing,
            driving = f.drives.driving,
            myWalk = myWalk,
            walks = walks,
            walkUnfollowed = unfollowed,
            arrivalChecks = f.arrivalChecks.shown(st, places, names),
            emergencyContacts = f.contacts.shown(),
            crashDetection = f.crashes.enabled,
            crashUntil = f.crashes.countdownUntil,
            deadlines = f.deadlines(c, s.hideNames, names),
        )
    }

    /** The last answer of [Client.kitIsOld], which reads the whole log, and the log's end it was for. */
    private var kitOldAt: Pair<Bytes, Boolean>? = null

    private suspend fun kitOld(c: Client, id: Bytes, st: CircleState): Boolean =
        (kitOldAt?.takeIf { it.first == st.head } ?: (st.head to c.kitIsOld(id)).also { kitOldAt = it }).second

    companion object {
        /** How long a message that waited for this phone may be on it before the screens show it. */
        const val LATER_MS = 500L
    }
}
