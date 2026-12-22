// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.app

import ca.gureet.kinfold.core.client.Admitted
import ca.gureet.kinfold.core.client.ApiException
import ca.gureet.kinfold.core.client.Client
import ca.gureet.kinfold.core.client.ClientException
import ca.gureet.kinfold.core.client.Delivery
import ca.gureet.kinfold.core.client.DeviceShare
import ca.gureet.kinfold.core.client.FormerDevice
import ca.gureet.kinfold.core.client.JoinAsk
import ca.gureet.kinfold.core.client.LinkAsk
import ca.gureet.kinfold.core.client.LinkOffer
import ca.gureet.kinfold.core.client.Moment
import ca.gureet.kinfold.core.client.Payloads
import ca.gureet.kinfold.core.client.PendingInvite
import ca.gureet.kinfold.core.client.PostQuantum
import ca.gureet.kinfold.core.client.PostQuantumRequiredException
import ca.gureet.kinfold.core.client.olderNeedsAdmin
import ca.gureet.kinfold.core.client.onlyPresenceWithoutPostQuantum
import ca.gureet.kinfold.core.client.removeLost
import ca.gureet.kinfold.core.client.requirePostQuantum
import ca.gureet.kinfold.core.client.requirePostQuantumNow
import ca.gureet.kinfold.core.client.requiresPostQuantum
import ca.gureet.kinfold.core.client.withoutPostQuantum
import ca.gureet.kinfold.core.client.Sent
import ca.gureet.kinfold.core.client.ShareInfo
import ca.gureet.kinfold.core.client.Shares
import ca.gureet.kinfold.core.client.SilenceAlert
import ca.gureet.kinfold.core.client.TermsLapsedException
import ca.gureet.kinfold.core.client.Wake
import ca.gureet.kinfold.core.client.admit
import ca.gureet.kinfold.core.client.allowOlderDevices
import ca.gureet.kinfold.core.client.awaitLinkAsk
import ca.gureet.kinfold.core.client.confirmLink
import ca.gureet.kinfold.core.client.createCircle
import ca.gureet.kinfold.core.client.createShare
import ca.gureet.kinfold.core.client.decline
import ca.gureet.kinfold.core.client.deleteAccount
import ca.gureet.kinfold.core.client.endInvite
import ca.gureet.kinfold.core.client.endShare
import ca.gureet.kinfold.core.client.finishShares
import ca.gureet.kinfold.core.client.endWatch
import ca.gureet.kinfold.core.client.finishAdding
import ca.gureet.kinfold.core.client.finishAdmitting
import ca.gureet.kinfold.core.client.finishRotation
import ca.gureet.kinfold.core.client.grantOf
import ca.gureet.kinfold.core.client.halfAdmitted
import ca.gureet.kinfold.core.client.invite
import ca.gureet.kinfold.core.client.joinAsks
import ca.gureet.kinfold.core.client.kitIsOld
import ca.gureet.kinfold.core.client.leave
import ca.gureet.kinfold.core.client.makeRecoveryKit
import ca.gureet.kinfold.core.client.mayHaveArrived
import ca.gureet.kinfold.core.client.offerLink
import ca.gureet.kinfold.core.client.olderDevicesUntil
import ca.gureet.kinfold.core.client.scanWebLink
import ca.gureet.kinfold.core.client.withoutPresence
import ca.gureet.kinfold.core.client.setOptions
import ca.gureet.kinfold.core.client.pendingInvites
import ca.gureet.kinfold.core.client.postShare
import ca.gureet.kinfold.core.client.registerWatch
import ca.gureet.kinfold.core.client.rekey
import ca.gureet.kinfold.core.client.takeOut
import ca.gureet.kinfold.core.client.stillIn
import ca.gureet.kinfold.core.client.removeDevice
import ca.gureet.kinfold.core.client.removeMember
import ca.gureet.kinfold.core.client.removeRecoveryDevice
import ca.gureet.kinfold.core.client.rotateIdentity
import ca.gureet.kinfold.core.client.sealIdentity
import ca.gureet.kinfold.core.client.setAdmin
import ca.gureet.kinfold.core.client.shareInfo
import ca.gureet.kinfold.core.client.shares
import ca.gureet.kinfold.core.client.stopWaiting
import ca.gureet.kinfold.core.client.waitingFor
import ca.gureet.kinfold.core.client.watches
import ca.gureet.kinfold.core.log.Options
import ca.gureet.kinfold.core.log.MemberTerms
import ca.gureet.kinfold.core.identity.DeviceKind
import ca.gureet.kinfold.core.identity.SafetyCode
import ca.gureet.kinfold.core.log.CircleState
import ca.gureet.kinfold.core.log.Device
import ca.gureet.kinfold.core.log.LogEntry
import ca.gureet.kinfold.core.log.Member
import ca.gureet.kinfold.core.log.Role
import ca.gureet.kinfold.core.log.Window
import ca.gureet.kinfold.core.payload.Approx
import ca.gureet.kinfold.core.payload.Json
import ca.gureet.kinfold.core.payload.PlainText
import ca.gureet.kinfold.core.payload.PositionE7
import ca.gureet.kinfold.core.wire.Base64Url
import ca.gureet.kinfold.core.wire.Bytes
import ca.gureet.kinfold.core.wire.hexBytes
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlin.concurrent.Volatile
import kotlin.math.abs
import kotlin.random.Random

/** A family member's latest position as this phone received it. Kept in memory and in the sealed `app-family` file only. */
data class Seen(
    val ts: Long,
    val latE7: Long,
    val lonE7: Long,
    val accM: Long,
    val bat: Long?,
    val charging: Boolean?,
    val act: String?,
    /** Whether the phone said the fix came from a mock provider (§8.2 `mock`). */
    val mock: Boolean = false,
)

/** One person in the circle, as this phone knows them. */
data class Person(
    val accountId: Bytes,
    /** From their latest profile (PROTOCOL.md §8.2); null until one arrives. */
    val name: String?,
    val isMe: Boolean,
    val admin: Boolean,
    val devices: Int,
    val seen: Seen?,
    /** When their phone last sent a position or a heartbeat, by its own trusted time. */
    val heardAt: Long?,
    /** Whether their phone lets this account know when it goes quiet. */
    val watchedByMe: Boolean,
    /** Their phone's battery as it last said, in percent, and whether it was charging. */
    val battery: Int? = null,
    val charging: Boolean? = null,
    /** How their phone last said it shares (§8.4): `sharing`, `approx` or `paused`; null until it says. */
    val sharing: String? = null,
    /** Their SOS while it lasts (§8.2 `sos`), or null. */
    val sos: Sos? = null,
    /** Their teen settings, if they are a teen (§5.5). */
    val teen: TeenInfo? = null,
    /** Each of their phones and tablets, in the order they joined, with what each last sent. */
    val byDevice: List<PersonDevice> = emptyList(),
    /** The device [seen] came from, while it is still one of theirs. */
    val seenFrom: PersonDevice? = null,
    /**
     * What the map shows for them. Usually one dot, their newest position, naming its device when
     * they have several. A teen's devices are never merged (plan §5): each one that has sent a
     * position has a dot of its own, so a phone left somewhere stays on the map, going stale.
     */
    val pins: List<Pin> = emptyList(),
    /** Asking them to check in, and their asks of this phone's person (§8.2 `checkin_req`). */
    val checkIn: CheckInAsk = CheckInAsk(),
    /**
     * What their phone last said about itself, in words, for their row: sharing or Location
     * turned off, a simulated position, a setting that keeps their position late or rough (§8.4).
     */
    val phone: List<String> = emptyList(),
)

/** One of a person's phones or tablets, with what this phone last heard from it. */
data class PersonDevice(
    val id: Bytes,
    val kind: DeviceKind,
    /** Its name as their profile gave it (§8.2), or the kind of device; numbered when two are alike. */
    val label: String,
    val seen: Seen?,
    /** When it last sent a position or a heartbeat, by its own trusted time. */
    val heardAt: Long?,
    val battery: Int?,
    val charging: Boolean?,
    val thisPhone: Boolean,
)

/** A dot on the map: a position, and the device it came from when its person has several. */
data class Pin(val seen: Seen, val device: PersonDevice?)

/** Someone's SOS: when it started, and the latest position it carried, always exact. */
data class Sos(val startedAt: Long, val ts: Long, val latE7: Long, val lonE7: Long, val accM: Long, val note: String?, val crash: Boolean = false)

/**
 * Someone asking to join, with the safety code both screens show (PROTOCOL.md §11), and what to
 * read first if their phone can't use the post-quantum encryption the family requires.
 */
data class Ask(val pending: PendingInvite, val ask: JoinAsk, val safetyCode: String, val older: OlderDevice? = null)

/**
 * A device that can't use post-quantum encryption, asking to join a family that requires it
 * (PROTOCOL.md §16.7). [canAllow] when this phone's person is an admin: [text] then says what
 * letting it in means, and the app adds it only if they agree. Otherwise [text] says why it can't
 * be added.
 */
data class OlderDevice(val canAllow: Boolean, val text: String)

/** A live-view request this phone received, kept where its person can see who asked and when (§8.2). */
data class LiveAsk(val from: Bytes, val at: Long, val honored: Boolean)

/**
 * A share link this phone made (PROTOCOL.md §12), while it lasts: the address to give out, when it
 * was made and ends, and how often it was opened, as the server last said. Times are trusted time.
 */
data class SharedLink(val linkId: Bytes, val url: String, val createdAt: Long, val expiresAt: Long, val views: Long, val lastViewAt: Long)

/** One of this person's devices in the family (§6.4): this phone, or another they may remove, such as a lost one. */
data class MyDevice(
    val id: Bytes,
    val kind: DeviceKind,
    val thisPhone: Boolean,
    /** A phone's or tablet's name as its profile gave it, numbered when two are alike; null for other kinds. */
    val label: String? = null,
    /** Its person took it out, or said it was lost, and it is still in the family: this phone keeps trying. */
    val leaving: Boolean = false,
)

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
) {
    /** Whether this phone has stopped sending to the family, an SOS included: [forkedBy], [cutBack] or [branched]. */
    val stopped: Boolean get() = forkedBy != null || cutBack || branched

    /** Whose safety code (PROTOCOL.md §11) [alert] asks to compare, while they are in the family: the alert leads there. */
    fun toCompare(alert: Alert): Person? {
        if (alert.kind != AlertKind.SAFETY_CODE && alert.kind != AlertKind.OLD_KEY) return null
        return people.firstOrNull { it.accountId == alert.account && !it.isMe }
    }
}

/**
 * The family as this phone knows it, and what keeps it current: the circle, each person's name
 * from their profile, their latest position, who watches whom for silence, live-view requests,
 * and people asking to join. Names and positions are kept sealed in `app-family`; the log gets
 * only times, distances and IDs.
 */
class Family(internal val host: FamilyHost) {
    private val locks = ArrayList<RecordLock>()

    /** The lock around the record in [file], which [read] takes in ([RecordLock]). */
    internal fun records(file: String, read: () -> Unit): RecordLock = RecordLock(host.storage, file, read).also { locks.add(it) }

    private val state = MutableStateFlow(FamilyState())
    internal var rec = Records()
    internal val lock = records(FILE) {
        rec = host.storage.read(FILE)?.let { Records.decode(it) } ?: Records()
        // What another process wrote is newer than what this one held back.
        mended = false
        dirtySince = 0
    }

    /** Everyone's positions, this phone's own included, for the days the history keeps. */
    private val history = History(host.storage) { host.now().toLong() }

    /** When the history last forgot its old days. */
    @Volatile
    private var prunedAt = 0L

    /** The device's client, loaded from storage when first needed; null before the phone is set up. */
    internal suspend fun client(): Client? = host.client()

    /** While this phone lets someone in: it sends its profile once the new member can read it. */
    @Volatile
    private var admitting = false

    /** While a join is under way: the device mustn't send to the circle until it is a member (§9.4). */
    @Volatile
    var joining = false

    val ui: StateFlow<FamilyState> get() = state

    /** Teens and guardians: asking to pause, answering, the rules. */
    val teens = Teens(this)

    /** The family's places, and arrivals and departures. */
    val places = Places(this)

    /** The family's chat (§8.2 `chat`). */
    val chat = Chat(this)

    /** Address search, where the server offers it. */
    val addresses = AddressSearch(this)

    /** This phone's drives, and those the family shares with it. */
    val drives = Drives(this)

    /** Safe walks: this person's own and the family's. */
    val walks = Walks(this)

    /** What phones say about their own settings: this phone's, and the family's (§8.4 flags, §8.2 `evt`). */
    internal val phone = PhoneSettings(this)

    /** "Not there by" checks this phone keeps on others. */
    val arrivalChecks = ArrivalChecks(this)
    val checkInAsks = CheckInAsks(this)

    /** The person's emergency contacts outside the family, for the SOS screen. */
    val contacts = EmergencyContacts(this)

    /** Crash detection, the person's own choice, during drives. */
    val crashes = CrashDetection(this)

    /** Home Assistant installs: where each sits, who lets them see them, and what goes to them. */
    val homeAssistant = HomeAssistant(this)

    /** What the family still has to hear from this phone, kept until the server has it. */
    val owed = Owed(this)

    /** Called once crash detection started an SOS, for the app to go into its SOS mode as for one the person started. */
    @Volatile
    var onCrash: (() -> Unit)? = null

    /** Tells the person of each change to the circle (§6.8). */
    private val changes = CircleAlerts(this)

    /** Called with each new alert worth a notification; the alerts list gets every one ([FamilyState.alerts]). */
    @Volatile
    var onAlert: ((Alert) -> Unit)? = null

    /** Called for one that isn't worth a sound ([FamilyHooks.quiet]). */
    @Volatile
    var onQuiet: ((Alert) -> Unit)? = null

    /** Whether the app shows each alert it gets ([FamilyHooks.showsEach]). */
    @Volatile
    internal var showsEach = true

    /** Called to make the phone send frequent updates for a while, as for a safe walk running late. */
    @Volatile
    var onLive: ((forMs: Long, everyMs: Long) -> Unit)? = null

    init {
        state.value = FamilyState(setUp = host.hasDevice(), myName = rec.myName, historyDays = rec.historyDays)
    }

    // ---- what the phone does ----

    /** The client has started: show the circle as it is, and send what the others need from this phone. */
    @Suppress("UNUSED_PARAMETER")
    suspend fun started(c: Client) {
        log("post_quantum", "state" to c.postQuantum().name.lowercase())
        mendOnce()
        changes.check()
        refresh()
        maintain("start")
        refreshLinks()
        pruneHistory()
    }

    /** Sets the phone up from the server's setup code, then founds the family's circle. */
    suspend fun create(c: Client, myName: String, circleName: String): Bytes {
        lock.withLock {
            rec.myName = PlainText.line(myName) ?: myName
            save()
        }
        val id = c.createCircle(circleName)
        log("circle", "state" to "created", "circle" to b64(id))
        refresh()
        maintain("created")
        return id
    }

    /** Remembers the person's own name, and tells the circle. */
    suspend fun setMyName(name: String) {
        lock.withLock {
            rec.myName = PlainText.line(name) ?: name
            rec.profileAt = 0
            save()
        }
        refresh()
        maintain("name changed")
    }

    /**
     * Keeps up what the others need from this phone: its key bundle, renewed weekly (§4.5,
     * [Client.renewKeys]); its person's profile whenever someone joins and at least weekly (§8.6);
     * and, if the person agreed, a silence-watch grant for each other adult, renewed before it runs
     * out (§14.1). Keeps up what this phone needs too: a new key after someone leaves, if it is an
     * admin's (§6.4), and any epoch secret it lacks (§8.5).
     */
    suspend fun maintain(why: String) {
        val c = client() ?: return
        if (joining) return
        // A recovery still at work takes the lost devices out itself, before this phone sends the
        // family anything (§10.4): the round that follows it does the rest.
        if (c.recovering) return
        finishLinks(c)
        // A phone recovered with a kit sends the family nothing until it has heard from everyone
        // in it (§10.4), a new key for itself included.
        val waits = c.circles().firstOrNull()?.takeIf { c.waitingFor(it) != null }
        if (waits == null) attempt("renewing the device's key") {
            val r = c.renewKeys()
            if (r.rotated || r.published > 0 || r.dropped > 0) {
                log("key", "state" to "renewed", "why" to why, "rotated" to r.rotated, "published" to r.published, "dropped" to r.dropped, "kept" to c.keys.retired.size)
            }
        }
        // An identity key kept as it is, on a phone that now has a lock, or since an update (§4.1).
        attempt("sealing the account's key") {
            if (c.sealIdentity()) log("identity", "state" to "sealed", "why" to why)
        }
        // Devices its person said were lost when recovering this phone, or removed since, that it
        // couldn't take out then (§10.4): before anything gives the account's other phones its key.
        attempt("finishing adding a device") { c.finishAdding() }
        attempt("removing lost devices") { c.removeLost() }
        // The family sees nothing of someone who is half in, and their phone waits.
        finishLettingIn(c)
        // While it waits it asks for the secrets it lacks, and what follows waits too.
        if (waits != null && c.state(waits)?.device(c.keys.deviceId) != null) {
            askForSecrets(c, waits)
            checkDeadlines()
            refresh()
            return
        }
        // A replaced identity key that some circle didn't take yet (§6.4).
        attempt("replacing the account's key") {
            val r = c.finishRotation()
            if (r.caughtUp.isNotEmpty() || r.failed.isNotEmpty()) log("identity", "state" to "caught_up", "why" to why, "circles" to r.caughtUp.size, "failed" to r.failed.size, "server_behind" to r.serverBehind)
        }
        val id = c.circles().firstOrNull() ?: return
        val st = c.state(id) ?: return
        if (st.device(c.keys.deviceId) == null) {
            outOfFamily(c)
            return
        }
        // Not from one that has lost post-quantum encryption, which writes no new epoch (§4.4): another admin's does.
        if (st.rekeyPending && st.members[c.keys.accountId]?.admin == true && c.startsEpochs(st)) rekeySoon(c, id)
        // Every device can use post-quantum encryption: an admin's phone that uses it too makes the
        // family require it (§16.7), unless an admin let older devices in less than a day ago. One
        // that has lost it couldn't write the new epoch that follows.
        if (st.members[c.keys.accountId]?.admin == true && !requiresPostQuantum(st) && withoutPostQuantum(st).isEmpty() &&
            c.sealsPostQuantum(id) && c.olderDevicesUntil(id) == null
        ) {
            requireSoon(c, id)
        } else {
            requireTried(c, failed = false)
        }
        askForSecrets(c, id)
        val nowMs = host.now().toLong()
        val name = rec.myName
        val devices = st.receivingDevices().map { b64(it.id) }.sorted()
        val homesDue = homeAssistant.profileDue()
        if (name != null && (nowMs - rec.profileAt !in 0..PROFILE_EVERY_MS || !rec.profileFor.containsAll(devices) || homesDue)) {
            attempt("sending the profile") {
                val fields = linkedMapOf<String, Json>(
                    "t" to Json.Str("profile"),
                    "name" to Json.Str(name),
                    "devices" to Json.Obj(mapOf(b64(c.keys.deviceId) to Json.Str(host.deviceName()))),
                )
                // Where the person's Home Assistant installs sit (§8.2).
                homeAssistant.homesToSend(st, c.keys.accountId)?.let { fields["homes"] = it }
                val p = Json.Obj(fields)
                try {
                    c.send(id, p)
                } catch (e: ApiException) {
                    // Refused for rate: tried again as soon as the server allows, so that someone
                    // new doesn't wait for the next keepalive to see this person's name.
                    if (e.status == 429) maintainAgain(e.retryAfterS)
                    throw e
                }
                lock.withLock {
                    rec.profileAt = nowMs
                    rec.profileFor = devices.toSet()
                    save()
                }
                if (homesDue) homeAssistant.profileSent()
                log("profile", "state" to "sent", "why" to why, "devices" to devices.size)
            }
        }
        teens.keepWatches(c, id, st, host.watchConsent == true)
        teens.maintain()
        drives.tick()
        checkDeadlines()
        refresh()
    }

    private suspend fun askForSecrets(c: Client, id: Bytes) = attempt("asking for epoch secrets") {
        val asked = c.askForMissingSecrets(id)
        if (asked.isNotEmpty()) log("refresh", "state" to "asked", "epochs" to asked.size)
    }

    /** Checks what falls due about now ([FamilyState.deadlines]): safe walks and "not there by" checks. And sends what is owed. */
    suspend fun checkDeadlines() {
        walks.tick()
        arrivalChecks.tick()
        catchUp()
    }

    /**
     * Sends what couldn't go before: what this phone's SOS still has to say, and what it owes its
     * family. The apps get here whenever the phone reaches its server, and on their rounds.
     */
    suspend fun catchUp() {
        sosAgain()
        owed.send()
        places.sendWaiting()
        drives.sendWaiting()
    }

    /**
     * The person's answer on watches (§14.1). Yes grants one to each other adult; no ends every
     * watch on this phone but a teen's guardians', and the server refuses the grants issued before
     * (API.md §8).
     */
    suspend fun setWatchConsent(on: Boolean) {
        host.watchConsent = on
        log("watch", "state" to if (on) "consented" else "declined")
        val c = client() ?: return
        if (on) {
            maintain("consented")
            return
        }
        val id = c.circles().firstOrNull() ?: return
        val keep = c.state(id)?.let { teens.watchers(it, c.keys.accountId, consent = false).keys } ?: emptySet()
        val kept = keep.map { b64(it) }.toSet()
        // Every watcher this phone gave a grant ends, whether or not it registered the grant, and
        // each ending names the newest grant given; then any the server lists that this phone
        // has no record of. Each by itself: one the server refuses doesn't keep the others on.
        val now = host.now().toLong()
        val given = lock.withLock { rec.grants.keys.filter { it !in kept }.associateWith { rec.newestGrant(it, now) } }
        val listed = HashSet<String>()
        attempt("listing the watches") {
            c.watches(id).filter { it.watchedDevice == c.keys.deviceId && it.watcherAccount !in keep }.mapTo(listed) { b64(it.watcherAccount) }
        }
        val ended = HashSet<String>()
        for (key in given.keys + listed) {
            val account = Base64Url.decode(key)?.let { Bytes.of(it) } ?: continue
            attempt("ending a watch") {
                c.endWatch(id, account, given[key]?.toULong())
                ended.add(key)
                log("watch", "state" to "ended", "watcher" to key)
            }
        }
        // A phone that couldn't reach the server keeps its record of the grants, and the next
        // upkeep ends them (Teens.keepWatches).
        if (ended.isNotEmpty()) {
            lock.withLock {
                rec.grants.keys.removeAll(ended)
                rec.grantMin.keys.removeAll(ended)
                rec.grantTop.keys.removeAll(ended)
                save()
            }
        }
        refresh()
    }

    /**
     * Makes an invite to the circle, to show as a QR code (§9.1): for an adult, or with [teen]
     * terms for a teen, which their join screen shows and they accept by joining. Null if the
     * terms aren't valid: teen settings end after now, 1 to 8 guardians who are adults in the
     * circle, and valid rules (§5.5).
     */
    suspend fun invite(teen: TeenTerms? = null): PendingInvite? {
        val c = client() ?: return null
        val id = c.circles().firstOrNull() ?: return null
        val st = c.state(id) ?: return null
        val pending = if (teen == null) {
            c.invite(id, st.name, rec.myName ?: "")
        } else {
            val guardians = teen.guardians.distinct().sorted()
            val valid = teen.until > host.now().toLong() && guardians.size in 1..8 &&
                guardians.all { st.members[it]?.role == Role.ADULT } && teen.rules.isValid
            if (!valid) return null
            val names = guardians.map { g -> (if (g == c.keys.accountId) rec.myName else nameOf(g)) ?: "" }
            c.invite(id, st.name, rec.myName ?: "", terms = MemberTerms(Role.TEEN.code, teen.until.toULong(), guardians, teen.rules), guardianNames = names)
        }
        log("invite", "state" to "made", "valid_ms" to INVITE_VALID_MS, "teen" to (teen != null))
        state.value = state.value.copy(invite = pending)
        return pending
    }

    /** Stops showing the invite; it stays open on the server until it is used or ends. */
    fun closeInvite() {
        state.value = state.value.copy(invite = null)
    }

    /**
     * Looks for people waiting on this phone's invites, with each one's safety code. Someone the
     * person said yes to, but whom a failed request left half in, is let in the rest of the way
     * first, unless [finish] is false; until that works, or while the server can't be asked, what
     * was shown stays.
     */
    suspend fun pollAsks(finish: Boolean = true): List<Ask> {
        val c = client() ?: return emptyList()
        if (finish && finishLettingIn(c)) maintain("member added")
        val asks = ArrayList<Ask>()
        for (pending in c.pendingInvites()) {
            val shown = state.value.asks.filter { it.pending.inviteId == pending.inviteId }
            val found = try {
                c.joinAsks(pending)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                log("failed", "what" to "fetching join requests", "error" to describe(e))
                if (e !is ApiException) asks.addAll(shown)
                continue
            }
            // The server drops a request as its entry goes into the log.
            if (found.isEmpty() && c.halfAdmitted(pending)) asks.addAll(shown)
            for (a in found) {
                val device = deviceWord(a.contents.cert.kind ?: DeviceKind.PHONE)
                val older = olderDevice(c, a.postQuantum, if (a.name.isEmpty()) "their $device" else "${a.name}'s $device", presence = false)
                asks.add(Ask(pending, a, SafetyCode.code(c.p, c.keys.identityPub, a.ikPub.toByteArray()), older))
            }
        }
        state.value = state.value.copy(asks = asks)
        if (asks.isNotEmpty()) log("join_request", "waiting" to asks.size)
        return asks
    }

    /** What a notification calls the person who sent [ask]: while names are hidden there, only someone. */
    internal suspend fun nameForNotice(ask: Ask): String = if (hidesNames()) JoinWords.SOMEONE else ask.ask.name.ifBlank { JoinWords.SOMEONE }

    /** [nameForNotice] of the first person who waits to be let in, as last asked for; null for nobody. */
    internal suspend fun askerName(): String? = state.value.asks.firstOrNull()?.let { nameForNotice(it) }

    /** One [allow], [decline] or [finishLettingIn] at a time: each goes by where the last one got to. */
    private val admitLock = Mutex()

    /**
     * Lets in the rest of the way anyone a failed request, or the end of the app, left half in: in
     * the family's log, but without its secrets, and with nothing told to their phone. Whether
     * someone got in; the caller's round then sends them this person's name. While the person's own
     * yes or no is at work there is nothing to do.
     */
    private suspend fun finishLettingIn(c: Client): Boolean {
        if (!admitLock.tryLock()) return false
        var any = false
        try {
            for (pending in c.pendingInvites()) attempt("letting someone in the rest of the way") {
                val admitted = c.finishAdmitting(pending) ?: return@attempt
                letIn(pending, admitted, state.value.asks.firstOrNull { it.ask.deviceId == admitted.deviceId }?.ask?.name ?: "")
                any = true
            }
        } finally {
            admitLock.unlock()
        }
        return any
    }

    /** [admitted] is in: [name] is what they typed, until their own profile comes. */
    private suspend fun letIn(pending: PendingInvite, admitted: Admitted, name: String) {
        lock.withLock {
            if (name.isNotEmpty()) rec.names[b64(admitted.accountId)] = name
            rec.profileAt = 0
            save()
        }
        log("admitted", "account" to b64(admitted.accountId), "device" to b64(admitted.deviceId))
        answered(pending)
        refresh()
    }

    /** Nobody waits on [pending] any more, and its code shows no longer. */
    private fun answered(pending: PendingInvite) {
        state.value = state.value.copy(asks = state.value.asks.filter { it.pending.inviteId != pending.inviteId }, invite = null)
    }

    /**
     * The person compared the safety codes and tapped Allow. [PostQuantumRequiredException] when
     * the family requires post-quantum encryption and the phone asking can't use it: the app shows
     * [PostQuantumWords.older] and, only if the admin agrees, calls this again with [allowOlder].
     * When it fails, [ask] stays and the person can tap again, or decline: both go on from where
     * this stopped.
     */
    suspend fun allow(ask: Ask, allowOlder: Boolean = false) {
        val c = client() ?: return
        admitLock.withLock {
            // The log grows while admitting; the profile waits until the new member has its welcome.
            admitting = true
            try {
                letIn(ask.pending, olderLock.withLock { c.admit(ask.pending, ask.ask, allowOlder = allowOlder) }, ask.ask.name)
            } catch (e: TermsLapsedException) {
                // The person waiting is told no, rather than left waiting until the invite ends, and the admin what to do.
                attempt("declining a lapsed invite") { c.decline(ask.pending) }
                answered(ask.pending)
                addAlert(
                    AlertKind.REFUSED,
                    null,
                    "Couldn't let ${ask.ask.name.ifEmpty { "them" }} in",
                    "The invite's teen settings no longer hold: a guardian it names has left the family, or the settings' end has passed. " +
                        "Make a new invite for them; this one is over.",
                )
                throw e
            } finally {
                admitting = false
            }
        }
        maintain("member added")
    }

    /** Turns [ask] down. Someone a failed [allow] left half in goes out of the family again. */
    suspend fun decline(ask: Ask) {
        val c = client() ?: return
        admitLock.withLock { c.decline(ask.pending) }
        log("declined")
        answered(ask.pending)
    }

    /** Ends an invite nobody used, so its code no longer lets anyone ask. */
    suspend fun endInvite(pending: PendingInvite) {
        val c = client() ?: return
        attempt("ending an invite") { c.endInvite(pending) }
        closeInvite()
    }

    /**
     * Asks [person]'s phones for frequent updates for a couple of minutes (§8.2 `live_req`), waking
     * an iPhone's location extension if it has no stream (§14.3).
     */
    suspend fun askForLive(person: Bytes) {
        val c = client() ?: return
        val id = c.circles().firstOrNull() ?: return
        val devices = c.state(id)?.members?.get(person)?.devices?.values?.filter { it.kind.receives }?.map { it.id } ?: return
        if (devices.isEmpty()) return
        val until = host.now() + LIVE_MS.toULong()
        attempt("asking for live updates") {
            c.send(id, Payloads.liveRequest(until), to = devices, wake = Wake.LOCATE)
            log("live_req", "state" to "sent", "to" to b64(person), "devices" to devices.size)
        }
    }

    // ---- who is in the family (PROTOCOL.md §6.4) ----

    /**
     * The safety code with [account] (§11), which their phone shows too: from the account key this
     * phone itself holds, and theirs as the family's log has it now. Null when they aren't in the
     * family, and for this person's own account. It takes thousands of hashes, so a screen asks for
     * it as it opens, and it isn't in [ui].
     */
    suspend fun safetyCode(account: Bytes): String? {
        val c = client() ?: return null
        if (account == c.keys.accountId) return null
        val theirs = c.circles().firstOrNull()?.let { c.state(it) }?.members?.get(account)?.ikPub ?: return null
        return SafetyCode.code(c.p, c.keys.identityPub, theirs.toByteArray())
    }

    /**
     * Removes [account] from the family. An admin may remove anyone, and their phone hands the
     * others a new key the person removed never gets. Removing this phone's own account is
     * [leave]. [ClientException] when this phone may not.
     */
    suspend fun remove(account: Bytes) {
        val c = client() ?: return
        if (account == c.keys.accountId) return leave()
        val id = c.circles().firstOrNull() ?: return
        c.removeMember(id, account)
        log("member", "state" to "removed", "account" to b64(account))
        refresh()
    }

    /**
     * This person leaves the family: all of their devices are out of it, and this phone forgets
     * it. An admin's phone then hands the others a new key. The only admin can't leave while others
     * stay ([ClientException]): they make someone else an admin first.
     */
    suspend fun leave() {
        val c = client() ?: return
        val id = c.circles().firstOrNull() ?: return
        c.leave(id)
        log("circle", "state" to "left", "circle" to b64(id))
        forgetFamily(c)
        refresh()
    }

    /**
     * Deletes this person's account: they leave the family first, as [leave] does and under its
     * rules, then the server deletes the account with every device on it (API.md §5), and this
     * phone forgets the family. [ClientException] or [ApiException] when it can't; what was done
     * stays done, so the person can try again. The app then erases everything else it keeps.
     */
    suspend fun deleteAccount() {
        val c = client() ?: return
        try {
            val id = c.circles().firstOrNull()
            if (id != null && c.branched(id)) {
                // A phone whose log has branched (§6.7) can append nothing, so it can't take the
                // account out of the family: it asks the server first, which refuses until an
                // admin has removed the account, and forgets the family only once it is gone.
                deleteOnServer(c)
                forgetFamily(c)
            } else {
                id?.let {
                    // A phone removed from the family keeps its log, which ends at the removal.
                    if (c.state(it)?.members?.containsKey(c.keys.accountId) == true) {
                        c.leave(it)
                        log("circle", "state" to "left", "circle" to b64(it))
                    }
                    forgetFamily(c)
                }
                deleteOnServer(c)
            }
            log("account", "state" to "deleted")
        } finally {
            refresh()
        }
    }

    private suspend fun deleteOnServer(c: Client) {
        try {
            c.deleteAccount()
        } catch (e: ApiException) {
            // The server still lists the account in a family: one whose log has branched from
            // this phone's, or that this phone forgot when it left one then.
            if (e.error == "still_member") throw ClientException(STILL_LISTED)
            throw e
        }
    }

    /**
     * Everything this phone keeps about the person and their family, as JSON for them to keep
     * ([Export]). It holds where everyone has been, so the app hands it to the person alone.
     */
    suspend fun export(): String {
        val st = state.value
        val me = client()?.keys?.accountId
        val everyone = st.people.map { Export.Positions(it.accountId, it.name, it.isMe, history(it.accountId, 0, Long.MAX_VALUE)) }
        // Outside a family, the phone still keeps its own positions.
        val mine = if (me == null || everyone.any { it.isMe }) emptyList() else listOf(Export.Positions(me, st.myName, true, history(me, 0, Long.MAX_VALUE)))
        log("export", "people" to everyone.size)
        return Export.write(st, everyone + mine, host.now().toLong())
    }

    /**
     * Removes one device, such as a lost phone: one of this person's own, or, for an admin,
     * anyone's. Removing this phone itself takes it out of the family, which it then forgets; the
     * person's other devices stay. A person's only device can't be removed: remove the person.
     * One of this person's own other devices, such as a web browser, leaves every family this
     * phone is in that lists it, and the server too: it can't log in again, and no longer takes
     * one of the account's places. What of that fails is tried again on each round ([maintain]),
     * and the device shows as still to go ([MyDevice.leaving]).
     */
    suspend fun removeDevice(deviceId: Bytes) {
        val c = client() ?: return
        val ids = c.circles()
        val first = ids.firstOrNull() ?: return
        val self = deviceId == c.keys.deviceId
        val own = !self && ids.any { c.state(it)?.device(deviceId)?.accountId == c.keys.accountId }
        try {
            if (own) c.takeOut(deviceId) else c.removeDevice(first, deviceId)
        } catch (e: Exception) {
            if (own && e !is CancellationException) refresh()
            throw e
        }
        log("device", "state" to "removed", "device" to b64(deviceId))
        if (self) forgetFamily(c)
        refresh()
    }

    /**
     * Starts adding another phone or tablet to this person's account (PROTOCOL.md §10, direction
     * 1): the code to show, as a QR code on this screen only, until [LinkOffer.expiresAt].
     */
    suspend fun offerLink(): LinkOffer {
        val c = client() ?: throw ClientException("this phone isn't set up")
        return c.offerLink().also { log("add_device", "state" to "offered") }
    }

    /**
     * Starts adding the web browser or Home Assistant install showing [code], read by this phone's
     * own scanner (PROTOCOL.md §10.1, direction 2). The person chose [kind] before scanning, and
     * was told what such a device sees: for a browser, where everyone in the family is; for Home
     * Assistant, whether each person who allows it is at the place its owner chooses. A request of
     * the other kind is refused. Then [awaitLinkAsk] and [confirmLink], as for a phone.
     */
    suspend fun scanWebLink(code: String, kind: DeviceKind = DeviceKind.WEB): LinkOffer {
        val c = client() ?: throw ClientException("this phone isn't set up")
        return c.scanWebLink(code, kind).also { log("add_device", "state" to "scanned", "kind" to kind.code) }
    }

    /**
     * Stops the family requiring post-quantum encryption (PROTOCOL.md §16.7), once an admin has read
     * [PostQuantumWords.LET_IN_TEXT], so that for a day, unless an admin requires it again sooner,
     * anyone in it can add a device that can't use it ([FamilyState.olderDevicesUntil]). Everyone is
     * told. After the day, an admin's phone makes the family require it again if every device can
     * use it by then.
     */
    suspend fun letOlderDevicesIn() {
        val c = client() ?: return
        val id = c.circles().firstOrNull() ?: return
        olderLock.withLock { c.allowOlderDevices(id) }
        log("circle", "state" to "older_devices_allowed", "circle" to b64(id))
        refresh()
    }

    /**
     * Ends the day for older devices at once (PROTOCOL.md §16.7): the family requires post-quantum
     * encryption again, with a new epoch, while [FamilyState.canRequireNow]. Everyone is told. An
     * admin may, though their phone waits for the day's end before doing it by itself: so a day
     * opened by mistake, or one in which an older device was added and then removed, needn't run
     * its course. Nothing happens if the family has changed meanwhile, as when another device
     * without post-quantum encryption was added; the family screen then says why.
     */
    suspend fun requirePostQuantumNow() {
        val c = client() ?: return
        val id = c.circles().firstOrNull() ?: return
        if (olderLock.withLock { c.requirePostQuantumNow(id) }) log("circle", "state" to "post_quantum_required", "circle" to b64(id), "early" to true)
        refresh()
    }

    /**
     * Lets people in the family add a Home Assistant install, or stops new ones being added
     * (PROTOCOL.md §16.7). Only an admin may, and only once everyone's devices know installs
     * ([FamilyState.homeAssistantWaitsFor]); everyone is told. Installs already added stay until
     * their person or an admin removes them.
     */
    suspend fun allowHomeAssistant(allow: Boolean) {
        val c = client() ?: return
        val id = c.circles().firstOrNull() ?: return
        // Only this switch's bit changes, whatever the log holds by the time it is written.
        if (allow) c.setOptions(id, set = Options.HOME_ASSISTANT) else c.setOptions(id, clear = Options.HOME_ASSISTANT)
        log("add_device", "state" to if (allow) "home_assistant_allowed" else "home_assistant_stopped")
        refresh()
    }

    /**
     * Lets people in the family add a web browser as one of their devices, or stops new ones being
     * added (PROTOCOL.md §16.7). Only an admin may; everyone is told. Browsers already added stay
     * until their person or an admin removes them.
     */
    suspend fun allowWebDevices(allow: Boolean) {
        val c = client() ?: return
        val id = c.circles().firstOrNull() ?: return
        // Only this switch's bit changes, whatever the log holds by the time it is written.
        if (allow) c.setOptions(id, set = Options.WEB) else c.setOptions(id, clear = Options.WEB)
        log("add_device", "state" to if (allow) "web_allowed" else "web_stopped")
        refresh()
    }

    /**
     * What to read before adding [ask]'s device, if it can't use the post-quantum encryption the
     * family requires, or that every device in it uses ([olderNeedsAdmin], §16.7); null if nothing
     * needs saying, as during a day an admin opened for older devices.
     */
    suspend fun olderDevice(ask: LinkAsk): OlderDevice? =
        client()?.let { olderDevice(it, ask.postQuantum, "this ${deviceWord(ask.kind)}", ask.kind.isPresence) }

    private suspend fun olderDevice(c: Client, postQuantum: Boolean, what: String, presence: Boolean): OlderDevice? {
        if (postQuantum) return null
        val id = c.circles().firstOrNull() ?: return null
        val st = c.state(id) ?: return null
        if (!c.olderNeedsAdmin(id)) return null
        val admin = st.members[c.keys.accountId]?.admin == true
        val requires = requiresPostQuantum(st)
        return OlderDevice(admin, if (admin) PostQuantumWords.older(what, requires, presence) else PostQuantumWords.notAdmin(requires))
    }

    /** The new device's request once it has scanned the code, or null if none came in time. */
    suspend fun awaitLinkAsk(offer: LinkOffer): LinkAsk? {
        val c = client() ?: throw ClientException("this phone isn't set up")
        return c.awaitLinkAsk(offer).also { log("add_device", "state" to if (it == null) "no_request" else "requested", "kind" to it?.kind?.code) }
    }

    /**
     * Adds the asking device to the account, once the person has seen that both screens show the
     * same six digits and passed the phone's passcode or biometric check: the identity key goes to
     * a phone or tablet, and signs a web browser's certificate. [PostQuantumRequiredException],
     * before the check, when the family requires post-quantum encryption and the device can't use
     * it: for an admin, the app shows [PostQuantumWords.older] and, only if they agree, calls this
     * again with [allowOlder]; for anyone else, [PostQuantumWords.notAdmin].
     */
    suspend fun confirmLink(ask: LinkAsk, allowOlder: Boolean = false) {
        val c = client() ?: throw ClientException("this phone isn't set up")
        olderLock.withLock { c.confirmLink(ask, allowOlder) }
        log("add_device", "state" to "confirmed", "kind" to ask.kind.code, "post_quantum" to ask.postQuantum)
        refresh()
        maintain("device added")
    }

    /**
     * Makes a recovery kit (PROTOCOL.md §10.4), once the person has passed the phone's passcode or
     * biometric check, replacing any kit made before. Gives its code, to show once for printing.
     */
    suspend fun makeRecoveryKit(): String {
        val c = client() ?: throw ClientException("this phone isn't set up")
        val kit = c.makeRecoveryKit()
        log("recovery", "state" to "made")
        refresh()
        return kit.code
    }

    /**
     * Replaces the account's identity key (PROTOCOL.md §6.4 `ROTATE_IDENTITY`), as after a phone
     * is lost, once the person has passed the passcode or biometric check: every circle gets the
     * new key, the person's other phones and tablets get it too, and the recovery kit is taken
     * out, since it holds the old key. Everyone's safety code with this person changes.
     */
    suspend fun rotateIdentity() {
        val c = client() ?: throw ClientException("this phone isn't set up")
        val r = c.rotateIdentity()
        log("identity", "state" to "rotated", "circles" to r.caughtUp.size, "failed" to r.failed.size, "server_behind" to r.serverBehind, "rotations" to c.keys.chain.links.size)
        refresh()
        if (r.failed.isNotEmpty()) throw ClientException("the new key is on this phone, but not yet in the family: it goes on the next try")
    }

    /** Takes the account's recovery kit out, after the same check: the printed one stops working. */
    suspend fun removeRecoveryKit() {
        val c = client() ?: return
        try {
            c.removeRecoveryDevice(keepTrying = true)
        } catch (e: Exception) {
            if (e !is CancellationException) refresh()
            throw e
        }
        log("recovery", "state" to "removed")
        refresh()
    }

    /** Makes [account] an admin, or not. The last admin stays one. */
    suspend fun setAdmin(account: Bytes, admin: Boolean) {
        val c = client() ?: return
        val id = c.circles().firstOrNull() ?: return
        c.setAdmin(id, account, admin)
        log("member", "state" to if (admin) "admin" else "not_admin", "account" to b64(account))
        refresh()
    }

    /** Runs a phone's own rekey after a random wait, off the caller's coroutine. */
    internal val background = CoroutineScope(SupervisorJob() + Dispatchers.Default)

    @Volatile
    private var rekeying: Job? = null

    @Volatile
    private var maintainingAgain: Job? = null

    /** Runs [maintain] once more after the server's wait, which is held to [RETRY_MAX_S]. */
    private fun maintainAgain(afterS: Long?) {
        if (maintainingAgain?.isActive == true) return
        val waitMs = (afterS ?: RETRY_MAX_S).coerceIn(1L, RETRY_MAX_S) * 1000
        maintainingAgain = background.launch {
            delay(waitMs)
            maintain("retry")
        }
    }

    /** The longest an admin's phone waits before it hands out a new key, so that two admins' phones seldom both try (§6.4). */
    internal var rekeyWithinMs = REKEY_WITHIN_MS

    /**
     * Someone left or removed one of their own devices, so the family's key must change, and this
     * phone is an admin's: it writes the new key after a random wait of up to [rekeyWithinMs],
     * unless another admin's device has by then (§6.4). Until one does, nobody can join and no
     * rules change.
     */
    private fun rekeySoon(c: Client, id: Bytes) {
        if (rekeying?.isActive == true) return
        val wait = Random.nextLong(rekeyWithinMs + 1)
        rekeying = background.launch {
            delay(wait)
            attempt("rekeying") {
                if (c.rekey(id)) log("circle", "state" to "rekeyed", "circle" to b64(id))
            }
        }
    }

    @Volatile
    internal var requiring: Job? = null

    /** Held while this phone lets in a device without post-quantum encryption, so that it doesn't require it again in between. */
    private val olderLock = Mutex()

    /**
     * Every device in the family can use post-quantum encryption, the family doesn't require it
     * yet, and this phone is an admin's: after a random wait of up to [rekeyWithinMs], so that two
     * admins' phones seldom both try, it makes the family require it and starts a new epoch
     * (§16.7). Everyone is told.
     */
    private fun requireSoon(c: Client, id: Bytes) {
        if (requiring?.isActive == true) return
        val wait = Random.nextLong(rekeyWithinMs + 1)
        requiring = background.launch {
            delay(wait)
            val failed = try {
                if (olderLock.withLock { c.requirePostQuantum(id) }) {
                    log("circle", "state" to "post_quantum_required", "circle" to b64(id))
                    refresh()
                }
                false
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                log("failed", "what" to "requiring post-quantum encryption", "error" to describe(e))
                // The rekey that follows can fail on its own; the family requires it then, and the rekey is [rekeySoon]'s.
                c.state(id)?.let { requiresPostQuantum(it) } != true
            }
            requireTried(c, failed)
        }
    }

    /**
     * Keeps track of how long this admin's phone has failed to make the family require post-quantum
     * encryption (§16.7), as the client does for its own key ([Client.renewKeys]), since otherwise
     * the family screen would say "soon" for as long as the server refuses. The first try that
     * [failed] starts a day by the phone's own clock, and the first that fails once the day is up
     * tells the person, once for each stretch of failing. A try that succeeds or finds nothing to
     * do, or a round on which this phone has no reason to try, ends the stretch. Nobody sets the
     * phone's own clock, and a person who moves it only changes when they are told.
     */
    private suspend fun requireTried(c: Client, failed: Boolean) {
        val now = c.clock.wallNow().toLong()
        val tell = lock.withLock {
            val since = rec.requireFailingSince
            when {
                !failed -> {
                    if (since != null) {
                        rec.requireFailingSince = null
                        rec.requireFailingTold = false
                        save()
                    }
                    false
                }
                // The first try that failed, or the phone's clock set back past the start: start again from here.
                since == null || since > now -> {
                    if (since == null) rec.requireFailingTold = false
                    rec.requireFailingSince = now
                    save()
                    false
                }
                rec.requireFailingTold || now - since < REQUIRE_TELL_AFTER_MS -> false
                else -> {
                    rec.requireFailingTold = true
                    save()
                    true
                }
            }
        }
        if (!tell) return
        log("circle", "state" to "post_quantum_not_required")
        addAlert(AlertKind.PQ_REQUIRE, null, PostQuantumWords.REQUIRE_FAILED_TITLE, PostQuantumWords.REQUIRE_FAILED)
    }

    /**
     * Whether this phone has found itself out of the family: removed, or its person removed, by
     * someone else or from another of their devices. The log the server still serves it ends with
     * the signed entry that did it (API.md §6), which says who. The phone then forgets the family
     * as [leave] does, and says so.
     */
    private suspend fun outOfFamily(c: Client): Boolean {
        if (joining) return false
        val id = c.circles().firstOrNull() ?: return false
        val st = c.state(id) ?: return false
        if (st.seq < 0 || st.device(c.keys.deviceId) != null) return false
        val author = c.entries(id).last().let { LogEntry.parse(it).header.author }
        // The author's account, unless it was this person's own and went with the entry.
        val by = st.device(author)?.accountId?.takeIf { it != c.keys.accountId }
        val wholeAccount = c.keys.accountId !in st.members
        val text = when {
            by == null && wholeAccount -> "You left the family from another of your devices."
            by == null -> "This phone was removed from another of your devices."
            wholeAccount -> "${nameOrSomeone(by)} removed you."
            else -> "${nameOrSomeone(by)} removed this phone."
        }
        // Once, however many callers found it at the same moment.
        if (!c.dropCircle(id)) return true
        forgetFamily(c)
        log("circle", "state" to "removed", "circle" to b64(id), "account" to wholeAccount)
        addAlert(AlertKind.OUT_OF_FAMILY, null, "You're no longer in the family", text)
        refresh()
        return true
    }

    /**
     * Forgets the family on this phone, once it is out of it: the others' names, positions, history,
     * watches and the alerts about them. The person's own name and choices stay.
     */
    private suspend fun forgetFamily(c: Client) {
        rekeying?.cancel()
        requiring?.cancel()
        val me = c.keys.accountId.hex
        lock.withLock {
            val old = rec
            rec = Records().also {
                it.myName = old.myName
                it.precision = old.precision
                it.historyDays = old.historyDays
                it.alertSeq = old.alertSeq
                it.alertsSeen = old.alertSeq
            }
            save()
        }
        val days = lock.withLock { rec.historyDays }
        history.prune { if (it == me) days else 0 }
        chat.forget()
        drives.forget()
        walks.forget()
        arrivalChecks.forget()
        checkInAsks.forget()
        homeAssistant.forget()
        owed.forget()
    }

    // ---- check-in, SOS and how precisely the phone shares ----

    /**
     * Checks in (§8.2 `checkin`): [at], the phone's position now, goes to the whole circle with an
     * optional [note], and wakes everyone's phone with a notification. True once the server has it.
     */
    suspend fun checkIn(at: Seen, note: String?): Boolean {
        val c = client() ?: return false
        val id = c.circles().firstOrNull() ?: return false
        val n = cleanText(note)
        val p = Payloads.checkIn(at.ts.toULong(), at.latE7, at.lonE7, at.accM, n)
        return try {
            c.send(id, p, wake = Wake.NOTIFY)
            log("checkin", "state" to "sent", "note" to (n != null))
            mine(at)
            true
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            log("failed", "what" to "checking in", "error" to describe(e))
            false
        }
    }

    /**
     * Starts an SOS (§8.2 `sos`) from [at], the phone's position now: the whole circle is woken with
     * a notification. It lasts until [endSos]; meanwhile each new fix goes up as an exact update,
     * whatever the phone's precision ([sosFix]). True once the server has the start; if it hasn't,
     * the phone goes on trying ([catchUp]), and the app offers the person another way to reach
     * their family.
     */
    suspend fun startSos(at: Seen, cause: String? = null): Boolean {
        val mine = MySos(host.now().toLong(), at, cause)
        // The end of the last one has nothing left to say, and mustn't end this one. But while the
        // family doesn't know of it, to them an SOS is on, and this one's end is theirs as well.
        mine.heard = owed.owes(Owed.SOS)
        lock.withLock {
            rec.mySos = mine
            save()
        }
        owed.drop { it == Owed.SOS }
        log("sos", "state" to "started_here", "crash" to (cause == CrashDetection.CAUSE))
        refresh()
        return tellSos(mine, at)
    }

    /**
     * Ends this phone's SOS, telling the circle. True once the server has that; until then it is
     * owed ([Owed]), for as long as the family's phones show the SOS as going on. From here on no
     * start or update of it is sealed ([isOn]), so the end is the last the family hears of it, in
     * the order they go by (§8.2 *SOS*). It is dated no earlier than what went before, whatever the
     * clock did since, for phones that still go by that. Nothing goes for an SOS that surely never
     * reached the server: it would wake every phone for nothing.
     */
    suspend fun endSos(): Boolean {
        val mine = lock.withLock { rec.mySos } ?: return !owed.owes(Owed.SOS)
        val now = host.now().toLong()
        val last = mine.last
        if (mine.heard) {
            val ts = maxOf(now, mine.startedAt, last.ts + 1)
            // Owed before the SOS goes off this phone, which may be stopped in between.
            owed.add(
                Owed.Item(
                    Owed.SOS, Payloads.sos(ts.toULong(), "cancel", last.latE7, last.lonE7, last.accM), wake = true, since = now,
                    lapsesAt = maxOf(mine.startedAt, mine.heardAt) + SOS_LASTS_MS,
                ),
            )
        }
        lock.withLock {
            if (isOn(mine)) rec.mySos = null
            save()
        }
        log("sos", "state" to "ended_here", "lasted_ms" to now - mine.startedAt, "heard" to mine.heard)
        refresh()
        attempt("ending the SOS") { owed.send(now = true) }
        return !owed.owes(Owed.SOS)
    }

    /**
     * Whether another device of this person's has said something of an SOS since this phone's ended
     * at [endedAt]: that is the later word, and an end that this phone still owes would undo it
     * (§8.2). It asks the server first, unless the end is only just due.
     */
    internal suspend fun sosOvertaken(c: Client, id: Bytes, endedAt: Long): Boolean {
        val me = c.keys.accountId
        if (c.state(id)?.receivingDevices()?.any { it.accountId == me && it.id != c.keys.deviceId } != true) return false
        if (host.now().toLong() - endedAt >= SOS_EVERY_MS) c.fetchInbox()
        return lock.withLock { rec.sos[b64(me)] }?.let { it.device != b64(c.keys.deviceId) && it.at > endedAt } == true
    }

    /** Whether this phone's SOS is on. */
    fun sosOn(): Boolean = rec.mySos != null

    /** Whether [mine] is still this phone's SOS: asked as each start and update is sealed, once the person may have ended it. */
    private fun isOn(mine: MySos): Boolean = rec.mySos?.startedAt == mine.startedAt

    /**
     * A new fix during this phone's SOS: the start again if it hasn't reached the server, otherwise
     * an update at most every [SOS_EVERY_MS], without waking anyone. True if it went up.
     */
    suspend fun sosFix(at: Seen): Boolean {
        val mine = lock.withLock {
            rec.mySos?.also {
                it.last = at
                saveSoon()
            }
        } ?: return false
        return tellSos(mine, at)
    }

    /**
     * Without waiting for a new position, which a phone lying still indoors may never get: sends
     * again what the family has to have of this phone's SOS. That is its start until the server has
     * it, and the wake-up once the server gives one again.
     */
    private suspend fun sosAgain() {
        val mine = lock.withLock { rec.mySos } ?: return
        if (!mine.delivered || (!mine.woken && client()?.wakesFrom() == null)) tellSos(mine, mine.last)
    }

    /**
     * Tells the family of this phone's SOS with the position [at]: its start until the server has
     * it, then updates, at most one every [SOS_EVERY_MS]. Only the start wakes their phones, unless
     * the server had no wake-up left for it: then an update asks again, once the server says it has
     * some (API.md §3), and so not with each. True if it went up.
     */
    private suspend fun tellSos(mine: MySos, at: Seen): Boolean {
        val c = client() ?: return false
        val id = c.circles().firstOrNull() ?: return false
        // The start is tried however full the hour is: nothing else matters more.
        val every = if (mine.delivered) c.positionsEvery(sos = true) ?: return false else 0
        var known = false
        val start = lock.withLock {
            val now = host.now().toLong()
            // A last try dated ahead of now, from before the clock was set back, holds back none.
            if (!isOn(mine) || now - mine.sentAt in 0 until maxOf(SOS_EVERY_MS, every)) return@withLock null
            mine.sentAt = now
            // From here on the family may have heard of it, whatever becomes of this phone.
            known = mine.heard
            mine.heard = true
            save()
            !mine.delivered
        } ?: return false
        val payload = Payloads.sos(at.ts.toULong(), if (start) "start" else "update", at.latE7, at.lonE7, at.accM, mine.cause)
        val tried = trySend(if (start) "starting an SOS" else "updating the SOS") {
            c.send(id, payload, wake = if (mine.woken) null else Wake.NOTIFY, still = { isOn(mine) })
        }
        val mayGoOn = tried.sent || c.positionsEvery(sos = true) != null
        lock.withLock {
            // Not a second SOS that the person started meanwhile, whose own start hasn't gone.
            rec.mySos?.takeIf { isOn(mine) }?.let {
                if (tried.maybe) it.heardAt = host.now().toLong() else if (!known && it.heardAt == 0L) it.heard = false
                if (tried.sent) {
                    it.delivered = true
                    it.woken = it.woken || tried.woke
                } else if (mayGoOn) {
                    // The next position tries at once, unless the server just said to wait.
                    it.sentAt = 0
                }
                save()
            }
        }
        if (tried.sent && start) log("sos", "state" to "start_sent", "woke" to tried.woke)
        if (tried.sent && !tried.woke) askToWakeLater(c)
        if (tried.sent) refresh()
        return tried.sent
    }

    @Volatile
    private var askingToWake: Job? = null

    /** Asks for the wake-up of this phone's SOS again once the server has said it gives one, and not before: each try it refuses counts against the phone. */
    private fun askToWakeLater(c: Client) {
        if (askingToWake?.isActive == true) return
        askingToWake = background.launch {
            val ms = (c.wakesFrom()?.toLong() ?: 0) - host.now().toLong()
            delay(ms.coerceIn(SOS_EVERY_MS, 3_600_000L) + 500)
            askingToWake = null
            attempt("asking to wake the family again") { sosAgain() }
        }
    }

    /** When the last position went up. In memory only: a new process has sent none too soon. */
    @Volatile
    private var positionAt = 0L

    /** Whether a position may go up now: they go further apart as the hour's uploads run out, and wait while the server takes none ([Client.positionsEvery]). */
    internal suspend fun positionTurn(c: Client): Boolean {
        val every = c.positionsEvery(sos = false) ?: return false
        val now = host.now().toLong()
        // One dated ahead of now, from before the clock was set back, holds back none.
        if (now - positionAt in 0 until every) return false
        positionAt = now
        return true
    }

    /** How precisely this phone shared at the last look; [Teens.sharingNow] looks again. */
    fun precision(): Precision = teens.shares?.precision ?: rec.precision

    /**
     * The person chose how precisely to share (§8.3, §8.4). A heartbeat with the new flag goes up
     * at once, so the family sees the change. An adult chooses freely; a teen may always share
     * exactly, and pause or share approximately only while a granted pause or an open window
     * allows it (§8.4). False if this phone may not choose that now.
     */
    suspend fun setPrecision(to: Precision, battery: Battery? = null): Boolean {
        val c = client()
        val st = c?.circles()?.firstOrNull()?.let { c.state(it) }
        val mine = c?.let { st?.members?.get(it.keys.accountId) }
        if (mine?.role == Role.TEEN) {
            if (!teens.choose(mine, to)) return false
        } else {
            val changed = lock.withLock {
                // Unchanged, unless a schedule's window decides otherwise now: choosing overrides it.
                val now = host.now().toLong()
                val scheduled = Schedules.effective(rec.schedule, rec.scheduleTz, rec.precision, rec.choiceAt, now).precision
                if (rec.precision == to && scheduled == to) return@withLock false
                if (rec.precision != to) rec.approx.reset()
                rec.precision = to
                rec.choiceAt = now
                save()
                true
            }
            if (!changed) return true
        }
        log("precision", "to" to to.wire)
        val now = teens.sharingNow()
        refresh()
        val id = c?.circles()?.firstOrNull() ?: return true
        val sent = attemptSend("telling the circle how precisely the phone shares") {
            val extra = LinkedHashMap<String, Json>()
            battery?.let {
                extra["bat"] = Json.Num(it.pct.toLong())
                extra["chg"] = Json.Bool(it.charging)
            }
            now.addTo(extra)
            c.send(id, Payloads.heartbeat(c.clock.now(), now.heartbeatFlags, extra))
        }
        if (sent) teens.told(now)
        if (now.precision == Precision.APPROX) coarsenLinks(c)
        return true
    }

    /** While sharing approximately: the cell to send for [at] now, or null to send nothing (§8.3). */
    internal suspend fun approxCell(at: Seen): PositionE7? = lock.withLock {
        rec.approx.next(PositionE7(at.latE7, at.lonE7), host.now().toLong()).also { if (it != null) save() }
    }

    /**
     * What came of sending something: whether the server has it, whether it woke phones for it as
     * asked, and whether the family may have it, which they may even if it seems to have failed
     * ([mayHaveArrived]). [never] once the server has said no to it as it is: another try is the same.
     */
    internal class Tried(val sent: Boolean, val woke: Boolean, val maybe: Boolean, val never: Boolean = false)

    internal suspend fun trySend(what: String, block: suspend () -> Sent?): Tried = try {
        val sent = block()
        // Null when nobody else in the family has a phone: there was no one to wake.
        Tried(sent = true, woke = sent?.woke ?: true, maybe = true)
    } catch (e: CancellationException) {
        throw e
    } catch (e: Exception) {
        log("failed", "what" to what, "error" to describe(e))
        Tried(sent = false, woke = false, maybe = mayHaveArrived(e), never = saysNever(e))
    }

    /** Whether [e] is the server's no to a message as it is, which won't change however often the same is sent. */
    internal fun saysNever(e: Exception): Boolean = e is ApiException && e.refused && e.status in setOf(400, 403, 410, 413, 422)

    internal suspend fun attemptSend(what: String, block: suspend () -> Unit): Boolean = try {
        block()
        true
    } catch (e: CancellationException) {
        throw e
    } catch (e: Exception) {
        log("failed", "what" to what, "error" to describe(e))
        false
    }

    // ---- share links ----

    /** The open links, read from the client's storage when first needed; null to read them again. */
    @Volatile
    private var openLinks: List<DeviceShare>? = null

    /** Each link's views as the server last said, and when this phone last posted to it. In memory only. */
    private val linkViews = HashMap<Bytes, ShareInfo>()
    private val linkSentAt = HashMap<Bytes, Long>()

    private suspend fun links(c: Client): List<DeviceShare> {
        val all = openLinks ?: c.shares().also { openLinks = it }
        val now = moment()
        return all.filter { !it.over(now) }
    }

    /**
     * Makes a share link lasting [lastsMs], at most a day (§12), and sends it [at], the phone's
     * position now, as precisely as the phone shares with the family: exactly; as the grid cell the
     * family last got, while approximate; or nothing while paused. After that each fix goes to it
     * the same way ([linkFix]). Null if the server didn't take the link: no connection, or five
     * links open already; or if this phone has stopped sending to the family ([FamilyState.linkNotes]).
     */
    suspend fun createLink(lastsMs: Long, at: Seen?): SharedLink? {
        val c = client() ?: return null
        val link = try {
            c.createShare(lastsMs)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            log("failed", "what" to "making a share link", "error" to describe(e))
            openLinks = null
            refresh()
            return null
        }
        openLinks = null
        log("link", "state" to "made", "lasts_min" to lastsMs / 60_000, "open" to links(c).size)
        val first = when (teens.sharingNow().precision) {
            // A fix from before the phone last changed how it shares doesn't go (§8.4).
            Precision.EXACT -> at?.takeIf { teens.mayGo(it.ts, Precision.EXACT) }?.let { it to "exact" }
            Precision.APPROX -> lock.withLock {
                rec.approx.reported?.let { cell -> Seen(rec.approx.sentAt, cell.lat, cell.lon, Approx.MIN_ACCURACY_M.toLong(), null, null, null) to "approx" }
            }
            Precision.PAUSED -> null
        }
        first?.let { (pos, prec) -> postLink(c, link, pos, prec) }
        refresh()
        return linkOf(link)
    }

    /**
     * Ends a share link at once: nothing more goes to it from this phone, whether or not the server
     * can be reached to end it there too (API.md §11). While it can't, [maintain] asks again.
     */
    suspend fun endLink(linkId: Bytes): LinkEnd {
        val c = client() ?: return LinkEnd.FAILED
        val link = links(c).firstOrNull { it.linkId == linkId } ?: return LinkEnd.ENDED
        val end = try {
            if (c.endShare(link)) LinkEnd.ENDED else LinkEnd.HERE
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            log("failed", "what" to "ending a share link", "error" to describe(e))
            return LinkEnd.FAILED
        }
        log("link", "state" to if (end == LinkEnd.ENDED) "ended_here" else "ending")
        openLinks = null
        lock.withLock {
            linkViews.remove(linkId)
            linkSentAt.remove(linkId)
        }
        refresh()
        return end
    }

    /** Links that ended here, by the person or by this phone's own clocks, and not yet on the server: it is asked again. */
    private suspend fun finishLinks(c: Client) = attempt("ending share links on the server") {
        val n = c.finishShares()
        openLinks = null
        if (n > 0) log("link", "state" to "ended_here", "late" to n)
    }

    /**
     * A new fix [at] for the open links, as precisely as the phone shares: exact, or [cell], the
     * grid cell the family got with this fix while approximate, or nothing. Each link gets at most
     * one update every 5 seconds (API.md §11).
     */
    internal suspend fun linkFix(at: Seen, cell: PositionE7?) {
        val c = client() ?: return
        val pos = when (teens.sharingNow().precision) {
            Precision.EXACT -> at to "exact"
            Precision.APPROX -> cell?.let { at.copy(latE7 = it.lat, lonE7 = it.lon, accM = maxOf(at.accM, Approx.MIN_ACCURACY_M.toLong())) to "approx" }
            Precision.PAUSED -> null
        } ?: return
        postLinks(c, pos.first, pos.second)
    }

    /**
     * Posts [at] to every open link. A link that had an update less than [LINK_EVERY_MS] ago waits
     * out the rest, at most that long, rather than lose the fix: the phone may send no other for
     * minutes once it stops moving.
     */
    private suspend fun postLinks(c: Client, at: Seen, prec: String) {
        for (link in links(c)) {
            val last = lock.withLock { linkSentAt[link.linkId] } ?: 0L
            val wait = last + LINK_EVERY_MS - host.now().toLong()
            if (wait > 0) delay(minOf(wait, LINK_EVERY_MS))
            postLink(c, link, at, prec)
        }
    }

    /**
     * The person now shares approximately: the open links, which showed exact positions, get the
     * grid cell of the last one at once. That tells a viewer less than the exact position they
     * saw a moment ago; the family's own updates wait for §8.3's rules as before.
     */
    private suspend fun coarsenLinks(c: Client) {
        // This phone's own, which its links showed; another of the person's devices may be elsewhere.
        val last = lock.withLock { rec.seenBy[b64(c.keys.deviceId)] ?: rec.seen[b64(c.keys.accountId)]?.takeIf { rec.seenFrom[b64(c.keys.accountId)] == null } } ?: return
        if (links(c).isEmpty()) return
        val cell = Approx.snap(PositionE7(last.latE7, last.lonE7))
        postLinks(c, last.copy(latE7 = cell.lat, lonE7 = cell.lon, accM = maxOf(last.accM, Approx.MIN_ACCURACY_M.toLong())), "approx")
    }

    /** Posts [at] to [link] as a `loc` with the person's name (§12). */
    private suspend fun postLink(c: Client, link: DeviceShare, at: Seen, prec: String) {
        val extra = LinkedHashMap<String, Json>()
        lock.withLock { rec.myName }?.let { extra["name"] = Json.Str(it) }
        val payload = Payloads.loc(at.ts.toULong(), at.latE7, at.lonE7, at.accM, prec = prec, extra = extra)
        lock.withLock { linkSentAt[link.linkId] = host.now().toLong() }
        try {
            if (!c.postShare(link, payload)) {
                log("link", "state" to "gone")
                openLinks = null
                refresh()
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: ApiException) {
            // On an iPhone the app and its location extension each post, and neither knows when the
            // other last did: the second within 5 seconds is refused, and the next fix goes instead.
            if (e.status == 429) log("link", "state" to "rate_limited") else log("failed", "what" to "updating a share link", "error" to describe(e))
        } catch (e: Exception) {
            log("failed", "what" to "updating a share link", "error" to describe(e))
        }
    }

    /** The server says a link was opened ([ServerEvent.ShareView]): [views] in all. */
    suspend fun linkViewed(linkId: Bytes, views: Long) {
        val c = client() ?: return
        val link = links(c).firstOrNull { it.linkId == linkId } ?: return
        lock.withLock { linkViews[linkId] = ShareInfo(link.expiresAt, views, host.now()) }
        opened(link, views)
        refresh()
    }

    /** Asks the server how often each open link was opened; links that ended there are forgotten. */
    suspend fun refreshLinks() {
        val c = client() ?: return
        for (link in links(c)) {
            attempt("reading a share link's views") {
                val info = c.shareInfo(link)
                if (info == null) {
                    openLinks = null
                } else {
                    lock.withLock { linkViews[link.linkId] = info }
                    opened(link, info.views)
                }
            }
        }
        // Links that have ended need no alert any more.
        val keep = links(c).map { b64(it.linkId) }.toSet()
        lock.withLock { if (rec.linksOpened.retainAll(keep)) save() }
        refresh()
    }

    /** The first time a link has been opened, an alert says so. */
    private suspend fun opened(link: DeviceShare, views: Long) {
        if (views <= 0) return
        val first = lock.withLock {
            rec.linksOpened.add(b64(link.linkId)).also { if (it) save() }
        }
        if (!first) return
        log("link", "state" to "opened")
        addAlert(
            AlertKind.LINK_OPENED,
            null,
            "Your share link was opened",
            "Someone with the link can see your location until ${host.timeOfDay(link.expiresAt.toLong())}. You can end it sooner.",
        )
    }

    private suspend fun linkOf(link: DeviceShare): SharedLink {
        val info = lock.withLock { linkViews[link.linkId] }
        return SharedLink(link.linkId, link.url, link.createdAt.toLong(), link.expiresAt.toLong(), info?.views ?: 0, info?.lastViewAt?.toLong() ?: 0)
    }

    // ---- history ----

    /**
     * The person chose how many days of history this phone keeps, 1 to 30. A teen's guardians
     * decide theirs, in the rules (§5.5). False if this phone may not choose.
     */
    suspend fun setHistoryDays(days: Int): Boolean {
        require(days in 1..History.MAX_DAYS) { "history keeps 1 to ${History.MAX_DAYS} days" }
        val c = client()
        val st = c?.circles()?.firstOrNull()?.let { c.state(it) }
        if (c != null && st?.members?.get(c.keys.accountId)?.role == Role.TEEN) return false
        lock.withLock {
            rec.historyDays = days
            save()
        }
        log("history", "days" to days)
        pruneHistory()
        refresh()
        return true
    }

    /**
     * [account]'s positions from [from] up to [to], oldest first, as far back as this phone keeps
     * them. Times are trusted time.
     */
    suspend fun history(account: Bytes, from: Long, to: Long): List<Point> {
        val key = account.hex
        val since = host.now().toLong() - keepDays(key) * History.DAY_MS
        return history.points(key, maxOf(from, since), to)
    }

    /** [account]'s day from [from] to [to] as stays and moves ([Timeline]). */
    suspend fun timeline(account: Bytes, from: Long, to: Long): List<Segment> = Timeline.of(history(account, from, to))

    /** Forgets the days the history no longer keeps. */
    private suspend fun pruneHistory() {
        prunedAt = host.now().toLong()
        val c = client()
        val st = c?.circles()?.firstOrNull()?.let { c.state(it) }
        val mine = myHistoryDays(st, c?.keys?.accountId)
        val gone = history.prune { key -> keepDays(key, st, mine) }
        if (gone > 0) log("history", "pruned_days" to gone)
    }

    private suspend fun keepDays(key: String): Int {
        val c = client()
        val st = c?.circles()?.firstOrNull()?.let { c.state(it) }
        return keepDays(key, st, myHistoryDays(st, c?.keys?.accountId))
    }

    /** How long this phone keeps a person's history: its own number of days, or fewer if they are a teen whose rules say so. */
    private fun keepDays(key: String, st: CircleState?, mine: Int): Int {
        val account = runCatching { Bytes.of(hexBytes(key)) }.getOrNull() ?: return mine
        val teen = st?.members?.get(account)?.takeIf { it.role == Role.TEEN }?.rules?.historyDays
        return if (teen != null) minOf(mine, teen) else mine
    }

    /** This phone's number of days: the person's choice, or a teen's rules. */
    private fun myHistoryDays(st: CircleState?, me: Bytes?): Int {
        val rules = me?.let { st?.members?.get(it) }?.takeIf { it.role == Role.TEEN }?.rules
        return rules?.historyDays ?: rec.historyDays
    }

    /** The earlier fixes a `loc` from [until] carries (§8.2 `prev`), each in its range; one later than that isn't one. */
    private fun earlier(p: Json.Obj, until: Long): List<Point> = (p.fields["prev"] as? Json.Arr)?.items?.take(Motion.MAX_PREV)?.mapNotNull { item ->
        val a = (item as? Json.Arr)?.items?.map { (it as? Json.Num)?.value } ?: return@mapNotNull null
        if (a.size != 4 || a.any { it == null }) return@mapNotNull null
        val (ts, lat, lon, acc) = a.map { it!! }
        if (ts > until || lat !in -900_000_000L..900_000_000L || lon !in -1_800_000_000L..1_800_000_000L || acc < 0) return@mapNotNull null
        Point(ts, lat, lon, acc, false)
    } ?: emptyList()

    // ---- times ahead of now ----

    /** Whether this process has put the kept times right ([mendTimes]). */
    @Volatile
    private var mended = false

    private suspend fun mendOnce() {
        if (!mended) attempt("putting the kept times right") { mendTimes() }
    }

    /**
     * Puts right every time this phone keeps that lies ahead of now ([Mend]): once in each process
     * before anything is compared with them, and when a signed time has set the clock back (§8.4).
     * An SOS that is on goes out again at once, for what went before was dated ahead; when that was
     * by more than a day, no phone took it (§7.6 step 8), and it goes as a start, which wakes them.
     */
    internal suspend fun mendTimes() {
        val wall = wallNow()
        val m = Mend(host.now().toLong(), wall)
        mended = true
        val sos = lock.withLock {
            val before = rec.encode()
            val again = rec.mend(m)
            if (dirtySince > m.now || !before.contentEquals(rec.encode())) save()
            again
        }
        history.mend(m)
        prunedAt = m.atMost(prunedAt)
        teens.mend(m)
        places.mend(m)
        drives.mend(m)
        walks.mend(m)
        arrivalChecks.mend(m)
        checkInAsks.mend(m)
        chat.mend(m)
        homeAssistant.mend(m)
        crashes.mend(m)
        owed.mend(m)
        if (sos != null) background.launch { sosFix(sos) }
    }

    // ---- what comes in ----

    /**
     * One envelope that passed every check (§7.6), its times counted as §8.2 says: none lies ahead
     * of when it was sent, nor of now. Returns the live-view time to answer with, if any.
     */
    suspend fun onDelivery(delivery: Delivery, sharing: Boolean): Long? {
        mendOnce()
        val d = delivery.counted()
        val p = d.payload
        val from = d.sender.accountId
        when (p.string("t")) {
            "loc" -> position(d)
            "hb" -> heard(d)
            "checkin" -> checkedIn(d)
            "sos" -> sos(d)
            "profile" -> {
                val name = PlainText.line(p.string("name")) ?: return null
                val c = client()
                val mine = c?.keys?.accountId == from
                // Names for the sender's own phones and tablets only: no one names another's devices.
                val st = c?.state(d.circleId)
                val devices = (p.fields["devices"] as? Json.Obj)?.fields?.mapNotNull { (k, v) ->
                    val id = Base64Url.decode(k)?.let { Bytes.of(it) } ?: return@mapNotNull null
                    if (st?.device(id)?.takeIf { it.accountId == from && it.kind.isPhoneOrTablet } == null) return@mapNotNull null
                    PlainText.line((v as? Json.Str)?.value)?.let { k to it }
                } ?: emptyList()
                val learned = lock.withLock {
                    // One that a later profile from the same device overtook names nothing any more (§7.6).
                    val last = rec.profileSeqs[b64(d.sender.id)]
                    if (last != null && d.seq < last) return@withLock null
                    rec.profileSeqs[b64(d.sender.id)] = d.seq
                    rec.names[b64(from)] = name
                    devices.forEach { (k, dn) -> rec.deviceNames[k] = dn }
                    // A phone just added to its person's account (§10) learns their name from their other one.
                    val learned = mine && rec.myName == null
                    if (learned) rec.myName = name
                    save()
                    learned
                }
                homeAssistant.profile(d, st)
                if (learned == null) return null
                log("profile", "state" to "received", "from" to b64(d.sender.id), "named" to devices.size)
                refresh()
                // ...and sends its own profile, which names it, now that it can.
                if (learned) maintain("name learned")
            }
            "watch_grant" -> {
                val c = client() ?: return null
                val grant = grantOf(p) ?: return null
                if (grant.watcherAccount != c.keys.accountId) return null
                attempt("registering a watch") {
                    c.registerWatch(grant)
                    log("watch", "state" to "registered", "device" to b64(grant.watchedDevice), "after_min" to grant.afterMin)
                    lock.withLock {
                        rec.watching.add(b64(from))
                        save()
                    }
                    refresh()
                }
            }
            "evt" -> {
                val alert = alertOf(delivery)
                if (alert != null && taken(alert)) {
                    log("evt", "state" to "repeated", "k" to p.string("k"), "from" to b64(d.sender.id))
                    return null
                }
                places.event(d)
                drives.event(d)
                phone.event(d)
                if (alert != null) isNew(alert)
            }
            "chat" -> chat.received(d)
            "walk" -> walks.event(d)
            "sig" -> when (p.string("k")) {
                "live_req" -> return live(d, sharing)
                "checkin_req" -> checkInAsks.received(d)
            }
            "pause_req" -> teens.asked(d)
            "pause_deny" -> teens.declined(d)
        }
        return null
    }

    /** Whether the person was told of [what] before, which names what an alert is about ([Records.alertsTaken]). */
    private suspend fun taken(what: String): Boolean = lock.withLock { what in rec.alertsTaken }

    /** Whether the person hasn't been told of [what] before; from now on they have. */
    internal suspend fun isNew(what: String): Boolean = lock.withLock {
        if (what in rec.alertsTaken) return@withLock false
        rec.alertsTaken.add(what)
        while (rec.alertsTaken.size > MAX_ALERTS_TAKEN) rec.alertsTaken.removeAt(0)
        saveSoon()
        true
    }

    /**
     * What an arrival, a departure or a driving alert is about: whose, what, where and when, as its
     * phone said it. A phone whose upload's answer got lost sends the same again in an envelope of
     * its own, and the person hears of it once. Null for what may be told more than once.
     */
    private fun alertOf(d: Delivery): String? {
        val p = d.asSent.payload
        val k = p.string("k")?.takeIf { it == "arrive" || it == "leave" || it == "speed" || it == "phone_use" } ?: return null
        return listOf(b64(d.sender.accountId), k, p.string("place") ?: "", p.long("ts") ?: return null).joinToString("/")
    }

    private suspend fun position(d: Delivery) {
        val p = d.payload
        val ts = p.long("ts") ?: return
        val lat = p.long("lat")?.takeIf { it in -900_000_000L..900_000_000L } ?: return
        val lon = p.long("lon")?.takeIf { it in -1_800_000_000L..1_800_000_000L } ?: return
        val acc = p.long("acc")?.takeIf { it >= 0 } ?: return
        val from = d.sender.accountId
        val mock = (p.fields["mock"] as? Json.Bool)?.value == true
        val (newer, changed) = lock.withLock {
            // A lower sequence number never replaces what a higher one set (§7.6). Each device
            // keeps its own latest position, and across a person's devices the newest one wins.
            val last = rec.seqs[b64(d.sender.id)]
            if (last != null && d.seq <= last) return@withLock false to false
            rec.seqs[b64(d.sender.id)] = d.seq
            val pos = Seen(ts, lat, lon, acc, p.long("bat"), (p.fields["chg"] as? Json.Bool)?.value, p.string("act"), mock)
            val ownNewer = keepFromDevice(d.sender.id, pos, inOrder = last != null)
            val key = b64(from)
            val newer = isNewer(key, d.sender.id, ts, inOrder = last != null)
            if (newer) {
                rec.seen[key] = pos
                rec.seenFrom[key] = b64(d.sender.id)
            }
            rec.heard[key] = maxOf(rec.heard[key] ?: 0, ts)
            saveSoon()
            newer to (newer || ownNewer)
        }
        val approx = p.string("prec") == "approx"
        history.add(from.hex, listOf(Point(ts, lat, lon, acc, approx)) + if (approx) emptyList() else earlier(p, ts))
        status(d, ts, if (approx) "approx" else "sharing")
        teens.heardFrom(d, if (approx) Precision.APPROX else Precision.EXACT, ts, position = true)
        phone.position(d, ts, mock)
        log(
            "position",
            "from" to b64(d.sender.id),
            "age_ms" to d.openedAt.toLong() - ts,
            "transit_ms" to d.openedAt.toLong() - d.sentAt.toLong(),
            "acc_m" to acc,
            "prev" to (p.fields["prev"] as? Json.Arr)?.items?.size,
            "newer" to newer,
        )
        if (changed) refresh()
    }

    /**
     * Whether a position from [device], taken at [ts], is later than the one kept for the person
     * [key]. Between two from the same device the higher sequence number is the later one (§8.2),
     * which the caller has checked if [inOrder]; their times decide between two devices, and for a
     * position kept from before its number was ([Records.seqs]).
     */
    private fun isNewer(key: String, device: Bytes, ts: Long, inOrder: Boolean): Boolean {
        val old = rec.seen[key] ?: return true
        return old.ts < ts || (inOrder && rec.seenFrom[key] == b64(device))
    }

    /**
     * Keeps [pos] as [device]'s own latest position if it is later than the one it has, as it is if
     * [inOrder] ([isNewer]), keeping the battery it last reported if [pos] carries none. Whether it
     * did. Called under [lock].
     */
    private fun keepFromDevice(device: Bytes, pos: Seen, inOrder: Boolean): Boolean {
        val dev = b64(device)
        rec.heardBy[dev] = maxOf(rec.heardBy[dev] ?: 0, pos.ts)
        val old = rec.seenBy[dev]
        if (!inOrder && old != null && old.ts >= pos.ts) return false
        rec.seenBy[dev] = if (pos.bat == null) pos.copy(bat = old?.bat, charging = old?.charging) else pos
        return true
    }

    /** [m]'s phones and tablets as the screens show them, in the order they joined. Called under [lock]. */
    private fun devicesOf(m: Member, thisPhone: Bytes): List<PersonDevice> {
        val devices = m.devices.values.filter { it.kind.isPhoneOrTablet }
        // This phone never receives its own profile, so it names itself.
        val labels = numbered(devices.map { deviceLabel(rec.deviceNames[b64(it.id)] ?: host.deviceName().takeIf { _ -> it.id == thisPhone }, it.kind) })
        return devices.mapIndexed { i, d ->
            val k = b64(d.id)
            val seen = rec.seenBy[k]
            val bat = rec.batteryBy[k]?.takeIf { b -> seen?.bat == null || b.ts >= seen.ts }
            PersonDevice(d.id, d.kind, labels[i], seen, rec.heardBy[k], bat?.pct ?: seen?.bat?.toInt(), bat?.charging ?: seen?.charging, d.id == thisPhone)
        }
    }

    /**
     * Forgets what was kept for devices no longer in the circle, such as a lost phone removed, and
     * what a person's row shows that came from one: whoever has the phone may have made it up. With
     * no other phone or tablet of theirs in the circle, as while they replace it, their row keeps the
     * last there was. Called under [lock].
     */
    private fun forgetGoneDevices(st: CircleState) {
        val ids = st.members.values.flatMap { m -> m.devices.keys.map { b64(it) } }.toSet()
        var gone = false
        val left = rec.heardBy.keys.any { it !in ids }
        for (m in st.members.values) {
            val own = m.devices.values.filter { it.kind.isPhoneOrTablet }.map { b64(it.id) }
            if (own.isEmpty()) continue
            val key = b64(m.accountId)
            if (rec.seenFrom[key]?.let { it !in ids } == true) {
                val from = own.filter { it in rec.seenBy }.maxByOrNull { rec.seenBy[it]!!.ts }
                if (from == null) {
                    rec.seen.remove(key)
                    rec.seenFrom.remove(key)
                } else {
                    rec.seen[key] = rec.seenBy[from]!!
                    rec.seenFrom[key] = from
                }
                gone = true
            }
            if (left) own.mapNotNull { rec.heardBy[it] }.maxOrNull()?.let { rec.heard[key] = it } ?: rec.heard.remove(key)
            if (rec.battery[key]?.device?.let { it !in ids } == true) {
                own.mapNotNull { rec.batteryBy[it] }.maxByOrNull { it.ts }?.let { rec.battery[key] = it } ?: rec.battery.remove(key)
                gone = true
            }
            if (rec.sharing[key]?.device?.let { it !in ids } == true) {
                rec.sharing.remove(key)
                gone = true
            }
            if (rec.sos[key]?.device?.let { it !in ids } == true) {
                rec.sos.remove(key)
                gone = true
            }
        }
        for (map in listOf(rec.seenBy, rec.heardBy, rec.batteryBy, rec.deviceNames, rec.seqs, rec.statusSeqs, rec.profileSeqs)) {
            if (map.keys.retainAll(ids)) gone = true
        }
        if (rec.seenFrom.values.retainAll(ids)) gone = true
        if (phone.forgetGone(ids)) gone = true
        if (gone) saveSoon()
    }

    private suspend fun heard(d: Delivery) {
        val ts = d.payload.long("ts") ?: return
        lock.withLock {
            val key = b64(d.sender.accountId)
            rec.heard[key] = maxOf(rec.heard[key] ?: 0, ts)
            val dev = b64(d.sender.id)
            rec.heardBy[dev] = maxOf(rec.heardBy[dev] ?: 0, ts)
            saveSoon()
        }
        val flags = (d.payload.fields["flags"] as? Json.Arr)?.items?.mapNotNull { (it as? Json.Str)?.value } ?: emptyList()
        val sharing = listOf("paused", "approx", "sharing").firstOrNull { it in flags }
        status(d, ts, sharing)
        // A heartbeat that says none of the three counts, for a teen's guardians, as `sharing` (§8.4):
        // otherwise a changed app could keep every check quiet with heartbeats that say nothing.
        teens.heardFrom(d, Precision.entries.firstOrNull { it.flag == sharing } ?: Precision.EXACT, ts)
        phone.heartbeat(d, flags, ts)
        refresh()
    }

    /**
     * What a `loc` or `hb` from [d], sent at [ts], says beyond the position: the battery, and how
     * the phone shares ([sharing]: `sharing`, `approx` or `paused`). An older report changes
     * nothing: from the phone that made the last one, one its envelopes' order puts before it
     * (§7.6), whatever time it carries; from another of the person's phones, one sent earlier. An
     * alert when the battery runs low, and a line in the list when someone pauses or shares
     * approximately, or shares exactly again; never for a report hours old.
     */
    private suspend fun status(d: Delivery, ts: Long, sharing: String?) {
        val p = d.payload
        val key = b64(d.sender.accountId)
        val device = b64(d.sender.id)
        val pct = p.long("bat")?.takeIf { it in 0..100 }?.toInt()
        val charging = (p.fields["chg"] as? Json.Bool)?.value
        val fresh = host.now().toLong() - ts < FRESH_MS
        val alerts = ArrayList<Pair<AlertKind, String>>()
        lock.withLock {
            val last = rec.statusSeqs[device]
            if (last != null && d.seq <= last) return@withLock
            rec.statusSeqs[device] = d.seq
            if (pct != null) rec.batteryBy[device] = Bat(pct, charging, ts, device)
            if (pct != null) {
                val old = rec.battery[key]
                if (old == null || old.device == device || old.ts < ts) {
                    rec.battery[key] = Bat(pct, charging, ts, device)
                    val wasLow = old != null && old.pct <= LOW_BATTERY && old.charging != true
                    val low = pct <= LOW_BATTERY && charging != true
                    val lastAlert = rec.batteryAlertAt[key]
                    if (low && !wasLow && fresh && (lastAlert == null || ts - lastAlert !in 0 until BATTERY_ALERT_EVERY_MS)) {
                        rec.batteryAlertAt[key] = ts
                        alerts.add(AlertKind.BATTERY to "$pct% and not charging.")
                    }
                }
            }
            if (sharing != null) {
                val old = rec.sharing[key]
                if (old == null || old.device == device || old.ts < ts) {
                    rec.sharing[key] = Shared(sharing, ts, device)
                    if (old != null && old.how != sharing && fresh) {
                        alerts.add((if (sharing == "sharing") AlertKind.RESUMED else AlertKind.PAUSED) to sharing)
                    }
                }
            }
            saveSoon()
        }
        for ((kind, detail) in alerts) {
            val name = nameOrSomeone(d.sender.accountId)
            when (kind) {
                AlertKind.BATTERY -> addAlert(kind, d.sender.accountId, "$name's phone is low on battery", detail)
                AlertKind.RESUMED -> addAlert(kind, d.sender.accountId, "$name shares their location again", "Exact location, since ${host.timeOfDay(ts)}.")
                else -> addAlert(
                    kind,
                    d.sender.accountId,
                    if (detail == "paused") "$name paused sharing" else "$name shares an approximate location",
                    "Since ${host.timeOfDay(ts)}.",
                )
            }
        }
    }

    /** A check-in (§8.2 `checkin`): a position the person chose to send, with a note perhaps. */
    private suspend fun checkedIn(d: Delivery) {
        val p = d.payload
        val pos = positionOf(p) ?: return
        val from = d.sender.accountId
        val note = cleanText(p.string("note")) ?: cleanText(p.string("place"))
        place(d, pos)
        val late = lateWords(d)
        log("checkin", "state" to "received", "from" to b64(d.sender.id), "age_ms" to d.openedAt.toLong() - pos.ts, "note" to (note != null), "late" to (late != null))
        val name = nameOrSomeone(from)
        val text = if (late == null) note ?: "At ${host.timeOfDay(pos.ts)}." else "That was $late. $CAME_LATE" + (note?.let { "\n$it" } ?: "")
        addAlert(AlertKind.CHECK_IN, from, "$name checked in", text)
        refresh()
    }

    /**
     * Whether what happened at [ts] is recent enough to ring for. Older news goes into the list
     * without a sound: a phone that was off for a night, or whose messages waited somewhere, would
     * otherwise ring for each of them at once. It goes by the time of what happened and not of the
     * message, which may have waited on the sender's phone.
     */
    internal fun fresh(ts: Long): Boolean = host.now().toLong() - ts < FRESH_MS

    /** When [ts] was, in words that also hold when it isn't today: "at 14:05", "9 hours ago, at 14:05", "about 3 days ago, at 14:05". */
    internal fun whenIt(ts: Long): String = (if (fresh(ts)) "" else agoWords(host.now().toLong() - ts) + " ago, ") + "at ${host.timeOfDay(ts)}"

    /**
     * When [d] was sent, in words, if that is more than an hour ago ([FRESH_MS]); null if it isn't.
     * A server can keep a message back for weeks, and it would read as new by its time of day. It
     * goes by `sent_at`, which the sender signed, against this phone's trusted time and its own
     * clock, whichever says longer: the server can hold the first back by signing old times (§8.4).
     */
    private suspend fun lateWords(d: Delivery): String? {
        val sentAt = d.asSent.sentAt.toLong()
        val ago = maxOf(d.openedAt.toLong(), wallNow()) - sentAt
        return if (ago > FRESH_MS) "${agoWords(ago)} ago, at ${host.timeOfDay(sentAt)}" else null
    }

    /**
     * An SOS (§8.2 *SOS*): a start, an update with a new position, or its end. A person's messages
     * count in the order they were sealed, by their envelopes ([SosRec.isBefore]) and not by the time
     * of the position each carries: a start may carry one from before the last SOS ended. A start
     * always starts one. An update does if this phone never heard of the SOS, but once one ended,
     * only with a position from after that.
     */
    private suspend fun sos(d: Delivery) {
        val p = d.payload
        val pos = positionOf(p) ?: return
        val state = p.string("state") ?: return
        if (state != "start" && state != "update" && state != "cancel") return
        val from = d.sender.accountId
        val key = b64(from)
        val note = cleanText(p.string("note"))
        // A cause this phone doesn't know makes an ordinary SOS (§8.1).
        val crash = state != "cancel" && p.string("cause") == CrashDetection.CAUSE
        val at = d.sentAt.toLong()
        val device = b64(d.sender.id)
        val change = lock.withLock {
            val old = rec.sos[key]
            // Handed over once more, since the app was stopped or failed after it kept this (§7.6): the person may not have been told yet.
            if (old != null && old.device == device && old.seq == d.seq) return@withLock if (!old.active) "ended" else if (old.startedAt == at) "started" else "updated"
            if (old != null && !old.isBefore(device, d.seq, at)) return@withLock null
            if (state == "update" && old?.active == false && pos.ts <= old.at) return@withLock null
            val active = old?.takeIf { it.goesOn(at) }
            val starts = state == "start" || active == null
            rec.sos[key] = if (state == "cancel") {
                SosRec(false, active?.startedAt ?: at, pos.ts, pos.latE7, pos.lonE7, pos.accM, null, false, device, d.seq, at)
            } else {
                SosRec(
                    true, if (starts) at else active.startedAt, pos.ts, pos.latE7, pos.lonE7, pos.accM, note ?: active?.note,
                    crash || (state != "start" && active?.crash == true), device, d.seq, at,
                )
            }
            save()
            when {
                state == "cancel" -> if (active != null) "ended" else "none"
                starts -> "started"
                else -> "updated"
            }
        } ?: return
        place(d, pos)
        // A guardian counts an SOS update as a position (§8.4): a phone in an SOS sends no other.
        teens.heardFrom(d, null, pos.ts, position = true)
        val late = lateWords(d)
        log("sos", "state" to state, "from" to b64(d.sender.id), "age_ms" to d.openedAt.toLong() - pos.ts, "change" to change, "late" to (late != null))
        val name = nameOrSomeone(from)
        val noteLine = note?.let { "\n$it" } ?: ""
        val time = late ?: "at ${host.timeOfDay(at)}"
        // One that came late is still shown as going on if nobody ended it and it isn't run out, as on the phones that heard it in time.
        val look = (if (late != null) " $CAME_LATE" else "") +
            if (d.openedAt.toLong() - at < SOS_LASTS_MS) " Open Kinfold to see where they are" else " Check on them"
        when (change) {
            "started" -> if (crash) {
                addAlert(
                    AlertKind.SOS,
                    from,
                    "$name may have been in a crash",
                    "$name's phone felt what may have been a crash $time, and they didn't say they were OK.$look, and call them.$noteLine",
                )
            } else {
                addAlert(AlertKind.SOS, from, "SOS from $name", "$name started an SOS $time.$look.$noteLine")
            }
            "ended" -> addAlert(AlertKind.SOS_ENDED, from, "$name ended the SOS", if (late != null) "That was $late." else "At ${host.timeOfDay(at)}.")
        }
        refresh()
    }

    /** A position that came with a check-in or an SOS: kept as the person's latest if it is later, and in their history. */
    private suspend fun place(d: Delivery, pos: Seen) {
        history.add(d.sender.accountId.hex, listOf(Point(pos.ts, pos.latE7, pos.lonE7, pos.accM, false)))
        lock.withLock {
            val key = b64(d.sender.accountId)
            val last = rec.seqs[b64(d.sender.id)]
            if (last != null && d.seq <= last) return@withLock
            rec.seqs[b64(d.sender.id)] = d.seq
            keepFromDevice(d.sender.id, pos, inOrder = last != null)
            val old = rec.seen[key]
            if (isNewer(key, d.sender.id, pos.ts, inOrder = last != null)) {
                rec.seen[key] = pos.copy(bat = old?.bat, charging = old?.charging, act = null)
                rec.seenFrom[key] = b64(d.sender.id)
            }
            rec.heard[key] = maxOf(rec.heard[key] ?: 0, pos.ts)
            saveSoon()
        }
    }

    /** The position fields of a payload, each in its range, or null. */
    private fun positionOf(p: Json.Obj): Seen? {
        val ts = p.long("ts") ?: return null
        val lat = p.long("lat")?.takeIf { it in -900_000_000L..900_000_000L } ?: return null
        val lon = p.long("lon")?.takeIf { it in -1_800_000_000L..1_800_000_000L } ?: return null
        val acc = p.long("acc")?.takeIf { it >= 0 } ?: return null
        return Seen(ts, lat, lon, acc, null, null, null)
    }

    internal suspend fun nameOrSomeone(account: Bytes): String = lock.withLock { rec.names[b64(account)] } ?: "Someone in your family"

    /** Adds an alert to the list, and hands one worth a notification to the app, unless it is to go without one ([ring], [fresh]). */
    internal suspend fun addAlert(kind: AlertKind, account: Bytes?, title: String, text: String, device: Bytes? = null, ring: Boolean = true): Alert {
        val wall = wallNow()
        val a = lock.withLock {
            rec.alertSeq += 1
            val a = Alert(rec.alertSeq, kind, account, host.now().toLong(), title, text, device)
            rec.alerts.add(a)
            if (kind.notifies) note(a, ring)
            trimAlerts(wall)
            save()
            a
        }
        log("alert", "kind" to kind.wire, "id" to a.id)
        if (kind.notifies && kind != AlertKind.SILENCE) (if (ring) onAlert else onQuiet)?.invoke(if (hidesNames()) a.plain() else a)
        return a
    }

    /**
     * Notifies the person of [kind] without listing it, as a chat message: the chat lists those.
     * While the person hides names in notifications, only what happened. Without a sound unless [ring].
     */
    internal suspend fun notify(kind: AlertKind, account: Bytes?, title: String, text: String, ring: Boolean = true) {
        val a = Alert(0, kind, account, host.now().toLong(), title, text)
        lock.withLock {
            note(a, ring)
            saveSoon()
        }
        (if (ring) onAlert else onQuiet)?.invoke(if (hidesNames()) a.plain() else a)
    }

    /** Notes an alert the app is about to get, and shows unless [showsEach] is off. Under [lock]. */
    private fun note(a: Alert, ring: Boolean) {
        if (showsEach) {
            rec.said = a
        } else {
            rec.unsaid.add(Unsaid(a, ring))
            while (rec.unsaid.size > MAX_UNSAID) rec.unsaid.removeAt(0)
        }
    }

    /**
     * The next alert for a push's notification to say, as it says it now, or null if all have been
     * said: an urgent one before the others, one with a sound before one without, and the newest first.
     */
    internal suspend fun sayNext(): Unsaid? = lock.withLock {
        dropStale()
        val order = compareBy<IndexedValue<Unsaid>>({ it.value.alert.kind.urgent }, { it.value.ring }, { it.index })
        val next = rec.unsaid.withIndex().maxWithOrNull(order) ?: return@withLock null
        rec.unsaid.removeAt(next.index)
        rec.said = next.value.alert
        saveSoon()
        next.value.copy(alert = asSaid(next.value.alert))
    }

    /** The last alert this phone notified its person of, as a notification says it now, if it is no older than [SAY_MS]. */
    internal suspend fun saidLast(): Alert? = lock.withLock {
        dropStale()
        rec.said?.let { asSaid(it) }
    }

    private fun asSaid(a: Alert): Alert = if (rec.hideNames) a.plain() else a

    /** Forgets what is too old for a push to be about. Whether there was any. Under [lock]. */
    private fun dropStale(): Boolean {
        val now = host.now().toLong()
        fun stale(a: Alert) = now - a.at !in -SAY_MS..SAY_MS
        val gone = rec.unsaid.removeAll { stale(it.alert) }
        if (rec.said?.let { stale(it) } != true) return gone
        rec.said = null
        return true
    }

    /** The units the person chose, read without waiting for the lock. */
    internal fun unitsNow(): Units = rec.units

    /**
     * A teen's driving alerts go once they are older than the teen's `history_days` (§5.5): on a
     * guardian's phone those about the teen, on the teen's own phone what it told.
     */
    private suspend fun trimDrivingAlerts(st: CircleState, me: Bytes) {
        val now = host.now().toLong()
        val myDays = st.members[me]?.takeIf { it.role == Role.TEEN }?.rules?.historyDays
        lock.withLock {
            val gone = rec.alerts.removeAll { a ->
                val days = when (a.kind) {
                    AlertKind.SPEED, AlertKind.PHONE_USE -> a.account?.let { st.members[it] }?.rules?.historyDays
                    AlertKind.DRIVE_TOLD -> myDays
                    else -> null
                } ?: return@removeAll false
                now - a.at > days * 86_400_000L
            }
            // Nor is what a notification says kept any longer than it is needed.
            if (dropStale() || gone) save()
        }
    }

    /**
     * Keeps the newest [Alert.KEEP] alerts of the last 30 days. An alert goes only once it is that
     * old by this phone's own clock, [wall], as well as by trusted time: a server that pushes
     * trusted time a month on (§8.4) doesn't empty the list.
     */
    private fun trimAlerts(wall: Long) {
        val now = minOf(host.now().toLong(), wall)
        rec.alerts.removeAll { now - it.at > Alert.KEEP_MS }
        while (rec.alerts.size > Alert.KEEP) rec.alerts.removeAt(0)
    }

    /**
     * This phone's own wall clock, which no server sets: the host's clock before there is a client.
     * What is counted by the day for the person's sake is counted by it, where trusted time (§8.4)
     * would leave the count to the server.
     */
    internal suspend fun wallNow(): Long = client()?.clock?.wallNow()?.toLong() ?: host.now().toLong()

    /** Now by each of the phone's clocks ([Moment]), for what no one of them may hold up alone. */
    internal suspend fun moment(): Moment {
        val clock = client()?.clock
        return Moment(host.now().toLong(), clock?.wallNow()?.toLong(), clock?.monotonicNow())
    }

    /** The person has seen the alerts list. */
    suspend fun alertsSeen() {
        lock.withLock {
            rec.alertsSeen = rec.alertSeq
            rec.unsaid.clear()
            save()
        }
        refresh()
    }

    /**
     * A live-view request (§8.2): honoured at most once a minute for each person who asks, and
     * only while sharing is on, for the time asked within 30 seconds to 5 minutes. Every request is
     * recorded where the person can see it.
     */
    private suspend fun live(d: Delivery, sharing: Boolean): Long? {
        val from = d.sender.accountId
        val nowMs = host.now().toLong()
        val until = d.payload.long("until")
        val forMs = (until?.let { it - nowMs } ?: LIVE_MS).coerceIn(30_000L, 300_000L)
        val exact = teens.sharingNow().precision == Precision.EXACT
        val honored = lock.withLock {
            val last = rec.live.lastOrNull { it.from == from && it.honored }
            // Never more precisely than the person's setting allows (§8.2): only while sharing exactly.
            val ok = sharing && exact && (last == null || nowMs - last.at !in 0 until LIVE_EVERY_MS)
            rec.live.add(LiveAsk(from, nowMs, ok))
            while (rec.live.size > MAX_LIVE) rec.live.removeAt(0)
            save()
            ok
        }
        log(
            "live_req",
            "state" to "received",
            "from" to b64(d.sender.id),
            "sent_at" to d.sentAt,
            "received_at" to d.receivedAt,
            "opened_at" to d.openedAt,
            "for_ms" to forMs,
            "honored" to honored,
        )
        refresh()
        return if (honored) forMs else null
    }

    /**
     * The server says a phone this account watches has gone quiet (§14.1). The text for the alert, or
     * null if the person was told of the same quiet before.
     */
    suspend fun silence(alert: SilenceAlert): Pair<String, String>? {
        val c = client()
        val account = c?.state(alert.circleId)?.device(alert.watchedDevice)?.accountId
        val name = account?.let { lock.withLock { rec.names[b64(it)] } } ?: "A family member"
        log("silence", "device" to b64(alert.watchedDevice), "last_seen_at" to alert.lastSeenAt, "sent_at" to alert.sentAt)
        teens.serverSaidQuiet(alert.watchedDevice)
        val quiet = "quiet/${b64(alert.watchedDevice)}/${alert.lastSeenAt}"
        if (taken(quiet)) return null
        val since = if (alert.lastSeenAt > 0UL) " since " + host.timeOfDay(alert.lastSeenAt.toLong()) else ""
        val title = "No updates from $name's phone"
        val text = "Kinfold hasn't heard from it$since. It may be off, out of battery or without a connection."
        addAlert(AlertKind.SILENCE, account, title, text, alert.watchedDevice)
        isNew(quiet)
        refresh()
        return if (hidesNames()) AlertKind.SILENCE.plainTitle to AlertKind.SILENCE.plainText else title to text
    }

    /** Whether notifications leave out names, places and notes. */
    internal suspend fun hidesNames(): Boolean = lock.withLock { rec.hideNames }

    /** How an adult's phone shares at [nowMs], by their choice and their schedule. Under [lock]. */
    internal fun adultSharing(nowMs: Long): TeenRules.Effective = Schedules.effective(rec.schedule, rec.scheduleTz, rec.precision, rec.choiceAt, nowMs)

    /**
     * Sets this adult's own schedule ([Schedules]): [windows] read in the zone [tz]. A window
     * open now applies at once, and a heartbeat tells the family how the phone shares. False if
     * the schedule doesn't hold together, or this phone's person is a teen, whose rules decide.
     */
    suspend fun setSchedule(windows: List<Window>, tz: String): Boolean {
        if (!Schedules.isValid(windows, tz)) return false
        val c = client()
        val st = c?.circles()?.firstOrNull()?.let { c.state(it) }
        if (c != null && st?.members?.get(c.keys.accountId)?.role == Role.TEEN) return false
        lock.withLock {
            rec.schedule = windows.toList()
            rec.scheduleTz = if (windows.isEmpty()) "" else tz
            save()
        }
        log("schedule", "windows" to windows.size)
        teens.tellChange("schedule")
        refresh()
        return true
    }

    /** How distances and speeds read on this phone's screens (plan §11). */
    suspend fun setUnits(to: Units) {
        lock.withLock {
            rec.units = to
            save()
        }
        log("settings", "units" to to.wire)
        refresh()
    }

    /**
     * Makes notifications leave out names, places and notes, or put them back (plan §10,
     * lock-screen privacy): a notification shows on the lock screen, a watch or a car's display.
     * The alerts list in the app keeps everything.
     */
    suspend fun setHideNames(on: Boolean) {
        lock.withLock {
            rec.hideNames = on
            save()
        }
        log("settings", "hide_names" to on)
        refresh()
    }

    /** A watch this account held has ended (API.md §8). */
    suspend fun watchEnded(watchedDevice: Bytes, reason: String) {
        val c = client() ?: return
        val account = c.circles().firstOrNull()?.let { c.state(it) }?.device(watchedDevice)?.accountId
        log("watch", "state" to "ended_by_server", "device" to b64(watchedDevice), "reason" to reason)
        if (account != null) {
            lock.withLock {
                rec.watching.remove(b64(account))
                save()
            }
        }
        refresh()
    }

    /**
     * [sender]'s heartbeat says it sees the circle differently from this device at the same head
     * of the log (§6.9). Nothing changes because of it. It is logged, and an admin's phone lists
     * it, at most once a day for each device, so that someone who can act knows.
     */
    suspend fun stateDiffers(sender: Device) {
        val c = client() ?: return
        val id = c.circles().firstOrNull() ?: return
        val admin = c.state(id)?.members?.get(c.keys.accountId)?.admin == true
        val key = b64(sender.id)
        val wall = wallNow()
        val due = lock.withLock { Mend.tellAgain(rec.differsAt, key, DIFFERS_EVERY_MS, wall).also { if (it) save() } }
        log("state_differs", "device" to key, "told" to (due && admin))
        if (!due || !admin) return
        val device = if (sender.kind == DeviceKind.TABLET) "tablet" else "phone"
        addAlert(
            AlertKind.DISAGREE,
            sender.accountId,
            "${nameOrSomeone(sender.accountId)}'s $device sees the family differently",
            "It and this device agree on the family's log but not on what it says, such as who guards whom. Nothing changes because of it. " +
                "Updating Kinfold on both usually fixes it; if it keeps happening, report it.",
        )
    }

    /**
     * [sender], whose signature verified, named a part of the family's log that the server won't
     * show this phone (§7.7). The client has stopped sending; the person hears of it once, naming
     * the device, and what to do.
     */
    suspend fun forked(sender: Device) {
        val key = b64(sender.id)
        val told = lock.withLock {
            (key in rec.forkTold).also {
                if (!it) {
                    rec.forkTold.add(key)
                    save()
                }
            }
        }
        log("forked", "device" to key, "told" to !told)
        if (!told) {
            val theirs = "${nameOrSomeone(sender.accountId)}'s ${deviceWord(sender.kind)}"
            addAlert(
                AlertKind.FORKED,
                sender.accountId,
                "This phone has stopped sending to your family",
                "$theirs knows of a change to your family that your server hasn't shown this phone, and your server may be hiding it. " +
                    "Until the server shows it, this phone sends nothing: " +
                    "no location, messages, check-ins or SOS, and it doesn't show what $theirs sends. " +
                    "Check with them in person that you both see the same people and devices in the family, and tell whoever runs your server. " +
                    "It sends again by itself once the server shows this phone that change, or you can let it from the red card on the home screen.",
            )
        }
        refresh()
    }

    /**
     * [sender], whose signature verified, sent something in [circleId] without post-quantum
     * encryption when the family's log says it should have used it (§7.6 `downgraded`): to this
     * phone, which refused it, or, with [receivers], to those devices, beside a sound copy that
     * this phone opened. A server that keeps the family's changes from [sender] is how that comes
     * about, and one that does needn't deliver such a copy to the device it is for, so every phone
     * that can tell does. The person is told, naming the device: at most once a day for each
     * device in each circle, however it was noticed. It is logged by device ID only.
     *
     * The day is counted by this phone's own clock ([Mend.tellAgain]). The server delivers the
     * envelope, and can deliver it again, so by trusted time, which it moves, it could also tell the
     * person as often as it liked.
     */
    suspend fun downgraded(circleId: Bytes, sender: Device, receivers: List<Device> = emptyList()) {
        val key = b64(circleId) + "/" + b64(sender.id)
        val wall = wallNow()
        val due = lock.withLock { Mend.tellAgain(rec.downgradedAt, key, DOWNGRADED_EVERY_MS, wall).also { if (it) save() } }
        log("downgraded", "device" to b64(sender.id), "others" to receivers.size, "told" to due)
        if (!due) return
        val me = client()?.keys?.accountId
        val theirs = whoseDevice(sender, me)
        val what = when (receivers.size) {
            0 -> "A message from it wasn't protected against future quantum computers, though it should have been, so this phone didn't open it."
            1 -> {
                val to = receivers.single()
                val whose = if (to.accountId == me) "your" else "${nameOrSomeone(to.accountId)}'s"
                "A message it sent to $whose ${deviceWord(to.kind)} wasn't protected against future quantum computers, though it should have been."
            }
            else -> "A message it sent to ${receivers.size} of your family's devices wasn't protected against future quantum computers, though it should have been."
        }
        addAlert(
            AlertKind.DOWNGRADED,
            sender.accountId,
            "$theirs sent without post-quantum encryption",
            "$what Your server may be keeping your family's changes from that device. " +
                "${checkWith(sender, me)}, and if it keeps happening, tell whoever runs your server.",
            sender.id,
        )
        refresh()
    }

    /**
     * What [sender] sent in [circleId] was built on the family as it was before a change that this
     * phone has known for more than a day (§7.6): it still goes to [goes], devices no longer in the
     * family, and not to [misses], which are. A server that keeps the change from [sender] is how
     * that comes about, and [sender]'s person can't see it, so each phone that can tells its own:
     * at most once a day for each device in each circle, by this phone's own clock, as for
     * [downgraded]. It is logged by device ID only.
     */
    suspend fun unheard(circleId: Bytes, sender: Device, goes: List<FormerDevice>, misses: List<Device>) {
        val key = b64(circleId) + "/" + b64(sender.id)
        val wall = wallNow()
        val due = lock.withLock { Mend.tellAgain(rec.unheardAt, key, UNHEARD_EVERY_MS, wall).also { if (it) save() } }
        log("unheard", "device" to b64(sender.id), "goes" to goes.size, "misses" to misses.size, "told" to due)
        if (!due) return
        val c = client()
        val members = c?.state(circleId)?.members?.keys ?: emptySet()
        val me = c?.keys?.accountId
        val word = deviceWord(sender.kind)
        val theirs = whoseDevice(sender, me)
        val gone = goes.distinctBy { if (it.accountId in members) it.id else it.accountId }.map {
            val name = nameOf(it.accountId)
            when (it.accountId) {
                me -> "your ${deviceWord(it.kind)}, which was removed"
                in members -> "${name ?: "someone"}'s ${deviceWord(it.kind)}, which was removed"
                else -> if (name == null) "someone who is no longer in your family" else "$name, who is no longer in your family"
            }
        }
        val text = listOfNotNull(
            if (gone.isEmpty()) null else "What it sends still goes to ${gone.joinToString(" and to ")}.",
            if (misses.isEmpty()) null else "It sends nothing to ${named(misses, me)}.",
            if (gone.isEmpty() && misses.isEmpty()) "Devices came and went more than a day ago, and it doesn't know." else null,
            "Your server may be keeping your family's changes from that $word.",
            checkWith(sender, me) + ", and tell whoever runs your server.",
        ).joinToString(" ")
        addAlert(AlertKind.UNHEARD, sender.accountId, "$theirs hasn't heard of a change to your family", text, sender.id)
        refresh()
    }

    /**
     * What [sender] sent in [circleId] named everyone in the family but [devices], though the log it
     * was built on has them (§7.2). Kinfold always sends to all of them, and a server that keeps to
     * the rules refuses the rest, so the person hears of it once for each device left out.
     */
    suspend fun leftOut(circleId: Bytes, sender: Device, devices: List<Device>) {
        val keys = devices.map { b64(circleId) + "/" + b64(sender.id) + "/" + b64(it.id) }
        val due = lock.withLock { rec.leftOutTold.addAll(keys).also { if (it) save() } }
        log("left_out", "device" to b64(sender.id), "others" to devices.size, "told" to due)
        if (!due) return
        val me = client()?.keys?.accountId
        addAlert(
            AlertKind.LEFT_OUT,
            sender.accountId,
            "${whoseDevice(sender, me)} leaves someone out",
            "It sends nothing to ${named(devices, me)}. Kinfold always sends to everyone in the family, so that ${deviceWord(sender.kind)} may be running a changed app, " +
                "and your server lets it. ${checkWith(sender, me)}, and tell whoever runs your server.",
            sender.id,
        )
        refresh()
    }

    /**
     * What [sender] sent in [circleId] under [seq] failed by its own doing: it couldn't be opened,
     * or said what it may not (§7.6). A phone with a fault does that, or one with a changed app that
     * means to look alive to the server, whose silence watch counts what it can't read (§14.1). One
     * says little, so the person is told after [UNREADABLE_TIMES] within a day by this phone's own
     * clock, each `seq` counted once however often the server delivers it, and at most once a day for
     * each device in each circle. It is logged by device ID only.
     */
    suspend fun unreadable(circleId: Bytes, sender: Device, seq: ULong) {
        val key = b64(circleId) + "/" + b64(sender.id)
        val wall = wallNow()
        val due = lock.withLock {
            val told = rec.unreadableAt[key]
            if (told != null && told <= wall && wall - told < UNREADABLE_EVERY_MS) return@withLock false
            val seen = rec.unreadable.getOrPut(key) { HashMap() }
            seen.values.removeAll { it > wall || wall - it >= UNREADABLE_EVERY_MS }
            if (seq.toString() in seen) return@withLock false
            seen[seq.toString()] = wall
            val enough = seen.size >= UNREADABLE_TIMES
            if (enough) {
                rec.unreadable.remove(key)
                Mend.tellAgain(rec.unreadableAt, key, UNREADABLE_EVERY_MS, wall)
            }
            save()
            enough
        }
        if (!due) return
        log("unreadable", "device" to b64(sender.id))
        val me = client()?.keys?.accountId
        val word = deviceWord(sender.kind)
        addAlert(
            AlertKind.UNREADABLE,
            sender.accountId,
            "This phone can't read what ${named(listOf(sender), me)} sends",
            "$UNREADABLE_TIMES of its messages in the last day were broken, or said what that $word may not say. It may have a fault, or run a changed app. " +
                "Your server can't tell such messages from real ones, so it may not say so if that $word goes quiet. " +
                "Update Kinfold on both, and if it keeps happening, remove that $word from your family and add it again.",
            sender.id,
        )
        refresh()
    }

    /**
     * For more than a day the server has served less of the family's log than this phone verified
     * (§6.7). The client tells once for each stretch of it. This phone keeps its log and goes on
     * sending by it, which an honest server refuses until the log is put back.
     */
    suspend fun serverBehind() {
        log("behind")
        addAlert(
            AlertKind.BEHIND,
            null,
            "Your server has an old version of your family",
            "For more than a day your server's record of who is in your family has been older than this phone's. It may have been restored from a backup, " +
                "or it may be hiding changes. This phone keeps what it knows, but your server may refuse what it sends: locations, messages, check-ins and SOS. " +
                "Tell whoever runs your server. In repair mode, your phones put back what it lost.",
        )
        refresh()
    }

    /** [sender] at the start of a sentence: "Sam's phone", or "Your tablet" for one of [me]'s own. */
    private suspend fun whoseDevice(sender: Device, me: Bytes?): String =
        if (sender.accountId == me) "Your ${deviceWord(sender.kind)}" else "${nameOrSomeone(sender.accountId)}'s ${deviceWord(sender.kind)}"

    /** [all] in the middle of a sentence: "your tablet or Sam's phone". */
    private suspend fun named(all: List<Device>, me: Bytes?): String =
        all.map { (if (it.accountId == me) "your " else "${nameOf(it.accountId) ?: "someone"}'s ") + deviceWord(it.kind) }.joinToString(" or ")

    /** What to do about a device that may see the family differently, but for the full stop. */
    private fun checkWith(sender: Device, me: Bytes?): String = if (sender.accountId == me) {
        "Check that your ${deviceWord(sender.kind)} sees the same people and devices in the family as this phone"
    } else {
        "Check with them in person that you both see the same people and devices in the family"
    }

    /**
     * This phone was just added to its person's account by [sender], which had lost post-quantum
     * encryption: its answer came with today's encryption alone, though both had X-Wing keys in
     * the family's log (§10.3). What it carried, the account's key and the family's secrets, has
     * arrived by now, so the person is told what happened and what to do about the other device.
     */
    suspend fun linkedWithoutPostQuantum(sender: Device) {
        log("linked_classical", "device" to b64(sender.id))
        val word = deviceWord(sender.kind)
        addAlert(
            AlertKind.DEVICE,
            sender.accountId,
            "This phone was added without post-quantum encryption",
            "The $word that added it can no longer use post-quantum encryption, so your account's key and your family's secrets " +
                "came to this phone with today's encryption only, which a future quantum computer could open from a recording. " +
                "That $word's key stays in use and can't be renewed: remove it from your family and add it again.",
        )
    }

    /**
     * This phone, recovered with a kit, couldn't take out the phones and tablets its person said
     * were lost (§10.4). The client keeps trying on each round and tells once for the recovery; the
     * person can remove them another way meanwhile.
     */
    suspend fun lostNotRemoved() {
        log("recovery", "state" to "lost_not_removed")
        addAlert(AlertKind.DEVICE, client()?.keys?.accountId, PostQuantumWords.LOST_TITLE, PostQuantumWords.LOST)
    }

    /**
     * This phone stopped the family requiring post-quantum encryption for a device that then
     * wasn't added, and can't make the family require it again, since it can no longer use it
     * itself (§16.7, [ClientListener.notRequiredAgain]). The day for older devices that its
     * yes opened runs on. Its person is told, so that another admin can end it.
     */
    suspend fun notRequiredAgain() {
        log("circle", "state" to "post_quantum_not_required_again")
        addAlert(AlertKind.PQ_REQUIRE, null, PostQuantumWords.REQUIRE_FAILED_TITLE, PostQuantumWords.REQUIRE_AGAIN_FAILED)
    }

    /**
     * This phone's post-quantum key has stayed out of the family's log for a day, though it kept
     * trying to publish it (§4.5). The client tells once for each stretch of failing, so the person
     * hears of it once; the log holds the fact and nothing else.
     */
    suspend fun keyNotPublished() {
        log("key", "state" to "not_published")
        addAlert(
            AlertKind.PQ_KEY,
            null,
            "This phone can't publish its post-quantum key",
            "For a day this phone has tried to give your family its post-quantum key, and couldn't. Your server may be refusing it. " +
                "Until your family has it, what this phone sends and receives is protected as before. " +
                "If it keeps happening, tell whoever runs your server.",
        )
    }

    /**
     * The server's log of the family has branched from the one this phone checked (§6.7). The
     * client has stopped sending, and keeps the mark until the server serves this phone's
     * history again; the person hears of it once each time it is set.
     */
    suspend fun branched() {
        log("branched")
        addAlert(
            AlertKind.FORKED,
            client()?.keys?.accountId,
            "This phone has stopped sending to your family",
            "Your server is showing a different history of your family than the one this phone checked. " +
                "It may have been restored from an old backup and taken new changes in place of what it lost, or it may be tampering. " +
                "Until it shows this phone's history again, this phone sends nothing: no location, messages, check-ins or SOS. " +
                "Tell whoever runs your server, and call your family if you need them.",
        )
        refresh()
    }

    private fun deviceWord(kind: DeviceKind): String = when (kind) {
        DeviceKind.PHONE -> "phone"
        DeviceKind.TABLET -> "tablet"
        DeviceKind.WEB -> "web browser"
        DeviceKind.HOME_ASSISTANT -> "Home Assistant install"
        DeviceKind.RECOVERY -> "recovery kit"
    }

    /** Lets this phone send to the family again after a fork (§7.7), once the person has checked that they and the device named see the same family. */
    suspend fun sendAgain() {
        val c = client() ?: return
        val id = c.circles().firstOrNull() ?: return
        c.sendAgain(id)
        log("forked", "state" to "send_again")
        refresh()
    }

    /**
     * Someone this phone waits for after a recovery confirmed the list it was given (§10.4). With
     * the last of them, [over], it tells the person, and sends the family what waited.
     */
    suspend fun confirmed(over: Boolean) {
        log("recovery", "state" to if (over) "confirmed" else "heard_from")
        if (over) {
            addAlert(AlertKind.FAMILY, client()?.keys?.accountId, WaitWords.OVER_TITLE, WaitWords.OVER)
            waited("confirmed")
        }
        refresh()
    }

    /** Lets this phone send to the family without waiting any longer (§10.4), once the person has checked who is in it. */
    suspend fun sendAnyway() {
        val c = client() ?: return
        val id = c.circles().firstOrNull() ?: return
        c.stopWaiting(id)
        log("recovery", "state" to "sent_anyway")
        refresh()
        waited("not waiting for the family")
    }

    /** What this phone held back while it waited goes now; not on the caller's own coroutine, which may be the stream's. */
    private fun waited(why: String) = background.launch { maintain(why) }

    /** The circle's log grew: tells of what changed (§6.8), and someone may have joined. */
    suspend fun logChanged() {
        if (client()?.let { outOfFamily(it) } == true) return
        changes.check()
        teens.logChanged()
        refresh()
        if (!admitting) maintain("log changed")
    }

    /** The phone's own latest fix, for its own row. */
    suspend fun mine(fix: Seen) {
        val c = client() ?: return
        val key = b64(c.keys.accountId)
        lock.withLock {
            rec.seen[key] = fix
            rec.heard[key] = fix.ts
            rec.seenFrom[key] = b64(c.keys.deviceId)
            keepFromDevice(c.keys.deviceId, fix, inOrder = true)
            saveSoon()
        }
        history.add(c.keys.accountId.hex, listOf(Point(fix.ts, fix.latE7, fix.lonE7, fix.accM, false)))
        places.fix(fix)
        refresh()
    }

    /** Rebuilds what the screens show from the circle's verified log and the records. */
    suspend fun refresh() {
        val c = client()
        val (alerts, unseen) = lock.withLock { rec.alerts.toList().asReversed() to rec.alerts.count { it.id > rec.alertsSeen } }
        if (c == null) {
            state.value = state.value.copy(
                setUp = host.hasDevice(),
                myName = rec.myName,
                alerts = alerts,
                unseenAlerts = unseen,
                precision = lock.withLock { adultSharing(host.now().toLong()).precision },
                mySos = rec.mySos?.startedAt,
                mySosSent = rec.mySos?.delivered == true,
                mySosUnwoken = rec.mySos?.let { it.delivered && !it.woken } == true,
                mySosEndOwed = owed.owes(Owed.SOS),
                historyDays = rec.historyDays,
                hideNames = rec.hideNames,
                units = rec.units,
                schedule = rec.schedule,
                scheduleTz = rec.scheduleTz,
                scheduledUntil = lock.withLock { adultSharing(host.now().toLong()).until },
            )
            return
        }
        val id = if (joining) null else c.circles().firstOrNull()
        val st: CircleState? = id?.let { c.state(it) }
        val me = c.keys.accountId
        val nowMs = host.now().toLong()
        val mine = st?.members?.get(me)
        val pq = c.postQuantum()
        val olderUntil = id?.let { c.olderDevicesUntil(it) }
        val leaving = c.stillIn(id)
        // A teen's phone shares as their rules allow, which can change with the clock alone.
        val precision = if (walks.sharingExactly(moment())) {
            Precision.EXACT
        } else {
            lock.withLock {
                if (mine?.role == Role.TEEN) TeenRules.effective(mine, rec.precision, rec.teens.choiceAt, nowMs).precision else adultSharing(nowMs).precision
            }
        }
        val (teen, pauseAsks) = lock.withLock {
            (if (st != null && mine != null) teens.view(st, mine, nowMs) else null) to teens.waiting(me)
        }
        val asks = if (st != null) checkInAsks.view(st, me, nowMs) else emptyMap()
        val people = lock.withLock {
            if (st != null) forgetGoneDevices(st)
            st?.members?.values?.map { m ->
                val key = b64(m.accountId)
                val bat = rec.battery[key]
                val byDevice = devicesOf(m, c.keys.deviceId)
                val from = rec.seenFrom[key]?.let { f -> byDevice.firstOrNull { b64(it.id) == f } }
                val withPosition = byDevice.filter { it.seen != null }
                val pins = if (m.role == Role.TEEN && withPosition.size > 1) {
                    withPosition.map { Pin(it.seen!!, it) }
                } else {
                    listOfNotNull(rec.seen[key]?.let { Pin(it, from?.takeIf { byDevice.size > 1 }) })
                }
                Person(
                    m.accountId,
                    if (m.accountId == me) rec.myName else rec.names[key],
                    m.accountId == me,
                    m.admin,
                    m.devices.size,
                    rec.seen[key],
                    rec.heard[key],
                    key in rec.watching,
                    bat?.pct ?: rec.seen[key]?.bat?.toInt(),
                    bat?.charging ?: rec.seen[key]?.charging,
                    if (m.accountId == me) precision.flag else rec.sharing[key]?.how,
                    rec.sos[key]?.takeIf { it.goesOn(nowMs) }?.let { Sos(it.startedAt, it.ts, it.latE7, it.lonE7, it.accM, it.note, it.crash) },
                    teens.info(m, me, nowMs),
                    byDevice,
                    from,
                    pins,
                    asks[key] ?: CheckInAsk(),
                    if (m.accountId == me) emptyList() else phone.words(m, rec.seenFrom[key]),
                )
            }?.sortedWith(compareBy({ !it.isMe }, { it.name?.lowercase() ?: "￿" })) ?: emptyList()
        }
        val watchers = lock.withLock { rec.grants.keys.mapNotNull { k -> Base64Url.decode(k)?.let { Bytes.of(it) } } }
        val links = links(c).map { linkOf(it) }
        val placeList = if (id != null && st != null) places.list(c, id, st) else emptyList()
        val (arrivals, whileApprox) = places.sharing()
        val (names, myName) = lock.withLock { rec.names.toMap() to rec.myName }
        val (messages, unread) = chat.shown(me) { a -> if (a == me) myName ?: "You" else names[b64(a)] ?: "Someone" }
        val (driveCards, driveSharing) = drives.shown(c, st, placeList) { a -> if (a == me) myName ?: "You" else names[b64(a)] ?: "Someone" }
        if (st != null) trimDrivingAlerts(st, me)
        val nameOf = { a: Bytes -> if (a == me) myName ?: "You" else names[b64(a)] ?: "Someone" }
        val (myWalk, walkList, unfollowed) = walks.shown(c, st, placeList, nameOf)
        val checks = arrivalChecks.shown(st, placeList, nameOf)
        val hide = lock.withLock { rec.hideNames }
        val deadlines = (walks.deadlines(hide, nameOf) + arrivalChecks.deadlines(c, hide, nameOf)).sortedBy { it.atMs }
        val forkedDevice = id?.let { c.forkedBy(it) }
        if (forkedDevice == null) {
            lock.withLock {
                if (rec.forkTold.isNotEmpty()) {
                    rec.forkTold.clear()
                    save()
                }
            }
        }
        val forkedBy = forkedDevice?.let { d -> st?.device(d)?.let { "${nameOf(it.accountId)}'s ${deviceWord(it.kind)}" } ?: "A device in your family" }
        state.value = state.value.copy(
            setUp = true,
            circleId = id,
            circleName = PlainText.line(st?.name, PlainText.MAX_CIRCLE_NAME),
            myName = rec.myName,
            people = people,
            liveAsks = lock.withLock { rec.live.toList().asReversed() },
            watchers = watchers,
            alerts = alerts,
            unseenAlerts = unseen,
            precision = precision,
            canChoosePrecision = mine?.role != Role.TEEN,
            teen = teen,
            pauseAsks = pauseAsks,
            mySos = rec.mySos?.startedAt,
            mySosSent = rec.mySos?.delivered == true,
            mySosUnwoken = rec.mySos?.let { it.delivered && !it.woken } == true,
            mySosEndOwed = owed.owes(Owed.SOS),
            links = links,
            linkNotes = LinkWords.notes(
                stopped = id != null && c.stoppedSending(),
                clocksApart = c.clock.wallDriftMs()?.let { abs(it) > PhoneSettings.CLOCK_OFF_MS } == true,
            ),
            historyDays = myHistoryDays(st, me),
            hideNames = lock.withLock { rec.hideNames },
            units = lock.withLock { rec.units },
            schedule = lock.withLock { rec.schedule },
            scheduleTz = lock.withLock { rec.scheduleTz },
            scheduledUntil = if (mine?.role == Role.TEEN) null else lock.withLock { adultSharing(nowMs).until },
            canChooseHistory = mine?.role != Role.TEEN,
            myPosition = lock.withLock {
                // Records from before devices were kept apart don't say where the person's position came from.
                rec.seenBy[b64(c.keys.deviceId)] ?: rec.seen[b64(me)]?.takeIf { rec.seenFrom[b64(me)] == null }
            },
            myDevices = mine?.devices?.values?.map { d ->
                MyDevice(d.id, d.kind, d.id == c.keys.deviceId, people.firstOrNull { it.isMe }?.byDevice?.firstOrNull { it.id == d.id }?.label, d.id in leaving)
            }
                ?.sortedBy { !it.thisPhone } ?: emptyList(),
            canLeave = st == null || mine?.admin != true || st.members.size == 1 || st.members.values.count { it.admin } > 1,
            webDevices = st != null && st.options and Options.WEB != 0L,
            homeAssistant = st != null && st.options and Options.HOME_ASSISTANT != 0L,
            homeAssistantWaitsFor = if (st == null || st.options and Options.HOME_ASSISTANT != 0L) {
                emptyList()
            } else {
                withoutPresence(st).map { nameOf(it) }.sorted()
            },
            serverTakesHomeAssistant = "presence_devices" in c.features,
            postQuantum = pq,
            requiresPostQuantum = st != null && requiresPostQuantum(st),
            postQuantumWaitsFor = if (st == null || requiresPostQuantum(st)) emptyList() else withoutPostQuantum(st).map { nameOf(it) }.sorted(),
            olderDevicesUntil = olderUntil?.let { if (it > Long.MAX_VALUE.toULong()) Long.MAX_VALUE else it.toLong() },
            // The conditions of [Client.requirePostQuantumNow], shown only while a day is under way.
            canRequireNow = st != null && olderUntil != null && mine?.admin == true && withoutPostQuantum(st).isEmpty() && c.sealsPostQuantum(id),
            postQuantumWaitsForPresence = st != null && !requiresPostQuantum(st) && onlyPresenceWithoutPostQuantum(st),
            olderNeedsAdmin = id != null && c.olderNeedsAdmin(id),
            serverMintsTokens = "member_tokens" in c.features,
            presence = if (st != null) homeAssistant.view(c, st, placeList, places.lastFixAt() > 0, nameOf) else HomeAssistantView(),
            places = placeList,
            placeArrivals = arrivals || mine?.role == Role.TEEN,
            canChoosePlaceArrivals = mine?.role != Role.TEEN,
            placeArrivalsWhileApprox = whileApprox,
            chat = messages,
            chatUnread = unread,
            canSearch = "search" in c.features,
            drives = driveCards,
            driveSharing = driveSharing,
            driving = drives.driving,
            myWalk = myWalk,
            walks = walkList,
            walkUnfollowed = unfollowed,
            arrivalChecks = checks,
            emergencyContacts = contacts.shown(),
            crashDetection = crashes.enabled,
            crashUntil = crashes.countdownUntil,
            forkedBy = forkedBy,
            cutBack = id?.let { c.behind(it) } == true,
            branched = id?.let { c.branched(it) } == true,
            waiting = id?.let { c.waitingFor(it) }?.let { Waiting(it.accounts, it.devices) },
            kitOld = st != null && kitOld(c, id, st),
            deadlines = deadlines,
        )
    }

    /** The last answer of [Client.kitIsOld], which reads the whole log, and the log's end it was for. */
    private var kitOldAt: Pair<Bytes, Boolean>? = null

    private suspend fun kitOld(c: Client, id: Bytes, st: CircleState): Boolean =
        (kitOldAt?.takeIf { it.first == st.head } ?: (st.head to c.kitIsOld(id)).also { kitOldAt = it }).second

    /** The name this phone knows for [account], or null. */
    suspend fun nameOf(account: Bytes): String? = lock.withLock { rec.names[b64(account)] }

    /** What this phone means to check, and when ([FamilyState.deadlines]), without the rest of [refresh]: for an iPhone's extension. */
    suspend fun deadlines(): List<Deadline> {
        val (names, hide) = lock.withLock { rec.names.toMap() to rec.hideNames }
        val nameOf = { a: Bytes -> names[b64(a)] ?: "Someone" }
        val checks = client()?.let { arrivalChecks.deadlines(it, hide, nameOf) } ?: emptyList()
        return (walks.deadlines(hide, nameOf) + checks).sortedBy { it.atMs }
    }

    /** [account]'s newest position as this phone keeps it, from whichever of their devices sent it. */
    internal suspend fun seenOf(account: Bytes): Seen? = lock.withLock { rec.seen[b64(account)] }

    /** How [account]'s phone last said it shares: `sharing`, `approx` or `paused`; null until it says. */
    internal suspend fun sharingOf(account: Bytes): String? = lock.withLock { rec.sharing[b64(account)]?.how }

    /** The latest position [device] sent, as this phone keeps it. */
    internal suspend fun latestFrom(device: Bytes): Seen? = lock.withLock { rec.seenBy[b64(device)] }

    // ---- keeping the records ----

    private var dirtySince = 0L

    internal fun save() {
        host.storage.write(FILE, rec.encode())
        dirtySince = 0
    }

    /**
     * Positions arrive often; they are written at most every half minute. Where other processes
     * share the files they are written at once: one that wrote the record meanwhile would undo them.
     */
    internal fun saveSoon() {
        val t = host.now().toLong()
        if (dirtySince == 0L) dirtySince = t
        if (host.storage.shared || t - dirtySince >= SAVE_EVERY_MS) save()
    }

    /**
     * Takes in what another process that shares the files wrote, as an iPhone's app extensions do,
     * and shows it. Each record does so by itself too, before anything changes it ([RecordLock]).
     */
    suspend fun reload() {
        for (l in locks) l.withLock {}
        history.reload()
        openLinks = null
        refresh()
    }

    /** Writes what [saveSoon] held back; the service calls it on its rounds and when it stops. */
    suspend fun flush() {
        lock.withLock { if (dirtySince != 0L) save() }
        history.flush()
        if (host.now().toLong() - prunedAt >= PRUNE_EVERY_MS) pruneHistory()
    }

    internal fun log(event: String, vararg fields: Pair<String, Any?>) = host.log(event, fields.toList())

    internal suspend fun attempt(what: String, block: suspend () -> Unit) {
        try {
            block()
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            log("failed", "what" to what, "error" to describe(e))
        }
    }

    companion object {
        const val FILE = "app-family"
        const val REKEY_WITHIN_MS = 60_000L

        /** How long this admin's phone tries to make the family require post-quantum encryption before telling the person ([requireTried]). */
        const val REQUIRE_TELL_AFTER_MS = 86_400_000L
        const val PROFILE_EVERY_MS = 6 * 86_400_000L

        /** The longest wait before a profile the server refused for rate is tried again. */
        const val RETRY_MAX_S = 300L
        const val WATCH_AFTER_MIN = 60
        const val GRANT_VALID_MS = 7 * 86_400_000L
        const val GRANT_RENEW_MS = 5 * 86_400_000L

        /** A server takes no grant dated further ahead of its clock than this (§14.1). */
        const val GRANT_AHEAD_MS = 600_000L
        const val INVITE_VALID_MS = 86_400_000L
        const val LIVE_MS = 120_000L
        const val LIVE_EVERY_MS = 60_000L
        const val MAX_LIVE = 100
        const val SAVE_EVERY_MS = 30_000L

        /** How many alerts are remembered to pass over one that comes again ([Records.alertsTaken]): more than a family's day has. */
        const val MAX_ALERTS_TAKEN = 200

        /** How long after an alert a push may still be about the same: the server tries one for some ten minutes (API.md §12). */
        const val SAY_MS = 15 * 60_000L

        /** The most alerts kept for the pushes that follow to say. */
        const val MAX_UNSAID = 50

        /** The history forgets its old days at start, and then at most this often. */
        const val PRUNE_EVERY_MS = 3_600_000L

        /** A battery at or under this, and not charging, is low (plan §10). */
        const val LOW_BATTERY = 15

        /** At most one low-battery alert for a person this often. */
        const val BATTERY_ALERT_EVERY_MS = 6 * 3_600_000L

        /** At most one alert this often for each device whose state hash differs (§6.9). */
        const val DIFFERS_EVERY_MS = 86_400_000L

        /** At most one alert this often for each device in a circle that sends without post-quantum encryption (§7.6). */
        const val DOWNGRADED_EVERY_MS = 86_400_000L

        /** The most often the person is told that one device hasn't heard of a change to the family (§7.6). */
        const val UNHEARD_EVERY_MS = 86_400_000L

        /** How many messages of one device must fail by its own doing within [UNREADABLE_EVERY_MS] before the person is told, and the most often they are (§7.6). */
        const val UNREADABLE_TIMES = 5
        const val UNREADABLE_EVERY_MS = 86_400_000L

        /** A report older than this when it arrives raises no alert of its own (a phone catching up on its inbox). */
        const val FRESH_MS = 3_600_000L

        /** An SOS with nothing new from it for this long is no longer shown as going on. */
        const val SOS_LASTS_MS = 12 * 3_600_000L

        /** Why the account can't be deleted while the server still lists it in a family this phone has forgotten. */
        const val STILL_LISTED = "Your family's server still lists you in your family, and this phone can't take you out of it. " +
            "Ask an admin to remove you, then delete your account again."

        /** A share link's updates go at most this often: the server's 5 seconds (API.md §11), with room for the network. */
        const val LINK_EVERY_MS = Shares.EVERY_MS + 500

        /** During this phone's SOS, an update goes up at most this often. */
        const val SOS_EVERY_MS = 15_000L

        /** The longest check-in or SOS note kept, in characters. */
        const val MAX_NOTE = 200

        /** A note as it is sent and shown: [PlainText.lines], at most [MAX_NOTE] characters; null if nothing is left. */
        fun cleanText(text: String?): String? = PlainText.lines(text, MAX_NOTE)

        fun b64(b: Bytes): String = Base64Url.encode(b.toByteArray())

        /**
         * What a phone or tablet is called on the screens: the name its profile gave, or its
         * kind. An iPhone names itself by its model identifier, such as `Apple iPhone14,5`, which
         * reads as "iPhone"; a simulator's, such as `Apple arm64`, as its kind.
         */
        internal fun deviceLabel(name: String?, kind: DeviceKind): String {
            val apple = name?.let { APPLE_MODEL.matchEntire(it) }
            val shown = when {
                apple == null -> name
                apple.groupValues[1].startsWith("i") -> apple.groupValues[1].takeWhile { it.isLetter() }
                else -> null
            }
            return shown ?: if (kind == DeviceKind.TABLET) "Tablet" else "Phone"
        }

        /** [labels] with each one that appears more than once numbered, in order: "Phone 1", "Phone 2". */
        internal fun numbered(labels: List<String>): List<String> {
            val counts = labels.groupingBy { it }.eachCount()
            val next = HashMap<String, Int>()
            return labels.map { l ->
                if ((counts[l] ?: 0) < 2) return@map l
                val n = (next[l] ?: 0) + 1
                next[l] = n
                "$l $n"
            }
        }

        private val APPLE_MODEL = Regex("""Apple (i(?:Phone|Pad|Pod)[0-9]+,[0-9]+|x86_64|arm64|i386)""")

        /** A teen's own asks stay in their list this long after they end. */
        const val ASK_KEPT_MS = 86_400_000L

        private const val CAME_LATE = "It reached this phone late."

        /** How long ago something was, [ms], in words: "1 hour 30 minutes", "30 hours", "about 3 days". */
        internal fun agoWords(ms: Long): String {
            val hours = ms / 3_600_000L
            return when {
                hours < 2 -> minutes((ms / 60_000L).toInt())
                hours < 48 -> "$hours hours"
                else -> "about ${(hours + 12) / 24} days"
            }
        }

        /** [n] minutes in words: "45 minutes", "2 hours", "1 hour 30 minutes". */
        fun minutes(n: Int): String {
            fun unit(k: Int, one: String) = "$k $one" + if (k == 1) "" else "s"
            val h = n / 60
            val m = n % 60
            return when {
                h == 0 -> unit(m, "minute")
                m == 0 -> unit(h, "hour")
                else -> unit(h, "hour") + " " + unit(m, "minute")
            }
        }
    }
}

/** What `app-family` holds: names, positions and times this phone learned, and its own choices. */
internal class Records {
    var myName: String? = null
    val names = HashMap<String, String>()
    val seen = HashMap<String, Seen>()
    val heard = HashMap<String, Long>()

    /**
     * The same for each phone or tablet, by device ID: its latest position, when it was last
     * heard from, and its battery; which device each person's [seen] came from; and each
     * device's name from its person's profile.
     */
    val seenBy = HashMap<String, Seen>()
    val heardBy = HashMap<String, Long>()
    val batteryBy = HashMap<String, Bat>()
    val seenFrom = HashMap<String, String>()
    val deviceNames = HashMap<String, String>()

    /**
     * The highest `seq` taken from each phone or tablet, by device ID, for a position ([seen],
     * [seenBy]), for its battery and how it shares ([battery], [sharing]), which a `loc` or an `hb`
     * may carry, and for a profile ([names], [deviceNames]): no lower one replaces what it set
     * (§7.6). In the file with what they guard, since the app starts again often, and on an iPhone
     * a push may start a process of its own.
     */
    val seqs = HashMap<String, ULong>()
    val statusSeqs = HashMap<String, ULong>()
    val profileSeqs = HashMap<String, ULong>()
    var profileAt = 0L
    var profileFor: Set<String> = emptySet()

    /** When this phone last granted each account a watch. */
    val grants = HashMap<String, Long>()

    /** The accounts whose phones let this one know when they go quiet. */
    val watching = HashSet<String>()
    val live = ArrayList<LiveAsk>()

    /** Each person's battery, as their phone last said; and when this phone last alerted that it ran low. */
    val battery = HashMap<String, Bat>()
    val batteryAlertAt = HashMap<String, Long>()

    /** How each person's phone last said it shares (§8.4). */
    val sharing = HashMap<String, Shared>()

    /** Each person's latest SOS message, going on or ended. */
    val sos = HashMap<String, SosRec>()

    /** The alerts list, oldest first; the last alert's number; and the newest the person has seen. */
    val alerts = ArrayList<Alert>()
    var alertSeq = 0
    var alertsSeen = 0

    /**
     * What the person was told of last, to pass over it when it comes again: arrivals, departures
     * and driving alerts as [Family.alertOf] names them, phones that went quiet, and people who
     * asked to join.
     */
    val alertsTaken = ArrayList<String>()

    /**
     * The last alert the phone notified its person of, and those that came where they couldn't be
     * shown at once ([Family.sayNext]), oldest first. One of a chat message isn't in [alerts].
     */
    var said: Alert? = null
    val unsaid = ArrayList<Unsaid>()

    /** How precisely this phone shares, and the approximate rules' state (§8.3). */
    var precision = Precision.EXACT
    val approx = ApproxGate()

    /** This phone's own SOS, while it lasts. */
    var mySos: MySos? = null

    /** Whether notifications leave out names, places and notes. */
    var hideNames = false

    /** How distances and speeds read. */
    var units = Units.METRIC

    /** An adult's own schedule, the zone it is read in, and when the person last chose how to share ([Schedules.effective]). */
    var schedule: List<Window> = emptyList()
    var scheduleTz = ""
    var choiceAt = 0L

    /** The open share links whose first view has been alerted, by link ID. */
    val linksOpened = HashSet<String>()

    /** How many days the history keeps, as the person chose; a teen's rules decide theirs. */
    var historyDays = History.DEFAULT_DAYS

    /** The `after_min` of each watch grant in [grants], where it isn't [Family.WATCH_AFTER_MIN]: a teen's rules set theirs. */
    val grantMin = HashMap<String, Int>()

    /** The `issued_at` of the newest grant this phone gave each watcher, which ending its watch names (API.md §8). */
    val grantTop = HashMap<String, Long>()

    /**
     * [grantTop] of [watcher], to name when ending its watch at [now]; null if there is none, or it
     * is dated further ahead than a server takes: naming none then refuses every grant up to
     * 10 minutes from now, and the server took no later one.
     */
    fun newestGrant(watcher: String, now: Long): Long? = grantTop[watcher]?.takeIf { it - now <= Family.GRANT_AHEAD_MS }

    /** Teens and guardians ([Teens]). */
    var teens = TeenRec()

    /** What phones say about their own settings ([PhoneSettings]). */
    var phone = PhoneRec()

    /** The circle whose changes were last told of, and its last entry told of ([CircleAlerts]). */
    var changesCircle: String? = null
    var changesSeq = -1L

    /** Identity keys that rotations in the circle retired, to warn if one comes back (§6.8). */
    val retiredKeys = HashSet<String>()

    /** When each device whose state hash differed from this one's was last alerted (§6.9), by device ID. */
    val differsAt = HashMap<String, Long>()

    /** The devices a fork was told for (§7.7), until the fork ends, so that each is told once. */
    val forkTold = HashSet<String>()

    /** When each device that sent without post-quantum encryption was last told of (§7.6), by circle and device ID. */
    val downgradedAt = HashMap<String, Long>()

    /** When this phone last told of each device that hadn't heard of a change (§7.6), by its own clock, and which devices it told were left out by which (§7.2). */
    val unheardAt = HashMap<String, Long>()
    val leftOutTold = HashSet<String>()

    /** By circle and device ID, the `seq` of each message that failed by its sender's own doing (§7.6) and when it came, by this phone's own clock, and when the person was last told. */
    val unreadable = HashMap<String, HashMap<String, Long>>()
    val unreadableAt = HashMap<String, Long>()

    /**
     * Since when this admin's phone has failed to make the family require post-quantum encryption,
     * by its own clock, and whether the person has been told; null while it isn't failing (§16.7).
     */
    var requireFailingSince: Long? = null
    var requireFailingTold = false

    /**
     * Puts right every time here that lies ahead of now ([Mend]). The position to send at once if
     * this phone's SOS is on and what it sent was dated ahead.
     */
    fun mend(m: Mend): Seen? {
        m.reports(seen, { it.ts }) { s, t -> s.copy(ts = t) }
        seenFrom.keys.retainAll(seen.keys)
        m.reports(seenBy, { it.ts }) { s, t -> s.copy(ts = t) }
        for (map in listOf(heard, heardBy)) m.reports(map, { it }) { _, t -> t }
        for (map in listOf(battery, batteryBy)) m.reports(map, { it.ts }) { b, t -> Bat(b.pct, b.charging, t, b.device) }
        m.reports(sharing, { it.ts }) { s, t -> Shared(s.how, t, s.device) }
        m.reports(sos, { maxOf(it.at, it.ts) }) { s, t ->
            SosRec(s.active, minOf(s.startedAt, t), minOf(s.ts, t), s.latE7, s.lonE7, s.accM, s.note, s.crash, s.device, s.seq, minOf(s.at, t))
        }
        m.limits(batteryAlertAt)
        for ((k, at) in grants.entries.toList()) if (at > m.now) grants[k] = 0
        profileAt = profileAt.takeIf { it <= m.now } ?: 0
        for (i in live.indices) if (live[i].at > m.now) live[i] = live[i].copy(at = m.now)
        for (i in alerts.indices) if (alerts[i].at > m.now) alerts[i] = alerts[i].copy(at = m.now)
        approx.sentAt = m.atMost(approx.sentAt)
        approx.cellSince = m.atMost(approx.cellSince)
        choiceAt = m.atMost(choiceAt)
        teens.mend(m)
        phone.mend(m)
        val mine = mySos ?: return null
        val last = maxOf(mine.startedAt, mine.sentAt, mine.last.ts)
        if (last <= m.now) return null
        if (mine.startedAt - m.now > Mend.DAY_MS) {
            mine.delivered = false
            mine.woken = false
        }
        mine.startedAt = m.atMost(mine.startedAt)
        mine.last = mine.last.copy(ts = m.atMost(mine.last.ts))
        mine.sentAt = 0
        mine.heardAt = m.atMost(mine.heardAt)
        return mine.last
    }

    fun encode(): ByteArray {
        val o = LinkedHashMap<String, Json>()
        myName?.let { o["name"] = Json.Str(it) }
        o["names"] = Json.Obj(names.mapValues { Json.Str(it.value) })
        o["seen"] = Json.Obj(seen.mapValues { seenJson(it.value) })
        o["heard"] = Json.Obj(heard.mapValues { Json.Num(it.value) })
        o["seen_by"] = Json.Obj(seenBy.mapValues { seenJson(it.value) })
        o["heard_by"] = Json.Obj(heardBy.mapValues { Json.Num(it.value) })
        o["battery_by"] = Json.Obj(batteryBy.mapValues { batJson(it.value) })
        o["seen_from"] = Json.Obj(seenFrom.mapValues { Json.Str(it.value) })
        o["device_names"] = Json.Obj(deviceNames.mapValues { Json.Str(it.value) })
        o["seqs"] = seqsJson(seqs)
        o["status_seqs"] = seqsJson(statusSeqs)
        o["profile_seqs"] = seqsJson(profileSeqs)
        o["profile_at"] = Json.Num(profileAt)
        o["profile_for"] = Json.Arr(profileFor.sorted().map { Json.Str(it) })
        o["grants"] = Json.Obj(grants.mapValues { Json.Num(it.value) })
        o["watching"] = Json.Arr(watching.sorted().map { Json.Str(it) })
        o["live"] = Json.Arr(live.map { Json.Arr(listOf(Json.Str(Family.b64(it.from)), Json.Num(it.at), Json.Bool(it.honored))) })
        o["battery"] = Json.Obj(battery.mapValues { batJson(it.value) })
        o["battery_alert_at"] = Json.Obj(batteryAlertAt.mapValues { Json.Num(it.value) })
        o["sharing"] = Json.Obj(sharing.mapValues { (_, h) -> Json.Arr(listOfNotNull(Json.Str(h.how), Json.Num(h.ts), h.device?.let { Json.Str(it) })) })
        o["sos"] = Json.Obj(sos.mapValues { (_, r) -> r.encode() })
        o["alerts"] = Json.Arr(alerts.map { it.encode() })
        o["alert_seq"] = Json.Num(alertSeq.toLong())
        o["alerts_seen"] = Json.Num(alertsSeen.toLong())
        o["alerts_taken"] = Json.Arr(alertsTaken.map { Json.Str(it) })
        said?.let { o["said"] = it.encode() }
        o["unsaid"] = Json.Arr(unsaid.map { Json.Arr(listOf(it.alert.encode(), Json.Bool(it.ring))) })
        o["precision"] = Json.Str(precision.wire)
        o["approx"] = Json.Arr(
            listOf(
                approx.reported?.let { Json.Arr(listOf(Json.Num(it.lat), Json.Num(it.lon))) } ?: Json.Null,
                Json.Num(approx.sentAt),
                approx.cell?.let { Json.Arr(listOf(Json.Num(it.lat), Json.Num(it.lon))) } ?: Json.Null,
                Json.Num(approx.cellSince),
            ),
        )
        o["links_opened"] = Json.Arr(linksOpened.sorted().map { Json.Str(it) })
        o["history_days"] = Json.Num(historyDays.toLong())
        o["hide_names"] = Json.Bool(hideNames)
        o["units"] = Json.Str(units.wire)
        o["schedule"] = Json.Arr(schedule.map { w -> Json.Arr(listOf(w.kind, w.days, w.startMin, w.endMin).map { Json.Num(it.toLong()) }) })
        o["schedule_tz"] = Json.Str(scheduleTz)
        o["choice_at"] = Json.Num(choiceAt)
        o["grant_min"] = Json.Obj(grantMin.mapValues { Json.Num(it.value.toLong()) })
        o["grant_top"] = Json.Obj(grantTop.mapValues { Json.Num(it.value) })
        o["teens"] = teens.encode()
        o["phone"] = phone.encode()
        changesCircle?.let { o["changes"] = Json.Arr(listOf(Json.Str(it), Json.Num(changesSeq))) }
        o["retired_keys"] = Json.Arr(retiredKeys.sorted().map { Json.Str(it) })
        o["differs_at"] = Json.Obj(differsAt.mapValues { Json.Num(it.value) })
        if (forkTold.isNotEmpty()) o["fork_told"] = Json.Arr(forkTold.sorted().map { Json.Str(it) })
        if (downgradedAt.isNotEmpty()) o["downgraded_at"] = Json.Obj(downgradedAt.mapValues { Json.Num(it.value) })
        if (unheardAt.isNotEmpty()) o["unheard_at"] = Json.Obj(unheardAt.mapValues { Json.Num(it.value) })
        if (unreadable.isNotEmpty()) o["unreadable"] = Json.Obj(unreadable.mapValues { (_, seen) -> Json.Obj(seen.mapValues { Json.Num(it.value) }) })
        if (unreadableAt.isNotEmpty()) o["unreadable_at"] = Json.Obj(unreadableAt.mapValues { Json.Num(it.value) })
        if (leftOutTold.isNotEmpty()) o["left_out_told"] = Json.Arr(leftOutTold.sorted().map { Json.Str(it) })
        requireFailingSince?.let { o["require_failing"] = Json.Arr(listOf(Json.Num(it), Json.Bool(requireFailingTold))) }
        mySos?.let { m ->
            o["my_sos"] = Json.Arr(
                listOf(
                    Json.Num(m.startedAt), Json.Bool(m.delivered), Json.Num(m.sentAt), Json.Num(m.last.latE7), Json.Num(m.last.lonE7), Json.Num(m.last.accM), Json.Num(m.last.ts),
                    m.cause?.let { Json.Str(it) } ?: Json.Null, Json.Bool(m.woken), Json.Bool(m.heard), Json.Num(m.heardAt),
                ),
            )
        }
        return Json.Obj(o).encode()
    }

    companion object {
        fun decode(data: ByteArray): Records? {
            val o = Json.parseObject(data, Json.Limits.MESSAGE) ?: return null
            val r = Records()
            r.myName = o.string("name")
            (o.fields["names"] as? Json.Obj)?.fields?.forEach { (k, v) -> PlainText.line((v as? Json.Str)?.value)?.let { r.names[k] = it } }
            (o.fields["seen"] as? Json.Obj)?.fields?.forEach { (k, v) -> seenOf(v)?.let { r.seen[k] = it } }
            (o.fields["heard"] as? Json.Obj)?.fields?.forEach { (k, v) -> (v as? Json.Num)?.let { r.heard[k] = it.value } }
            (o.fields["seen_by"] as? Json.Obj)?.fields?.forEach { (k, v) -> seenOf(v)?.let { r.seenBy[k] = it } }
            (o.fields["heard_by"] as? Json.Obj)?.fields?.forEach { (k, v) -> (v as? Json.Num)?.let { r.heardBy[k] = it.value } }
            (o.fields["battery_by"] as? Json.Obj)?.fields?.forEach { (k, v) -> batOf(v)?.let { r.batteryBy[k] = it } }
            (o.fields["seen_from"] as? Json.Obj)?.fields?.forEach { (k, v) -> (v as? Json.Str)?.let { r.seenFrom[k] = it.value } }
            (o.fields["device_names"] as? Json.Obj)?.fields?.forEach { (k, v) -> PlainText.line((v as? Json.Str)?.value)?.let { r.deviceNames[k] = it } }
            seqsOf(o.fields["seqs"], r.seqs)
            seqsOf(o.fields["status_seqs"], r.statusSeqs)
            seqsOf(o.fields["profile_seqs"], r.profileSeqs)
            r.profileAt = o.long("profile_at") ?: 0
            r.profileFor = ((o.fields["profile_for"] as? Json.Arr)?.items ?: emptyList()).mapNotNull { (it as? Json.Str)?.value }.toSet()
            (o.fields["grants"] as? Json.Obj)?.fields?.forEach { (k, v) -> (v as? Json.Num)?.let { r.grants[k] = it.value } }
            ((o.fields["watching"] as? Json.Arr)?.items ?: emptyList()).forEach { (it as? Json.Str)?.let { s -> r.watching.add(s.value) } }
            ((o.fields["live"] as? Json.Arr)?.items ?: emptyList()).forEach { item ->
                val a = (item as? Json.Arr)?.items ?: return@forEach
                val from = (a.getOrNull(0) as? Json.Str)?.value?.let { Base64Url.decode(it) } ?: return@forEach
                val at = (a.getOrNull(1) as? Json.Num)?.value ?: return@forEach
                r.live.add(LiveAsk(Bytes.of(from), at, (a.getOrNull(2) as? Json.Bool)?.value == true))
            }
            fun arr(j: Json?): List<Json>? = (j as? Json.Arr)?.items
            fun num(j: Json?): Long? = (j as? Json.Num)?.value
            fun pos(j: Json?): PositionE7? = arr(j)?.let { a -> num(a.getOrNull(0))?.let { lat -> num(a.getOrNull(1))?.let { PositionE7(lat, it) } } }
            (o.fields["battery"] as? Json.Obj)?.fields?.forEach { (k, v) -> batOf(v)?.let { r.battery[k] = it } }
            (o.fields["battery_alert_at"] as? Json.Obj)?.fields?.forEach { (k, v) -> num(v)?.let { r.batteryAlertAt[k] = it } }
            (o.fields["sharing"] as? Json.Obj)?.fields?.forEach { (k, v) ->
                val a = arr(v) ?: return@forEach
                r.sharing[k] = Shared((a.getOrNull(0) as? Json.Str)?.value ?: return@forEach, num(a.getOrNull(1)) ?: return@forEach, (a.getOrNull(2) as? Json.Str)?.value)
            }
            (o.fields["sos"] as? Json.Obj)?.fields?.forEach { (k, v) -> SosRec.decode(v)?.let { r.sos[k] = it } }
            arr(o.fields["alerts"])?.forEach { j -> Alert.decode(j)?.let { r.alerts.add(it) } }
            r.alertSeq = maxOf(o.long("alert_seq")?.toInt() ?: 0, r.alerts.maxOfOrNull { it.id } ?: 0)
            r.alertsSeen = o.long("alerts_seen")?.toInt() ?: 0
            arr(o.fields["alerts_taken"])?.forEach { (it as? Json.Str)?.let { s -> r.alertsTaken.add(s.value) } }
            r.said = o.fields["said"]?.let { Alert.decode(it) }
            arr(o.fields["unsaid"])?.forEach { j ->
                val a = arr(j) ?: return@forEach
                r.unsaid.add(Unsaid(Alert.decode(a.getOrNull(0) ?: return@forEach) ?: return@forEach, (a.getOrNull(1) as? Json.Bool)?.value ?: true))
            }
            r.precision = Precision.of(o.string("precision"))
            arr(o.fields["approx"])?.let { a ->
                r.approx.reported = pos(a.getOrNull(0))
                r.approx.sentAt = num(a.getOrNull(1)) ?: 0
                r.approx.cell = pos(a.getOrNull(2))
                r.approx.cellSince = num(a.getOrNull(3)) ?: 0
            }
            arr(o.fields["links_opened"])?.forEach { (it as? Json.Str)?.let { s -> r.linksOpened.add(s.value) } }
            r.hideNames = (o.fields["hide_names"] as? Json.Bool)?.value == true
            r.units = Units.of(o.string("units"))
            r.schedule = arr(o.fields["schedule"])?.mapNotNull { j ->
                val n = arr(j)?.map { num(it)?.toInt() } ?: return@mapNotNull null
                if (n.size != 4 || n.any { it == null }) return@mapNotNull null
                Window(n[0]!!, n[1]!!, n[2]!!, n[3]!!).takeIf { it.isValid }
            }?.take(Schedules.MAX_WINDOWS) ?: emptyList()
            r.scheduleTz = o.string("schedule_tz") ?: ""
            r.choiceAt = o.long("choice_at") ?: 0
            r.historyDays = o.long("history_days")?.takeIf { it in 1..History.MAX_DAYS.toLong() }?.toInt() ?: History.DEFAULT_DAYS
            (o.fields["grant_min"] as? Json.Obj)?.fields?.forEach { (k, v) -> num(v)?.let { r.grantMin[k] = it.toInt() } }
            (o.fields["grant_top"] as? Json.Obj)?.fields?.forEach { (k, v) -> num(v)?.let { r.grantTop[k] = it } }
            r.teens = TeenRec.decode(o.fields["teens"])
            r.phone = PhoneRec.decode(o.fields["phone"])
            arr(o.fields["changes"])?.let { a ->
                val circle = (a.getOrNull(0) as? Json.Str)?.value
                val seq = num(a.getOrNull(1))
                if (circle != null && seq != null) {
                    r.changesCircle = circle
                    r.changesSeq = seq
                }
            }
            arr(o.fields["retired_keys"])?.forEach { (it as? Json.Str)?.let { s -> r.retiredKeys.add(s.value) } }
            (o.fields["differs_at"] as? Json.Obj)?.fields?.forEach { (k, v) -> num(v)?.let { r.differsAt[k] = it } }
            (o.fields["fork_told"] as? Json.Arr)?.items?.forEach { (it as? Json.Str)?.value?.let(r.forkTold::add) }
            (o.fields["downgraded_at"] as? Json.Obj)?.fields?.forEach { (k, v) -> num(v)?.let { r.downgradedAt[k] = it } }
            (o.fields["unheard_at"] as? Json.Obj)?.fields?.forEach { (k, v) -> num(v)?.let { r.unheardAt[k] = it } }
            (o.fields["unreadable"] as? Json.Obj)?.fields?.forEach { (k, v) ->
                val seen = r.unreadable.getOrPut(k) { HashMap() }
                (v as? Json.Obj)?.fields?.forEach { (seq, at) -> num(at)?.let { seen[seq] = it } }
            }
            (o.fields["unreadable_at"] as? Json.Obj)?.fields?.forEach { (k, v) -> num(v)?.let { r.unreadableAt[k] = it } }
            (o.fields["left_out_told"] as? Json.Arr)?.items?.forEach { (it as? Json.Str)?.value?.let(r.leftOutTold::add) }
            arr(o.fields["require_failing"])?.let { a ->
                r.requireFailingSince = num(a.getOrNull(0))
                r.requireFailingTold = r.requireFailingSince != null && (a.getOrNull(1) as? Json.Bool)?.value == true
            }
            arr(o.fields["my_sos"])?.let { a ->
                val n = a.map { (it as? Json.Num)?.value }
                val delivered = (a.getOrNull(1) as? Json.Bool)?.value ?: false
                if (n.size >= 7 && n[0] != null && n[2] != null && n[3] != null && n[4] != null && n[5] != null && n[6] != null) {
                    r.mySos = MySos(
                        n[0]!!, Seen(n[6]!!, n[3]!!, n[4]!!, n[5]!!, null, null, null), (a.getOrNull(7) as? Json.Str)?.value, delivered,
                        // Kept by a version before these: told of, and rung for, once its start had gone.
                        woken = (a.getOrNull(8) as? Json.Bool)?.value ?: delivered,
                        heard = (a.getOrNull(9) as? Json.Bool)?.value ?: delivered,
                        heardAt = num(a.getOrNull(10)) ?: n[2]!!,
                        sentAt = n[2]!!,
                    )
                }
            }
            return r
        }

        private fun seenJson(s: Seen): Json = Json.Obj(
            buildMap {
                put("ts", Json.Num(s.ts))
                put("lat", Json.Num(s.latE7))
                put("lon", Json.Num(s.lonE7))
                put("acc", Json.Num(s.accM))
                s.bat?.let { put("bat", Json.Num(it)) }
                s.charging?.let { put("chg", Json.Bool(it)) }
                s.act?.let { put("act", Json.Str(it)) }
                if (s.mock) put("mock", Json.Bool(true))
            },
        )

        private fun seenOf(v: Json): Seen? {
            val s = v as? Json.Obj ?: return null
            return Seen(
                s.long("ts") ?: return null,
                s.long("lat") ?: return null,
                s.long("lon") ?: return null,
                s.long("acc") ?: return null,
                s.long("bat"),
                (s.fields["chg"] as? Json.Bool)?.value,
                s.string("act"),
                (s.fields["mock"] as? Json.Bool)?.value == true,
            )
        }

        /** As strings: a number in JSON holds no more than 63 bits here. */
        private fun seqsJson(seqs: Map<String, ULong>): Json = Json.Obj(seqs.mapValues { Json.Str(it.value.toString()) })

        private fun seqsOf(j: Json?, to: MutableMap<String, ULong>) {
            (j as? Json.Obj)?.fields?.forEach { (k, v) -> (v as? Json.Str)?.value?.toULongOrNull()?.let { to[k] = it } }
        }

        private fun batJson(b: Bat): Json =
            Json.Arr(listOfNotNull(Json.Num(b.pct.toLong()), b.charging?.let { Json.Bool(it) } ?: Json.Null, Json.Num(b.ts), b.device?.let { Json.Str(it) }))

        private fun batOf(v: Json): Bat? {
            val a = (v as? Json.Arr)?.items ?: return null
            return Bat(
                (a.getOrNull(0) as? Json.Num)?.value?.toInt() ?: return null,
                (a.getOrNull(1) as? Json.Bool)?.value,
                (a.getOrNull(2) as? Json.Num)?.value ?: return null,
                (a.getOrNull(3) as? Json.Str)?.value,
            )
        }
    }
}

/** A battery as a phone last reported it, and that phone's device ID (null in records from before it was kept). */
internal class Bat(val pct: Int, val charging: Boolean?, val ts: Long, val device: String?)

/** How a phone last said it shares (`sharing`, `approx` or `paused`), when, and its device ID (null in records from before it was kept). */
internal class Shared(val how: String, val ts: Long, val device: String?)

/**
 * Someone's latest SOS message: going on or ended, when it started, and its position, which was
 * taken at [ts]. And the envelope it came in, which says what comes after it: the [device] it came
 * from (null in records from before it was kept), its `seq`, and when it counts as sent, [at].
 */
internal class SosRec(
    val active: Boolean,
    val startedAt: Long,
    val ts: Long,
    val latE7: Long,
    val lonE7: Long,
    val accM: Long,
    val note: String?,
    val crash: Boolean,
    val device: String?,
    val seq: ULong,
    val at: Long,
) {
    /**
     * Whether an SOS message in an envelope [seq] from [device], sent at [at], comes after this one
     * (§8.2 *SOS*): by the envelopes' numbers from the same device, by when they were sent from another.
     */
    fun isBefore(device: String, seq: ULong, at: Long): Boolean = if (device == this.device) this.seq < seq else this.at < at

    /** Whether the SOS is still going on at [nowMs]: nobody ended it, and its last message isn't [Family.SOS_LASTS_MS] old. */
    fun goesOn(nowMs: Long): Boolean = active && nowMs - at < Family.SOS_LASTS_MS

    fun encode(): Json = Json.Arr(
        listOf(
            Json.Bool(active), Json.Num(startedAt), Json.Num(ts), Json.Num(latE7), Json.Num(lonE7), Json.Num(accM), note?.let { Json.Str(it) } ?: Json.Null, Json.Bool(crash),
            // As text: a sequence number may be past what a JSON number holds exactly.
            device?.let { Json.Str(it) } ?: Json.Null, Json.Str(seq.toString()), Json.Num(at),
        ),
    )

    companion object {
        fun decode(j: Json): SosRec? {
            val a = (j as? Json.Arr)?.items ?: return null
            if (a.size < 7) return null
            val n = a.subList(1, 6).map { (it as? Json.Num)?.value ?: return null }
            return SosRec(
                (a[0] as? Json.Bool)?.value ?: return null, n[0], n[1], n[2], n[3], n[4], (a[6] as? Json.Str)?.value, (a.getOrNull(7) as? Json.Bool)?.value == true,
                (a.getOrNull(8) as? Json.Str)?.value, (a.getOrNull(9) as? Json.Str)?.value?.toULongOrNull() ?: 0UL, (a.getOrNull(10) as? Json.Num)?.value ?: n[1],
            )
        }
    }
}

/**
 * This phone's own SOS: when it started, the latest position, and what the family knows of it.
 * [delivered] once the server has the start, and [woken] once it has woken their phones for it.
 * [heard] as soon as they may have heard of it at all, from before each message goes until it
 * surely didn't arrive; [heardAt] is when the last did or may have. [sentAt] is the last try that
 * the next one keeps its distance from.
 */
internal class MySos(
    var startedAt: Long,
    var last: Seen,
    val cause: String? = null,
    var delivered: Boolean = false,
    var woken: Boolean = false,
    var heard: Boolean = false,
    var heardAt: Long = 0,
    var sentAt: Long = 0,
)
