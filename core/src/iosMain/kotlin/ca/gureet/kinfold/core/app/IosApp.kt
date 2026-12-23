// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.app

import ca.gureet.kinfold.core.client.ApiException
import ca.gureet.kinfold.core.client.Client
import ca.gureet.kinfold.core.client.IdentityLockedException
import ca.gureet.kinfold.core.client.Joined
import ca.gureet.kinfold.core.client.KitLook
import ca.gureet.kinfold.core.client.KitMovedException
import ca.gureet.kinfold.core.client.LinkAsk
import ca.gureet.kinfold.core.client.PendingInvite
import ca.gureet.kinfold.core.client.PostQuantumLostException
import ca.gureet.kinfold.core.client.PostQuantumRequiredException
import ca.gureet.kinfold.core.client.Region
import ca.gureet.kinfold.core.client.Regions
import ca.gureet.kinfold.core.client.StorageLockedException
import ca.gureet.kinfold.core.client.StreamChange
import ca.gureet.kinfold.core.client.TransportException
import ca.gureet.kinfold.core.client.UrlSessionTransport
import ca.gureet.kinfold.core.client.WaitingException
import ca.gureet.kinfold.core.client.apnsRegistration
import ca.gureet.kinfold.core.client.join
import ca.gureet.kinfold.core.client.monotonicMillis
import ca.gureet.kinfold.core.client.regionUrl
import ca.gureet.kinfold.core.client.regions
import ca.gureet.kinfold.core.client.sessionHeaders
import ca.gureet.kinfold.core.client.wallMillis
import ca.gureet.kinfold.core.crypto.CryptoKitCrypto
import ca.gureet.kinfold.core.crypto.Primitives
import ca.gureet.kinfold.core.crypto.toByteArray
import ca.gureet.kinfold.core.identity.DeviceKind
import ca.gureet.kinfold.core.identity.SafetyCode
import ca.gureet.kinfold.core.log.Role
import ca.gureet.kinfold.core.log.Rules
import ca.gureet.kinfold.core.log.Window
import ca.gureet.kinfold.core.push.PushMessage
import ca.gureet.kinfold.core.push.PushReceipt
import ca.gureet.kinfold.core.rendezvous.Invite
import ca.gureet.kinfold.core.wire.Base64Url
import ca.gureet.kinfold.core.wire.Bytes
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineExceptionHandler
import kotlinx.coroutines.Job
import kotlinx.coroutines.MainScope
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.plus
import platform.Foundation.NSData
import kotlin.math.min

/** What only the iOS app knows, in plain types. */
interface IosPlatform {
    /** The name this phone gives itself in a profile's device list. */
    fun deviceName(): String

    /** The person's answer on silence watches (PROTOCOL.md §14.1): 1 yes, 0 no, -1 not asked yet. */
    fun watchConsent(): Int

    fun setWatchConsent(on: Boolean)

    /** Adds one line, already formatted ([LogLines]), to the app's log. */
    fun writeLog(line: String)

    /** [ms] as the phone shows a time of day. */
    fun timeOfDay(ms: Long): String
}

/** What the core asks of the iOS app. Each is called on the main thread. */
interface IosHooks {
    /** Whether the person shares their location now. */
    fun sharing(): Boolean

    /** A live-view request was honoured: fixes as often as the phone gives them for [forMs] milliseconds. */
    fun live(forMs: Long)

    fun silenceAlert(id: Int, title: String, text: String)

    /**
     * Shows an alert about the family as a notification: an SOS, its end, a check-in or a low
     * battery. [tag] is the same for alerts that replace each other's notification, such as one
     * person's SOS and its end; [kind] is [AlertKind.wire]; an [urgent] one should reach the
     * person through Focus where iOS allows, and a [quiet] one makes no sound.
     */
    fun alert(tag: String, kind: String, title: String, text: String, urgent: Boolean, quiet: Boolean)

    fun joinRequest(name: String)

    /** The stream to the server opened or closed. */
    fun connected(up: Boolean)

    /** The family as this phone knows it changed. */
    fun familyChanged(state: FamilyState)
}

/**
 * An invite as the join screen shows it, before anything is sent (PROTOCOL.md §9.1): an adult's,
 * or a teen's whose [teen] terms can be agreed to ([TeenRules.termsOk]). Neither, and it can't be used.
 */
class InviteTerms(val code: String, val circleName: String, val inviterName: String, val adult: Boolean, val expiresAt: Long, val teen: TeenInvite?)

/** What a teen agrees to when they join (§9): when their teen settings may end, their guardians in words, and their rules. */
class TeenInvite(val until: Long, val guardians: String, val rules: Rules)

/** One line of a teen's rules as the screens show them ([TeenWords.lines]). */
class RuleLine(val label: String, val value: String)

/** A region as the map screen offers it. */
class RegionOffer(val region: Region, val id: String, val name: String, val size: Long, val sha256: String, val etag: String)

/** A code for another phone or tablet to scan, and when it stops working, in trusted time. */
class LinkShown(val qr: String, val endsAtMs: Long)

/**
 * A phone or tablet asking to be added to this person's account: its kind (a [DeviceKind] name),
 * the name it gave itself, the six digits both screens show, and by when the person must confirm;
 * and what to read first if it can't use the post-quantum encryption the family requires.
 */
class DeviceAsk(val kind: String, val name: String, val digits: String, val confirmByMs: Long, val older: OlderDevice? = null)

/**
 * The core as the iOS app holds it, in calls that Swift makes without Kotlin's coroutines: each
 * runs on the main thread and answers through a callback, since Swift can't cancel a suspend call
 * of Kotlin's. It keeps what Android's app keeps in its own Kotlin: the stream to the server, the
 * ways in, the location engine's decisions, and the heartbeat. The rules are the core's ([Home],
 * [Family], [Motion], [sendFix]).
 */
class IosApp(dir: String, sealer: IosSealer, vault: IosIdentityVault?, private val ios: IosPlatform, private val hooks: IosHooks) {
    /**
     * iOS may start the app in the background before the phone was first unlocked since it started,
     * when none of its files can be read. What it is asked to do then comes to nothing, until
     * [unlocked]. Anything else that goes wrong unseen ends the app, as it would without this.
     */
    private val scope = MainScope() + CoroutineExceptionHandler { _, e ->
        if (e !is StorageLockedException) throw e
        log("storage", "state" to "locked")
    }
    private val storage = FileStorage(dir, sealer, vault)

    private val platform: Platform = IosPlatformAdapter(storage, ios) { home.now() }

    private val familyHooks: FamilyHooks = object : FamilyHooks {
        override fun sharing(): Boolean = hooks.sharing()

        override fun live(forMs: Long, everyMs: Long) {
            scope.launch { startLive(forMs, everyMs) }
        }

        override fun silenceAlert(id: Int, title: String, text: String) {
            scope.launch { hooks.silenceAlert(id, title, text) }
        }

        override fun alert(alert: Alert) {
            scope.launch { hooks.alert(alert.tag, alert.kind.wire, alert.title, alert.text, alert.kind.urgent, quiet = false) }
        }

        override fun quiet(alert: Alert) {
            // Old news is in the list. A message takes the place of the person's last one.
            if (alert.kind != AlertKind.CHAT) return
            scope.launch { hooks.alert(alert.tag, alert.kind.wire, alert.title, alert.text, urgent = false, quiet = true) }
        }

        override fun joinRequest(name: String) {
            scope.launch { hooks.joinRequest(name) }
        }

        override fun sos(on: Boolean) {
            // Live until it ends.
            scope.launch {
                if (on) {
                    sosLive()
                    connect()
                } else if (motion.endLive(wallMillis())) {
                    log("engine", "mode" to motion.mode.name.lowercase(), "why" to "sos_end")
                }
            }
        }

        override fun stream(change: StreamChange) {
            scope.launch { streamChanged(change) }
        }
    }

    /** The core as an app holds it. */
    val home: Home = Home(Primitives(CryptoKitCrypto()), UrlSessionTransport(), storage, platform, familyHooks)

    val family: Family get() = home.family

    init {
        scope.launch {
            family.ui.collect {
                // During the person's own safe walk the engine never stops (§8.2).
                val walking = it.myWalk != null
                if (walking != motion.walking && motion.walk(walking)) log("engine", "mode" to motion.mode.name.lowercase(), "why" to "walk")
                hooks.familyChanged(it)
            }
        }
        scope.launch { family.refresh() }
        log("process", "state" to "start")
    }

    /** Trusted time once there is a client, the phone's clock before. */
    fun now(): Long = home.now().toLong()

    /** Writes one line to the log. [values] are Kotlin numbers (`KotlinLong`, `KotlinInt`), booleans (`KotlinBoolean`) or strings. */
    fun log(event: String, keys: List<String>, values: List<Any>) = platform.log(event, keys.zip(values))

    private fun log(event: String, vararg fields: Pair<String, Any?>) = platform.log(event, fields.toList())

    /** base64url, for an ID in Swift. */
    fun idOf(b: Bytes): String = Base64Url.encode(b.toByteArray())

    // ---- the connection ----

    private var main: Job? = null
    private var stream: Job? = null
    private var started: Client? = null
    private var up = false
    private var downSinceMs = 0L

    /** Whether the stream is open now. */
    val connected: Boolean get() = up

    /** Opens the connection: the client started, and one stream kept open (API.md §7). */
    fun connect() {
        if (readAgainIfChanged("connect", reconnect = true)) return
        if (main?.isActive == true) return
        main = scope.launch {
            val c = startedClient() ?: return@launch
            startStream(c, "start")
            family.started(c)
        }
        keepGoing()
    }

    /** The client, once it has started, however many tries that takes; null on a phone not set up. */
    private suspend fun startedClient(): Client? {
        var waitMs = 5_000L
        while (true) {
            try {
                val c = home.loadClient()
                if (c == null) log("connection", "state" to "not_set_up") else c.start()
                return c
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                // A phone not unlocked yet since it started says nothing about the server.
                if (e !is StorageLockedException) home.reach.failed(e)
                log("start_failed", "error" to describe(e), "retry_ms" to waitMs)
                delay(waitMs)
                waitMs = min(waitMs * 2, 300_000L)
            }
        }
    }

    /**
     * The phone was unlocked for the first time since it started, and the app was running already:
     * now the files can be read, and the connection opens on what they hold.
     */
    fun unlocked() {
        log("storage", "state" to "unlocked")
        seenChanges = changes()
        disconnect()
        main = scope.launch {
            home.forget()
            family.reload()
            main = null
            connect()
        }
    }

    /** Closes it, as when the app is no longer needed in the background. */
    fun disconnect() {
        main?.cancel()
        stream?.cancel()
        main = null
        stream = null
        started = null
        if (up) streamChanged(StreamChange.Stopped(0))
        home.reach.idle()
        log("connection", "state" to "closed")
    }

    /** The warning the home screen shows while the phone can't reach its server ([Reach]), or null. */
    fun reachWarning(): ReachWarning? = home.reach.warning()

    /** What the server screen says while the phone isn't connected and there is no warning yet. */
    fun notConnectedText(): String = home.reach.notConnectedText

    /** The server's address, once the phone is set up. */
    fun serverUrl(): String? = home.client?.serverUrl

    /**
     * Asks the server for its health (API.md §4). [done] gets its lines ([ServerHealth]) for one of
     * the server's operators, an empty list for anyone else, or null and what went wrong.
     */
    fun serverHealth(done: (List<ServerHealth.Line>?, String?) -> Unit) {
        scope.launch {
            try {
                val c = home.loadClient()
                if (c == null) {
                    done(null, "this phone isn't set up yet.")
                    return@launch
                }
                done(c.serverStatus()?.let { ServerHealth.lines(it, home.now().toLong()) } ?: emptyList(), null)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                log("failed", "what" to "asking for the server's health", "error" to describe(e))
                done(null, describe(e))
            }
        }
    }

    /** The command that makes this phone's account one of the server's operators, who see its health. */
    fun operatorCommand(): String? = home.client?.let { "kinfold operator add " + idOf(it.keys.accountId) }

    /** Starts the stream again, as when the phone moves to another network: a connection on the old one can die quietly. */
    fun restart(why: String) {
        val c = started ?: return
        startStream(c, why)
    }

    private fun startStream(c: Client, why: String) {
        stream?.cancel()
        log("stream", "state" to "starting", "why" to why, "ping_s" to PING_MS / 1_000)
        stream = scope.launch {
            val code = c.runStream(PING_MS)
            log("stream", "state" to "ended", "code" to code)
        }
    }

    private fun streamChanged(change: StreamChange) {
        val now = monotonicMillis()
        when (change) {
            is StreamChange.Connected -> {
                log("stream", "state" to "connected", "down_ms" to (if (downSinceMs != 0L) now - downSinceMs else null))
                downSinceMs = 0L
                up = true
            }
            is StreamChange.Disconnected -> {
                if (up || downSinceMs == 0L) downSinceMs = now
                up = false
                log("stream", "state" to "disconnected", "code" to change.code, "retry_ms" to change.retryInMs)
            }
            is StreamChange.Stopped -> {
                if (up || downSinceMs == 0L) downSinceMs = now
                up = false
                log("stream", "state" to "stopped", "code" to change.code)
            }
        }
        hooks.connected(up)
    }

    // ---- the extensions ----

    /** The extensions' count of changes ([IosExtension.CHANGES]) when this process last read the files. */
    private var seenChanges: ByteArray? = changes()

    private fun changes(): ByteArray? = try {
        storage.read(IosExtension.CHANGES)
    } catch (_: Exception) {
        null
    }

    /**
     * Reads the device's files again if an extension changed them since this process read them:
     * while iOS kept the app suspended, the notification or the location-push extension may have
     * fetched the inbox, answered a push and moved the log, the cursor and the replay record on.
     * The client and the family are let go and loaded again, and the connection, if [reconnect],
     * opens again on them. True if it did so.
     */
    private fun readAgainIfChanged(why: String, reconnect: Boolean): Boolean {
        val now = changes()
        if (now == null || now.contentEquals(seenChanges)) return false
        seenChanges = now
        val again = reconnect || main != null
        log("reload", "why" to why)
        disconnect()
        scope.launch {
            home.forget()
            family.reload()
            if (again) connect()
        }
        return true
    }

    /**
     * Registers the phone for pushes straight from Apple (API.md §12, `apns`), with the tokens
     * iOS gave the app: [notify] from `registerForRemoteNotifications`, and [locate] from
     * `startMonitoringLocationPushes`, which iOS gives only once the person allows location all
     * the time. [sandbox] for a build run from Xcode, whose tokens are Apple's sandbox's.
     */
    fun registerPush(notify: NSData, locate: NSData?, sandbox: Boolean) {
        scope.launch {
            val c = home.loadClient() ?: return@launch
            try {
                c.registerPush(apnsRegistration(notify.toByteArray(), locate?.toByteArray(), if (sandbox) "sandbox" else "production"))
                log("push_registration", "state" to "done", "locate" to (locate != null), "environment" to if (sandbox) "sandbox" else "production")
                canWake(true)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                log("push_registration", "state" to "failed", "error" to describe(e))
                // The server has no way to Apple for this app (API.md §12). Anything else may pass.
                if (e is ApiException && e.status == 403) canWake(false)
            }
        }
    }

    /** iOS gave the app no token: nothing can wake the phone, unless the server has a token from before. */
    fun noPushToken() {
        scope.launch { canWake((home.loadClient() ?: return@launch).pushRegistered()) }
    }

    /**
     * Whether the server can wake this phone while the app is closed, which iOS leaves to Apple's
     * notifications: null until that has been tried. With sharing off nothing else keeps the app
     * running, and the person has to know ([HearingWords]).
     */
    var wakeable: Boolean? = null
        private set

    private fun canWake(can: Boolean) {
        if (wakeable == can) return
        wakeable = can
        hooks.familyChanged(family.ui.value)
    }

    /**
     * A background push (API.md §12, delivery `background`), which the server sends instead of a
     * location push when the phone has no location-push token: handled as the stream would, then
     * a fix if sharing goes on. [done] gets what it came to, as [IosExtension] names it.
     */
    fun pushed(payload: String, done: (String) -> Unit) {
        scope.launch {
            val kind = try {
                val c = home.loadClient()
                val sealed = Base64Url.decode(payload)
                when {
                    c == null -> "not_set_up"
                    sealed == null -> "dropped"
                    else -> when (val r = c.pushed(sealed)) {
                        is PushReceipt.Dropped -> "dropped"
                        is PushReceipt.Late -> "late"
                        is PushReceipt.Opened -> when (r.message) {
                            is PushMessage.Silence -> "silence"
                            is PushMessage.Records -> "records"
                            is PushMessage.Wake -> "wake"
                        }
                    }
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                log("push", "route" to "background", "kind" to "failed", "error" to describe(e))
                done("failed")
                return@launch
            }
            log("push", "route" to "background", "kind" to kind)
            done(kind)
        }
    }

    // ---- getting in ----

    private var flow: Job? = null

    /** The invite in [code] as the join screen shows it, or null if it isn't one. */
    fun inviteTerms(code: String): InviteTerms? = try {
        val invite = Invite.fromCode(code.trim())
        val terms = try {
            invite.terms
        } catch (_: Exception) {
            null
        }
        val teen = terms?.takeIf { TeenRules.termsOk(it, wallMillis()) }?.let { t ->
            val names = invite.guardianNames.filter { it.isNotBlank() }
            val guardians = if (names.size == t.guardians.size) names.joinToString(", ") else "${t.guardians.size} adults in the family"
            TeenInvite(t.teenUntil.toLong(), guardians, t.rules)
        }
        InviteTerms(code.trim(), invite.circleName, invite.inviterName, terms?.role == Role.ADULT.code, invite.expiresAt.toLong(), teen)
    } catch (e: CancellationException) {
        throw e
    } catch (_: Exception) {
        null
    }

    /**
     * From the server's setup code (PROTOCOL.md §13.1): the account, then the family's circle.
     * [progress] gets what is happening; [done] gets null, or what went wrong in words.
     */
    fun setUp(code: String, myName: String, circleName: String, progress: (String) -> Unit, done: (String?) -> Unit) {
        if (flow?.isActive == true) return
        progress("Checking your server")
        flow = scope.launch {
            try {
                val c = home.setUp(code)
                log("setup", "state" to "done", "server_features" to c.features.size)
                progress("Creating $circleName")
                family.create(c, myName, circleName)
                connect()
                done(null)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                log("setup", "state" to "failed", "error" to describe(e))
                done(explain(e))
            }
        }
    }

    /** Founds a circle on a phone that is set up but in none, as after a setup that stopped half way. */
    fun createCircle(myName: String, circleName: String, done: (String?) -> Unit) {
        if (flow?.isActive == true) return
        flow = scope.launch {
            try {
                val c = home.loadClient() ?: error("this phone isn't set up")
                c.start()
                family.create(c, myName, circleName)
                connect()
                done(null)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                log("circle", "state" to "failed", "error" to describe(e))
                done(explain(e))
            }
        }
    }

    /**
     * Joins with the invite in [code] (PROTOCOL.md §9.2), once the person has seen its terms and
     * agreed. [waiting] gets the inviter's name and the safety code to compare while the inviter's
     * phone lets this one in; [done] gets null once in, or what went wrong.
     */
    fun join(code: String, myName: String, waiting: (String, String) -> Unit, done: (String?) -> Unit) {
        if (flow?.isActive == true) return
        flow = scope.launch {
            family.joining = true
            try {
                val invite = Invite.fromCode(code.trim())
                family.setMyName(myName)
                val c = home.forInvite(invite)
                waiting(invite.inviterName.ifBlank { "the inviter" }, SafetyCode.code(c.p, c.keys.identityPub, invite.inviterIkPub.toByteArray()))
                val joined: Joined = c.join(invite, myName, JOIN_WAIT_MS)
                log("joined", "details_matched" to joined.detailsMatched)
                family.joining = false
                family.started(c)
                connect()
                done(null)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                log("join", "state" to "failed", "error" to describe(e))
                done(explain(e))
            } finally {
                family.joining = false
            }
        }
    }

    /**
     * Adds this phone to its person's account from the code their other phone shows (PROTOCOL.md
     * §10, direction 1), read by this app's own scanner and nothing else. [digits] gets the six
     * digits to compare with the other phone's screen; [done] gets null once this phone is in, or
     * what went wrong.
     */
    fun linkThisPhone(code: String, tablet: Boolean, digits: (String) -> Unit, done: (String?) -> Unit) {
        if (flow?.isActive == true) return
        flow = scope.launch {
            try {
                val link = home.startLink(code, if (tablet) DeviceKind.TABLET else DeviceKind.PHONE)
                digits(link.code)
                val c = home.finishLink(link)
                if (c == null) {
                    log("add_device", "state" to "not_confirmed")
                    done("Your other phone didn't add this one. Show a new code there and try again.")
                    return@launch
                }
                log("add_device", "state" to "added", "circles" to c.circles().size)
                family.started(c)
                connect()
                done(null)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                log("add_device", "state" to "failed", "error" to describe(e))
                done(explain(e))
            }
        }
    }

    /**
     * What a recovery kit read by this app's own scanner opens (PROTOCOL.md §10.4), for the person
     * to see before [recover]; nothing is changed. [done] gets it, or null and what went wrong.
     */
    fun lookIntoKit(code: String, done: (KitLook?, String?) -> Unit) {
        scope.launch {
            try {
                done(home.lookIntoKit(code), null)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                log("recovery", "state" to "not_read", "error" to describe(e))
                done(null, explain(e))
            }
        }
    }

    /**
     * Makes this phone the person's in the families [only] of those the kit opened ([look]), taking
     * their other phones and tablets out if [othersLost]. [moved] is called instead of [done] when
     * what the kit opens has changed since they looked, and nothing was done. [done] gets what went
     * wrong, or null, something to read before going on, if anything, and whether to offer a new
     * identity key ([rotateIdentity]), as §10.4 asks after a recovery that opened the family.
     */
    fun recover(
        look: KitLook,
        myName: String,
        othersLost: Boolean,
        only: List<Bytes>,
        tablet: Boolean,
        moved: () -> Unit,
        done: (String?, String?, Boolean) -> Unit,
    ) {
        if (flow?.isActive == true) return
        flow = scope.launch {
            try {
                val r = home.recover(look, othersLost, if (tablet) DeviceKind.TABLET else DeviceKind.PHONE, only)
                log("recovery", "state" to "recovered", "circles" to r.circles.size, "missed" to r.missed.size, "others_lost" to othersLost)
                family.setMyName(myName)
                family.started(r.client)
                connect()
                done(
                    null,
                    when {
                        r.circles.isEmpty() -> "This phone is set up, in no family yet. Someone in yours can invite you again."
                        r.missed.isNotEmpty() -> "Your kit couldn't open every family you were in. For those, someone there can invite you again."
                        else -> null
                    },
                    r.circles.isNotEmpty(),
                )
            } catch (e: CancellationException) {
                throw e
            } catch (_: KitMovedException) {
                log("recovery", "state" to "moved")
                moved()
            } catch (e: Exception) {
                log("recovery", "state" to "failed", "error" to describe(e))
                // A kit can't add a phone without post-quantum encryption where the family requires it (§16.7).
                done(if (e is PostQuantumRequiredException) PostQuantumWords.recovery(e.required) else explain(e), null, false)
            }
        }
    }

    /** Stops a setup or a join under way. */
    fun cancel() {
        flow?.cancel()
        flow = null
    }

    /** What to show for [e]; empty when the person cancelled the check for the account's key, which needs no word. */
    private fun explain(e: Exception): String {
        val m = e.message ?: ""
        if (e is IdentityLockedException) {
            return when (e.why) {
                IdentityLockedException.Why.CANCELLED -> ""
                IdentityLockedException.Why.NO_LOCK -> "Set a passcode on this phone first, in Settings › Face ID & Passcode. Then try again."
                IdentityLockedException.Why.LOST ->
                    "This phone no longer has your account's key: iOS deletes it when the passcode is turned off. The phone still sees the family. " +
                        "To add a device or make a kit, use another of your phones; replacing the key there gives this one the new key."
                IdentityLockedException.Why.NOT_NOW -> "The check shows only while Kinfold is in front. Open it and try again."
            }
        }
        if (e is PostQuantumRequiredException) return PostQuantumWords.refused(e.canAllow, e.required)
        return when {
            // This phone lost X-Wing and the new device has it: the words say what to do instead.
            e is PostQuantumLostException -> m
            e is WaitingException -> WaitWords.NOT_YET
            m.contains("declined") -> "The inviter didn't let this phone in."
            m.contains("no answer") -> "Nobody let this phone in in time. Ask for a new invite."
            m.contains("another server") -> "That invite is for another server than the one this phone uses."
            m.contains("ran out") -> "That code has run out. Show a new one on your other phone and scan it again."
            m.contains("didn't answer") -> "Your other phone didn't answer in time. Keep Kinfold open there, show a new code and try again."
            m.contains("isn't a recovery kit") -> "That isn't a Kinfold recovery kit."
            m.contains("doesn't know this kit") -> "That kit no longer works: a newer kit replaced it, or it was removed."
            m.contains("isn't a code for adding") || m.contains("not a phone") -> "That isn't a code for adding a phone. On your other phone, open Your family and choose Add a phone or tablet."
            m.contains("set up already") -> "This phone is set up already."
            e is TransportException -> "Couldn't reach the family's server. Check the connection and try again."
            else -> "That didn't work: " + describe(e)
        }
    }

    // ---- the family ----

    /**
     * Makes an invite (§9.1), an adult's, or a teen's with [teen]'s terms; [done] gets the pending
     * invite, whose `code` the QR code shows, or null.
     */
    fun invite(teen: TeenTerms?, done: (PendingInvite?) -> Unit) {
        scope.launch {
            val pending = try {
                family.invite(teen)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                log("failed", "what" to "making an invite", "error" to describe(e))
                null
            }
            done(pending)
        }
    }

    fun closeInvite() = family.closeInvite()

    fun endInvite(pending: PendingInvite) {
        scope.launch { family.endInvite(pending) }
    }

    /** Looks for people waiting on this phone's invites; the family's state lists them. */
    fun pollAsks() {
        scope.launch { family.pollAsks() }
    }

    /** The safety code with [account] (§11), to compare with the one their phone shows; null when they aren't in the family. */
    fun safetyCode(account: Bytes, done: (String?) -> Unit) {
        scope.launch {
            val code = try {
                family.safetyCode(account)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                log("failed", "what" to "working out a safety code", "error" to describe(e))
                null
            }
            done(code)
        }
    }

    /** The person compared the safety codes and tapped Allow; [done] gets null, or what went wrong. */
    /** Lets [ask] in; [allowOlder] once an admin has read [Ask.older] and agreed. */
    fun allow(ask: Ask, allowOlder: Boolean, done: (String?) -> Unit) = act("letting someone in", done) { family.allow(ask, allowOlder) }

    fun decline(ask: Ask, done: (String?) -> Unit) = act("declining", done) { family.decline(ask) }

    // ---- who is in the family (PROTOCOL.md §6.4) ----

    /** As an admin: removes [account] from the family. [done] gets null, or why it didn't work. */
    fun removePerson(account: Bytes, done: (String?) -> Unit) = act("removing someone", done) { family.remove(account) }

    /** As an admin: makes [account] an admin, or not. */
    fun setAdmin(account: Bytes, admin: Boolean, done: (String?) -> Unit) = act("changing who is an admin", done) { family.setAdmin(account, admin) }

    /** Removes one of this person's devices, such as a lost phone. */
    fun removeDevice(deviceId: Bytes, done: (String?) -> Unit) = act("removing a device", done) { family.removeDevice(deviceId) }

    // ---- this person's other devices (PROTOCOL.md §10) ----

    private var offer: Job? = null
    private var asking: LinkAsk? = null

    /**
     * Shows a code for another phone or tablet of this person's to scan (§10, direction 1). [shown]
     * gets the code for the QR code, on this screen only, and when it stops working; [asked] gets
     * the device asking, once its request checks out; [failed] gets what went wrong in words, or
     * that nothing asked in time. [stopOffer] ends it, as when the screen closes.
     */
    fun offerLink(shown: (LinkShown) -> Unit, asked: (DeviceAsk) -> Unit, failed: (String) -> Unit) {
        offer?.cancel()
        asking = null
        offer = scope.launch {
            try {
                val o = family.offerLink()
                shown(LinkShown(o.qr, o.expiresAt.toLong()))
                val ask = family.awaitLinkAsk(o)
                if (ask == null) {
                    failed("The code ran out before a phone scanned it.")
                    return@launch
                }
                asking = ask
                asked(DeviceAsk(ask.kind.name, ask.name, ask.code, ask.expiresAt.toLong(), family.olderDevice(ask)))
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                log("add_device", "state" to "failed", "error" to describe(e))
                failed(explain(e))
            }
        }
    }

    fun stopOffer() {
        offer?.cancel()
        offer = null
        asking = null
    }

    /**
     * Starts adding the web browser or, with [homeAssistant], the Home Assistant install whose code
     * this phone's camera read (§10, direction 2): the person chose which before scanning, and was
     * told what that means. Posts the offer and waits for the request, refusing one of the other
     * kind. [asked] gets it once it checks out, for [confirmLink]; [failed] gets what went wrong in
     * words. [stopOffer] ends it, as when the screen closes.
     */
    fun scanWebLink(code: String, homeAssistant: Boolean, asked: (DeviceAsk) -> Unit, failed: (String) -> Unit) {
        offer?.cancel()
        asking = null
        offer = scope.launch {
            try {
                val o = family.scanWebLink(code, if (homeAssistant) DeviceKind.HOME_ASSISTANT else DeviceKind.WEB)
                val ask = family.awaitLinkAsk(o)
                if (ask == null) {
                    failed(if (homeAssistant) "Home Assistant didn't answer in time. Show a new code there and scan it again." else "The browser didn't answer in time. Show a new code in the browser and scan it again.")
                    return@launch
                }
                asking = ask
                asked(DeviceAsk(ask.kind.name, ask.name, ask.code, ask.expiresAt.toLong(), family.olderDevice(ask)))
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                log("add_device", "state" to "failed", "error" to describe(e))
                failed(explain(e))
            }
        }
    }

    /** Lets people in the family add web browsers, or stops new ones (§16.7); admins only. */
    fun allowWebDevices(allow: Boolean, done: (String?) -> Unit) =
        act(if (allow) "allowing web browsers" else "stopping web browsers", done) { family.allowWebDevices(allow) }

    /** Lets anyone in the family add a device that can't use post-quantum encryption, for the day of §16.7; admins only, after [PostQuantumWords.LET_IN_TEXT]. */
    fun letOlderDevicesIn(done: (String?) -> Unit) = act("letting older devices in", done) { family.letOlderDevicesIn() }

    /** Ends that day at once: the family requires post-quantum encryption again (§16.7); admins only, while [FamilyState.canRequireNow]. */
    fun requirePostQuantumNow(done: (String?) -> Unit) = act("requiring post-quantum encryption", done) { family.requirePostQuantumNow() }

    // ---- Home Assistant (PROTOCOL.md §8.2) ----

    /** Lets people in the family add Home Assistant, or stops new ones (§16.7); admins only, once everyone's devices know installs. */
    fun allowHomeAssistant(allow: Boolean, done: (String?) -> Unit) =
        act(if (allow) "allowing Home Assistant" else "stopping Home Assistant", done) { family.allowHomeAssistant(allow) }

    /** Puts one of this person's installs at one of the family's places; everyone is asked again. */
    fun setInstallPlace(installId: Bytes, placeId: Bytes, done: (String?) -> Unit) =
        act("putting Home Assistant at a place", done) { family.homeAssistant.setPlace(installId, placeId) }

    /** The person's answer about an install: whether it may hear when they're at its place, and with their name. */
    fun answerPresence(ask: PresenceAsk, allow: Boolean, withName: Boolean, done: (String?) -> Unit) =
        act("answering about Home Assistant", done) { family.homeAssistant.answer(ask, allow, withName) }

    /** Not now: asked again in a day. */
    fun presenceLater(ask: PresenceAsk, done: (String?) -> Unit) = act("answering about Home Assistant", done) { family.homeAssistant.later(ask) }

    /** Stops an install hearing about this person, from Settings. */
    fun stopPresence(installId: Bytes, done: (String?) -> Unit) = act("stopping Home Assistant", done) { family.homeAssistant.stop(installId) }

    /**
     * Adds the device that asked, once the person has seen the same six digits on both screens and
     * passed the phone's passcode, Face ID or Touch ID, since the identity key goes to it. [done]
     * gets null, or what went wrong. [allowOlder] once an admin has read [DeviceAsk.older] and
     * agreed to let in a device that can't use post-quantum encryption.
     */
    fun confirmLink(allowOlder: Boolean, done: (String?) -> Unit) {
        val ask = asking ?: return done("Nothing is asking to be added any more. Show a new code.")
        asking = null
        scope.launch {
            try {
                family.confirmLink(ask, allowOlder)
                done(null)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                // A cancelled check leaves the request standing, to confirm again.
                if (e is IdentityLockedException && e.why == IdentityLockedException.Why.CANCELLED) asking = ask
                log("failed", "what" to "adding a device", "error" to describe(e))
                done(explain(e))
            }
        }
    }

    /**
     * Makes a recovery kit (§10.4), once the person has passed the same check, replacing any
     * earlier one. [done] gets its code, to show once for printing, or null and why not.
     */
    fun makeRecoveryKit(done: (String?, String?) -> Unit) {
        scope.launch {
            try {
                done(family.makeRecoveryKit(), null)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                log("failed", "what" to "making a recovery kit", "error" to describe(e))
                done(null, explain(e))
            }
        }
    }

    /** The person has the kit made last: Done on its screen, or their word for it later. */
    fun kitDone() = act("noting that the recovery kit is there", {}) { family.kitDone() }

    /** Takes the recovery kit out, after the same check: the printed one stops working. */
    fun removeRecoveryKit(done: (String?) -> Unit) = act("removing the recovery kit", done) { family.removeRecoveryKit() }

    /**
     * Replaces the account's identity key (PROTOCOL.md §6.4 `ROTATE_IDENTITY`), after the same
     * check, as after a phone is lost or a recovery: the recovery kit goes with the old key.
     */
    fun rotateIdentity(done: (String?) -> Unit) = act("replacing your account's key", done) { family.rotateIdentity() }

    /** This person leaves the family, and this phone forgets it. */
    fun leaveFamily(done: (String?) -> Unit) = act("leaving the family", done) { family.leave() }

    /**
     * Deletes this person's account ([Home.deleteAccount]), with the connection closed first.
     * [done] gets null once the account is gone: the app then [close]s this object, erases
     * everything it keeps and makes a new one.
     */
    fun deleteAccount(done: (String?) -> Unit) = act("deleting the account", done) {
        disconnect()
        home.deleteAccount()
    }

    /** Everything the phone keeps about the person and their family ([Family.export]), or null if it can't be read. */
    fun exportData(done: (String?) -> Unit) {
        scope.launch {
            done(
                try {
                    family.export()
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    log("failed", "what" to "exporting", "error" to describe(e))
                    null
                },
            )
        }
    }

    /** Stops all this object does, for good, as after the account is deleted. */
    fun close() {
        disconnect()
        scope.cancel()
    }

    fun askForLive(account: Bytes) {
        scope.launch { family.askForLive(account) }
    }

    /** Asks [account] to check in (PROTOCOL.md §8.2 `checkin_req`); [done] gets what came of it. */
    fun askToCheckIn(account: Bytes, done: (AskOutcome) -> Unit) {
        scope.launch {
            done(
                try {
                    family.checkInAsks.ask(account)
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    log("failed", "what" to "asking someone to check in", "error" to describe(e))
                    AskOutcome.NOT_SENT
                },
            )
        }
    }

    /** Mutes [account]'s asks to check in for a day, or, with [on] false, hears them again. */
    fun muteAsks(account: Bytes, on: Boolean) {
        scope.launch { family.checkInAsks.mute(account, on) }
    }

    fun setWatchConsent(on: Boolean) {
        scope.launch { family.setWatchConsent(on) }
    }

    fun setMyName(name: String) {
        scope.launch { family.setMyName(name) }
    }

    // ---- check-in, SOS and precision ----

    /**
     * Checks in from a fix Core Location gave: taken at [atMs] on the phone's clock. [done] gets
     * true once the server has it.
     */
    fun checkIn(atMs: Long, latE7: Long, lonE7: Long, accM: Long, batPct: Int, charging: Boolean, note: String?, done: (Boolean) -> Unit) {
        scope.launch {
            done(attempt("checking in") { family.checkIn(seen(atMs, latE7, lonE7, accM, batPct, charging), note) })
        }
    }

    /**
     * Starts an SOS from the last fix Core Location has, taken at [atMs], however old; without
     * [hasFix] from what this phone last took, if anything. The engine stays live until [endSos],
     * whatever the precision. [done] gets true once the server has the start; if it hasn't, each
     * new fix tries again.
     */
    fun startSos(hasFix: Boolean, atMs: Long, latE7: Long, lonE7: Long, accM: Long, batPct: Int, charging: Boolean, done: (Boolean) -> Unit) {
        scope.launch {
            done(attempt("starting an SOS") { family.startSos(if (hasFix) seen(atMs, latE7, lonE7, accM, batPct, charging) else null) })
        }
    }

    /** The first new fix since an SOS started, which goes to the family at once. */
    fun sosFix(atMs: Long, latE7: Long, lonE7: Long, accM: Long, batPct: Int, charging: Boolean) {
        scope.launch { attempt("saying where the SOS is") { family.sosFix(seen(atMs, latE7, lonE7, accM, batPct, charging)) } }
    }

    /** Ends this phone's SOS and its live updates; [done] gets true once the family has been told. */
    fun endSos(done: (Boolean) -> Unit) {
        scope.launch {
            done(attempt("ending the SOS") { family.endSos() })
        }
    }

    /** Whether this phone's SOS is on: the app keeps the location going for it, sharing or not. */
    val sosOn: Boolean get() = family.sosOn()

    /** Whether the family hasn't been told that it ended ([Owed]): the location goes on until then, since iOS would stop the app without it. No fix goes up. */
    val sosEndOwed: Boolean get() = family.owed.sosEnd

    /** The person chose how precisely to share: `exact`, `approx` or `paused` ([Precision.wire]). [batPct] is -1 when unknown. */
    fun setPrecision(wire: String, batPct: Int, charging: Boolean) {
        scope.launch {
            attempt("changing the precision") { family.setPrecision(Precision.of(wire), if (batPct >= 0) Battery(batPct, charging) else null) }
        }
    }

    /** The person has seen the alerts list. */
    fun alertsSeen() {
        scope.launch { family.alertsSeen() }
    }

    /** Lets the phone send to the family again after a fork (PROTOCOL.md §7.7), once the person has checked. */
    fun sendAgain() {
        scope.launch { family.attempt("sending again") { family.sendAgain() } }
    }

    /** Lets a phone recovered with a kit send to its family without waiting for them to confirm it (PROTOCOL.md §10.4), once the person has checked. */
    fun sendAnyway() {
        scope.launch { family.attempt("sending without waiting") { family.sendAnyway() } }
    }

    // ---- share links ----

    /**
     * Makes a share link lasting [lastsMs] (§12), with the fix Core Location gave if [hasFix]:
     * taken at [atMs] on the phone's clock. [done] gets the link, or null if the server didn't take it.
     */
    fun createLink(lastsMs: Long, hasFix: Boolean, atMs: Long, latE7: Long, lonE7: Long, accM: Long, done: (SharedLink?) -> Unit) {
        scope.launch {
            val link = try {
                family.createLink(lastsMs, if (hasFix) seen(atMs, latE7, lonE7, accM, -1, false) else null)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                log("failed", "what" to "making a share link", "error" to describe(e))
                null
            }
            done(link)
        }
    }

    /** Ends a share link at once; [done] gets whether the server has ended it too. */
    fun endLink(linkId: Bytes, done: (LinkEnd) -> Unit) {
        scope.launch {
            var end = LinkEnd.FAILED
            attempt("ending a share link") { true.also { end = family.endLink(linkId) } }
            done(end)
        }
    }

    /** Asks the server how often each open link was opened. */
    fun refreshLinks() {
        scope.launch { family.refreshLinks() }
    }

    /** [account]'s positions from [fromMs] up to [toMs], trusted time, oldest first, for drawing their trail. */
    fun history(account: Bytes, fromMs: Long, toMs: Long, done: (List<Point>) -> Unit) {
        scope.launch { done(family.history(account, fromMs, toMs)) }
    }

    /** [account]'s stays and moves from [fromMs] up to [toMs], for the timeline. */
    fun timeline(account: Bytes, fromMs: Long, toMs: Long, done: (List<Segment>) -> Unit) {
        scope.launch { done(family.timeline(account, fromMs, toMs)) }
    }

    /** The person chose how many days of history to keep; [done] gets false if a teen's rules decide. */
    fun setHistoryDays(days: Int, done: (Boolean) -> Unit) {
        scope.launch { done(family.setHistoryDays(days.coerceIn(1, History.MAX_DAYS))) }
    }

    /** How distances and speeds read ([Family.setUnits]): `imperial`, or metric for anything else. */
    fun setUnits(wire: String, done: () -> Unit) {
        scope.launch {
            family.setUnits(Units.of(wire))
            done()
        }
    }

    /**
     * Sets this adult's own schedule ([Family.setSchedule]): its windows, read in [tz]. [done] gets
     * whether it was taken; a teen's rules decide theirs.
     */
    fun setSchedule(windows: List<Window>, tz: String, done: (Boolean) -> Unit) {
        scope.launch { done(attempt("changing the schedule") { family.setSchedule(windows, tz) }) }
    }

    /** The lines of a schedule, an overnight time as one ([Schedules.entries]). */
    fun scheduleEntries(windows: List<Window>): List<Schedules.Entry> = Schedules.entries(windows)

    /** [windows] without [entry]. */
    fun scheduleWithout(windows: List<Window>, entry: Schedules.Entry): List<Window> = Schedules.without(windows, entry)

    /** A time from [startMin] to [endMin] on [days], overnight if it ends at or before it starts ([Schedules.windows]). */
    fun scheduleWindows(kind: Int, days: Int, startMin: Int, endMin: Int): List<Window> = Schedules.windows(kind, days, startMin, endMin)

    // ---- chat ----

    /** Sends [text] to the family's chat, as an answer to [replyTo] if given ([Chat.send]); [done] gets whether the server took it. */
    fun sendChat(text: String, replyTo: Bytes?, done: (Boolean) -> Unit) {
        scope.launch { done(family.chat.send(text, replyTo)) }
    }

    /** Sends again a message that didn't reach the server ([Chat.resend]). */
    fun resendChat(id: Bytes, done: (Boolean) -> Unit) {
        scope.launch { done(family.chat.resend(id)) }
    }

    /** Drops a message that didn't reach the server ([Chat.discard]). */
    fun discardChat(id: Bytes) {
        scope.launch { family.chat.discard(id) }
    }

    /** The chat is on the screen, or no longer ([Chat.setViewing]). */
    fun chatViewing(on: Boolean) {
        scope.launch { family.chat.setViewing(on) }
    }

    /** [text] as the chat would send it, or null if nothing is left ([Chat.cleanChat]). */
    fun chatText(text: String): String? = Chat.cleanChat(text)

    /** The start of a message on one line, for a reply's quote. */
    fun chatPreview(text: String): String = Chat.preview(text)

    /** The longest message, in characters. */
    fun chatMaxChars(): Int = Chat.MAX_CHARS

    /** Makes notifications leave out names, places and notes, or put them back ([Family.setHideNames]). */
    fun setHideNames(on: Boolean, done: () -> Unit) {
        scope.launch {
            family.setHideNames(on)
            done()
        }
    }

    // ---- address search ----

    /**
     * Searches for an address ([AddressSearch.find]) in [lang], a two-letter code, near the centre
     * of the region [regionId] on the phone; [done] gets the answer, which never fails outright.
     */
    fun searchAddress(text: String, lang: String?, regionId: String?, done: (SearchAnswer) -> Unit) {
        scope.launch { done(family.addresses.find(text, lang, regionId)) }
    }

    // ---- drives ----

    private val jolts = JoltDetector()

    /**
     * One reading of Core Motion's device motion while a drive is under way ([FamilyState.driving]):
     * the person's acceleration and gravity, both in g, at [atMs] by the sensor's clock. Hard
     * braking and quick starts are found in them ([JoltDetector]), and with crash detection on,
     * impacts ([CrashDetection]). Called from one queue at a time.
     */
    fun motionReading(atMs: Long, ax: Double, ay: Double, az: Double, gx: Double, gy: Double, gz: Double) {
        if (CrashDetection.magnitudeMg(ax, ay, az) >= CrashDetection.IMPACT_MG && family.crashes.enabled) scope.launch { family.crashes.impact() }
        val mg = JoltDetector.horizontalMg(ax * 1_000, ay * 1_000, az * 1_000, gx * 1_000, gy * 1_000, gz * 1_000)
        if (jolts.sample(atMs, mg)) scope.launch { family.drives.jolt() }
    }

    /** Turns crash detection on or off: the person's own choice, off by default ([CrashDetection]). */
    fun setCrashDetection(on: Boolean) {
        scope.launch { attempt("changing crash detection") { family.crashes.setEnabled(on); true } }
    }

    /** The person is OK after a possible crash: the countdown stops. */
    fun crashOk() {
        scope.launch { attempt("calling off the crash SOS") { family.crashes.ok(); true } }
    }

    /** The person wants help now after a possible crash: the SOS starts at once. */
    fun crashHelpNow() {
        scope.launch { attempt("starting the crash SOS") { family.crashes.helpNow(); true } }
    }

    /** The phone was unlocked, or locked: phone use while moving counts from it ([Drives.screen]). */
    fun screen(unlocked: Boolean) {
        scope.launch { family.drives.screen(unlocked) }
    }

    /** An adult's choice: drive reports to the family, and with them phone use ([Drives.setSharing]). */
    fun setDriveSharing(share: Boolean, phone: Boolean) {
        scope.launch { attempt("changing drive sharing") { family.drives.setSharing(share, phone); true } }
    }

    /** Marks one of this phone's drives as ridden as a passenger, or not; [done] gets whether that went. */
    fun setPassenger(startMs: Long, passenger: Boolean, done: (Boolean) -> Unit) {
        scope.launch { done(attempt("marking a drive") { family.drives.setPassenger(startMs, passenger) }) }
    }

    // ---- safe walks ----

    /** Starts a safe walk of [forMin] minutes to the place [place], if any, with [note]; [done] gets whether the family was told. */
    fun startWalk(forMin: Int, place: Bytes?, note: String?, done: (Boolean) -> Unit) {
        scope.launch { done(attempt("starting a walk") { family.walks.start(forMin, place, note) }) }
    }

    /** Gives the person's walk [byMin] more minutes; [done] gets whether the family was told. */
    fun extendWalk(byMin: Int, done: (Boolean) -> Unit) {
        scope.launch { done(attempt("giving a walk more time") { family.walks.extend(byMin) }) }
    }

    /** The person is there; [done] gets whether the family was told yet (it is told later otherwise). */
    fun endWalk(done: (Boolean) -> Unit) {
        scope.launch { done(attempt("ending a walk") { family.walks.end() }) }
    }

    /** Takes one of this phone's drives off it. */
    fun deleteDrive(startMs: Long) {
        scope.launch { attempt("deleting a drive") { family.drives.delete(startMs); true } }
    }

    /** "Last 7 days: …" for [account]'s drives among [cards] ([DriveWords.week]). */
    fun driveWeek(cards: List<DriveCard>, account: Bytes): String? = DriveWords.week(cards, account, wallMillis(), family.unitsNow())

    // ---- places ----

    /** Makes a place; [done] gets it, or null if its name or radius doesn't do or the server can't be reached. */
    fun addPlace(name: String, latE7: Long, lonE7: Long, radiusM: Long, done: (Place?) -> Unit) {
        scope.launch { done(maybe("making a place") { family.places.add(name, latE7, lonE7, radiusM) }) }
    }

    /** Changes [place]; [done] gets it as it now is, or null if that didn't do, someone deleted it meanwhile, or the server can't be reached. */
    fun changePlace(place: Place, name: String, latE7: Long, lonE7: Long, radiusM: Long, done: (Place?) -> Unit) {
        scope.launch { done(maybe("changing a place") { family.places.change(place, name, latE7, lonE7, radiusM) }) }
    }

    /** Deletes [place] for the whole family; [done] gets whether the server has the deletion. */
    fun deletePlace(place: Place, done: (Boolean) -> Unit) {
        scope.launch { done(attempt("deleting a place") { family.places.delete(place) }) }
    }

    /** Whether this phone tells its person when someone arrives at [place] or leaves it. */
    fun setPlaceAlerts(place: Place, on: Boolean) {
        scope.launch { attempt("changing a place's alerts") { family.places.setAlerts(place, on); true } }
    }

    /** Whether this phone tells the family when its person arrives somewhere or leaves, and whether it does so while approximate. */
    fun setPlaceSharing(arrivals: Boolean, whileApprox: Boolean) {
        scope.launch { attempt("changing place sharing") { family.places.setSharing(arrivals, whileApprox); true } }
    }

    /**
     * Adds a "not there by" check on [account] at the family's place [place], by [atMin] on [days]
     * (bit 0 Monday), read in the zone [tz]; [done] gets whether it was added.
     */
    fun addArrivalCheck(account: Bytes, place: Bytes, days: Int, atMin: Int, tz: String, done: (Boolean) -> Unit) {
        scope.launch { done(attempt("adding a check") { family.arrivalChecks.add(account, place, days, atMin, tz) }) }
    }

    /** Removes the "not there by" check [id]. */
    fun removeArrivalCheck(id: String) {
        scope.launch { attempt("removing a check") { family.arrivalChecks.remove(id); true } }
    }

    /** Adds an emergency contact; [done] gets whether it was added (a name and number that do, not already there, not past five). */
    fun addEmergencyContact(name: String, number: String, done: (Boolean) -> Unit) {
        scope.launch { done(attempt("adding an emergency contact") { family.contacts.add(name, number) }) }
    }

    /** Removes an emergency contact. */
    fun removeEmergencyContact(contact: EmergencyContact) {
        scope.launch { attempt("removing an emergency contact") { family.contacts.remove(contact); true } }
    }

    /** Whether [name] and [number] would do as an emergency contact, for the screen to enable its button. */
    fun emergencyContactValid(name: String, number: String): Boolean =
        EmergencyContacts.cleanName(name) != null && EmergencyContacts.cleanNumber(number) != null

    // ---- teens and guardians ----

    /**
     * As a teen: asks the guardians to pause ([TeenRules.PAUSE]) or share approximately
     * ([TeenRules.APPROX]), [startInMin] minutes from now for [forMin] minutes (§8.4). [done] gets
     * whether the ask went.
     */
    fun askToPause(kind: Int, startInMin: Int, forMin: Int, note: String, done: (Boolean) -> Unit) {
        scope.launch {
            val start = now() + startInMin * 60_000L
            done(attempt("asking to pause") { family.teens.askToPause(kind, start, start + forMin * 60_000L, note) })
        }
    }

    /** As a guardian: allows a teen's ask; [done] gets whether the grant is in the circle's log. */
    fun allowPause(ask: PauseAsk, done: (Boolean) -> Unit) = teenAct("allowing a pause", done) { family.teens.allow(ask) }

    /** As a guardian: declines a teen's ask, with a [note] for them if it isn't blank. */
    fun declinePause(ask: PauseAsk, note: String, done: (Boolean) -> Unit) = teenAct("declining a pause", done) { family.teens.decline(ask, note) }

    /** As a guardian: ends a granted pause early, or takes back one that hasn't started. */
    fun revokePause(teen: Bytes, pauseId: Bytes, done: (Boolean) -> Unit) = teenAct("ending a pause", done) { family.teens.revoke(teen, pauseId) }

    /** As a guardian: replaces a teen's rules ([rules] makes them). */
    fun setTeenRules(teen: Bytes, rules: Rules, done: (Boolean) -> Unit) = teenAct("changing a teen's rules", done) { family.teens.setRules(teen, rules) }

    /** As a guardian: replaces a teen's guardians, 1 to 8 adults in the family. */
    fun setGuardians(teen: Bytes, guardians: List<Bytes>, done: (Boolean) -> Unit) =
        teenAct("changing a teen's guardians", done) { family.teens.setGuardians(teen, guardians) }

    /** Ends a teen's teen settings: as one of their guardians, or as the teen once their date has come. */
    fun endTeen(teen: Bytes, done: (Boolean) -> Unit) = teenAct("ending teen settings", done) { family.teens.end(teen) }

    private fun teenAct(what: String, done: (Boolean) -> Unit, block: suspend () -> Boolean) {
        scope.launch { done(attempt(what, block)) }
    }

    /** [base] with what the rules screen changes: speed and phone-use alerts stay as they are. */
    fun rules(base: Rules, pauseMode: Int, approxMode: Int, historyDays: Int, silenceMin: Int, tz: String, schedule: List<Window>): Rules =
        Rules(pauseMode, approxMode, base.speedAlertKmh, base.phoneUseAlerts, historyDays, silenceMin, tz.encodeToByteArray(), schedule)

    /** A new teen's rules (§5.5). */
    val defaultRules: Rules get() = Rules.DEFAULT

    fun ruleLines(rules: Rules): List<RuleLine> = TeenWords.lines(rules, family.ui.value.units).map { RuleLine(it.first, it.second) }

    /** [n] minutes in words: "45 minutes", "1 hour 30 minutes". */
    fun minutes(n: Int): String = Family.minutes(n)

    /** Live updates for an SOS on this phone, if one is on and they aren't already. */
    private fun sosLive() {
        if (family.sosOn() && motion.mode != Mode.LIVE) startLive(Family.SOS_LASTS_MS, Motion.LIVE_UPLOAD_MS)
    }

    /** A fix taken at [atMs] on the phone's clock, by trusted time. */
    private fun seen(atMs: Long, latE7: Long, lonE7: Long, accM: Long, batPct: Int, charging: Boolean): Seen {
        val age = (wallMillis() - atMs).coerceAtLeast(0)
        return Seen(now() - age, latE7, lonE7, accM.coerceAtLeast(1), batPct.takeIf { it >= 0 }?.toLong(), if (batPct >= 0) charging else null, null)
    }

    private suspend fun attempt(what: String, block: suspend () -> Boolean): Boolean = try {
        block()
    } catch (e: CancellationException) {
        throw e
    } catch (e: Exception) {
        log("failed", "what" to what, "error" to describe(e))
        false
    }

    private suspend fun <T : Any> maybe(what: String, block: suspend () -> T?): T? = try {
        block()
    } catch (e: CancellationException) {
        throw e
    } catch (e: Exception) {
        log("failed", "what" to what, "error" to describe(e))
        null
    }

    private fun act(what: String, done: (String?) -> Unit, block: suspend () -> Unit) {
        scope.launch {
            try {
                block()
                done(null)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                log("failed", "what" to what, "error" to describe(e))
                done(explain(e))
            }
        }
    }

    // ---- sharing ----

    private val motion = Motion()
    private var sentMs = 0L
    private var fixMs = 0L
    private var takenAtMs = 0L

    /** The engine's mode now, in lower case: `still`, `moving`, `driving` or `live`. */
    val mode: String get() = motion.mode.name.lowercase()

    /**
     * A fix from Core Location. [atMs] is when it was taken, on the phone's clock; [spdCms],
     * [headingDeg] and [batPct] are -1 when unknown. The engine decides whether it goes up.
     *
     * Core Location gives fixes as often as it likes, up to one a second; the engine takes them
     * as often as the Android app asks for them in each mode ([Mode.intervalMs]), and lets the
     * rest go, so that both send what the same engine decides and no more.
     */
    fun fix(atMs: Long, latE7: Long, lonE7: Long, accM: Long, spdCms: Long, headingDeg: Long, batPct: Int, charging: Boolean, mock: Boolean) {
        // A fix can be the first the app hears of iOS waking it after an extension ran.
        if (readAgainIfChanged("fix", reconnect = false)) return
        // Nobody is to see where the phone is: it only stays awake to say that an SOS ended.
        if (!hooks.sharing() && !family.sosOn()) return
        val interval = motion.mode.intervalMs
        if (interval > 0 && takenAtMs != 0L && atMs >= takenAtMs && atMs - takenAtMs < interval * 9 / 10) return
        takenAtMs = atMs
        // After a relaunch the engine starts afresh: an SOS that is still on makes it live again.
        sosLive()
        val f = Fix(atMs, latE7, lonE7, accM.coerceAtLeast(1), spdCms.takeIf { it >= 0 })
        val step = motion.add(f)
        val now = wallMillis()
        fixMs = now
        log(
            "fix",
            "age_ms" to now - atMs,
            "acc_m" to f.accM,
            "spd_cms" to f.spdCms,
            "moved_m" to step.movedM,
            "provider" to "core_location",
            "mode" to step.mode.name.lowercase(),
            "upload" to step.upload,
        )
        // Every fix, uploaded or not, goes to drive detection; [atMs] is on the wall clock here.
        scope.launch { home.driveFix(f, step.mode, now, mock) }
        if (!step.upload) return
        val details = FixDetails(headingDeg.takeIf { it >= 0 }, if (batPct >= 0) Battery(batPct, charging) else null, activityOf(step.mode, f.spdCms), mock)
        scope.launch {
            // Back on the main thread, as everything here is.
            val done = home.sendFix(f, step.prev, wallMillis(), details, via())
            if (done.sent) sentMs = monotonicMillis()
            motion.giveBack(done.waiting)
        }
    }

    /** Sharing started or stopped; [why] goes in the log. */
    fun sharingChanged(on: Boolean, why: String) {
        log("sharing", "on" to on, "why" to why)
        if (on) connect()
    }

    private fun startLive(forMs: Long, everyMs: Long) {
        motion.live(wallMillis(), forMs, everyMs)
        log("engine", "mode" to "live", "why" to "live", "for_ms" to forMs)
        hooks.live(forMs)
        scope.launch {
            delay(forMs + 500)
            if (motion.tick(wallMillis())) log("engine", "mode" to motion.mode.name.lowercase(), "why" to "live_end")
        }
    }

    private fun via(): String = if (up) "stream" else "https"

    /**
     * The app read the phone's settings (PROTOCOL.md §8.4): whether Location Services are off, the
     * app may use location only while it's open (or not at all), Precise Location is off for it,
     * Background App Refresh is off for it, and Low Power Mode is on; and the time zone. The family
     * hears at once of each that comes on ([phoneSettings]).
     */
    fun phoneSettings(locOff: Boolean, permLow: Boolean, preciseOff: Boolean, bgOff: Boolean, saver: Boolean, zone: String) {
        val flags = buildSet {
            if (locOff) add(PhoneFlag.LOC_OFF)
            if (permLow) add(PhoneFlag.PERM_LOW)
            if (preciseOff) add(PhoneFlag.PRECISE_OFF)
            if (bgOff) add(PhoneFlag.BG_OFF)
            if (saver) add(PhoneFlag.SAVER)
        }
        scope.launch { home.phoneSettings(flags, zone, via()) }
    }

    /** The person turned sharing off ([on] false) or on again in the app: the family hears so (§8.2 `stopped`, `resume`). */
    fun sharingTurned(on: Boolean) {
        scope.launch { if (on) home.sharingResumed(via()) else home.sharingStopped(via()) }
    }

    private var keeper: Job? = null

    /**
     * While the app runs: a heartbeat after [Teens.heartbeatAfterMs] without an upload, the profile and
     * watch grants kept up, the records written, and a stream that stayed down too long started again.
     */
    private fun keepGoing() {
        if (keeper?.isActive == true) return
        keeper = scope.launch {
            while (true) {
                delay(KEEP_EVERY_MS)
                val c = home.client ?: continue
                if (c.circles().isEmpty()) continue
                val now = monotonicMillis()
                if (hooks.sharing() && (sentMs == 0L || now - sentMs >= family.teens.heartbeatAfterMs())) {
                    if (home.sendHeartbeat(null, "quiet", via())) sentMs = monotonicMillis()
                }
                if (!up && downSinceMs != 0L && now - downSinceMs >= STREAM_STUCK_MS) restart("down too long")
                family.maintain("keepalive")
                family.flush()
            }
        }
    }

    // ---- the map ----

    /** The regions the server offers (API.md §13); [done] gets them with the credit to show, or an error in words. */
    fun regions(done: (List<RegionOffer>?, String?, String?) -> Unit) {
        scope.launch {
            try {
                val c = home.loadClient() ?: error("this phone isn't set up")
                val r: Regions = c.regions()
                done(r.regions.map { RegionOffer(it, it.id, it.name, it.size, idOf(it.sha256), it.etag) }, r.attribution, null)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                log("region", "state" to "list_failed", "error" to describe(e))
                done(null, null, explain(e))
            }
        }
    }

    /**
     * Where to download [region] from and the headers to send, which carry the session; [relogin]
     * logs in again first, after the server answered 401. [done] gets the URL and the headers, or
     * an error in words.
     */
    fun regionRequest(region: Region, relogin: Boolean, done: (String?, Map<String, String>?, String?) -> Unit) {
        scope.launch {
            try {
                val c = home.loadClient() ?: error("this phone isn't set up")
                if (relogin) c.login()
                done(c.regionUrl(region), c.sessionHeaders(), null)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                done(null, null, explain(e))
            }
        }
    }

    companion object {
        /** How often the stream pings: often enough to notice a dead connection, rarely enough to let the radio sleep. */
        const val PING_MS = 240_000L

        const val STREAM_STUCK_MS = 10 * 60_000L

        private const val KEEP_EVERY_MS = 60_000L

        /** How long a join waits for the inviter's phone. */
        private const val JOIN_WAIT_MS = 15 * 60_000L
    }
}
