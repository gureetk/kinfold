// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.client

import ca.gureet.kinfold.core.ProtocolException
import ca.gureet.kinfold.core.Reason
import ca.gureet.kinfold.core.identity.DeviceCert
import ca.gureet.kinfold.core.identity.IdentityChain
import ca.gureet.kinfold.core.identity.IdentityLink
import ca.gureet.kinfold.core.identity.KeyBundle
import ca.gureet.kinfold.core.payload.Json
import ca.gureet.kinfold.core.wire.Base64Url
import ca.gureet.kinfold.core.wire.Bytes
import ca.gureet.kinfold.core.wire.Reader
import ca.gureet.kinfold.core.wire.encode
import kotlinx.coroutines.CancellationException
import kotlin.concurrent.Volatile

/** A `Kinfold-Wake` value (API.md §7, PROTOCOL.md §14.3): how the server wakes recipients that have no stream open. */
enum class Wake(val header: String, internal val code: Int) {
    /** A visible notification: every alert alike. */
    NOTIFY("notify", 1),

    /** The location extension: live-view requests, on direct envelopes only. */
    LOCATE("locate", 2),
}

/** An envelope the server has: when it received it, and whether it was to wake phones for it, as [Client.send] was asked to. */
class Sent(val at: ULong, val woke: Boolean)

/** An error the server answered with (API.md §2), and the fields its JSON carries. */
class ApiException(
    val status: Int,
    /** The `error` code: one of API.md §2, or a reason code of PROTOCOL.md §16.5. */
    val error: String,
    detail: String,
    /** The circle's current log position, on errors about log entries and envelopes. */
    val seq: Long? = null,
    val head: Bytes? = null,
    /** How long to wait before trying again, in seconds, on 429. */
    val retryAfterS: Long? = null,
    /** The oldest API revision the server still takes, on 426. */
    val apiMin: Long? = null,
    /** The `rev` of the revision the server holds, on 409 `stale_rev` (API.md §17); 0 when it holds none. */
    val rev: ULong? = null,
) : Exception("$status $error" + if (detail.isEmpty()) "" else ": $detail") {
    /** [error] as a reason code, when it is one. */
    val reason: Reason? get() = Reason.ofCode(error)

    /** Whether the server itself says no to the request as it is: a 4xx in its own words. A proxy in front of it has none, and says nothing of what the server did. */
    val refused: Boolean get() = status in 400..499 && error != NO_CODE + status

    internal companion object {
        /** What [error] begins with when the answer named no code. */
        const val NO_CODE = "http_"
    }
}

/** Something the client can't accept: an answer that doesn't parse, a log that doesn't verify. */
open class ClientException(message: String, cause: Throwable? = null) : Exception(message, cause)

/** Why this phone didn't get into a family with an invite (PROTOCOL.md §9). */
class JoinException(val why: Why) : ClientException(why.what) {
    enum class Why(internal val what: String) {
        /** The invite is for another server than the one this phone is a device of. */
        OTHER_SERVER("the invite is for another server"),

        /** Nobody answered the join request before the phone stopped waiting. */
        NO_ANSWER("no answer to the join request in time"),

        DECLINED("the inviter declined"),

        /** The inviter let this phone in, but the family's keys didn't come in time. */
        NO_WELCOME("no welcome in time"),
    }
}

/** Why a device wasn't added to its person's account with a code (PROTOCOL.md §10), on either of the two. */
class LinkException(val why: Why, cause: Throwable? = null) : ClientException(why.what, cause) {
    enum class Why(internal val what: String) {
        NOT_A_CODE("that isn't a code for adding a device"),

        /** The phone that adds a browser or Home Assistant scanned the code that another phone shows for a new one. */
        ADDS_A_PHONE("that code adds a phone or tablet: scan it with the new phone instead"),

        /** The new phone scanned the code of a browser or Home Assistant. */
        ADDS_NO_PHONE("that code is for adding a browser or a home hub, not a phone"),

        OTHER_SERVER("that code is for another Kinfold server"),

        /** Its time is over, or it was used. */
        RAN_OUT("the code ran out or was used: show a new one"),

        /** It says that it lasts longer than any code may. */
        LASTS_TOO_LONG("that code claims to last longer than a code can: show a new one"),

        ANSWERED_BEFORE("another phone answered that code first: show a new one"),

        /** The person's other phone didn't answer in time. */
        NO_ANSWER("the other phone didn't answer in time"),

        /** What the other device sent isn't what it committed to, doesn't parse or doesn't open. */
        DOES_NOT_CHECK_OUT("what the other device sent doesn't check out"),

        /** The person chose Home Assistant, and a browser asks. */
        IS_A_BROWSER("that's a web browser, not Home Assistant: start again and choose a browser"),

        /** The person chose a browser, and Home Assistant asks. */
        IS_HOME_ASSISTANT("that's Home Assistant, not a web browser: start again and choose Home Assistant"),

        SERVER_TAKES_NO_HOME_ASSISTANT("your server doesn't take Home Assistant: whoever runs it can turn that on"),
        FAMILY_ALLOWS_NO_HOME_ASSISTANT("your family doesn't allow Home Assistant yet: an admin turns it on in the family's settings"),
        FAMILY_ALLOWS_NO_BROWSERS("no family you're in allows web browsers yet: an admin turns them on in the family's settings"),
    }
}

/** Why a recovery kit opens nothing (PROTOCOL.md §10.4). */
class KitException(val why: Why) : ClientException(why.what) {
    enum class Why(internal val what: String) {
        NOT_A_KIT("that isn't a recovery kit"),

        /** The server knows no such device: a newer kit replaced this one, or it was removed. */
        NOT_KNOWN("the server doesn't know this kit: a newer one replaced it, or it was removed"),
    }
}

/** An answer from the server, to [what], that doesn't parse: what was asked may have been done. */
internal class MalformedAnswerException(what: String) : ClientException("the server's answer ($what) is malformed")

/**
 * Whether the server may have an envelope all the same whose [Client.send] failed with [e]. It
 * can't when nothing went out: the device had no connection ([TransportException.unsent]), or the
 * send failed before its upload. Nor when the server itself refused it ([ApiException.refused]).
 * Everything else, such as a 5xx from a proxy or no answer in time, leaves it open. An upload that
 * went on the stream and by HTTPS carries the first failure in the second, and both count.
 */
fun mayHaveArrived(e: Throwable): Boolean = when (e) {
    is TransportException -> !e.unsent
    is WebSocketClosed -> !e.unsent
    is ApiException -> !e.refused
    is MalformedAnswerException -> true
    // The upload may have been under way.
    is CancellationException -> true
    else -> false
} || e.suppressedExceptions.any { mayHaveArrived(it) }

/**
 * An invite's terms no longer hold when its join request is allowed: a guardian it names has left
 * the circle or stopped being an adult, or its teen settings have ended. Admitting the person
 * would make them an adult with no guardians (PROTOCOL.md §6.5), so nothing is written; a new
 * invite is needed.
 */
class TermsLapsedException : ClientException("the invite's terms no longer hold, so it can't be used: make a new invite")

/**
 * A circle's log holds an X-Wing key of this device, and its platform no longer passes the self-test
 * (PROTOCOL.md §4.4), as after a system update. It can make no new bundle, since a device that
 * has had an X-Wing key must keep one, so senders keep sealing to its last bundle: its key stays
 * in use and can't be renewed. Nor does it add a device whose bundle has an X-Wing key, which
 * would get the account's key and the family's secrets without that protection (§10.3), or start
 * an epoch, whose secret the others might not be able to open. It
 * should be removed from the family and added again, which every member sees. The message is
 * for its person, in both apps.
 */
class PostQuantumLostException(message: String = RENEWING) : ClientException(message) {
    companion object {
        /** Why the device makes no new bundle ([Client.renewKeys]). */
        const val RENEWING =
            "This phone can no longer use post-quantum encryption, so its key stays in use and can't be renewed. " +
                "Remove this phone from your family and add it again."

        /** Why it adds no device that has an X-Wing key ([confirmLink]). */
        const val LINKING =
            "This phone can no longer use post-quantum encryption, so it can't add a device that can: your account's key " +
                "and your family's secrets would reach it without that protection. Add it from another of your phones or tablets. " +
                "This phone's own key stays in use and can't be renewed, so remove this phone from your family and add it again."

        /** Why it removes nobody else, where that would start an epoch ([removeMember], [removeDevice], [rekey]). */
        const val NEW_EPOCH =
            "This phone can no longer use post-quantum encryption, so it can't remove anyone: your family would need a new key, " +
                "and their phones might not be able to open one from this phone. Do it from another phone or tablet of yours, or ask another admin. " +
                "If you're the only admin, make someone else one first."
    }
}

/**
 * The device being added has no X-Wing key, and the family requires post-quantum encryption
 * (PROTOCOL.md §16.7, option bit 3), or every device in it uses it, which the apps treat alike
 * unless a day for older devices is under way ([olderNeedsAdmin]). [required] says which: true under bit 3. [canAllow] when this device's
 * person is an admin, who may let it in: the app says what that means and, only if they agree,
 * tries again allowing older devices, which under bit 3 stops requiring it for the whole family,
 * with an alert to everyone. Nobody else can.
 */
class PostQuantumRequiredException(val canAllow: Boolean, val required: Boolean) : ClientException(
    "that device can't use post-quantum encryption, which " +
        (if (required) "this family requires" else "every device in this family uses") +
        (if (!canAllow) ", and only an admin can let it in" else if (required) ": adding it stops requiring it" else ": an admin has to agree to add it"),
)

/**
 * The device has stopped sending to a circle: the server seems to show it a different history of
 * the circle from a member's (PROTOCOL.md §7.7). See [ClientListener.forked].
 */
class ForkedException : ClientException("this device has stopped sending to the family: another device knows of a change to it that the server hasn't shown this one")

/** The discovery document (API.md §4). Nothing in it counts until [serverInfo] has been checked. */
class Discovery(
    /** The signed `ServerInfo` (PROTOCOL.md §13.1). */
    val serverInfo: ByteArray,
    val apiMin: Long,
    val apiMax: Long,
    val features: Set<String>,
    val relay: String?,
    val vapidKey: ByteArray?,
    /** The bundle ID the server's own Apple keys reach, with the `apns` feature. */
    val apnsBundleId: String?,
    val apnsEnvironments: Set<String>,
    val repair: Boolean,
    /** A signed `ServerMove` while a move is announced (PROTOCOL.md §13.3). */
    val move: ByteArray?,
)

/** A login challenge, and the server's time signed for the device's nonce when it sent one (§13.2). */
class Challenge(val challenge: ByteArray, val expiresAt: ULong, val sig: ByteArray, val serverTime: ULong? = null, val timeSig: ByteArray? = null)

class SessionToken(val token: ByteArray, val expiresAt: ULong)

/** A page of a circle's log, and the head the server reports for the circle (API.md §6). */
class LogPage(val entries: List<ByteArray>, val seq: Long, val head: Bytes)

/** A page of the inbox: delivery records, the cursor to pass next, and whether more wait (API.md §7). */
class InboxPage(val records: List<ByteArray>, val cursor: String?, val more: Boolean)

/** A page of a circle's stored objects: the latest revision of each, the cursor to pass next, and whether more wait (API.md §17). */
class ObjectPage(val objects: List<ByteArray>, val cursor: String?, val more: Boolean)

class CircleHead(val circleId: Bytes, val seq: Long, val head: Bytes)

/** A share link as the server reports it to the account that made it (API.md §11). `lastViewAt` is 0 before the first view. */
class ShareInfo(val expiresAt: ULong, val views: Long, val lastViewAt: ULong)

/** A device the server has registered for this account (API.md §5); [lastSeenAt] is 0 until it has logged in. */
class RegisteredDevice(val deviceId: Bytes, val kind: Int, val createdAt: ULong, val lastSeenAt: ULong)

/**
 * The server's health as `GET /v1/server/status` tells an account its operator marked as one of
 * the operators (API.md §4). Each is null where the server doesn't know it. [freeDisk] is in bytes.
 */
class ServerStatus(val uptimeMs: Long?, val clockSynced: Boolean?, val repair: Boolean?, val freeDisk: Long?, val lastBackupAt: ULong?)

/** A silence watch as the server lists it (API.md §8). */
class WatchInfo(val watchedDevice: Bytes, val watcherAccount: Bytes, val afterMin: Long, val issuedAt: ULong, val notAfter: ULong)

/**
 * The HTTP API of a Kinfold server (API.md), one method per call: the headers every call carries,
 * the session, the server's clock, and its errors. It believes nothing a server signs; [Client]
 * checks that.
 */
class ServerApi(private val transport: Transport, val url: String, private val clock: TrustedClock) {
    /** The session's token (API.md §5), sent with every call while set. */
    @Volatile
    var token: ByteArray? = null

    /** The header that carries the session, for a request made outside this class: none without one. */
    fun sessionHeaders(): Map<String, String> = token?.let { mapOf("Authorization" to "Bearer " + Base64Url.encode(it)) } ?: emptyMap()

    suspend fun discovery(): Discovery {
        val o = obj(call("GET", "/.well-known/kinfold"))
        val api = o["api"] as? Json.Obj ?: malformedAnswer("discovery")
        val apns = o["apns"] as? Json.Obj
        return Discovery(
            serverInfo = bytesOf(o, "server_info") ?: malformedAnswer("discovery"),
            apiMin = api.long("min") ?: malformedAnswer("discovery"),
            apiMax = api.long("max") ?: malformedAnswer("discovery"),
            features = strings(o["features"]),
            relay = o.string("relay"),
            vapidKey = bytesOf(o, "vapid_key"),
            apnsBundleId = apns?.string("bundle_id"),
            apnsEnvironments = strings(apns?.get("environments")),
            repair = (o["repair"] as? Json.Bool)?.value == true,
            move = bytesOf(o, "move"),
        )
    }

    /** Registers an account and its first device (API.md §5): the account ID and the device ID. */
    suspend fun register(cert: DeviceCert, chain: IdentityChain, bundle: KeyBundle, regToken: Bytes): Pair<Bytes, Bytes> {
        val body = frames(cert.encode(), chain.encode(), bundle.encode(), regToken.toByteArray())
        val o = obj(call("POST", "/v1/accounts", body, OCTETS))
        return (id(o, "account_id") ?: malformedAnswer("registration")) to (id(o, "device_id") ?: malformedAnswer("registration"))
    }

    /**
     * Registers another device of this account (API.md §5): a linked or recovered phone or tablet
     * with its bundle, or a recovery device without one. The same device again is 409
     * `already_registered`.
     */
    suspend fun addDevice(cert: DeviceCert, bundle: KeyBundle?) {
        val body = if (bundle == null) frames(cert.encode()) else frames(cert.encode(), bundle.encode())
        call("POST", "/v1/devices", body, OCTETS)
    }

    /** Tells the server the account's identity key has rotated, by [link] (API.md §5); 422 `bad_rotation` if its old key isn't the account's current one. */
    suspend fun rotateIdentity(link: IdentityLink) {
        call("POST", "/v1/accounts/me/identity", link.encode(), OCTETS)
    }

    /** Deletes the account (API.md §5), with its devices; 409 `still_member` while it is in any circle. */
    suspend fun deleteAccount() {
        call("DELETE", "/v1/accounts/me")
    }

    /** The account's registered devices. */
    suspend fun devices(): List<RegisteredDevice> = array(call("GET", "/v1/devices")).map {
        val o = it as? Json.Obj ?: malformedAnswer("devices")
        RegisteredDevice(id(o, "device_id") ?: malformedAnswer("devices"), o.long("kind")?.toInt() ?: malformedAnswer("devices"), time(o, "created_at") ?: 0UL, time(o, "last_seen_at") ?: 0UL)
    }

    /** Deregisters one of the account's devices: its sessions, push registration and watches end. */
    suspend fun deleteDevice(deviceId: Bytes) {
        call("DELETE", "/v1/devices/${b64(deviceId)}")
    }

    /** A mailbox for linking a device (API.md §10), which ends at [expiresAt]. */
    suspend fun createLinkBox(linkId: Bytes, direction: Int, expiresAt: ULong) {
        val body = Json.Obj(
            mapOf("link_id" to Json.Str(b64(linkId)), "direction" to Json.Num(direction.toLong()), "expires_at" to Json.Num(expiresAt.toLong())),
        ).encode()
        call("POST", "/v1/links", body, JSON)
    }

    /** Writes a link mailbox's [slot] once (`offer`, `commit`, `nonce`, `request` or `response`). */
    suspend fun putLinkSlot(linkId: Bytes, slot: String, message: ByteArray) {
        call("PUT", "/v1/links/${b64(linkId)}/$slot", message, OCTETS)
    }

    /** A link mailbox's [slot], waiting up to [waitS] seconds for it; null while it is empty. */
    suspend fun linkSlot(linkId: Bytes, slot: String, waitS: Int): ByteArray? {
        val r = call("GET", "/v1/links/${b64(linkId)}/$slot?wait=$waitS", max = LINK_MAX, waitS = waitS)
        return if (r.status == 204) null else r.body
    }

    suspend fun challenge(deviceId: Bytes, nonce: ByteArray? = null): Challenge {
        val body = if (nonce == null) jsonOf("device_id" to b64(deviceId)) else jsonOf("device_id" to b64(deviceId), "nonce" to Base64Url.encode(nonce))
        val o = obj(call("POST", "/v1/auth/challenge", body, JSON, auth = false))
        return Challenge(
            bytesOf(o, "challenge") ?: malformedAnswer("challenge"),
            time(o, "expires_at") ?: malformedAnswer("challenge"),
            bytesOf(o, "challenge_sig") ?: malformedAnswer("challenge"),
            time(o, "server_time"),
            bytesOf(o, "time_sig"),
        )
    }

    suspend fun session(deviceId: Bytes, challenge: ByteArray, deviceSig: ByteArray): SessionToken {
        val body = jsonOf("device_id" to b64(deviceId), "challenge" to Base64Url.encode(challenge), "device_sig" to Base64Url.encode(deviceSig))
        val o = obj(call("POST", "/v1/auth/session", body, JSON, auth = false))
        return SessionToken(bytesOf(o, "token") ?: malformedAnswer("session"), time(o, "expires_at") ?: malformedAnswer("session"))
    }

    suspend fun endSession() {
        call("DELETE", "/v1/auth/session")
    }

    /** Every circle the account is in, with the server's head for each. */
    suspend fun circles(): List<CircleHead> = array(call("GET", "/v1/circles")).map {
        val o = it as? Json.Obj ?: malformedAnswer("circles")
        CircleHead(id(o, "circle_id") ?: malformedAnswer("circles"), o.long("seq") ?: malformedAnswer("circles"), hash(o, "head") ?: malformedAnswer("circles"))
    }

    /** Creates a circle with its `GENESIS` entry; the circle ID. */
    suspend fun createCircle(genesis: ByteArray): Bytes =
        id(obj(call("POST", "/v1/circles", genesis, OCTETS)), "circle_id") ?: malformedAnswer("circle")

    /** Entries after [after] (from `GENESIS` when null), at most [limit], and the circle's head. */
    suspend fun log(circleId: Bytes, after: Long?, limit: Int? = null): LogPage {
        val query = listOfNotNull(after?.let { "after=$it" }, limit?.let { "limit=$it" }).joinToString("&")
        val r = call("GET", "/v1/circles/${b64(circleId)}/log" + if (query.isEmpty()) "" else "?$query", max = PAGE_MAX)
        val seq = r.header("Kinfold-Seq")?.toLongOrNull() ?: malformedAnswer("log")
        val head = r.header("Kinfold-Head")?.let { Base64Url.decode(it) }?.takeIf { it.size == 32 } ?: malformedAnswer("log")
        return LogPage(unframe(r.body), seq, Bytes.of(head))
    }

    /** Appends one entry; the circle's new `seq` and head. */
    suspend fun append(circleId: Bytes, entry: ByteArray): Pair<Long, Bytes> {
        val o = obj(call("POST", "/v1/circles/${b64(circleId)}/log", entry, OCTETS))
        return (o.long("seq") ?: malformedAnswer("append")) to (hash(o, "head") ?: malformedAnswer("append"))
    }

    /**
     * Posts again one entry that a server restored from a backup lost, while it is in repair mode
     * (API.md §6), whoever wrote it; the circle's new `seq` and head.
     */
    suspend fun repairEntry(circleId: Bytes, entry: ByteArray): Pair<Long, Bytes> {
        val o = obj(call("POST", "/v1/circles/${b64(circleId)}/log/repair", entry, OCTETS))
        return (o.long("seq") ?: malformedAnswer("repair")) to (hash(o, "head") ?: malformedAnswer("repair"))
    }

    /** Uploads an envelope; the server's clock when it first stored it. */
    suspend fun post(circleId: Bytes, envelope: ByteArray, wake: Wake?): ULong {
        val headers = if (wake == null) emptyMap() else mapOf("Kinfold-Wake" to wake.header)
        return time(obj(call("POST", "/v1/circles/${b64(circleId)}/envelopes", envelope, OCTETS, headers)), "received_at")
            ?: malformedAnswer("upload")
    }

    /** Delivery records after [since] (everything still stored when null). */
    suspend fun inbox(since: String?, limit: Int? = null): InboxPage {
        val query = listOfNotNull(since?.let { "since=" + percentEncode(it) }, limit?.let { "limit=$it" }).joinToString("&")
        val r = call("GET", "/v1/inbox" + if (query.isEmpty()) "" else "?$query", max = PAGE_MAX)
        return InboxPage(unframe(r.body), r.header("Kinfold-Cursor"), r.header("Kinfold-More") == "1")
    }

    /**
     * Stores [raw], a revision of the stored object [objectId], on the normal path or, while the
     * server is in repair mode, on the [repair] path (API.md §17). The `rev` the server then holds.
     */
    suspend fun putObject(circleId: Bytes, objectId: Bytes, raw: ByteArray, repair: Boolean = false): ULong {
        val path = "/v1/circles/${b64(circleId)}/objects/${b64(objectId)}" + if (repair) "/repair" else ""
        return obj(call("PUT", path, raw, OCTETS)).long("rev")?.takeIf { it > 0 }?.toULong() ?: malformedAnswer("object")
    }

    /** The objects of [circleId] that changed after [since], or every object the server serves when it is null. */
    suspend fun objects(circleId: Bytes, since: String?, limit: Int? = null): ObjectPage {
        val query = listOfNotNull(since?.let { "since=" + percentEncode(it) }, limit?.let { "limit=$it" }).joinToString("&")
        val r = call("GET", "/v1/circles/${b64(circleId)}/objects" + if (query.isEmpty()) "" else "?$query", max = PAGE_MAX)
        return ObjectPage(unframe(r.body), r.header("Kinfold-Cursor"), r.header("Kinfold-More") == "1")
    }

    /** The latest revision of [objectId], or null when the server holds none it serves: never stored, or cleared. */
    suspend fun getObject(circleId: Bytes, objectId: Bytes): ByteArray? = try {
        call("GET", "/v1/circles/${b64(circleId)}/objects/${b64(objectId)}", max = OBJECT_MAX).body
    } catch (e: ApiException) {
        if (e.status == 404) null else throw e
    }

    suspend fun putWatch(circleId: Bytes, watchedDevice: Bytes, grant: ByteArray) {
        call("PUT", "/v1/circles/${b64(circleId)}/watches/${b64(watchedDevice)}", grant, OCTETS)
    }

    /** The watches this account holds in a circle, and those on its devices. */
    suspend fun watches(circleId: Bytes): List<WatchInfo> = array(call("GET", "/v1/circles/${b64(circleId)}/watches")).map {
        val o = it as? Json.Obj ?: malformedAnswer("watches")
        WatchInfo(
            id(o, "watched_device_id") ?: malformedAnswer("watches"),
            id(o, "watcher_account_id") ?: malformedAnswer("watches"),
            o.long("after_min") ?: malformedAnswer("watches"),
            time(o, "issued_at") ?: malformedAnswer("watches"),
            time(o, "not_after") ?: malformedAnswer("watches"),
        )
    }

    /**
     * Ends a watch: this account's own when [watcher] is null, otherwise one on this account's
     * device, naming the `issued_at` of the newest grant that device issued to [watcher] when it
     * knows it (API.md §8).
     */
    suspend fun deleteWatch(circleId: Bytes, watchedDevice: Bytes, watcher: Bytes? = null, issuedAt: ULong? = null) {
        val query = watcher?.let { "?watcher=" + b64(it) + (issuedAt?.let { at -> "&issued_at=$at" } ?: "") } ?: ""
        call("DELETE", "/v1/circles/${b64(circleId)}/watches/${b64(watchedDevice)}$query")
    }

    /** Registers an invite (API.md §9); the registration token minted with it, if the server mints them. */
    suspend fun createInvite(circleId: Bytes, inviteId: Bytes, expiresAt: ULong, regToken: Boolean): Bytes? {
        val body = Json.Obj(
            mapOf(
                "circle_id" to Json.Str(b64(circleId)),
                "invite_id" to Json.Str(b64(inviteId)),
                "expires_at" to Json.Num(expiresAt.toLong()),
                "reg_token" to Json.Bool(regToken),
            ),
        ).encode()
        return bytesOf(obj(call("POST", "/v1/invites", body, JSON)), "reg_token")?.let { Bytes.of(it) }
    }

    suspend fun postJoinRequest(inviteId: Bytes, request: ByteArray) {
        call("POST", "/v1/invites/${b64(inviteId)}/requests", request, OCTETS)
    }

    suspend fun joinRequests(inviteId: Bytes): List<ByteArray> = unframe(call("GET", "/v1/invites/${b64(inviteId)}/requests", max = PAGE_MAX).body)

    suspend fun putJoinResult(inviteId: Bytes, result: ByteArray) {
        call("PUT", "/v1/invites/${b64(inviteId)}/result", result, OCTETS)
    }

    /** The join result, waiting up to [waitS] seconds for it; null when there is none yet. */
    suspend fun joinResult(inviteId: Bytes, waitS: Int): ByteArray? {
        val r = call("GET", "/v1/invites/${b64(inviteId)}/result?wait=$waitS", waitS = waitS)
        return if (r.status == 204) null else r.body
    }

    suspend fun deleteInvite(inviteId: Bytes) {
        call("DELETE", "/v1/invites/${b64(inviteId)}")
    }

    /** Registers a share link (API.md §11) that ends at [expiresAt], at most 24 hours on. The same link again succeeds. */
    suspend fun createShare(linkId: Bytes, expiresAt: ULong) {
        val body = Json.Obj(mapOf("link_id" to Json.Str(b64(linkId)), "expires_at" to Json.Num(expiresAt.toLong()))).encode()
        call("POST", "/v1/shares", body, JSON)
    }

    /** Posts a sealed `ShareUpdate` (PROTOCOL.md §12) to a link this device made. */
    suspend fun postShareUpdate(linkId: Bytes, update: ByteArray) {
        call("POST", "/v1/shares/${b64(linkId)}/updates", update, OCTETS)
    }

    suspend fun share(linkId: Bytes): ShareInfo {
        val o = obj(call("GET", "/v1/shares/${b64(linkId)}"))
        return ShareInfo(time(o, "expires_at") ?: malformedAnswer("share"), o.long("views")?.coerceAtLeast(0) ?: 0, time(o, "last_view_at") ?: 0UL)
    }

    /** Ends a share link at once; its update is dropped. */
    suspend fun deleteShare(linkId: Bytes) {
        call("DELETE", "/v1/shares/${b64(linkId)}")
    }

    /**
     * What a viewer asks for (API.md §11), without a session: the link's newest update if its `seq`
     * is above [after], waiting up to [waitS] seconds for one; null when none is newer. An ended
     * link is 410, an unknown one 404.
     */
    suspend fun latestShare(linkId: Bytes, after: ULong, waitS: Int): ByteArray? {
        val r = call("GET", "/v1/shares/${b64(linkId)}/latest?after=$after&wait=$waitS", max = SHARE_UPDATE_MAX, waitS = waitS, auth = false)
        return if (r.status == 204) null else r.body
    }

    /** The server's health (API.md §4): 403 `forbidden` for an account that isn't one of its operators. */
    suspend fun serverStatus(): ServerStatus {
        val o = obj(call("GET", "/v1/server/status"))
        return ServerStatus(
            uptimeMs = o.long("uptime_ms")?.takeIf { it >= 0 },
            clockSynced = (o["clock_synced"] as? Json.Bool)?.value,
            repair = (o["repair"] as? Json.Bool)?.value,
            freeDisk = o.long("free_disk")?.takeIf { it >= 0 },
            lastBackupAt = time(o, "last_backup_at"),
        )
    }

    /** The regions the server offers (API.md §13), as the JSON it answered: [Regions.parse] reads it. */
    suspend fun tiles(): ByteArray = call("GET", "/v1/tiles").body

    /**
     * An address search (API.md §13), as the JSON the server answered: [SearchResults.parse] reads
     * it. The text goes in the body, never the URL.
     */
    suspend fun search(request: Json.Obj): ByteArray = call("POST", "/v1/search", request.encode(), JSON).body

    /** Replaces the device's push registration (API.md §12). */
    suspend fun putPush(registration: Json.Obj) {
        call("PUT", "/v1/push", registration.encode(), JSON)
    }

    suspend fun deletePush() {
        call("DELETE", "/v1/push")
    }

    /**
     * One call: the API revision under `/v1/`, the session unless [auth] is false (logging in
     * sends none), the server's clock taken from `Kinfold-Time`, and any status outside 2xx thrown
     * as an [ApiException]. A 503 gives no time: it is what a server answers while its clock isn't
     * synchronized, and one that hasn't been updated says its wrong time with it (API.md §2).
     */
    private suspend fun call(
        method: String,
        path: String,
        body: ByteArray? = null,
        contentType: String? = null,
        headers: Map<String, String> = emptyMap(),
        max: Int = JSON_MAX,
        waitS: Int = 0,
        auth: Boolean = true,
    ): HttpResponse {
        val h = LinkedHashMap<String, String>()
        if (path.startsWith("/v1/")) h["Kinfold-Api"] = API_REVISION
        if (auth) h.putAll(sessionHeaders())
        if (contentType != null) h["Content-Type"] = contentType
        h.putAll(headers)
        val r = transport.exchange(HttpRequest(method, url + path, h, body, max, TIMEOUT_MS + waitS * 1000L))
        if (r.status != UNAVAILABLE) r.header("Kinfold-Time")?.toULongOrNull()?.let { clock.observe(it) }
        if (r.status !in 200..299) throw errorOf(r.status, r.body, r.header("Retry-After")?.toLongOrNull())
        return r
    }

    companion object {
        /** The API revision this client speaks (API.md §1). */
        const val API_REVISION = "1"

        private const val UNAVAILABLE = 503

        private const val JSON = "application/json"
        private const val OCTETS = "application/octet-stream"

        /** Answers in JSON are small; this is generous. */
        private const val JSON_MAX = 64 * 1024

        /** A page of the log or the inbox: 4 MB of entries or records, and their frames. */
        private const val PAGE_MAX = 4 * 1024 * 1024 + 64 * 1024

        /** The largest stored object (spec §8.7). */
        private const val OBJECT_MAX = 65_725

        /** A link message or response: a request's bundle and name, or a response with many circles' secrets. */
        private const val LINK_MAX = 1024 * 1024

        /** The largest `ShareUpdate` a server takes (API.md §11). */
        private const val SHARE_UPDATE_MAX = 2048

        /** How long a call may take, beyond any wait it asks the server for. */
        private const val TIMEOUT_MS = 30_000L

        /** The limits for the API's JSON: a payload's, with arrays of any length. */
        internal val LIMITS = Json.Limits.MESSAGE

        /** An error's JSON (API.md §2) as an [ApiException]; also what a stream `result` carries. */
        internal fun errorOf(status: Int, body: ByteArray, retryAfterS: Long?): ApiException {
            val o = Json.parseObject(body, LIMITS)
            return ApiException(
                status = status,
                error = o?.string("error") ?: (ApiException.NO_CODE + status),
                detail = o?.string("message") ?: "",
                seq = o?.long("seq"),
                head = o?.let { hash(it, "head") },
                retryAfterS = retryAfterS ?: o?.long("retry_after"),
                apiMin = o?.long("api_min"),
                rev = o?.long("rev")?.takeIf { it >= 0 }?.toULong(),
            )
        }

        internal fun obj(r: HttpResponse): Json.Obj = Json.parseObject(r.body, LIMITS) ?: malformedAnswer("JSON")

        internal fun obj(body: ByteArray): Json.Obj = Json.parseObject(body, LIMITS) ?: malformedAnswer("JSON")

        private fun array(r: HttpResponse): List<Json> = (Json.parseArray(r.body, LIMITS) ?: malformedAnswer("JSON")).items

        private fun b64(b: Bytes): String = Base64Url.encode(b.toByteArray())

        private fun jsonOf(vararg fields: Pair<String, String>): ByteArray = Json.Obj(fields.associate { it.first to Json.Str(it.second) }).encode()

        private fun bytesOf(o: Json.Obj, key: String): ByteArray? = o.string(key)?.let { Base64Url.decode(it) }

        private fun id(o: Json.Obj, key: String): Bytes? = bytesOf(o, key)?.takeIf { it.size == 16 }?.let { Bytes.of(it) }

        private fun hash(o: Json.Obj, key: String): Bytes? = bytesOf(o, key)?.takeIf { it.size == 32 }?.let { Bytes.of(it) }

        internal fun time(o: Json.Obj, key: String): ULong? = o.long(key)?.takeIf { it >= 0 }?.toULong()

        private fun strings(v: Json?): Set<String> = ((v as? Json.Arr)?.items ?: emptyList()).mapNotNull { (it as? Json.Str)?.value }.toSet()

        private fun malformedAnswer(what: String): Nothing = throw MalformedAnswerException(what)
    }
}

/** Objects in frames (API.md §1): each a `u32` length, then that many bytes. */
fun frames(vararg parts: ByteArray): ByteArray = encode { for (p in parts) vec32(p) }

/** The objects in a body of frames; [ClientException] if the frames don't fit the body exactly. */
fun unframe(body: ByteArray): List<ByteArray> = try {
    val r = Reader(body)
    val out = ArrayList<ByteArray>()
    while (r.remaining > 0) out.add(r.vec32())
    out
} catch (_: ProtocolException) {
    throw ClientException("the server's frames are malformed")
}

/** [text] for a URL's query: every byte but RFC 3986's unreserved characters percent-encoded. */
internal fun percentEncode(text: String): String = buildString {
    for (b in text.encodeToByteArray()) {
        val c = b.toInt() and 0xff
        if (c in 'A'.code..'Z'.code || c in 'a'.code..'z'.code || c in '0'.code..'9'.code || c == '-'.code || c == '.'.code || c == '_'.code || c == '~'.code) {
            append(c.toChar())
        } else {
            append('%').append("0123456789ABCDEF"[c shr 4]).append("0123456789ABCDEF"[c and 15])
        }
    }
}
