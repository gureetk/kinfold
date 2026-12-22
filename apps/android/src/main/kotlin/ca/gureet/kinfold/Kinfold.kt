// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold

import android.app.Application
import android.content.Context
import android.content.SharedPreferences
import android.os.Build
import android.util.Log
import ca.gureet.kinfold.core.app.Home
import ca.gureet.kinfold.core.app.Platform
import ca.gureet.kinfold.core.client.Client
import ca.gureet.kinfold.core.client.DeviceLink
import ca.gureet.kinfold.core.client.KitLook
import ca.gureet.kinfold.core.client.OkHttpTransport
import ca.gureet.kinfold.core.client.Recovered
import ca.gureet.kinfold.core.crypto.Primitives
import ca.gureet.kinfold.core.crypto.TinkCrypto
import ca.gureet.kinfold.core.identity.DeviceKind
import ca.gureet.kinfold.core.rendezvous.Invite
import ca.gureet.kinfold.core.wire.Base64Url
import ca.gureet.kinfold.core.wire.Bytes
import ca.gureet.kinfold.family.Events
import ca.gureet.kinfold.log.EventLog
import ca.gureet.kinfold.share.Deadlines
import ca.gureet.kinfold.share.Notifications
import ca.gureet.kinfold.share.Probes
import ca.gureet.kinfold.share.Watchdog
import ca.gureet.kinfold.store.AppStorage
import ca.gureet.kinfold.store.Erase
import ca.gureet.kinfold.store.KeystoreIdentityVault
import ca.gureet.kinfold.store.KeystoreSealer
import ca.gureet.kinfold.ui.MainActivity
import ca.gureet.kinfold.widget.FamilyWidget
import kotlinx.coroutines.CoroutineExceptionHandler
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import java.io.File
import java.util.Base64

class KinfoldApp : Application() {
    override fun onCreate() {
        super.onCreate()
        Kinfold.init(this)
    }
}

/**
 * What the app's parts share: the core and the device's client, the storage it keeps, the log,
 * the family as this phone knows it, and the few settings the person chooses.
 */
object Kinfold {
    lateinit var context: Context
        private set
    lateinit var log: EventLog
        private set
    private lateinit var prefs: SharedPreferences

    val p: Primitives by lazy { Primitives(TinkCrypto()) }

    /** A test build trusts only its test server's certificate (build.gradle.kts). */
    val transport: OkHttpTransport by lazy {
        if (isTestBuild) OkHttpTransport.trusting(Base64.getDecoder().decode(BuildConfig.TEST_CA)) else OkHttpTransport()
    }

    /** A build for the emulator test, which trusts a test server's certificate. */
    val isTestBuild: Boolean get() = BuildConfig.TEST_CA.isNotEmpty()

    /**
     * The client's files and the app's own, the secret ones sealed with a key in the Keystore, and
     * the identity key under one that asks for the person on every use.
     */
    val storage: AppStorage by lazy { AppStorage(File(context.filesDir, "kinfold"), KeystoreSealer(), identityVault) }

    private lateinit var identityVault: KeystoreIdentityVault

    /** For work that outlives a screen: setting up, joining, sending, exporting. */
    val scope = CoroutineScope(
        // What nobody caught is a mistake to find in the log, and no reason to end the app that listens for an SOS.
        SupervisorJob() + Dispatchers.Default + CoroutineExceptionHandler { _, e -> log.write("failed", "what" to "work in the background", "error" to describe(e)) },
    )

    /**
     * This phone was set up and can't read its keys any more ([AppStorage.keysOpen]). Until the
     * person has chosen what to do ([ca.gureet.kinfold.ui.KeysGoneScreen]), nothing loads the
     * family or writes a file: it would end the app, or seal new files under another key.
     */
    @Volatile
    var keysGone = false
        private set

    /** Whether this phone is set up, and can read what it keeps. */
    val isSetUp: Boolean get() = storage.hasDevice() && !keysGone

    /** The core as the app holds it: the device's client and the family as this phone knows it. */
    private val homeOnce = lazy { Home(p, transport, storage, AndroidPlatform, Events) }
    val home: Home by homeOnce

    /** The device's client, once loaded or set up. */
    val client: Client? get() = home.client

    /** The family as this phone knows it: people, names, positions, watches (the core's [ca.gureet.kinfold.core.app.Family]). */
    val family get() = home.family

    /** What only this app can tell the core. */
    private object AndroidPlatform : Platform {
        override fun hasDevice(): Boolean = storage.hasDevice()

        override fun deviceName(): String = Kinfold.deviceName()

        override var watchConsent: Boolean?
            get() = Kinfold.watchConsent
            set(v) {
                Kinfold.watchConsent = v
            }

        override fun log(event: String, fields: List<Pair<String, Any?>>) = Kinfold.log.write(event, fields)

        override fun timeOfDay(ms: Long): String = Kinfold.timeOfDay(ms)

        override fun wallMs(): Long = System.currentTimeMillis()

        override fun inFront(): Boolean = MainActivity.visible
    }

    fun init(app: Application) {
        context = app
        // Before anything reads the files: those an erase left can't be opened.
        val erased = Erase.finish(app)
        // Before any activity starts, so that the vault knows which one is in front.
        identityVault = KeystoreIdentityVault(app, needsLock = !isTestBuild)
        prefs = app.getSharedPreferences("kinfold", Context.MODE_PRIVATE)
        log = EventLog(File(app.filesDir, "logs"), if (isTestBuild) { line -> Log.i("kinfold", line) } else null) { now() }
        Notifications.channels(app)
        if (erased) log.write("account", "state" to "erased")
        log.write("process", "state" to "start", "version" to BuildConfig.VERSION_NAME, "build" to BuildConfig.VERSION_CODE, "sdk" to Build.VERSION.SDK_INT, "set_up" to storage.hasDevice())
        Probes.logExits(app)
        start()
    }

    /** Begins what runs in every process, unless the phone's keys are gone. Again once they are back, if they are: true if so. */
    fun start(): Boolean {
        keysGone = storage.hasDevice() && !opens()
        if (keysGone) return false
        Deadlines.watch(context)
        FamilyWidget.watch(context)
        if (storage.hasDevice()) Watchdog.ensure(context)
        return true
    }

    /** What isn't about the keys themselves, such as a Keystore that is busy, may be over by the time they are needed. */
    private fun opens(): Boolean = try {
        storage.keysOpen().also { if (!it) log.write("keys", "state" to "gone") }
    } catch (e: Exception) {
        log.write("keys", "state" to "not_read", "error" to describe(e))
        true
    }

    /** Trusted time once there is a client (PROTOCOL.md §8.4), the phone's clock before. */
    fun now(): ULong = if (homeOnce.isInitialized()) home.now() else System.currentTimeMillis().toULong()

    /** The device set up before, or null if this phone hasn't been set up. Not started yet. */
    suspend fun loadClient(): Client? = home.loadClient()

    /** Sets the phone up as a new account from the server's setup code (`kinfold setup`, PROTOCOL.md §13.1). */
    suspend fun setUp(code: String): Client = home.setUp(code)

    /** Sets the phone up from an invite, registering with the token it carries (PROTOCOL.md §9.2). */
    suspend fun forInvite(invite: Invite): Client = home.forInvite(invite)

    /**
     * Starts adding this phone to its person's account from the code their other phone shows
     * (PROTOCOL.md §10), read by this app's own scanner: the six digits to compare come with it.
     */
    suspend fun startLink(code: String): DeviceLink = home.startLink(code, deviceKind)

    /** This phone as its person's, once their other phone confirmed; null if it didn't in time. */
    suspend fun finishLink(link: DeviceLink): Client? = home.finishLink(link)

    /** What a recovery kit read by this app's own scanner opens (PROTOCOL.md §10.4), to show before [recover]. */
    suspend fun lookIntoKit(code: String): KitLook = home.lookIntoKit(code)

    /** This phone as its person's, in the families [only] of those the kit opened (PROTOCOL.md §10.4). */
    suspend fun recover(look: KitLook, othersLost: Boolean, only: List<Bytes>): Recovered = home.recover(look, othersLost, deviceKind, only)

    /** What this device is to the family: a tablet if its screen is a tablet's (600 dp across or more). */
    val deviceKind: DeviceKind
        get() = if (context.resources.configuration.smallestScreenWidthDp >= 600) DeviceKind.TABLET else DeviceKind.PHONE

    /** The name this phone gives itself in a profile's device list: its make and model. */
    fun deviceName(): String = "${Build.MANUFACTURER} ${Build.MODEL}"

    /** The map region on the phone, by its ID on the server, or null. */
    var regionId: String?
        get() = prefs.getString("region_id", null)
        set(v) = prefs.edit().putString("region_id", v).apply()

    /** The region's name and SHA-256 (base64url), for the screen. */
    var regionName: String?
        get() = prefs.getString("region_name", null)
        set(v) = prefs.edit().putString("region_name", v).apply()

    var regionSha: String?
        get() = prefs.getString("region_sha", null)
        set(v) = prefs.edit().putString("region_sha", v).apply()

    /** The SHA-256 (base64url) of the region whose download has begun and not finished, to resume it. */
    var regionPartSha: String?
        get() = prefs.getString("region_part_sha", null)
        set(v) = prefs.edit().putString("region_part_sha", v).apply()

    /** Whether the person has turned sharing on; the watchdog and a reboot keep it going until they stop it. */
    var sharing: Boolean
        get() = prefs.getBoolean("sharing", false)
        set(v) = prefs.edit().putBoolean("sharing", v).apply()

    /**
     * Whether the phone keeps its connection to the server while the person doesn't share, so that
     * an SOS or a message still rings at once: null until they have answered. Otherwise it only
     * looks for news every so often ([ca.gureet.kinfold.share.Visit]).
     */
    var stayConnected: Boolean?
        get() = if (prefs.contains("stay_connected")) prefs.getBoolean("stay_connected", false) else null
        set(v) = prefs.edit().apply { if (v == null) remove("stay_connected") else putBoolean("stay_connected", v) }.apply()

    /**
     * Whether this phone's SOS is on: the sharing service runs for it, sharing or not, and the
     * watchdog and a reboot keep it going until the person ends it. It is a mark of what the core
     * knows, for when the phone's keys and the family can't be loaded, or not yet: only
     * [ca.gureet.kinfold.family.Events.sos] sets it, and the service puts it right when it starts.
     */
    var sosActive: Boolean
        get() = prefs.getBoolean("sos", false)
        set(v) = prefs.edit().putBoolean("sos", v).apply()

    /**
     * Whether the person agreed that the circle's other adults may be told when this phone goes
     * quiet (PROTOCOL.md §14.1): null until they have answered.
     */
    var watchConsent: Boolean?
        get() = if (prefs.contains("watch_consent")) prefs.getBoolean("watch_consent", false) else null
        set(v) = prefs.edit().apply { if (v == null) remove("watch_consent") else putBoolean("watch_consent", v) }.apply()

    /** The newest process exit already logged (ApplicationExitInfo), in the phone's clock. */
    var exitLoggedAt: Long
        get() = prefs.getLong("exit_logged_at", 0)
        set(v) = prefs.edit().putLong("exit_logged_at", v).apply()

    /** How often the stream pings: often enough to notice a dead connection, rarely enough to let the radio sleep. */
    const val PING_MS = 240_000L

    fun id(b: Bytes): String = Base64Url.encode(b.toByteArray())

    /** An error, for the log and the screen, without addresses (the core's [ca.gureet.kinfold.core.app.describe]). */
    fun describe(e: Throwable): String = ca.gureet.kinfold.core.app.describe(e)

    /** [ms] as the phone shows a time of day. */
    fun timeOfDay(ms: Long): String =
        java.time.format.DateTimeFormatter.ofLocalizedTime(java.time.format.FormatStyle.SHORT)
            .format(java.time.Instant.ofEpochMilli(ms).atZone(java.time.ZoneId.systemDefault()))
}
