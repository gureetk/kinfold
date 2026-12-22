// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.ui

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.key
import androidx.compose.runtime.setValue
import androidx.lifecycle.ViewModelProvider
import ca.gureet.kinfold.Kinfold
import ca.gureet.kinfold.core.app.FamilyState
import ca.gureet.kinfold.core.app.HearingWords
import ca.gureet.kinfold.core.app.PostQuantumWords
import ca.gureet.kinfold.core.app.sharingResumed
import ca.gureet.kinfold.core.app.sharingStopped
import ca.gureet.kinfold.core.identity.DeviceKind
import ca.gureet.kinfold.core.rendezvous.Invite
import ca.gureet.kinfold.core.wire.Bytes
import ca.gureet.kinfold.log.Export
import ca.gureet.kinfold.share.Connection
import ca.gureet.kinfold.share.Health
import ca.gureet.kinfold.share.Notifications
import ca.gureet.kinfold.share.SharingService
import java.time.LocalDate
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * The app's one activity, in Compose with Material 3. It keeps the connection open while it is in
 * front of the person, and asks for the permissions sharing needs when they choose to grant them.
 */
class MainActivity : ComponentActivity() {
    /** The screens that are open and the questions that wait, which outlive this activity. */
    private val where by lazy { ViewModelProvider(this)[Where::class.java] }

    /** [Kinfold.keysGone], for the screen. */
    private var keysGone by mutableStateOf(Kinfold.keysGone)

    /** Bumped when the person comes back from a settings screen, so the health checks are read again. */
    var resumed by mutableStateOf(0)
        private set

    // The person's data (Family.export), saved where they choose in Android's own file picker.
    private val saveData = registerForActivityResult(ActivityResultContracts.CreateDocument("application/json")) { uri ->
        if (uri == null) return@registerForActivityResult
        Kinfold.scope.launch {
            val saved = try {
                val text = Kinfold.family.export()
                withContext(Dispatchers.IO) {
                    contentResolver.openOutputStream(uri, "wt")?.use { it.write(text.encodeToByteArray()) } ?: error("no file to write")
                }
                true
            } catch (e: Exception) {
                Kinfold.log.write("failed", "what" to "saving the data", "error" to Kinfold.describe(e))
                false
            }
            withContext(Dispatchers.Main) {
                Toast.makeText(this@MainActivity, if (saved) "Saved your data" else "Couldn't save the file", Toast.LENGTH_SHORT).show()
            }
        }
    }

    private val permissions = registerForActivityResult(ActivityResultContracts.RequestMultiplePermissions()) { result ->
        Kinfold.log.write("permission", *result.map { (k, v) -> k.substringAfterLast('.').lowercase() to v }.toTypedArray())
        // After two refusals Android answers for the person, without showing them anything.
        where.refused = result.keys.firstOrNull { result[it] == false && it !in where.explained && !shouldShowRequestPermissionRationale(it) }
        if (where.sharingWaits && Health.mayLocate(this)) toggleSharing(true)
        where.sharingWaits = false
        resumed++
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        enableEdgeToEdge()
        super.onCreate(savedInstanceState)
        // Any app may start the activity with an action of its choosing: only known ones are logged as they are.
        val why = intent?.action?.takeIf { it == Intent.ACTION_MAIN || it.startsWith("ca.gureet.kinfold.") } ?: if (intent?.action == null) "unknown" else "other"
        Kinfold.log.write("app", "state" to "opened", "why" to why, "restored" to (savedInstanceState != null))
        where.start(if (Kinfold.storage.hasDevice()) Screen.Home else Screen.Start)
        setContent { KinfoldTheme { App() } }
        if (savedInstanceState == null) {
            opened(intent)
            TestDriver.run(this, intent)
        }
    }

    /** The app was in front already, or a notification brought it there. */
    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        opened(intent)
        TestDriver.run(this, intent)
    }

    /**
     * A notification of an alert opens the alerts list; one of a message, the chat; one about
     * driving, the drives; one about the person's own devices, Your family. The widget's Check in
     * opens the dialog, once the phone is set up. Whatever screen the app was left on, unless
     * leaving that one would lose something ([Where.open]).
     */
    private fun opened(intent: Intent?) {
        val to = when (intent?.getStringExtra(Notifications.OPEN)) {
            Notifications.OPEN_CHECKIN -> {
                where.askCheckIn = where.atHome
                return
            }
            Notifications.OPEN_ALERTS -> Screen.Alerts
            Notifications.OPEN_CHAT -> Screen.Chat
            Notifications.OPEN_DRIVES -> Screen.Drives
            Notifications.OPEN_WALK -> Screen.Walk
            Notifications.OPEN_FAMILY -> Screen.Family
            else -> return
        }
        where.open(to)
    }

    override fun onStart() {
        super.onStart()
        visible = true
        if (!keysGone) Connection.acquire(OWNER)
    }

    override fun onResume() {
        super.onResume()
        // Coming back to the app puts right what Android stopped, or wouldn't start, while it was closed.
        SharingService.settle(this, "opened")
        resumed++
    }

    override fun onStop() {
        visible = false
        // Not when the phone is only turned.
        if (!isChangingConfigurations) where.askCheckIn = false
        if (!keysGone) Connection.release(OWNER)
        super.onStop()
    }

    @Composable
    private fun App() {
        if (keysGone) {
            KeysGoneScreen(onTryAgain = ::tryKeysAgain)
            return
        }
        val family by Kinfold.family.ui.collectAsState()
        val flow by Flows.state.collectAsState()
        val place = where.here ?: return
        BackHandler(enabled = where.canGoBack) { leave(place) }
        key(place) { place.Shown { At(place, family, flow) } }
        where.over.Shown { Over(place.screen, family) }
    }

    /** The screen at [place]. */
    @Composable
    private fun At(place: Place, family: FamilyState, flow: Flows.Progress) {
        val screen = place.screen
        val back = { leave(place) }
        when (screen) {
            Screen.Start -> StartScreen(
                resumed = resumed,
                onSetUp = { go(Screen.SetUpScan) },
                onJoin = { go(Screen.JoinScan) },
                onLink = { go(Screen.LinkScan) },
                onRecover = { go(Screen.RecoverScan) },
            )
            Screen.SetUpScan -> ScanScreen(
                title = "Scan your server's setup code",
                hint = "On the server, run kinfold setup. It prints a QR code, and the same code as text beginning with KFS0.",
                prefix = "KFS0",
                resumed = resumed,
                camera = ::cameraAllowed,
                askCamera = { ask(Manifest.permission.CAMERA) },
                onBack = back,
                onCode = { replace(Screen.SetUpDetails(it)) },
            )
            is Screen.SetUpDetails -> SetUpScreen(flow, onBack = back, onSetUp = { name, circle -> Flows.setUp(screen.code, name, circle) }, onDone = { home(); go(Screen.Health) })
            Screen.JoinScan -> ScanScreen(
                title = "Scan the invite",
                hint = "On a family member's phone, open Kinfold and choose Invite. Scan the code it shows.",
                prefix = "KFI0",
                resumed = resumed,
                camera = ::cameraAllowed,
                askCamera = { ask(Manifest.permission.CAMERA) },
                onBack = back,
                // Invites are QR codes only (PROTOCOL.md §9.1): "paste this into Kinfold" is no message to trust.
                typing = false,
                onCode = { code -> invite(code)?.let { replace(Screen.JoinTerms(it)) } },
            )
            is Screen.JoinTerms -> JoinTermsScreen(screen.invite, family.myName, onBack = back, onJoin = { name ->
                Flows.join(screen.invite, name)
                replace(Screen.Joining)
            })
            Screen.Joining -> JoiningScreen(flow, onCancel = { Flows.cancel(); leave(place) }, onDone = { home(); go(Screen.Health) })
            Screen.LinkScan -> ScanScreen(
                title = "Scan the code on your other phone",
                hint = "On the phone or tablet you already use, open Kinfold, then Your family, and choose Add a phone or tablet. Scan the code it shows.",
                prefix = "KFL0",
                resumed = resumed,
                camera = ::cameraAllowed,
                askCamera = { ask(Manifest.permission.CAMERA) },
                onBack = back,
                typing = false,
                onCode = { code ->
                    Flows.linkThisPhone(code)
                    replace(Screen.Linking)
                },
            )
            Screen.Linking -> LinkingScreen(flow, onCancel = { Flows.cancel(); leave(place) }, onDone = { home(); go(Screen.Health) })
            Screen.RecoverScan -> ScanScreen(
                title = "Scan your recovery kit",
                hint = "Scan the code on the recovery kit you printed.",
                prefix = "KFR0",
                resumed = resumed,
                camera = ::cameraAllowed,
                askCamera = { ask(Manifest.permission.CAMERA) },
                onBack = back,
                typing = false,
                onCode = { replace(Screen.RecoverDetails(it)) },
            )
            is Screen.RecoverDetails -> RecoverScreen(
                screen.kit,
                flow,
                family,
                // Once it has started, recovering finishes: stopping half way would leave the account half changed.
                onBack = { if (flow !is Flows.Progress.Working || !Flows.recovering) { Flows.reset(); leave(place) } },
                onDone = { home(); go(Screen.Health) },
            )
            Screen.Home -> HomeScreen(
                family,
                resumed,
                onInvite = { go(Screen.ShowInvite) },
                onHealth = { go(Screen.Health) },
                onSettings = { go(Screen.Settings) },
                onMaps = { go(Screen.Maps) },
                onLive = Kinfold.family::askForLive,
                onWatchAnswer = { on -> Kinfold.scope.launch { Kinfold.family.setWatchConsent(on) } },
                onJoin = { go(Screen.JoinScan) },
                onAlerts = { go(Screen.Alerts) },
                onSos = { go(Screen.Sos) },
                onLinks = { go(Screen.Links) },
                onHistory = { go(Screen.History(it)) },
                onServer = { go(Screen.Server) },
                onAskPause = { go(Screen.AskPause) },
                onTeenRules = { go(Screen.TeenRules(it)) },
                onFamily = { go(Screen.Family) },
                onPlaces = { go(Screen.Places) },
                onChat = { go(Screen.Chat) },
                onDrives = { go(Screen.Drives) },
                onWalk = { go(Screen.Walk) },
                onStayConnected = ::stayConnected,
            )
            Screen.ShowInvite -> InviteScreen(family, onBack = back)
            Screen.Health -> HealthScreen(resumed, onBack = back, onFix = ::fix, onSharing = ::toggleSharing, onStayConnected = ::stayConnected)
            Screen.Settings -> SettingsScreen(
                family,
                onBack = back,
                onLiveAsks = { go(Screen.LiveAsks) },
                onServer = { go(Screen.Server) },
                onExport = ::export,
                onSaveData = { saveData.launch("kinfold-data-${LocalDate.now()}.json") },
            )
            Screen.LiveAsks -> LiveAsksScreen(family, onBack = back)
            Screen.Server -> ServerScreen(onBack = back)
            Screen.Maps -> MapsScreen(onBack = back)
            Screen.Sos -> SosScreen(family, onBack = back)
            Screen.Alerts -> AlertsScreen(family, onBack = back, onFamily = { go(Screen.Family) })
            Screen.Links -> LinksScreen(family, onBack = back)
            Screen.Places -> PlacesScreen(family, onBack = back)
            Screen.Chat -> ChatScreen(family, onBack = back)
            Screen.Drives -> DrivesScreen(family, onBack = back)
            Screen.Walk -> WalkScreen(family, onBack = back, onHealth = { go(Screen.Health) })
            is Screen.History -> HistoryScreen(family, screen.account, onBack = back)
            Screen.AskPause -> AskPauseScreen(family, onBack = back)
            is Screen.TeenRules -> TeenRulesScreen(family, screen.account, onBack = back)
            Screen.Family -> FamilyScreen(
                family,
                onBack = back,
                onAddDevice = { go(Screen.AddDevice) },
                onAddWeb = { go(Screen.WebScan(DeviceKind.WEB)) },
                onAddHomeAssistant = { go(Screen.WebScan(DeviceKind.HOME_ASSISTANT)) },
                onKit = { go(Screen.RecoveryKit(it)) },
            )
            Screen.AddDevice -> AddDeviceScreen(onBack = back)
            is Screen.WebScan -> ScanScreen(
                title = if (screen.kind == DeviceKind.WEB) "Scan the browser's code" else "Scan Home Assistant's code",
                hint = if (screen.kind == DeviceKind.WEB) {
                    "In the web browser, open your family's web map and choose Add this browser. Scan the code it shows."
                } else {
                    "In Home Assistant, add the Kinfold integration. Scan the code it shows."
                },
                prefix = "KFL0",
                resumed = resumed,
                camera = ::cameraAllowed,
                askCamera = { ask(Manifest.permission.CAMERA) },
                onBack = back,
                typing = false,
                onCode = { code -> replace(Screen.AddWeb(code, screen.kind)) },
            )
            is Screen.AddWeb -> AddWebScreen(screen.code, screen.kind, onBack = back)
            is Screen.RecoveryKit -> RecoveryKitScreen(screen.kit, PostQuantumWords.kitNote(family), onBack = back, onDone = {
                Kinfold.scope.launch { Kinfold.family.kitDone() }
                leave(place)
            })
        }
    }

    /** What can come up over any [screen]. A possible crash's countdown comes first, and nothing comes between the person and the SOS button. */
    @Composable
    private fun Over(screen: Screen, family: FamilyState) {
        val crash = family.crashUntil
        if (crash != null) {
            CrashCountdown(crash)
            return
        }
        if (screen != Screen.Sos) {
            AsksDialog(family.asks)
            if (family.asks.isEmpty()) PresenceAskDialog(family.presence.ask)
        }
        where.asks?.let { to ->
            LeaveDialog(to, family, onStay = { where.asks = null }) {
                where.asks = null
                go(to)
            }
        }
        if (where.askCheckIn && family.circleId != null) CheckInDialog(onDismiss = { where.askCheckIn = false })
        if (where.askStayConnected) {
            AlertDialog(
                onDismissRequest = { where.askStayConnected = false },
                title = { Text(HearingWords.STAY_TITLE) },
                text = { Text(HearingWords.STAY) },
                confirmButton = { Button(onClick = { stayConnected(true) }) { Text(HearingWords.STAY_YES) } },
                dismissButton = { TextButton(onClick = { stayConnected(false) }) { Text(HearingWords.STAY_NO) } },
            )
        }
        where.refused?.let { permission ->
            AlertDialog(
                onDismissRequest = { where.refused = null },
                title = { Text("Allow it in Android's settings") },
                text = { Text(howToAllow(permission)) },
                confirmButton = {
                    Button(onClick = {
                        where.refused = null
                        startActivity(if (permission == Manifest.permission.POST_NOTIFICATIONS) notificationSettings() else appSettings())
                    }) { Text("Open settings") }
                },
                dismissButton = { TextButton(onClick = { where.refused = null }) { Text("Not now") } },
            )
        }
    }

    /** What kept the keys from opening may have been over in a moment. */
    private fun tryKeysAgain() {
        if (!Kinfold.start()) return
        keysGone = false
        Connection.acquire(OWNER)
        SharingService.settle(this, "keys back")
    }

    private fun go(s: Screen) = where.go(s)

    private fun replace(s: Screen) = where.replace(s)

    /** Back from [place]; from the first screen, out of the app. */
    private fun leave(place: Place) {
        if (!where.leave(place)) finish()
    }

    /** [account]'s history, over the home screen. */
    internal fun history(account: Bytes) {
        home()
        go(Screen.History(account))
    }

    /** The family's home screen alone on the stack: where getting in ends. */
    internal fun home() {
        Flows.reset()
        where.home()
    }

    private fun invite(code: String): Invite? = try {
        Invite.fromCode(code.trim())
    } catch (_: Exception) {
        null
    }

    private fun cameraAllowed(): Boolean = checkSelfPermission(Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED

    private fun ask(vararg p: String) {
        where.explained = p.filter { shouldShowRequestPermissionRationale(it) }.toSet()
        permissions.launch(arrayOf(*p))
    }

    /** What to do in the app's settings, where Android no longer asks for [permission]. */
    private fun howToAllow(permission: String): String = when (permission) {
        Manifest.permission.CAMERA ->
            "Kinfold may not use the camera, and Android doesn't ask you any more. In the next screen, open Permissions, then Camera, and choose Allow only while using the app."
        Manifest.permission.POST_NOTIFICATIONS ->
            "Kinfold may not show notifications, and Android doesn't ask you any more. In the next screen, turn notifications on, so that you hear of an SOS."
        Manifest.permission.ACCESS_BACKGROUND_LOCATION ->
            "In the next screen, open Permissions, then Location, and choose Allow all the time, so that sharing works with the app closed."
        else -> if (Health.mayLocate(this)) {
            "Kinfold has approximate location only, and Android doesn't ask you any more. In the next screen, open Permissions, then Location, and turn on Use precise location."
        } else {
            "Kinfold may not use your location, and Android doesn't ask you any more. In the next screen, open Permissions, then Location, and choose Allow all the time."
        }
    }

    private fun appSettings(): Intent = Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:$packageName"))

    private fun notificationSettings(): Intent = Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS).putExtra(Settings.EXTRA_APP_PACKAGE, packageName)

    private fun fix(f: Health.Fix) {
        when (f) {
            Health.Fix.LOCATION_SETTINGS -> startActivity(Intent(Settings.ACTION_LOCATION_SOURCE_SETTINGS))
            Health.Fix.LOCATION -> ask(Manifest.permission.ACCESS_FINE_LOCATION, Manifest.permission.ACCESS_COARSE_LOCATION)
            // Android asks for this one on its own, and from Android 11 in its settings: Allow all the time.
            Health.Fix.BACKGROUND_LOCATION -> ask(Manifest.permission.ACCESS_BACKGROUND_LOCATION)
            Health.Fix.NOTIFICATIONS -> if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
                ask(Manifest.permission.POST_NOTIFICATIONS)
            } else {
                startActivity(notificationSettings())
            }
            // Android's guidance lists apps that keep families safe among those that may ask.
            Health.Fix.BATTERY -> startActivity(Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS, Uri.parse("package:$packageName")))
            Health.Fix.APP_INFO -> startActivity(appSettings())
            Health.Fix.SHARING -> toggleSharing(true)
            Health.Fix.SOS_ALERTS -> startActivity(
                Intent(Settings.ACTION_CHANNEL_NOTIFICATION_SETTINGS)
                    .putExtra(Settings.EXTRA_APP_PACKAGE, packageName)
                    .putExtra(Settings.EXTRA_CHANNEL_ID, Notifications.SOS),
            )
        }
    }

    /** The person turned sharing on or off: the family hears so (PROTOCOL.md §8.2 `stopped`, `resume`). */
    private fun toggleSharing(on: Boolean) {
        val was = Kinfold.sharing
        if (on) {
            // Approximate location will do: the family then hears that it is, and Sharing health offers the precise one.
            if (!Health.mayLocate(this)) {
                where.sharingWaits = true
                ask(Manifest.permission.ACCESS_FINE_LOCATION, Manifest.permission.ACCESS_COARSE_LOCATION)
                return
            }
            SharingService.turnOn(this)
            if (!was) Kinfold.scope.launch { Kinfold.home.sharingResumed("app") }
        } else {
            if (was) Kinfold.scope.launch { Kinfold.home.sharingStopped("app") }
            SharingService.turnOff(this)
            where.askStayConnected = Kinfold.stayConnected == null
        }
        resumed++
    }

    /** The person's answer on staying connected while they don't share. */
    private fun stayConnected(on: Boolean) {
        where.askStayConnected = false
        SharingService.stayConnected(this, on)
        resumed++
    }

    private fun export() {
        Kinfold.scope.launch {
            val chooser = Export.intent(this@MainActivity)
            withContext(Dispatchers.Main) { startActivity(chooser) }
        }
    }

    companion object {
        private const val OWNER = "screen"

        /** Whether the app is in front of the person, so a notice can wait for the screen instead. */
        @Volatile
        var visible = false
            private set
    }
}
