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
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import ca.gureet.kinfold.Kinfold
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

/** Where the person is in the app. */
sealed interface Screen {
    data object Start : Screen

    data object SetUpScan : Screen

    data class SetUpDetails(val code: String) : Screen

    data object JoinScan : Screen

    data class JoinTerms(val invite: Invite) : Screen

    data object Joining : Screen

    /** Adding this phone to an account the person has on another phone (§10). */
    data object LinkScan : Screen

    data object Linking : Screen

    /** Recovering an account with a recovery kit (§10.4); the kit stays in memory only. */
    data object RecoverScan : Screen

    class RecoverDetails(val kit: String) : Screen

    /** On the person's phone: adding another phone or tablet to their account. */
    data object AddDevice : Screen

    /**
     * Scanning the code a web browser or Home Assistant install shows to be added to this person's
     * account (§10, direction 2): the person chose which before scanning.
     */
    data class WebScan(val kind: DeviceKind) : Screen

    data class AddWeb(val code: String, val kind: DeviceKind) : Screen

    /** A recovery kit just made, shown once to print. */
    class RecoveryKit(val kit: String) : Screen

    data object Home : Screen

    data object ShowInvite : Screen

    data object Health : Screen

    data object Settings : Screen

    data object LiveAsks : Screen

    data object Server : Screen

    data object Maps : Screen

    data object Sos : Screen

    data object Alerts : Screen

    data object Links : Screen

    data class History(val account: Bytes) : Screen

    data object AskPause : Screen

    data class TeenRules(val account: Bytes) : Screen

    /** Who is in the family: roles, removing someone or a lost device, leaving (§6.4). */
    data object Family : Screen

    /** The family's places, and what the family hears of this person's arrivals (§8.2). */
    data object Places : Screen

    /** The family's chat. */
    data object Chat : Screen

    /** Drives: this person's own and those shared with them. */
    data object Drives : Screen

    /** Safe walks: starting one, the person's own, and the family's. */
    data object Walk : Screen
}

/**
 * The app's one activity, in Compose with Material 3. It keeps the connection open while it is in
 * front of the person, and asks for the permissions sharing needs when they choose to grant them.
 */
class MainActivity : ComponentActivity() {
    private val stack = mutableStateListOf<Screen>()

    /** The widget's Check in was tapped: the dialog shows over whatever screen is open, while the app is in front. */
    private var askCheckIn by mutableStateOf(false)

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

    /** The permission Android no longer asks for, while the dialog says how to allow it in the app's settings. */
    private var refused by mutableStateOf<String?>(null)

    /** Of the permissions just asked for, those Android offered to explain first: it shows its question for these. */
    private var explained = emptySet<String>()

    /** Sharing turns on once the person has allowed the location it needs. */
    private var sharingWaits = false

    /** Sharing was just turned off, and the person hasn't said yet whether the phone stays connected. */
    private var askStayConnected by mutableStateOf(false)

    private val permissions = registerForActivityResult(ActivityResultContracts.RequestMultiplePermissions()) { result ->
        Kinfold.log.write("permission", *result.map { (k, v) -> k.substringAfterLast('.').lowercase() to v }.toTypedArray())
        // After two refusals Android answers for the person, without showing them anything.
        refused = result.keys.firstOrNull { result[it] == false && it !in explained && !shouldShowRequestPermissionRationale(it) }
        if (sharingWaits && Health.mayLocate(this)) toggleSharing(true)
        sharingWaits = false
        resumed++
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        enableEdgeToEdge()
        super.onCreate(savedInstanceState)
        // Any app may start the activity with an action of its choosing: only known ones are logged as they are.
        val why = intent?.action?.takeIf { it == Intent.ACTION_MAIN || it.startsWith("ca.gureet.kinfold.") } ?: if (intent?.action == null) "unknown" else "other"
        Kinfold.log.write("app", "state" to "opened", "why" to why, "restored" to (savedInstanceState != null))
        if (stack.isEmpty()) stack.add(if (Kinfold.storage.hasDevice()) Screen.Home else Screen.Start)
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
     * opens the dialog, once the phone is set up.
     */
    private fun opened(intent: Intent?) {
        val to = when (intent?.getStringExtra(Notifications.OPEN)) {
            Notifications.OPEN_CHECKIN -> {
                askCheckIn = stack.firstOrNull() == Screen.Home
                return
            }
            Notifications.OPEN_ALERTS -> Screen.Alerts
            Notifications.OPEN_CHAT -> Screen.Chat
            Notifications.OPEN_DRIVES -> Screen.Drives
            Notifications.OPEN_WALK -> Screen.Walk
            Notifications.OPEN_FAMILY -> Screen.Family
            else -> return
        }
        if (stack.lastOrNull() == Screen.Home) go(to)
    }

    override fun onStart() {
        super.onStart()
        visible = true
        Connection.acquire(OWNER)
    }

    override fun onResume() {
        super.onResume()
        // Coming back to the app puts right what Android stopped, or wouldn't start, while it was closed.
        SharingService.settle(this, "opened")
        resumed++
    }

    override fun onStop() {
        visible = false
        askCheckIn = false
        Connection.release(OWNER)
        super.onStop()
    }

    @Composable
    private fun App() {
        val family by Kinfold.family.ui.collectAsState()
        val flow by Flows.state.collectAsState()
        val screen = stack.lastOrNull() ?: Screen.Start
        BackHandler(enabled = stack.size > 1) { back() }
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
                onBack = ::back,
                onCode = { replace(Screen.SetUpDetails(it)) },
            )
            is Screen.SetUpDetails -> SetUpScreen(flow, onBack = ::back, onSetUp = { name, circle -> Flows.setUp(screen.code, name, circle) }, onDone = { home(); go(Screen.Health) })
            Screen.JoinScan -> ScanScreen(
                title = "Scan the invite",
                hint = "On a family member's phone, open Kinfold and choose Invite. Scan the code it shows.",
                prefix = "KFI0",
                resumed = resumed,
                camera = ::cameraAllowed,
                askCamera = { ask(Manifest.permission.CAMERA) },
                onBack = ::back,
                // Invites are QR codes only (PROTOCOL.md §9.1): "paste this into Kinfold" is no message to trust.
                typing = false,
                onCode = { code -> invite(code)?.let { replace(Screen.JoinTerms(it)) } },
            )
            is Screen.JoinTerms -> JoinTermsScreen(screen.invite, family.myName, onBack = ::back, onJoin = { name ->
                Flows.join(screen.invite, name)
                replace(Screen.Joining)
            })
            Screen.Joining -> JoiningScreen(flow, onCancel = { Flows.cancel(); back() }, onDone = { home(); go(Screen.Health) })
            Screen.LinkScan -> ScanScreen(
                title = "Scan the code on your other phone",
                hint = "On the phone or tablet you already use, open Kinfold, then Your family, and choose Add a phone or tablet. Scan the code it shows.",
                prefix = "KFL0",
                resumed = resumed,
                camera = ::cameraAllowed,
                askCamera = { ask(Manifest.permission.CAMERA) },
                onBack = ::back,
                typing = false,
                onCode = { code ->
                    Flows.linkThisPhone(code)
                    replace(Screen.Linking)
                },
            )
            Screen.Linking -> LinkingScreen(flow, onCancel = { Flows.cancel(); back() }, onDone = { home(); go(Screen.Health) })
            Screen.RecoverScan -> ScanScreen(
                title = "Scan your recovery kit",
                hint = "Scan the code on the recovery kit you printed.",
                prefix = "KFR0",
                resumed = resumed,
                camera = ::cameraAllowed,
                askCamera = { ask(Manifest.permission.CAMERA) },
                onBack = ::back,
                typing = false,
                onCode = { replace(Screen.RecoverDetails(it)) },
            )
            is Screen.RecoverDetails -> RecoverScreen(
                screen.kit,
                flow,
                family,
                // Once it has started, recovering finishes: stopping half way would leave the account half changed.
                onBack = { if (flow !is Flows.Progress.Working || !Flows.recovering) { Flows.reset(); back() } },
                onDone = { home(); go(Screen.Health) },
            )
            Screen.Home -> HomeScreen(
                family,
                resumed,
                onInvite = { go(Screen.ShowInvite) },
                onHealth = { go(Screen.Health) },
                onSettings = { go(Screen.Settings) },
                onMaps = { go(Screen.Maps) },
                onLive = { Kinfold.scope.launch { Kinfold.family.askForLive(it) } },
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
            Screen.ShowInvite -> InviteScreen(family, onBack = ::back)
            Screen.Health -> HealthScreen(resumed, onBack = ::back, onFix = ::fix, onSharing = ::toggleSharing, onStayConnected = ::stayConnected)
            Screen.Settings -> SettingsScreen(
                family,
                onBack = ::back,
                onLiveAsks = { go(Screen.LiveAsks) },
                onServer = { go(Screen.Server) },
                onExport = ::export,
                onSaveData = { saveData.launch("kinfold-data-${LocalDate.now()}.json") },
            )
            Screen.LiveAsks -> LiveAsksScreen(family, onBack = ::back)
            Screen.Server -> ServerScreen(onBack = ::back)
            Screen.Maps -> MapsScreen(onBack = ::back)
            Screen.Sos -> SosScreen(family, onBack = ::back)
            Screen.Alerts -> AlertsScreen(family, onBack = ::back, onFamily = { go(Screen.Family) })
            Screen.Links -> LinksScreen(family, onBack = ::back)
            Screen.Places -> PlacesScreen(family, onBack = ::back)
            Screen.Chat -> ChatScreen(family, onBack = ::back)
            Screen.Drives -> DrivesScreen(family, onBack = ::back)
            Screen.Walk -> WalkScreen(family, onBack = ::back, onHealth = { go(Screen.Health) })
            is Screen.History -> HistoryScreen(family, screen.account, onBack = ::back)
            Screen.AskPause -> AskPauseScreen(family, onBack = ::back)
            is Screen.TeenRules -> TeenRulesScreen(family, screen.account, onBack = ::back)
            Screen.Family -> FamilyScreen(
                family,
                onBack = ::back,
                onAddDevice = { go(Screen.AddDevice) },
                onAddWeb = { go(Screen.WebScan(DeviceKind.WEB)) },
                onAddHomeAssistant = { go(Screen.WebScan(DeviceKind.HOME_ASSISTANT)) },
                onKit = { go(Screen.RecoveryKit(it)) },
            )
            Screen.AddDevice -> AddDeviceScreen(onBack = ::back)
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
                onBack = ::back,
                typing = false,
                onCode = { code -> replace(Screen.AddWeb(code, screen.kind)) },
            )
            is Screen.AddWeb -> AddWebScreen(screen.code, screen.kind, onBack = ::back)
            is Screen.RecoveryKit -> RecoveryKitScreen(screen.kit, PostQuantumWords.kitNote(family), onBack = ::back, onDone = {
                Kinfold.scope.launch { Kinfold.family.kitDone() }
                back()
            })
        }
        // A possible crash's countdown shows over any screen, and so does checking in from the widget.
        family.crashUntil?.let { CrashCountdown(it) }
        if (askCheckIn && family.circleId != null) CheckInDialog(onDismiss = { askCheckIn = false })
        if (askStayConnected) {
            AlertDialog(
                onDismissRequest = { askStayConnected = false },
                title = { Text(HearingWords.STAY_TITLE) },
                text = { Text(HearingWords.STAY) },
                confirmButton = { Button(onClick = { stayConnected(true) }) { Text(HearingWords.STAY_YES) } },
                dismissButton = { TextButton(onClick = { stayConnected(false) }) { Text(HearingWords.STAY_NO) } },
            )
        }
        refused?.let { permission ->
            AlertDialog(
                onDismissRequest = { refused = null },
                title = { Text("Allow it in Android's settings") },
                text = { Text(howToAllow(permission)) },
                confirmButton = {
                    Button(onClick = {
                        refused = null
                        startActivity(if (permission == Manifest.permission.POST_NOTIFICATIONS) notificationSettings() else appSettings())
                    }) { Text("Open settings") }
                },
                dismissButton = { TextButton(onClick = { refused = null }) { Text("Not now") } },
            )
        }
    }

    private fun go(s: Screen) {
        stack.add(s)
    }

    private fun replace(s: Screen) {
        if (stack.isNotEmpty()) stack.removeAt(stack.lastIndex)
        stack.add(s)
    }

    private fun back() {
        if (stack.size > 1) stack.removeAt(stack.lastIndex) else finish()
    }

    /** [account]'s history, over the home screen. */
    internal fun history(account: Bytes) {
        home()
        go(Screen.History(account))
    }

    /** The family's home screen alone on the stack: where getting in ends. */
    internal fun home() {
        Flows.reset()
        stack.clear()
        stack.add(Screen.Home)
    }

    private fun invite(code: String): Invite? = try {
        Invite.fromCode(code.trim())
    } catch (_: Exception) {
        null
    }

    private fun cameraAllowed(): Boolean = checkSelfPermission(Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED

    private fun ask(vararg p: String) {
        explained = p.filter { shouldShowRequestPermissionRationale(it) }.toSet()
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
                sharingWaits = true
                ask(Manifest.permission.ACCESS_FINE_LOCATION, Manifest.permission.ACCESS_COARSE_LOCATION)
                return
            }
            SharingService.turnOn(this)
            if (!was) Kinfold.scope.launch { Kinfold.home.sharingResumed("app") }
        } else {
            if (was) Kinfold.scope.launch { Kinfold.home.sharingStopped("app") }
            SharingService.turnOff(this)
            askStayConnected = Kinfold.stayConnected == null
        }
        resumed++
    }

    /** The person's answer on staying connected while they don't share. */
    private fun stayConnected(on: Boolean) {
        askStayConnected = false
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
