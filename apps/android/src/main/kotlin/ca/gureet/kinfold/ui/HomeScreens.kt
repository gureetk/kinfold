// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.ui

import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Badge
import androidx.compose.material3.BadgedBox
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExtendedFloatingActionButton
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.FilterQuality
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.painter.BitmapPainter
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import ca.gureet.kinfold.Kinfold
import ca.gureet.kinfold.core.app.AdmitWords
import ca.gureet.kinfold.core.app.Ask
import ca.gureet.kinfold.core.app.FamilyState
import ca.gureet.kinfold.core.app.HearingWords
import ca.gureet.kinfold.core.app.KitWords
import ca.gureet.kinfold.core.app.Person
import ca.gureet.kinfold.core.app.PersonDevice
import ca.gureet.kinfold.core.app.PostQuantumWords
import ca.gureet.kinfold.core.app.Precision
import ca.gureet.kinfold.core.app.ReachWarning
import ca.gureet.kinfold.core.app.TeenTerms
import ca.gureet.kinfold.core.app.Units
import ca.gureet.kinfold.core.app.WaitWords
import ca.gureet.kinfold.core.client.WaitingException
import ca.gureet.kinfold.core.wire.Bytes
import ca.gureet.kinfold.map.FamilyMap
import ca.gureet.kinfold.map.Maps
import ca.gureet.kinfold.qr.Qr
import ca.gureet.kinfold.share.Health
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun HomeScreen(
    family: FamilyState,
    resumed: Int,
    onInvite: () -> Unit,
    onHealth: () -> Unit,
    onSettings: () -> Unit,
    onMaps: () -> Unit,
    onLive: (Bytes) -> Unit,
    onWatchAnswer: (Boolean) -> Unit,
    onJoin: () -> Unit,
    onAlerts: () -> Unit,
    onSos: () -> Unit,
    onLinks: () -> Unit,
    onHistory: (Bytes) -> Unit,
    onServer: () -> Unit,
    onAskPause: () -> Unit,
    onTeenRules: (Bytes) -> Unit,
    onFamily: () -> Unit,
    onPlaces: () -> Unit,
    onChat: () -> Unit,
    onDrives: () -> Unit,
    onWalk: () -> Unit,
    onStayConnected: (Boolean) -> Unit,
) {
    val context = LocalContext.current
    var menu by remember { mutableStateOf(false) }
    var checkIn by remember { mutableStateOf(false) }
    var newPlace by remember { mutableStateOf<Pair<Long, Long>?>(null) }
    val me = family.people.firstOrNull { it.isMe }
    val healthy = remember(resumed, family) { Health.allGood(context) }
    val now by ticking()
    val flow by Flows.state.collectAsState()
    val mapVersion by Maps.changed.collectAsState()
    val hasRegion = remember(mapVersion) { Maps.file() != null }
    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(family.circleName ?: "Kinfold") },
                actions = {
                    if (family.circleId != null) {
                        TextButton(onClick = onChat) {
                            BadgedBox(badge = { if (family.chatUnread > 0) Badge { Text(if (family.chatUnread > 99) "99+" else "${family.chatUnread}") } }) {
                                Text("Chat")
                            }
                        }
                        TextButton(onClick = onAlerts) {
                            BadgedBox(badge = { if (family.unseenAlerts > 0) Badge { Text(if (family.unseenAlerts > 99) "99+" else "${family.unseenAlerts}") } }) {
                                Text("Alerts")
                            }
                        }
                    }
                    if (me?.admin == true) TextButton(onClick = onInvite) { Text("Invite") }
                    Box {
                        TextButton(onClick = { menu = true }) { Text("More") }
                        DropdownMenu(expanded = menu, onDismissRequest = { menu = false }) {
                            if (family.circleId != null) DropdownMenuItem(text = { Text("Places") }, onClick = { menu = false; onPlaces() })
                            if (family.circleId != null) DropdownMenuItem(text = { Text("Safe walk") }, onClick = { menu = false; onWalk() })
                            if (family.circleId != null) DropdownMenuItem(text = { Text("Drives") }, onClick = { menu = false; onDrives() })
                            if (family.circleId != null) DropdownMenuItem(text = { Text("Share by link") }, onClick = { menu = false; onLinks() })
                            if (family.circleId != null) DropdownMenuItem(text = { Text("Your family") }, onClick = { menu = false; onFamily() })
                            DropdownMenuItem(text = { Text("Sharing health") }, onClick = { menu = false; onHealth() })
                            DropdownMenuItem(text = { Text("Map of your area") }, onClick = { menu = false; onMaps() })
                            DropdownMenuItem(text = { Text("Settings") }, onClick = { menu = false; onSettings() })
                        }
                    }
                },
            )
        },
    ) { inner ->
        Column(Modifier.padding(inner).fillMaxSize()) {
            if (family.circleId == null) {
                Column(Modifier.verticalScroll(rememberScrollState()).padding(20.dp), verticalArrangement = Arrangement.spacedBy(16.dp)) {
                    NoFamily(family, flow, onJoin)
                }
                return@Column
            }
            Box(Modifier.fillMaxWidth().weight(1f)) {
                FamilyMap(family.people, now, Modifier.fillMaxSize(), family.places, onLongPress = { lat, lon -> newPlace = lat to lon })
                // Plan §17: an extended Check in button in the brand's tangerine, and SOS in the error colour.
                Row(Modifier.align(Alignment.BottomEnd).padding(12.dp), horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                    ExtendedFloatingActionButton(onClick = { checkIn = true }, containerColor = Brand.burnt, contentColor = Color.White) {
                        Text("Check in")
                    }
                    ExtendedFloatingActionButton(
                        onClick = onSos,
                        containerColor = MaterialTheme.colorScheme.error,
                        contentColor = MaterialTheme.colorScheme.onError,
                    ) { Text("SOS") }
                }
            }
            Column(
                Modifier.fillMaxWidth().heightIn(max = 360.dp).verticalScroll(rememberScrollState()).padding(horizontal = 16.dp, vertical = 12.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                ForkBanner(family)
                SosBanners(family, now, onMine = onSos)
                WalkBanners(family, onWalk)
                remember(now) { Kinfold.home.reach.warning() }?.let { ReachBanner(it, onServer) }
                PauseAsksCards(family)
                me?.let { TeenCard(family, onAsk = onAskPause, onRules = { onTeenRules(it.accountId) }) }
                LinksBanner(family, onLinks)
                family.kitLeft?.let {
                    Card(onClick = onFamily, modifier = Modifier.fillMaxWidth()) {
                        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                            Text(KitWords.LEFT_TITLE, style = MaterialTheme.typography.titleMedium)
                            Text(KitWords.left(it))
                        }
                    }
                }
                if (!Kinfold.sharing || !healthy) {
                    Card(
                        onClick = onHealth,
                        modifier = Modifier.fillMaxWidth(),
                        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.primaryContainer),
                    ) {
                        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                            Text(if (!Kinfold.sharing) "You're not sharing your location" else "Sharing needs attention", style = MaterialTheme.typography.titleMedium)
                            Text(if (!Kinfold.sharing) "Tap to turn sharing on." else "Something sharing depends on is off. Tap to see what.")
                            if (!Kinfold.sharing) Text(remember(resumed) { Health.hearing(context) }, style = MaterialTheme.typography.bodySmall)
                        }
                    }
                }
                if (!Kinfold.sharing && Kinfold.stayConnected == null) {
                    Card(Modifier.fillMaxWidth()) {
                        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            Text(HearingWords.STAY_TITLE, style = MaterialTheme.typography.titleMedium)
                            Text(HearingWords.STAY)
                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                Button(onClick = { onStayConnected(true) }) { Text(HearingWords.STAY_YES) }
                                OutlinedButton(onClick = { onStayConnected(false) }) { Text(HearingWords.STAY_NO) }
                            }
                        }
                    }
                }
                // A teen's phone lets their guardians know without asking (§14.1); the question is an adult's.
                if (Kinfold.watchConsent == null && family.people.size > 1 && family.teen == null) {
                    Card(Modifier.fillMaxWidth()) {
                        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            Text("Tell your family if your phone goes quiet?", style = MaterialTheme.typography.titleMedium)
                            Text(
                                "If your phone stops sending updates for an hour, your server tells the other adults. It sees only when updates arrive. " +
                                    "You can turn this off at any time in Settings.",
                            )
                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                Button(onClick = { onWatchAnswer(true) }) { Text("Yes") }
                                OutlinedButton(onClick = { onWatchAnswer(false) }) { Text("Not now") }
                            }
                        }
                    }
                }
                if (!hasRegion) {
                    Card(onClick = onMaps, modifier = Modifier.fillMaxWidth()) {
                        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                            Text("Download the map of your area", style = MaterialTheme.typography.titleMedium)
                            Text("For streets and places. It's kept on this phone, so your server never sees where you look.")
                        }
                    }
                }
                for (p in family.people) PersonCard(p, family.precision, family.units, now, onLive, onHistory, onTeenRules)
                if (family.people.size <= 1 && me?.admin == true) {
                    Text("Nobody else is here yet. Tap Invite and have them scan the code with Kinfold.", style = MaterialTheme.typography.bodyMedium)
                }
            }
        }
    }
    AsksDialog(family.asks)
    if (family.asks.isEmpty()) PresenceAskDialog(family.presence.ask)
    if (checkIn) CheckInDialog(onDismiss = { checkIn = false })
    newPlace?.let { (lat, lon) ->
        PlaceDialog(null, lat, lon, onDismiss = { newPlace = null }, onDone = { ok ->
            newPlace = null
            if (!ok) android.widget.Toast.makeText(context, "Couldn't save the place. Check your connection and try again.", android.widget.Toast.LENGTH_LONG).show()
        })
    }
}

/** The phone can't reach its server (the core's [ca.gureet.kinfold.core.app.Reach]): what it means, and a tap to see more. */
@Composable
private fun ReachBanner(warning: ReachWarning, onServer: () -> Unit) {
    Card(
        onClick = onServer,
        modifier = Modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.errorContainer, contentColor = MaterialTheme.colorScheme.onErrorContainer),
    ) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Text(warning.title, style = MaterialTheme.typography.titleMedium)
            Text(warning.text)
        }
    }
}

/** A phone that is set up but in no circle: one that left, or whose setup or join stopped half way. */
@Composable
private fun NoFamily(family: FamilyState, flow: Flows.Progress, onJoin: () -> Unit) {
    var name by remember { mutableStateOf(family.myName ?: "") }
    var circle by remember { mutableStateOf("Family") }
    when (flow) {
        is Flows.Progress.Working, is Flows.Progress.Waiting -> {
            Text("Getting in…")
            Progress(flow)
            return
        }
        else -> {}
    }
    Text("This phone isn't in a family.", style = MaterialTheme.typography.titleMedium)
    Button(onClick = onJoin, modifier = Modifier.fillMaxWidth()) { Text("Join a family") }
    Text("Or found one, with this phone as its first member:")
    NameField(name, { name = it }, "Your name")
    NameField(circle, { circle = it }, "Your family's name")
    Progress(flow)
    OutlinedButton(onClick = { Flows.create(name.trim(), circle.trim()) }, enabled = name.isNotBlank() && circle.isNotBlank(), modifier = Modifier.fillMaxWidth()) {
        Text("Create the family")
    }
}

/** The time now, once a second, for ages that count up on screen. */
@Composable
fun ticking(): androidx.compose.runtime.State<Long> {
    val t = remember { mutableLongStateOf(System.currentTimeMillis()) }
    LaunchedEffect(Unit) {
        while (true) {
            delay(1_000)
            t.longValue = System.currentTimeMillis()
        }
    }
    return t
}

@Composable
private fun PersonCard(p: Person, precision: Precision, units: Units, nowMs: Long, onLive: (Bytes) -> Unit, onHistory: (Bytes) -> Unit, onTeenRules: (Bytes) -> Unit) {
    Card(Modifier.fillMaxWidth().clickable(onClickLabel = "Show the history") { onHistory(p.accountId) }) {
        Row(Modifier.padding(16.dp), verticalAlignment = Alignment.CenterVertically) {
            Box(Modifier.size(44.dp).background(MaterialTheme.colorScheme.primary, CircleShape), contentAlignment = Alignment.Center) {
                Text(initials(p.name), color = MaterialTheme.colorScheme.onPrimary, style = MaterialTheme.typography.titleMedium)
            }
            Column(Modifier.weight(1f).padding(start = 14.dp), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                Text((p.name ?: "Someone") + if (p.isMe) " (you)" else "", style = MaterialTheme.typography.titleMedium)
                val s = p.seen
                if (s == null) {
                    val heard = p.heardAt
                    Text(if (heard != null) "No position yet · heard from ${ago(nowMs, heard)}" else "No position yet")
                } else {
                    Text(listOfNotNull(ago(nowMs, s.ts), units.accuracy(s.accM), if (p.byDevice.size > 1) p.seenFrom?.let { "from ${it.label}" } else null).joinToString(" · "))
                }
                // Someone with several phones or tablets: each one, and what it last sent (plan §5).
                if (p.byDevice.size > 1) {
                    for (d in p.byDevice) Text(deviceLine(d, nowMs), style = MaterialTheme.typography.bodySmall)
                }
                p.battery?.let { pct ->
                    val low = lowBattery(p)
                    Text(
                        "$pct% battery" + (if (p.charging == true) ", charging" else "") + (if (low) ", low" else ""),
                        style = MaterialTheme.typography.bodySmall,
                        color = if (low) MaterialTheme.colorScheme.error else Color.Unspecified,
                    )
                }
                statusLine(p, precision)?.let {
                    Text(it, style = MaterialTheme.typography.bodySmall, color = if (p.sos != null) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.primary)
                }
                if (p.watchedByMe) Text("You'll hear if their phone goes quiet.", style = MaterialTheme.typography.bodySmall)
                p.teen?.let { t ->
                    Text(if (t.guardedByMe) "Teen · you're a guardian" else "Teen", style = MaterialTheme.typography.bodySmall)
                }
            }
            if (p.teen?.guardedByMe == true) TextButton(onClick = { onTeenRules(p.accountId) }) { Text("Rules") }
            // A live view needs the person to share exactly (§8.2); otherwise their phone won't answer.
            if (!p.isMe && p.sharing != "paused" && p.sharing != "approx") TextButton(onClick = { onLive(p.accountId) }) { Text("Refresh") }
        }
    }
}

/** One of a person's devices: its name, when it last sent a position or was heard from, and its battery. */
private fun deviceLine(d: PersonDevice, nowMs: Long): String {
    val seen = d.seen
    val heard = d.heardAt
    return listOfNotNull(
        d.label + if (d.thisPhone) " (this one)" else "",
        when {
            seen != null && (heard == null || heard <= seen.ts) -> "position ${ago(nowMs, seen.ts)}"
            seen != null -> "position ${ago(nowMs, seen.ts)}, heard from ${ago(nowMs, heard!!)}"
            heard != null -> "no position, heard from ${ago(nowMs, heard)}"
            else -> "nothing yet"
        },
        d.battery?.let { "$it%" + if (d.charging == true) " charging" else "" },
    ).joinToString(" · ")
}

/**
 * Someone waiting to be let in: their name, and the safety code to compare with their screen. When
 * a request fails, both buttons work again: each goes on from where the last try stopped.
 */
@Composable
private fun AsksDialog(asks: List<Ask>) {
    val ask = asks.firstOrNull() ?: return
    val scope = rememberCoroutineScope()
    // The same person, though each look at the server makes a new Ask.
    val who = ask.ask.deviceId
    var busy by remember(who) { mutableStateOf(false) }
    var failed by remember(who) { mutableStateOf<String?>(null) }
    fun answer(what: String, notDone: String, block: suspend () -> Unit) {
        busy = true
        failed = null
        scope.launch {
            var done = false
            tryHard(what) {
                block()
                done = true
            }
            if (!done) failed = notDone
            busy = false
        }
    }
    AlertDialog(
        onDismissRequest = {},
        title = { Text("${ask.ask.name.ifBlank { "Someone" }} is asking to join") },
        text = {
            NoOverlays()
            // The warning for an older device comes last and runs long, so with large text on a small screen the dialog scrolls.
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("Check that their phone shows this same safety code before you let them in:")
                SafetyCodeText(ask.safetyCode)
                Text("They'll see where everyone in the family is, and everyone will see them.", style = MaterialTheme.typography.bodySmall)
                // §16.7: a phone without post-quantum encryption, where the family requires it, is
                // let in only by an admin who has read what that means.
                ask.older?.let { older ->
                    Text(PostQuantumWords.OLDER_TITLE, style = MaterialTheme.typography.titleSmall)
                    Text(older.text, style = MaterialTheme.typography.bodySmall)
                }
                failed?.let { Text(it, color = MaterialTheme.colorScheme.error) }
            }
        },
        confirmButton = {
            if (ask.older?.canAllow != false) {
                Button(enabled = !busy, onClick = {
                    answer("letting them in", AdmitWords.ALLOW_FAILED) { Kinfold.family.allow(ask, allowOlder = ask.older != null) }
                }) { Text(if (ask.older == null) "Let them in" else PostQuantumWords.OLDER_ALLOW) }
            }
        },
        dismissButton = {
            TextButton(enabled = !busy, onClick = {
                answer("declining", AdmitWords.DECLINE_FAILED) { Kinfold.family.decline(ask) }
            }) { Text("Decline") }
        },
    )
}

/** Runs [block] in the app's scope, so it finishes even if the screen goes, and logs a failure. */
suspend fun tryHard(what: String, block: suspend () -> Unit) {
    Kinfold.scope.launch {
        try {
            block()
        } catch (e: Exception) {
            Kinfold.log.write("failed", "what" to what, "error" to Kinfold.describe(e))
        }
    }.join()
}

@Composable
fun InviteScreen(family: FamilyState, onBack: () -> Unit) {
    // The code carries the invite's secret and, where the server mints one, a registration token.
    NoScreenshots()
    var failed by remember { mutableStateOf<String?>(null) }
    // Who the invite is for: null until chosen, unless one is showing already.
    var teen by remember { mutableStateOf<Boolean?>(if (family.invite != null) false else null) }
    var terms by remember { mutableStateOf<TeenTerms?>(null) }
    LaunchedEffect(teen, terms) {
        if (family.invite != null || teen == null || (teen == true && terms == null)) return@LaunchedEffect
        try {
            if (Kinfold.family.invite(terms) == null) failed = "Couldn't make the invite: check the guardians and the date."
        } catch (e: Exception) {
            Kinfold.log.write("invite", "state" to "failed", "error" to Kinfold.describe(e))
            failed = if (e is WaitingException) WaitWords.NOT_YET else "Couldn't make an invite: " + Kinfold.describe(e)
        }
    }
    LaunchedEffect(Unit) {
        // The server tells this phone when someone asks; looking now and then covers a missed event.
        while (true) {
            delay(5_000)
            try {
                Kinfold.family.pollAsks()
            } catch (_: Exception) {
            }
        }
    }
    val invite = family.invite
    Page("Invite to ${family.circleName ?: "the family"}", onBack = {
        Kinfold.family.closeInvite()
        onBack()
    }) {
        when {
            invite != null -> {
                Text("On the other phone, open Kinfold, choose Join a family, and scan this code.")
                val bitmap = remember(invite.code) { Qr.bitmap(invite.code, 720).asImageBitmap() }
                Box(Modifier.fillMaxWidth().background(Color.White).padding(12.dp), contentAlignment = Alignment.Center) {
                    Image(BitmapPainter(bitmap, filterQuality = FilterQuality.None), contentDescription = "The invite as a QR code", modifier = Modifier.fillMaxWidth())
                }
                Text("It works once, for the next 24 hours. When they scan it, you'll compare safety codes before letting them in.", style = MaterialTheme.typography.bodySmall)
                if (!invite.canRegister) {
                    // The server minted no registration token with it, so a new phone can't register.
                    Text(
                        if (family.serverMintsTokens) {
                            "This invite works only on a phone that is already on your server: you've made all the invites for new phones your server allows today. " +
                                "For a new phone, cancel this invite and make a new one tomorrow."
                        } else {
                            "This invite won't work on a new phone yet: your server doesn't let new phones register with an invite. " +
                                "Ask whoever runs it to run \"kinfold settings --member-tokens on\", then cancel this invite and make a new one."
                        },
                        color = MaterialTheme.colorScheme.error,
                    )
                }
                OutlinedButton(onClick = {
                    Kinfold.scope.launch { Kinfold.family.endInvite(invite) }
                    onBack()
                }) { Text("Cancel the invite") }
            }
            failed != null -> Text(failed ?: "")
            teen == null -> {
                Text("Who are you inviting?", style = MaterialTheme.typography.titleMedium)
                Button(onClick = { teen = false }, modifier = Modifier.fillMaxWidth()) { Text("An adult") }
                Text("Adults choose how they share, and see everyone.", style = MaterialTheme.typography.bodySmall)
                OutlinedButton(onClick = { teen = true }, modifier = Modifier.fillMaxWidth()) { Text("A teen") }
                Text("A teen shares with the family under rules their guardians set: they ask before they pause.", style = MaterialTheme.typography.bodySmall)
            }
            teen == true && terms == null -> TeenInviteForm(family) { terms = it }
            else -> Text("Making the invite…")
        }
    }
    AsksDialog(family.asks)
    if (family.asks.isEmpty()) PresenceAskDialog(family.presence.ask)
}

fun initials(name: String?): String =
    name?.split(' ', '-')?.filter { it.isNotBlank() }?.take(2)?.joinToString("") { it.take(1).uppercase() }?.ifEmpty { null } ?: "?"

/**
 * "just now", "5 min ago", "3 h ago", "2 days ago". A time more than a minute ahead, as when this
 * phone's clock is behind, is never worded as one gone by.
 */
fun ago(nowMs: Long, thenMs: Long): String {
    val d = nowMs - thenMs
    return when {
        d < -60_000 -> "at an unclear time"
        d < 60_000 -> "just now"
        d < 3_600_000 -> "${d / 60_000} min ago"
        d < 86_400_000 -> "${d / 3_600_000} h ago"
        else -> "${d / 86_400_000} days ago"
    }
}
