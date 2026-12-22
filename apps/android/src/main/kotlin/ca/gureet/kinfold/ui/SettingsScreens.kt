// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.ui

import android.content.ClipData
import android.content.ClipboardManager
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import ca.gureet.kinfold.BuildConfig
import ca.gureet.kinfold.Kinfold
import ca.gureet.kinfold.core.app.FailureWords
import ca.gureet.kinfold.core.app.Family
import ca.gureet.kinfold.core.app.FamilyState
import ca.gureet.kinfold.core.app.ServerHealth
import ca.gureet.kinfold.share.Connection
import ca.gureet.kinfold.share.Health
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext

/** Sharing health (plan §17): each thing sharing depends on, green or red, and a tap to fix a red one. */
@Composable
fun HealthScreen(resumed: Int, onBack: () -> Unit, onFix: (Health.Fix) -> Unit, onSharing: (Boolean) -> Unit, onStayConnected: (Boolean) -> Unit) {
    val context = LocalContext.current
    var tick by remember { mutableStateOf(0) }
    LaunchedEffect(Unit) {
        while (true) {
            delay(2_000)
            tick++
        }
    }
    val checks = remember(resumed, tick) { Health.checks(context) }
    Page("Sharing health", onBack) {
        Text("Everything Kinfold needs to keep your family up to date. Tap anything that needs fixing.")
        Card(Modifier.fillMaxWidth()) {
            Column {
                checks.forEachIndexed { i, c ->
                    if (i > 0) HorizontalDivider()
                    val fix = c.fix.takeIf { !c.ok }
                    // The dot's colour is also said in words, for TalkBack and for anyone who can't tell red from green.
                    val status = when {
                        c.ok -> "OK"
                        c.warningOnly -> "Worth a look"
                        else -> "Needs fixing"
                    }
                    Row(
                        Modifier
                            .fillMaxWidth()
                            .let { if (fix != null) it.clickable(onClickLabel = "Fix it") { onFix(fix) } else it }
                            .semantics(mergeDescendants = true) {}
                            .padding(14.dp),
                        verticalAlignment = Alignment.Top,
                    ) {
                        Box(
                            Modifier.padding(top = 4.dp).size(12.dp).background(
                                when {
                                    c.ok -> Brand.ok
                                    c.warningOnly -> Brand.warn
                                    else -> Brand.bad
                                },
                                CircleShape,
                            ),
                        )
                        Column(Modifier.padding(start = 12.dp).weight(1f)) {
                            Text(c.title, style = MaterialTheme.typography.titleSmall)
                            Text(c.detail, style = MaterialTheme.typography.bodySmall)
                            Text(if (fix != null) "$status: tap to fix" else status, style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.primary)
                        }
                    }
                }
            }
        }
        if (Kinfold.sharing) {
            OutlinedButton(onClick = { onSharing(false) }, modifier = Modifier.fillMaxWidth()) { Text("Turn sharing off") }
            Text("Your family is told that you turned it off.", style = MaterialTheme.typography.bodySmall)
        } else {
            Button(onClick = { onSharing(true) }, modifier = Modifier.fillMaxWidth()) { Text("Turn sharing on") }
            Row(verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    Text("Stay connected while you don't share")
                    Text(remember(resumed, tick) { Health.hearing(context) }, style = MaterialTheme.typography.bodySmall)
                }
                Switch(checked = Kinfold.stayConnected == true, onCheckedChange = onStayConnected)
            }
        }
    }
}

@Composable
fun SettingsScreen(family: FamilyState, onBack: () -> Unit, onLiveAsks: () -> Unit, onServer: () -> Unit, onExport: () -> Unit, onSaveData: () -> Unit) {
    var name by rememberSaveable(family.myName) { mutableStateOf(family.myName ?: "") }
    val naming = rememberAct()
    val watching = rememberAct()
    val hiding = rememberAct()
    var watch by remember { mutableStateOf(Kinfold.watchConsent == true) }
    Page("Settings", onBack) {
        Text("You", style = MaterialTheme.typography.titleMedium, color = MaterialTheme.colorScheme.primary)
        NameField(name, { name = it }, "Your name")
        OutlinedButton(
            enabled = name.isNotBlank() && name.trim() != family.myName && !naming.busy,
            onClick = {
                naming.run("changing the name", FailureWords.NOT_SAVED) {
                    Kinfold.family.setMyName(name.trim())
                    true
                }
            },
        ) { Text("Save the name") }
        Failed(naming)
        HorizontalDivider()
        PrecisionChoice(family)
        ScheduleChoice(family)
        HorizontalDivider()
        HistoryChoice(family)
        HorizontalDivider()
        UnitsChoice(family)
        HorizontalDivider()
        Text("Silence alerts", style = MaterialTheme.typography.titleMedium, color = MaterialTheme.colorScheme.primary)
        Row(verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                Text("Tell the family if this phone goes quiet")
                Text(
                    "After ${Family.WATCH_AFTER_MIN} minutes without an update, your server tells the other adults. " +
                        "Turning this off ends it at once.",
                    style = MaterialTheme.typography.bodySmall,
                )
            }
            Switch(checked = watch, enabled = !watching.busy, onCheckedChange = { on ->
                watch = on
                watching.run("changing the silence alerts") {
                    Kinfold.family.setWatchConsent(on)
                    true
                }
            })
        }
        Failed(watching)
        HorizontalDivider()
        Text("Privacy", style = MaterialTheme.typography.titleMedium, color = MaterialTheme.colorScheme.primary)
        Row(verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                Text("Hide names and places in notifications")
                Text(
                    "Notifications then say only what happened, such as \"SOS from your family\", on the lock screen, a watch or a car's display. " +
                        "Open Kinfold to see who and where. The alerts list keeps everything.",
                    style = MaterialTheme.typography.bodySmall,
                )
            }
            Switch(checked = family.hideNames, onCheckedChange = { on ->
                hiding.run("changing what notifications show") {
                    Kinfold.family.setHideNames(on)
                    true
                }
            })
        }
        Failed(hiding)
        OutlinedButton(onClick = onLiveAsks, modifier = Modifier.fillMaxWidth()) { Text("Who asked for live updates") }
        if (family.presence.shares.isNotEmpty()) {
            HorizontalDivider()
            HomeAssistantSettings(family)
        }
        HorizontalDivider()
        Text("Help", style = MaterialTheme.typography.titleMedium, color = MaterialTheme.colorScheme.primary)
        Text("Kinfold keeps a log of how sharing went: times, distances and connection states, never where you were. You can send it to whoever helps you.")
        OutlinedButton(onClick = onExport, modifier = Modifier.fillMaxWidth()) { Text("Export the log") }
        OutlinedButton(onClick = onServer, modifier = Modifier.fillMaxWidth()) { Text("Your server") }
        Text("Kinfold ${BuildConfig.VERSION_NAME}, build ${BuildConfig.VERSION_CODE}", style = MaterialTheme.typography.bodySmall)
        if (Kinfold.isTestBuild) Text("TEST BUILD: trusts a test server's certificate only.", color = MaterialTheme.colorScheme.error)
        HorizontalDivider()
        YourDataSection(family, onSaveData)
    }
}

/** What the server's health screen shows: nothing yet, its health, that only operators see it, or why it couldn't be asked. */
private sealed interface HealthAnswer {
    class Lines(val lines: List<ServerHealth.Line>) : HealthAnswer

    data object NotOperator : HealthAnswer

    class Failed(val why: String) : HealthAnswer
}

/**
 * Your server: where it is, whether this phone reaches it, and its health (API.md §4) in the
 * core's words ([ServerHealth]) for the server's operators. Anyone else sees how the person who runs
 * the server makes them one.
 */
@Composable
fun ServerScreen(onBack: () -> Unit) {
    val context = LocalContext.current
    val now by ticking(5_000)
    val connected by Connection.connected.collectAsState()
    val warning = remember(now) { Kinfold.home.reach.warning() }
    var asked by remember { mutableIntStateOf(0) }
    var answer by remember { mutableStateOf<HealthAnswer?>(null) }
    var copied by remember { mutableStateOf(false) }
    LaunchedEffect(asked) {
        answer = null
        answer = withContext(Dispatchers.Default) {
            try {
                val c = Kinfold.loadClient() ?: return@withContext HealthAnswer.Failed("this phone isn't set up yet.")
                c.serverStatus()?.let { HealthAnswer.Lines(ServerHealth.lines(it, Kinfold.now().toLong())) } ?: HealthAnswer.NotOperator
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                Kinfold.log.write("failed", "what" to "asking for the server's health", "error" to Kinfold.describe(e))
                HealthAnswer.Failed(Kinfold.describe(e))
            }
        }
    }
    Page("Your server", onBack) {
        Kinfold.client?.let { Text(it.serverUrl, style = MaterialTheme.typography.titleMedium) }
        Text("Your family's phones reach each other through it.")
        when {
            warning != null -> Card(
                Modifier.fillMaxWidth(),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.errorContainer, contentColor = MaterialTheme.colorScheme.onErrorContainer),
            ) {
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Text(warning.title, style = MaterialTheme.typography.titleSmall)
                    Text(warning.text, style = MaterialTheme.typography.bodySmall)
                }
            }
            connected -> Text("Connected: updates go to your family as they happen.", color = Brand.ok)
            else -> Text(Kinfold.home.reach.notConnectedText)
        }
        HorizontalDivider()
        Text("Health", style = MaterialTheme.typography.titleMedium, color = MaterialTheme.colorScheme.primary)
        when (val a = answer) {
            null -> Text("Asking your server…")
            is HealthAnswer.Lines -> {
                Card(Modifier.fillMaxWidth()) {
                    Column {
                        a.lines.forEachIndexed { i, line ->
                            if (i > 0) HorizontalDivider()
                            Row(Modifier.fillMaxWidth().padding(14.dp), verticalAlignment = Alignment.Top) {
                                Text(line.label, Modifier.weight(1f), style = MaterialTheme.typography.titleSmall)
                                Text(line.value, Modifier.weight(1.4f), color = if (line.warn) Brand.bad else MaterialTheme.colorScheme.onSurface)
                            }
                        }
                    }
                }
                Text("The kinfold status command on the server tells more.", style = MaterialTheme.typography.bodySmall)
            }
            HealthAnswer.NotOperator -> {
                val command = "kinfold operator add " + (Kinfold.client?.let { Kinfold.id(it.keys.accountId) } ?: "")
                Text("Your server shows its health to its operators only. If you run it, make this phone's account one of them with this command on the server:")
                Text(command, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall)
                OutlinedButton(onClick = {
                    context.getSystemService(ClipboardManager::class.java).setPrimaryClip(ClipData.newPlainText("Kinfold", command))
                    copied = true
                }) { Text(if (copied) "Copied" else "Copy the command") }
            }
            is HealthAnswer.Failed -> Text("Couldn't ask your server: ${a.why}", color = MaterialTheme.colorScheme.error)
        }
        if (answer != null) OutlinedButton(onClick = { asked++ }) { Text("Ask again") }
    }
}

/** Every live-view request this phone received, newest first (PROTOCOL.md §8.2): who asked, and when. */
@Composable
fun LiveAsksScreen(family: FamilyState, onBack: () -> Unit) {
    val names = family.people.associate { it.accountId to (it.name ?: "Someone") }
    Page("Who asked for live updates", onBack) {
        if (family.liveAsks.isEmpty()) Text("Nobody has asked yet.")
        for (a in family.liveAsks) {
            Column {
                Text("${names[a.from] ?: "A former member"} · ${Kinfold.timeOfDay(a.at)}, ${java.time.Instant.ofEpochMilli(a.at).atZone(java.time.ZoneId.systemDefault()).toLocalDate()}")
                Text(if (a.honored) "Sent live updates for a couple of minutes." else "Not answered: sharing was off, or they had asked less than a minute before.", style = MaterialTheme.typography.bodySmall)
            }
        }
    }
}
