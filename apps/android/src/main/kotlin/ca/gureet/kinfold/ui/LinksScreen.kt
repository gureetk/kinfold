// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.ui

import android.content.ActivityNotFoundException
import android.content.Context
import android.widget.Toast
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.unit.dp
import ca.gureet.kinfold.Kinfold
import ca.gureet.kinfold.core.app.FamilyState
import ca.gureet.kinfold.core.app.LinkEnd
import ca.gureet.kinfold.core.app.LinkWords
import ca.gureet.kinfold.core.app.SharedLink
import ca.gureet.kinfold.core.app.Precision
import ca.gureet.kinfold.core.client.Shares
import ca.gureet.kinfold.family.Links
import kotlinx.coroutines.async
import kotlinx.coroutines.launch
import java.time.Instant
import java.time.LocalDate
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.time.format.FormatStyle

/** How long a link can last: a day at most (API.md §11). */
private val DURATIONS = listOf(
    3_600_000L to "1 hour",
    4 * 3_600_000L to "4 hours",
    8 * 3_600_000L to "8 hours",
    24 * 3_600_000L to "24 hours",
)

/**
 * Share links (PROTOCOL.md §12, API.md §11): a link for someone without Kinfold, who sees where the
 * person is on a web page until it ends. The screen says what a link trusts before one is made, as
 * the spec requires, and lists the open links with how often each was opened.
 */
@Composable
fun LinksScreen(family: FamilyState, onBack: () -> Unit) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var lasts by remember { mutableLongStateOf(DURATIONS.first().first) }
    var busy by remember { mutableStateOf(false) }
    var problem by remember { mutableStateOf<String?>(null) }
    var ending by remember { mutableStateOf<SharedLink?>(null) }
    val now by ticking()
    LaunchedEffect(Unit) { tryHard("reading share links") { Kinfold.family.refreshLinks() } }
    val links = family.links.filter { it.expiresAt > Kinfold.now().toLong() }
    Page("Share by link", onBack) {
        Text(
            "Send a link to someone without Kinfold, such as a friend who is picking you up. They see where you are on a web page " +
                "until the link ends, or until you end it.",
        )
        Text(
            "The link shows what your family sees: your exact location, or only the area you're in while you share approximately. " +
                "While you've paused, or while Kinfold isn't sharing, it shows where you were last.",
            style = MaterialTheme.typography.bodySmall,
        )
        Card(
            Modifier.fillMaxWidth(),
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.secondaryContainer, contentColor = MaterialTheme.colorScheme.onSecondaryContainer),
        ) {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text("A link trusts your server", style = MaterialTheme.typography.titleSmall)
                Text(
                    "Everywhere else, Kinfold keeps your location from your family's server. A link is the one exception: the page that " +
                        "shows it comes from the server, so whoever runs the server could change the page to read your location, and " +
                        "the map on it tells the server roughly where you are. Make links only if you trust the people who run it.",
                    style = MaterialTheme.typography.bodySmall,
                )
            }
        }
        when {
            family.precision == Precision.PAUSED -> Text(
                "You've paused sharing, so a new link won't show where you are until you share again.",
                color = MaterialTheme.colorScheme.error,
            )
            !Kinfold.sharing -> Text(
                "Kinfold isn't sharing your location, so a link would show where you are now and not where you go.",
                color = MaterialTheme.colorScheme.error,
            )
        }
        for (note in family.linkNotes) Text(note, color = MaterialTheme.colorScheme.error)
        Text("How long it lasts", style = MaterialTheme.typography.titleMedium, color = MaterialTheme.colorScheme.primary)
        Column(Modifier.selectableGroup()) {
            for ((ms, label) in DURATIONS) {
                Row(
                    Modifier.fillMaxWidth().selectable(selected = lasts == ms, role = Role.RadioButton, enabled = !busy, onClick = { lasts = ms }).padding(vertical = 6.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    RadioButton(selected = lasts == ms, onClick = null)
                    Text(label, Modifier.padding(start = 12.dp))
                }
            }
        }
        val full = links.size >= Shares.MAX_OPEN
        Button(
            enabled = !busy && !full,
            modifier = Modifier.fillMaxWidth(),
            onClick = {
                busy = true
                problem = null
                scope.launch {
                    // In the app's scope, so that leaving the screen doesn't stop it.
                    val link = Kinfold.scope.async {
                        try {
                            Links.make(context.applicationContext, lasts)
                        } catch (e: Exception) {
                            Kinfold.log.write("failed", "what" to "making a share link", "error" to Kinfold.describe(e))
                            null
                        }
                    }.await()
                    busy = false
                    if (link == null) {
                        problem = "Couldn't make a link. Check your connection and try again."
                    } else {
                        share(context, link)
                    }
                }
            },
        ) { Text(if (busy) "Making a link…" else "Make a link and share it") }
        if (full) Text("You have ${Shares.MAX_OPEN} links open. End one to make another.", style = MaterialTheme.typography.bodySmall)
        problem?.let { Text(it, color = MaterialTheme.colorScheme.error) }
        if (links.isNotEmpty()) {
            Text("Open links", style = MaterialTheme.typography.titleMedium, color = MaterialTheme.colorScheme.primary)
            for (link in links.asReversed()) {
                LinkCard(link, now, onShare = { share(context, link) }, onEnd = { ending = link })
            }
        }
    }
    ending?.let { link ->
        AlertDialog(
            onDismissRequest = { ending = null },
            title = { Text("End this link?") },
            text = { Text("Whoever has it sees that it has ended, and no longer sees where you are.") },
            confirmButton = {
                Button(onClick = {
                    ending = null
                    scope.launch {
                        var end = LinkEnd.FAILED
                        tryHard("ending a share link") { end = Kinfold.family.endLink(link.linkId) }
                        LinkWords.ended(end)?.let { Toast.makeText(context, it, Toast.LENGTH_LONG).show() }
                    }
                }) { Text("End it") }
            },
            dismissButton = { TextButton(onClick = { ending = null }) { Text("Keep it") } },
        )
    }
}

/** A line about the open links on the home screen, which opens the links screen. */
@Composable
fun LinksBanner(family: FamilyState, onLinks: () -> Unit) {
    val links = family.links.filter { it.expiresAt > Kinfold.now().toLong() }
    if (links.isEmpty()) return
    val last = links.maxOf { it.expiresAt }
    Card(onClick = onLinks, modifier = Modifier.fillMaxWidth()) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Text(if (links.size == 1) "Your location is shared by a link" else "Your location is shared by ${links.size} links", style = MaterialTheme.typography.titleSmall)
            Text("Until ${until(last)}. Tap to see who opened it, or to end it.", style = MaterialTheme.typography.bodySmall)
        }
    }
}

@Composable
private fun LinkCard(link: SharedLink, nowMs: Long, onShare: () -> Unit, onEnd: () -> Unit) {
    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Text("Until ${until(link.expiresAt)}", style = MaterialTheme.typography.titleSmall)
            Text(
                when {
                    link.views == 0L -> "Not opened yet"
                    link.views == 1L -> "Opened once" + (if (link.lastViewAt > 0) ", ${ago(nowMs, link.lastViewAt)}" else "")
                    else -> "Opened ${link.views} times" + (if (link.lastViewAt > 0) ", last ${ago(nowMs, link.lastViewAt)}" else "")
                },
                style = MaterialTheme.typography.bodySmall,
            )
            Text("Made at ${Kinfold.timeOfDay(link.createdAt)}", style = MaterialTheme.typography.bodySmall)
            Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                OutlinedButton(onClick = onShare) { Text("Share again") }
                TextButton(onClick = onEnd) { Text("End") }
            }
        }
    }
}

/**
 * "6:30 PM" today, "tomorrow, 6:30 PM" tomorrow, and for a later day its date as the phone writes
 * it, such as "Dec 9, 2026, 6:30 PM": "tomorrow" only for tomorrow. Also for the end of the day
 * that older devices are let in (§16.7), which is a day away, or more if the clocks differ.
 */
internal fun until(
    ms: Long,
    zone: ZoneId = ZoneId.systemDefault(),
    today: LocalDate = LocalDate.now(zone),
    timeOfDay: (Long) -> String = Kinfold::timeOfDay,
): String {
    val day = Instant.ofEpochMilli(ms).atZone(zone).toLocalDate()
    val time = timeOfDay(ms)
    return when (day) {
        today -> time
        today.plusDays(1) -> "tomorrow, $time"
        else -> day.format(DateTimeFormatter.ofLocalizedDate(FormatStyle.MEDIUM)) + ", " + time
    }
}

private fun share(context: Context, link: SharedLink) {
    try {
        context.startActivity(Links.shareIntent(link))
    } catch (_: ActivityNotFoundException) {
        Toast.makeText(context, "No app on this phone can share it.", Toast.LENGTH_LONG).show()
    }
}
