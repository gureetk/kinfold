// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.ui

import android.app.Activity
import android.webkit.WebView
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.selection.toggleable
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.FilterQuality
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.painter.BitmapPainter
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import ca.gureet.kinfold.Kinfold
import ca.gureet.kinfold.core.app.FamilyState
import ca.gureet.kinfold.core.app.KeyWords
import ca.gureet.kinfold.core.app.KitWords
import ca.gureet.kinfold.core.app.OlderDevice
import ca.gureet.kinfold.core.app.PostQuantumWords
import ca.gureet.kinfold.core.client.ClientException
import ca.gureet.kinfold.core.client.IdentityLockedException
import ca.gureet.kinfold.core.client.KitFamily
import ca.gureet.kinfold.core.client.LinkAsk
import ca.gureet.kinfold.core.client.LinkOffer
import ca.gureet.kinfold.core.client.PostQuantumLostException
import ca.gureet.kinfold.core.client.PostQuantumRequiredException
import ca.gureet.kinfold.core.identity.DeviceKind
import ca.gureet.kinfold.qr.Qr
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

/** Six digits as two groups of three, large enough to compare across two screens. */
@Composable
private fun Digits(digits: String) {
    Card(Modifier.fillMaxWidth()) {
        Text(
            digits.chunked(3).joinToString(" "),
            Modifier.fillMaxWidth().padding(20.dp),
            fontFamily = FontFamily.Monospace,
            fontWeight = FontWeight.Medium,
            style = MaterialTheme.typography.displaySmall,
            textAlign = TextAlign.Center,
        )
    }
}

@Composable
private fun Waiting(text: String) {
    Row(verticalAlignment = Alignment.CenterVertically) {
        CircularProgressIndicator(Modifier.padding(end = 12.dp))
        Text(text)
    }
}

/** A code on this screen as a QR code, black on white whatever the theme. */
@Composable
private fun QrImage(code: String, description: String) {
    val bitmap = remember(code) { Qr.bitmap(code, 720).asImageBitmap() }
    Box(Modifier.fillMaxWidth().background(Color.White).padding(12.dp), contentAlignment = Alignment.Center) {
        Image(BitmapPainter(bitmap, filterQuality = FilterQuality.None), contentDescription = description, modifier = Modifier.fillMaxWidth())
    }
}

/**
 * On the phone being added (PROTOCOL.md §10, direction 1): the six digits the person compares
 * with their other phone, while that phone confirms.
 */
@Composable
fun LinkingScreen(flow: Flows.Progress, onCancel: () -> Unit, onDone: () -> Unit) {
    LaunchedEffect(flow) { if (flow is Flows.Progress.Done) onDone() }
    Page("Adding this ${Kinfold.deviceKind.word}", onBack = onCancel) {
        when (flow) {
            is Flows.Progress.Comparing -> {
                Text("Check that your other phone shows these six digits.", style = MaterialTheme.typography.titleMedium)
                Digits(flow.digits)
                Text("If they're the same, confirm on your other phone. If they differ, don't: cancel on both, and show a new code.")
                Waiting("Waiting for your other phone")
                OutlinedButton(onClick = onCancel) { Text("Cancel") }
            }
            else -> Progress(flow)
        }
    }
}

/**
 * On a new phone, with a recovery kit just scanned (PROTOCOL.md §10.4): each family it opens, as
 * the server shows it, with the person's name and whether their old phones and tablets are lost,
 * before anything is written.
 */
@Composable
fun RecoverScreen(kit: String, flow: Flows.Progress, family: FamilyState, onBack: () -> Unit, onDone: () -> Unit) {
    var name by rememberSaveable { mutableStateOf(family.myName ?: "") }
    var lost by rememberSaveable { mutableStateOf<Boolean?>(null) }
    val read by Flows.kit.collectAsState()
    val done = flow as? Flows.Progress.Done
    LaunchedEffect(kit) { if (done == null && !Flows.recovering && Flows.kit.value?.code != kit) Flows.look(kit) }
    LaunchedEffect(flow) { if (done != null && done.note == null && !done.newKey) onDone() }
    Page("Recover your account", onBack) {
        val opened = read?.takeIf { it.code == kit }
        if (done == null && opened == null) {
            Progress(flow)
            if (flow is Flows.Progress.Failed) {
                Button(onClick = { Flows.look(kit) }, modifier = Modifier.fillMaxWidth()) { Text("Try again") }
            }
        } else if (done == null && opened != null) {
            RecoverForm(flow, opened, name, { name = it }, lost, { lost = it })
        } else if (done != null) {
            done.note?.let { Text(it) }
            if (done.newKey) {
                NewKeyOffer(family, onDone)
            } else {
                Button(onClick = onDone, modifier = Modifier.fillMaxWidth()) { Text("Continue") }
            }
        }
    }
}

/**
 * After a recovery, the offer §10.4 asks for: the kit and any lost phone still know the account's
 * identity key, so the person can replace it here, after the passcode or biometric check, and then
 * make a new kit. While this phone waits for its family's phones to confirm it, or a lost phone is
 * still in the family and would get the new key, it says so instead.
 */
@Composable
private fun NewKeyOffer(family: FamilyState, onDone: () -> Unit) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var busy by remember { mutableStateOf(false) }
    var failed by remember { mutableStateOf<String?>(null) }
    var replaced by remember { mutableStateOf(false) }

    fun replace() {
        scope.launch {
            // The key's vault asks for the fingerprint, face or screen lock.
            if (!Guard.hasLock(context)) {
                failed = Guard.NO_LOCK_TEXT
                return@launch
            }
            busy = true
            failed = null
            var error: String? = null
            var cancelled = false
            // In the app's scope, so that it finishes even if the screen goes.
            Kinfold.scope.launch {
                try {
                    Kinfold.family.rotateIdentity()
                } catch (e: CancellationException) {
                    throw e
                } catch (e: IdentityLockedException) {
                    error = Guard.explain(e)
                    cancelled = error == null
                } catch (e: ClientException) {
                    error = "Couldn't replace the key: ${e.message}"
                } catch (e: Exception) {
                    error = "Couldn't replace the key. Check that the phone is online and try again."
                    Kinfold.log.write("failed", "what" to "replacing your account's key", "error" to Kinfold.describe(e))
                }
            }.join()
            failed = error
            replaced = error == null && !cancelled
            busy = false
        }
    }

    if (replaced) {
        Text("Your account has a new key. Make a new recovery kit from Your family, in the menu, and destroy the old paper.")
        Button(onClick = onDone, modifier = Modifier.fillMaxWidth()) { Text("Continue") }
    } else {
        Text("Replace your account's key", style = MaterialTheme.typography.titleMedium)
        val waits = KeyWords.waits(family)
        Text(waits ?: KeyWords.why(family, hasKit = true))
        failed?.let { Text(it, color = MaterialTheme.colorScheme.error) }
        if (busy) {
            CircularProgressIndicator()
        } else if (waits != null) {
            Button(onClick = onDone, modifier = Modifier.fillMaxWidth()) { Text("Continue") }
        } else {
            Button(onClick = { replace() }, modifier = Modifier.fillMaxWidth()) { Text("Replace the key") }
            OutlinedButton(onClick = onDone, modifier = Modifier.fillMaxWidth()) { Text("Not now") }
        }
    }
}

@Composable
private fun RecoverForm(
    flow: Flows.Progress,
    kit: Flows.KitRead,
    name: String,
    onName: (String) -> Unit,
    lost: Boolean?,
    onLost: (Boolean) -> Unit,
) {
    val families = kit.look.families
    // The families the person leaves out, by their place in the list; none to begin with.
    var out by remember(kit) { mutableStateOf(emptySet<Int>()) }
    Column(verticalArrangement = Arrangement.spacedBy(16.dp)) {
        if (families.isEmpty()) {
            Text(KitWords.NONE)
        } else {
            Text(KitWords.INTRO + if (families.size > 1) " " + KitWords.LEAVE_OUT else "")
            families.forEachIndexed { i, f ->
                KitFamilyCard(KitWords.title(i, families.size), f, joins = i !in out, onJoins = if (families.size > 1) ({ on -> out = if (on) out - i else out + i }) else null)
            }
            Text("This ${Kinfold.deviceKind.word} becomes yours, in your family. Everyone in the family is told that your recovery kit was used.")
        }
        NameField(name, onName, "Your name")
        Text("Are your old phones and tablets lost?", style = MaterialTheme.typography.titleMedium)
        Column(Modifier.selectableGroup()) {
            Choice(lost == true, "Yes, take them out of the family", "They stop seeing where everyone is at once, and the family gets a new key they never get.") { onLost(true) }
            Choice(lost == false, "No, I still have them", "They stay. You can take one out later in Your family.") { onLost(false) }
        }
        Progress(flow)
        Button(
            onClick = { Flows.recover(kit, name.trim(), lost == true, families.filterIndexed { i, _ -> i !in out }.map { it.circleId }) },
            enabled = name.isNotBlank() && lost != null && flow !is Flows.Progress.Working,
            modifier = Modifier.fillMaxWidth(),
        ) { Text("Recover") }
    }
}

/** A family a kit opens, as the server shows it (§10.4); with a box to leave it out where [onJoins] is given. */
@Composable
private fun KitFamilyCard(title: String, f: KitFamily, joins: Boolean, onJoins: ((Boolean) -> Unit)?) {
    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Text(title, style = MaterialTheme.typography.titleMedium)
            Text(KitWords.people(f, ::dateText))
            Text(KitWords.devices(f, ::dateText))
            KitWords.warning(f, System.currentTimeMillis(), ::dateText)?.let { Text(it, color = MaterialTheme.colorScheme.error) }
            if (onJoins != null) {
                Row(
                    Modifier.fillMaxWidth().toggleable(value = joins, role = Role.Checkbox, onValueChange = onJoins),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Checkbox(checked = joins, onCheckedChange = null)
                    Text("Join this family", Modifier.padding(start = 12.dp))
                }
            }
        }
    }
}

@Composable
private fun Choice(selected: Boolean, title: String, detail: String, onClick: () -> Unit) {
    Row(
        Modifier.fillMaxWidth().selectable(selected = selected, role = Role.RadioButton, onClick = onClick).padding(vertical = 6.dp),
        verticalAlignment = Alignment.Top,
    ) {
        RadioButton(selected = selected, onClick = null)
        Column(Modifier.padding(start = 12.dp)) {
            Text(title)
            Text(detail, style = MaterialTheme.typography.bodySmall)
        }
    }
}

/**
 * A device that can't use post-quantum encryption, asking to be added where the family requires
 * it (PROTOCOL.md §16.7): for an admin, what letting it in means, which they read before adding it;
 * for anyone else, why it can't be added.
 */
@Composable
private fun OlderDeviceNote(older: OlderDevice?) {
    older ?: return
    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Text(PostQuantumWords.OLDER_TITLE, style = MaterialTheme.typography.titleMedium)
            Text(older.text)
        }
    }
}

/** Where adding a device has got to, on the phone that adds it. */
private sealed interface Adding {
    data object Starting : Adding

    data class Showing(val offer: LinkOffer) : Adding

    /** [older] when it can't use the post-quantum encryption the family requires (PROTOCOL.md §16.7). */
    data class Asked(val ask: LinkAsk, val older: OlderDevice? = null) : Adding

    data object Confirming : Adding

    data object Added : Adding

    data class Stopped(val message: String) : Adding
}

/**
 * On the person's phone, adding another phone or tablet to their account (PROTOCOL.md §10,
 * direction 1): a QR code on this screen only, for two minutes; then what is asking, the six
 * digits to compare, and the passcode or biometric check before the identity key goes to it.
 */
@Composable
fun AddDeviceScreen(onBack: () -> Unit) {
    NoScreenshots()
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var attempt by remember { mutableStateOf(0) }
    var step by remember { mutableStateOf<Adding>(Adding.Starting) }
    var now by remember { mutableLongStateOf(Kinfold.now().toLong()) }

    // The code and the wait for the new device last as long as this screen: leaving ends them.
    LaunchedEffect(attempt) {
        step = Adding.Starting
        step = try {
            val offer = Kinfold.family.offerLink()
            step = Adding.Showing(offer)
            val ask = Kinfold.family.awaitLinkAsk(offer)
            if (ask == null) Adding.Stopped("The code ran out before a phone scanned it.") else Adding.Asked(ask, Kinfold.family.olderDevice(ask))
        } catch (e: CancellationException) {
            throw e
        } catch (e: ClientException) {
            Adding.Stopped("That didn't work: ${e.message}.")
        } catch (e: Exception) {
            Kinfold.log.write("add_device", "state" to "failed", "error" to Kinfold.describe(e))
            Adding.Stopped("Couldn't reach your server. Check that the phone is online and try again.")
        }
    }
    // A clock for the time left, while the code or the request is waiting.
    val ticking = step is Adding.Showing || step is Adding.Asked
    LaunchedEffect(ticking) {
        while (ticking) {
            now = Kinfold.now().toLong()
            delay(1_000)
        }
    }

    fun confirm(asked: Adding.Asked) {
        val ask = asked.ask
        scope.launch {
            // The key's vault asks for the fingerprint, face or screen lock before the key goes to it.
            if (!Guard.hasLock(context)) {
                step = Adding.Stopped(Guard.NO_LOCK_TEXT)
                return@launch
            }
            step = Adding.Confirming
            var error: String? = null
            var cancelled = false
            // In the app's scope, so that leaving the screen doesn't stop it half way.
            Kinfold.scope.launch {
                try {
                    Kinfold.family.confirmLink(ask, allowOlder = asked.older != null)
                } catch (e: CancellationException) {
                    throw e
                } catch (e: IdentityLockedException) {
                    error = Guard.explain(e)
                    cancelled = error == null
                } catch (e: PostQuantumLostException) {
                    // This phone lost X-Wing and the new device has it: the words say what to do instead.
                    error = e.message
                } catch (e: PostQuantumRequiredException) {
                    // The family changed since the warning was shown, or wasn't shown: the words say to start again, or why it can't be added.
                    error = PostQuantumWords.refused(e.canAllow, e.required)
                } catch (e: ClientException) {
                    error = "Couldn't add it: ${e.message}."
                } catch (e: Exception) {
                    Kinfold.log.write("add_device", "state" to "failed", "error" to Kinfold.describe(e))
                    error = "Couldn't add it. Check that the phone is online, then start again."
                }
            }.join()
            step = when {
                cancelled -> asked
                else -> error?.let { Adding.Stopped(it) } ?: Adding.Added
            }
        }
    }

    Page("Add a phone or tablet", onBack) {
        when (val s = step) {
            Adding.Starting -> Waiting("Getting a code from your server")
            is Adding.Showing -> {
                Text("On the new phone or tablet, install Kinfold, choose Add this phone to my account, and scan this code.")
                QrImage(s.offer.qr, "The code for adding a device, as a QR code")
                Text("It works for ${left(s.offer.expiresAt, now)} more. Show it only to your own new device.", style = MaterialTheme.typography.bodySmall)
            }
            is Adding.Asked -> {
                NoOverlays()
                val name = s.ask.name.ifEmpty { "No name" }
                Card(Modifier.fillMaxWidth()) {
                    Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        Text("A ${s.ask.kind.word} is asking to be added to your account", style = MaterialTheme.typography.titleMedium)
                        Text("It calls itself “$name”.")
                        Text("Once added, it sees where everyone in your family is, and can do anything this phone can.")
                    }
                }
                Text("Check that it shows the same six digits:")
                Digits(s.ask.code)
                OlderDeviceNote(s.older)
                if (s.older?.canAllow != false) {
                    Button(onClick = { confirm(s) }, modifier = Modifier.fillMaxWidth()) {
                        Text(if (s.older == null) "They match: add it" else "They match: ${PostQuantumWords.OLDER_ALLOW.lowercase()}")
                    }
                }
                OutlinedButton(onClick = onBack, modifier = Modifier.fillMaxWidth()) { Text("They don't match") }
                Text(
                    "If they differ, someone else may have scanned the code. Nothing is added unless you confirm, within ${left(s.ask.expiresAt, now)}.",
                    style = MaterialTheme.typography.bodySmall,
                )
            }
            Adding.Confirming -> Waiting("Adding it to your family")
            Adding.Added -> {
                Text("Added.", style = MaterialTheme.typography.titleMedium)
                Text("It's one of your devices now, and your family is told. You can take it out at any time in Your family.")
                Button(onClick = onBack, modifier = Modifier.fillMaxWidth()) { Text("Done") }
            }
            is Adding.Stopped -> {
                Text(s.message, color = MaterialTheme.colorScheme.error)
                Button(onClick = { attempt++ }, modifier = Modifier.fillMaxWidth()) { Text("Show a new code") }
            }
        }
    }
}

/**
 * On the person's phone, adding a web browser or Home Assistant install to their account from the
 * code it shows (PROTOCOL.md §10, direction 2), of the [kind] they chose before scanning: first
 * what that means, since a browser will see where everyone is and an install only whether each
 * person who says yes is at one place; then the phone's offer, the request with the six digits to
 * compare, and the passcode or biometric check before the identity key signs for it.
 */
@Composable
fun AddWebScreen(code: String, kind: DeviceKind, onBack: () -> Unit) {
    val web = kind == DeviceKind.WEB
    val what = if (web) "The browser" else "Home Assistant"
    NoScreenshots()
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var go by remember { mutableStateOf(false) }
    var step by remember { mutableStateOf<Adding>(Adding.Starting) }
    var now by remember { mutableLongStateOf(Kinfold.now().toLong()) }

    LaunchedEffect(go) {
        if (!go) return@LaunchedEffect
        step = Adding.Starting
        step = try {
            val offer = Kinfold.family.scanWebLink(code, kind)
            val ask = Kinfold.family.awaitLinkAsk(offer)
            if (ask == null) Adding.Stopped("$what didn't answer in time. Show a new code there and scan it again.") else Adding.Asked(ask, Kinfold.family.olderDevice(ask))
        } catch (e: CancellationException) {
            throw e
        } catch (e: ClientException) {
            Adding.Stopped("That didn't work: ${e.message}.")
        } catch (e: Exception) {
            Kinfold.log.write("add_device", "state" to "failed", "error" to Kinfold.describe(e))
            Adding.Stopped("Couldn't reach your server. Check that the phone is online and try again.")
        }
    }
    val ticking = step is Adding.Asked
    LaunchedEffect(ticking) {
        while (ticking) {
            now = Kinfold.now().toLong()
            delay(1_000)
        }
    }

    fun confirm(asked: Adding.Asked) {
        val ask = asked.ask
        scope.launch {
            if (!Guard.hasLock(context)) {
                step = Adding.Stopped(Guard.NO_LOCK_TEXT)
                return@launch
            }
            step = Adding.Confirming
            var error: String? = null
            var cancelled = false
            Kinfold.scope.launch {
                try {
                    Kinfold.family.confirmLink(ask, allowOlder = asked.older != null)
                } catch (e: CancellationException) {
                    throw e
                } catch (e: IdentityLockedException) {
                    error = Guard.explain(e)
                    cancelled = error == null
                } catch (e: PostQuantumLostException) {
                    // This phone lost X-Wing and the new device has it: the words say what to do instead.
                    error = e.message
                } catch (e: PostQuantumRequiredException) {
                    // The family changed since the warning was shown, or wasn't shown: the words say to start again, or why it can't be added.
                    error = PostQuantumWords.refused(e.canAllow, e.required)
                } catch (e: ClientException) {
                    error = "Couldn't add it: ${e.message}."
                } catch (e: Exception) {
                    Kinfold.log.write("add_device", "state" to "failed", "error" to Kinfold.describe(e))
                    error = "Couldn't add it. Check that the phone is online, then start again."
                }
            }.join()
            step = when {
                cancelled -> asked
                else -> error?.let { Adding.Stopped(it) } ?: Adding.Added
            }
        }
    }

    Page(if (web) "Add a web browser" else "Add Home Assistant", onBack) {
        if (!go) {
            Card(Modifier.fillMaxWidth()) {
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    if (web) {
                        Text("A web browser is asking to be added to your account", style = MaterialTheme.typography.titleMedium)
                        Text("Once added, it sees where everyone in your family is, with their places and drives, until you remove it.")
                        Text("It can't invite or remove anyone or change the family's settings. Everyone in the family is told it was added.")
                        Text("Add it only if it's your own computer, and you scanned its code yourself, from its screen.")
                    } else {
                        Text("Home Assistant is asking to be added to your account", style = MaterialTheme.typography.titleMedium)
                        Text("Once added, it hears whether each person who says yes is at the place you choose for it, such as Home, and their name.")
                        Text("It never sees where anyone is, the family's messages or anything else. It can't change the family. Everyone in the family is told it was added.")
                        Text("Add it only if it's your own Home Assistant, and you scanned its code yourself, from its screen.")
                    }
                }
            }
            Button(onClick = { go = true }, modifier = Modifier.fillMaxWidth()) { Text("Continue") }
            OutlinedButton(onClick = onBack, modifier = Modifier.fillMaxWidth()) { Text("Cancel") }
            return@Page
        }
        when (val s = step) {
            Adding.Starting -> Waiting(if (web) "Waiting for the browser" else "Waiting for Home Assistant")
            is Adding.Showing -> Waiting(if (web) "Waiting for the browser" else "Waiting for Home Assistant")
            is Adding.Asked -> {
                NoOverlays()
                val name = s.ask.name.ifEmpty { "No name" }
                Card(Modifier.fillMaxWidth()) {
                    Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        Text("A ${s.ask.kind.word} is asking to be added to your account", style = MaterialTheme.typography.titleMedium)
                        Text("It calls itself “$name”.")
                    }
                }
                Text(if (web) "Check that the browser shows the same six digits:" else "Check that Home Assistant shows the same six digits:")
                Digits(s.ask.code)
                OlderDeviceNote(s.older)
                if (s.older?.canAllow != false) {
                    Button(onClick = { confirm(s) }, modifier = Modifier.fillMaxWidth()) {
                        Text(if (s.older == null) "They match: add it" else "They match: ${PostQuantumWords.OLDER_ALLOW.lowercase()}")
                    }
                }
                OutlinedButton(onClick = onBack, modifier = Modifier.fillMaxWidth()) { Text("They don't match") }
                Text(
                    "If they differ, someone else may be answering the code. Nothing is added unless you confirm, within ${left(s.ask.expiresAt, now)}.",
                    style = MaterialTheme.typography.bodySmall,
                )
            }
            Adding.Confirming -> Waiting("Adding it to your family")
            Adding.Added -> {
                Text("Added.", style = MaterialTheme.typography.titleMedium)
                Text(
                    if (web) {
                        "The browser shows the family's map now, and your family is told. You can remove it at any time in Your family."
                    } else {
                        "Your family is told. Now choose where it is, in Your family, so that everyone can be asked whether it may hear when they're there."
                    },
                )
                Button(onClick = onBack, modifier = Modifier.fillMaxWidth()) { Text("Done") }
            }
            is Adding.Stopped -> {
                Text(s.message, color = MaterialTheme.colorScheme.error)
                Button(onClick = onBack, modifier = Modifier.fillMaxWidth()) { Text("Back") }
            }
        }
    }
}

/** The time from [nowMs] to [untilMs], as minutes and seconds. */
private fun left(untilMs: ULong, nowMs: Long): String {
    val s = ((untilMs.toLong() - nowMs) / 1000).coerceAtLeast(0)
    return "${s / 60}:${(s % 60).toString().padStart(2, '0')}"
}

/**
 * A recovery kit just made (PROTOCOL.md §10.4), shown this once, to print. The phone keeps no
 * copy, and leaving this screen forgets it. [pqNote] says what the kit can't do where the family
 * requires post-quantum encryption, and warns an only admin of being locked out (§16.7).
 */
@Composable
fun RecoveryKitScreen(code: String, pqNote: String?, onBack: () -> Unit, onDone: () -> Unit) {
    NoScreenshots()
    val activity = LocalContext.current as? Activity
    var printer by remember { mutableStateOf<WebView?>(null) }
    var warning by remember { mutableStateOf(false) }
    DisposableEffect(Unit) { onDispose { printer?.destroy() } }
    if (warning) {
        // Android's print screen offers Save as PDF and cloud drives, and an app can't take them
        // away, so the person hears first why a kit goes only to a printer (PROTOCOL.md §10.4).
        AlertDialog(
            onDismissRequest = { warning = false },
            title = { Text("Print on paper only") },
            text = {
                Text(
                    "The next screen also offers Save as PDF, and drives such as Google Drive. Don't choose those: " +
                        "anyone who gets into that phone, computer or account could use a saved copy to add a phone to yours. " +
                        "Choose a printer.",
                )
            },
            confirmButton = {
                TextButton(onClick = {
                    warning = false
                    printer?.destroy()
                    activity?.let { a -> Guard.printKit(a, code) { printer = it } }
                }) { Text("Choose a printer") }
            },
            dismissButton = { TextButton(onClick = { warning = false }) { Text("Cancel") } },
        )
    }
    Page("Your recovery kit", onBack) {
        Text("Print this and keep it somewhere safe, as you would a passport. If you lose your phones, it lets a new phone into your account.")
        QrImage(code, "Your recovery kit, as a QR code")
        Text(
            "Anyone who has it can add a phone to your account, and your family would be told. Print it on paper: don't save it as a PDF or photograph it.",
            style = MaterialTheme.typography.bodySmall,
        )
        pqNote?.let { Text(it, style = MaterialTheme.typography.bodySmall) }
        Button(
            enabled = activity != null,
            onClick = { warning = true },
            modifier = Modifier.fillMaxWidth(),
        ) { Text("Print") }
        OutlinedButton(onClick = onDone, modifier = Modifier.fillMaxWidth()) { Text("Done") }
        Text("Tap Done once you have it. This kit isn't shown again. If you lose it, make a new one: this one then stops working.", style = MaterialTheme.typography.bodySmall)
    }
}
