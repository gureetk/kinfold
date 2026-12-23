// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import ca.gureet.kinfold.Kinfold
import ca.gureet.kinfold.core.app.FamilyState
import ca.gureet.kinfold.core.app.KeyWords
import ca.gureet.kinfold.core.app.KitWords
import ca.gureet.kinfold.core.app.MyDevice
import ca.gureet.kinfold.core.app.MyInstall
import ca.gureet.kinfold.core.app.Person
import ca.gureet.kinfold.core.app.PostQuantumWords
import ca.gureet.kinfold.core.app.SafetyCodeWords
import ca.gureet.kinfold.core.client.ClientException
import ca.gureet.kinfold.core.client.IdentityLockedException
import ca.gureet.kinfold.core.client.KitLeft
import ca.gureet.kinfold.core.client.PostQuantum
import ca.gureet.kinfold.core.identity.DeviceKind
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * A step that takes someone or something out of the family, shown for a yes first; [check] is
 * the title of the passcode or biometric check it needs as well, if it needs one.
 */
private class Confirm(
    val title: String,
    val text: String,
    val action: String,
    val what: String,
    val check: String? = null,
    val afterwards: (() -> Unit)? = null,
    val run: suspend () -> Unit,
)

/**
 * Who is in the family (PROTOCOL.md §6.4): everyone with their role, and for admins, making
 * someone an admin or not and removing them; this person's devices, with a lost one to remove;
 * and leaving. Every removal hands the family a new key the removed device never gets.
 */
@Composable
fun FamilyScreen(
    family: FamilyState,
    onBack: () -> Unit,
    onAddDevice: () -> Unit,
    onAddWeb: () -> Unit,
    onAddHomeAssistant: () -> Unit,
    onKit: (String) -> Unit,
) {
    val scope = rememberCoroutineScope()
    val context = LocalContext.current
    val me = family.people.firstOrNull { it.isMe }
    val admin = me?.admin == true
    var confirm by remember { mutableStateOf<Confirm?>(null) }
    var busy by remember { mutableStateOf(false) }
    var failed by remember { mutableStateOf<String?>(null) }
    var offerNewKey by remember { mutableStateOf(false) }
    var placing by remember { mutableStateOf<MyInstall?>(null) }
    var comparing by remember { mutableStateOf<Person?>(null) }

    // Left, or removed from elsewhere: nothing more to show here.
    LaunchedEffect(family.circleId) { if (family.circleId == null) onBack() }

    // Runs in the app's scope, so that it finishes even if the screen goes, then shows how it went.
    suspend fun attempt(what: String, block: suspend () -> Unit): Boolean {
        busy = true
        failed = null
        var error: String? = null
        var cancelled = false
        Kinfold.scope.launch {
            try {
                block()
            } catch (e: CancellationException) {
                throw e
            } catch (e: IdentityLockedException) {
                // Cancelled: nothing to say, and nothing happened.
                error = Guard.explain(e)
                cancelled = error == null
            } catch (e: ClientException) {
                error = "Couldn't finish $what: ${e.message}"
            } catch (e: Exception) {
                error = "Couldn't finish $what. Check that the phone is online and try again."
                Kinfold.log.write("failed", "what" to what, "error" to Kinfold.describe(e))
            }
        }.join()
        failed = error
        busy = false
        return error == null && !cancelled
    }

    // A step with the account's key: the key's vault asks for the fingerprint, face or screen lock itself.
    fun hasLock(): Boolean = Guard.hasLock(context).also { if (!it) failed = Guard.NO_LOCK_TEXT }

    fun act(what: String, block: suspend () -> Unit) {
        scope.launch { attempt(what, block) }
    }

    // The phone's passcode or biometrics, for a step that touches the account's keys (§10.4).
    suspend fun passed(title: String): Boolean = when (Guard.check(context, title, "To be sure it's you")) {
        Guard.Result.PASSED -> true
        Guard.Result.CANCELLED -> false
        Guard.Result.NO_LOCK -> {
            failed = Guard.NO_LOCK_TEXT
            false
        }
    }

    // §4.1: after a phone or tablet is removed as lost, the person is offered a new identity key.
    fun replaceKey() {
        scope.launch {
            if (!hasLock()) return@launch
            attempt("replacing your account's key") { Kinfold.family.rotateIdentity() }
        }
    }

    fun makeKit() {
        scope.launch {
            if (!hasLock()) return@launch
            var kit: String? = null
            if (attempt("making the recovery kit") { kit = Kinfold.family.makeRecoveryKit() }) kit?.let(onKit)
        }
    }

    comparing?.let { SafetyCodeDialog(it) { comparing = null } }

    Page("Your family", onBack) {
        failed?.let { Text(it, color = MaterialTheme.colorScheme.error) }
        // §6.4: a family whose only admin has one phone and no recovery kit can be locked out for good.
        val spare = family.myDevices.any { !it.thisPhone && !it.leaving && (it.kind.isPhoneOrTablet || it.kind == DeviceKind.RECOVERY) }
        if (admin && family.people.size > 1 && family.people.count { it.admin } == 1 && !spare) {
            Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.errorContainer), modifier = Modifier.fillMaxWidth()) {
                Text(
                    "You're the family's only admin, on this one phone. If you lose it, nobody can remove it, invite anyone or make another admin. " +
                        "Make another adult an admin, add a second phone or tablet, or make a recovery kit.",
                    Modifier.padding(14.dp),
                    color = MaterialTheme.colorScheme.onErrorContainer,
                )
            }
        }

        // §10.4, §16.7: where the family requires post-quantum encryption, or every device in it uses it, a recovery kit can't add a phone that can't.
        PostQuantumWords.lockout(family)?.let { warning ->
            Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.errorContainer), modifier = Modifier.fillMaxWidth()) {
                Text(warning, Modifier.padding(14.dp), color = MaterialTheme.colorScheme.onErrorContainer)
            }
        }

        Text("People", style = MaterialTheme.typography.titleMedium, color = MaterialTheme.colorScheme.primary)
        for (p in family.people) {
            PersonRow(p, canManage = admin && !p.isMe, busy = busy, onSafetyCode = { comparing = p }, onAdmin = { on ->
                act(if (on) "making them an admin" else "changing their role") { Kinfold.family.setAdmin(p.accountId, on) }
            }, onRemove = {
                val name = p.name ?: "Someone"
                confirm = Confirm(
                    "Remove $name?",
                    "$name's devices leave the family at once. They stop seeing where everyone is, and the family stops seeing them. " +
                        "Everyone else gets a new family key that their devices never get. To come back, they need a new invite.",
                    "Remove",
                    "removing $name",
                ) { Kinfold.family.remove(p.accountId) }
            })
        }
        if (!admin) Text("Only admins can make someone an admin or remove them.", style = MaterialTheme.typography.bodySmall)

        HorizontalDivider()
        Text("Your devices", style = MaterialTheme.typography.titleMedium, color = MaterialTheme.colorScheme.primary)
        for (d in family.myDevices) DeviceRow(d, family.presence.mine.firstOrNull { it.installId == d.id }, canRemove = !d.thisPhone, busy = busy, onPlace = { placing = it }) {
            confirm = if (d.kind == DeviceKind.RECOVERY) {
                Confirm(
                    "Remove your recovery kit?",
                    "The kit you printed stops working. You can make a new one at any time.",
                    "Remove",
                    "removing the recovery kit",
                    check = "Remove your recovery kit",
                ) { Kinfold.family.removeRecoveryKit() }
            } else if (d.kind == DeviceKind.HOME_ASSISTANT) {
                Confirm(
                    "Remove Home Assistant?",
                    "It stops hearing whether anyone is home, at once. It never had the family's key, so nothing else changes. " +
                        "To use it again, add it from here.",
                    "Remove",
                    "removing Home Assistant",
                ) { Kinfold.family.removeDevice(d.id) }
            } else {
                Confirm(
                    "Remove ${d.label ?: deviceName(d.kind).lowercase()}?",
                    "It stops seeing the family at once, and the family gets a new key it never gets. Do this for a phone you've lost or given away. " +
                        "To use it again later, reinstall Kinfold on it and add it from here.",
                    "Remove",
                    "removing the device",
                    afterwards = if (d.kind.isPhoneOrTablet) ({ offerNewKey = true }) else null,
                ) { Kinfold.family.removeDevice(d.id) }
            }
        }
        OutlinedButton(enabled = !busy, onClick = onAddDevice, modifier = Modifier.fillMaxWidth()) { Text("Add a phone or tablet") }
        if (family.webDevices) {
            OutlinedButton(enabled = !busy, onClick = onAddWeb, modifier = Modifier.fillMaxWidth()) { Text("Add a web browser") }
        }
        if (family.homeAssistant && family.serverTakesHomeAssistant) {
            OutlinedButton(enabled = !busy, onClick = onAddHomeAssistant, modifier = Modifier.fillMaxWidth()) { Text("Add Home Assistant") }
        }
        Text(
            "Lost a phone? Remove it here from another of your devices, so it can no longer see the family. Then replace your account's key, " +
                "which the lost phone still knows.",
            style = MaterialTheme.typography.bodySmall,
        )
        TextButton(enabled = !busy, onClick = { offerNewKey = true }) { Text("Replace your account's key") }

        HorizontalDivider()
        Text("Web browsers", style = MaterialTheme.typography.titleMedium, color = MaterialTheme.colorScheme.primary)
        if (admin) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                Text("Let people add a web browser as one of their devices", Modifier.weight(1f))
                Switch(checked = family.webDevices, enabled = !busy, onCheckedChange = { on ->
                    act(if (on) "allowing web browsers" else "stopping web browsers") { Kinfold.family.allowWebDevices(on) }
                })
            }
            Text(
                "A browser added to someone's account sees the family's map, places and drives on a computer, through your server's " +
                    "web companion. It can't change the family. Everyone is told when this changes and whenever someone adds a browser. " +
                    "Turning it off adds no more, and leaves those already added.",
                style = MaterialTheme.typography.bodySmall,
            )
        } else {
            Text(
                if (family.webDevices) {
                    "The family's admins allow web browsers: you can add one in Your devices, above."
                } else {
                    "The family's admins haven't allowed web browsers."
                },
                style = MaterialTheme.typography.bodySmall,
            )
        }

        HorizontalDivider()
        HomeAssistantSection(family, admin, busy) { on ->
            act(if (on) "allowing Home Assistant" else "stopping Home Assistant") { Kinfold.family.allowHomeAssistant(on) }
        }

        // §4.4 and §16.7: where this phone and the family stand. Nothing to choose: it is on wherever it can be.
        HorizontalDivider()
        Text(PostQuantumWords.TITLE, style = MaterialTheme.typography.titleMedium, color = MaterialTheme.colorScheme.primary)
        family.postQuantum?.let { pq ->
            Text("This phone: ${PostQuantumWords.status(pq)}")
            Text(
                PostQuantumWords.explain(pq),
                style = MaterialTheme.typography.bodySmall,
                color = if (pq == PostQuantum.LOST) MaterialTheme.colorScheme.error else Color.Unspecified,
            )
        }
        Text(PostQuantumWords.family(family, family.olderDevicesUntil?.let { until(it) }), style = MaterialTheme.typography.bodySmall)
        // §16.7: so that someone who isn't an admin can add a device that can't use it.
        if (admin && family.requiresPostQuantum) {
            OutlinedButton(
                enabled = !busy,
                onClick = {
                    confirm = Confirm(PostQuantumWords.LET_IN_TITLE, PostQuantumWords.LET_IN_TEXT, PostQuantumWords.LET_IN_ACTION, "letting older devices in") {
                        Kinfold.family.letOlderDevicesIn()
                    }
                },
                modifier = Modifier.fillMaxWidth(),
            ) { Text(PostQuantumWords.LET_IN) }
        }
        // §16.7: an admin may end that day early, once every device can use it again.
        if (family.canRequireNow) {
            OutlinedButton(
                enabled = !busy,
                onClick = { act("requiring post-quantum encryption") { Kinfold.family.requirePostQuantumNow() } },
                modifier = Modifier.fillMaxWidth(),
            ) { Text(PostQuantumWords.REQUIRE_NOW) }
        }

        HorizontalDivider()
        Text("Recovery kit", style = MaterialTheme.typography.titleMedium, color = MaterialTheme.colorScheme.primary)
        val hasKit = family.myDevices.any { it.kind == DeviceKind.RECOVERY }
        val kitLeft = family.kitLeft
        Text(
            if (kitLeft != null) {
                KitWords.left(kitLeft)
            } else if (family.kitOld) {
                KitWords.OLD
            } else if (hasKit) {
                "You have a recovery kit. If you've lost the paper, make a new one: the old one then stops working."
            } else {
                "A printed kit gets you back into your account on a new phone if you lose all of yours. Anyone who has it can add a phone to your account, and the family would be told."
            },
        )
        // §10.4, §16.7: a kit can add only a phone that can use post-quantum encryption where the family requires it, or every device in it uses it.
        PostQuantumWords.kitRule(family)?.let { Text(it, style = MaterialTheme.typography.bodySmall) }
        if (kitLeft == KitLeft.UNSEEN) {
            OutlinedButton(enabled = !busy, onClick = { Kinfold.scope.launch { Kinfold.family.kitDone() } }, modifier = Modifier.fillMaxWidth()) {
                Text(KitWords.HAVE_IT)
            }
        }
        OutlinedButton(enabled = !busy, onClick = { makeKit() }, modifier = Modifier.fillMaxWidth()) {
            Text(if (hasKit) "Make a new recovery kit" else "Make a recovery kit")
        }

        HorizontalDivider()
        Text("Leaving", style = MaterialTheme.typography.titleMedium, color = MaterialTheme.colorScheme.primary)
        when {
            family.teen != null -> Text("To leave the family, talk to your guardians.")
            !family.canLeave -> Text("You're the only admin. Make someone else an admin before you leave.")
            else -> {
                Text("Your devices leave the family. You stop seeing where everyone is, and they stop seeing you; everyone is told.")
                OutlinedButton(
                    enabled = !busy,
                    onClick = {
                        confirm = Confirm(
                            "Leave the family?",
                            "This phone forgets the family, and so do your other devices. To come back, you need a new invite.",
                            "Leave",
                            "leaving",
                        ) { Kinfold.family.leave() }
                    },
                    colors = ButtonDefaults.outlinedButtonColors(contentColor = MaterialTheme.colorScheme.error),
                    modifier = Modifier.fillMaxWidth(),
                ) { Text("Leave the family") }
            }
        }
    }

    placing?.let { install ->
        InstallPlaceDialog(install, family.places, onDismiss = { placing = null }) { place ->
            placing = null
            act("putting Home Assistant at ${place.name}") { Kinfold.family.homeAssistant.setPlace(install.installId, place.id) }
        }
    }

    if (offerNewKey) {
        NewKeyDialog(family, onReplace = {
            offerNewKey = false
            replaceKey()
        }, onDismiss = { offerNewKey = false })
    }

    confirm?.let { c ->
        AlertDialog(
            onDismissRequest = { confirm = null },
            title = { Text(c.title) },
            text = { Text(c.text) },
            confirmButton = {
                Button(
                    onClick = {
                        confirm = null
                        scope.launch {
                            if (c.check == null || passed(c.check)) {
                                if (attempt(c.what, c.run)) c.afterwards?.invoke()
                            }
                        }
                    },
                    colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.error, contentColor = MaterialTheme.colorScheme.onError),
                ) { Text(c.action) }
            },
            dismissButton = { TextButton(onClick = { confirm = null }) { Text("Cancel") } },
        )
    }
}

@Composable
private fun NewKeyDialog(family: FamilyState, onReplace: () -> Unit, onDismiss: () -> Unit) {
    // A device on its way out that is still in the family would get the new key.
    val waits = KeyWords.waits(family)
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Replace your account's key?") },
        text = {
            Text(waits ?: KeyWords.why(family, hasKit = family.myDevices.any { it.kind == DeviceKind.RECOVERY }))
        },
        confirmButton = { if (waits == null) Button(onClick = onReplace) { Text("Replace the key") } },
        dismissButton = { TextButton(onClick = onDismiss) { Text(if (waits == null) "Not now" else "Close") } },
    )
}

/** The safety code with [person] (PROTOCOL.md §11), to compare with the one their phone shows. */
@Composable
fun SafetyCodeDialog(person: Person, onClose: () -> Unit) {
    var code by remember(person.accountId) { mutableStateOf<String?>(null) }
    var gone by remember(person.accountId) { mutableStateOf(false) }
    LaunchedEffect(person.accountId) {
        // Thousands of hashes: not on the screen's own thread.
        code = withContext(Dispatchers.Default) { Kinfold.family.safetyCode(person.accountId) }
        gone = code == null
    }
    AlertDialog(
        onDismissRequest = onClose,
        title = { Text(SafetyCodeWords.title(person.name)) },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                if (gone) {
                    Text(SafetyCodeWords.GONE)
                } else {
                    code?.let { SafetyCodeText(it) } ?: Text("Working it out…")
                    Text(SafetyCodeWords.how(person.name))
                    Text(SafetyCodeWords.DIFFER, style = MaterialTheme.typography.bodySmall)
                }
            }
        },
        confirmButton = { TextButton(onClick = onClose) { Text("Done") } },
    )
}

@Composable
private fun PersonRow(p: Person, canManage: Boolean, busy: Boolean, onSafetyCode: () -> Unit, onAdmin: (Boolean) -> Unit, onRemove: () -> Unit) {
    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Text((p.name ?: "Someone") + if (p.isMe) " (you)" else "", style = MaterialTheme.typography.titleSmall)
            Text(
                listOfNotNull(
                    if (p.admin) "Admin" else null,
                    if (p.teen != null) "Teen" else null,
                    if (p.devices == 1) "1 device" else "${p.devices} devices",
                ).joinToString(" · "),
                style = MaterialTheme.typography.bodySmall,
            )
            if (!p.isMe) TextButton(onClick = onSafetyCode, contentPadding = PaddingValues(0.dp)) { Text(SafetyCodeWords.SHOW) }
            if (canManage) {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                    // A teen can't be an admin (§5.5); their guardians manage them in Rules.
                    if (p.teen == null) {
                        OutlinedButton(enabled = !busy, onClick = { onAdmin(!p.admin) }) { Text(if (p.admin) "Not an admin" else "Make admin") }
                    }
                    TextButton(enabled = !busy, onClick = onRemove) { Text("Remove", color = MaterialTheme.colorScheme.error) }
                }
            }
        }
    }
}

@Composable
private fun DeviceRow(d: MyDevice, install: MyInstall?, canRemove: Boolean, busy: Boolean, onPlace: (MyInstall) -> Unit, onRemove: () -> Unit) {
    Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
        Column(Modifier.weight(1f)) {
            Text((d.label ?: deviceName(d.kind)) + if (d.thisPhone) " · this one" else "")
            KeyWords.leaving(d)?.let { Text(it, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall) }
            if (install != null) {
                Text(
                    when {
                        install.keyRanOut -> "Its key ran out over a month ago, so it has stopped. Remove it, then add it again."
                        install.place != null -> "At ${install.place}"
                        else -> "Choose where it is, so the family can be asked"
                    },
                    style = MaterialTheme.typography.bodySmall,
                )
            }
        }
        if (install != null && !install.keyRanOut) {
            TextButton(enabled = !busy, onClick = { onPlace(install) }) { Text(if (install.place == null) "Choose" else "Change") }
        }
        if (canRemove) TextButton(enabled = !busy, onClick = onRemove) { Text("Remove", color = MaterialTheme.colorScheme.error) }
    }
}

private fun deviceName(kind: DeviceKind): String = when (kind) {
    DeviceKind.PHONE -> "A phone"
    DeviceKind.TABLET -> "A tablet"
    DeviceKind.WEB -> "A web browser"
    DeviceKind.HOME_ASSISTANT -> "Home Assistant"
    DeviceKind.RECOVERY -> "A recovery kit"
}
