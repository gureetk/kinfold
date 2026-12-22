// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.ui

import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.background
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.Button
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.LifecycleStartEffect
import ca.gureet.kinfold.Kinfold
import ca.gureet.kinfold.core.app.Chat
import ca.gureet.kinfold.core.app.ChatMessage
import ca.gureet.kinfold.core.app.ChatState
import ca.gureet.kinfold.core.app.FamilyState
import kotlinx.coroutines.launch

/**
 * The family's chat (plan §4, Phase 3): everyone in the family, end-to-end encrypted. Messages are
 * plain text, never fetched as links (PROTOCOL.md §8.1). While this screen shows, with the app in
 * front, new messages count as read and don't notify. A long press on a message answers it.
 */
@OptIn(ExperimentalMaterial3Api::class, ExperimentalFoundationApi::class)
@Composable
fun ChatScreen(family: FamilyState, onBack: () -> Unit) {
    var text by rememberSaveable { mutableStateOf("") }
    var replyTo by remember { mutableStateOf<ChatMessage?>(null) }
    val list = rememberLazyListState()
    // Ends when the person leaves the app or locks the phone too, and starts again when they come back.
    LifecycleStartEffect(Unit) {
        Kinfold.scope.launch { Kinfold.family.chat.setViewing(true) }
        onStopOrDispose { Kinfold.scope.launch { Kinfold.family.chat.setViewing(false) } }
    }
    LaunchedEffect(family.chat.size) {
        if (family.chat.isNotEmpty()) list.animateScrollToItem(family.chat.size - 1)
    }
    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(family.circleName?.let { "Chat: $it" } ?: "Chat") },
                navigationIcon = { TextButton(onClick = onBack) { Text("Back") } },
            )
        },
    ) { inner ->
        Column(Modifier.padding(inner).fillMaxSize().imePadding()) {
            LazyColumn(
                Modifier.weight(1f).fillMaxWidth().padding(horizontal = 12.dp),
                state = list,
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                if (family.chat.isEmpty()) {
                    item {
                        Text(
                            "Messages go to everyone in the family, end-to-end encrypted: your server can't read them. Phones keep the last 90 days.",
                            Modifier.padding(vertical = 16.dp),
                            style = MaterialTheme.typography.bodyMedium,
                        )
                    }
                }
                items(family.chat, key = { it.account.hex + it.id.hex }) { m ->
                    Bubble(m, onReply = { replyTo = m }, onRetry = { Kinfold.scope.launch { Kinfold.family.chat.resend(m.id) } }, onDiscard = { Kinfold.scope.launch { Kinfold.family.chat.discard(m.id) } })
                }
            }
            replyTo?.let { r ->
                Row(Modifier.fillMaxWidth().padding(horizontal = 12.dp), verticalAlignment = Alignment.CenterVertically) {
                    Text("Answering ${r.name}: ${Chat.preview(r.text)}", Modifier.weight(1f), style = MaterialTheme.typography.bodySmall)
                    TextButton(onClick = { replyTo = null }) { Text("Cancel") }
                }
            }
            Row(Modifier.fillMaxWidth().padding(12.dp), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedTextField(
                    value = text,
                    onValueChange = { if (it.length <= Chat.MAX_CHARS) text = it },
                    modifier = Modifier.weight(1f),
                    placeholder = { Text("Message") },
                    maxLines = 5,
                    keyboardOptions = KeyboardOptions(capitalization = KeyboardCapitalization.Sentences),
                )
                Button(
                    enabled = Chat.cleanChat(text) != null && family.circleId != null,
                    onClick = {
                        val sending = text
                        val answering = replyTo?.id
                        text = ""
                        replyTo = null
                        // In the app's scope, so that leaving the chat doesn't stop it. The message itself shows whether it went.
                        Kinfold.scope.launch { Kinfold.family.chat.send(sending, answering) }
                    },
                ) { Text("Send") }
            }
        }
    }
}

@OptIn(ExperimentalFoundationApi::class)
@Composable
private fun Bubble(m: ChatMessage, onReply: () -> Unit, onRetry: () -> Unit, onDiscard: () -> Unit) {
    val colours = MaterialTheme.colorScheme
    Box(Modifier.fillMaxWidth(), contentAlignment = if (m.mine) Alignment.CenterEnd else Alignment.CenterStart) {
        Column(
            Modifier
                .widthIn(max = 320.dp)
                .background(if (m.mine) colours.primaryContainer else colours.surfaceVariant, RoundedCornerShape(16.dp))
                .combinedClickable(onClick = {}, onLongClick = onReply, onLongClickLabel = "Answer")
                .semantics { contentDescription = "${m.name}, ${whenText(m.at)}: ${m.text}" }
                .padding(horizontal = 12.dp, vertical = 8.dp),
            verticalArrangement = Arrangement.spacedBy(2.dp),
        ) {
            if (!m.mine) Text(m.name, style = MaterialTheme.typography.labelMedium, color = colours.primary)
            if (m.replyTo != null) {
                Text(
                    if (m.replyText != null) "${m.replyName}: ${m.replyText}" else "Answering a message this phone doesn't have",
                    Modifier.background(colours.surface.copy(alpha = 0.5f), RoundedCornerShape(8.dp)).padding(6.dp),
                    style = MaterialTheme.typography.bodySmall,
                )
            }
            Text(m.text, style = MaterialTheme.typography.bodyLarge)
            when (m.state) {
                ChatState.SENT -> Text(whenText(m.at), style = MaterialTheme.typography.labelSmall)
                ChatState.SENDING -> Text("Sending…", style = MaterialTheme.typography.labelSmall)
                ChatState.FAILED -> Row(verticalAlignment = Alignment.CenterVertically) {
                    Text("Not sent", Modifier.weight(1f, fill = false), style = MaterialTheme.typography.labelSmall, color = colours.error)
                    TextButton(onClick = onRetry) { Text("Try again") }
                    TextButton(onClick = onDiscard) { Text("Delete") }
                }
            }
        }
    }
}
