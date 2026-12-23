// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.ui

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.Stable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import ca.gureet.kinfold.Kinfold
import ca.gureet.kinfold.core.app.FailureWords
import ca.gureet.kinfold.core.client.IdentityLockedException
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.launch

/**
 * What a screen does when the person taps: [busy] while it is at work, for the buttons to wait on,
 * and when it didn't work, [failed] says so, for [Failed] to show under them. Every action whose
 * end the person can't see for themselves goes through one of these. The work runs in the app's
 * scope, so that it finishes even if the screen goes.
 */
@Stable
class Act internal constructor(private val screen: CoroutineScope) {
    var busy by mutableStateOf(false)
        private set

    var failed by mutableStateOf<String?>(null)
        private set

    /**
     * Runs [block], which answers whether it worked, and [done] once it has. [what] names it in
     * the log. [otherwise] is what to say when it answers no, or fails for no reason that has
     * better words ([FailureWords.of]). One at a time: a tap while it is at work does nothing.
     */
    fun run(what: String, otherwise: String? = null, done: () -> Unit = {}, block: suspend () -> Boolean) {
        if (busy) return
        busy = true
        screen.launch { if (attempt(what, otherwise, block)) done() }
    }

    /** [run], for a screen that goes on by itself afterwards: whether it worked. */
    suspend fun attempt(what: String, otherwise: String? = null, block: suspend () -> Boolean): Boolean {
        busy = true
        failed = null
        var worked = false
        var words: String? = null
        val job = Kinfold.scope.launch {
            try {
                worked = block()
                if (!worked) words = otherwise ?: FailureWords.TRY_AGAIN
            } catch (e: CancellationException) {
                throw e
            } catch (e: IdentityLockedException) {
                // Null when the person cancelled the check: there is nothing to say, and nothing happened.
                words = Guard.explain(e)
            } catch (e: Exception) {
                Kinfold.log.write("failed", "what" to what, "error" to Kinfold.describe(e))
                words = FailureWords.of(e, otherwise)
            }
        }
        try {
            job.join()
        } finally {
            failed = words
            busy = false
        }
        return worked
    }

    /** For an action with more than one end, which goes on with [attempt] and [say]. */
    fun go(block: suspend Act.() -> Unit) {
        screen.launch { block() }
    }

    /** Says [words] in place of what went wrong last; null takes it away. */
    fun say(words: String?) {
        failed = words
    }
}

/** An [Act] that lasts as long as its place on the screen ([rememberHere]), or until [keys] change: turning the phone neither ends it nor hides how it went. */
@Composable
fun rememberAct(vararg keys: Any?): Act = rememberHere(*keys) { Act(it) }

/** What went wrong with [act], under the buttons that started it, in [color] where red wouldn't show; a screen reader says it at once. */
@Composable
fun Failed(act: Act, color: Color = MaterialTheme.colorScheme.error) {
    act.failed?.let { Text(it, Modifier.semantics { liveRegion = LiveRegionMode.Polite }, color = color) }
}
