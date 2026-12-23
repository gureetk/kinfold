// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.ui

import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.Stable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.LocalSaveableStateRegistry
import androidx.compose.runtime.saveable.SaveableStateRegistry
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.lifecycle.ViewModel
import ca.gureet.kinfold.core.identity.DeviceKind
import ca.gureet.kinfold.core.rendezvous.Invite
import ca.gureet.kinfold.core.wire.Bytes
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.MainScope
import kotlinx.coroutines.cancel

/** What the app can show. */
sealed interface Screen {
    /**
     * Whether leaving this screen loses something the person can't easily get again, such as a
     * recovery kit or a code another phone is about to scan. A notification they tap then asks
     * before it takes them elsewhere.
     */
    val holds: Boolean get() = false

    data object Start : Screen

    data object SetUpScan : Screen

    data class SetUpDetails(val code: String) : Screen

    data object JoinScan : Screen

    data class JoinTerms(val invite: Invite) : Screen {
        override val holds get() = true
    }

    data object Joining : Screen {
        override val holds get() = true
    }

    /** Adding this phone to an account the person has on another phone (§10). */
    data object LinkScan : Screen

    data object Linking : Screen

    /** Recovering an account with a recovery kit (§10.4); the kit stays in memory only. */
    data object RecoverScan : Screen

    class RecoverDetails(val kit: String) : Screen

    /** On the person's phone: adding another phone or tablet to their account. */
    data object AddDevice : Screen {
        override val holds get() = true
    }

    /**
     * Scanning the code a web browser or Home Assistant install shows to be added to this person's
     * account (§10, direction 2): the person chose which before scanning.
     */
    data class WebScan(val kind: DeviceKind) : Screen

    data class AddWeb(val code: String, val kind: DeviceKind) : Screen {
        override val holds get() = true
    }

    /** A recovery kit just made, shown once to print. */
    class RecoveryKit(val kit: String) : Screen {
        override val holds get() = true
    }

    data object Home : Screen

    data object ShowInvite : Screen {
        override val holds get() = true
    }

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
 * What a part of the screen keeps while Android makes the activity anew, as it does when the phone
 * is turned, dark mode comes on or the text gets larger, and while another screen is on top of it:
 * everything that `rememberSaveable`, [rememberHere] and [rememberAct] hold there, as the objects
 * they are. In memory only, for a recovery kit or a note is none of the disk's business.
 */
@Stable
open class Kept {
    /** For what is at work for this part of the screen. Ends with it. */
    val scope: CoroutineScope = MainScope()

    private var values: Map<String, List<Any?>> = emptyMap()

    /** What [Shown] gives to the composition: with the values kept so far, and any object is fit to be kept. */
    internal fun registry(): SaveableStateRegistry = SaveableStateRegistry(values) { true }

    internal fun keep(registry: SaveableStateRegistry) {
        values = registry.performSave()
    }

    @Composable
    fun Shown(content: @Composable () -> Unit) {
        val registry = remember(this) { registry() }
        CompositionLocalProvider(LocalSaveableStateRegistry provides registry, LocalKept provides (this to registry), content = content)
        // After the content, so that it goes first: the content's values are still there to be kept.
        DisposableEffect(this) { onDispose { keep(registry) } }
    }

    fun end() = scope.cancel()
}

/** The [Kept] whose content this is, and what it keeps its values in. */
private val LocalKept = staticCompositionLocalOf<Pair<Kept, SaveableStateRegistry>?> { null }

/** One screen the person opened. */
class Place(val screen: Screen) : Kept()

/** As `remember`, for as long as the person's place on this screen lasts ([Kept]); [make] gets a scope that lasts as long. */
@Composable
fun <T : Any> rememberHere(vararg keys: Any?, make: (CoroutineScope) -> T): T {
    val own = rememberCoroutineScope()
    val kept = LocalKept.current
    // A dialog's own content has a registry of Android's, which takes only what fits in a Bundle.
    return if (kept != null && kept.second === LocalSaveableStateRegistry.current) {
        rememberSaveable(*keys) { make(kept.first.scope) }
    } else {
        remember(own, *keys) { make(own) }
    }
}

/** A scope that lasts as long as the person's place on this screen, for work whose end changes what it shows. */
@Composable
fun scopeHere(): CoroutineScope {
    val own = rememberCoroutineScope()
    return LocalKept.current?.first?.scope ?: own
}

/**
 * Where the person is in the app: the screens they opened, one over the other, and what waits for
 * them to answer. It outlives the activity, which Android makes anew when the phone is turned.
 */
class Where : ViewModel() {
    private val places = mutableStateListOf<Place>()

    /** For the dialogs that can show over any screen. */
    val over = Kept()

    /** What is on the screen. */
    val here: Place? get() = places.lastOrNull()

    /** Whether there is a screen under this one to go back to. */
    val canGoBack: Boolean get() = places.size > 1

    /** Whether this phone is set up: the home screen is under all others. */
    val atHome: Boolean get() = places.firstOrNull()?.screen == Screen.Home

    /** What a notification the person tapped would show, while they decide whether to leave what they are at ([Screen.holds]). */
    var asks by mutableStateOf<Screen?>(null)

    /** The widget's Check in was tapped: the dialog shows over whatever screen is open, while the app is in front. */
    var askCheckIn by mutableStateOf(false)

    /** Sharing was just turned off, and the person hasn't said yet whether the phone stays connected. */
    var askStayConnected by mutableStateOf(false)

    /** The permission Android no longer asks for, while the dialog says how to allow it in the app's settings. */
    var refused by mutableStateOf<String?>(null)

    /** Of the permissions just asked for, those Android offered to explain first: it shows its question for these. */
    var explained = emptySet<String>()

    /** Sharing turns on once the person has allowed the location it needs. */
    var sharingWaits = false

    /** Opens [first], unless the person is somewhere already. */
    fun start(first: Screen) {
        if (places.isEmpty()) places.add(Place(first))
    }

    fun go(to: Screen) {
        places.add(Place(to))
    }

    /** [to] in place of the screen that is showing: Back doesn't return to it. */
    fun replace(to: Screen) {
        places.removeLastOrNull()?.end()
        places.add(Place(to))
    }

    /** Leaves [place], wherever it is; false if it is the last one, which stays. */
    fun leave(place: Place): Boolean {
        if (place !in places) return true
        if (places.size == 1) return false
        places.remove(place)
        place.end()
        return true
    }

    /** The home screen alone. One that is open already stays as it was. */
    fun home() {
        val home = if (atHome) places.first() else Place(Screen.Home)
        for (p in places) if (p !== home) p.end()
        places.clear()
        places.add(home)
    }

    /**
     * The person tapped a notification about what [to] shows: that screen, over the home screen.
     * Where leaving would lose something, it [asks] first. A phone that isn't set up yet has nothing to show.
     */
    fun open(to: Screen) {
        val at = here ?: return
        if (!atHome || at.screen == to) return
        if (at.screen.holds) {
            asks = to
            return
        }
        home()
        go(to)
    }

    override fun onCleared() {
        for (p in places) p.end()
        over.end()
    }
}
