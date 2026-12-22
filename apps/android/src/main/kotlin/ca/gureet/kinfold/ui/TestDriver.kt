// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.ui

import android.content.Intent
import android.os.Process
import android.util.Log
import ca.gureet.kinfold.Kinfold
import ca.gureet.kinfold.core.app.Battery
import ca.gureet.kinfold.core.app.Precision
import ca.gureet.kinfold.core.app.Timeline
import ca.gureet.kinfold.family.Links
import ca.gureet.kinfold.family.Safety
import ca.gureet.kinfold.core.rendezvous.Invite
import ca.gureet.kinfold.map.Maps
import ca.gureet.kinfold.share.Probes
import ca.gureet.kinfold.share.SharingService
import ca.gureet.kinfold.store.Erase
import ca.gureet.kinfold.share.Watchdog
import ca.gureet.kinfold.widget.FamilyWidget
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * In a test build only (emulator-test.sh), the steps a person takes on the screen, from the intent
 * that starts the app, so that a script can drive it through adb:
 *
 * - `--es setup CODE`: set up from the server's setup code and found the circle, then make an
 *   invite and print it to logcat (tag `kinfold-test`); with `--ez admit true`, let in the first
 *   person who asks, as if the safety codes matched;
 * - `--es invite CODE`: join with that invite, agreeing to its terms;
 * - `--es name NAME` and `--es circle NAME`: the names to use;
 * - `--ez watch true`: agree to silence watches;
 * - `--ez region true`: download the first map region the server offers;
 * - `--ez share true`: turn sharing on; `--ez unshare true`: turn it off;
 * - `--es stay yes|no`: stay connected while sharing is off, or don't;
 * - `--ei visits SECONDS`: from then on, the watchdog comes that often, for a phone that doesn't
 *   stay connected, instead of every 15 minutes;
 * - `--ez checkin true`: check in, with a note;
 * - `--ez sos true`: start an SOS, keep it on for [SOS_TEST_MS], then end it;
 * - `--es precision exact|approx|paused`: share that precisely;
 * - `--ez link true`: make a share link lasting an hour, and print its address to logcat;
 * - `--ez endlinks true`: end every open share link;
 * - `--ez widget true`: draw the home-screen widget here, as a launcher would, and log what it shows;
 * - `--ez delete true`: make the export Settings saves, print its size to logcat, then delete the
 *   account as Settings does, which erases the app's data and closes it;
 * - `--ez cuterase true`: on a phone not set up, keep files as one that is, begin to erase them, and
 *   end the app there, as if the phone went down.
 *
 * All but the first two and the last work on a phone already in, sent to the running app (`am start` again).
 *
 * Once in, it shows the home screen, so that the map is drawn.
 *
 * A build for the phones has none of this: [Kinfold.isTestBuild] is false there.
 */
object TestDriver {
    fun run(activity: MainActivity, intent: Intent?) {
        if (!Kinfold.isTestBuild || intent == null) return
        val setup = intent.getStringExtra("setup")
        val invite = intent.getStringExtra("invite")
        val name = intent.getStringExtra("name") ?: "Test phone"
        val circle = intent.getStringExtra("circle") ?: "Test family"
        val admit = intent.getBooleanExtra("admit", false)
        val watch = intent.getBooleanExtra("watch", false)
        val share = intent.getBooleanExtra("share", false)
        val unshare = intent.getBooleanExtra("unshare", false)
        val stay = intent.getStringExtra("stay")
        val visits = intent.getIntExtra("visits", 0)
        val region = intent.getBooleanExtra("region", false)
        val checkIn = intent.getBooleanExtra("checkin", false)
        val sos = intent.getBooleanExtra("sos", false)
        val precision = intent.getStringExtra("precision")
        val link = intent.getBooleanExtra("link", false)
        val endLinks = intent.getBooleanExtra("endlinks", false)
        val history = intent.getBooleanExtra("history", false)
        val widget = intent.getBooleanExtra("widget", false)
        val delete = intent.getBooleanExtra("delete", false)
        val cutErase = intent.getBooleanExtra("cuterase", false)
        // Read once: an intent handed to the activity again must not repeat its steps.
        intent.replaceExtras(android.os.Bundle())
        if (setup == null && invite == null && !share && !unshare && stay == null && visits == 0 && !region && !checkIn && !sos && precision == null && !link && !endLinks && !history && !widget && !delete && !cutErase) return
        Kinfold.scope.launch {
            try {
                if (setup != null) {
                    Flows.setUp(setup, name, circle)
                    finished()
                    home(activity)
                    if (watch) Kinfold.family.setWatchConsent(true)
                    val pending = Kinfold.family.invite() ?: error("no invite")
                    Log.i(TAG, "invite ${pending.code}")
                    if (admit) {
                        // Every 2 seconds for 10 minutes; a call that fails is logged and tried again.
                        launch {
                            repeat(300) {
                                try {
                                    val asks = Kinfold.family.pollAsks()
                                    if (asks.isNotEmpty()) {
                                        // A phone without post-quantum encryption, where the family requires it: agreed to, as its admin would.
                                        Kinfold.family.allow(asks.first(), allowOlder = asks.first().older != null)
                                        return@launch
                                    }
                                } catch (e: CancellationException) {
                                    throw e
                                } catch (e: Exception) {
                                    Kinfold.log.write("test", "state" to "admit_failed", "error" to Kinfold.describe(e))
                                }
                                delay(2_000)
                            }
                        }
                    }
                }
                if (invite != null) {
                    Flows.join(Invite.fromCode(invite), name)
                    finished()
                    home(activity)
                    if (watch) Kinfold.family.setWatchConsent(true)
                }
                withContext(Dispatchers.Main) {
                    if (stay != null) SharingService.stayConnected(activity, stay == "yes")
                    if (share) SharingService.turnOn(activity)
                    if (unshare) SharingService.turnOff(activity)
                    if (visits > 0) Watchdog.visitsEvery(activity, visits * 1_000L)
                }
                if (region) {
                    var offer: Maps.State = Maps.State.Idle
                    for (attempt in 1..5) {
                        Maps.list()
                        offer = Maps.ui.first { it is Maps.State.Offer || it is Maps.State.Failed }
                        if (offer is Maps.State.Offer) break
                        delay(10_000)
                    }
                    val first = (offer as? Maps.State.Offer)?.regions?.firstOrNull() ?: error("no region on offer")
                    Maps.download(first)
                }
                if (checkIn) Log.i(TAG, "checkin ${Safety.checkIn(activity.applicationContext, "Test check-in")}")
                if (sos) {
                    Log.i(TAG, "sos ${Safety.startSos(activity.applicationContext)}")
                    delay(SOS_TEST_MS)
                    Log.i(TAG, "sos ended ${Safety.endSos(activity.applicationContext)}")
                }
                if (precision != null) {
                    val b = Probes.battery(activity)
                    Log.i(TAG, "precision $precision ${Kinfold.family.setPrecision(Precision.of(precision), Battery(b.pct, b.charging))}")
                    withContext(Dispatchers.Main) { SharingService.show() }
                }
                if (link) Log.i(TAG, "link ${Links.make(activity.applicationContext, 3_600_000L)?.url}")
                if (endLinks) {
                    for (l in Kinfold.family.ui.value.links) Log.i(TAG, "link ended ${Kinfold.family.endLink(l.linkId)}")
                }
                if (history) {
                    // The phone's own history of the last hour, as counts, and its screen drawn.
                    val me = Kinfold.family.ui.value.people.firstOrNull { it.isMe } ?: error("no person for this phone")
                    val now = Kinfold.now().toLong()
                    val points = Kinfold.family.history(me.accountId, now - 3_600_000, now + 60_000)
                    withContext(Dispatchers.Main) { activity.history(me.accountId) }
                    delay(5_000)
                    Kinfold.log.write("history", "points" to points.size, "segments" to Timeline.of(points).size)
                    home(activity)
                }
                if (widget) {
                    val (rows, checkIn) = withContext(Dispatchers.Main) { FamilyWidget.drawnHere(activity) }
                    Kinfold.log.write("widget", "rows" to rows, "check_in" to checkIn)
                }
                if (delete) {
                    Log.i(TAG, "export ${Kinfold.family.export().length} characters")
                    Log.i(TAG, "delete failed: ${deleteAccount(activity.applicationContext)}")
                }
                if (cutErase) {
                    for (file in listOf("device", "server", "app-family")) Kinfold.storage.write(file, ByteArray(32))
                    Erase.begin(activity.applicationContext)
                    Process.killProcess(Process.myPid())
                }
            } catch (e: Exception) {
                Kinfold.log.write("test", "state" to "failed", "error" to Kinfold.describe(e))
            }
        }
    }

    /** The home screen, with the map, as a person sees it once they are in. */
    private suspend fun home(activity: MainActivity) = withContext(Dispatchers.Main) { activity.home() }

    private suspend fun finished() {
        val end = Flows.state.first { it is Flows.Progress.Done || it is Flows.Progress.Failed }
        if (end is Flows.Progress.Failed) error(end.message)
    }

    private const val TAG = "kinfold-test"

    /** Long enough for the SOS to send updates as the phone walks: one every 15 seconds. */
    private const val SOS_TEST_MS = 40_000L
}
