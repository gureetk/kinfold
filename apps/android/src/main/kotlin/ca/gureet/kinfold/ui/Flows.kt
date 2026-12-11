// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.ui

import ca.gureet.kinfold.Kinfold
import ca.gureet.kinfold.core.app.PostQuantumWords
import ca.gureet.kinfold.core.client.IdentityLockedException
import ca.gureet.kinfold.core.client.Joined
import ca.gureet.kinfold.core.client.PostQuantumRequiredException
import ca.gureet.kinfold.core.client.join
import ca.gureet.kinfold.core.identity.SafetyCode
import ca.gureet.kinfold.core.rendezvous.Invite
import ca.gureet.kinfold.share.Connection
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.launch

/**
 * The ways into a family, which outlive the screen that starts them: setting up from the server's
 * setup code and founding the circle, joining with an invite, adding this phone to an account the
 * person has on another phone, and recovering an account with a recovery kit. Each runs in the
 * app's scope, so turning the phone or leaving the app doesn't stop it.
 */
object Flows {
    sealed interface Progress {
        data object Idle : Progress

        data class Working(val what: String) : Progress

        /** Waiting for the inviter to let this phone in, with the safety code both screens show. */
        data class Waiting(val inviter: String, val safetyCode: String) : Progress

        /** Waiting for the person's other phone to add this one, with the six digits both screens show. */
        data class Comparing(val digits: String) : Progress

        /**
         * Finished; [note] is something the person should read before going on, and [newKey] asks
         * for the offer of a new identity key that follows a recovery (PROTOCOL.md §10.4).
         */
        data class Done(val joined: Joined?, val note: String? = null, val newKey: Boolean = false) : Progress

        data class Failed(val message: String) : Progress
    }

    private val progress = MutableStateFlow<Progress>(Progress.Idle)
    val state: StateFlow<Progress> get() = progress
    private var job: Job? = null

    fun reset() {
        val now = progress.value
        if (now !is Progress.Working && now !is Progress.Waiting && now !is Progress.Comparing) progress.value = Progress.Idle
    }

    /** From the server's setup code (PROTOCOL.md §13.1): the account, then the family's circle. */
    fun setUp(code: String, myName: String, circleName: String) {
        if (job?.isActive == true) return
        progress.value = Progress.Working("Checking your server")
        job = Kinfold.scope.launch {
            try {
                val c = Kinfold.setUp(code)
                Kinfold.log.write("setup", "state" to "done", "server_features" to c.features.size)
                progress.value = Progress.Working("Creating $circleName")
                Kinfold.family.create(c, myName, circleName)
                Connection.kick()
                progress.value = Progress.Done(null)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                Kinfold.log.write("setup", "state" to "failed", "error" to Kinfold.describe(e))
                progress.value = Progress.Failed(explain(e))
            }
        }
    }

    /** Founds a circle on a phone that is set up but in none, as after a setup that stopped half way. */
    fun create(myName: String, circleName: String) {
        if (job?.isActive == true) return
        progress.value = Progress.Working("Creating $circleName")
        job = Kinfold.scope.launch {
            try {
                val c = Kinfold.loadClient() ?: error("this phone isn't set up")
                c.start()
                Kinfold.family.create(c, myName, circleName)
                Connection.kick()
                progress.value = Progress.Done(null)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                Kinfold.log.write("circle", "state" to "failed", "error" to Kinfold.describe(e))
                progress.value = Progress.Failed(explain(e))
            }
        }
    }

    /**
     * Joins with [invite] (PROTOCOL.md §9.2), once the person has seen its terms and agreed. The
     * inviter's phone lets this one in after comparing the safety code shown here.
     */
    fun join(invite: Invite, myName: String) {
        if (job?.isActive == true) return
        progress.value = Progress.Working("Connecting to the family's server")
        job = Kinfold.scope.launch {
            val family = Kinfold.family
            family.joining = true
            try {
                family.setMyName(myName)
                val c = Kinfold.forInvite(invite)
                val code = SafetyCode.code(c.p, c.keys.identityPub, invite.inviterIkPub.toByteArray())
                progress.value = Progress.Waiting(invite.inviterName.ifBlank { "the inviter" }, code)
                val joined = c.join(invite, myName, timeoutMs = JOIN_WAIT_MS)
                Kinfold.log.write("joined", "details_matched" to joined.detailsMatched)
                family.joining = false
                family.started(c)
                Connection.kick()
                progress.value = Progress.Done(joined)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                Kinfold.log.write("join", "state" to "failed", "error" to Kinfold.describe(e))
                progress.value = Progress.Failed(explain(e))
            } finally {
                family.joining = false
            }
        }
    }

    /**
     * Adds this phone to its person's account from the code their other phone shows (PROTOCOL.md
     * §10, direction 1): posts the request, shows the six digits to compare, then waits for the
     * other phone to confirm. The code comes from this app's scanner and nowhere else.
     */
    fun linkThisPhone(code: String) {
        if (job?.isActive == true) return
        progress.value = Progress.Working("Connecting to your server")
        job = Kinfold.scope.launch {
            try {
                val link = Kinfold.startLink(code)
                progress.value = Progress.Comparing(link.code)
                val c = Kinfold.finishLink(link)
                if (c == null) {
                    Kinfold.log.write("add_device", "state" to "not_confirmed")
                    progress.value = Progress.Failed("Your other phone didn't add this one. Show a new code there and try again.")
                    return@launch
                }
                Kinfold.log.write("add_device", "state" to "added", "circles" to c.circles().size)
                Kinfold.family.started(c)
                Connection.kick()
                progress.value = Progress.Done(null)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                Kinfold.log.write("add_device", "state" to "failed", "error" to Kinfold.describe(e))
                progress.value = Progress.Failed(explain(e))
            }
        }
    }

    /**
     * Makes this phone the person's from a recovery kit (PROTOCOL.md §10.4), taking out their
     * other phones and tablets if [othersLost]. The kit comes from this app's scanner only, and
     * this phone keeps nothing of it.
     */
    fun recover(code: String, myName: String, othersLost: Boolean) {
        if (job?.isActive == true) return
        progress.value = Progress.Working("Recovering your account")
        job = Kinfold.scope.launch {
            try {
                val r = Kinfold.recover(code, othersLost)
                Kinfold.log.write("recovery", "state" to "recovered", "circles" to r.circles.size, "missed" to r.missed.size, "others_lost" to othersLost)
                val family = Kinfold.family
                family.setMyName(myName)
                family.started(r.client)
                Connection.kick()
                val note = when {
                    r.circles.isEmpty() -> "Your kit couldn't open your family: a newer kit may have replaced it. This phone is set up, and someone in the family can invite you again."
                    r.missed.isNotEmpty() -> "Your kit couldn't open every family you were in. For those, someone there can invite you again."
                    else -> null
                }
                progress.value = Progress.Done(null, note, newKey = r.circles.isNotEmpty())
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                Kinfold.log.write("recovery", "state" to "failed", "error" to Kinfold.describe(e))
                progress.value = Progress.Failed(explain(e))
            }
        }
    }

    fun cancel() {
        job?.cancel()
        progress.value = Progress.Idle
    }

    private fun explain(e: Exception): String {
        val m = e.message ?: ""
        if (e is IdentityLockedException) return Guard.explain(e) ?: "The check was cancelled, so nothing was done."
        // Only a recovery meets it here: a kit can't add a phone without post-quantum encryption where the family requires it, or every device in it uses it (§16.7).
        if (e is PostQuantumRequiredException) return PostQuantumWords.recovery(e.required)
        return when {
            m.contains("declined") -> "The inviter didn't let this phone in."
            m.contains("no answer") -> "Nobody let this phone in in time. Ask for a new invite."
            m.contains("another server") -> "That invite is for another server than the one this phone uses."
            m.contains("ran out") -> "That code has run out. Show a new one on your other phone and scan it again."
            m.contains("didn't answer") -> "Your other phone didn't answer in time. Keep Kinfold open there, show a new code and try again."
            m.contains("isn't a recovery kit") -> "That isn't a Kinfold recovery kit."
            m.contains("doesn't know this kit") -> "That kit no longer works: a newer kit replaced it, or it was removed."
            m.contains("isn't a code for adding") || m.contains("not a phone") -> "That isn't a code for adding a phone. On your other phone, open Your family and choose Add a phone or tablet."
            m.contains("set up already") -> "This phone is set up already."
            e is java.io.IOException || e::class.simpleName == "TransportException" -> "Couldn't reach the family's server. Check the connection and try again."
            else -> "That didn't work: " + Kinfold.describe(e)
        }
    }

    /** How long a join waits for the inviter's phone. */
    private const val JOIN_WAIT_MS = 15 * 60_000L
}
