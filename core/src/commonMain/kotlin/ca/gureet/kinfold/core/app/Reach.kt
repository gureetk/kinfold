// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.app

import ca.gureet.kinfold.core.ProtocolException
import ca.gureet.kinfold.core.client.ApiException
import ca.gureet.kinfold.core.client.ClientException
import ca.gureet.kinfold.core.client.StreamChange
import ca.gureet.kinfold.core.client.monotonicMillis
import ca.gureet.kinfold.core.client.wallMillis
import kotlin.concurrent.Volatile

/** Why the phone can't reach its server, as [Reach] tells it. */
enum class ReachTrouble {
    /** No answer: the phone's connection, a VPN on the way, or the server itself is down. */
    NO_ANSWER,

    /** The server answers but can't serve: 503 while its clock isn't synchronized (API.md §2), or an answer that doesn't check out. */
    NOT_SERVING,

    /** The server answers but won't let this phone in, as after its operator removed the device (API.md §16). */
    TURNED_AWAY,

    /** This app is too old for the server (API.md §1: 426, or the stream's 4426). */
    TOO_OLD,
}

/** The warning both apps show at the top of the home screen, in the same words. [sinceMs] is on the phone's clock. */
class ReachWarning(val trouble: ReachTrouble, val sinceMs: Long, val title: String, val text: String)

/**
 * Whether this phone can reach its server, so that every phone warns when it can't. The stream's
 * changes come through [FamilyEvents]; the app adds each failed start of its client ([failed]) and
 * says when it stops trying on purpose ([idle]).
 *
 * A warning waits until the phone has failed for [WARN_AFTER_MS], since the stream drops for a
 * moment when the phone changes networks or the server restarts. An app too old for its server
 * hears so at once. After the app stops trying there is no warning until a try fails again; that
 * one counts from the first failure, so a phone put away while its server was down says so as soon
 * as it tries again, and says since when.
 */
class Reach internal constructor(
    private val timeOfDay: (Long) -> String,
    private val elapsedMs: () -> Long,
    private val wallMs: () -> Long,
) {
    constructor(timeOfDay: (Long) -> String) : this(timeOfDay, ::monotonicMillis, ::wallMillis)

    private class Down(val atElapsed: Long, val atWall: Long, val trouble: ReachTrouble, val trying: Boolean)

    @Volatile
    private var down: Down? = null

    /** The stream opened, ended or stopped (API.md §7). */
    fun stream(change: StreamChange) {
        when (change) {
            is StreamChange.Connected -> down = null
            is StreamChange.Disconnected -> when {
                // The server answered, and asks the phone to wait: it is there.
                change.refused == 429 || change.code == RATE_LIMITED -> {}
                change.refused == 401 || change.refused == 403 -> failed(ReachTrouble.TURNED_AWAY)
                change.refused != 0 -> failed(ReachTrouble.NOT_SERVING)
                else -> failed(ReachTrouble.NO_ANSWER)
            }
            is StreamChange.Stopped -> if (change.code == TOO_OLD) failed(ReachTrouble.TOO_OLD) else idle()
        }
    }

    /** Starting the client failed with [error]: it checks the server, logs in and catches up first. */
    fun failed(error: Throwable) {
        when {
            error is ApiException && error.status == 429 -> {}
            error is ApiException && error.status == 426 -> failed(ReachTrouble.TOO_OLD)
            error is ApiException && (error.status == 401 || error.status == 403) -> failed(ReachTrouble.TURNED_AWAY)
            error is ApiException -> failed(ReachTrouble.NOT_SERVING)
            // An answer that doesn't parse, or a server whose identity doesn't check out (§13.1).
            error is ClientException || error is ProtocolException -> failed(ReachTrouble.NOT_SERVING)
            else -> failed(ReachTrouble.NO_ANSWER)
        }
    }

    /** The app stopped trying on purpose, as when nothing needs the connection: no warning until a try fails again. */
    fun idle() {
        down = down?.let { Down(it.atElapsed, it.atWall, it.trouble, trying = false) }
    }

    /** The warning to show now, or null. */
    fun warning(): ReachWarning? {
        val d = down ?: return null
        if (!d.trying) return null
        val failingMs = elapsedMs() - d.atElapsed
        if (d.trouble != ReachTrouble.TOO_OLD && failingMs < WARN_AFTER_MS) return null
        val since = since(failingMs, d.atWall)
        val apart = "Until then, your family doesn't get your updates and you don't get theirs. Kinfold keeps trying."
        return when (d.trouble) {
            ReachTrouble.NO_ANSWER -> ReachWarning(
                d.trouble, d.atWall, "Can't reach your server",
                "Kinfold hasn't reached it $since. $apart Check this phone's internet connection, and the VPN if you reach your server through one.",
            )
            ReachTrouble.NOT_SERVING -> ReachWarning(
                d.trouble, d.atWall, "Your server isn't working",
                "It has answered without serving $since, as it does while its clock isn't synchronized. $apart " +
                    "Whoever runs it can see why with the kinfold status command.",
            )
            ReachTrouble.TURNED_AWAY -> ReachWarning(
                d.trouble, d.atWall, "Your server turns this phone away",
                "It has refused this phone $since, as it does once its operator removes a phone. $apart " +
                    "Whoever runs it can check with the kinfold accounts command.",
            )
            ReachTrouble.TOO_OLD -> ReachWarning(
                d.trouble, d.atWall, "Update Kinfold",
                "This version is too old for your server, so your family doesn't get your updates. Install the new version to keep sharing.",
            )
        }
    }

    /** What a screen says while the phone isn't connected and there is no warning yet. */
    val notConnectedText: String
        get() = "Not connected right now. Kinfold keeps trying, and says so on the home screen if it can't reach your server for ${WARN_AFTER_MS / 60_000} minutes."

    private fun failed(trouble: ReachTrouble) {
        val d = down
        down = if (d == null) Down(elapsedMs(), wallMs(), trouble, trying = true) else Down(d.atElapsed, d.atWall, trouble, trying = true)
    }

    /** "since 3:40 PM" for the last 12 hours, then "for 14 hours" or "for 3 days". */
    private fun since(failingMs: Long, atWall: Long): String = when {
        failingMs < 12 * HOUR -> "since " + timeOfDay(atWall)
        else -> "for " + ServerHealth.span(failingMs)
    }

    companion object {
        /** How long the phone fails to reach its server before it warns. */
        const val WARN_AFTER_MS = 5 * 60_000L

        private const val HOUR = 3_600_000L

        /** The stream's close codes (API.md §7) that tell something here. */
        private const val TOO_OLD = 4426
        private const val RATE_LIMITED = 4429
    }
}
