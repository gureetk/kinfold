// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.app

import ca.gureet.kinfold.core.client.ApiException
import ca.gureet.kinfold.core.client.ClientException
import ca.gureet.kinfold.core.client.JoinException
import ca.gureet.kinfold.core.client.KitException
import ca.gureet.kinfold.core.client.KitMovedException
import ca.gureet.kinfold.core.client.LinkException
import ca.gureet.kinfold.core.client.PostQuantumLostException
import ca.gureet.kinfold.core.client.PostQuantumRequiredException
import ca.gureet.kinfold.core.client.TransportException
import ca.gureet.kinfold.core.client.WaitingException
import ca.gureet.kinfold.core.server.ServerException

/** This phone is somebody's already, so it can't be set up, added or recovered on. */
class SetUpAlreadyException : IllegalStateException("this phone is set up already")

/**
 * What both apps say when something the person did failed. Which words follows from the failure's
 * type and reason, never from its message, which is for the log.
 *
 * A check of the passcode or fingerprint that didn't pass
 * ([ca.gureet.kinfold.core.client.IdentityLockedException]) is for the app to explain first, since
 * what to do about it differs between the phones.
 */
object FailureWords {
    /** When there is nothing better to say. */
    const val TRY_AGAIN = "That didn't work. Check the connection and try again."

    const val NO_SERVER = "Couldn't reach the family's server. Check the connection and try again."

    /** [otherwise] takes the place of the words for a lost connection and of those for a failure nothing better is known of. */
    fun of(e: Throwable, otherwise: String? = null): String = when (e) {
        is JoinException -> join(e.why)
        is LinkException -> link(e.why)
        is KitException -> kit(e.why)
        is KitMovedException -> KitWords.MOVED
        is SetUpAlreadyException -> "This phone is set up already."
        is WaitingException -> WaitWords.NOT_YET
        is PostQuantumRequiredException -> PostQuantumWords.refused(e.canAllow, e.required)
        // Its message is written for the person, and says what to do instead.
        is PostQuantumLostException -> e.message ?: TRY_AGAIN
        is ServerException -> "What answers at the server's address isn't your family's server, so this phone didn't go on. Ask whoever runs the server."
        is TransportException -> otherwise ?: NO_SERVER
        is ApiException -> when {
            e.status == 429 -> "The server asks this phone to wait. Try again in a few minutes."
            e.refused -> "The family's server didn't allow that (${e.error})."
            else -> "The family's server has a problem right now. Try again in a few minutes."
        }
        is ClientException -> "That didn't work: ${e.message}."
        else -> otherwise ?: TRY_AGAIN
    }

    /** When what didn't work was saving a choice or something the person typed. */
    const val NOT_SAVED = "Not saved. Check the connection and try again."

    fun join(why: JoinException.Why): String = when (why) {
        JoinException.Why.OTHER_SERVER -> "That invite is for another server than the one this phone uses."
        JoinException.Why.NO_ANSWER -> "Nobody let this phone in in time. Ask for a new invite."
        JoinException.Why.DECLINED -> "The inviter didn't let this phone in."
        JoinException.Why.NO_WELCOME -> "The inviter let this phone in, but it hasn't heard from their phone since. Ask them to open Kinfold, and for a new invite if that doesn't help."
    }

    fun link(why: LinkException.Why): String = when (why) {
        LinkException.Why.NOT_A_CODE -> "That can't be read as a code for adding a device. Show a new one and scan it again."
        LinkException.Why.ADDS_A_PHONE -> "That code adds a phone or tablet. Scan it with the new phone instead."
        LinkException.Why.ADDS_NO_PHONE ->
            "That code is for adding a browser or Home Assistant. On your other phone, open Your family and choose Add a phone or tablet."
        LinkException.Why.OTHER_SERVER -> "That code is for another Kinfold server than your family's."
        LinkException.Why.RAN_OUT -> "That code has run out. Show a new one and scan it again."
        LinkException.Why.LASTS_TOO_LONG -> "That code says it lasts longer than a code can. Show a new one and scan it again."
        LinkException.Why.ANSWERED_BEFORE -> "Another phone answered that code first. Show a new one and scan it again."
        LinkException.Why.NO_ANSWER -> "Your other phone didn't answer in time. Keep Kinfold open there, show a new code and try again."
        LinkException.Why.DOES_NOT_CHECK_OUT -> "What the other device sent doesn't check out, so nothing was added. Show a new code and try again."
        LinkException.Why.IS_A_BROWSER -> "That's a web browser, not Home Assistant. Start again and choose a web browser."
        LinkException.Why.IS_HOME_ASSISTANT -> "That's Home Assistant, not a web browser. Start again and choose Home Assistant."
        LinkException.Why.SERVER_TAKES_NO_HOME_ASSISTANT -> "Your family's server doesn't take Home Assistant. Whoever runs it can turn that on."
        LinkException.Why.FAMILY_ALLOWS_NO_HOME_ASSISTANT -> "Your family doesn't allow Home Assistant yet. An admin turns it on in Your family."
        LinkException.Why.FAMILY_ALLOWS_NO_BROWSERS -> "Your family doesn't allow web browsers yet. An admin turns them on in Your family."
    }

    fun kit(why: KitException.Why): String = when (why) {
        KitException.Why.NOT_A_KIT -> "That isn't a Kinfold recovery kit."
        KitException.Why.NOT_KNOWN -> "That kit no longer works: a newer kit replaced it, or it was removed."
    }
}
