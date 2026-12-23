// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.app

import ca.gureet.kinfold.core.payload.Json
import ca.gureet.kinfold.core.payload.PlainText
import kotlin.concurrent.Volatile

/** Someone outside the family to reach in an emergency: a name and a phone number as the person entered or picked it. */
data class EmergencyContact(val name: String, val number: String)

/**
 * Emergency contacts: people outside the family, such as a neighbour or a friend, whom the SOS
 * screen offers to text where the person is, all at once, and to call. Kinfold never sends them
 * anything itself: the text opens in the phone's messaging app, filled in, for the person to send
 * (texts that an app sends by itself need sensitive permissions and store review). The list stays
 * on this phone, in the sealed `app-contacts` file, and never reaches the family's server or the
 * log.
 */
class EmergencyContacts internal constructor(private val f: Family) {
    @Volatile
    private var list = emptyList<EmergencyContact>()
    private val lock = f.records(FILE) { list = f.files.read(FILE) { decode(it) } ?: emptyList() }

    /** Adds [name] at [number]; false if either doesn't do, the number is already there, or the list is full. */
    suspend fun add(name: String, number: String): Boolean {
        val n = cleanName(name) ?: return false
        val num = cleanNumber(number) ?: return false
        val added = lock.withLock {
            if (list.size >= MAX || list.any { digits(it.number) == digits(num) }) return@withLock false
            list = list + EmergencyContact(n, num)
            save()
            true
        }
        if (!added) return false
        f.log("contacts", "state" to "added", "count" to list.size)
        f.refresh()
        return true
    }

    /** Removes [contact]. */
    suspend fun remove(contact: EmergencyContact) {
        lock.withLock {
            list = list.filterNot { it == contact }
            save()
        }
        f.log("contacts", "state" to "removed", "count" to list.size)
        f.refresh()
    }

    /** The contacts, in the order they were added. */
    internal fun shown(): List<EmergencyContact> = list

    private fun save() {
        f.host.storage.write(FILE, encode(list))
    }

    companion object {
        const val FILE = "app-contacts"
        const val MAX = 5
        const val MAX_NAME = 60

        /** [s] as [PlainText.line], at most [MAX_NAME] characters; null if nothing is left. */
        fun cleanName(s: String): String? = PlainText.line(s, MAX_NAME)

        /**
         * A phone number as a dialer and a messaging app take it: a leading `+` if there was one,
         * then its digits, which spaces, dashes, dots and brackets only separated. Null if anything
         * else is in it, or it has fewer than 3 digits or more than 15 (ITU-T E.164).
         */
        fun cleanNumber(s: String): String? {
            val t = s.trim()
            val plus = t.startsWith("+")
            val rest = if (plus) t.substring(1) else t
            if (rest.any { !it.isDigit() && it !in " -.() " }) return null
            val d = rest.filter { it in '0'..'9' }
            if (d.length !in 3..15) return null
            return (if (plus) "+" else "") + d
        }

        private fun digits(s: String) = s.filter { it in '0'..'9' }

        internal fun encode(list: List<EmergencyContact>): ByteArray = record {
            "v" set 1
            "contacts" set Json.Arr(
                list.map {
                    record {
                        "name" set it.name
                        "number" set it.number
                    }
                },
            )
        }.encode()

        internal fun decode(data: ByteArray): List<EmergencyContact>? {
            val o = Json.parseObject(data, Json.Limits.MESSAGE) ?: return null
            return ArrayList<EmergencyContact>().also { list ->
                o["contacts"].recordsInto(list) { c ->
                    val name = c["name"].str?.let(::cleanName)
                    val number = c["number"].str?.let(::cleanNumber)
                    if (name == null || number == null) null else EmergencyContact(name, number)
                }
            }.take(MAX)
        }
    }
}
