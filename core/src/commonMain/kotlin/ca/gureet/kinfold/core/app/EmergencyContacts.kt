// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.app

import ca.gureet.kinfold.core.payload.Json
import ca.gureet.kinfold.core.payload.PlainText
import kotlin.concurrent.Volatile

/** Someone outside the family to reach in an emergency: a name and a phone number as the person entered or picked it. */
data class EmergencyContact(val name: String, val number: String)

/**
 * Emergency contacts (plan Phase 3): people outside the family, such as a neighbour or a friend,
 * whom the SOS screen offers to text where the person is, all at once, and to call. Kinfold never
 * sends them anything itself: the text opens in the phone's messaging app, filled in, for the
 * person to send (plan: auto-sent texts need sensitive permissions and store review). The list
 * stays on this phone, in the sealed `app-contacts` file, and never reaches the family's server or
 * the log.
 */
class EmergencyContacts internal constructor(private val f: Family) {
    @Volatile
    private var list = emptyList<EmergencyContact>()
    private val lock = f.records(FILE) { list = decode(f.host.storage.read(FILE)) }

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

        internal fun encode(list: List<EmergencyContact>): ByteArray = Json.Obj(
            linkedMapOf(
                "v" to Json.Num(1),
                "contacts" to Json.Arr(list.map { Json.Arr(listOf(Json.Str(it.name), Json.Str(it.number))) }),
            ),
        ).encode()

        internal fun decode(data: ByteArray?): List<EmergencyContact> {
            val o = data?.let { Json.parseObject(it, Json.Limits.MESSAGE) } ?: return emptyList()
            return (o["contacts"] as? Json.Arr)?.items?.mapNotNull { j ->
                val a = (j as? Json.Arr)?.items ?: return@mapNotNull null
                val name = (a.getOrNull(0) as? Json.Str)?.value?.let(::cleanName) ?: return@mapNotNull null
                val number = (a.getOrNull(1) as? Json.Str)?.value?.let(::cleanNumber) ?: return@mapNotNull null
                EmergencyContact(name, number)
            }?.take(MAX) ?: emptyList()
        }
    }
}
