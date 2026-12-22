// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.payload

/**
 * How a receiving device counts the times in an envelope it accepted (PROTOCOL.md §8.2 *Times that
 * lie ahead*). Nothing a phone says happened can have happened after it said so, nor after the
 * receiver heard it. Receivers keep a person's newest report, so one time far ahead, from a stolen
 * device or a clock that was wrong, would otherwise stay the newest until real time caught up.
 *
 * The times are lowered and the message still counts: an SOS from a phone whose clock is wrong is
 * an SOS.
 */
class ReportTimes private constructor(
    /** The payload with its times lowered; the very same one when none had to be. */
    val payload: Json.Obj,
    /** When the envelope counts as sent: at `sent_at`, or as it came if that lies ahead. */
    val sentAt: ULong,
    /** When the server had it: at `received_at`, the server's word, or as it came if that lies ahead. */
    val receivedAt: ULong,
) {
    companion object {
        /**
         * Counts the times of [payload], from an envelope with [sentAt] that the server says it
         * stored at [receivedAt], by the receiver's trusted time [now].
         *
         * [sentAt] ahead of [now] by some time counts as [now]. A `ts` later than [sentAt] counts as
         * [sentAt], and is then lowered by that same time. Every other time in the payload that says
         * when something happened or will happen goes down by as much as `ts` did, so that a walk
         * stays as long as it was and a drive ends after it began: the fixes in `prev`, a walk's
         * `until` and a drive's `start`. Times that are plans by the clock on the wall, as a
         * `pause_req` has, stay as sent.
         */
        fun count(payload: Json.Obj, sentAt: ULong, receivedAt: ULong, now: ULong): ReportTimes {
            val ahead = if (sentAt > now) (sentAt - now).toLong() else 0L
            val ts = payload.long("ts")
            val by = if (ts == null) 0L else ahead + (ts - sentAt.toLong()).coerceAtLeast(0)
            return ReportTimes(if (by == 0L) payload else lowered(payload, by), minOf(sentAt, now), minOf(receivedAt, now))
        }

        private fun lowered(payload: Json.Obj, by: Long): Json.Obj {
            fun less(j: Json?): Json? = if (j is Json.Num) Json.Num(j.value - by) else j
            val fields = LinkedHashMap(payload.fields)
            fun lower(name: String) {
                less(fields[name])?.let { fields[name] = it }
            }
            lower("ts")
            when (payload.string("t")) {
                "loc" -> (fields["prev"] as? Json.Arr)?.let { prev ->
                    fields["prev"] = Json.Arr(
                        prev.items.map { p -> if (p is Json.Arr && p.items.isNotEmpty()) Json.Arr(listOf(less(p.items[0])!!) + p.items.drop(1)) else p },
                    )
                }
                "walk" -> lower("until")
                "evt" -> if (payload.string("k") == "drive_end") lower("start")
            }
            return Json.Obj(fields)
        }
    }
}
