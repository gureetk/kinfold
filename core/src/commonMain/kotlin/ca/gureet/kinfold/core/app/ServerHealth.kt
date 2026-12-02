// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.app

import ca.gureet.kinfold.core.client.ServerStatus

/**
 * The server's health (API.md §4) in words, as both apps show it to the server's operators: how
 * long it has run, its clock, its free disk and its last backup, with what needs looking at marked.
 */
object ServerHealth {
    /** One line: [warn] marks one to look into. */
    class Line(val label: String, val value: String, val warn: Boolean)

    /** Less free disk than this is marked. */
    const val LOW_DISK = 1_000_000_000L

    /** A last backup older than this is marked: the nightly backup (`server/deploy`) has missed a night. */
    const val BACKUP_DUE_MS = 36 * 3_600_000L

    /** [status] as lines, at [nowMs] on the server's clock (the client's trusted time). */
    fun lines(status: ServerStatus, nowMs: Long): List<Line> = buildList {
        add(Line("Running for", status.uptimeMs?.let { span(it) } ?: "Unknown", warn = false))
        val clock = when (status.clockSynced) {
            true -> "Synchronized"
            false -> "Not synchronized"
            null -> "Unknown"
        }
        add(Line("Clock", clock, warn = status.clockSynced == false))
        val free = status.freeDisk
        add(Line("Free disk", free?.let { size(it) } ?: "Unknown", warn = free != null && free < LOW_DISK))
        val backup = status.lastBackupAt?.toLong()
        val backupAge = backup?.let { maxOf(0L, nowMs - it) }
        add(
            Line(
                "Last backup",
                when {
                    backupAge == null -> "None yet"
                    backupAge < MINUTE -> "Just now"
                    else -> span(backupAge) + " ago"
                },
                warn = backupAge == null || backupAge > BACKUP_DUE_MS,
            ),
        )
        if (status.repair == true) add(Line("Repair mode", "On, while phones restore what the backup lacked", warn = true))
    }

    /** [ms] in the largest unit that fits, for the last two of it: "12 minutes", "30 hours", "3 days". */
    fun span(ms: Long): String = when {
        ms < HOUR -> count(maxOf(1, ms / MINUTE), "minute")
        ms < 2 * DAY -> count(ms / HOUR, "hour")
        else -> count(ms / DAY, "day")
    }

    /** [bytes] in decimal units, as `kinfold status` gives them: "850 MB", "12.3 GB". */
    fun size(bytes: Long): String = when {
        bytes < 1_000_000_000L -> "${bytes / 1_000_000} MB"
        else -> {
            val tenths = (bytes + 50_000_000) / 100_000_000
            "${tenths / 10}.${tenths % 10} GB"
        }
    }

    private fun count(n: Long, unit: String): String = if (n == 1L) "1 $unit" else "$n ${unit}s"

    private const val MINUTE = 60_000L
    private const val HOUR = 3_600_000L
    private const val DAY = 86_400_000L
}
