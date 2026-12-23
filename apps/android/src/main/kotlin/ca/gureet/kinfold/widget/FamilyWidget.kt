// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.widget

import android.app.PendingIntent
import android.appwidget.AppWidgetManager
import android.appwidget.AppWidgetProvider
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.text.format.DateUtils
import android.view.View
import android.widget.FrameLayout
import android.widget.RemoteViews
import ca.gureet.kinfold.Kinfold
import ca.gureet.kinfold.R
import ca.gureet.kinfold.core.app.Widget
import ca.gureet.kinfold.share.Notifications
import ca.gureet.kinfold.ui.MainActivity
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeoutOrNull
import java.text.DateFormat

/**
 * The home-screen widget: the family at a glance, as the core words it ([Widget]), and Check in.
 * The app redraws it whenever what it shows changes ([watch]); the launcher asks only when the
 * widget is placed, resized or the phone restarts. Times are shown as times of day, not "5 min
 * ago", so that a widget nobody redraws is still right about when.
 */
class FamilyWidget : AppWidgetProvider() {
    override fun onUpdate(context: Context, manager: AppWidgetManager, ids: IntArray) {
        if (Kinfold.keysGone) return
        draw(context, manager, ids, Widget.of(Kinfold.family.ui.value))
        // The process may have started for this alone: read the family from the phone, then draw again.
        val done = goAsync()
        Kinfold.scope.launch {
            try {
                withTimeoutOrNull(READ_MS) {
                    Kinfold.loadClient()
                    Kinfold.family.refresh()
                }
                draw(context, manager, ids, Widget.of(Kinfold.family.ui.value))
            } catch (e: Exception) {
                Kinfold.log.write("failed", "what" to "drawing the widget", "error" to Kinfold.describe(e))
            } finally {
                done.finish()
            }
        }
    }

    companion object {
        // A receiver has about ten seconds in all.
        private const val READ_MS = 8_000L

        private val ROWS = intArrayOf(R.id.row0, R.id.row1, R.id.row2, R.id.row3)
        private val BADGES = intArrayOf(R.id.badge0, R.id.badge1, R.id.badge2, R.id.badge3)
        private val NAMES = intArrayOf(R.id.name0, R.id.name1, R.id.name2, R.id.name3)
        private val WHERES = intArrayOf(R.id.where0, R.id.where1, R.id.where2, R.id.where3)
        private val TIMES = intArrayOf(R.id.time0, R.id.time1, R.id.time2, R.id.time3)

        /** Keeps every placed widget current from the app's start on. */
        fun watch(context: Context) {
            Kinfold.scope.launch {
                Kinfold.family.ui.map { Widget.of(it) }.distinctUntilChanged().collect { view ->
                    val manager = AppWidgetManager.getInstance(context) ?: return@collect
                    val ids = manager.getAppWidgetIds(ComponentName(context, FamilyWidget::class.java))
                    if (ids.isNotEmpty()) draw(context, manager, ids, view)
                }
            }
        }

        /**
         * For the emulator test: the widget as a launcher would draw it now, inflated here as the
         * launcher would; how many people it shows and whether it offers Check in. On the main thread.
         */
        internal fun drawnHere(context: Context): Pair<Int, Boolean> {
            val drawn = views(context, Widget.of(Kinfold.family.ui.value)).apply(context, FrameLayout(context))
            return ROWS.count { drawn.findViewById<View>(it).visibility == View.VISIBLE } to
                (drawn.findViewById<View>(R.id.checkin).visibility == View.VISIBLE)
        }

        private fun draw(context: Context, manager: AppWidgetManager, ids: IntArray, view: Widget.View) = manager.updateAppWidget(ids, views(context, view))

        private fun views(context: Context, view: Widget.View): RemoteViews {
            val v = RemoteViews(context.packageName, R.layout.widget_family)
            v.setOnClickPendingIntent(R.id.widget, open(context, Notifications.OPEN_HOME, 20))
            if (view.inFamily) {
                v.setViewVisibility(R.id.checkin, View.VISIBLE)
                v.setOnClickPendingIntent(R.id.checkin, open(context, Notifications.OPEN_CHECKIN, 21))
            } else {
                v.setViewVisibility(R.id.checkin, View.GONE)
            }
            v.setViewVisibility(R.id.note, if (view.note != null) View.VISIBLE else View.GONE)
            v.setTextViewText(R.id.note, view.note ?: "")
            val now = System.currentTimeMillis()
            for (i in ROWS.indices) {
                val line = view.lines.getOrNull(i)
                if (line == null) {
                    v.setViewVisibility(ROWS[i], View.GONE)
                    continue
                }
                val time = line.at?.let { DateUtils.formatSameDayTime(it, now, DateFormat.SHORT, DateFormat.SHORT).toString() } ?: ""
                v.setViewVisibility(ROWS[i], View.VISIBLE)
                v.setTextViewText(BADGES[i], line.initials)
                v.setInt(BADGES[i], "setBackgroundResource", if (line.sos) R.drawable.widget_badge_sos else R.drawable.widget_badge)
                v.setTextViewText(NAMES[i], line.name)
                v.setTextViewText(WHERES[i], line.where)
                v.setTextViewText(TIMES[i], time)
                v.setContentDescription(ROWS[i], listOfNotNull(line.name, line.where, time.ifEmpty { null }?.let { "as of $it" }).joinToString(", "))
            }
            v.setViewVisibility(R.id.more, if (view.more > 0) View.VISIBLE else View.GONE)
            v.setTextViewText(R.id.more, if (view.more == 1) "and 1 more" else "and ${view.more} more")
            return v
        }

        /** The app, brought to the front, told what the tap was for (MainActivity reads [Notifications.OPEN]). */
        private fun open(context: Context, what: String, code: Int): PendingIntent =
            PendingIntent.getActivity(
                context,
                code,
                Intent(context, MainActivity::class.java)
                    .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP)
                    .putExtra(Notifications.OPEN, what),
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
            )
    }
}
