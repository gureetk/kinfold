// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.share

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.media.AudioAttributes
import android.media.RingtoneManager
import ca.gureet.kinfold.R
import ca.gureet.kinfold.core.app.Alert
import ca.gureet.kinfold.core.app.AlertKind
import ca.gureet.kinfold.core.app.JoinWords
import ca.gureet.kinfold.core.app.Precision
import ca.gureet.kinfold.ui.MainActivity

/**
 * The notification the foreground service needs, which also tells the person how their location is
 * being shared, or that Kinfold only stays connected; SOS alerts, which sound as an alarm; check-ins, low batteries and a
 * share link's first view; the
 * alerts that a family member's phone has gone quiet; and the notice that someone is asking to join.
 */
object Notifications {
    const val SHARING = "sharing"
    const val ALERTS = "alerts"
    const val JOINS = "joins"
    const val SOS = "sos"
    const val UPDATES = "updates"
    const val CHAT = "chat"
    const val CONNECTED = "connected"
    const val SHARING_ID = 1
    private const val JOIN_ID = 2
    private const val FAMILY_ID = 3
    const val CONNECTED_ID = 4

    /** What tapping a notification opens: the alerts list, or the chat. */
    const val OPEN = "open"
    const val OPEN_ALERTS = "alerts"
    const val OPEN_CHAT = "chat"
    const val OPEN_DRIVES = "drives"
    const val OPEN_WALK = "walk"
    const val OPEN_CRASH = "crash"
    const val OPEN_FAMILY = "family"

    /** The home-screen widget's own taps, the app as it was and the check-in dialog; an ask to check in opens the dialog too. */
    const val OPEN_HOME = "home"
    const val OPEN_CHECKIN = "checkin"

    fun channels(context: Context) {
        val nm = context.getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(NotificationChannel(SHARING, "Sharing your location", NotificationManager.IMPORTANCE_LOW))
        nm.createNotificationChannel(NotificationChannel(ALERTS, "Alerts about your family", NotificationManager.IMPORTANCE_HIGH))
        nm.createNotificationChannel(NotificationChannel(JOINS, "People asking to join", NotificationManager.IMPORTANCE_DEFAULT))
        // An SOS sounds as an alarm, so it is heard on a phone set to vibrate, and Do Not Disturb
        // lets it through wherever it lets alarms through (by default it does).
        nm.createNotificationChannel(
            NotificationChannel(SOS, "SOS from your family", NotificationManager.IMPORTANCE_HIGH).apply {
                description = "When someone in your family asks for help. Sounds like an alarm."
                setSound(
                    RingtoneManager.getDefaultUri(RingtoneManager.TYPE_ALARM),
                    AudioAttributes.Builder().setUsage(AudioAttributes.USAGE_ALARM).setContentType(AudioAttributes.CONTENT_TYPE_SONIFICATION).build(),
                )
                enableVibration(true)
                vibrationPattern = longArrayOf(0, 800, 400, 800, 400, 800)
                setBypassDnd(true)
                lockscreenVisibility = Notification.VISIBILITY_PRIVATE
            },
        )
        nm.createNotificationChannel(NotificationChannel(UPDATES, "Check-ins, low batteries and share links", NotificationManager.IMPORTANCE_DEFAULT))
        nm.createNotificationChannel(NotificationChannel(CHAT, "Messages from your family", NotificationManager.IMPORTANCE_DEFAULT))
        nm.createNotificationChannel(
            NotificationChannel(CONNECTED, "Staying connected", NotificationManager.IMPORTANCE_LOW).apply {
                description = "While you don't share your location, but chose to hear from your family at once."
            },
        )
    }

    /** Whether an SOS can sound while Do Not Disturb is on: the person allowed the channel to, or Do Not Disturb lets alarms through. */
    fun sosBreaksThrough(context: Context): Boolean {
        val nm = context.getSystemService(NotificationManager::class.java)
        val channel = nm.getNotificationChannel(SOS) ?: return false
        if (channel.importance < NotificationManager.IMPORTANCE_HIGH) return false
        if (channel.canBypassDnd()) return true
        return runCatching { nm.notificationPolicy.priorityCategories and NotificationManager.Policy.PRIORITY_CATEGORY_ALARMS != 0 }.getOrDefault(false)
    }

    /** The service shares where the phone is; [blind] while Android doesn't let it find that. */
    fun sharing(context: Context, circle: String?, precision: Precision, sos: Boolean, blind: Boolean, text: String): Notification {
        val with = if (circle != null) " with $circle" else ""
        val title = when {
            blind -> if (sos) "SOS is on, but Kinfold can't see where you are" else "Kinfold can't see where you are"
            sos -> "SOS is on: sharing your exact location$with"
            precision == Precision.PAUSED -> "Your location is paused"
            precision == Precision.APPROX -> "Sharing an approximate location$with"
            else -> "Sharing your location$with"
        }
        return service(context, SHARING, title, if (blind) "Tap, then open Sharing health to allow it." else text)
    }

    /** The service only stays to tell the family that an SOS ended. */
    fun telling(context: Context, up: Boolean): Notification =
        service(context, SHARING, "Telling your family that your SOS ended", if (up) "Connected" else "Waiting for a connection to your server")

    /** The service only keeps the connection, for someone who doesn't share: it says that their location goes nowhere. */
    fun connected(context: Context, circle: String?, up: Boolean): Notification =
        service(context, CONNECTED, (if (up) "Connected to " else "Connecting to ") + (circle ?: "your family"), "Your location isn't shared.")

    private fun service(context: Context, channel: String, title: String, text: String): Notification =
        Notification.Builder(context, channel)
            .setSmallIcon(R.drawable.ic_notification)
            .setContentTitle(title)
            .setContentText(text)
            .setOngoing(true)
            .setContentIntent(openApp(context))
            .build()

    /**
     * An alert about the family: an SOS on the alarm channel, everything else on the quieter one.
     * Alerts with the same [Alert.tag] replace each other, so an SOS's end takes its place. A
     * [quiet] one makes no sound where it replaces another.
     */
    fun family(context: Context, alert: Alert, quiet: Boolean = false) {
        if (alert.kind == AlertKind.CHAT) return chat(context, alert, quiet)
        // A safe walk running late is as pressing as an SOS: it comes on the same channel.
        val sos = alert.kind == AlertKind.SOS || alert.kind == AlertKind.WALK_LATE || alert.kind == AlertKind.WALK_CHECK || alert.kind == AlertKind.CRASH_CHECK
        val n = Notification.Builder(context, if (sos) SOS else UPDATES)
            .setSmallIcon(R.drawable.ic_notification)
            .setContentTitle(alert.title)
            .setContentText(alert.text)
            .setStyle(Notification.BigTextStyle().bigText(alert.text))
            .setCategory(if (sos) Notification.CATEGORY_ALARM else Notification.CATEGORY_STATUS)
            .setWhen(alert.at)
            .setShowWhen(true)
            .setAutoCancel(true)
            .setContentIntent(
                when (alert.kind) {
                    in DRIVING -> open(context, OPEN_DRIVES, 3)
                    in WALKS -> open(context, OPEN_WALK, 4)
                    // The countdown shows over whatever screen the app opens on.
                    AlertKind.CRASH_CHECK -> open(context, OPEN_CRASH, 5)
                    // An ask to check in opens the Check in dialog, which sends nothing until the person does (§8.2).
                    AlertKind.CHECK_IN_ASK -> open(context, OPEN_CHECKIN, 6)
                    // Where the person takes out a device they don't know.
                    AlertKind.MY_DEVICE -> open(context, OPEN_FAMILY, 7)
                    else -> openAlerts(context)
                },
            )
            .lockScreen(context, if (sos) SOS else UPDATES, alert.kind.plainTitle, alert.kind.plainText)
            .build()
        context.getSystemService(NotificationManager::class.java).notify(alert.tag, FAMILY_ID, n)
    }

    /** A message in the family's chat, one notification for each person, which their next message replaces. */
    private fun chat(context: Context, alert: Alert, quiet: Boolean) {
        val n = Notification.Builder(context, CHAT)
            .setSmallIcon(R.drawable.ic_notification)
            .setContentTitle(alert.title)
            .setContentText(alert.text)
            .setStyle(Notification.BigTextStyle().bigText(alert.text))
            .setCategory(Notification.CATEGORY_MESSAGE)
            .setOnlyAlertOnce(quiet)
            .setWhen(alert.at)
            .setShowWhen(true)
            .setAutoCancel(true)
            .setContentIntent(open(context, OPEN_CHAT, 2))
            .lockScreen(context, CHAT, alert.kind.plainTitle, alert.kind.plainText)
            .build()
        context.getSystemService(NotificationManager::class.java).notify(alert.tag, FAMILY_ID, n)
    }

    /** A family member's phone has been quiet for a while (PROTOCOL.md §14.1); [id] keeps one per phone. */
    fun alert(context: Context, id: Int, title: String, text: String) {
        val n = Notification.Builder(context, ALERTS)
            .setSmallIcon(R.drawable.ic_notification)
            .setContentTitle(title)
            .setContentText(text)
            .setStyle(Notification.BigTextStyle().bigText(text))
            .setCategory(Notification.CATEGORY_STATUS)
            .setAutoCancel(true)
            .setContentIntent(openApp(context))
            .lockScreen(context, ALERTS, AlertKind.SILENCE.plainTitle, AlertKind.SILENCE.plainText)
            .build()
        context.getSystemService(NotificationManager::class.java).notify(id, n)
    }

    fun joinRequest(context: Context, name: String) {
        val n = Notification.Builder(context, JOINS)
            .setSmallIcon(R.drawable.ic_notification)
            .setContentTitle(JoinWords.title(name))
            .setContentText(JoinWords.TEXT)
            .setAutoCancel(true)
            .setContentIntent(openApp(context))
            .lockScreen(context, JOINS, JoinWords.title(JoinWords.SOMEONE), "Open Kinfold to see more.")
            .build()
        context.getSystemService(NotificationManager::class.java).notify(JOIN_ID, n)
    }

    /**
     * What a lock screen that hides sensitive content shows instead (Android's own setting): only
     * what happened, with no name, place or note. The person's choice in Kinfold to hide them
     * everywhere, on a watch or a car's display too, is the core's (`Family.setHideNames`).
     */
    private fun Notification.Builder.lockScreen(context: Context, channel: String, title: String, text: String): Notification.Builder =
        setVisibility(Notification.VISIBILITY_PRIVATE).setPublicVersion(
            Notification.Builder(context, channel)
                .setSmallIcon(R.drawable.ic_notification)
                .setContentTitle(title)
                .setContentText(text)
                .build(),
        )

    fun clearJoinRequest(context: Context) {
        context.getSystemService(NotificationManager::class.java).cancel(JOIN_ID)
    }

    private fun openApp(context: Context): PendingIntent =
        PendingIntent.getActivity(
            context,
            0,
            Intent(context, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP),
            PendingIntent.FLAG_IMMUTABLE,
        )

    private fun openAlerts(context: Context): PendingIntent = open(context, OPEN_ALERTS, 1)

    /** Alerts about driving, which open the drives. */
    private val DRIVING = setOf(AlertKind.SPEED, AlertKind.PHONE_USE, AlertKind.DRIVE_TOLD)

    /** Alerts about safe walks, which open the walk screen. */
    private val WALKS = setOf(AlertKind.WALK, AlertKind.WALK_END, AlertKind.WALK_LATE, AlertKind.WALK_CHECK)

    private fun open(context: Context, what: String, code: Int): PendingIntent =
        PendingIntent.getActivity(
            context,
            code,
            Intent(context, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP).putExtra(OPEN, what),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
}
