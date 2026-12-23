// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.ui

import android.app.Activity
import android.app.KeyguardManager
import android.content.Context
import android.graphics.Bitmap
import android.hardware.biometrics.BiometricManager
import android.hardware.biometrics.BiometricPrompt
import android.os.Build
import android.os.CancellationSignal
import android.print.PrintAttributes
import android.print.PrintManager
import android.util.Base64
import android.view.WindowManager
import android.webkit.WebView
import android.webkit.WebViewClient
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.window.DialogWindowProvider
import ca.gureet.kinfold.Kinfold
import ca.gureet.kinfold.core.client.IdentityLockedException
import ca.gureet.kinfold.qr.Qr
import kotlinx.coroutines.suspendCancellableCoroutine
import java.io.ByteArrayOutputStream
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.time.format.FormatStyle
import kotlin.coroutines.resume

/**
 * What stands between a step that moves the account's keys and someone else holding the phone:
 * the phone's own passcode or biometric check (PROTOCOL.md §10.2 and §10.4), and screens that
 * don't go into screenshots or the recent-apps list while they show a code that adds a device.
 */
object Guard {
    enum class Result { PASSED, CANCELLED, NO_LOCK }

    /**
     * Asks for the phone's fingerprint, face or screen lock, as the phone allows. A phone with no
     * screen lock can't do this, and the step waits until it has one.
     */
    suspend fun check(context: Context, title: String, subtitle: String): Result {
        if (!hasLock(context)) return Result.NO_LOCK
        return suspendCancellableCoroutine { cont ->
            val prompt = BiometricPrompt.Builder(context).setTitle(title).setSubtitle(subtitle).allowScreenLock().build()
            val cancel = CancellationSignal()
            cont.invokeOnCancellation { cancel.cancel() }
            prompt.authenticate(
                cancel,
                context.mainExecutor,
                object : BiometricPrompt.AuthenticationCallback() {
                    override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                        if (cont.isActive) cont.resume(Result.PASSED)
                    }

                    // The person cancelled, or tried too often; a single wrong finger only says so on the prompt.
                    override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                        if (cont.isActive) cont.resume(Result.CANCELLED)
                    }
                },
            )
        }
    }

    /** The screen lock as well as biometrics, in the way each Android version offers it. */
    private fun BiometricPrompt.Builder.allowScreenLock(): BiometricPrompt.Builder =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG or BiometricManager.Authenticators.DEVICE_CREDENTIAL)
        } else {
            screenLockOnQ()
        }

    // Android 10 has only this, which Android 11 replaced.
    @Suppress("DEPRECATION")
    private fun BiometricPrompt.Builder.screenLockOnQ(): BiometricPrompt.Builder = setDeviceCredentialAllowed(true)

    /**
     * Whether the phone has a screen lock. A step that uses the account's key needs one: the
     * key's vault asks for it then, with its own prompt (PROTOCOL.md §4.1).
     */
    fun hasLock(context: Context): Boolean = context.getSystemService(KeyguardManager::class.java)?.isDeviceSecure == true

    /** What to tell a person whose phone has no screen lock. */
    const val NO_LOCK_TEXT = "Set a screen lock on this phone first, in the phone's Settings under Security. Then try again."

    /** What to tell the person when the account's key stayed sealed; null when they cancelled the check, which needs no word. */
    fun explain(e: IdentityLockedException): String? = when (e.why) {
        IdentityLockedException.Why.CANCELLED -> null
        IdentityLockedException.Why.NO_LOCK -> NO_LOCK_TEXT
        IdentityLockedException.Why.LOST ->
            "This phone no longer has your account's key: Android deletes it when the screen lock is removed. The phone still sees the family. " +
                "To add a device or make a kit, use another of your phones; replacing the key there gives this one the new key."
        IdentityLockedException.Why.NOT_NOW -> "The check shows only while Kinfold is in front. Open it and try again."
    }

    /**
     * Prints a recovery kit on paper (PROTOCOL.md §10.4) through Android's print dialog. The page is
     * made in memory and goes only to the print service the person picks.
     */
    fun printKit(activity: Activity, code: String, holder: (WebView?) -> Unit) {
        val png = ByteArrayOutputStream().use { out ->
            Qr.bitmap(code, 1024).compress(Bitmap.CompressFormat.PNG, 100, out)
            Base64.encodeToString(out.toByteArray(), Base64.NO_WRAP)
        }
        val made = DateTimeFormatter.ofLocalizedDate(FormatStyle.LONG).format(Instant.ofEpochMilli(Kinfold.now().toLong()).atZone(ZoneId.systemDefault()))
        val html = """
            <!DOCTYPE html><html><head><meta charset="utf-8"><style>
            body { font-family: sans-serif; margin: 2cm; color: #000; }
            h1 { font-size: 22pt; margin: 0 0 4pt 0; }
            img { width: 11cm; height: 11cm; image-rendering: pixelated; margin: 1cm 0; }
            p { font-size: 12pt; line-height: 1.4; max-width: 16cm; }
            </style></head><body>
            <h1>Kinfold recovery kit</h1>
            <p>Made on $made.</p>
            <img src="data:image/png;base64,$png" alt="">
            <p>If you lose your phone, install Kinfold on a new one, choose <b>Use a recovery kit</b> and scan this code.</p>
            <p><b>Keep this paper somewhere safe</b>, as you would a passport. Anyone who has it can add a phone to your
            account, and your family would be told. Don't photograph it or keep a copy on a phone or online.</p>
            <p>Making a new kit, or removing this one in Kinfold, makes this paper stop working.</p>
            </body></html>
        """.trimIndent()
        val web = WebView(activity)
        web.settings.javaScriptEnabled = false
        web.webViewClient = object : WebViewClient() {
            override fun onPageFinished(view: WebView, url: String?) {
                val name = "Kinfold recovery kit"
                activity.getSystemService(PrintManager::class.java)
                    ?.print(name, view.createPrintDocumentAdapter(name), PrintAttributes.Builder().build())
            }
        }
        web.loadDataWithBaseURL(null, html, "text/html", "UTF-8", null)
        holder(web)
    }
}

/** Keeps the screen out of screenshots, screen recordings and the recent-apps list while it is shown. */
@Composable
fun NoScreenshots() {
    val window = (LocalContext.current as? Activity)?.window ?: return
    DisposableEffect(window) {
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        onDispose { window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE) }
    }
}

/**
 * Keeps other apps' windows out of a tap that lets someone in or gives something away, while this
 * is shown: a touch that comes through a window on top of this one does nothing, and from Android
 * 12 on other apps' overlays are hidden. A dialog is a window of its own, so this goes inside its
 * content.
 */
@Composable
fun NoOverlays() {
    val view = LocalView.current
    val window = (view.parent as? DialogWindowProvider)?.window ?: (LocalContext.current as? Activity)?.window
    DisposableEffect(view, window) {
        // The window's own root: Compose's view takes every touch without asking whether it was obscured.
        val root = view.rootView
        root.filterTouchesWhenObscured = true
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) window?.setHideOverlayWindows(true)
        onDispose {
            root.filterTouchesWhenObscured = false
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) window?.setHideOverlayWindows(false)
        }
    }
}
