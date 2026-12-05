// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.store

import android.app.Activity
import android.app.Application
import android.app.KeyguardManager
import android.hardware.biometrics.BiometricManager
import android.hardware.biometrics.BiometricPrompt
import android.os.Build
import android.os.Bundle
import android.os.CancellationSignal
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import android.security.keystore.UserNotAuthenticatedException
import ca.gureet.kinfold.core.client.IdentityLockedException
import ca.gureet.kinfold.core.client.IdentityLockedException.Why
import ca.gureet.kinfold.core.client.IdentityUse
import ca.gureet.kinfold.core.client.IdentityVault
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withContext
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.PublicKey
import java.security.spec.MGF1ParameterSpec
import java.security.spec.X509EncodedKeySpec
import javax.crypto.Cipher
import javax.crypto.spec.OAEPParameterSpec
import javax.crypto.spec.PSource
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException

/**
 * The identity key's vault on Android (PROTOCOL.md §4.1): RSA-OAEP under a key pair in the
 * Keystore, in StrongBox where the phone has one, whose private half works only once the person
 * has passed the fingerprint, face or screen lock: for that one operation on Android 11 and later,
 * and within 15 seconds on Android 10, whose prompt can't offer the screen lock for a single
 * operation. Sealing uses the public half, in Conscrypt, so it asks nobody and works in the
 * background; opening shows the system's prompt over the app, which must be in front.
 *
 * The key needs a screen lock, and so does setting up, joining, being added or recovering (§4.1):
 * the core asks [seal] first and stops if it gives null. Where the lock is removed during such a
 * step, the core keeps the identity key as it keeps the phone's other keys, until there is one
 * again. Android destroys the key if the screen lock is removed, and with it the sealed identity
 * key: [open] then says it's lost. A new fingerprint doesn't.
 *
 * [needsLock] is false only in a test build, which runs in an emulator without a screen lock.
 */
class KeystoreIdentityVault(app: Application, override val needsLock: Boolean = true, private val alias: String = "kinfold-identity") : IdentityVault {
    private val keyguard = app.getSystemService(KeyguardManager::class.java)

    /** The activity in front, which the prompt shows over; null while the app is in the background. */
    @Volatile
    private var front: Activity? = null

    init {
        app.registerActivityLifecycleCallbacks(object : Application.ActivityLifecycleCallbacks {
            override fun onActivityResumed(activity: Activity) {
                front = activity
            }

            override fun onActivityPaused(activity: Activity) {
                if (front === activity) front = null
            }

            override fun onActivityCreated(activity: Activity, savedInstanceState: Bundle?) {}

            override fun onActivityStarted(activity: Activity) {}

            override fun onActivityStopped(activity: Activity) {}

            override fun onActivitySaveInstanceState(activity: Activity, outState: Bundle) {}

            override fun onActivityDestroyed(activity: Activity) {}
        })
    }

    override fun seal(seed: ByteArray): ByteArray? {
        if (keyguard?.isDeviceSecure != true) return null
        val key = publicKey() ?: return null
        val c = Cipher.getInstance(TRANSFORMATION, SOFTWARE)
        c.init(Cipher.ENCRYPT_MODE, key, OAEP)
        return byteArrayOf(FORMAT) + c.doFinal(seed)
    }

    override suspend fun open(sealed: ByteArray, use: IdentityUse): ByteArray {
        if (sealed.size < 2 || sealed[0] != FORMAT) throw IdentityLockedException(Why.LOST)
        if (keyguard?.isDeviceSecure != true) throw IdentityLockedException(Why.NO_LOCK)
        val key = privateKey() ?: throw IdentityLockedException(Why.LOST)
        val c = Cipher.getInstance(TRANSFORMATION)
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            initDecrypt(c, key)
            ask(use, c)
            decrypt(c, sealed)
        } else {
            ask(use, null)
            initDecrypt(c, key)
            decrypt(c, sealed)
        }
    }

    private fun initDecrypt(c: Cipher, key: PrivateKey) {
        try {
            c.init(Cipher.DECRYPT_MODE, key, OAEP)
        } catch (_: KeyPermanentlyInvalidatedException) {
            forget()
            throw IdentityLockedException(Why.LOST)
        } catch (_: UserNotAuthenticatedException) {
            // Android 10: the 15 seconds ran out between the prompt and here.
            throw IdentityLockedException(Why.CANCELLED)
        }
    }

    private fun decrypt(c: Cipher, sealed: ByteArray): ByteArray = try {
        c.doFinal(sealed, 1, sealed.size - 1)
    } catch (_: UserNotAuthenticatedException) {
        throw IdentityLockedException(Why.CANCELLED)
    } catch (e: Exception) {
        // Sealed under a key this phone no longer has, as after a restore onto another phone.
        if (e is IdentityLockedException) throw e
        throw IdentityLockedException(Why.LOST)
    }

    /** The system's prompt, over the activity in front, bound to [cipher] where Android allows. */
    private suspend fun ask(use: IdentityUse, cipher: Cipher?) = withContext(Dispatchers.Main) {
        val activity = front ?: throw IdentityLockedException(Why.NOT_NOW)
        suspendCancellableCoroutine { cont ->
            val prompt = BiometricPrompt.Builder(activity).setTitle(title(use)).setSubtitle("Your account's key is needed").allowScreenLock().build()
            val cancel = CancellationSignal()
            cont.invokeOnCancellation { cancel.cancel() }
            val callback = object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    if (cont.isActive) cont.resume(Unit)
                }

                // The person cancelled, or tried too often; a single wrong finger only says so on the prompt.
                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    val why = if (errorCode == BiometricPrompt.BIOMETRIC_ERROR_NO_DEVICE_CREDENTIAL) Why.NO_LOCK else Why.CANCELLED
                    if (cont.isActive) cont.resumeWithException(IdentityLockedException(why))
                }
            }
            if (cipher != null && Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                prompt.authenticate(BiometricPrompt.CryptoObject(cipher), cancel, activity.mainExecutor, callback)
            } else {
                prompt.authenticate(cancel, activity.mainExecutor, callback)
            }
        }
    }

    private fun title(use: IdentityUse): String = when (use) {
        IdentityUse.ADD_DEVICE -> "Add a device to your account"
        IdentityUse.RECOVERY_KIT -> "Make a recovery kit"
        IdentityUse.NEW_KEY -> "Replace your account's key"
        IdentityUse.JOIN -> "Join the family"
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

    private fun keyStore(): KeyStore = KeyStore.getInstance(KEYSTORE).apply { load(null) }

    private fun privateKey(): PrivateKey? = keyStore().getKey(alias, null) as? PrivateKey

    /** The public half, as a software key so that encrypting with it runs in Conscrypt; made on first use. Null if the Keystore can't make it. */
    @Synchronized
    private fun publicKey(): PublicKey? {
        val ks = keyStore()
        // A key Android made useless when the screen lock was removed: sealing to it would lose the identity key again.
        if (ks.getCertificate(alias) != null && !usable()) forget()
        val cert = ks.getCertificate(alias) ?: try {
            generate(strongBox = true)
            ks.getCertificate(alias)
        } catch (_: StrongBoxUnavailableException) {
            generate(strongBox = false)
            ks.getCertificate(alias)
        } catch (_: IllegalStateException) {
            // No screen lock after all, or none the Keystore accepts.
            null
        } ?: return null
        return KeyFactory.getInstance("RSA").generatePublic(X509EncodedKeySpec(cert.publicKey.encoded))
    }

    private fun generate(strongBox: Boolean) {
        val b = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_DECRYPT)
            .setKeySize(2048)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_RSA_OAEP)
            .setDigests(KeyProperties.DIGEST_SHA256)
            .setUserAuthenticationRequired(true)
            .setInvalidatedByBiometricEnrollment(false)
            .setIsStrongBoxBacked(strongBox)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            b.setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL)
        } else {
            within15s(b)
        }
        KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_RSA, KEYSTORE).apply { initialize(b.build()) }.generateKeyPair()
    }

    // Android 10 has only this, which Android 11 replaced.
    @Suppress("DEPRECATION")
    private fun within15s(b: KeyGenParameterSpec.Builder) {
        b.setUserAuthenticationValidityDurationSeconds(15)
    }

    /** Whether the private half still works once the person is asked: false once Android has destroyed it. */
    private fun usable(): Boolean {
        val key = privateKey() ?: return false
        return try {
            Cipher.getInstance(TRANSFORMATION).init(Cipher.DECRYPT_MODE, key, OAEP)
            true
        } catch (_: KeyPermanentlyInvalidatedException) {
            false
        } catch (_: UserNotAuthenticatedException) {
            // Android 10: fine, only not unlocked now.
            true
        }
    }

    /** Drops a key Android made useless, so that the next seal makes a new one. */
    private fun forget() {
        runCatching { keyStore().deleteEntry(alias) }
    }

    private companion object {
        const val KEYSTORE = "AndroidKeyStore"
        const val TRANSFORMATION = "RSA/ECB/OAEPPadding"

        /** Encrypting with the public half: Conscrypt, the platform's provider. */
        const val SOFTWARE = "AndroidOpenSSL"

        /** A sealed identity key: this byte, then the RSA-OAEP ciphertext. */
        const val FORMAT: Byte = 1

        /** SHA-256, with MGF1 over SHA-1, the one the Keystore takes on every Android version. */
        val OAEP = OAEPParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA1, PSource.PSpecified.DEFAULT)
    }
}
