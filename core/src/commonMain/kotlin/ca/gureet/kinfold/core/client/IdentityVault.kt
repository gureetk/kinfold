// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.client

import ca.gureet.kinfold.core.crypto.SigningKey
import kotlinx.coroutines.sync.withLock

/**
 * Where a phone or tablet keeps its account's identity key (PROTOCOL.md §4.1): sealed under a
 * hardware key that asks for the device's passcode or biometrics on every use. The identity key
 * signs only while the person is there, adding a device, making a recovery kit, replacing the
 * key or joining a family, so the device can ask then; its own keys go on working while it is
 * locked in a pocket.
 *
 * A device with no passcode or screen lock has nothing to ask with, so a phone or tablet can't
 * set up, join, link or recover without one ([requireLock], §4.1). Where the lock goes during
 * such a step, [seal] gives null, the key is kept like the device's other keys, and the client
 * seals it as soon as the device has a lock again ([Client.sealIdentity]). The apps ask for a
 * lock before adding a device, making a kit or replacing the key, so those steps never run on a
 * key kept that way.
 */
interface IdentityVault {
    /**
     * [seed] sealed, without asking anyone (sealing needs only the public half of the vault's
     * key); null where the device has no passcode or screen lock, or can't make such a key.
     */
    fun seal(seed: ByteArray): ByteArray?

    /**
     * The seed in [sealed], once the person has passed the device's check, which says what it is
     * for ([use]). Throws [IdentityLockedException] if they don't, or can't.
     */
    suspend fun open(sealed: ByteArray, use: IdentityUse): ByteArray

    /**
     * Whether a new identity key must be sealed (§4.1): true on a phone or tablet. False only for
     * [NONE], and for an app's test build in an emulator, which has no hardware key to seal with.
     */
    val needsLock: Boolean get() = true

    companion object {
        /** No vault: the identity key is kept like the device's other keys. Tests use it, and devices without a person. */
        val NONE: IdentityVault = object : IdentityVault {
            override fun seal(seed: ByteArray): ByteArray? = null

            override val needsLock: Boolean get() = false

            override suspend fun open(sealed: ByteArray, use: IdentityUse): ByteArray = throw IdentityLockedException(IdentityLockedException.Why.LOST)
        }

        /**
         * The vault is the app's, and this process is one of its push extensions on an iPhone, which
         * neither use the identity key nor take a new one: they couldn't seal it. A message that
         * brings one is kept as it came, sealed to this device, until the app opens it ([Why.APP]).
         */
        val IN_THE_APP: IdentityVault = object : IdentityVault {
            override fun seal(seed: ByteArray): ByteArray? = null

            override suspend fun open(sealed: ByteArray, use: IdentityUse): ByteArray = throw IdentityLockedException(IdentityLockedException.Why.NOT_NOW)
        }
    }
}

/**
 * Throws [IdentityLockedException] (`NO_LOCK`) where this vault [needsLock] and can't seal: a
 * phone or tablet without a passcode or screen lock, which may not set up, join, link or recover
 * (§4.1). Setting up, joining and recovering call it before anything else, and a new phone being
 * linked before it reads the code, so that nothing is half done when it says no.
 */
internal fun IdentityVault.requireLock() {
    if (needsLock && seal(ByteArray(32)) == null) throw IdentityLockedException(IdentityLockedException.Why.NO_LOCK)
}

/** What the identity key is opened for, so that the device's check can say. */
enum class IdentityUse {
    /** Adding a phone or tablet to the account (§10). */
    ADD_DEVICE,

    /** Making a recovery kit (§10.4). */
    RECOVERY_KIT,

    /** Replacing the identity key (§6.4 `ROTATE_IDENTITY`). */
    NEW_KEY,

    /** Agreeing to join a family (§9.3). */
    JOIN,
}

/** The identity key stayed sealed: [why]. */
class IdentityLockedException(val why: Why) : ClientException(
    when (why) {
        Why.CANCELLED -> "the passcode or biometric check was cancelled"
        Why.NO_LOCK -> "the phone has no passcode or screen lock"
        Why.LOST -> "this phone's copy of the account's key is gone, as happens when its passcode or screen lock is removed"
        Why.NOT_NOW -> "the passcode or biometric check can't be shown now: open Kinfold and try again"
    },
) {
    enum class Why {
        /** The person cancelled the check, or failed it too often. */
        CANCELLED,

        /** The device has no passcode or screen lock to ask for. */
        NO_LOCK,

        /** The vault's key is gone: the device's passcode or screen lock was removed, or the app's data was restored elsewhere. */
        LOST,

        /** The check can't be shown: the app isn't in front. */
        NOT_NOW,
    }
}

/**
 * Runs [block] with the identity key, opened for it alone (§4.1), and wipes the seed afterwards.
 * The key comes from the vault, which asks for the person and says what for ([use]); or as it is
 * kept, on a device without a passcode or screen lock; or, for a device made in this run to join
 * a family, from memory, once.
 */
internal suspend fun <T> Client.withIdentityKey(use: IdentityUse, block: suspend (seed: ByteArray, ik: SigningKey) -> T): T {
    val fresh = freshIdentity
    freshIdentity = null
    val seed = fresh ?: openIdentity(use)
    try {
        val ik = p.crypto.ed25519(seed)
        if (!ik.publicKey.contentEquals(keys.identityPub)) throw ClientException("this phone's copy of the account's key isn't the account's current one")
        return block(seed, ik)
    } finally {
        seed.fill(0)
    }
}

/** The identity key's seed: sealed first if it can be now, then opened by the vault, asking for the person. */
private suspend fun Client.openIdentity(use: IdentityUse): ByteArray {
    sealIdentity()
    val k = keys
    val sealed = k.sealedIdentity() ?: return k.plainIdentity()!!
    return vault.open(sealed, use)
}

/**
 * Seals the identity key where it is kept as it is and the device now has a passcode or screen
 * lock: after an update from a version that kept it so, or once the person sets a lock (§4.1).
 * Asks nobody. True if it sealed it.
 */
suspend fun Client.sealIdentity(): Boolean = lock.withLock {
    val k = keys
    val seed = k.plainIdentity() ?: return@withLock false
    try {
        val next = k.sealedBy(vault, seed)
        if (next === k) return@withLock false
        replaceKeys(next)
        true
    } finally {
        seed.fill(0)
    }
}
