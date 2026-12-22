// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.client

import ca.gureet.kinfold.core.crypto.DeviceKey
import ca.gureet.kinfold.core.crypto.HpkeKey
import ca.gureet.kinfold.core.crypto.Primitives
import ca.gureet.kinfold.core.crypto.SigningKey
import ca.gureet.kinfold.core.crypto.XWingKeyPair
import ca.gureet.kinfold.core.crypto.XWingSelfTest
import ca.gureet.kinfold.core.identity.DeviceCert
import ca.gureet.kinfold.core.identity.DeviceKind
import ca.gureet.kinfold.core.identity.IdentityChain
import ca.gureet.kinfold.core.identity.Ids
import ca.gureet.kinfold.core.identity.KeyBundle
import ca.gureet.kinfold.core.wire.Bytes
import ca.gureet.kinfold.core.wire.Reader
import ca.gureet.kinfold.core.wire.encode
import ca.gureet.kinfold.core.wire.malformed
import kotlin.coroutines.cancellation.CancellationException

/** A device's own keys before it has a certificate: see [DeviceKeys.half]. */
internal class Half(
    internal val dskSeed: ByteArray,
    internal val dekPrivate: ByteArray,
    val dskPub: ByteArray,
    val bundle: KeyBundle,
    /** The X-Wing key [bundle] publishes, if it has one. */
    internal val pq: XWingKeyPair? = null,
) {
    /** The keys that open what is sealed to [bundle], such as the linking phone's response. */
    internal suspend fun deviceKey(p: Primitives): DeviceKey =
        DeviceKey(p.crypto.x25519(dekPrivate), pq?.let { p.crypto.xwing?.key(it.seed, it.publicKey) })
}

/**
 * A device's keys and the documents made from them (PROTOCOL.md §4): its account's identity key
 * and the chain that ties it to the account's first one (§4.3), its own signing and encryption
 * keys, its certificate and its key bundle, and the encryption keys its earlier bundles published,
 * which it keeps for a while to open what was wrapped to them (§4.5). The private keys are seeds the platform turns into keys (`Crypto.ed25519`,
 * `Crypto.x25519`, `XWing.key`); [encode] holds them, so whatever stores it must protect it like the keys
 * themselves.
 *
 * A device whose platform passes the X-Wing self-test (§4.4, [Primitives.xwingReady]) puts an
 * X-Wing key in every bundle beside its X25519 key, so post-quantum wraps reach it with nothing
 * for its person to choose. Once a bundle has one, every later bundle must ([rotated]).
 *
 * The identity key's seed is held sealed by the platform's [IdentityVault] (§4.1), which asks for
 * the person on every use, or as it is where the device has no passcode or screen lock: then it
 * is sealed once the device has one ([Client.sealIdentity]). Only its public half is ever open here.
 */
class DeviceKeys private constructor(
    val kind: DeviceKind,
    /** The identity key's seed: [PLAIN] and the seed, or [SEALED] and what the vault made of it. */
    private val ikSealed: ByteArray,
    private val dskSeed: ByteArray,
    private val dekPrivate: ByteArray,
    /** The X-Wing key [bundle] publishes, if it has one. */
    private val pq: XWingKeyPair?,
    val cert: DeviceCert,
    val bundle: KeyBundle,
    /** The public half of the account's identity key, which signs certificates and join consents. */
    val identityPub: ByteArray,
    /** The device's signing key (DSK). */
    val signing: SigningKey,
    /** The device's encryption key (DEK), the one its bundle publishes. */
    val encryption: HpkeKey,
    /** The X-Wing key beside it, where the bundle has one and this platform can use it. */
    val encryptionPq: HpkeKey?,
    val accountId: Bytes,
    val deviceId: Bytes,
    val keyId: Bytes,
    /** The encryption keys of earlier bundles, newest last. */
    val retired: List<Retired>,
    /** The rotations of the account's identity key, oldest first: empty while it is the account's first. */
    val chain: IdentityChain,
) {
    /**
     * An encryption key an earlier bundle published: kept until every envelope that could be
     * wrapped to it has run out, 30 days at most after the last moment it was current in a log
     * this device holds, [lastCurrentAt] (§4.5).
     */
    class Retired internal constructor(
        internal val dekPrivate: ByteArray,
        val key: HpkeKey,
        val keyId: Bytes,
        val lastCurrentAt: ULong,
        internal val pq: XWingKeyPair? = null,
        val pqKey: HpkeKey? = null,
    )

    /**
     * The device's encryption keys by key ID, for opening envelopes and pushes: the current one and
     * the retired ones, each with its X-Wing key where its bundle had one (§4.4).
     */
    val hpkeKeys: Map<Bytes, DeviceKey>
        get() = LinkedHashMap<Bytes, DeviceKey>().also { m ->
            m[keyId] = DeviceKey(encryption, encryptionPq)
            for (r in retired) if (r.keyId !in m) m[r.keyId] = DeviceKey(r.key, r.pqKey)
        }

    /** Whether the identity key is sealed under the platform's vault, which asks for the person on every use. */
    val identitySealed: Boolean get() = ikSealed[0] == SEALED

    /** The identity key's seed where it isn't sealed, as on a device without a passcode or screen lock; null where it is. */
    internal fun plainIdentity(): ByteArray? = if (identitySealed) null else ikSealed.copyOfRange(1, ikSealed.size)

    /** What the vault made of the identity key's seed, for [IdentityVault.open]; null where it isn't sealed. */
    internal fun sealedIdentity(): ByteArray? = if (identitySealed) ikSealed.copyOfRange(1, ikSealed.size) else null

    /** These keys with the identity key's seed, which [seed] holds, sealed by [vault]: the same object if it can't seal. */
    internal fun sealedBy(vault: IdentityVault, seed: ByteArray): DeviceKeys {
        val sealed = vault.seal(seed) ?: return this
        return DeviceKeys(kind, byteArrayOf(SEALED) + sealed, dskSeed, dekPrivate, pq, cert, bundle, identityPub, signing, encryption, encryptionPq, accountId, deviceId, keyId, retired, chain)
    }

    /** Everything, private keys included, in a form [decode] reads. */
    fun encode(): ByteArray = encode {
        u8(FORMAT)
        u8(kind.code)
        vec16(ikSealed)
        bytes(identityPub)
        bytes(dskSeed)
        bytes(dekPrivate)
        flag(pq != null)
        pq?.let { bytes(it.seed) }
        bytes(cert.encode())
        bytes(bundle.encode())
        u8(retired.size)
        for (r in retired) {
            bytes(r.dekPrivate)
            u64(r.lastCurrentAt)
            flag(r.pq != null)
            r.pq?.let {
                bytes(it.seed)
                bytes(it.publicKey)
            }
        }
        vec16(chain.encode())
    }

    /**
     * A new encryption key, with a new X-Wing key beside it where the platform passes the
     * self-test, and a bundle for them that starts at [now] (an hour back, for clocks) and lasts
     * two weeks (§4.5). The current keys are retired, last current [now]. The device publishes the
     * bundle with `UPDATE_KEY` in every circle it is in. [now] is the highest time held on the
     * server's signature (§8.4), never trusted time, which an unsigned server time can push
     * forward ([Client.renewKeys]).
     *
     * A device whose bundle has an X-Wing key must keep one (§4.4): if its platform no longer
     * passes the self-test, this throws [PostQuantumLostException]. Its key then stays in use and
     * can't be renewed, and the device should be removed and added again. Only a key no log ever
     * held gives way to one without X-Wing ([withoutXWing]).
     */
    suspend fun rotated(p: Primitives, now: ULong): DeviceKeys {
        val pq = newPqKey(p)
        if (bundle.pq && pq == null) throw PostQuantumLostException()
        return withNewKey(p, now, pq)
    }

    /**
     * [rotated], but to a key without X-Wing, for a device whose X-Wing key may not go out and
     * stands in no circle's log, where every later bundle would have to have one (§4.4, §6.4). The
     * caller knows that ([Client.keysToPublish]).
     */
    internal suspend fun withoutXWing(p: Primitives, now: ULong): DeviceKeys = withNewKey(p, now, pq = null)

    private suspend fun withNewKey(p: Primitives, now: ULong, pq: XWingKeyPair?): DeviceKeys {
        val dekPrivate = p.random(32)
        val dek = p.crypto.x25519(dekPrivate)
        val notBefore = if (now > BUNDLE_BACKDATE_MS) now - BUNDLE_BACKDATE_MS else 0UL
        val bundle = KeyBundle.sign(
            p, signing, accountId, dek.publicKey, notBefore, notBefore + ROTATED_LIFE_MS, features = FEATURES, pqPub = pq?.publicKey ?: ByteArray(0),
        )
        val kept = retired + Retired(this.dekPrivate, encryption, keyId, now, this.pq, encryptionPq)
        return DeviceKeys(
            kind, ikSealed, dskSeed, dekPrivate, pq, cert, bundle, identityPub, signing, dek, pqKeyOf(p, pq), accountId, deviceId, bundle.keyId(p),
            kept.takeLast(MAX_RETIRED), chain,
        )
    }

    /**
     * These keys under the account's new identity key, the one with the seed [newIkSeed] that
     * [newChain] ends in (§4.3), sealed by [vault]: the same device, account and encryption keys,
     * and a certificate signed by the new key at the trusted time [now], since a certificate
     * presented again must be under the current key. `malformed` if the chain doesn't run from
     * this account's first key to the new one and extend this device's own chain.
     */
    internal suspend fun withIdentity(p: Primitives, newIkSeed: ByteArray, newChain: IdentityChain, vault: IdentityVault, now: ULong): DeviceKeys {
        val ik = p.crypto.ed25519(newIkSeed)
        if (newChain.links.size <= chain.links.size || newChain.links.take(chain.links.size).map { it.encode().toList() } != chain.links.map { it.encode().toList() }) {
            malformed()
        }
        val newCert = DeviceCert.issue(p, ik, accountId, signing.publicKey, kind, now)
        if (!newChain.provesAccountOf(p, newCert)) malformed()
        return DeviceKeys(
            kind, sealedOf(vault, newIkSeed), dskSeed, dekPrivate, pq, newCert, bundle, ik.publicKey, signing, encryption, encryptionPq, accountId, deviceId, keyId,
            retired, newChain,
        )
    }

    /**
     * These keys with each retired key whose ID is in [stillCurrent] marked current at [now] (to
     * the hour, so that a log that keeps an old key doesn't mean a write every round), and every
     * other one dropped once it was last current more than [KEEP_RETIRED_MS] before [now], or is in
     * [ranOut], as the device's own clock counted that time ([KeyAges]). A mark
     * after [now] is brought back to [now]: one made while a server had pushed trusted time
     * forward would otherwise keep the key, X-Wing seed and all, for as long as that server
     * chose. The same object when nothing changes.
     */
    fun withRetired(stillCurrent: Set<Bytes>, now: ULong, ranOut: Set<Bytes> = emptySet()): DeviceKeys {
        var changed = false
        val kept = ArrayList<Retired>()
        for (r in retired) {
            val at = minOf(r.lastCurrentAt, now)
            when {
                r.keyId in stillCurrent -> if (at != r.lastCurrentAt || now - at >= MARK_EVERY_MS) {
                    changed = true
                    kept.add(Retired(r.dekPrivate, r.key, r.keyId, now, r.pq, r.pqKey))
                } else {
                    kept.add(r)
                }
                now - at > KEEP_RETIRED_MS || r.keyId in ranOut -> changed = true
                at != r.lastCurrentAt -> {
                    changed = true
                    kept.add(Retired(r.dekPrivate, r.key, r.keyId, at, r.pq, r.pqKey))
                }
                else -> kept.add(r)
            }
        }
        if (!changed) return this
        return DeviceKeys(kind, ikSealed, dskSeed, dekPrivate, pq, cert, bundle, identityPub, signing, encryption, encryptionPq, accountId, deviceId, keyId, kept, chain)
    }

    companion object {
        /** 5 since a device can have X-Wing keys; 4 had none, 3 held the identity key's seed as it is, 2 no chain either, and 1 no retired keys either. */
        private const val FORMAT = 5
        private const val FORMAT_WITHOUT_XWING = 4
        private const val FORMAT_PLAIN_IDENTITY = 3
        private const val FORMAT_WITHOUT_CHAIN = 2
        private const val FORMAT_WITHOUT_RETIRED = 1

        /** The first byte of the identity key as kept: its seed follows as it is, or what the vault made of it. */
        private const val PLAIN: Byte = 0
        private const val SEALED: Byte = 1

        /** [seed] sealed by [vault], or kept as it is where it can't be. */
        private fun sealedOf(vault: IdentityVault, seed: ByteArray): ByteArray =
            vault.seal(seed)?.let { byteArrayOf(SEALED) + it } ?: (byteArrayOf(PLAIN) + seed)

        /** A rotated bundle lasts two weeks (§4.5); the device makes the next one after a week. */
        const val ROTATED_LIFE_MS: ULong = 1_209_600_000UL

        /** A retired key is kept this long after it was last current: the 30 days of the longest envelope, and a day either way for clocks. */
        const val KEEP_RETIRED_MS: ULong = 2_764_800_000UL

        /** Weekly rotation for 32 days needs five; the rest is room for a device that rotated more often. */
        private const val MAX_RETIRED = 16

        private const val MARK_EVERY_MS: ULong = 3_600_000UL

        /** The optional features this core's devices have (§16.7): it follows safe walks, shows requests to check in, and knows presence devices. */
        const val FEATURES = KeyBundle.FEATURE_WALK or KeyBundle.FEATURE_CHECKIN_ASK or KeyBundle.FEATURE_PRESENCE

        /**
         * A new X-Wing key for the next bundle, or null where the platform has none or fails the
         * self-test (§4.4), with the platform's own X-Wing first, then the new key itself. A new
         * key that fails is the platform failing: it is classical for the rest of the run, and
         * says so, rather than trying again with every bundle.
         */
        internal suspend fun newPqKey(p: Primitives): XWingKeyPair? {
            if (!p.xwingReady()) return null
            val key = try {
                checkNotNull(p.crypto.xwing).generate().takeIf { XWingSelfTest.passes(p.crypto, it) }
            } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) {
                null
            }
            if (key == null) p.xwingFailed()
            return key
        }

        /** [pq] as a key that opens, or null where there is none or the platform can't use it. */
        private suspend fun pqKeyOf(p: Primitives, pq: XWingKeyPair?): HpkeKey? {
            if (pq == null) return null
            return try {
                p.crypto.xwing?.key(pq.seed, pq.publicKey)
            } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) {
                null
            }
        }

        /** How long a new bundle is good for: the most §4.4 allows, starting an hour back to allow for clocks. */
        private const val BUNDLE_LIFE_MS: ULong = KeyBundle.MAX_LIFE_MS
        private const val BUNDLE_BACKDATE_MS: ULong = 3_600_000UL

        /**
         * New keys for a device of [kind] in a new account, at the trusted time [now]: the
         * identity key with the fresh seed [ikSeed], sealed by [vault], a signing key and an
         * encryption key, a certificate, and a bundle that lasts 35 days. A device that runs
         * longer needs a new bundle in an `UPDATE_KEY` entry (§4.5).
         */
        suspend fun create(p: Primitives, kind: DeviceKind, now: ULong, ikSeed: ByteArray = p.random(32), vault: IdentityVault = IdentityVault.NONE): DeviceKeys {
            val dskSeed = p.random(32)
            val dekPrivate = p.random(32)
            val ik = p.crypto.ed25519(ikSeed)
            val dsk = p.crypto.ed25519(dskSeed)
            val dek = p.crypto.x25519(dekPrivate)
            val pq = newPqKey(p)
            val accountId = Ids.account(p, ik.publicKey)
            val cert = DeviceCert.issue(p, ik, accountId, dsk.publicKey, kind, now)
            val notBefore = if (now > BUNDLE_BACKDATE_MS) now - BUNDLE_BACKDATE_MS else 0UL
            val bundle = KeyBundle.sign(
                p, dsk, accountId, dek.publicKey, notBefore, notBefore + BUNDLE_LIFE_MS, features = FEATURES, pqPub = pq?.publicKey ?: ByteArray(0),
            )
            return build(p, kind, sealedOf(vault, ikSeed), ik.publicKey, dskSeed, dekPrivate, pq?.seed, cert, bundle, emptyList(), IdentityChain.EMPTY)
        }

        /**
         * New keys for a device of [kind] in the account whose identity key has the seed [ikSeed]
         * and the chain [chain], as a phone recovered with a kit makes them (§10.4): as [create],
         * with the account's key, sealed by [vault]. `malformed` if the chain doesn't prove the account.
         */
        internal suspend fun createFor(p: Primitives, kind: DeviceKind, ikSeed: ByteArray, chain: IdentityChain, vault: IdentityVault, now: ULong): DeviceKeys {
            val ik = p.crypto.ed25519(ikSeed)
            val half = half(p, accountOf(p, ik.publicKey, chain), now)
            val cert = DeviceCert.issue(p, ik, half.bundle.accountId, half.dskPub, kind, now)
            return build(p, kind, sealedOf(vault, ikSeed), ik.publicKey, half.dskSeed, half.dekPrivate, half.pq?.seed, cert, half.bundle, emptyList(), chain)
        }

        /** The account an identity key belongs to, by its chain: the first key's hash (§4.2). */
        internal suspend fun accountOf(p: Primitives, ikPub: ByteArray, chain: IdentityChain): Bytes =
            Ids.account(p, chain.links.firstOrNull()?.oldIkPub?.toByteArray() ?: ikPub)

        /**
         * The keys a device being linked to [accountId] makes before it knows the identity key
         * (§10.2 step 2): its signing and encryption keys, with an X-Wing key where the platform
         * passes the self-test, and a bundle for them, without a certificate, which the phone
         * linking it signs.
         */
        internal suspend fun half(p: Primitives, accountId: Bytes, now: ULong): Half {
            val dskSeed = p.random(32)
            val dekPrivate = p.random(32)
            val dsk = p.crypto.ed25519(dskSeed)
            val dek = p.crypto.x25519(dekPrivate)
            val pq = newPqKey(p)
            val notBefore = if (now > BUNDLE_BACKDATE_MS) now - BUNDLE_BACKDATE_MS else 0UL
            val bundle = KeyBundle.sign(
                p, dsk, accountId, dek.publicKey, notBefore, notBefore + BUNDLE_LIFE_MS, features = FEATURES, pqPub = pq?.publicKey ?: ByteArray(0),
            )
            return Half(dskSeed, dekPrivate, dsk.publicKey, bundle, pq)
        }

        /**
         * [half]'s keys made whole with the certificate, identity key and chain a linking phone
         * sent, the identity key sealed by [vault]; `malformed` if they don't fit.
         */
        internal suspend fun whole(p: Primitives, kind: DeviceKind, ikSeed: ByteArray, chain: IdentityChain, half: Half, cert: DeviceCert, vault: IdentityVault): DeviceKeys =
            build(p, kind, sealedOf(vault, ikSeed), p.crypto.ed25519(ikSeed).publicKey, half.dskSeed, half.dekPrivate, half.pq?.seed, cert, half.bundle, emptyList(), chain)

        /**
         * Keys from [encode], or from a format before X-Wing keys, before the identity key could be
         * sealed, or the chain or retired keys were kept; `malformed` if [data] isn't such a record. An identity key
         * kept as it is stays so until [Client.sealIdentity] seals it.
         */
        suspend fun decode(p: Primitives, data: ByteArray): DeviceKeys {
            val r = Reader(data)
            val format = r.u8()
            if (format !in FORMAT_WITHOUT_RETIRED..FORMAT) malformed()
            val kind = DeviceKind.of(r.u8()) ?: malformed()
            val ikSealed: ByteArray
            val ikPub: ByteArray
            if (format >= FORMAT_WITHOUT_XWING) {
                ikSealed = r.vec16()
                ikPub = r.bytes(32)
                if (ikSealed.isEmpty() || (ikSealed[0] != PLAIN && ikSealed[0] != SEALED)) malformed()
            } else {
                val seed = r.bytes(32)
                ikSealed = byteArrayOf(PLAIN) + seed
                ikPub = p.crypto.ed25519(seed).publicKey
            }
            val dskSeed = r.bytes(32)
            val dekPrivate = r.bytes(32)
            val pqSeed = if (format == FORMAT && r.flag()) r.bytes(32) else null
            val cert = DeviceCert.read(r)
            val bundle = KeyBundle.read(r)
            val retired = ArrayList<Kept>()
            if (format != FORMAT_WITHOUT_RETIRED) {
                repeat(r.u8()) {
                    val seed = r.bytes(32)
                    val at = r.u64()
                    val pq = if (format == FORMAT && r.flag()) XWingKeyPair(r.bytes(32), r.bytes(XWING_PUBLIC_KEY)) else null
                    retired.add(Kept(seed, at, pq))
                }
            }
            val chain = if (format >= FORMAT_PLAIN_IDENTITY) IdentityChain.parse(r.vec16()) else IdentityChain.EMPTY
            r.finish()
            return build(p, kind, ikSealed, ikPub, dskSeed, dekPrivate, pqSeed, cert, bundle, retired, chain)
        }

        private suspend fun build(
            p: Primitives,
            kind: DeviceKind,
            ikSealed: ByteArray,
            ikPub: ByteArray,
            dskSeed: ByteArray,
            dekPrivate: ByteArray,
            pqSeed: ByteArray?,
            cert: DeviceCert,
            bundle: KeyBundle,
            retired: List<Kept>,
            chain: IdentityChain,
        ): DeviceKeys {
            // A seed kept as it is must be the key's; a sealed one is checked when it is opened.
            if (ikSealed[0] == PLAIN && !p.crypto.ed25519(ikSealed.copyOfRange(1, ikSealed.size)).publicKey.contentEquals(ikPub)) malformed()
            val dsk = p.crypto.ed25519(dskSeed)
            val dek = p.crypto.x25519(dekPrivate)
            val accountId = accountOf(p, ikPub, chain)
            val deviceId = Ids.device(p, dsk.publicKey)
            if (cert.accountId != accountId || cert.dskPub != Bytes.of(dsk.publicKey) || bundle.dekPub != Bytes.of(dek.publicKey)) {
                malformed()
            }
            // An X-Wing seed goes with a bundle that has an X-Wing key, whose public key the bundle holds.
            if ((pqSeed != null) != bundle.pq) malformed()
            val pq = pqSeed?.let { XWingKeyPair(it, bundle.pqPub.toByteArray()) }
            // The chain ends in this key, and the certificate is under it (§4.3).
            if (cert.ikPub != Bytes.of(ikPub) || !chain.provesAccountOf(p, cert)) malformed()
            val old = retired.map { k ->
                val key = p.crypto.x25519(k.dekPrivate)
                Retired(k.dekPrivate, key, Ids.key(p, key.publicKey, k.pq?.publicKey ?: ByteArray(0)), k.lastCurrentAt, k.pq, pqKeyOf(p, k.pq))
            }
            return DeviceKeys(
                kind, ikSealed, dskSeed, dekPrivate, pq, cert, bundle, ikPub.copyOf(), dsk, dek, pqKeyOf(p, pq), accountId, deviceId, bundle.keyId(p), old, chain,
            )
        }

        /** A retired key as kept: its X25519 key, when it was last current, and its X-Wing key if it had one. */
        private class Kept(val dekPrivate: ByteArray, val lastCurrentAt: ULong, val pq: XWingKeyPair?)

        private const val XWING_PUBLIC_KEY = 1216
    }
}
