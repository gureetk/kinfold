// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.crypto

import com.google.crypto.tink.HybridDecrypt
import com.google.crypto.tink.HybridEncrypt
import com.google.crypto.tink.InsecureSecretKeyAccess
import com.google.crypto.tink.KeysetHandle
import com.google.crypto.tink.RegistryConfiguration
import com.google.crypto.tink.hybrid.HpkeParameters
import com.google.crypto.tink.hybrid.HpkePrivateKey
import com.google.crypto.tink.hybrid.HpkePublicKey
import com.google.crypto.tink.hybrid.HybridConfig
import com.google.crypto.tink.internal.ConscryptUtil
import com.google.crypto.tink.subtle.Ed25519Sign
import com.google.crypto.tink.subtle.Ed25519Verify
import com.google.crypto.tink.subtle.Hkdf
import com.google.crypto.tink.subtle.X25519
import com.google.crypto.tink.util.Bytes
import com.google.crypto.tink.util.SecretBytes
import java.security.GeneralSecurityException
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.Security
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * [Crypto] on the JVM and on Android, compiled against Tink on one and tink-android on the
 * other. Tink's own code does Ed25519, X25519, HKDF and HPKE; the platform does SHA-2,
 * AES-GCM and randomness.
 *
 * X-Wing (suite 0x0002) is the platform's: Tink hands it to a Conscrypt provider, which on
 * Android is the system's own, with X-Wing from Android 17 and from SDK Extensions 22 on
 * Android 12 to 16 (PROTOCOL.md Appendix C). Elsewhere, and on a desktop JVM, which has no
 * Conscrypt, [xwing] is null and the device is classical. Nothing here installs a provider.
 * [xwing] is there only if the platform makes a key, seals to it and opens the seal, and only if
 * the provider that makes the keys is the one whose HPKE seals and opens (see [TinkXWing]).
 *
 * Verification is Tink's own Java code, named directly, as PROTOCOL.md Appendix C requires:
 * Tink's keyset path, and `Signature.getInstance("Ed25519")`, hand it to whichever provider is
 * installed, which on a phone could be Bouncy Castle or a Conscrypt of another version.
 */
class TinkCrypto : Crypto {
    private val random = SecureRandom()

    override suspend fun sha256(data: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(data)

    override suspend fun sha512(data: ByteArray): ByteArray = MessageDigest.getInstance("SHA-512").digest(data)

    override suspend fun hkdf(ikm: ByteArray, salt: ByteArray, info: ByteArray, length: Int): ByteArray =
        Hkdf.computeHkdf("HMACSHA256", ikm, salt, info, length)

    override suspend fun aesGcmSeal(key: ByteArray, nonce: ByteArray, plaintext: ByteArray, aad: ByteArray): ByteArray =
        gcm(Cipher.ENCRYPT_MODE, key, nonce, aad).doFinal(plaintext)

    override suspend fun aesGcmOpen(key: ByteArray, nonce: ByteArray, ciphertext: ByteArray, aad: ByteArray): ByteArray? =
        try {
            gcm(Cipher.DECRYPT_MODE, key, nonce, aad).doFinal(ciphertext)
        } catch (_: GeneralSecurityException) {
            null
        }

    override suspend fun ed25519Verify(publicKey: ByteArray, message: ByteArray, signature: ByteArray): Boolean {
        if (publicKey.size != 32 || signature.size != 64) return false
        return try {
            Ed25519Verify(publicKey).verify(signature, message)
            true
        } catch (_: GeneralSecurityException) {
            false
        }
    }

    override suspend fun ed25519(seed: ByteArray): SigningKey {
        require(seed.size == 32) { "an Ed25519 seed is 32 bytes" }
        val signer = Ed25519Sign(seed)
        val pub = Ed25519Sign.KeyPair.newKeyPairFromSeed(seed).publicKey
        return object : SigningKey {
            override val publicKey: ByteArray get() = pub.copyOf()

            override suspend fun sign(message: ByteArray): ByteArray = signer.sign(message)
        }
    }

    override suspend fun x25519(privateKey: ByteArray): HpkeKey {
        require(privateKey.size == 32) { "an X25519 private key is 32 bytes" }
        val pub = X25519.publicFromPrivate(privateKey)
        val decrypt = KeysetHandle.newBuilder()
            .addEntry(
                KeysetHandle.importKey(
                    HpkePrivateKey.create(
                        hpkePublic(pub),
                        SecretBytes.copyFrom(privateKey, InsecureSecretKeyAccess.get()),
                    ),
                ).withRandomId().makePrimary(),
            )
            .build()
            .getPrimitive(RegistryConfiguration.get(), HybridDecrypt::class.java)
        return object : HpkeKey {
            override val publicKey: ByteArray get() = pub.copyOf()

            override suspend fun open(enc: ByteArray, info: ByteArray, ciphertext: ByteArray): ByteArray? {
                if (enc.size != 32) return null
                return try {
                    decrypt.decrypt(enc + ciphertext, info)
                } catch (_: GeneralSecurityException) {
                    null
                }
            }
        }
    }

    override suspend fun hpkeSeal(publicKey: ByteArray, info: ByteArray, plaintext: ByteArray): HpkeSealed {
        val sealed = KeysetHandle.newBuilder()
            .addEntry(KeysetHandle.importKey(hpkePublic(publicKey)).withRandomId().makePrimary())
            .build()
            .getPrimitive(RegistryConfiguration.get(), HybridEncrypt::class.java)
            .encrypt(plaintext, info)
        return HpkeSealed(sealed.copyOfRange(0, 32), sealed.copyOfRange(32, sealed.size))
    }

    override fun randomBytes(length: Int): ByteArray = ByteArray(length).also(random::nextBytes)

    /**
     * Found by trying once: a platform whose X-Wing can't make a key, seal to it and open the
     * seal again has none. A platform can have part of it: Conscrypt and the platform's HPKE are
     * separate system modules, so a phone can make X-Wing keys and have nothing to seal with.
     * Anything the probe throws, an error such as a missing class as much as an exception, means
     * none, for as long as the app runs: a device without X-Wing is classical, never a crash.
     */
    override val xwing: XWing? by lazy {
        try {
            TinkXWing.takeIf { it.works() }
        } catch (_: Throwable) {
            null
        }
    }

    private fun gcm(mode: Int, key: ByteArray, nonce: ByteArray, aad: ByteArray): Cipher {
        require(key.size == 32 && nonce.size == 12) { "AES-256-GCM takes a 32-byte key and a 12-byte nonce" }
        return Cipher.getInstance("AES/GCM/NoPadding").apply {
            init(mode, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
            updateAAD(aad)
        }
    }

    private fun hpkePublic(key: ByteArray): HpkePublicKey = HpkePublicKey.create(SUITE, Bytes.copyFrom(key), null)

    /**
     * Suite 0x0002 through Tink. Conscrypt refuses a bad key only when sealing, with an unchecked
     * exception, and [Primitives] checks keys before they get here; an `enc` or ciphertext that
     * doesn't open gives null whatever the platform throws.
     *
     * Two providers are at work, and only one of them is named. Tink makes and imports keys with
     * the provider it finds by name (`AndroidOpenSSL` first, then `GmsCore_OpenSSL` and
     * `Conscrypt`); it seals and opens through `Hpke.getInstance(suite)` on Android, which takes
     * the first installed provider that offers the suite, and through that same provider on a
     * desktop JVM. A provider installed ahead of the system's that offers the suite, as Play
     * services' `ProviderInstaller` does, would get the HPKE while the system's still made the
     * keys. A platform's HPKE either refuses another provider's key classes, and every seal and
     * open would then fail, for a key already published too, or translates them (Conscrypt 2.9.0
     * does), and an X-Wing that never passed the self-test would seal and open. Tink can't be
     * told which provider to use, so [works] checks that both are the same one and the device is
     * classical if they aren't. The app installs no provider, and a provider that appears later
     * isn't noticed.
     */
    private object TinkXWing : XWing {
        /** The service type and name under which a provider offers suite 0x0002's HPKE (the suite name Tink passes to the platform). */
        private const val HPKE_SERVICE = "ConscryptHpke"
        private const val HPKE_SUITE = "XWING/HKDF_SHA256/AES_256_GCM"

        private val PROBE_INFO = "kinfold x-wing probe".encodeToByteArray()
        private val PROBE_SECRET = ByteArray(32) { it.toByte() }

        /**
         * Whether the platform makes an X-Wing key, imports it, seals a secret to it and opens
         * that again, with one provider for the keys and the HPKE. That is less than the self-test
         * of §4.4, which also checks the answers; this finds a platform that has only part of
         * X-Wing, whose device would otherwise fail every seal and open, rather than be classical.
         */
        fun works(): Boolean {
            if (!hpkeIsFromKeyProvider()) return false
            val key = generateNow()
            val sealed = sealNow(key.publicKey, PROBE_INFO, PROBE_SECRET)
            return keyNow(key.seed, key.publicKey).openNow(sealed.enc, PROBE_INFO, sealed.ciphertext)?.contentEquals(PROBE_SECRET) == true
        }

        /**
         * Whether the provider that makes X-Wing keys for Tink is the first installed one that
         * offers its HPKE. If none says it offers it, the probe's own seal decides.
         */
        private fun hpkeIsFromKeyProvider(): Boolean {
            val keys = ConscryptUtil.providerOrNull() ?: return false
            val hpke = Security.getProviders().firstOrNull { it.getService(HPKE_SERVICE, HPKE_SUITE) != null }
            return hpke == null || hpke === keys
        }

        fun generateNow(): XWingKeyPair {
            val key = KeysetHandle.newBuilder()
                .addEntry(KeysetHandle.generateEntryFromParameters(XWING_SUITE).withRandomId().makePrimary())
                .build()
                .primary.key as HpkePrivateKey
            return XWingKeyPair(key.privateKeyBytes.toByteArray(InsecureSecretKeyAccess.get()), key.publicKey.publicKeyBytes.toByteArray())
        }

        fun keyNow(seed: ByteArray, publicKey: ByteArray): Key {
            require(seed.size == 32 && publicKey.size == XWingChecks.PUBLIC_KEY_SIZE) { "an X-Wing seed is 32 bytes and its public key 1,216" }
            val pub = publicKey.copyOf()
            val decrypt = KeysetHandle.newBuilder()
                .addEntry(
                    KeysetHandle.importKey(
                        HpkePrivateKey.create(
                            HpkePublicKey.create(XWING_SUITE, Bytes.copyFrom(pub), null),
                            SecretBytes.copyFrom(seed, InsecureSecretKeyAccess.get()),
                        ),
                    ).withRandomId().makePrimary(),
                )
                .build()
                .getPrimitive(RegistryConfiguration.get(), HybridDecrypt::class.java)
            return Key(pub, decrypt)
        }

        fun sealNow(publicKey: ByteArray, info: ByteArray, plaintext: ByteArray): HpkeSealed {
            val sealed = KeysetHandle.newBuilder()
                .addEntry(KeysetHandle.importKey(HpkePublicKey.create(XWING_SUITE, Bytes.copyFrom(publicKey), null)).withRandomId().makePrimary())
                .build()
                .getPrimitive(RegistryConfiguration.get(), HybridEncrypt::class.java)
                .encrypt(plaintext, info)
            return HpkeSealed(sealed.copyOfRange(0, XWING_ENC_SIZE), sealed.copyOfRange(XWING_ENC_SIZE, sealed.size))
        }

        override suspend fun generate(): XWingKeyPair = generateNow()

        override suspend fun key(seed: ByteArray, publicKey: ByteArray): HpkeKey = keyNow(seed, publicKey)

        override suspend fun seal(publicKey: ByteArray, info: ByteArray, plaintext: ByteArray): HpkeSealed = sealNow(publicKey, info, plaintext)

        class Key(publicKey: ByteArray, private val decrypt: HybridDecrypt) : HpkeKey {
            private val pub = publicKey.copyOf()

            override val publicKey: ByteArray get() = pub.copyOf()

            fun openNow(enc: ByteArray, info: ByteArray, ciphertext: ByteArray): ByteArray? {
                if (enc.size != XWING_ENC_SIZE) return null
                return try {
                    decrypt.decrypt(enc + ciphertext, info)
                } catch (_: GeneralSecurityException) {
                    null
                } catch (_: RuntimeException) {
                    null
                }
            }

            override suspend fun open(enc: ByteArray, info: ByteArray, ciphertext: ByteArray): ByteArray? = openNow(enc, info, ciphertext)
        }
    }

    private companion object {
        init {
            HybridConfig.register()
        }

        private const val XWING_ENC_SIZE = 1120

        /** Cipher suite 0x0002's HPKE, with no Tink prefix: the ciphertext is enc ‖ ct. */
        val XWING_SUITE: HpkeParameters = HpkeParameters.builder()
            .setVariant(HpkeParameters.Variant.NO_PREFIX)
            .setKemId(HpkeParameters.KemId.X_WING)
            .setKdfId(HpkeParameters.KdfId.HKDF_SHA256)
            .setAeadId(HpkeParameters.AeadId.AES_256_GCM)
            .build()

        /** Cipher suite 0x0001's HPKE, with no Tink prefix: the ciphertext is enc ‖ ct. */
        val SUITE: HpkeParameters = HpkeParameters.builder()
            .setVariant(HpkeParameters.Variant.NO_PREFIX)
            .setKemId(HpkeParameters.KemId.DHKEM_X25519_HKDF_SHA256)
            .setKdfId(HpkeParameters.KdfId.HKDF_SHA256)
            .setAeadId(HpkeParameters.AeadId.AES_256_GCM)
            .build()
    }
}
