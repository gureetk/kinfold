// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.crypto

import ca.gureet.kinfold.core.wire.hexBytes
import kotlin.coroutines.cancellation.CancellationException

/**
 * The self-test of PROTOCOL.md §4.4, which a device passes before it first publishes an X-Wing
 * key and each time the app starts, which covers every update of the app, the operating system
 * and a library the system updates on its own. Three things must hold. The platform's X-Wing
 * opens a known answer, the vectors' `post_quantum.self_test`, to its secret: a library that
 * follows another version of X-Wing fails this. It refuses the same answer under another `info`:
 * a library that ignores `info`, or doesn't check the tag, fails this. And the key the device is
 * about to publish opens a secret sealed to it: a key whose seed and public key don't belong
 * together fails this.
 */
object XWingSelfTest {
    /**
     * Whether [crypto]'s X-Wing passes, with [candidate] as the device's new key. False on a
     * platform without X-Wing, and for anything the platform throws, errors such as a missing
     * class as much as exceptions: a device that fails is classical, and says so where its person
     * can see it. Only a cancelled coroutine is let through.
     */
    suspend fun passes(crypto: Crypto, candidate: XWingKeyPair): Boolean {
        return try {
            val x = crypto.xwing ?: return false
            knownAnswer(x) && roundTrip(crypto, x, candidate)
        } catch (e: CancellationException) {
            throw e
        } catch (_: Throwable) {
            false
        }
    }

    /** The known answer opens to its secret, and not under another `info`. */
    private suspend fun knownAnswer(x: XWing): Boolean {
        val key = x.key(hexBytes(SEED), hexBytes(PUB))
        if (!key.publicKey.contentEquals(hexBytes(PUB))) return false
        val enc = hexBytes(ENC)
        if (XWingChecks.isInvalidEnc(enc)) return false
        if (key.open(enc, hexBytes(INFO), hexBytes(CT))?.contentEquals(hexBytes(SECRET)) != true) return false
        val otherInfo = hexBytes(INFO).also { it[0] = (it[0].toInt() xor 1).toByte() }
        return key.open(enc, otherInfo, hexBytes(CT)) == null
    }

    /** A fresh secret sealed to [candidate]'s public key opens with its seed. */
    private suspend fun roundTrip(crypto: Crypto, x: XWing, candidate: XWingKeyPair): Boolean {
        if (candidate.seed.size != 32 || XWingChecks.isInvalidKey(candidate.publicKey)) return false
        return sealOpen(crypto, x, candidate.publicKey, x.key(candidate.seed, candidate.publicKey))
    }

    /**
     * Whether [key] opens a fresh secret sealed to [publicKey] with [crypto]'s X-Wing: the round
     * trip again, on the key as the device read it back from where it keeps it (§4.4). False for
     * anything the platform throws, as in [passes].
     */
    suspend fun opens(crypto: Crypto, publicKey: ByteArray, key: HpkeKey): Boolean {
        val x = crypto.xwing ?: return false
        return try {
            sealOpen(crypto, x, publicKey, key)
        } catch (e: CancellationException) {
            throw e
        } catch (_: Throwable) {
            false
        }
    }

    private suspend fun sealOpen(crypto: Crypto, x: XWing, publicKey: ByteArray, key: HpkeKey): Boolean {
        if (XWingChecks.isInvalidKey(publicKey)) return false
        val secret = crypto.randomBytes(32)
        val info = hexBytes(INFO)
        val sealed = x.seal(publicKey, info, secret)
        if (XWingChecks.isInvalidEnc(sealed.enc) || sealed.ciphertext.size != 48) return false
        return key.open(sealed.enc, info, sealed.ciphertext)?.contentEquals(secret) == true
    }

    // post_quantum.self_test in spec/vectors/kinfold-v0.json; XWingTest checks that they match.
    internal const val SEED = "338cdd8cb468700540e5c52d18d82f5439174bd2c8e4fa774b6f213b2c67572d"

    internal const val PUB =
        "64004e236a2230bc90097571ffa4c187738a1830c6afb8bbd8f69e0dc647033bc4ee392e2abb4c6d5901cab87b4d65ce415356a4f0b0a1883a64e97ee301bab3" +
        "fb85d8cbbae19987e7358d011405bd6570ff32210b884e48bbcb30879b765a67c332038193635ee5a0a260357c417fa9f616aca36bd2b985ba542465f453c72a" +
        "9736744631a3799c442bad924c5d267ccbe22f0ab34a18723bb95478208135e0183d57205c3b28134605c1edc00d0ce22b4aa3a91932020315a5969994cfc9ab" +
        "9789434e1a4e8e050680b7784fc3c7e989c4b5f660a7960d529435b5dbabfd511c5f8c19b0a7cd3fc78e0a208e5934654e7278af08728cb26f1f118e151a190d" +
        "01aca28a86b4d01b4a943d5b67ad19157da9929197b3af485b470b371d2d778426c4118156cc15719a53b80c2e1031adc63974e0776f3106ea939167192c73c4" +
        "b14bf207afc76d37754326e4706417365eb4c01a12585a37be65f0c2a89b03930a69eef7c49c924d4c667424c88a28cc2f9d68c145981fa5507b61d38ad97689" +
        "c53ac5b3076df12371aa385ea4b929c5c638d3c5be5562504a2c666e2c6d95272cc8b023d6b90d7f2a103cf71e4e7a2823f8c5448928b3c591d046627dd6bdd1" +
        "d0c28294c480ec68cdeb644830b81a9164b89c6f89cb210431c999da3f13db7b266c1e772366dad3b75e10874be8431f6c32c149177975bdd93c99919580d06c" +
        "ae6e6249a1438b1535bff4691350d948ec99a0abc378651b16b9f5c7a0aca6da8a67cdb5a351bc1c6fe68296b24a10949fb1e9cb98038016aac880f634da9a52" +
        "e9acb0030892b30367f6ba87ea0cc4d90b3d2e942d9b18b20ee1abfca20e2f47a691f11332aac7914a53dd75b9ed504bcbb209223724c4934d4cd2c3ac23b727" +
        "14700bfab95d50264f8c0e5f393b6367695ff68624429a9e68bf5679bf3f7566698b6b6250971aa339bd161c67830de9ca19d9b17f2ab76883145d76064dc406" +
        "20e15030ee8a39a0987e6ddc8cbbd4cef0ba5e265c78d5f88b1eeb083b86aaf461877b35b90acab0cb9949c33cbd6dd4644fb700ddb162958976a5721589847e" +
        "4402a89e1a4a1ab6cfb9e467d003981d1530e24a12d9bab09d09b23605b9a3cb5bfe9448d60c77d81b9f627cc88294b9a37c1ddabb6e6e075b3b1b90d735782c" +
        "559430a71d6407ced3e0b70b553476593d59dc5960ba6311c0953573043a5a55e4888449e57dfb7c24cdd9935ba78bcdca595c7a43bce8c8ed3089c596201116" +
        "745f78af0e9a4df735bb7e673465fa0f3e7a23b66b0e2e58bbaa7b57ffb7b82716433c077d04c640c5a15b6fbc92254646858b7c2d7692ddfa405a04075cf879" +
        "645730cd201572fb4e6501cb3bd978ba678003e92da08617a8f27341ab70b62a400d0bb89d42ca516a76e5092c2d23a3adba3a3252b7f80548239123bf20b7e2" +
        "07cb82d1b3c7b96f8c02274d907d60436a9116b8b344929a677e203cab6a46aa0fc45f3427afbed158faa5a7ecec24187c52b2768866181f41b785db155dd4db" +
        "32d2cb9b44001fe261019a597451734ed23706c1ea2c8c4c58765564e4c982cdc7b3a74b95a42833290a4d665542236453c07664c93a1ff38cc9e94363909899" +
        "8bc96de4c4f694f81835c04c28419334818f09762d364add6b9758d3f5f30d0896b3e40f8f72e2ffb9032b6fc8efd3750e721823d1c0e4f45fca816caad95c71"

    internal const val INFO = "b8c2fe4f251f18f8603db0bab35196ec7a46297172b2403d0fd8e1f8a1c6ec56"

    internal const val ENC =
        "fdb9beedfc93df5c0be1200e5822bdc3a44edc5f9361cb35d6ff96568aa78ec85ad5ea56f0951ebda3821edba1427c4d0264edff9e82cbe63272f3b0a9d89bc0" +
        "aef57c88e68a2b6f18de9403baa33d836e95ea89fd9f8a8453af7ac81e08085a8f4d51190bab1271043ad4e22d4e061baa92afa65d5d5782a5b0fef2fc9c4200" +
        "141acc2d14483cb42ede8655b9f821cc760604bea6a11a8c74c0467df4ba8d278e4abb2162753e632f253a302b8d608e2f54485930769994bfb1875752416c81" +
        "3780bb24868c1ed6e24c4f3a8ba793d666c02e50d74f5a0c665fff8e98d8282f2504a4782eeee0494f1268023a54cd243f532f7eea35b7dee740bbdfa250e69e" +
        "c92885d4454a29fb530705d492de1d98d334645e7ea1744a0e26913fdb201ae1395728b3fb71ac164c3a9f664fb4dcbb552852b10822fa93f3d1f57f78a45b29" +
        "dd1e2aef21e3c697da8026cbaaa26115747bd778e707d2ad845ba81c7cbdef8b86c4923585ab58061911e6bab83469e12a8e941ebb309a86f254f70bdc962603" +
        "ab9147f5001a0c7c2a946c0f0bd004d193181d0a9b12153839f746285918b2c037e8489522d85789d55905ea965ffc0116439f304bc359cbf6fde62e9a573c04" +
        "8a0013f18e6f74efe6b46e047d66825851c081d714d6c8bf6b4b65d973b7ba223ac2f71eb795a50488c3ff12ae390c3c22895d1a37e7e0c64f19f9fbe6790f2c" +
        "0c65242d0bd874571441d74bef243e373da41349b0f192242a58efb1884c472f34bace4fda5e7019852c99cad243b9cad758328657ce52ff0aaf2ad7307c7296" +
        "4e1a12502af83fb433b63faf6895bc17e81b44d41a0cc4715c4519c1d392e8b14da90cedcc6064b2cdd18a8242993c8d05c143a052e109be18f26df5f9af5e89" +
        "a94faacaba80ec718f325ad48ade5062680caa2f41a1ae1d6f023128bbd6099ee26682a6d4cad06a071219d2439fe24b7d496d25471f6d036ffd58566ee64924" +
        "dc9d6f2640639cac3ff66a68c9a2a01b5cb5639bf9aaac071edd00aa02e6e96249915294f36fa96ac5c465431ba45ad2dd4a62cd95268191c8aa5918b118a688" +
        "edc283d85ec305e991edf9bd8d3c7a99a26d113ba5a8f43692b969f8ce0041760b90883899a838e45c57cc48664ebbc4c008e56fa8e498c3c20439e3fe6a0f23" +
        "b281a716f2005410c30cd59fa480b6dcb0be27f704961cc35c53ab3e9a85566bf6e7115e5f164c1dbdeb8316dd25145880c9290289f66a32f36da1e27edccf3c" +
        "99281901aa354059e2b5f03a87cd64fad4a14389dd267f6affa68ce1867572124d23ad84c20d94500b79d151830064d4a526c478da38f86c48a3f07d2a0eab66" +
        "87a2a9d2e4c1754fa1f86d557e62af0f40663a2172a2891be0fdab6a3a54a65ce726cdc2a68148d905b40d4b1c502db79d909deb31a98268ffa6b5218f92ad64" +
        "9cf8d3c178bf9bfb47ff05a921f8ee4a2e8a22a91d1dfc2f36463a32d68ab5a346267392a10ee2691e58ef5f19a69d1659684893c7a349503007469f49af1ae4" +
        "b8e90c21fd089c7a1c58768b99a637339a066671914aa80c68803c955485c240"

    internal const val CT = "96a1d89dbbd8bdbb8356aa65d939fde07ea45be2132f14d0517174767f221f268324976980f22161e9b43aa65134804d"

    internal const val SECRET = "a1b64fae1ae936071c33d5d1b769326c1e992c35167747fd870bc5d0b1d616e0"
}
