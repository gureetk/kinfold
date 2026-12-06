// SPDX-License-Identifier: AGPL-3.0-or-later

// Post-quantum encryption in this browser (PROTOCOL.md §4.4): whether its WebCrypto has X-Wing,
// the self-test it passes before this page publishes an X-Wing key, and how the page keeps one.
// Chrome and Edge 155 and later have X-Wing as the hybrid KEM 'MLKEM768-X25519'; any other
// browser is classical, and the page says so.
//
// How the page keeps an X-Wing key. Chromium 158 can't keep a non-extractable X-Wing CryptoKey:
// a structured clone of one is null, and so is an IndexedDB record that holds one, while X25519,
// Ed25519 and AES keys are kept. So the page keeps the key's 32-byte seed instead, sealed with
// AES-256-GCM under a non-extractable AES key that the device record holds, as a phone keeps its
// seed sealed by its security hardware (§4.4, Appendix C). The X-Wing key is extractable only
// until wrapKey has sealed its seed, inside WebCrypto; from then on the page uses a
// non-extractable key that unwrapKey opens from the sealed seed.
//
// What it costs: a script running in this page can unwrap the sealed seed as an extractable key,
// export the seed and send it away, where it could otherwise only use the key while the page is
// open. The page's scripts come from the family's own server, which can already read everything
// the page shows while it is open.

import * as K from './kinfold.mjs';

/**
 * post_quantum.self_test in spec/vectors/kinfold-v0.json, which pq_test.mjs checks: a suite
 * 0x0002 wrap whose answer is known. A browser whose X-Wing follows another version of the draft
 * opens it to something else, or not at all.
 */
export const SELF_TEST = Object.freeze({
  seed: '338cdd8cb468700540e5c52d18d82f5439174bd2c8e4fa774b6f213b2c67572d',
  pub:
    '64004e236a2230bc90097571ffa4c187738a1830c6afb8bbd8f69e0dc647033bc4ee392e2abb4c6d5901cab87b4d65ce415356a4f0b0a1883a64e97ee301bab3' +
    'fb85d8cbbae19987e7358d011405bd6570ff32210b884e48bbcb30879b765a67c332038193635ee5a0a260357c417fa9f616aca36bd2b985ba542465f453c72a' +
    '9736744631a3799c442bad924c5d267ccbe22f0ab34a18723bb95478208135e0183d57205c3b28134605c1edc00d0ce22b4aa3a91932020315a5969994cfc9ab' +
    '9789434e1a4e8e050680b7784fc3c7e989c4b5f660a7960d529435b5dbabfd511c5f8c19b0a7cd3fc78e0a208e5934654e7278af08728cb26f1f118e151a190d' +
    '01aca28a86b4d01b4a943d5b67ad19157da9929197b3af485b470b371d2d778426c4118156cc15719a53b80c2e1031adc63974e0776f3106ea939167192c73c4' +
    'b14bf207afc76d37754326e4706417365eb4c01a12585a37be65f0c2a89b03930a69eef7c49c924d4c667424c88a28cc2f9d68c145981fa5507b61d38ad97689' +
    'c53ac5b3076df12371aa385ea4b929c5c638d3c5be5562504a2c666e2c6d95272cc8b023d6b90d7f2a103cf71e4e7a2823f8c5448928b3c591d046627dd6bdd1' +
    'd0c28294c480ec68cdeb644830b81a9164b89c6f89cb210431c999da3f13db7b266c1e772366dad3b75e10874be8431f6c32c149177975bdd93c99919580d06c' +
    'ae6e6249a1438b1535bff4691350d948ec99a0abc378651b16b9f5c7a0aca6da8a67cdb5a351bc1c6fe68296b24a10949fb1e9cb98038016aac880f634da9a52' +
    'e9acb0030892b30367f6ba87ea0cc4d90b3d2e942d9b18b20ee1abfca20e2f47a691f11332aac7914a53dd75b9ed504bcbb209223724c4934d4cd2c3ac23b727' +
    '14700bfab95d50264f8c0e5f393b6367695ff68624429a9e68bf5679bf3f7566698b6b6250971aa339bd161c67830de9ca19d9b17f2ab76883145d76064dc406' +
    '20e15030ee8a39a0987e6ddc8cbbd4cef0ba5e265c78d5f88b1eeb083b86aaf461877b35b90acab0cb9949c33cbd6dd4644fb700ddb162958976a5721589847e' +
    '4402a89e1a4a1ab6cfb9e467d003981d1530e24a12d9bab09d09b23605b9a3cb5bfe9448d60c77d81b9f627cc88294b9a37c1ddabb6e6e075b3b1b90d735782c' +
    '559430a71d6407ced3e0b70b553476593d59dc5960ba6311c0953573043a5a55e4888449e57dfb7c24cdd9935ba78bcdca595c7a43bce8c8ed3089c596201116' +
    '745f78af0e9a4df735bb7e673465fa0f3e7a23b66b0e2e58bbaa7b57ffb7b82716433c077d04c640c5a15b6fbc92254646858b7c2d7692ddfa405a04075cf879' +
    '645730cd201572fb4e6501cb3bd978ba678003e92da08617a8f27341ab70b62a400d0bb89d42ca516a76e5092c2d23a3adba3a3252b7f80548239123bf20b7e2' +
    '07cb82d1b3c7b96f8c02274d907d60436a9116b8b344929a677e203cab6a46aa0fc45f3427afbed158faa5a7ecec24187c52b2768866181f41b785db155dd4db' +
    '32d2cb9b44001fe261019a597451734ed23706c1ea2c8c4c58765564e4c982cdc7b3a74b95a42833290a4d665542236453c07664c93a1ff38cc9e94363909899' +
    '8bc96de4c4f694f81835c04c28419334818f09762d364add6b9758d3f5f30d0896b3e40f8f72e2ffb9032b6fc8efd3750e721823d1c0e4f45fca816caad95c71',
  info: 'b8c2fe4f251f18f8603db0bab35196ec7a46297172b2403d0fd8e1f8a1c6ec56',
  enc:
    'fdb9beedfc93df5c0be1200e5822bdc3a44edc5f9361cb35d6ff96568aa78ec85ad5ea56f0951ebda3821edba1427c4d0264edff9e82cbe63272f3b0a9d89bc0' +
    'aef57c88e68a2b6f18de9403baa33d836e95ea89fd9f8a8453af7ac81e08085a8f4d51190bab1271043ad4e22d4e061baa92afa65d5d5782a5b0fef2fc9c4200' +
    '141acc2d14483cb42ede8655b9f821cc760604bea6a11a8c74c0467df4ba8d278e4abb2162753e632f253a302b8d608e2f54485930769994bfb1875752416c81' +
    '3780bb24868c1ed6e24c4f3a8ba793d666c02e50d74f5a0c665fff8e98d8282f2504a4782eeee0494f1268023a54cd243f532f7eea35b7dee740bbdfa250e69e' +
    'c92885d4454a29fb530705d492de1d98d334645e7ea1744a0e26913fdb201ae1395728b3fb71ac164c3a9f664fb4dcbb552852b10822fa93f3d1f57f78a45b29' +
    'dd1e2aef21e3c697da8026cbaaa26115747bd778e707d2ad845ba81c7cbdef8b86c4923585ab58061911e6bab83469e12a8e941ebb309a86f254f70bdc962603' +
    'ab9147f5001a0c7c2a946c0f0bd004d193181d0a9b12153839f746285918b2c037e8489522d85789d55905ea965ffc0116439f304bc359cbf6fde62e9a573c04' +
    '8a0013f18e6f74efe6b46e047d66825851c081d714d6c8bf6b4b65d973b7ba223ac2f71eb795a50488c3ff12ae390c3c22895d1a37e7e0c64f19f9fbe6790f2c' +
    '0c65242d0bd874571441d74bef243e373da41349b0f192242a58efb1884c472f34bace4fda5e7019852c99cad243b9cad758328657ce52ff0aaf2ad7307c7296' +
    '4e1a12502af83fb433b63faf6895bc17e81b44d41a0cc4715c4519c1d392e8b14da90cedcc6064b2cdd18a8242993c8d05c143a052e109be18f26df5f9af5e89' +
    'a94faacaba80ec718f325ad48ade5062680caa2f41a1ae1d6f023128bbd6099ee26682a6d4cad06a071219d2439fe24b7d496d25471f6d036ffd58566ee64924' +
    'dc9d6f2640639cac3ff66a68c9a2a01b5cb5639bf9aaac071edd00aa02e6e96249915294f36fa96ac5c465431ba45ad2dd4a62cd95268191c8aa5918b118a688' +
    'edc283d85ec305e991edf9bd8d3c7a99a26d113ba5a8f43692b969f8ce0041760b90883899a838e45c57cc48664ebbc4c008e56fa8e498c3c20439e3fe6a0f23' +
    'b281a716f2005410c30cd59fa480b6dcb0be27f704961cc35c53ab3e9a85566bf6e7115e5f164c1dbdeb8316dd25145880c9290289f66a32f36da1e27edccf3c' +
    '99281901aa354059e2b5f03a87cd64fad4a14389dd267f6affa68ce1867572124d23ad84c20d94500b79d151830064d4a526c478da38f86c48a3f07d2a0eab66' +
    '87a2a9d2e4c1754fa1f86d557e62af0f40663a2172a2891be0fdab6a3a54a65ce726cdc2a68148d905b40d4b1c502db79d909deb31a98268ffa6b5218f92ad64' +
    '9cf8d3c178bf9bfb47ff05a921f8ee4a2e8a22a91d1dfc2f36463a32d68ab5a346267392a10ee2691e58ef5f19a69d1659684893c7a349503007469f49af1ae4' +
    'b8e90c21fd089c7a1c58768b99a637339a066671914aa80c68803c955485c240',
  ct: '96a1d89dbbd8bdbb8356aa65d939fde07ea45be2132f14d0517174767f221f268324976980f22161e9b43aa65134804d',
  secret: 'a1b64fae1ae936071c33d5d1b769326c1e992c35167747fd870bc5d0b1d616e0',
});

/**
 * Whether X-Wing opens the known answer to its secret and refuses it under another info, and
 * derives the known public key from the seed where WebCrypto can say what it is (getPublicKey).
 * Opening the answer already needs the seed's whole key.
 */
export async function passesKnownAnswer(v = SELF_TEST) {
  try {
    const seed = K.fromHex(v.seed);
    if (typeof globalThis.crypto?.subtle?.getPublicKey === 'function' && K.toHex(await K.xwingPublicFromSeed(seed)) !== v.pub) return false;
    const key = await K.importXWingKey(seed);
    const enc = K.fromHex(v.enc), info = K.fromHex(v.info), ct = K.fromHex(v.ct);
    const pt = await K.xwingOpen(enc, key, info, ct);
    if (!pt || K.toHex(pt) !== v.secret) return false;
    info[0] ^= 1;
    return await K.xwingOpen(enc, key, info, ct) === null;
  } catch {
    return false;
  }
}

let verdict = null;

/**
 * 'ready' if this browser has X-Wing and it passes the known answer, 'unsupported' if it has no
 * X-Wing, 'failed' if it has one that fails. Decided once each time the page loads, which covers
 * every update of the browser and of the page.
 */
export function xwingStatus() {
  verdict ??= (async () => (!K.xwingAvailable() ? 'unsupported' : await passesKnownAnswer() ? 'ready' : 'failed'))();
  return verdict;
}

/** AES-256-GCM's nonce, fresh for each seed sealed. */
const NONCE_LEN = 12;
const SEALED_LEN = K.XWING_SEED_LEN + 16;
const SEALED_FOR = new TextEncoder().encode('kinfold web map: X-Wing seed');

/**
 * The additional data a sealed seed is bound to: what it is, the device's ID and the key ID of the
 * decryption key it is the X-Wing half of. A sealed seed moved to another key or another device's
 * record doesn't open.
 */
const binding = (deviceId, keyId) => K.concat(SEALED_FOR, deviceId, keyId);

/** A new key to seal X-Wing seeds under: AES-256-GCM, non-extractable, for wrapKey and unwrapKey alone. */
function newSealingKey() {
  return crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['wrapKey', 'unwrapKey']);
}

/**
 * A new X-Wing key for the decryption key whose X25519 half is dekPub, sealed as the device record
 * keeps it: { pub, nonce, sealed, sealingKey }, sealed being the 32-byte seed under sealingKey,
 * the one given or, without one, a new one. Null unless X-Wing passed the known answer and the
 * new key is valid (§3.5). Nothing is published yet: keptXWingKey decides that, on the record as
 * read back.
 */
export async function newXWingKey(sealingKey, deviceId, dekPub) {
  if (await xwingStatus() !== 'ready') return null;
  try {
    sealingKey ??= await newSealingKey();
    // Extractable only so that wrapKey can seal its seed, inside WebCrypto: the seed never sits in
    // a JavaScript array, and this key is dropped once it is sealed.
    const kp = await crypto.subtle.generateKey({ name: K.XWING }, true, ['encapsulateBits', 'decapsulateBits']);
    const pub = new Uint8Array(await crypto.subtle.exportKey('raw-public', kp.publicKey));
    if (K.xwingKeyInvalid(pub)) return null;
    const nonce = K.randomBytes(NONCE_LEN);
    const ad = binding(deviceId, await K.keyIdOf(dekPub, pub));
    const sealed = new Uint8Array(await crypto.subtle.wrapKey('raw-seed', kp.privateKey, sealingKey, { name: 'AES-GCM', iv: nonce, additionalData: ad }));
    if (sealed.length !== SEALED_LEN) return null;
    return { pub, nonce, sealed, sealingKey };
  } catch {
    return null;
  }
}

/**
 * The X-Wing key of a sealed seed ({ nonce, sealed }, as the device record keeps it), as { key }
 * for xwingOpen: non-extractable, so nothing can read the seed out of it. Throws if it doesn't
 * open: another sealing key, another device or key ID, or bytes that changed.
 */
export async function openXWingKey(sealingKey, kept, deviceId, keyId) {
  const key = await crypto.subtle.unwrapKey('raw-seed', kept.sealed, sealingKey,
    { name: 'AES-GCM', iv: kept.nonce, additionalData: binding(deviceId, keyId) }, { name: K.XWING }, false, ['decapsulateBits']);
  return { key };
}

/**
 * §4.4, the self-test's second step on the key as this browser keeps it: kept, a sealed seed read
 * back from where the device keeps it, opens to a key that opens a secret freshly sealed to pub.
 * That key, as { key }, or null: the browser then publishes no X-Wing key.
 */
export async function keptXWingKey(sealingKey, kept, pub, deviceId, keyId) {
  try {
    const k = await openXWingKey(sealingKey, kept, deviceId, keyId);
    const secret = K.randomBytes(32);
    const info = K.fromHex(SELF_TEST.info);
    const { enc, ct } = await K.xwingSeal(pub, info, secret);
    if (enc.length !== K.XWING_ENC_LEN || ct.length !== 48) return null;
    const back = await K.xwingOpen(enc, k, info, ct);
    return back && K.bytesEqual(back, secret) ? k : null;
  } catch {
    return null;
  }
}
