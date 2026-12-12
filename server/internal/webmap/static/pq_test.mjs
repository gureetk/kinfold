// SPDX-License-Identifier: AGPL-3.0-or-later

// Checks pq.mjs: its known answer is the vectors' post_quantum.self_test, X-Wing that opens it
// to anything else fails, a browser without X-Wing makes no X-Wing key, and a new key's seed is
// kept sealed: it opens only under its own sealing key, device ID and key ID, to a key that
// can't be exported.
// Run: node pq_test.mjs (internal/webmap runs it when node is found). Node 26.10 and later have
// X-Wing in WebCrypto, and run every check; an older Node checks only what happens without it,
// unless KINFOLD_REQUIRE_XWING=1, as CI sets, makes that a failure.

import { readFile } from 'node:fs/promises';
import * as K from './kinfold.mjs';
import { SELF_TEST, passesKnownAnswer, xwingStatus, newXWingKey, openXWingKey, keptXWingKey } from './pq.mjs';

let failed = 0;
const check = (what, ok) => { if (!ok) { failed++; console.error('FAIL', what); } };

const vectors = JSON.parse(await readFile(new URL('../../../../spec/vectors/kinfold-v0.json', import.meta.url), 'utf8'));
const v = vectors.post_quantum.self_test;
for (const k of ['seed', 'pub', 'info', 'enc', 'ct', 'secret']) check(`the self-test's ${k} is the vectors'`, SELF_TEST[k] === v[k]);

/** h with its last byte changed. */
const changed = h => h.slice(0, -2) + ((parseInt(h.slice(-2), 16) ^ 1).toString(16).padStart(2, '0'));

if (process.env.KINFOLD_REQUIRE_XWING === '1') check('this Node has X-Wing (KINFOLD_REQUIRE_XWING=1)', K.xwingAvailable());
if (!K.xwingAvailable()) {
  check('without X-Wing, unsupported', await xwingStatus() === 'unsupported');
  check('without X-Wing, no key', await newXWingKey(null, K.randomBytes(16), (await K.generateDecryptionKey()).pub) === null);
  check('without X-Wing, the known answer fails', !await passesKnownAnswer());
  console.log('pq_test: this Node has no X-Wing, so only its absence was checked');
} else {
  check('ready', await xwingStatus() === 'ready');
  check('the known answer passes', await passesKnownAnswer());
  // X-Wing of another version gets another answer, or another public key from the seed.
  check('another secret fails', !await passesKnownAnswer({ ...SELF_TEST, secret: changed(SELF_TEST.secret) }));
  check('another public key fails', !await passesKnownAnswer({ ...SELF_TEST, pub: changed(SELF_TEST.pub) }));
  check('another ciphertext fails', !await passesKnownAnswer({ ...SELF_TEST, ct: changed(SELF_TEST.ct) }));
  check('another enc fails', !await passesKnownAnswer({ ...SELF_TEST, enc: changed(SELF_TEST.enc.slice(0, 64)) + SELF_TEST.enc.slice(64) }));

  const deviceId = K.randomBytes(16), dek = await K.generateDecryptionKey();
  const k = await newXWingKey(null, deviceId, dek.pub);
  check('a new key', k !== null && k.pub.length === K.XWING_PUB_LEN && !K.xwingKeyInvalid(k.pub));
  check('its seed sealed: a 12-byte nonce, 32 bytes and a tag', k.nonce.length === 12 && k.sealed.length === 48);
  const sk = k.sealingKey;
  check('under a new AES-256-GCM key that only wraps and unwraps, and can\'t be exported',
    sk.algorithm.name === 'AES-GCM' && sk.algorithm.length === 256 && !sk.extractable && [...sk.usages].sort().join() === 'unwrapKey,wrapKey');
  const keyId = await K.keyIdOf(dek.pub, k.pub);
  // Kept as IndexedDB keeps it: a structured clone, which keeps AES keys and bytes.
  const kept = structuredClone({ sealingKey: sk, pq: { pub: k.pub, nonce: k.nonce, sealed: k.sealed } });
  const opened = await keptXWingKey(kept.sealingKey, kept.pq, k.pub, deviceId, keyId);
  check('the seed as read back opens, and its key a fresh round trip', opened !== null);
  check('to a key that can\'t be exported', opened?.key.extractable === false);
  let exported = true;
  try { await crypto.subtle.exportKey('raw-seed', opened.key); } catch { exported = false; }
  check('its seed can\'t be read out of it', !exported);
  const info = K.randomBytes(32), secret = K.randomBytes(32);
  const { enc, ct } = await K.xwingSeal(k.pub, info, secret);
  check('the key opened from the seed opens what is sealed to its public half',
    K.bytesEqual(await K.xwingOpen(enc, await openXWingKey(kept.sealingKey, kept.pq, deviceId, keyId), info, ct) ?? new Uint8Array(0), secret));

  // The seal is bound to what it belongs to: anything else, and it doesn't open.
  const opens = async (sealingKey, pq, id, kid) => { try { await openXWingKey(sealingKey, pq, id, kid); return true; } catch { return false; } };
  const flip = b => { const c = b.slice(); c[c.length - 1] ^= 1; return c; };
  check('not for another device', !await opens(sk, k, K.randomBytes(16), keyId));
  check('not for another key ID', !await opens(sk, k, deviceId, flip(keyId)));
  check('not with a changed byte', !await opens(sk, { ...k, sealed: flip(k.sealed) }, deviceId, keyId));
  check('not with another nonce', !await opens(sk, { ...k, nonce: flip(k.nonce) }, deviceId, keyId));
  const other = await newXWingKey(null, deviceId, dek.pub);
  check('not under another sealing key', !await opens(other.sealingKey, k, deviceId, keyId));
  check('the self-test refuses a key that isn\'t the one published', await keptXWingKey(sk, kept.pq, other.pub, deviceId, keyId) === null);

  // A sealing key that is given is kept; each seed has its own nonce.
  const again = await newXWingKey(sk, deviceId, dek.pub);
  check('a given sealing key is used', again.sealingKey === sk && await opens(sk, again, deviceId, await K.keyIdOf(dek.pub, again.pub)));
  check('two keys differ, and so do their nonces', !K.bytesEqual(again.pub, k.pub) && !K.bytesEqual(again.nonce, k.nonce));
}

if (failed) process.exit(1);
console.log('pq.mjs: ok');
