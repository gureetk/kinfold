// SPDX-License-Identifier: AGPL-3.0-or-later

// Checks pq.mjs: its known answer is the vectors' post_quantum.self_test, X-Wing that opens it
// to anything else fails, and a browser without X-Wing makes no X-Wing key.
// Run: node pq_test.mjs (internal/webmap runs it when node is found). Node 26.10 and later have
// X-Wing in WebCrypto, and run every check; an older Node checks only what happens without it,
// unless KINFOLD_REQUIRE_XWING=1, as CI sets, makes that a failure.

import { readFile } from 'node:fs/promises';
import * as K from './kinfold.mjs';
import { SELF_TEST, passesKnownAnswer, xwingStatus, newXWingKey } from './pq.mjs';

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
  check('without X-Wing, no key', await newXWingKey() === null);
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
  const k = await newXWingKey();
  check('a new key', k !== null && k.pub.length === K.XWING_PUB_LEN && !K.xwingKeyInvalid(k.pub));
  // The key, kept as IndexedDB keeps it, opens what is sealed to its public half.
  const info = K.randomBytes(32), secret = K.randomBytes(32);
  const { enc, ct } = await K.xwingSeal(k.pub, info, secret);
  const kept = structuredClone(k.key);
  check('the kept key opens', K.bytesEqual(await K.xwingOpen(enc, { key: kept }, info, ct) ?? new Uint8Array(0), secret));
  check('two keys differ', !K.bytesEqual((await newXWingKey()).pub, k.pub));
}

if (failed) process.exit(1);
console.log('pq.mjs: ok');
