// SPDX-License-Identifier: AGPL-3.0-or-later

// Checks what device.mjs keeps after the browser leaves, and how it judges 30 days unused: by the
// server's clock, whatever the computer's says, and keeping nothing once it has forgotten.
// Then how it keeps post-quantum encryption (§4.4): it gains X-Wing at once, never drops it,
// and opens a suite 0x0002 wrap with the key it kept.
// Run: node device_test.mjs (internal/webmap runs it when node is found). Opening a real X-Wing
// wrap needs Node 26.10 or later; an older Node skips that part, unless KINFOLD_REQUIRE_XWING=1.

import { Api, TrustedClock, WebDevice, IDLE_LIMIT, RENEW_EVERY, BUNDLE_LIFE, FEATURES, postQuantumState } from './device.mjs';
import { MemoryStore } from './store.mjs';
import * as K from './kinfold.mjs';
import * as PQ from './pq.mjs';

let failed = 0;
const check = (what, ok) => { if (!ok) { failed++; console.error('FAIL', what); } };

const DAY = 86_400_000;
const NOW = 1_793_635_200_000;

/** A device last used at usedAt, whose server says it is serverNow, or says nothing for null. */
async function device(usedAt, serverNow) {
  const store = new MemoryStore();
  const clock = new TrustedClock(usedAt);
  const api = new Api('/api', { fetch: async () => { throw new Error('no network here'); }, clock });
  const rec = { deviceId: new Uint8Array(16), accountId: new Uint8Array(16), usedAt, serverTime: usedAt };
  await store.put('device', rec);
  await store.put('circle:01', { id: new Uint8Array(16).fill(1), removed: false });
  await store.put('family', { names: { a: 'Ann' } });
  const d = await WebDevice.load(api, store);
  // The server answers with its time; logging in would go on from here.
  d.checkServer = async () => { if (serverNow !== null) clock.observe(serverNow); };
  d.login = async () => { throw new Error('logged in'); };
  return { d, store };
}

// Unused for longer than the limit by the server's clock: open() says so before logging in,
// even if the computer's clock was set back to a day after the last use.
{
  const realNow = Date.now;
  Date.now = () => NOW + DAY;
  try {
    const { d } = await device(NOW, NOW + IDLE_LIMIT + DAY);
    check('idle by the server\'s clock', await d.open() === false);
    const fresh = await device(NOW, NOW + DAY);
    let loggedIn = false;
    try { await fresh.d.open(); } catch (e) { loggedIn = e.message === 'logged in'; }
    check('used yesterday: it logs in', loggedIn);
    const silent = await device(NOW, null);
    let refused = false;
    try { await silent.d.open(); } catch (e) { refused = e.message.includes('time'); }
    check('a server that gives no time is refused', refused);
  } finally {
    Date.now = realNow;
  }
}

// Forgetting clears the store, and nothing saved after brings anything back.
{
  const { d, store } = await device(NOW, NOW);
  d.saveReplaySoon();
  await d.forget();
  check('the store is empty', (await store.keys()).length === 0);
  await d.saveDevice();
  await d.saveCircle({ id: new Uint8Array(16).fill(2) });
  await d.saveCursor('c');
  d.saveReplaySoon();
  await d.flush();
  await new Promise(r => setTimeout(r, 2100));
  check('and stays empty', (await store.keys()).length === 0);
}

// ---- post-quantum encryption ----

/** An X-Wing key: the platform's when it has X-Wing, else one whose public half is only well-formed. */
async function xwingKey() {
  if (K.xwingAvailable()) return PQ.newXWingKey();
  return { key: { fake: true }, pub: K.concat(new Uint8Array(1184), (await K.generateDecryptionKey()).pub) };
}

/** X-Wing as a browser has it: status is 'ready', 'unsupported' or 'failed'; makes keys only when ready and makeKeys. */
function xwing(status, makeKeys = true) {
  return { xwingStatus: async () => status, newXWingKey: async () => (status === 'ready' && makeKeys ? xwingKey() : null) };
}

/** A linked browser in no family yet, with a bundle from NOW, with an X-Wing key or without. */
async function linked(pq) {
  const store = new MemoryStore();
  const clock = new TrustedClock(NOW);
  clock.observe(NOW + 60_000);
  const api = new Api('/api', { fetch: async () => { throw new Error('no network here'); }, clock });
  const accountId = K.randomBytes(16);
  const dsk = await K.generateSigningKey();
  const dek = await K.generateDecryptionKey();
  const pqKey = pq ? await xwingKey() : null;
  const bundle = await K.buildKeyBundle(dsk, {
    account_id: accountId, dek_pub: dek.pub, pq_pub: pqKey?.pub ?? new Uint8Array(0),
    not_before: BigInt(NOW), not_after: BigInt(NOW + BUNDLE_LIFE), features: FEATURES,
  });
  const rec = {
    deviceId: await K.deviceIdOf(dsk.pub), accountId, dsk, bundle, notBefore: NOW, usedAt: NOW, serverTime: NOW,
    deks: [{ keyId: K.toHex(await K.keyIdOf(dek.pub, pqKey?.pub)), key: dek.key, pub: dek.pub, pq: pqKey, retiredAt: null }],
  };
  await store.put('device', rec);
  return { d: await WebDevice.load(api, store), store, clock };
}

const bundleOf = d => K.parseKeyBundle(d.rec.bundle);

// A classical browser stays classical, and says why.
{
  const { d } = await linked(false);
  d.xwing = xwing('unsupported');
  check('no X-Wing: nothing renewed', await d.renewKey() === false && !K.hasPq(bundleOf(d)));
  check('no X-Wing: unsupported', d.postQuantum === 'unsupported');
  d.xwing = xwing('failed');
  check('failed check: still nothing', await d.renewKey() === false && d.postQuantum === 'failed');
  d.xwing = xwing('ready', false);
  check('ready but no key passes: failed, and nothing renewed', await d.renewKey() === false && d.postQuantum === 'failed');
}

// A browser that gains X-Wing replaces its bundle at once, long before it is due, keeps the
// new key's X-Wing half beside its X25519 half, and from then on is 'on'.
{
  const { d, store } = await linked(false);
  let changes = 0;
  d.listeners.onChange = () => { changes++; };
  d.xwing = xwing('ready');
  check('gains X-Wing at once', await d.renewKey() === true);
  const b = bundleOf(d);
  const k = d.rec.deks.at(-1);
  check('the bundle has an X-Wing key', K.hasPq(b) && K.bytesEqual(b.pq_pub, k.pq.pub));
  check('the key ID covers both halves', k.keyId === K.toHex(await K.keyIdOf(b.dek_pub, b.pq_pub)) && k.keyId !== d.rec.deks[0].keyId);
  check('the old key is retired, not dropped', d.rec.deks.length === 2 && d.rec.deks[0].retiredAt !== null);
  check('on', d.postQuantum === 'on' && changes === 1);
  check('the bundle is valid', await K.keyBundleValidFor(b, d.rec.dsk.pub, d.accountId));
  const saved = await store.get('device');
  check('it is saved', K.bytesEqual(saved.bundle, d.rec.bundle) && K.bytesEqual(saved.deks.at(-1).pq.pub, k.pq.pub));
  check('not again until it is due', await d.renewKey() === false && bundleOf(d).not_before === b.not_before);
  check('the keys carry the X-Wing half', d.keys().get(k.keyId).pq !== undefined && d.keys().get(d.rec.deks[0].keyId).pq === undefined);
}

// Once a bundle had an X-Wing key, every later one has one: a browser whose X-Wing fails, or
// can't make a key, publishes nothing, however due, and says it lost post-quantum encryption.
{
  const { d, clock } = await linked(true);
  const before = d.rec.bundle;
  d.xwing = xwing('ready');
  check('due with X-Wing: renews with X-Wing', await d.renewKey(true) === true && K.hasPq(bundleOf(d)) && d.postQuantum === 'on');
  const kept = d.rec.bundle;
  check('the new bundle replaced the first', !K.bytesEqual(kept, before));
  d.xwing = xwing('failed');
  check('X-Wing fails: nothing renewed', await d.renewKey(true) === false && K.bytesEqual(d.rec.bundle, kept));
  check('lost', d.postQuantum === 'lost');
  d.xwing = xwing('unsupported');
  clock.observe(NOW + RENEW_EVERY + DAY);
  check('X-Wing gone, and due: still nothing', await d.renewKey() === false && K.bytesEqual(d.rec.bundle, kept) && d.postQuantum === 'lost');
  d.xwing = xwing('ready', false);
  check('X-Wing can\'t make a key: nothing', await d.renewKey() === false && K.bytesEqual(d.rec.bundle, kept) && d.postQuantum === 'lost');
  d.xwing = xwing('ready');
  check('X-Wing back: renews, and on again', await d.renewKey() === true && K.hasPq(bundleOf(d)) && d.postQuantum === 'on');
}

check('state: lost first', postQuantumState(true, 'ready', true) === 'lost' && postQuantumState(false, 'unsupported', true) === 'lost');
check('state: on with a key', postQuantumState(true, 'ready', false) === 'on');
check('state: starting', postQuantumState(false, 'ready', false) === 'starting');
check('state: as the browser is', postQuantumState(false, 'unsupported', false) === 'unsupported' && postQuantumState(false, 'failed', false) === 'failed');

if (process.env.KINFOLD_REQUIRE_XWING === '1') check('this Node has X-Wing (KINFOLD_REQUIRE_XWING=1)', K.xwingAvailable());

// With the platform's X-Wing: a suite 0x0002 wrap to this browser opens with the key it kept,
// after a reload too, and a suite 0x0001 wrap still opens with the X25519 half.
if (K.xwingAvailable()) {
  const { d, store } = await linked(false);
  d.xwing = PQ;
  check('gains real X-Wing', await d.renewKey() === true && d.postQuantum === 'on');
  const b = bundleOf(d);
  const me = { device_id: d.deviceId, key_id: await K.keyIdOf(b.dek_pub, b.pq_pub), dek_pub: b.dek_pub, pq_pub: b.pq_pub };
  // sealWraps passes the recipient, openWrap the wrap: either way the same info.
  const info = async x => K.concat(x.recipient_device_id ?? x.device_id, x.key_id, K.u16(x.suite));
  for (const suite of [K.SUITE_XWING, K.SUITE]) {
    const secret = K.randomBytes(32);
    const wraps = await K.sealWraps([{ ...me, suite }], secret, info);
    const again = await WebDevice.load(d.api, store);
    for (const [what, dev] of [['', d], [' after a reload', again]]) {
      const opened = await K.openWrap(wraps, d.deviceId, dev.keys(), info);
      check(`suite ${suite} opens${what}`, opened.secret && K.bytesEqual(opened.secret, secret));
    }
  }

  // What it sends: each wrap's suite follows from its own bundle and the recipient's, as the log
  // has them (§4.6), and the X-Wing phone opens its wrap with its X-Wing key.
  for (const browserPq of [true, false]) {
    const { d: browser } = await linked(browserPq);
    const phone = async pq => {
      const dek = await K.generateDecryptionKey();
      const x = pq ? await PQ.newXWingKey() : null;
      const pqPub = x?.pub ?? new Uint8Array(0);
      return {
        dek, x, rec: {
          device_id: K.randomBytes(16), kind: K.KIND.PHONE, dek_pub: dek.pub, pq_pub: pqPub,
          key_id: await K.keyIdOf(dek.pub, pqPub), pq_from: pq ? BigInt(NOW) : null,
        },
      };
    };
    const newer = await phone(true), older = await phone(false);
    const b = bundleOf(browser);
    const self = {
      device_id: browser.deviceId, kind: K.KIND.WEB, dek_pub: b.dek_pub, pq_pub: b.pq_pub,
      key_id: await K.keyIdOf(b.dek_pub, b.pq_pub), pq_from: K.hasPq(b) ? b.not_before : null,
    };
    const member = (devs) => ({ account_id: K.randomBytes(16), devices: new Map(devs.map(x => [K.toHex(x.device_id), x])) });
    const state = { members: new Map([['a', member([self])], ['b', member([newer.rec, older.rec])]]), head: K.randomBytes(32) };
    const c = { id: K.randomBytes(16), state, seq: 0 };
    let upload = null;
    browser.api.token = 'session';
    browser.api.tokenEnds = NOW + 30 * DAY;
    browser.api.call = async (method, path, { body }) => { upload = body; };
    await browser.send(c, { t: 'refresh_req', epochs: [0] });
    const { v, bodies } = K.splitUpload(upload);
    const suiteOf = x => v.recipients.find(r => K.bytesEqual(r.device_id, x.rec.device_id)).suite;
    const what = browserPq ? 'an X-Wing browser' : 'a classical browser';
    check(`${what} sends X-Wing only where both have it`,
      suiteOf(newer) === (browserPq ? K.SUITE_XWING : K.SUITE) && suiteOf(older) === K.SUITE && v.recipients.length === 2);
    const i = v.recipients.findIndex(r => K.bytesEqual(r.device_id, newer.rec.device_id));
    const r = v.recipients[i];
    const info = await K.envelopeWrapInfo(v.header, r.device_id, r.key_id, r.suite);
    const secret = await K.openBody(r.suite, bodies[i], { key: newer.dek.key, pub: newer.dek.pub, pq: { key: newer.x.key } }, info);
    check(`${what}: the X-Wing phone opens its wrap`, secret?.length === 32);
  }
} else {
  console.log('device_test: this Node has no X-Wing, so no X-Wing wrap was opened');
}

if (failed) process.exit(1);
console.log('device.mjs: ok');
