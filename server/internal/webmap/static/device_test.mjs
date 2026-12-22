// SPDX-License-Identifier: AGPL-3.0-or-later

// Checks what device.mjs keeps after the browser leaves, and how it judges 30 days unused: by the
// server's clock, whatever the computer's says, and keeping nothing once it has forgotten.
// Then how it keeps post-quantum encryption (§4.4): it gains X-Wing at once, never drops it,
// keeps the X-Wing seed sealed, publishes a key only once the record that keeps it has read back
// and opened a round trip, and opens a suite 0x0002 wrap with the key it kept, also in a store
// that, as IndexedDB in Chromium did, loses a record holding an X-Wing CryptoKey. Then that a
// save that fails publishes nothing, and that linking that can't save says so and keeps nothing.
// Then that a message whose log can't be fetched, or that the page fails on, is kept and comes
// later, once (§7.6).
// Run: node device_test.mjs (internal/webmap runs it when node is found). Opening a real X-Wing
// wrap needs Node 26.10 or later; an older Node skips that part, unless KINFOLD_REQUIRE_XWING=1.

import {
  Api, ApiError, TrustedClock, WebDevice, Linking, NotSavedError, IDLE_LIMIT, RENEW_EVERY, BUNDLE_LIFE, FEATURES, LINK_LIFE,
  MISSING_LIMIT, postQuantumState, holdsLostDevice, dropStrayProbe, KEEP_RETIRED, troublesOf, BEHIND_TELL,
} from './device.mjs';
import { MemoryStore } from './store.mjs';
import * as K from './kinfold.mjs';
import * as PQ from './pq.mjs';

let failed = 0;
const check = (what, ok) => { if (!ok) { failed++; console.error('FAIL', what); } };

const DAY = 86_400_000;
const HOUR_MS = 3_600_000;
const NOW = 1_793_635_200_000;

/** A device last used at usedAt, whose server says it is serverNow, or says nothing for null. */
async function device(usedAt, serverNow) {
  const store = new MemoryStore();
  const clock = new TrustedClock(usedAt);
  const api = new Api('/api', { fetch: async () => { throw new Error('no network here'); }, clock });
  const rec = { deviceId: new Uint8Array(16), accountId: new Uint8Array(16), deks: [], usedAt, serverTime: usedAt };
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
  d.page = { changes: () => ({ puts: [['family', { names: { a: 'Ann' } }]], drops: [], done() {} }) };
  d.saveSoon();
  await d.forget();
  check('the store is empty', (await store.keys()).length === 0);
  await d.saveDevice();
  await d.saveCircle({ id: new Uint8Array(16).fill(2) });
  await d.saveCursor('c');
  d.saveSoon();
  await d.commit();
  await new Promise(r => setTimeout(r, 2100));
  check('and stays empty', (await store.keys()).length === 0);
}

// ---- post-quantum encryption ----

const REAL = K.xwingAvailable();
/** The stand-in seeds xwingKey made, by hex: only these open, as only a real seed would. */
const standInSeeds = new Set();

/**
 * A new X-Wing key as pq.mjs makes one, its seed sealed: the platform's when it has X-Wing, else a
 * stand-in whose public half is only well-formed and whose sealed seed is random bytes.
 */
async function xwingKey(sealingKey, deviceId, dekPub) {
  if (REAL) return PQ.newXWingKey(sealingKey, deviceId, dekPub);
  sealingKey ??= await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['wrapKey', 'unwrapKey']);
  const sealed = K.randomBytes(48);
  standInSeeds.add(K.toHex(sealed));
  return { pub: K.concat(new Uint8Array(1184), (await K.generateDecryptionKey()).pub), nonce: K.randomBytes(12), sealed, sealingKey };
}

/** Opens a stand-in seed, if it is one xwingKey made and has its sealing key. */
async function openStandIn(sealingKey, kept) {
  if (!sealingKey || !standInSeeds.has(K.toHex(kept?.sealed ?? new Uint8Array(0)))) throw new Error('doesn\'t open');
  return { key: { standIn: true } };
}

/**
 * X-Wing as a browser has it: status is 'ready', 'unsupported' or 'failed'; makes keys only when
 * ready and makeKeys. Sealed seeds open as pq.mjs opens them, or as stand-ins without X-Wing.
 */
function xwing(status, makeKeys = true) {
  return {
    xwingStatus: async () => status,
    newXWingKey: async (...a) => (status === 'ready' && makeKeys ? xwingKey(...a) : null),
    openXWingKey: REAL ? PQ.openXWingKey : openStandIn,
    keptXWingKey: REAL ? PQ.keptXWingKey : (...a) => openStandIn(...a).catch(() => null),
  };
}

/** Whether v holds a private X-Wing key anywhere: a CryptoKey, or the stand-in for one that a test shim makes. */
function holdsXWingKey(v, seen = new Set()) {
  if (v === null || typeof v !== 'object' || seen.has(v) || ArrayBuffer.isView(v)) return false;
  seen.add(v);
  if (v.algorithm?.name === K.XWING && v.type === 'private') return true;
  return (v instanceof Map ? [...v.values()] : Object.values(v)).some(x => holdsXWingKey(x, seen));
}

/** IndexedDB as Chromium 158 keeps a record: one that holds a private X-Wing key reads back as null. */
class ChromiumStore extends MemoryStore {
  async put(key, value) { await super.put(key, holdsXWingKey(value) ? null : value); }
}

/** A store that reads back every sealed X-Wing seed with a byte changed: a browser that can't keep its key. */
class GarblingStore extends MemoryStore {
  async get(key) {
    const v = await super.get(key);
    for (const k of v?.deks ?? []) if (k.pq) k.pq.sealed[0] ^= 1;
    return v;
  }
}

/** A store whose next save of the device record fails, as when the disk is full. */
class FailingStore extends MemoryStore {
  async put(key, value) {
    if (key === 'device' && this.fail) {
      this.fail = false;
      throw new Error('QuotaExceededError');
    }
    await super.put(key, value);
  }
}

/** A linked browser in no family yet, with a bundle from NOW, with an X-Wing key or without, loaded with xw. */
async function linked(pq, { store = new MemoryStore(), xw = xwing('ready') } = {}) {
  const clock = new TrustedClock(NOW);
  clock.observe(NOW + 60_000);
  const api = new Api('/api', { fetch: async () => { throw new Error('no network here'); }, clock });
  const accountId = K.randomBytes(16);
  const dsk = await K.generateSigningKey();
  const dek = await K.generateDecryptionKey();
  const deviceId = await K.deviceIdOf(dsk.pub);
  const pqKey = pq ? await xwingKey(null, deviceId, dek.pub) : null;
  const bundle = await K.buildKeyBundle(dsk, {
    account_id: accountId, dek_pub: dek.pub, pq_pub: pqKey?.pub ?? new Uint8Array(0),
    not_before: BigInt(NOW), not_after: BigInt(NOW + BUNDLE_LIFE), features: FEATURES,
  });
  const rec = {
    deviceId, accountId, dsk, bundle, notBefore: NOW, usedAt: NOW, serverTime: NOW, sealingKey: pqKey?.sealingKey ?? null,
    deks: [{
      keyId: K.toHex(await K.keyIdOf(dek.pub, pqKey?.pub)), key: dek.key, pub: dek.pub, retiredAt: null,
      pq: pqKey ? { pub: pqKey.pub, nonce: pqKey.nonce, sealed: pqKey.sealed } : null,
    }],
  };
  await store.put('device', rec);
  return { d: await WebDevice.load(api, store, xw), store, clock };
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

// The record never holds an X-Wing CryptoKey: each key's seed is sealed under the record's
// sealing key, retired ones too, and each opens again when the record is loaded.
{
  const { d, store } = await linked(true);
  check('a key that opens when the record loads', d.keys().get(d.rec.deks[0].keyId).pq !== undefined);
  check('renews', await d.renewKey(true) === true);
  const saved = await store.get('device');
  check('the record holds sealed seeds, no X-Wing key', !holdsXWingKey(saved) && saved.sealingKey
    && saved.deks.length === 2 && saved.deks.every(k => k.pq.nonce.length === 12 && k.pq.sealed.length === 48 && !('key' in k.pq)));
  const again = await WebDevice.load(d.api, store, d.xwing);
  check('after a reload, the retired X-Wing key opens as well as the current one',
    saved.deks.every(k => again.keys().get(k.keyId).pq !== undefined));
  // A current X-Wing key that didn't open when the record loaded is replaced at once.
  again.pqKeys.clear();
  check('a current key that didn\'t open: renewed at once', await again.renewKey() === true && again.postQuantum === 'on'
    && again.keys().get(again.rec.deks.at(-1).keyId).pq !== undefined);
}

// §4.4, each time a page loads: the self-test runs before any key opens, and the current X-Wing key
// has to open a fresh secret. One that doesn't goes on opening what it can, is published nowhere,
// and is replaced at once.
{
  const { d, store } = await linked(true);
  const steps = [];
  const watched = (xw) => ({
    ...xw,
    xwingStatus: async () => { steps.push('status'); return xw.xwingStatus(); },
    openXWingKey: async (...a) => { steps.push('open'); return xw.openXWingKey(...a); },
  });
  await WebDevice.load(d.api, store, watched(xwing('ready')));
  check('the self-test comes before the first key opens', steps[0] === 'status' && steps[1] === 'open');
  const bad = await WebDevice.load(d.api, store, { ...xwing('ready'), keptXWingKey: async () => null });
  const old = bad.rec.deks[0].keyId;
  check('a key that fails the round trip still opens what it can', bad.pqUnproven && bad.keys().get(old).pq !== undefined);
  let published = 0;
  bad.append = async () => { published++; };
  await inFamily(bad, { key: 'old' });
  await bad.renewKey();
  check('no new key passes either: lost, and nothing published', bad.postQuantum === 'lost' && published === 0);
  bad.xwing = xwing('ready');
  check('X-Wing works again: replaced at once, and published', await bad.renewKey() === true && !bad.pqUnproven && published === 1
    && bad.rec.deks.at(-1).keyId !== old);
  const classical = await linked(false);
  steps.length = 0;
  await WebDevice.load(classical.d.api, classical.store, watched(xwing('ready')));
  check('a browser without an X-Wing key has nothing to test as it loads', steps.length === 0);
}

// §4.4: a key is published only if the record that keeps it reads back and opens a round trip.
// A browser that can't keep it makes no X-Wing key and says its check failed; one that had a key
// renews nothing and says it lost post-quantum encryption.
{
  const store = new GarblingStore();
  const { d, clock } = await linked(false, { store });
  check('a store that can\'t keep the key: no X-Wing key, and failed', await d.renewKey() === false && !K.hasPq(bundleOf(d)) && d.postQuantum === 'failed');
  check('nothing is left behind but the record', (await store.keys()).join() === 'device' && !(await store.get('device')).sealingKey);
  clock.observe(NOW + RENEW_EVERY + DAY);
  check('due: renewed without one', await d.renewKey() === true && !K.hasPq(bundleOf(d)) && d.postQuantum === 'failed');
  const had = await linked(true, { store: new GarblingStore() });
  const before = had.d.rec.bundle;
  check('a key it can\'t keep after one it had: nothing renewed, and lost',
    await had.d.renewKey(true) === false && K.bytesEqual(had.d.rec.bundle, before) && had.d.postQuantum === 'lost');
}

// A save that fails leaves the record as it was, so the next round publishes only a key the store
// holds: the UPDATE_KEY entries it appends carry the bundle that was saved.
{
  const store = new FailingStore();
  const { d, clock } = await linked(false, { store, xw: xwing('unsupported') });
  const keyId = K.fromHex(d.rec.deks[0].keyId);
  const self = { device_id: d.deviceId, key_id: keyId };
  d.circles.set('c', { id: K.randomBytes(16), removed: false, state: { members: new Map([['a', { devices: new Map([[K.toHex(d.deviceId), self]]) }]]) } });
  const published = [];
  d.append = async () => { published.push({ bundle: d.rec.bundle, saved: (await store.get('device')).bundle }); };
  clock.observe(NOW + RENEW_EVERY + DAY);
  const before = d.rec.bundle;
  store.fail = true;
  let threw = false;
  try { await d.renewKey(); } catch { threw = true; }
  check('a save that fails: the round fails, and the record is as it was', threw && K.bytesEqual(d.rec.bundle, before) && d.rec.deks.length === 1);
  check('a save that fails: nothing published', published.length === 0);
  check('the next round renews and publishes what it saved', await d.renewKey() === true && published.length === 1
    && K.bytesEqual(published[0].bundle, published[0].saved) && !K.bytesEqual(published[0].bundle, before));
}

// The in-use time is saved under the queue: while a renewal is saving its new record, saving the
// in-use time waits for it, and doesn't write the record being replaced over it.
{
  class SlowStore extends MemoryStore {
    async put(key, value) {
      if (key === 'device' && this.gate) {
        this.waiting = true;
        await this.gate;
      }
      await super.put(key, value);
    }
  }
  const store = new SlowStore();
  const { d, clock } = await linked(false, { store, xw: xwing('unsupported') });
  clock.observe(NOW + RENEW_EVERY + DAY);
  let open;
  store.gate = new Promise(r => { open = r; });
  const renewing = d.renewKey();
  while (!store.waiting) await new Promise(r => setTimeout(r, 1));
  const touching = d.touch();
  open();
  await Promise.all([renewing, touching]);
  const saved = await store.get('device');
  check('saving the in-use time keeps the renewed record', K.bytesEqual(saved.bundle, d.rec.bundle) && saved.deks.length === 2
    && saved.usedAt === d.rec.usedAt && saved.usedAt > NOW);
}

// A browser whose device record can't be read back, with what it kept beside it, holds a lost
// device; the page offers to start again, which clears the store.
{
  const store = new MemoryStore();
  check('an empty store: no lost device', !await holdsLostDevice(store));
  await store.put('device', null);
  await store.put('circle:01', { id: new Uint8Array(16).fill(1), secrets: new Map([[0, K.randomBytes(32)]]) });
  await store.put('family', { names: { a: 'Ann' } });
  const api = new Api('/api', { fetch: async () => { throw new Error('no network here'); } });
  check('a record that reads back as nothing: a lost device', await WebDevice.load(api, store) === null && await holdsLostDevice(store));
  check('a device it can read: not lost', !await holdsLostDevice((await linked(false)).store));
}

// A probe record left by a page that closed while it linked is no device and no sign of one: the
// store reads as empty, and the page deletes the record when it starts.
{
  const store = new MemoryStore();
  await store.put('probe', { deviceId: K.randomBytes(16) });
  check('a stray probe alone: not a lost device', !await holdsLostDevice(store));
  await store.put('family', { names: { a: 'Ann' } });
  check('a probe and something else, no device: lost', await holdsLostDevice(store));
  await dropStrayProbe(store);
  check('the page deletes the probe and nothing else', (await store.keys()).join() === 'family');
  const stuck = new class extends MemoryStore { async delete() { throw new Error('blocked'); } }();
  await stuck.put('probe', {});
  let threw = false;
  try { await dropStrayProbe(stuck); } catch { threw = true; }
  check('a delete that fails doesn\'t stop the page', !threw && !await holdsLostDevice(stuck));
}

// ---- what the page says: 'on' only once the logs have the key, and the browser's own clock ----

/** A hand-made log state for a family that holds d's device as it was published: with `key`, its current one or an older one, and its X-Wing half or not. */
async function logOf(d, { key = 'current', xwing: withPq = true, pqSeq = 5n, pqAt = NOW } = {}) {
  const b = bundleOf(d);
  const pqPub = withPq ? b.pq_pub : new Uint8Array(0);
  const rec = {
    device_id: d.deviceId, kind: K.KIND.WEB, dek_pub: b.dek_pub, pq_pub: pqPub,
    key_id: key === 'current' ? await K.keyIdOf(b.dek_pub, pqPub) : K.randomBytes(8),
    pq_seq: K.hasPq({ pq_pub: pqPub }) ? pqSeq : null, pq_at: K.hasPq({ pq_pub: pqPub }) ? BigInt(pqAt) : null,
  };
  return { members: new Map([['a', { account_id: d.accountId, devices: new Map([[K.toHex(d.deviceId), rec]]) }]]), head: K.randomBytes(32), seq: 9n };
}

/** A family the device is in, its log as logOf says. */
async function inFamily(d, how) {
  const c = { id: K.randomBytes(16), removed: false, state: await logOf(d, how), secrets: new Map(), pending: [], pqRecords: new Map() };
  d.circles.set(K.toHex(c.id), c);
  return c;
}

/** The time d's own record in c gives for the entry that gave d's device its current X-Wing key, or null. */
const ownRecord = (d, c) => K.pqRecord(c.pqRecords, K.findDevice(c.state, d.deviceId)?.device);

// A browser says 'on' only once every family's verified log holds its current X-Wing key. One whose
// UPDATE_KEY the server refuses says 'starting', and after a day by its own clock, that the server
// may be refusing it; once the log has the key, 'on'.
{
  const { d } = await linked(false);
  d.xwing = xwing('ready');
  const wall = { now: 1_800_000_000_000 };
  d.wallNow = () => wall.now;
  const c = await inFamily(d, { key: 'old', xwing: false });
  let refuse = true;
  d.append = async family => {
    if (refuse) throw new Error('unavailable');
    family.state = await logOf(d);   // the server took it, and the log the browser syncs holds it
  };
  let threw = false;
  try { await d.renewKey(); } catch { threw = true; }
  check('a server that refuses the key: the round fails', threw && K.hasPq(bundleOf(d)));
  check('the bundle has the key, the log doesn\'t: starting, not on', d.postQuantum === 'starting' && !d.postQuantumStalled);
  wall.now += DAY - 1;
  check('just under a day: not stalled', !d.postQuantumStalled);
  wall.now += 1;
  check('a day by the browser\'s own clock: stalled', d.postQuantumStalled);
  threw = false;
  try { await d.renewKey(); } catch { threw = true; }
  check('six hours later it still fails, and still says so', threw && d.postQuantum === 'starting' && d.postQuantumStalled);
  check('the time it began waiting is kept with the record, though the round failed', (await d.store.get('device')).pqWaitingSince !== undefined);
  refuse = false;
  check('the server takes it: renewKey publishes', await d.renewKey() === false && c.state.members.get('a').devices.size === 1);
  check('and now it is on', d.postQuantum === 'on' && !d.postQuantumStalled && d.rec.pqWaitingSince === undefined);
}

// With two families, one holding the key is not enough; a log that catches up changes the page at once.
{
  const { d } = await linked(true);
  d.xwing = xwing('ready');
  d.append = async () => {};
  const first = await inFamily(d), second = await inFamily(d, { key: 'old', xwing: false });
  await d.renewKey();
  check('one family has the key, the other has an older one: starting', d.postQuantum === 'starting');
  second.state = await logOf(d);
  d.refreshPostQuantum();
  check('the second log catches up: on', d.postQuantum === 'on');
  second.state = await logOf(d, { key: 'current', xwing: false });
  d.refreshPostQuantum();
  check('a log that holds the key without its X-Wing half: starting', d.postQuantum === 'starting');
  first.removed = true;
  second.removed = true;
  d.refreshPostQuantum();
  check('in no family: the browser\'s own bundle decides', d.postQuantum === 'on');
}

// A lost browser says lost, however the logs stand; one without X-Wing says what it is.
{
  const { d } = await linked(true);
  await inFamily(d, { key: 'old', xwing: false });
  d.append = async () => {};
  d.xwing = xwing('failed');
  await d.renewKey(true);
  check('lost whatever the logs hold', d.postQuantum === 'lost' && !d.postQuantumStalled);
  const plain = await linked(false);
  plain.d.xwing = xwing('unsupported');
  await inFamily(plain.d, { xwing: false });
  await plain.d.renewKey();
  check('no X-Wing: unsupported, never stalled', plain.d.postQuantum === 'unsupported' && !plain.d.postQuantumStalled);
}
// One family that refuses the key doesn't keep it from the others, and a waiting time ahead of the
// browser's own clock, as after the clock was set back, starts again from now.
{
  const { d } = await linked(false);
  d.xwing = xwing('ready');
  const wall = { now: 1_800_000_000_000 };
  d.wallNow = () => wall.now;
  const first = await inFamily(d, { key: 'old', xwing: false }), second = await inFamily(d, { key: 'old', xwing: false });
  const tried = [];
  d.append = async family => {
    tried.push(family);
    if (family === first) throw new Error('unavailable');
    family.state = await logOf(d);
  };
  let threw = false;
  try { await d.renewKey(); } catch { threw = true; }
  check('one family refuses: the round fails, and the other family still gets the key',
    threw && tried.length === 2 && K.hasPq(second.state.members.get('a').devices.get(K.toHex(d.deviceId))));
  check('and the page says starting', d.postQuantum === 'starting');
  d.rec.pqWaitingSince = wall.now + 10 * DAY;
  d.refreshPostQuantum();
  check('a waiting time ahead of the clock starts again from now', d.rec.pqWaitingSince === wall.now);
}

// A browser that made an X-Wing key no log took, and then lost X-Wing, publishes nothing (§4.4):
// senders would seal to a key it can't use. The classical key the log still holds is kept for as
// long as the log holds it, and for KEEP_RETIRED after (§4.5).
{
  const { d, clock } = await linked(false);
  const c = await inFamily(d);
  const old = d.rec.deks[0].keyId;
  d.xwing = xwing('ready');
  const published = [];
  let refuse = true;
  d.append = async (_, type) => {
    if (refuse) throw new Error('unavailable');
    published.push(type);
  };
  let threw = false;
  try { await d.renewKey(); } catch { threw = true; }
  check('made an X-Wing key the server refused', threw && K.hasPq(bundleOf(d)) && published.length === 0);
  refuse = false;
  d.xwing = xwing('failed');
  await d.renewKey();
  check('lost X-Wing: the X-Wing key no log took is not published', d.postQuantum === 'lost' && published.length === 0);
  d.pqKeys.clear();
  d.xwing = xwing('ready');
  clock.observe(NOW + KEEP_RETIRED + RENEW_EVERY);
  await d.renewKey().catch(() => {});
  check('long after it retired, the key the log holds is kept', d.rec.deks.some(k => k.keyId === old));
  c.state = await logOf(d);
  await d.renewKey().catch(() => {});
  clock.observe(NOW + 2 * KEEP_RETIRED + 2 * RENEW_EVERY);
  await d.renewKey().catch(() => {});
  check('once no log holds it, it goes after KEEP_RETIRED', !d.rec.deks.some(k => k.keyId === old));
}
check('state: has the key, logs don\'t: starting', postQuantumState(true, 'ready', false, false) === 'starting');
check('state: lost wins over the logs', postQuantumState(true, 'ready', true, false) === 'lost');

// The browser's own records for the day of grace (§7.6): one for each device with an X-Wing key, noted
// once for the entry that first gave it one, and kept with the family's record.
{
  const { d, store } = await linked(true);
  const wall = { now: 1_800_000_000_000 };
  d.wallNow = () => wall.now;
  const c = await inFamily(d, { pqSeq: 5n, pqAt: NOW });
  const mine = K.toHex(d.deviceId);
  check('before it is noted: nothing', ownRecord(d, c) === null);
  check('noted at the first sight', d.notePq(c) === true && c.pqRecords.get(mine).seq === 5 && c.pqRecords.get(mine).at === wall.now
    && ownRecord(d, c) === wall.now);
  const first = wall.now;
  wall.now += 3 * DAY;
  check('not again for the same entry: the earlier time stands', d.notePq(c) === false && ownRecord(d, c) === first);

  // Another member's phone with an X-Wing key, and their tablet without one.
  const phone = K.randomBytes(16), tablet = K.randomBytes(16);
  c.state.members.set('p', {
    account_id: K.randomBytes(16),
    devices: new Map([
      [K.toHex(phone), { device_id: phone, kind: K.KIND.PHONE, pq_pub: new Uint8Array(1216), pq_seq: 7n, pq_at: BigInt(NOW) }],
      [K.toHex(tablet), { device_id: tablet, kind: K.KIND.TABLET, pq_pub: new Uint8Array(0), pq_seq: null, pq_at: null }],
    ]),
  });
  check('a record for every device with an X-Wing key, and for no other', d.notePq(c) === true && c.pqRecords.size === 2
    && c.pqRecords.get(K.toHex(phone)).seq === 7 && c.pqRecords.get(K.toHex(phone)).at === wall.now && ownRecord(d, c) === first);
  wall.now = first - DAY;
  check('a record ahead of the clock is lowered to it', d.notePq(c) === true && ownRecord(d, c) === wall.now
    && c.pqRecords.get(K.toHex(phone)).at === wall.now && d.notePq(c) === false);
  c.state.members.delete('p');
  check('a device the log no longer shows: its record is dropped', d.notePq(c) === true && c.pqRecords.size === 1 && ownRecord(d, c) === wall.now);
  c.state = await logOf(d, { pqSeq: 8n, pqAt: NOW });
  wall.now += DAY;
  check('a time for another entry is not this one\'s', ownRecord(d, c) === null && d.notePq(c) === true && ownRecord(d, c) === wall.now);
  c.state = await logOf(d, { xwing: false });
  check('no X-Wing key in the log: nothing kept', ownRecord(d, c) === null && d.notePq(c) === true && c.pqRecords.size === 0 && d.notePq(c) === false);

  // A family's record from before the others were kept holds this browser's own alone: carried over.
  const old = await inFamily(d, { pqSeq: 5n, pqAt: NOW });
  delete old.pqRecords;
  old.pqSince = { seq: 5, at: wall.now - 2 * DAY };
  check('a record from before is carried over', d.notePq(old) === true && ownRecord(d, old) === wall.now - 2 * DAY && !('pqSince' in old)
    && d.notePq(old) === false);

  // The entries that changed who receives the family's envelopes are noted by the same rules (§7.6).
  c.state = { ...(await logOf(d, { pqSeq: 5n, pqAt: NOW })), receivingChanges: [0n, 3n] };
  wall.now = first;
  const seenAt = () => [...c.changesSeen].map(([seq, at]) => `${seq}:${at - first}`).join();
  check('changes: noted at the first sight, in a family\'s record from before they were', d.noteChanges(c) === true && seenAt() === '0:0,3:0');
  wall.now += DAY;
  c.state.receivingChanges.push(6n);
  check('changes: a new one from now, and the others stand', d.noteChanges(c) === true && seenAt() === `0:0,3:0,6:${DAY}` && d.noteChanges(c) === false);
  wall.now = first - 5;
  check('changes: lowered to a clock that was set back', d.noteChanges(c) === true && seenAt() === '0:-5,3:-5,6:-5' && d.noteChanges(c) === false);
  c.state = await logOf(d, { pqSeq: 5n, pqAt: NOW });
  c.state.receivingChangedSeq = 4n;
  delete c.state.receivingChanges;
  check('changes: a log kept from before they were listed gives its last', d.noteChanges(c) === true && seenAt() === '4:-5');
  wall.now = first;

  // A sync with nothing new still notes it, and saves it with the family's record.
  const g = await inFamily(d, { pqSeq: 2n, pqAt: NOW });
  d.api.token = 'session';
  d.api.tokenEnds = NOW + 30 * DAY;
  d.api.call = async () => ({ status: 200, headers: new Map([['Kinfold-Seq', String(g.state.seq)], ['Kinfold-Head', K.b64uEncode(g.state.head)]]), bytes: new Uint8Array(0) });
  wall.now += DAY;
  check('a sync with no new entries', await d.sync(g) === false);
  check('it noted the time, and saved it', g.pqRecords.get(mine).seq === 2 && g.pqRecords.get(mine).at === wall.now
    && (await store.get('circle:' + K.toHex(g.id))).pqRecords.get(mine).at === wall.now);
  wall.now += DAY;
  await d.sync(g);
  check('a later sync leaves it', (await store.get('circle:' + K.toHex(g.id))).pqRecords.get(mine).at === wall.now - DAY);
}

// An envelope without X-Wing from a sender whose head lacked a key is taken for a day after that key
// entered the log (§7.6 step 11). The log's time for that, and the envelope's sent_at, are trusted
// times, which a server moves. So the browser also holds the day to its own record of first seeing
// the key, and ends it by its own clock, whatever sent_at says. A refusal is `downgraded`, names its
// sender, and carries nothing else.
{
  const HOUR = 3_600_000;
  const KEY_AT = NOW - 20 * HOUR;   // when, by the log, the late key entered it
  const SENT = NOW - 8 * HOUR;
  const enc = new TextEncoder();
  /**
   * One delivery: the browser, in a family with a phone, receives an X25519 body that the phone sealed
   * on a head that lacked one of their X-Wing keys: the browser's own, or the phone's for `late:
   * 'sender'`, as when the server tells a phone that its UPDATE_KEY failed and goes on taking its
   * envelopes. record is the browser's own record for that key, wall its own clock at the delivery.
   *
   * With late: 'other', the browser's copy is sound, as it has no X-Wing key in the log, and the late key
   * is that of a tablet that the envelope names as well, beside a watch that the log doesn't hold.
   */
  async function delivery({ late = 'receiver', record, wall = SENT, sentAt = SENT } = {}) {
    const { d } = await linked(true);
    d.wallNow = () => wall;
    const b = bundleOf(d);
    const phoneDsk = await K.generateSigningKey(), phoneDek = await K.generateDecryptionKey();
    const phoneId = await K.deviceIdOf(phoneDsk.pub);
    const phoneAccount = K.randomBytes(16);
    const own = late === 'receiver';
    const phone = {
      device_id: phoneId, dsk_pub: phoneDsk.pub, kind: K.KIND.PHONE, dek_pub: phoneDek.pub, pq_pub: new Uint8Array(1216),
      key_id: await K.keyIdOf(phoneDek.pub, new Uint8Array(1216)), pq_seq: own ? 1n : 5n, pq_at: BigInt(own ? NOW - 40 * DAY : KEY_AT),
    };
    const other = late === 'other';
    if (other) phone.pq_seq = 1n, phone.pq_at = BigInt(NOW - 40 * DAY);
    const c = await inFamily(d, other ? { xwing: false } : { pqSeq: own ? 5n : 1n, pqAt: own ? KEY_AT : NOW - 40 * DAY });
    const tabletId = K.randomBytes(16);
    const tablet = { ...phone, device_id: tabletId, kind: K.KIND.TABLET, pq_seq: 5n, pq_at: BigInt(KEY_AT) };
    c.state.members.set('p', { account_id: phoneAccount, devices: new Map([[K.toHex(phoneId), phone], ...(other ? [[K.toHex(tabletId), tablet]] : [])]) });
    const head = K.randomBytes(32);
    c.state.circle_id = c.id;
    c.state.hashes = new Map([[K.toHex(head), 4n]]);   // the head the phone signed holds one of the two keys, not the late one
    if (record !== undefined) c.pqRecords.set(K.toHex(own ? d.deviceId : other ? tabletId : phoneId), { seq: 5, at: record });
    const header = {
      kind: 1, circle_id: c.id, sender_device_id: phoneId, seq: 1n, sent_at: BigInt(sentAt), ttl_s: 3600, log_head: head,
    };
    const me = { device_id: d.deviceId, key_id: K.fromHex(d.rec.deks.at(-1).keyId), dek_pub: b.dek_pub, pq_pub: b.pq_pub, suite: K.SUITE };
    const gone = { ...me, device_id: K.randomBytes(16) };
    const { upload } = await K.sealEnvelope({
      header, recipients: other ? [me, { ...me, device_id: tabletId }, gone] : [me], payload: enc.encode(JSON.stringify({ t: 'hb', ts: sentAt, flags: ['sharing'] })), signer: phoneDsk, senderPq: false,
    });
    const got = { delivered: [], refused: [], told: [] };
    d.listeners.onDowngraded = x => got.told.push(x);
    d.listeners.onDelivery = x => got.delivered.push(x);
    d.listeners.onRefused = x => got.refused.push(x);
    await d.receiveNow(K.concat(K.u64(BigInt(NOW)), K.copyFor(upload, d.deviceId)));
    await d.commit();
    return { got, phone, phoneAccount, tabletId, sentAt, opened: got.delivered.length === 1 && got.refused.length === 0,
      downgraded: got.delivered.length === 0 && got.refused.length === 1 && got.refused[0].error === 'downgraded' };
  }

  for (const late of ['receiver', 'sender']) {
    const open = await delivery({ late });
    check(`${late}: X25519 within a day of the key, first seen now: opened`, open.opened);
    // Its own clock saw the key a day before sent_at, and the envelope came an hour after it was sent.
    const early = await delivery({ late, record: SENT - DAY, wall: SENT + HOUR });
    check(`${late}: its own record says the day was over at sent_at: refused as downgraded`, early.downgraded && early.got.refused[0].what === 'envelope');
    const r = early.got.refused[0];
    check(`${late}: the refusal names the sender`, K.bytesEqual(r.sender.accountId, early.phoneAccount) && K.bytesEqual(r.sender.deviceId, early.phone.device_id)
      && r.sender.kind === K.KIND.PHONE);
    check(`${late}: and carries no more than who and which family`, Object.keys(r).sort().join() === 'circleId,error,sender,what'
      && Object.keys(r.sender).sort().join() === 'accountId,deviceId,kind');
    const justIn = await delivery({ late, record: SENT - DAY + 1 });
    check(`${late}: a record a millisecond short of the day: opened`, justIn.opened);
    // The browser saw the key later than the log dates it: the day still runs from the log's time.
    const later = await delivery({ late, record: KEY_AT + 2 * HOUR, wall: KEY_AT + DAY + 2 * HOUR, sentAt: KEY_AT + DAY - 1 });
    check(`${late}: a later record doesn't stretch the day: opened to its last millisecond`, later.opened);
    const past = await delivery({ late, record: KEY_AT + 2 * HOUR, wall: KEY_AT + DAY + 2 * HOUR, sentAt: KEY_AT + DAY });
    check(`${late}: and refused from its end`, past.downgraded);

    // The server signs the sender an old time at every login, so that its sent_at never leaves the
    // day. The browser's own clock ends the day all the same, a day after its record, and adds
    // nothing for ttl_s: counted that way, a lifetime would be the server's to stretch.
    const held = { late, record: KEY_AT, sentAt: KEY_AT + HOUR };
    check(`${late}: sent_at held inside the day, a day on by its own clock: opened`,
      (await delivery({ ...held, wall: KEY_AT + DAY })).opened);
    check(`${late}: and a millisecond later, refused as downgraded`, (await delivery({ ...held, wall: KEY_AT + DAY + 1 })).downgraded);
    check(`${late}: the envelope's ttl_s gives no more of the day`, (await delivery({ ...held, wall: KEY_AT + DAY + HOUR })).downgraded);
    check(`${late}: and a month later`, (await delivery({ ...held, wall: KEY_AT + 30 * DAY })).downgraded);
    // A record ahead of the clock means the clock was set back since: the day counts from the clock.
    check(`${late}: a record ahead of the clock is lowered to it`, (await delivery({ late, record: SENT + 5 * DAY, wall: SENT })).opened);
    check(`${late}: nobody else's copy is spoken of`, open.got.told.length === 0 && past.got.told.length === 0);
  }

  // Another device's copy, beside a sound one of the browser's own: opened, and told when the other's day is over.
  const inTime = await delivery({ late: 'other', record: KEY_AT, sentAt: KEY_AT + HOUR, wall: KEY_AT + DAY });
  check('other: within the tablet\'s day: opened, nobody named', inTime.opened && inTime.got.told.length === 0);
  const weak = await delivery({ late: 'other', record: KEY_AT, sentAt: KEY_AT + HOUR, wall: KEY_AT + DAY + 1 });
  check('other: a millisecond later: opened, and told once', weak.opened && weak.got.told.length === 1);
  const [told] = weak.got.told;
  check('other: it names the sender', K.bytesEqual(told.sender.deviceId, weak.phone.device_id) && K.bytesEqual(told.sender.accountId, weak.phoneAccount));
  check('other: and the tablet alone, not the device the log doesn\'t hold', told.receivers.length === 1
    && K.bytesEqual(told.receivers[0].deviceId, weak.tabletId) && told.receivers[0].kind === K.KIND.TABLET);
}

// A sender that goes by the family as it was (§7.6), and one that leaves a device out (§7.2): what it
// sent is opened, and the page hears whose device it is.
{
  const HOUR = 3_600_000;
  const enc = new TextEncoder();
  const wall = { now: 1_800_000_000_000 };
  const { d } = await linked(false);
  d.xwing = xwing('unsupported');
  d.wallNow = () => wall.now;
  const c = await inFamily(d, { xwing: false });
  const dsk = await K.generateSigningKey(), dek = await K.generateDecryptionKey(), none = new Uint8Array(0);
  const device = (over = {}) => ({ device_id: K.randomBytes(16), dsk_pub: dsk.pub, kind: K.KIND.PHONE, dek_pub: dek.pub, pq_pub: none, key_id: K.randomBytes(16), pq_seq: null, pq_at: null, ...over });
  const phone = device({ device_id: await K.deviceIdOf(dsk.pub) }), tablet = device({ kind: K.KIND.TABLET }), gone = device();
  const account = K.randomBytes(16);
  c.state.members.set('p', { account_id: account, devices: new Map([phone, tablet].map(x => [K.toHex(x.device_id), x])) });
  const before = K.randomBytes(32), head = K.randomBytes(32);
  // Entry 6 took gone out of the family and brought the tablet in.
  Object.assign(c.state, { circle_id: c.id, seq: 6n, head, hashes: new Map([[K.toHex(before), 5n], [K.toHex(head), 6n]]), receivingChanges: [0n, 6n], receivingChangedSeq: 6n });
  d.noteTimes(c);

  const got = { opened: 0, unheard: [], leftOut: [] };
  d.listeners.onDelivery = () => got.opened++;
  d.listeners.onUnheard = x => got.unheard.push(x);
  d.listeners.onLeftOut = x => got.leftOut.push(x);
  let seq = 0n;
  /** The phone's envelope on log, to those devices beside this browser, handed to the browser now. */
  async function send(log, to) {
    const b = bundleOf(d);
    const me = { device_id: d.deviceId, key_id: K.fromHex(d.rec.deks.at(-1).keyId), dek_pub: b.dek_pub, pq_pub: b.pq_pub, suite: K.SUITE };
    const { upload } = await K.sealEnvelope({
      header: { kind: 1, circle_id: c.id, sender_device_id: phone.device_id, seq: ++seq, sent_at: BigInt(NOW), ttl_s: 3600, log_head: log },
      recipients: [me, ...to.map(x => ({ ...me, device_id: x.device_id }))],
      payload: enc.encode(JSON.stringify({ t: 'hb', ts: NOW, flags: [] })), signer: dsk, senderPq: false,
    });
    await d.receiveNow(K.concat(K.u64(BigInt(NOW)), K.copyFor(upload, d.deviceId)));
  }

  wall.now += DAY;
  await send(before, [gone]);
  check('unheard: a day to the millisecond after the change: opened, and nothing told', got.opened === 1 && got.unheard.length === 0);
  wall.now += 1;
  await send(before, [gone]);
  check('unheard: a millisecond later: opened, and told', got.opened === 2 && got.unheard.length === 1);
  const [u] = got.unheard;
  check('unheard: whose device', K.bytesEqual(u.sender.deviceId, phone.device_id) && K.bytesEqual(u.sender.accountId, account) && K.bytesEqual(u.circleId, c.id));
  check('unheard: it still sends to one that left, and not to the tablet', u.goes === 1 && u.misses.length === 1 && K.bytesEqual(u.misses[0].deviceId, tablet.device_id));
  await send(head, [tablet]);
  check('unheard: on the head it should know: nothing', got.opened === 3 && got.unheard.length === 1 && got.leftOut.length === 0);
  await send(head, []);
  check('left out: opened, and told of the tablet alone', got.opened === 4 && got.unheard.length === 1 && got.leftOut.length === 1
    && got.leftOut[0].devices.length === 1 && K.bytesEqual(got.leftOut[0].devices[0].deviceId, tablet.device_id)
    && K.bytesEqual(got.leftOut[0].sender.deviceId, phone.device_id));

  // What fails by its sender's own doing is told apart, by its seq (§7.6); a body the server changed isn't.
  const refused = [], unreadable = [];
  d.listeners.onRefused = x => refused.push(x.error);
  d.listeners.onUnreadable = x => unreadable.push(x);
  {
    const b = bundleOf(d);
    const me = { device_id: d.deviceId, key_id: K.fromHex(d.rec.deks.at(-1).keyId), dek_pub: b.dek_pub, pq_pub: b.pq_pub, suite: K.SUITE };
    const noise = async (payload, change = x => x) => {
      const { upload } = await K.sealEnvelope({
        header: { kind: 1, circle_id: c.id, sender_device_id: phone.device_id, seq: ++seq, sent_at: BigInt(NOW), ttl_s: 3600, log_head: head },
        recipients: [me, { ...me, device_id: tablet.device_id }], payload: enc.encode(payload), signer: dsk, senderPq: false,
      });
      await d.receiveNow(K.concat(K.u64(BigInt(NOW)), change(K.copyFor(upload, d.deviceId))));
    };
    await noise('not a payload');
    await noise(JSON.stringify({ t: 'sig', k: 'live_req' }));   // a direct payload, in a circle envelope
    await noise(JSON.stringify({ t: 'hb', ts: NOW, flags: [] }), copy => { copy[copy.length - 1] ^= 1; return copy; });
  }
  check('unreadable: each refused for what it was', refused.join() === 'bad_payload,not_allowed,bad_wrap_body');
  check('unreadable: the sender\'s own doing alone, by seq', unreadable.map(x => x.seq).join() === `${seq - 2n},${seq - 1n}`
    && unreadable.every(x => K.bytesEqual(x.sender.deviceId, phone.device_id) && K.bytesEqual(x.circleId, c.id)));

  // One that the page failed on within the day, and opened days later, is judged by when it came.
  wall.now -= HOUR;
  c.changesSeen.set(6, wall.now - DAY + HOUR);
  d.listeners.onDelivery = () => { throw new Error('the page failed on it'); };
  await send(before, [gone]);
  d.listeners.onDelivery = () => got.opened++;
  wall.now += 3 * DAY;
  await d.queue.run(() => d.retryPending());
  check('unheard: one that waited here is judged by when it came', got.opened === 5 && got.unheard.length === 1 && c.pending.length === 0);
  clearTimeout(d.saveTimer);
}

// ---- what can't be handled at once (§7.6) ----

{
  const enc = new TextEncoder();
  const empty = new Uint8Array(0);
  const frame = (type, bytes) => K.concat(new Uint8Array([type]), bytes);
  const framed = records => K.concat(...records.flatMap(r => [K.u32(r.length), r]));

  async function phone() {
    const dsk = await K.generateSigningKey(), dek = await K.generateDecryptionKey();
    return {
      dsk, account: K.randomBytes(16),
      device: { device_id: await K.deviceIdOf(dsk.pub), dsk_pub: dsk.pub, kind: K.KIND.PHONE, dek_pub: dek.pub, pq_pub: empty, key_id: await K.keyIdOf(dek.pub, empty), pq_seq: null, pq_at: null },
    };
  }

  /**
   * The browser d in a family of its own with each of phones, whose verified log is made up: the server has
   * the entry at `next`, which the browser gets with its next fetch of the log, once fetching works.
   */
  async function family(d, phones, teen = false) {
    const c = await inFamily(d, { xwing: false });
    const head = K.randomBytes(32);
    Object.assign(c, { heldObjects: [], secrets: new Map(), objects: new Map(), objectsCursor: null, seq: 0, askedAt: 0 });
    Object.assign(c.state, { empty: false, circle_id: c.id, seq: 4n, head, hashes: new Map([[K.toHex(head), 4n]]) });
    for (const p of phones) {
      c.state.members.set(K.toHex(p.account), { account_id: p.account, admin: true, role: teen ? 'teen' : 'adult', guardians: [], pauses: new Map(), rules: null, devices: new Map([[K.toHex(p.device.device_id), p.device]]) });
    }
    c.next = K.randomBytes(32);
    await d.saveCircle(c);
    return c;
  }

  /** A delivery record: p's envelope in c on the log's head, or on another. */
  async function record(d, p, c, seq, { payload = { t: 'hb', ts: NOW, flags: [] }, head = c.state.head } = {}) {
    const b = bundleOf(d);
    const me = { device_id: d.deviceId, key_id: K.fromHex(d.rec.deks.at(-1).keyId), dek_pub: b.dek_pub, pq_pub: b.pq_pub, suite: K.SUITE };
    const header = { kind: 1, circle_id: c.id, sender_device_id: p.device.device_id, seq: BigInt(seq), sent_at: BigInt(NOW), ttl_s: 3600, log_head: head };
    const { upload } = await K.sealEnvelope({ header, recipients: [me], payload: enc.encode(JSON.stringify(payload)), signer: p.dsk, senderPq: false });
    return K.concat(K.u64(BigInt(NOW)), K.copyFor(upload, d.deviceId));
  }

  /**
   * The browser, its clock for the test to set, and a server with an inbox that gives what is past the cursor,
   * whose log fails for net.fail and is what net.shows says: families by their ID, each { seq, head, bytes }.
   */
  async function browser(store) {
    const { d } = await linked(false, store);
    d.xwing = xwing('unsupported');
    const net = { inbox: [], fail: new Set(), shows: new Map(), sent: [], gets: 0 };
    d.wall = NOW;
    d.wallNow = () => d.wall;
    d.api.token = 'session';
    d.api.tokenEnds = NOW + 60 * DAY;
    serve(d, net);
    return { d, net, got: listen(d) };
  }

  function serve(d, net) {
    d.api.call = async (method, path) => {
      const headers = h => new Map(Object.entries(h));
      if (path.startsWith('/v1/inbox')) {
        const since = Number(new URLSearchParams(path.split('?')[1] ?? '').get('since') ?? 0);
        return { status: 200, headers: headers({ 'Kinfold-Cursor': String(net.inbox.length) }), bytes: framed(net.inbox.slice(since)) };
      }
      if (method === 'POST' && path.endsWith('/envelopes')) net.sent.push(path);
      const c = [...d.circles.values()].find(x => path.startsWith(`/v1/circles/${K.b64uEncode(x.id)}/log`));
      if (!c) return { status: 200, headers: headers({}), bytes: empty };
      net.gets++;
      if (net.fail.has(K.toHex(c.id))) throw new TypeError('Failed to fetch');
      // The entry the browser lacked: its state is moved on by hand, since the log here is made up.
      if (c.next && !net.hides) {
        c.state = { ...c.state, seq: c.state.seq + 1n, head: c.next, hashes: new Map([...c.state.hashes, [K.toHex(c.next), c.state.seq + 1n]]) };
        c.next = null;
      }
      const { seq, head, bytes = empty } = { ...c.state, ...net.shows.get(K.toHex(c.id)) };
      return { status: 200, headers: headers({ 'Kinfold-Seq': String(seq), 'Kinfold-Head': K.b64uEncode(head) }), bytes };
    };
  }

  function listen(d) {
    const got = { seqs: [], refused: [], fail: 0 };
    d.listeners.onDelivery = x => {
      if (got.fail) { got.fail--; throw new Error('the page failed on it'); }
      got.seqs.push(Number(x.seq));
    };
    d.listeners.onRefused = x => got.refused.push(x);
    return got;
  }

  // On the stream: the log can't be fetched for a moment, and the cursor goes on.
  {
    const { d, net, got } = await browser();
    const p = await phone(), c = await family(d, [p]);
    const rec = await record(d, p, c, 1, { head: c.next });
    net.fail.add(K.toHex(c.id));
    await d.onStreamMessage(frame(1, rec));
    await d.onStreamMessage(frame(2, enc.encode('1')));
    await d.commit();
    check('a log that can\'t be fetched: the message waits', got.seqs.length === 0 && c.pending.length === 1 && c.pending[0].why === 'log'
      && got.refused.length === 1 && got.refused[0].what === 'log' && await d.store.get('cursor') === '1');
    await d.onStreamMessage(frame(1, rec));
    check('and is kept once, however often it comes', c.pending.length === 1);

    // The page is closed and opened again, and the server gives nothing twice.
    clearTimeout(d.retryTimer);
    const next = await WebDevice.load(d.api, d.store, d.xwing);
    next.wallNow = () => d.wall;
    next.circles.get(K.toHex(c.id)).next = c.next;
    const again = listen(next);
    serve(next, net);
    net.fail.clear();
    await next.queue.run(() => next.sync(next.circles.get(K.toHex(c.id))));
    check('the next fetch of the log that works brings it, after a reload too', again.seqs.join() === '1'
      && (await d.store.get('circle:' + K.toHex(c.id))).pending.length === 0);
    await next.receive(rec);
    check('and once', again.seqs.join() === '1');
  }

  // One family's trouble holds up no other, and the waits grow.
  {
    const { d, net, got } = await browser();
    const p = await phone(), bad = await family(d, [p]), good = await family(d, [p]);
    net.inbox.push(await record(d, p, bad, 1, { head: bad.next }), await record(d, p, bad, 2, { head: bad.next }), await record(d, p, good, 3));
    net.fail.add(K.toHex(bad.id));
    await d.fetchInbox();
    check('the inbox goes on past them', got.seqs.join() === '3' && bad.pending.length === 2 && await d.store.get('cursor') === '3');
    let gets = net.gets;
    await d.fetchInbox();
    check('not before their time', net.gets === gets);
    gets = net.gets;
    for (let s = 0; s < 600; s += 5) {
      d.wall += 5_000;
      await d.queue.run(() => d.retryPending());
    }
    check(`asked less and less: ${net.gets - gets} times in ten minutes`, net.gets - gets >= 5 && net.gets - gets <= 8);
    net.fail.clear();
    d.wall += DAY;
    gets = net.gets;
    await d.queue.run(() => d.retryPending());
    check('one fetch brings both', got.seqs.join() === '3,1,2' && net.gets - gets === 1 && bad.pending.length === 0);
    clearTimeout(d.retryTimer);
  }

  // A head the server still doesn't show after a fetch that works is refused, naming the sender.
  {
    const { d, net, got } = await browser();
    const p = await phone(), c = await family(d, [p]);
    net.hides = true;
    net.fail.add(K.toHex(c.id));
    await d.receive(await record(d, p, c, 1, { head: c.next }));
    check('nothing is said while the log can\'t be fetched', !got.refused.some(r => r.error === 'unknown_log_head') && c.pending.length === 1);
    net.fail.clear();
    await d.queue.run(() => d.sync(c));
    check('and then it is', got.refused.at(-1).error === 'unknown_log_head' && got.refused.at(-1).sender && c.pending.length === 0);
  }

  // The page fails on it: it comes again after a minute, and its day (step 11) is the one it came in.
  {
    const { d, net, got } = await browser();
    const p = await phone(), c = await family(d, [p]);
    net.inbox.push(await record(d, p, c, 1));
    got.fail = 1;
    await d.fetchInbox();
    check('a payload the page failed on is kept', got.seqs.length === 0 && c.pending[0]?.why === 'hand_over' && c.pending[0].passedAt === NOW);
    await d.receive(net.inbox[0]);
    check('and waits, however often it comes', got.seqs.length === 0 && c.pending[0].tries === 1);
    d.wall += 61_000;
    await d.fetchInbox();
    check('then it comes, once', got.seqs.join() === '1' && c.pending.length === 0);
    await d.receive(net.inbox[0]);
    check('and not again', got.seqs.join() === '1');
    clearTimeout(d.retryTimer);
    clearTimeout(d.saveTimer);
  }

  // A teen's request waits for the family's secrets; an older version kept such envelopes apart.
  {
    const { d, got } = await browser();
    const p = await phone(), c = await family(d, [p], true);
    c.state.locked = true;
    const ask = await record(d, p, c, 1, { payload: { t: 'pause_req', id: K.b64uEncode(K.randomBytes(8)), kind: 1, from: NOW, until: NOW + HOUR_MS } });
    for (let i = 0; i < 20; i++) await d.receive(ask);
    check('held for a secret: kept once', c.pending.length === 1 && c.pending[0].why === 'held' && got.refused.length === 0);
    const { pending, ...old } = await d.store.get('circle:' + K.toHex(c.id));
    await d.store.put('circle:' + K.toHex(c.id), { ...old, held: [pending[0].record, pending[0].record] });
    const next = await WebDevice.load(d.api, d.store, d.xwing);
    const k = next.circles.get(K.toHex(c.id));
    check('taken over from an older version', k.pending.length === 1 && k.pending[0].key === pending[0].key && !('held' in k));
    const again = listen(next);
    k.state.locked = false;
    await next.queue.run(() => next.nowReady(k));
    check('and opened once the secret is there', again.seqs.join() === '1' && k.pending.length === 0);
    clearTimeout(next.saveTimer);
  }

  // One device can't push out what another sent, and there is an end to it.
  {
    const { d } = await browser();
    const phones = await Promise.all(Array.from({ length: 12 }, phone));
    const c = await family(d, phones);
    const fake = (p, seq) => K.concat(K.u64(1n), new Uint8Array(4), c.id, p.device.device_id, K.u64(BigInt(seq)));
    d.saveCircle = async () => {};
    await d.keep(c, fake(phones[0], 1), 'held', true);
    for (let i = 1; i <= 200; i++) await d.keep(c, fake(phones[1], i), 'held', true);
    check('a flood from one device leaves the other\'s', c.pending.length === 65 && c.pending[0].key.startsWith(K.toHex(phones[0].device.device_id)));
    for (const p of phones.slice(2)) for (let i = 1; i <= 64; i++) await d.keep(c, fake(p, i), 'held', true);
    check('512 at most, the oldest going first', c.pending.length === 512 && !c.pending.some(p => p.key.startsWith(K.toHex(phones[0].device.device_id))));
  }

  // A browser that can save nothing leaves the message on the server.
  {
    const { d, net, got } = await browser();
    const p = await phone(), c = await family(d, [p]);
    const rec = await record(d, p, c, 1, { head: c.next });
    net.fail.add(K.toHex(c.id));
    const save = d.saveCircle.bind(d);
    d.saveCircle = async () => { throw new Error('the disk is full'); };
    let threw = false;
    try { await d.onStreamMessage(frame(1, rec)); } catch { threw = true; }
    await d.onStreamMessage(frame(2, enc.encode('1')));
    check('a message that can\'t be kept: the cursor stays before it', threw && d.cursor === null && await d.store.get('cursor') === undefined);
    d.saveCircle = save;
    net.fail.clear();
    c.pending = [];
    net.inbox.push(rec);
    await d.fetchInbox();
    check('and the inbox brings it again', got.seqs.join() === '1' && await d.store.get('cursor') === '1');
    clearTimeout(d.saveTimer);
  }

  // ---- what stands between the browser and a family's log (§6.7, §7.7) ----

  const kinds = (d, c) => troublesOf(c, d.wallNow()).map(t => t.k).join();
  const stored = (d, c) => d.store.get('circle:' + K.toHex(c.id));

  // One family's log that can't be had, or doesn't check out, holds up neither another family nor the inbox.
  for (const [what, k, wrong] of [
    ['another head at the same place', 'branched', (net, c) => net.shows.set(K.toHex(c.id), { head: K.randomBytes(32) })],
    ['a shorter log that isn\'t the start of this one', 'branched', (net, c) => net.shows.set(K.toHex(c.id), { seq: 3n, head: K.randomBytes(32) })],
    ['more reported than served', 'broken', (net, c) => net.shows.set(K.toHex(c.id), { seq: 6n })],
    ['bytes that are no entry', 'broken', (net, c) => net.shows.set(K.toHex(c.id), { seq: 5n, bytes: framed([new Uint8Array(200)]) })],
    ['no answer', 'failed', (net, c) => net.fail.add(K.toHex(c.id))],
  ]) {
    const { d, net, got } = await browser();
    const p = await phone(), bad = await family(d, [p]), good = await family(d, [p]);
    net.inbox.push(await record(d, p, good, 1));
    wrong(net, bad);
    let changes = 0;
    d.listeners.onChange = () => changes++;
    await d.catchUp();
    check(`${what}: the other family and the inbox go on`, got.seqs.join() === '1' && good.next === null);
    check(`${what}: the page can say so`, kinds(d, bad) === k && kinds(d, good) === '' && changes > 0
      && got.refused.some(r => r.what === 'catch_up' && r.circleId === bad.id));
    check(`${what}: after a reload too`, (await stored(d, bad)).trouble === k);
    // No answer from the server says nothing of its log, so what the last answer showed stands.
    net.fail.add(K.toHex(bad.id));
    await d.catchUp();
    check(`${what}: a fetch that fails leaves it`, kinds(d, bad) === k);
    net.fail.clear();
    net.shows.clear();
    await d.catchUp();
    check(`${what}: over once a fetch works`, kinds(d, bad) === '' && (await stored(d, bad)).trouble === null);
    clearTimeout(d.saveTimer);
  }

  // A browser just linked, whose family's log can't be had yet, is in that family: the page mustn't forget it.
  {
    const { d, net } = await browser();
    const c = await family(d, [await phone()]);
    c.state = K.emptyState();
    net.fail.add(K.toHex(c.id));
    await d.catchUp();
    check('a log that never came: the family stays, and its trouble is told', d.families().length === 1 && d.activeCircles().length === 0
      && kinds(d, d.families()[0]) === 'failed' && !d.inEveryLog());
    clearTimeout(d.saveTimer);
  }

  // A server that says it doesn't have the family may have been restored, or something else answers at its
  // address: the browser keeps everything and asks again, and forgets the family only after 30 days of nothing
  // else, by the server's clock.
  {
    const { d, got } = await browser();
    const p = await phone(), c = await family(d, [p]);
    c.secrets.set(0, K.randomBytes(32));
    const secrets = c.secrets.size, start = d.api.clock.now();
    d.api.tokenEnds = Infinity;
    const call = d.api.call;
    const gone = async () => { throw new ApiError(404, 'not_found', ''); };
    d.api.call = async (method, path) => (path.includes('/log') ? gone() : call(method, path));
    await d.catchUp();
    check('a 404: the family stays, with its secrets, and its trouble is told', d.families().length === 1 && c.secrets.size === secrets
      && !c.state.empty && kinds(d, c) === 'missing' && (await stored(d, c)).missingSince >= start && d.stoppedSending(c));
    d.api.clock.observe(start + MISSING_LIMIT - HOUR_MS);
    await d.catchUp();
    check('nearly 30 days of it: still', d.families().length === 1 && c.secrets.size === secrets);
    d.api.call = call;
    await d.catchUp();
    check('the family is back: all is well', kinds(d, c) === '' && c.missingSince === null && (await stored(d, c)).missingSince === null && got.seqs.length === 0);
    d.api.call = async (method, path) => (path.includes('/log') ? gone() : call(method, path));
    d.api.clock.observe(start + 2 * MISSING_LIMIT);
    await d.catchUp();
    check('and the days start again', d.families().length === 1);
    d.api.clock.observe(start + 3 * MISSING_LIMIT + HOUR_MS);
    await d.catchUp();
    const kept = await stored(d, c);
    check('30 days of nothing else: it is forgotten, and the page can say so', d.families().length === 0 && c.missing && kept.missing
      && kept.secrets.size === 0 && kept.state.empty && c.trouble === null);
    await d.dismiss(c);
    check('until the person has read it', !(await stored(d, c)).missing);
    clearTimeout(d.saveTimer);
  }

  // ---- what a page closed at any moment finds again ----

  // Twenty messages one after another, saved at every moment there is between them, and the page closed at
  // any of those: whatever the store has then, with what the server gives after its cursor, is every
  // message, each once.
  {
    const { d, net } = await browser();
    const p = await phone(), c = await family(d, [p]);
    c.next = null;
    const page = { seqs: [], changed: false };
    d.page = { changes: () => (page.changed ? (page.changed = false, { puts: [['family', [...page.seqs]]], drops: [], done(ok) { page.changed ||= !ok; } }) : null) };
    d.listeners.onDelivery = x => { page.seqs.push(Number(x.seq)); page.changed = true; };
    const copies = [], had = new Set();
    const write = d.store.write.bind(d.store);
    d.store.write = async (...a) => {
      await write(...a);
      const { map } = d.store, is = `${map.get('cursor')}/${map.get('replay')?.size}/${map.get('family')?.length}/${map.get('circle:' + K.toHex(c.id))?.pending.length}`;
      if (had.has(is)) return;
      had.add(is);
      const s = new MemoryStore();
      s.map = new Map([...d.store.map].map(([k, v]) => [k, structuredClone(v)]));
      copies.push(s);
    };
    for (let i = 1; i <= 20; i++) {
      const rec = await record(d, p, c, i);
      net.inbox.push(rec);
      let there = false;
      const went = d.onStreamMessage(frame(1, rec)).then(() => { there = true; });
      while (!there) {
        d.unsaved.replay = true;
        await d.commit();
        await new Promise(r => { setImmediate(r); });
      }
      await went;
      await d.onStreamMessage(frame(2, enc.encode(String(i))));
      if (i % 4 === 0) await d.commit();
    }
    let whole = true, twice = false, behind = 0;
    for (const s of copies) {
      const next = await WebDevice.load(d.api, s, d.xwing);
      next.wallNow = () => d.wall;
      const seqs = (await s.get('family')) ?? [];
      const had = new Set(seqs), upTo = Number(next.cursor ?? 0);
      if (had.size < upTo) whole = false;
      behind = Math.max(behind, upTo - had.size);
      next.listeners.onDelivery = x => seqs.push(Number(x.seq));
      serve(next, net);
      await next.fetchInbox();
      if (new Set(seqs).size !== 20) whole = false;
      if (seqs.length !== 20) twice = true;
      clearTimeout(next.saveTimer);
    }
    check(`closed at any moment, nothing is lost (${copies.length} moments, ${behind} behind)`, whole);
    check('and nothing counts twice', !twice);
    clearTimeout(d.saveTimer);
  }

  // Secrets can take a while: until this browser has them, no save says that their message was taken.
  {
    const { d } = await browser();
    const p = await phone(), c = await family(d, [p]);
    let during = null;
    d.takeSecrets = async () => {
      d.unsaved.replay = true;
      await d.commit();
      during = (await d.store.get('replay')).size;
    };
    await d.receive(await record(d, p, c, 1, { payload: { t: 'refresh', secrets: {} } }));
    await d.commit();
    check('a message being handled isn\'t saved as taken, and is once it was', during === 0 && (await d.store.get('replay')).size === 1);
    clearTimeout(d.saveTimer);
  }

  // A save that fails leaves what was there, and the next one has everything.
  {
    const { d, net, got } = await browser();
    const p = await phone(), c = await family(d, [p]);
    d.noteTimes(c);
    await d.saveCircle(c);
    net.inbox.push(await record(d, p, c, 1), await record(d, p, c, 2));
    const write = d.store.write.bind(d.store);
    d.store.write = async () => { throw new Error('QuotaExceededError'); };
    let threw = false;
    try { await d.fetchInbox(); } catch { threw = true; }
    check('nothing can be saved: the inbox isn\'t read past', threw && got.seqs.join() === '1,2' && await d.store.get('cursor') === undefined
      && await d.store.get('replay') === undefined);
    d.store.write = write;
    await d.commit();
    check('then all of it is', await d.store.get('cursor') === '2' && (await d.store.get('replay')).size === 2);
    clearTimeout(d.saveTimer);
  }

  // The time of last use is saved once an hour, and what every family's log says of leaving is told.
  {
    const { d } = await browser();
    await family(d, [await phone()]);
    let saves = 0;
    d.saveDevice = async () => { saves++; };
    d.rec.usedAt = d.api.clock.now();
    for (let i = 0; i < 5; i++) await d.touch();
    check('in use, minute after minute: nothing to save', saves === 0);
    d.rec.usedAt -= HOUR_MS + 1;
    await d.touch();
    await d.touch();
    check('and once an hour', saves === 1);
    d.append = async () => { throw new TypeError('Failed to fetch'); };
    check('leaving that no server heard of', await d.remove() === false && d.gone && (await d.store.keys()).length === 0);
    const { d: other } = await browser();
    await family(other, [await phone()]);
    other.append = async () => {};
    check('leaving that worked', await other.remove() === true);
  }

  // What only the inbox lacks is about no family, and thrown.
  {
    const { d } = await browser();
    const c = await family(d, [await phone()]);
    const call = d.api.call;
    d.api.call = async (method, path) => { if (path.startsWith('/v1/inbox')) throw new TypeError('Failed to fetch'); return call(method, path); };
    let threw = false;
    try { await d.catchUp(); } catch { threw = true; }
    check('an inbox that can\'t be read is thrown, after the families', threw && kinds(d, c) === '' && c.next === null);
  }

  // It tries again by itself while the stream runs, after waits that grow, and stops once all is well.
  {
    const { d, net } = await browser();
    const c = await family(d, [await phone()]);
    net.fail.add(K.toHex(c.id));
    await d.catchUp();
    check('no stream: nothing planned', d.catchUpTimer === null);
    d.stream = { stop() {} };
    const waits = [];
    for (let i = 0; i < 9; i++) {
      await d.catchUp();
      waits.push(d.catchUpWait / 1000);
      check('one try planned', d.catchUpTimer !== null);
      const planned = d.catchUpTimer;
      await d.queue.run(() => d.sync(c)).catch(() => {});
      check('and no second beside it', d.catchUpTimer === planned);
      clearTimeout(d.catchUpTimer);
      d.catchUpTimer = null;
    }
    check(`the waits grow to an hour: ${waits}`, waits.join() === '30,60,120,240,480,960,1920,3600,3600');
    await d.queue.run(() => d.sync(c)).catch(() => {});
    check('a fetch that fails between catch-ups plans one', d.catchUpTimer !== null);
    net.fail.clear();
    await d.catchUp();
    check('all is well: none planned', d.catchUpTimer === null && d.catchUpWait === 0);
  }

  // A log shorter than the one verified: said after more than a day by the browser's own clock (§6.7).
  {
    const { d, net } = await browser();
    const c = await family(d, [await phone()]);
    const old = c.state.head;
    await d.catchUp();
    net.shows.set(K.toHex(c.id), { seq: 4n, head: old });
    await d.catchUp();
    check('a shorter log: this browser keeps its own, and says nothing yet', c.state.seq === 5n && c.behind === NOW && kinds(d, c) === '');
    d.wall += BEHIND_TELL;
    await d.catchUp();
    check('nor a day on to the millisecond', c.behind === NOW && kinds(d, c) === '');
    d.wall += 1;
    check('but after it, a reload between', kinds(d, c) === 'behind' && (await stored(d, c)).behind === NOW);
    d.wall = NOW - DAY;
    await d.catchUp();
    check('a clock set back counts from there', c.behind === NOW - DAY && kinds(d, c) === '');
    net.shows.clear();
    await d.catchUp();
    check('over once the server has it all', c.behind === null && (await stored(d, c)).behind === null);
  }

  // A head that the server doesn't show: the browser names who sent it, and sends nothing itself (§7.7).
  {
    const { d, net, got } = await browser();
    const p = await phone(), q = await phone(), c = await family(d, [p, q]);
    Object.assign(c.state, { epoch: 0, commits: new Map() });   // so that a secret is missing, and to be asked for
    net.hides = true;
    const later = c.next;
    await d.receive(await record(d, p, c, 1, { head: later }));
    await d.receive(await record(d, p, c, 2, { head: later }));
    const t = troublesOf(c, d.wallNow());
    check('a hidden change: said once, naming the device', t.length === 1 && t[0].k === 'hidden' && t[0].devices.length === 1
      && t[0].devices[0].device === K.toHex(p.device.device_id) && t[0].devices[0].account === K.toHex(p.account) && t[0].devices[0].kind === K.KIND.PHONE);
    check('after a reload too', (await stored(d, c)).hidden.length === 1 && got.seqs.length === 0);
    await d.catchUp();
    let threw = false;
    try { await d.send(c, { t: 'refresh_req', epochs: [0] }); } catch { threw = true; }
    check('it sends nothing meanwhile', threw && net.sent.length === 0 && c.askedAt === 0);
    await d.receive(await record(d, q, c, 1, { head: K.randomBytes(32) }));
    check('another device\'s head is named beside it', troublesOf(c, d.wallNow())[0].devices.length === 2);
    net.hides = false;
    await d.catchUp();
    check('the server shows one: the other stands', troublesOf(c, d.wallNow())[0]?.devices.map(x => x.device).join() === K.toHex(q.device.device_id) && net.sent.length === 0);
    await d.letThrough(c);
    check('let through by the person: over, and it sends again', kinds(d, c) === '' && net.sent.length === 1 && (await stored(d, c)).hidden.length === 0);
    for (let i = 0; i < 12; i++) await d.noteHidden(c, { member: { account_id: p.account }, device: p.device }, K.randomBytes(32));
    await d.noteHidden(c, { member: { account_id: q.account }, device: q.device }, K.randomBytes(32));
    check('eight kept for one device, and another\'s beside them', c.hidden.length === 9);
    clearTimeout(d.saveTimer);
  }

  // The head that was let through comes again, and says nothing more.
  {
    const { d, net, got } = await browser();
    const p = await phone(), c = await family(d, [p]);
    net.hides = true;
    await d.receive(await record(d, p, c, 1, { head: c.next }));
    await d.letThrough(c);
    await d.receive(await record(d, p, c, 2, { head: c.next }));
    check('a head let through isn\'t told again', kinds(d, c) === '' && got.refused.length === 2 && got.seqs.length === 0);
  }

  // A stored object shows a hidden change as an envelope does.
  {
    const { d, net } = await browser();
    const p = await phone(), c = await family(d, [p]);
    net.hides = true;
    const payload = { t: 'place', id: K.b64uEncode(K.randomBytes(8)) };
    const raw = await K.sealObject({
      header: { circle_id: c.id, object_id: K.randomBytes(16), rev: 1n, author_device_id: p.device.device_id, epoch: 0, log_head: c.next },
      payload: enc.encode(JSON.stringify(payload)), epochSecret: K.randomBytes(32), signer: p.dsk,
    });
    await d.queue.run(() => d.takeObject(c, raw));
    check('a stored object on a hidden head', kinds(d, c) === 'hidden' && c.hidden[0].device === K.toHex(p.device.device_id));
    const forged = raw.slice();
    forged[forged.length - 1] ^= 1;
    c.hidden = [];
    await d.queue.run(() => d.takeObject(c, forged));
    check('but not one that the device didn\'t sign', kinds(d, c) === '');
  }

  // A secret that the linking phone sent and the log contradicts is dropped, and asked for again.
  {
    const { d, net } = await browser();
    const p = await phone(), c = await family(d, [p]);
    const right = K.randomBytes(32), kept = K.randomBytes(32);
    Object.assign(c.state, { epoch: 1, locked: null, commits: new Map([[0, await K.epochCommit(0, kept)], [1, await K.epochCommit(1, right)]]) });
    c.secrets = new Map([[0, kept], [1, K.randomBytes(32)]]);
    await d.catchUp();
    check('a wrong secret is dropped, a right one kept', [...c.secrets.keys()].join() === '0' && (await stored(d, c)).secrets.size === 1 && net.sent.length === 1);
    await d.receive(await record(d, p, c, 1, { payload: { t: 'refresh', head: K.b64uEncode(c.state.head), first: 1, epochs: [K.b64uEncode(right)] } }));
    check('and the right one is taken', K.bytesEqual(c.secrets.get(1) ?? empty, right));
    clearTimeout(d.saveTimer);
  }

  // A phone counts its envelopes in each family apart (§7.1), so one number of its comes once in each.
  {
    const { d, got } = await browser();
    const p = await phone(), one = await family(d, [p]), two = await family(d, [p]);
    const first = await record(d, p, one, 1), second = await record(d, p, two, 1);
    for (const r of [first, second]) await d.receive(r);
    check('one number in two families is two messages', got.seqs.join() === '1,1' && got.refused.length === 0);
    for (const r of [first, second]) await d.receive(r);
    check('and in each it counts once', got.seqs.join() === '1,1');
    clearTimeout(d.saveTimer);

    // A page before this one kept the pairs with no family, from when phones numbered over all of theirs.
    const pairs = new Map([[`${K.toHex(p.device.device_id)}:7`, { sentAt: BigInt(NOW) }], [`${K.toHex(two.id)}:${K.toHex(p.device.device_id)}:8`, { sentAt: BigInt(NOW) }]]);
    await d.store.put('replay', pairs);
    const next = await WebDevice.load(d.api, d.store, d.xwing);
    next.wallNow = () => d.wall;
    const again = listen(next);
    for (const c of [one, two]) for (const seq of [7, 8]) await next.receive(await record(next, p, next.circles.get(K.toHex(c.id)), seq));
    check('what such a page took isn\'t taken again', again.seqs.join() === '8' && again.refused.length === 0);
    clearTimeout(next.saveTimer);
  }
}

// ---- linking ----

/**
 * A browser linking in direction 2 (§10.2, §10.3) with a stand-in for the server's link slots and
 * for the phone, which answers the request with the browser's certificate and one family's
 * secret: suite 0x0002 when the request has an X-Wing key and this Node has X-Wing, or suiteOf.
 */
async function linking(store, xw, suiteOf = null) {
  const ik = await K.generateSigningKey();
  const accountId = await K.accountIdOf(ik.pub);
  const phoneDsk = await K.generateSigningKey();
  const phoneCert = await K.buildDeviceCert(ik, { account_id: accountId, device_kind: K.KIND.PHONE, issued_at: BigInt(NOW), dsk_pub: phoneDsk.pub });
  const secret = K.randomBytes(16);
  const linkId = await K.linkId(secret);
  const clock = new TrustedClock(NOW);
  clock.observe(NOW);
  const api = new Api('/api', { fetch: async () => { throw new Error('no network here'); }, clock });
  const l = new Linking(api, store, { serverUrl: 'https://kinfold.example', serverKey: K.randomBytes(32), secret, linkId, expiresAt: NOW + LINK_LIFE, code: '' });
  l.account = { account_id: accountId, ik_pub: ik.pub };
  l.xwing = xw;
  l.phoneId = await K.deviceIdOf(phoneDsk.pub);
  const respond = async () => {
    const b = K.parseKeyBundle(l.rec.bundle);
    const cert = await K.buildDeviceCert(ik, { account_id: accountId, device_kind: K.KIND.WEB, issued_at: BigInt(NOW), dsk_pub: l.dsk.pub });
    const payload = new TextEncoder().encode(JSON.stringify({
      confirm: K.b64uEncode(await K.linkConfirm(secret)), cert: K.b64uEncode(cert),
      circles: [{ id: K.b64uEncode(K.randomBytes(16)), epochs: [K.b64uEncode(K.randomBytes(32))] }],
    }));
    const suite = suiteOf ?? (REAL && K.hasPq(b) ? K.SUITE_XWING : K.SUITE);
    return K.sealLinkResponse({
      lid: linkId, senderCert: phoneCert, senderSigner: phoneDsk, newDeviceId: l.rec.deviceId, newDekPub: b.dek_pub, newPqPub: b.pq_pub, suite, payload,
    });
  };
  api.call = async (method, path) => {
    if (method === 'PUT') return { status: 204, bytes: new Uint8Array(0) };
    if (path.includes('/nonce')) return { status: 200, bytes: await K.sealLinkMessage(secret, K.LINK_NONCE, K.randomBytes(32)) };
    if (path.includes('/response')) return { status: 200, bytes: await respond() };
    throw new Error('unexpected ' + path);
  };
  return l;
}

/** What finish() gives: the device, or the error it threw. */
const finishing = l => l.finish().catch(e => e);

// A browser with X-Wing links with an X-Wing key that it kept, and opens the phone's response with
// it; its record holds no X-Wing CryptoKey, so a store like Chromium's keeps it.
{
  const store = REAL ? new ChromiumStore() : new MemoryStore();
  const l = await linking(store, REAL ? PQ : xwing('ready'));
  check('linking: six digits', /^\d{6}$/.test(await l.request('Kitchen laptop')));
  check('linking: the request has an X-Wing key', K.hasPq(K.parseKeyBundle(l.rec.bundle)));
  check('linking: nothing kept before the phone answers', (await store.keys()).length === 0);
  const d = await finishing(l);
  check('linking: the device', d instanceof WebDevice && d.keys().get(d.rec.deks[0].keyId).pq !== undefined && d.activeCircles !== undefined);
  check('linking: its record holds no X-Wing key', !holdsXWingKey(await store.get('device')) && (await store.keys('circle:')).length === 1);
}

// One that can't keep the key links without one, as a classical browser.
{
  const l = await linking(new GarblingStore(), xwing('ready'));
  await l.request('Kitchen laptop');
  check('linking, a store that can\'t keep the key: no X-Wing key', !K.hasPq(K.parseKeyBundle(l.rec.bundle)) && !l.rec.sealingKey);
  check('linking, a store that can\'t keep the key: linked, classical', await finishing(l) instanceof WebDevice);
}

// Once the phone's response checks out, a browser that can't keep what it was given says so, and
// keeps nothing of it, neither its keys nor the family's secrets: the phone wasn't late.
for (const [what, store] of [['a save that fails', Object.assign(new FailingStore(), { fail: true })],
  ['a record that reads back as nothing', new class extends MemoryStore { async put(k, v) { await super.put(k, k === 'device' ? null : v); } }()]]) {
  const l = await linking(store, xwing('ready'));
  await l.request('Kitchen laptop');
  const e = await finishing(l);
  check(`linking, ${what}: not saved`, e instanceof NotSavedError);
  check(`linking, ${what}: nothing kept`, (await store.keys()).length === 0);
}

// §10.3: a response in suite 0x0001 to a request with an X-Wing key means the phone lost X-Wing, if its
// log says it had a key. The record keeps who answered until the first sync, which looks in the log.
{
  const l = await linking(new MemoryStore(), xwing('ready'), K.SUITE);
  await l.request('Kitchen laptop');
  const d = await finishing(l);
  check('linked in suite 0x0001 with an X-Wing request: the record names the phone', d instanceof WebDevice && d.rec.linkedBy === K.toHex(l.phoneId));
  const c = await linking(new MemoryStore(), xwing('unsupported'), K.SUITE);
  await c.request('Kitchen laptop');
  const k = await finishing(c);
  check('a request without an X-Wing key: nothing to tell', k instanceof WebDevice && k.rec.linkedBy === undefined);
  if (REAL) {
    const x = await linking(new MemoryStore(), PQ);
    await x.request('Kitchen laptop');
    const w = await finishing(x);
    check('linked in suite 0x0002: nothing to tell', w instanceof WebDevice && w.rec.linkedBy === undefined);
  }
}

// After the first sync a browser told only by its record looks in the verified logs for the phone: it had
// an X-Wing key when it added this browser (its pq_seq at or before this browser's own, which is its ADD_DEVICE's
// seq) or it didn't. It tells once, and the record forgets the phone either way.
{
  const phoneIn = (c, pqSeq) => {
    const id = K.randomBytes(16);
    c.state.members.set('p', { account_id: K.randomBytes(16), devices: new Map([[K.toHex(id), {
      device_id: id, kind: K.KIND.PHONE, pq_pub: pqSeq === null ? new Uint8Array(0) : new Uint8Array(1216),
      pq_seq: pqSeq, pq_at: pqSeq === null ? null : BigInt(NOW),
    }]]) });
    return id;
  };
  const told = [];
  const browser = async (...phones) => {
    const { d } = await linked(true);
    const cs = [];
    for (const pqSeq of phones) {
      const c = await inFamily(d, { pqSeq: 5n });
      cs.push([c, phoneIn(c, pqSeq)]);
    }
    d.rec.linkedBy = K.toHex(cs[0]?.[1] ?? K.randomBytes(16));
    told.length = 0;
    d.listeners.onLinkedClassical = r => told.push(r);
    return { d, cs };
  };
  for (const [what, seq, tells] of [['before this browser', 3n, true], ['at this browser\'s own seq', 5n, true],
    ['after this browser was added', 6n, false], ['never', null, false]]) {
    const { d, cs } = await browser(seq);
    d.checkLinkedSuite();
    check(`a phone whose X-Wing key came ${what}: ${tells ? 'told' : 'not told'}`, told.length === (tells ? 1 : 0));
    if (tells) check('it names the family, the phone and its kind', K.bytesEqual(told[0].circleId, cs[0][0].id) && K.bytesEqual(told[0].sender.deviceId, cs[0][1])
      && told[0].sender.kind === K.KIND.PHONE && told[0].sender.accountId.length === 16);
    check(`${what}: the record forgets the phone`, d.rec.linkedBy === undefined);
    d.rec.linkedBy = K.toHex(cs[0][1]);
    d.checkLinkedSuite();
    check(`${what}: asked again, the record decides`, told.length === (tells ? 2 : 0));
  }
  {
    const { d } = await browser(3n);
    d.rec.linkedBy = K.toHex(K.randomBytes(16));
    d.checkLinkedSuite();
    check('a phone no log holds: not told, and forgotten', told.length === 0 && d.rec.linkedBy === undefined);
  }
  {
    const { d } = await browser(3n, 3n);
    d.checkLinkedSuite();
    check('two families that hold it: told once', told.length === 1);
  }
  {
    const { d } = await browser(3n);
    delete d.rec.linkedBy;
    d.checkLinkedSuite();
    check('a browser the phone linked in suite 0x0002: nothing asked', told.length === 0);
  }
  {
    const { d, cs } = await browser(3n);
    cs[0][0].removed = true;
    d.checkLinkedSuite();
    check('a family this browser left isn\'t asked', told.length === 0);
  }
  {
    const { d, cs } = await browser(3n);
    const waiting = { id: K.randomBytes(16), removed: false, state: { ...cs[0][0].state, empty: true, members: new Map() }, pending: [] };
    d.circles = new Map([['w', waiting], ...d.circles]);
    cs[0][0].state.members.delete('p');
    d.checkLinkedSuite();
    check('a family whose log hasn\'t come yet: the record keeps the phone', told.length === 0 && d.rec.linkedBy !== undefined);
    waiting.removed = true;
    d.checkLinkedSuite();
    check('and forgets it once every log is there', told.length === 0 && d.rec.linkedBy === undefined);
  }
  // open() asks once its sync is done and saves the record without the phone; a sync that fails asks nothing,
  // so the next open() does.
  {
    const { d } = await browser(3n);
    d.checkServer = async () => {};
    d.login = async () => {};
    d.catchUp = async () => { throw new Error('offline'); };
    let threw = false;
    try { await d.open(); } catch { threw = true; }
    check('a sync that fails: not asked yet', threw && told.length === 0 && d.rec.linkedBy !== undefined);
    d.catchUp = async () => {};
    check('the next open() tells', await d.open() === true && told.length === 1);
    check('and its record keeps nothing of it', (await d.store.get('device')).linkedBy === undefined);
    await d.open();
    check('and not a second time', told.length === 1);
  }
}

check('state: lost first', postQuantumState(true, 'ready', true) === 'lost' && postQuantumState(false, 'unsupported', true) === 'lost');
check('state: on with a key', postQuantumState(true, 'ready', false) === 'on');
check('state: starting', postQuantumState(false, 'ready', false) === 'starting');
check('state: as the browser is', postQuantumState(false, 'unsupported', false) === 'unsupported' && postQuantumState(false, 'failed', false) === 'failed');

if (process.env.KINFOLD_REQUIRE_XWING === '1') check('this Node has X-Wing (KINFOLD_REQUIRE_XWING=1)', K.xwingAvailable());

// With the platform's X-Wing: a suite 0x0002 wrap to this browser opens with the key it kept,
// after a reload too, and a suite 0x0001 wrap still opens with the X25519 half.
if (K.xwingAvailable()) {
  // In a store that, as IndexedDB in Chromium did, loses a record holding an X-Wing CryptoKey.
  const lost = new ChromiumStore();
  await lost.put('device', { pq: (await K.generateXWingKey()).key });
  check('the store loses a record holding an X-Wing CryptoKey, as Chromium did', await lost.get('device') === null);
  const { d, store } = await linked(false, { store: new ChromiumStore(), xw: PQ });
  check('gains real X-Wing', await d.renewKey() === true && d.postQuantum === 'on');
  check('its record reads back', !!await store.get('device'));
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
      const x = pq ? await K.generateXWingKey() : null;
      const pqPub = x?.pub ?? new Uint8Array(0);
      return {
        dek, x, rec: {
          device_id: K.randomBytes(16), kind: K.KIND.PHONE, dek_pub: dek.pub, pq_pub: pqPub,
          key_id: await K.keyIdOf(dek.pub, pqPub), pq_seq: pq ? 0n : null, pq_at: pq ? BigInt(NOW) : null,
        },
      };
    };
    const newer = await phone(true), older = await phone(false);
    const b = bundleOf(browser);
    const self = {
      device_id: browser.deviceId, kind: K.KIND.WEB, dek_pub: b.dek_pub, pq_pub: b.pq_pub,
      key_id: await K.keyIdOf(b.dek_pub, b.pq_pub), pq_seq: K.hasPq(b) ? 0n : null, pq_at: K.hasPq(b) ? BigInt(NOW) : null,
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

// A server whose clock isn't synchronized answers 503, and one that hasn't been updated says its
// time with it: the page takes none from a 503 (API.md §2), and goes on by the time it had.
{
  const clock = new TrustedClock(NOW);
  let status = 503;
  const answer = async () => new Response('{}', { status, headers: { 'Kinfold-Time': String(NOW + DAY) } });
  const api = new Api('/api', { fetch: answer, clock });
  let said = null;
  try { await api.call('GET', '/.well-known/kinfold', { auth: false }); } catch (e) { said = e.status; }
  check('a 503 gives no time', said === 503 && !clock.heard);
  status = 404;
  try { await api.call('GET', '/nothing', { auth: false }); } catch { /* 404 */ }
  const slow = new Api('/api', { fetch: async (url, o) => { check('a call has an end', o.signal instanceof AbortSignal && !o.signal.aborted); return answer(); }, clock });
  try { await slow.call('GET', '/nothing', { auth: false }); } catch { /* 404 */ }
  check('any other answer does', clock.heard && clock.now() >= NOW + DAY);
}

if (failed) process.exit(1);
console.log('device.mjs: ok');
