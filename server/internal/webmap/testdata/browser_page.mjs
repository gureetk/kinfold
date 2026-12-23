// SPDX-License-Identifier: AGPL-3.0-or-later

// The page that browser.mjs opens in a real browser, twice on the same profile: a linked browser,
// as device.mjs keeps it in IndexedDB, makes its X-Wing key the way the web map does, and the
// device record must read back, and open what is sealed to that key, after the database is
// reopened (phase 1) and after the browser restarted (phase 2). The first launch also checks two
// things that only a browser has: that a save is kept whole or not at all, and that the page's
// lists change without replacing what someone has the focus on. run() never throws: it answers
// with what failed.

import { Api, TrustedClock, WebDevice, BUNDLE_LIFE, FEATURES } from '../static/device.mjs';
import { IdbStore } from '../static/store.mjs';
import * as K from '../static/kinfold.mjs';
import * as PQ from '../static/pq.mjs';
import { el, fill } from '../static/rows.mjs';

const DB = 'kinfold-webmap-browser-test';

function deleteDb() {
  return new Promise((resolve, reject) => {
    const req = indexedDB.deleteDatabase(DB);
    req.onsuccess = () => resolve();
    req.onerror = () => reject(req.error);
  });
}

/** A browser linked without an X-Wing key, as Linking.finish keeps one, with a bundle from now. */
async function classicalRecord(now) {
  const dsk = await K.generateSigningKey();
  const dek = await K.generateDecryptionKey();
  const accountId = K.randomBytes(16);
  const bundle = await K.buildKeyBundle(dsk, {
    account_id: accountId, dek_pub: dek.pub, pq_pub: new Uint8Array(0),
    not_before: BigInt(now), not_after: BigInt(now + BUNDLE_LIFE), features: FEATURES,
  });
  return {
    format: 1, deviceId: await K.deviceIdOf(dsk.pub), accountId, dsk, bundle, notBefore: now, name: 'Browser test',
    linkedAt: now, usedAt: now, serverTime: now,
    deks: [{ keyId: K.toHex(await K.keyIdOf(dek.pub)), key: dek.key, pub: dek.pub, pq: null, retiredAt: null }],
  };
}

/** Whether a secret wrapped to d's current bundle, with the suite it calls for, opens with d's keys. */
async function opens(d, wraps, secret) {
  const opened = await K.openWrap(wraps, d.deviceId, d.keys(), info);
  return !!opened.secret && K.bytesEqual(opened.secret, secret);
}

const info = async w => K.concat(w.recipient_device_id ?? w.device_id, w.key_id, K.u16(w.suite));

/** A fresh secret wrapped to d's current bundle: suite 0x0002 if it has an X-Wing key. */
async function wrapTo(d) {
  const b = K.parseKeyBundle(d.rec.bundle);
  const suite = K.hasPq(b) ? K.SUITE_XWING : K.SUITE;
  const me = { device_id: d.deviceId, key_id: await K.keyIdOf(b.dek_pub, b.pq_pub), dek_pub: b.dek_pub, pq_pub: b.pq_pub, suite };
  const secret = K.randomBytes(32);
  return { wraps: await K.sealWraps([me], secret, info), secret, suite };
}

/** Whether v holds a CryptoKey of X-Wing anywhere, which Chromium can't keep. */
function holdsXWingKey(v, seen = new Set()) {
  if (v === null || typeof v !== 'object' || seen.has(v)) return false;
  seen.add(v);
  if (v instanceof CryptoKey) return v.algorithm.name === K.XWING;
  if (ArrayBuffer.isView(v)) return false;
  const values = v instanceof Map ? [...v.values()] : Object.values(v);
  return values.some(x => holdsXWingKey(x, seen));
}

/** A save of several records, one of which the browser can't keep, leaves all of them as they were. */
async function savesWhole(store, check) {
  await store.write([['test:a', 1], ['test:b', 1]]);
  let refused = false;
  try { await store.write([['test:a', 2], ['test:b', () => {}]], ['test:b']); } catch { refused = true; }
  check('a save that can\'t be kept is refused', refused);
  check('and nothing of it stays', await store.get('test:a') === 1 && await store.get('test:b') === 1);
  const value = { n: 3 };
  const saved = store.write([['test:a', value]], ['test:b']);
  value.n = 4;
  await saved;
  check('a save takes what was there when it was asked for', (await store.get('test:a')).n === 3 && await store.get('test:b') === undefined);
  await store.write([], ['test:a']);
  check('and puts and drops', (await store.keys('test:')).length === 0);
}

/** Lists change what differs: a row that stays is the same element, with its focus, whatever comes and goes around it. */
function rowsStay(check) {
  const list = document.body.appendChild(el('ul'));
  let picked = null;
  const show = (...rows) => fill(list, rows.map(([key, name, note]) => el('li', { 'data-key': key },
    el('button', { type: 'button', class: note ? 'noted' : null, onclick: () => { picked = `${key} ${name}`; } }, name, note ? el('span', {}, note) : null))));
  const text = () => [...list.children].map(li => li.textContent).join();
  show(['a', 'Ann'], ['b', 'Bo'], ['c', 'Cy']);
  const button = list.children[1].firstChild;
  button.focus();
  show(['new', 'Al'], ['a', 'Ann'], ['b', 'Bo', ' 1 min ago']);
  check('rows come and go around it', text() === 'Al,Ann,Bo 1 min ago');
  check('the one with the focus stays, and keeps it', list.children[2].firstChild === button && document.activeElement === button && button.className === 'noted');
  show(['a', 'Ann'], ['b', 'Bob', ' 2 min ago']);
  button.click();
  check('what it does is what it says now', picked === 'b Bob' && text() === 'Ann,Bob 2 min ago' && document.activeElement === button);
  let changes = 0;
  const watch = new MutationObserver(m => { changes += m.length; });
  watch.observe(list, { subtree: true, childList: true, characterData: true, attributes: true });
  show(['a', 'Ann'], ['b', 'Bob', ' 2 min ago']);
  changes += watch.takeRecords().length;
  watch.disconnect();
  check(`the same again changes nothing (${changes})`, changes === 0);
  show(['b', '<b>Bob</b>'], ['a', 'Ann']);
  check('a new order, and names as text', text() === '<b>Bob</b>,Ann' && !list.querySelector('b'));
  fill(list);
  check('and nothing at all', list.childNodes.length === 0);
  list.remove();
}

export async function run(phase) {
  const out = { phase, ua: navigator.userAgent, xwing: K.xwingAvailable(), failures: [] };
  const check = (what, ok) => { if (!ok) out.failures.push(what); };
  try {
    const now = Date.now();
    const clock = new TrustedClock();
    clock.observe(now);
    const api = new Api('/api', { fetch: async () => { throw new Error('no server here'); }, clock });
    out.status = await PQ.xwingStatus();
    const xwing = out.status === 'ready';
    if (phase === 1) {
      rowsStay(check);
      if (out.xwing) {
        // What this browser does with a non-extractable X-Wing CryptoKey, for the log.
        const kp = await crypto.subtle.generateKey({ name: K.XWING }, false, ['encapsulateBits', 'decapsulateBits']);
        try { out.clonesXWingKey = structuredClone(kp.privateKey) !== null; } catch { out.clonesXWingKey = false; }
      }
      await deleteDb();
      const store = await IdbStore.open(DB);
      await savesWhole(store, check);
      await store.put('device', await classicalRecord(now));
      const d = await WebDevice.load(api, store);
      // A browser that has X-Wing replaces its classical bundle at once, with an X-Wing key.
      out.renewed = await d.renewKey();
      out.postQuantum = d.postQuantum;
      if (xwing) check('the browser made an X-Wing key and kept it', out.renewed && d.postQuantum === 'on');
      store.db.close();

      const again = await IdbStore.open(DB);
      const back = await again.get('device');
      check('the device record reads back after the database is reopened', !!back);
      check('the device record holds no X-Wing CryptoKey', !holdsXWingKey(back));
      const d2 = await WebDevice.load(api, again);
      if (d2) {
        check('it reads back as it was saved', K.bytesEqual(d2.rec.bundle, d.rec.bundle));
        const w = await wrapTo(d2);
        if (xwing) check('its bundle as read back has an X-Wing key', w.suite === K.SUITE_XWING);
        check(`a suite ${w.suite} wrap opens with the keys as read back`, await opens(d2, w.wraps, w.secret));
        // Kept for the next launch, which opens it after the browser restarted.
        await again.put('test:wrap', w);
      }
      again.db.close();
    } else {
      const store = await IdbStore.open(DB);
      const d = await WebDevice.load(api, store);
      check('the device record reads back after the browser restarted', !!d);
      const kept = await store.get('test:wrap');
      check('what the first launch kept is there', !!kept);
      if (d && kept) {
        if (xwing) check('the bundle has an X-Wing key after the restart', kept.suite === K.SUITE_XWING && K.hasPq(K.parseKeyBundle(d.rec.bundle)));
        check(`the first launch's suite ${kept.suite} wrap opens after the restart`, await opens(d, kept.wraps, kept.secret));
        const w = await wrapTo(d);
        check(`a fresh suite ${w.suite} wrap opens after the restart`, await opens(d, w.wraps, w.secret));
        check('every X-Wing key it uses is non-extractable', [...d.keys().values()].every(k => !k.pq || k.pq.key.extractable === false));
      }
      store.db.close();
      await deleteDb();
    }
  } catch (e) {
    out.failures.push(`threw: ${e?.stack ?? e}`);
  }
  out.ok = out.failures.length === 0;
  return out;
}
