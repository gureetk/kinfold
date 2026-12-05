// SPDX-License-Identifier: AGPL-3.0-or-later

// Checks what device.mjs keeps after the browser leaves, and how it judges 30 days unused: by the
// server's clock, whatever the computer's says, and keeping nothing once it has forgotten.
// Run: node device_test.mjs (internal/webmap runs it when node is found).

import { Api, TrustedClock, WebDevice, IDLE_LIMIT } from './device.mjs';
import { MemoryStore } from './store.mjs';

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

if (failed) process.exit(1);
console.log('device.mjs: ok');
