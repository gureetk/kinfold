// SPDX-License-Identifier: AGPL-3.0-or-later

// Runs viewer.js, with stand-ins for the browser's document, clock and network: hours with one
// position and no other, a server that can't be reached for a while and a device whose clock is
// wrong, and what the page says at each.
// Run: node viewer_test.mjs (internal/api runs it when node is found).

import crypto from 'node:crypto';
import { linkId, shareKey, BUCKETS } from './share.js';

let failed = 0;
const check = (what, ok) => { if (!ok) { failed++; console.error('FAIL', what, `"${$('when').textContent}" "${$('status').textContent}"`); } };

const secret = crypto.randomBytes(16);
const id = await linkId(secret);
const key = await shareKey(secret);

// The page's elements, by ID, keeping what was written to them.
const els = {};
const $ = i => (els[i] ??= { textContent: '', hidden: true, href: '', className: '' });
globalThis.document = { getElementById: $, addEventListener() {} };
globalThis.location = { hash: '#' + secret.toString('base64url'), origin: 'https://kinfold.example.org' };
globalThis.matchMedia = () => ({ matches: false, addEventListener() {} });
const on = { userAgent: 'Mozilla/5.0 (X11; Linux x86_64) Firefox/160.0', clipboard: { copied: null, async writeText(t) { this.copied = t; } } };
Object.defineProperty(globalThis, 'navigator', { value: on, configurable: true });

// Waiting moves the clock instead. This device's is three hours slow.
const SLOW = 3 * 3_600_000;
const start = 1_800_000_000_000;
let time = start;
Date.now = () => time - SLOW;
const wait = globalThis.setTimeout;
globalThis.setTimeout = (f, ms = 0, ...a) => { time += ms; return wait(f, 0, ...a); };
globalThis.setInterval = () => 0;

/** A ShareUpdate as the sharing phone seals it (PROTOCOL.md §12). */
async function update(seq, expiresAt, payload) {
  const text = new TextEncoder().encode(JSON.stringify(payload));
  const padded = new Uint8Array(BUCKETS.find(n => n >= text.length + 1));
  padded.set(text);
  padded[text.length] = 0x80;
  const u64 = n => { const b = Buffer.alloc(8); b.writeBigUInt64BE(BigInt(n)); return b; };
  const head = Buffer.concat([Buffer.from([0]), Buffer.from(id), u64(seq), u64(expiresAt)]);
  const nonce = crypto.randomBytes(12);
  const k = await crypto.subtle.importKey('raw', key, 'AES-GCM', false, ['encrypt']);
  const ct = Buffer.from(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: nonce, additionalData: head }, k, padded));
  const len = Buffer.alloc(4);
  len.writeUInt32BE(ct.length);
  return new Uint8Array(Buffer.concat([head, nonce, len, ct]));
}

const expires = start + 8 * 3_600_000;
const at = (seq, ts) => update(seq, expires, { t: 'loc', ts, lat: 492827000, lon: -1231207000, acc: 12, prec: 'exact', name: 'Alex' });
const answer = (status, bytes = new Uint8Array(0), stamped = true) => ({
  status, headers: new Headers(stamped ? { 'Kinfold-Time': String(time) } : {}), arrayBuffer: async () => bytes.slice().buffer,
});
/** An answer after the 25 seconds that the server holds a call with nothing new. */
const nothingNew = () => { time += 25_000; return answer(204); };
const until = (min, what) => ({ until: start + min * 60_000, what });

// What the server answers, one after another; one with `until` goes on answering that there is
// nothing new until then, and what is the check at that time.
const script = [
  () => { check('it opens', $('status').textContent === '' || $('status').textContent.startsWith('Opening')); return nothingNew(); },
  () => { check('nothing yet: it waits', $('status').textContent.startsWith('Waiting') && $('where').hidden); return null; },
  async () => answer(200, await at(1, time)),
  () => {
    check('one just sent', $('when').textContent === 'just now' && $('when').className === '' && $('status').textContent === '' && !$('where').hidden);
    check('a computer gets a web page, and is told whose', $('maplink').href === 'https://www.openstreetmap.org/?mlat=49.28270&mlon=-123.12070#map=16/49.28270/-123.12070'
      && $('leads').textContent.includes('openstreetmap.org'));
    check('and can copy the position', !$('copy').hidden);
    return null;
  },
  until(6, () => check('five minutes later it says so', /^[56] min ago$/.test($('when').textContent) && $('when').className === '')),
  until(15, () => check('from ten minutes on it stands out', /^1[45] min ago$/.test($('when').textContent) && $('when').className === 'old')),
  () => { throw new TypeError('Failed to fetch'); },
  () => { check('no answer: it says so', $('status').textContent.startsWith('Can’t reach')); return answer(502); },
  () => { check('nor is a gateway\'s error one', $('status').textContent.startsWith('Can’t reach')); return nothingNew(); },
  () => { check('an answer clears it, new position or not', $('status').textContent === ''); return null; },
  until(181, () => check('three hours later', $('when').textContent.startsWith('3 h ago') && $('when').className === 'old')),
  async () => { on.userAgent = 'Mozilla/5.0 (iPhone; CPU iPhone OS 26_2 like Mac OS X)'; return answer(200, await at(2, time)); },
  async () => {
    check('a new one is new', $('when').textContent === 'just now' && $('when').className === '');
    check('an iPhone gets Apple Maps', $('maplink').href === 'https://maps.apple.com/?q=49.28270,-123.12070' && $('leads').textContent.includes('Apple'));
    on.userAgent = 'Mozilla/5.0 (Linux; Android 16; Pixel 10)';
    return answer(200, await at(3, time));
  },
  async () => {
    check('Android gets its map apps', $('maplink').href === 'geo:49.28270,-123.12070?q=49.28270,-123.12070');
    await $('copy').onclick();
    check('the position is copied', on.clipboard.copied === '49.28270, -123.12070' && $('copy').textContent === 'Copy the position');
    return null;
  },
];

globalThis.fetch = async (url, options) => {
  if (!String(url).includes('/latest')) return answer(404); // the page's map: this server has none
  if (!(options.signal instanceof AbortSignal)) check('a call has an end', false);
  for (;;) {
    const next = script[0];
    if (!next) return nothingNew(); // until the link's end
    if (next.until) {
      if (time < next.until) return nothingNew();
      next.what();
      script.shift();
      continue;
    }
    script.shift();
    const a = await next();
    if (a) return a;
  }
};
await import('./viewer.js');
for (let i = 0; i < 500 && !$('status').textContent.includes('ended'); i++) await new Promise(r => { wait(r, 20); });
check('all of it was asked for', script.length === 0);
check('the link\'s end, by the server\'s clock', $('status').textContent === 'This link has ended.' && $('where').hidden && $('open').hidden);

if (failed) process.exit(1);
console.log('viewer.js: ok');
process.exit(0);
