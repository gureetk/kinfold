// SPDX-License-Identifier: AGPL-3.0-or-later

// The share-link viewer (API.md §11): it takes the secret from the address's fragment,
// which never reaches the server, fetches the link's latest update and shows it.

import { b64uDecode, b64uEncode, linkId, shareKey, openUpdate } from './share.js';
import { openMap } from './map.js';

const $ = id => document.getElementById(id);
const sleep = ms => new Promise(r => setTimeout(r, ms));

/** Longer than the server holds a call that has nothing new, 25 seconds: one that hangs says nothing, and is made again. */
const CALL_LIMIT = 40_000;
/** A position this old stands out: whoever waits for someone shouldn't take it for a new one. */
const OLD = 10 * 60_000;

function say(text) {
  $('status').textContent = text;
}

// The map, once the first position has come and if this server can draw one.
let map = null;
let mapOpening = null;

function ended() {
  $('where').hidden = true;
  $('open').hidden = true;
  map?.hide();
  say('This link has ended.');
}

/** How far the server's clock is ahead of this device's, whose own may be wrong by hours. */
let ahead = 0;
const now = () => Date.now() + ahead;

/** The time on the server's answer, which a server whose clock isn't synchronized leaves out. */
function hearTime(res) {
  const t = Number(res.headers.get('Kinfold-Time'));
  if (Number.isSafeInteger(t) && t > 0) {
    ahead = t - Date.now();
  }
}

function ago(ts) {
  const min = Math.round((now() - ts) / 60000);
  if (min < 1) return 'just now';
  if (min < 60) return `${min} min ago`;
  return `${Math.round(min / 60)} h ago (${new Date(ts).toLocaleString()})`;
}

/** When the position shown was taken, in milliseconds; null while there is none. */
let shownAt = null;

/** Says how old the position is now, which changes while nothing new comes. */
function age() {
  if (shownAt === null) return;
  const text = ago(shownAt);
  if ($('when').textContent !== text) $('when').textContent = text;
  $('when').className = now() - shownAt >= OLD ? 'old' : '';
}

/**
 * Where a tap on the link leads, by the kind of device: Safari and browsers on computers do nothing
 * with a geo: link. The position leaves this page only with that tap, and the page says to whom.
 */
function mapLink(lat, lon) {
  const on = `${navigator.userAgentData?.platform ?? ''} ${navigator.userAgent}`;
  if (/android/i.test(on)) {
    return { href: `geo:${lat},${lon}?q=${lat},${lon}`, label: 'Open in a map app', leads: 'The map app you choose then learns this position.' };
  }
  if (/iphone|ipad|ipod|mac/i.test(on)) {
    return { href: `https://maps.apple.com/?q=${lat},${lon}`, label: 'Open in Apple Maps', leads: 'Apple then learns this position and your internet address.' };
  }
  return {
    href: `https://www.openstreetmap.org/?mlat=${lat}&mlon=${lon}#map=16/${lat}/${lon}`, label: 'Open on OpenStreetMap',
    leads: 'openstreetmap.org then learns this position and your internet address.',
  };
}

$('copy').onclick = async () => {
  try {
    await navigator.clipboard.writeText($('pos').textContent);
    $('copy').textContent = 'Copied';
  } catch {
    $('copy').textContent = 'It couldn’t be copied';
  }
  await sleep(2000);
  $('copy').textContent = 'Copy the position';
};

function show(p) {
  if (!Number.isInteger(p.lat) || !Number.isInteger(p.lon) || !Number.isInteger(p.ts)) {
    return;
  }
  const lat = (p.lat / 1e7).toFixed(5), lon = (p.lon / 1e7).toFixed(5);
  if (typeof p.name === 'string' && p.name !== '') {
    $('name').textContent = p.name; // text, never markup
  }
  $('pos').textContent = `${lat}, ${lon}`;
  $('acc').textContent = Number.isInteger(p.acc) ? `within ${p.acc} m${p.prec === 'approx' ? ' (approximate)' : ''}` : '';
  shownAt = p.ts;
  age();
  const link = mapLink(lat, lon);
  $('maplink').href = link.href;
  $('maplink').textContent = link.label;
  $('leads').textContent = link.leads;
  $('copy').hidden = !navigator.clipboard;
  $('where').hidden = false;
  $('open').hidden = false;
  showOnMap(p);
}

async function showOnMap(p) {
  const first = mapOpening === null;
  if (first) {
    mapOpening = openMap($('map'), location.origin).then(m => { map = m; });
  }
  await mapOpening;
  map?.show(p, first);
}

async function main() {
  let secret;
  try {
    secret = b64uDecode(location.hash.slice(1));
  } catch {
    secret = null;
  }
  if (!secret || secret.length !== 16) {
    say('This link is incomplete: copy the whole address, including the part after #.');
    return;
  }
  const id = await linkId(secret);
  const key = await shareKey(secret);
  const latest = `/v1/shares/${b64uEncode(id)}/latest`;
  let after = 0n;
  let expiresAt = 0;
  setInterval(age, 30_000);
  document.addEventListener('visibilitychange', age); // timers may have stood still while the page was hidden
  for (;;) {
    if (expiresAt && now() >= expiresAt) {
      return ended();
    }
    let status = 0, bytes;
    try {
      const res = await fetch(`${latest}?after=${after}&wait=25`,
        { cache: 'no-store', referrerPolicy: 'no-referrer', headers: { 'Kinfold-Api': '1' }, signal: AbortSignal.timeout(CALL_LIMIT) });
      hearTime(res);
      bytes = new Uint8Array(await res.arrayBuffer());
      status = res.status;
    } catch { /* no answer, or not all of it */ }
    if (status === 404 || status === 410) {
      return ended();
    }
    if (status !== 200 && status !== 204) {
      say('Can’t reach the server; trying again.');
      age();
      await sleep(10000);
      continue;
    }
    if (status === 200) {
      try {
        const u = await openUpdate(key, id, bytes);
        if (u.seq > after) { // only newer updates count
          after = u.seq;
          expiresAt = u.expiresAt;
          show(u.payload);
        }
      } catch {
        await sleep(10000); // an update that doesn't open is ignored
      }
    }
    say(shownAt === null ? 'Waiting for the first position…' : '');
    age();
  }
}

main();
