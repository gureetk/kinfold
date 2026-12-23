// SPDX-License-Identifier: AGPL-3.0-or-later

// The web map's page: linking this browser to a person's account, then their families' map.
// Every name, note and place here comes from other people's phones, so it goes into the page as
// text, never as markup.

import { Api, Linking, WebDevice, DeviceError, ApiError, IdleError, NotSavedError, holdsLostDevice, dropStrayProbe, troublesOf } from './device.mjs';
import { IdbStore } from './store.mjs';
import { FamilyRecords } from './keep.mjs';
import { el, fill } from './rows.mjs';
import * as F from './family.mjs';
import { toHex as hex, b64uEncode, KIND } from './kinfold.mjs';
import { openFamilyMap, initials } from './familymap.mjs';
import { xwingStatus } from './pq.mjs';
import * as QR from './qr.mjs';

const $ = id => document.getElementById(id);
const PAGES = ['loading', 'intro', 'linking', 'gone', 'busy', 'app'];
const HOUR = 3_600_000;
const DAY = 24 * HOUR;

function show(page) {
  for (const p of PAGES) $(p).hidden = p !== page;
}

// ---- words ----

const rel = new Intl.RelativeTimeFormat(undefined, { numeric: 'auto' });
function ago(ts, now) {
  const s = Math.round((ts - now) / 1000);
  const a = Math.abs(s);
  if (a < 45) return 'just now';
  if (a < 3600) return rel.format(Math.round(s / 60), 'minute');
  if (a < 86400) return rel.format(Math.round(s / 3600), 'hour');
  return rel.format(Math.round(s / 86400), 'day');
}
const clock = ts => new Date(ts).toLocaleTimeString(undefined, { hour: 'numeric', minute: '2-digit' });
const dateTime = ts => new Date(ts).toLocaleString(undefined, { weekday: 'short', hour: 'numeric', minute: '2-digit' });
/** The day of ts here, as 2026-12-22. */
const dayKey = ts => {
  const d = new Date(ts);
  return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`;
};
const kmh = cms => Math.round(cms * 0.036);
const km = m => (m >= 10_000 ? `${Math.round(m / 1000)} km` : `${(m / 1000).toFixed(1)} km`);
/** "45 s", "22 min", "1 h 5 min": the apps' words for a drive (core's DriveWords). */
const duration = ms => {
  const s = Math.floor(ms / 1000);
  if (s < 60) return `${s} s`;
  const m = Math.floor((s + 30) / 60);
  if (s < 3600) return `${m} min`;
  return m % 60 === 0 ? `${m / 60} h` : `${Math.floor(m / 60)} h ${m % 60} min`;
};
/** "45 minutes", "1 hour", "1 hour 30 minutes": the apps' words for a silence time. */
const minutes = n => {
  const h = Math.floor(n / 60), m = n % 60;
  const hours = h === 1 ? '1 hour' : `${h} hours`, mins = m === 1 ? '1 minute' : `${m} minutes`;
  return h === 0 ? mins : m === 0 ? hours : `${hours} ${mins}`;
};
const count = (n, one, many) => (n === 0 ? `no ${many}` : n === 1 ? `1 ${one}` : `${n} ${many}`);

const ALERT_WORDS = {
  drive_start: n => `${n}'s phone started a drive`,
  loc_off: n => `${n}'s phone has location turned off`,
  perm_low: n => `${n}'s phone no longer lets Kinfold use location all the time`,
  precise_off: n => `${n}'s phone gives Kinfold approximate location only`,
  bg_off: n => `${n}'s phone restricts Kinfold in the background`,
  mock: n => `${n}'s phone reports a simulated location`,
  saver_on: n => `${n}'s phone turned battery saver on`,
  saver_off: n => `${n}'s phone turned battery saver off`,
  clock: n => `${n}'s phone clock disagrees with the server's`,
  tz: n => `${n}'s phone changed time zone`,
  stopped: n => `${n}'s phone stopped sharing`,
  resume: n => `${n}'s phone is sharing again`,
};

/** What a phone's heartbeat says keeps its position back (§8.4 flags), for its person's line. */
const PHONE_WORDS = {
  loc_off: 'Location is off',
  perm_low: 'Location only while Kinfold is open',
  precise_off: 'Precise location is off',
  bg_off: 'Kinfold is restricted in the background',
  saver: 'Battery saver is on',
  clock: 'The phone\'s clock is wrong',
};

// ---- state ----

let device = null;
let api = null;
let store = null;
let family = F.emptyFamily();
/** How family is kept (keep.mjs). */
let records = null;
let map = null;
let selected = null;
let selectedDay = null;
let tab = 'people';
let renderTimer = null;
/** Set once this browser is in no family and has forgotten everything (forget). */
let gone = false;
const intervals = [];
let familyCount = 0;

const me = () => hex(device.accountId);
/** The families' verified logs: one that never could be fetched has nothing to show yet, but for its banner (renderLogBanner). */
const states = () => device.activeCircles().map(c => c.state);
const nameOf = account => family.names[account] ?? (account === me() ? 'You' : 'Someone');

/** The family on the page changed, and is saved with what the device keeps (WebDevice.commit): soon, or now. */
function changed(now = false) {
  records?.touch();
  if (now) device?.commit().catch(() => {}); else device?.saveSoon();
}

// A page that is hidden may never be shown again: what came in is saved while it can be.
document.addEventListener('visibilitychange', () => {
  if (document.visibilityState === 'hidden') device?.commit().catch(() => {});
});
addEventListener('pagehide', () => device?.commit().catch(() => {}));

/**
 * Once this browser is in no family, it keeps nothing of it: the timers stop, nothing waiting
 * is saved, the stream closes, and the store is cleared, the device's keys with the family's
 * positions, places and notes. The "gone" page says so.
 */
async function forget() {
  if (gone) return;
  gone = true;
  for (const t of intervals.splice(0)) clearInterval(t);
  family = F.emptyFamily();
  records = null;
  const d = device;
  device = null;
  if (d) await d.forget().catch(() => {});
  await store.clear().catch(() => {});
}

function renderSoon() {
  if (renderTimer) return;
  renderTimer = requestAnimationFrame(() => {
    renderTimer = null;
    render();
  });
}

// ---- starting ----

async function main() {
  if (!globalThis.isSecureContext || !crypto?.subtle) {
    $('loading-text').textContent = 'The web map works only over HTTPS, or at localhost: browsers keep their cryptography from other pages.';
    return;
  }
  if (navigator.locks) {
    // One tab runs the device: two would each open the stream and close the other's.
    navigator.locks.request('kinfold-webmap', { ifAvailable: true }, lock => {
      if (!lock) {
        show('busy');
        return null;
      }
      return run().then(() => new Promise(() => {})); // held for as long as the tab is open
    });
  } else {
    await run();
  }
}

async function run() {
  try {
    store = await IdbStore.open();
  } catch {
    $('loading-text').textContent = 'This browser won\'t let the page keep anything, as in a private window. The web map needs to keep its keys.';
    return;
  }
  // A probe record left by a page that closed while linking is no device: the store reads as empty.
  await dropStrayProbe(store);
  api = new Api('/api');
  device = await WebDevice.load(api, store);
  if (!device) {
    // A device record that can't be read back can't be used again; Start again deletes what is left.
    if (await holdsLostDevice(store)) {
      showGone('This browser lost its keys', 'It can\'t read back the keys it saved, so it can\'t open what your family sends. On your phone, remove this browser in Your family. Then start again here, which deletes what this browser still holds.');
      return;
    }
    showIntro();
    return;
  }
  await start();
}

function showIntro(error) {
  show('intro');
  $('intro-error').hidden = !error;
  $('intro-error').textContent = error ?? '';
  xwingStatus().then(s => {
    $('intro-pq').textContent = INTRO_PQ[s];
    $('intro-pq').hidden = false;
  });
}

// Post-quantum encryption in words (PROTOCOL.md §4.4), as the apps put it.
const INTRO_PQ = {
  ready: 'This browser can use post-quantum encryption: what\'s sent to it is sealed so that even a future quantum computer couldn\'t open a recording of it, as long as the device that sends it and every device it\'s sent to can use it too.',
  unsupported: `This browser can't use post-quantum encryption, so it uses today's encryption. ${F.OLDER_BROWSER}`,
  failed: `This browser offers post-quantum encryption but failed Kinfold's check, so it uses today's encryption. ${F.OLDER_BROWSER}`,
};
const PQ_STATUS = { on: 'On', starting: 'Turning on', unsupported: 'Not in this browser', failed: 'Off: failed its check', lost: 'Lost' };

/** What this browser's post-quantum state means for it. */
function pqExplain(state) {
  switch (state) {
    case 'on': return 'What this browser sends and receives is sealed so that even a future quantum computer couldn\'t open a recording of it, as long as the device that sends it and every device it\'s sent to can use it too.';
    case 'starting': return 'This browser\'s post-quantum key hasn\'t reached your family yet. Until it does, what it sends and receives is protected as before.'
      + (device.postQuantumStalled ? ' It has been a day or more, so your server may be refusing the key. Tell whoever runs your server.' : '');
    case 'unsupported': return 'This browser doesn\'t offer it yet: Chrome and Edge 155 and later do. Until then this browser uses today\'s encryption, as before.';
    case 'failed': return 'This browser offers it, but failed Kinfold\'s check, so Kinfold doesn\'t use it here. A browser update may fix it. Until then this browser uses today\'s encryption.';
    case 'lost': return 'This browser used post-quantum encryption and no longer can, perhaps since a browser update. Until it\'s put right, it may show nothing your family sends, an SOS included, and they may get nothing from it. To put it right, remove this browser from your family and link it again. “Remove this browser”, below, does that.';
    default: return '';
  }
}

/**
 * Whether the family requires post-quantum encryption (option bit 3, §16.7), in a row and a few
 * words as the apps put it, and who has a device that keeps it from being required yet.
 */
function pqFamily(st) {
  return F.postQuantumFamilyWords(F.postQuantumFamily(st), a => (a === me() ? 'you' : nameOf(a)));
}

/** What the banner says of an event (family.mjs bannerNotices), in a line. */
function noticeLine(e) {
  if (e.k === 'unheard') return `${eventText(e)}. ${unheardMeans(e)} Your server may be keeping it from that device.`;
  if (e.k === 'unreadable') return `${eventText(e)}: ${F.UNREADABLE_TIMES} of its messages in a day were broken, or not allowed. It may have a fault, or run a changed app.`;
  if (e.k === 'left_out') return `${eventText(e)}: it sends nothing to ${named(e.misses)}.`;
  if (e.k === 'downgraded') {
    const what = e.to ? `${eventText(e)} to ${receiversOf(e)}, though it should have used it.` : `${eventText(e)}, though it should have used it, so this browser didn't open it.`;
    return `${what} Your server may be keeping your family's changes from that device.`;
  }
  const word = DEVICE_WORDS[e.kind] ?? 'device';
  return `${eventText(e)}, because that ${word} can no longer use it. Remove the ${word} from your family and add it again.`;
}

/**
 * The banner for what needs this browser's person: a browser that lost post-quantum encryption, or
 * whose key isn't reaching the family, and each notice from the last day of a refusal or link without
 * it, or of a device that goes by another family than this one's log, which the events tab would show
 * only to someone who opened it.
 */
function renderPqBanner() {
  const b = $('pq-banner');
  const lost = device.postQuantum === 'lost';
  const notices = F.bannerNotices(family, api.clock.now());
  b.hidden = !lost && !device.postQuantumStalled && !notices.length;
  if (b.hidden) return;
  const line = (text, label, onclick) => el('div', {}, el('span', {}, text), el('button', { type: 'button', class: 'secondary', onclick }, label));
  const lines = [];
  // The way out is the page's own button; this only opens its question, which the person still answers.
  if (lost) {
    lines.push(line('This browser can no longer use post-quantum encryption, so it may show nothing your family sends, an SOS included. Remove it from your family, then link it again.',
      'Remove this browser', () => { $('tab-settings').click(); $('remove').click(); }));
  } else if (device.postQuantumStalled) {
    lines.push(line('This browser\'s post-quantum key hasn\'t reached your family in a day. Your server may be refusing it.',
      'Read more', () => $('tab-settings').click()));
  }
  for (const e of notices) lines.push(line(noticeLine(e), 'Read more', () => $('tab-events').click()));
  fill(b, lines);
}

/** What the page says of c's log (device.mjs troublesOf), in the phones' words. */
function troubleText(t) {
  switch (t.k) {
    case 'hidden': {
      const who = named(t.devices, 'and'), one = t.devices.length === 1;
      return `${who[0].toUpperCase()}${who.slice(1)} ${one ? 'knows' : 'know'} of a change to your family that your server hasn't shown this browser, and your server may be hiding it. `
        + `This page doesn't show what ${one ? 'it sends' : 'they send'}. Check with them in person that you both see the same people and devices in the family, and tell whoever runs your server.`;
    }
    case 'branched': return 'Your server is showing a different history of your family than the one this browser checked. It may have been restored from an old backup, or it may be tampering. '
      + 'This page keeps to the one it checked, so who it shows in the family may be out of date. Tell whoever runs your server.';
    case 'broken': return 'Your server sent a record of who is in your family that doesn\'t check out. This page doesn\'t take it, so who it shows in the family may be out of date. If this stays, tell whoever runs your server.';
    case 'newer': return 'Your family uses something this page doesn\'t know yet, so who it shows in the family may be out of date. Ask whoever runs your server to update it.';
    case 'behind': return 'For more than a day your server\'s record of who is in your family has been older than this browser\'s. It may have been restored from a backup, or it may be hiding changes. '
      + 'Tell whoever runs your server. In repair mode, your phones put back what it lost.';
    case 'missing': return 'Your server says it doesn\'t have your family. It may have been restored from an old backup, or something else may be answering at its address. '
      + 'This browser keeps what it has and goes on asking, and forgets the family only after 30 days of the same answer. Tell whoever runs your server.';
    default: return 'This page couldn\'t catch up with your family, so it may be out of date. It keeps trying.';
  }
}

/** The banner for what stands between this browser and its families' logs: a change the server hides, another history, a shorter one, or none to be had. */
function renderLogBanner() {
  const circles = device.families();
  const lines = circles.flatMap(c => troublesOf(c, device.wallNow()).map(t => {
    const text = circles.length > 1 ? `${F.familyName(c.state) ?? 'One of your families'}: ${troubleText(t)}` : troubleText(t);
    const button = t.k === 'hidden'
      ? el('button', { type: 'button', class: 'secondary', onclick: () => device.letThrough(c).catch(() => {}) }, 'We\'ve checked: hide this') : null;
    return el('div', {}, el('span', {}, text), button);
  }));
  // One that the browser forgot since the server didn't have it for so long: what it was called went with it.
  for (const c of device.circles.values()) {
    if (c.missing) {
      lines.push(el('div', {}, el('span', {}, 'Your server hasn\'t had one of your families for 30 days, so this browser forgot it. If your family still uses Kinfold, add this browser to it again from your phone.'),
        el('button', { type: 'button', class: 'secondary', onclick: () => { device.dismiss(c).catch(() => {}); render(); } }, 'OK')));
    }
  }
  const b = $('log-banner');
  b.hidden = !lines.length;
  // Read out by a screen reader when it changes, and fill changes only what differs.
  fill(b, lines);
}

async function start() {
  records = await FamilyRecords.load(store);
  family = records.family;
  device.page = records;
  device.listeners.onDelivery = d => {
    const c = device.circles.get(hex(d.circleId));
    F.deliver(family, d, { state: c.state, me: me(), now: api.clock.now() });
    changed();
    renderSoon();
  };
  device.listeners.onObject = o => {
    F.placeObject(family, o.circleId, o.payload);
    changed();
    renderSoon();
  };
  // A device sent without post-quantum encryption when it should have used it (§7.6), to this browser or to
  // others: a server may be holding its family's changes back.
  const told = added => {
    if (!added) return;
    changed(true); // a reload must not show it again
    renderSoon();
  };
  device.listeners.onDowngraded = r => told(F.downgraded(family, r, api.clock.now()));
  // One goes by the family as it was before a change this browser has long known (§7.6), or leaves someone out (§7.2).
  device.listeners.onUnheard = r => told(F.unheard(family, r, api.clock.now(), device.wallNow()));
  // Its messages keep failing by its own doing (§7.6). The count is saved too, or a reload would start it again.
  device.listeners.onUnreadable = r => {
    if (F.unreadable(family, r, api.clock.now(), device.wallNow())) told(true);
    else changed();
  };
  device.listeners.onLeftOut = r => told(F.leftOut(family, r, api.clock.now()));
  device.listeners.onRefused = r => {
    if (r.error === 'downgraded' && r.sender && r.circleId) device.listeners.onDowngraded(r);
  };
  // The phone that linked this browser had lost X-Wing (§10.3): the person is told, and the banner keeps it for a day.
  device.listeners.onLinkedClassical = r => told(F.linkedClassical(family, r, api.clock.now()));
  device.listeners.onChange = () => {
    // A family this browser left: what it held of the family goes at once, not at the next prune.
    const n = device?.families().length ?? 0;
    if (n && n < familyCount) {
      F.prune(family, states(), me(), api.clock.now());
      changed();
    }
    familyCount = n;
    renderSoon();
  };
  show('loading');
  $('loading-text').textContent = 'Catching up with your family…';
  for (let wait = 2000; ; wait = Math.min(wait * 2, 60_000)) {
    try {
      // Unused for 30 days by the server's clock, which the computer's can't move: it leaves.
      if (!await device.open()) {
        $('loading-text').textContent = 'This browser wasn\'t opened for 30 days, so it is removing itself…';
        const left = await device.remove();
        await forget();
        showGone('This browser removed itself', `It wasn't opened for 30 days, so ${leftWords(left, 'it')}`);
        return;
      }
      break;
    } catch (e) {
      if (e instanceof IdleError) {
        await forget();
        showGone('This browser was removed', 'It wasn\'t used for 31 days, so your Kinfold server ended it. It deleted its keys and everything it held.');
        return;
      }
      if (e instanceof DeviceError) {
        $('loading-text').textContent = `This browser can't continue: ${e.message}.`;
        return;
      }
      $('loading-text').textContent = 'Can\'t reach your Kinfold server. Trying again…';
      await new Promise(r => setTimeout(r, wait));
    }
  }
  if (!device.families().length) {
    showNoFamily();
    return;
  }
  familyCount = device.families().length;
  show('app');
  openMap();
  device.runStream();
  device.renewKey().catch(() => {});
  intervals.push(setInterval(() => device?.renewKey().catch(() => {}), 6 * HOUR));
  intervals.push(setInterval(() => {
    if (!device) return;
    F.prune(family, states(), me(), api.clock.now());
    changed();
  }, HOUR));
  intervals.push(setInterval(() => {
    if (!device) return;
    device.touch().catch(() => {});
    renderSoon();
  }, 60_000));
  F.prune(family, states(), me(), api.clock.now());
  render();
}

/** The map beside the list, which doesn't wait for it. */
async function openMap() {
  const box = $('map');
  box.replaceChildren();
  try {
    map = await openFamilyMap(box, account => select(account));
    if (!map) box.append(el('p', { class: 'map-note' }, 'Your server has no map for browsers. The list still shows where everyone is.'));
  } catch {
    box.replaceChildren(el('p', { class: 'map-note' }, 'The map couldn\'t be loaded. The list still shows where everyone is. ',
      el('button', { type: 'button', class: 'secondary', onclick: openMap }, 'Try again')));
  }
  render();
}

/** What became of a browser that took itself out: left says whether every family's log has it (WebDevice.remove). */
const leftWords = (left, it = 'It') => (left ? `${it} left your families and deleted its keys and everything it held.`
  : `${it} deleted its keys and everything it held. It couldn't tell your server, though, so your family still lists it: on a phone, remove it in Your family.`);

/** This browser is in no family any more: the page says why, and it forgets everything. */
function showNoFamily() {
  if ([...device.circles.values()].some(c => c.missing)) {
    showGone('Your server doesn\'t have your family', 'For 30 days it has said so each time this browser asked, so this browser deleted its keys and everything it held of your family. '
      + 'If your family still uses Kinfold, start again and add this browser from your phone.');
  } else {
    showGone();
  }
  return forget();
}

function showGone(title, text) {
  show('gone');
  if (title) $('gone-title').textContent = title;
  if (text) $('gone-text').textContent = text;
}

// ---- linking ----

let linking = null;
let linkAbort = null;

$('intro-form').addEventListener('submit', async ev => {
  ev.preventDefault();
  const name = $('device-name').value.trim().slice(0, 60) || 'Web browser';
  $('intro-error').hidden = true;
  try {
    linking = await Linking.start(api, store);
  } catch (e) {
    showIntro(e.message === 'off'
      ? 'Your Kinfold server doesn\'t allow web browsers. Its operator can switch them on (kinfold settings --web-devices on).'
      : e instanceof ApiError && e.status === 429 ? 'Too many codes for now. Wait a few minutes, then try again.'
        : 'Can\'t reach your Kinfold server. Try again in a moment.');
    return;
  }
  linkAbort = new AbortController();
  show('linking');
  $('link-digits').hidden = true;
  $('link-error').hidden = true;
  $('link-step').textContent = 'On your phone, open Kinfold, then Family, then Add a web browser, and scan this code.';
  drawQR(linking.code);
  const tick = setInterval(() => {
    const left = Math.max(0, Math.round((linking.expiresAt - api.clock.now()) / 1000));
    $('link-time').textContent = left ? `The code works for ${left} more seconds.` : 'The code has expired.';
  }, 1000);
  try {
    await link(name, linkAbort.signal);
  } finally {
    clearInterval(tick);
  }
});

async function link(name, signal) {
  const failed = text => {
    $('link-error').textContent = text;
    $('link-error').hidden = false;
  };
  try {
    if (!await linking.offer(signal)) return failed('The code expired before a phone scanned it. Cancel, then show a new one.');
    $('link-qr').replaceChildren();
    $('link-qr').hidden = true;
    $('link-step').textContent = 'Your phone scanned the code. Getting the six digits…';
    const digits = await linking.request(name, signal);
    if (!digits) return failed('The code expired. Cancel, then start again.');
    $('link-digits').textContent = `${digits.slice(0, 3)} ${digits.slice(3)}`;
    $('link-digits').hidden = false;
    $('link-step').textContent = 'Check that your phone shows these same six digits, then confirm on your phone.';
    const d = await linking.finish(signal);
    if (!d) return failed('The phone didn\'t confirm in time. Cancel, then start again.');
    device = d;
    await start();
  } catch (e) {
    if (signal.aborted) return;
    if (e instanceof NotSavedError) {
      return failed('Your phone added this browser, but this browser couldn\'t save its keys. On your phone, remove it in Your family. Then cancel here and start again.');
    }
    failed(e instanceof DeviceError ? `Linking didn't work: ${e.message}.` : 'Linking didn\'t work: the server stopped answering. Cancel, then try again.');
  }
}

/** Draws the link code here, in the page: its secret goes nowhere else (PROTOCOL.md §10.1). */
function drawQR(code) {
  const qr = QR.encode(new TextEncoder().encode(code), QR.M);
  $('link-qr').replaceChildren(qr.svg(document, 'A QR code for your phone\'s Kinfold scanner'));
  $('link-qr').hidden = false;
}

$('link-cancel').addEventListener('click', () => {
  linkAbort?.abort();
  linking = null;
  showIntro();
});

$('gone-again').addEventListener('click', async () => {
  if (device) {
    await device.remove().catch(() => {});
    device = null;
  } else {
    await store.clear();
  }
  location.reload();
});

// ---- the app ----

for (const t of ['people', 'events', 'settings']) {
  $(`tab-${t}`).addEventListener('click', () => {
    tab = t;
    if (t !== 'people') select(null);
    render();
  });
}
$('person-back').addEventListener('click', () => select(null));
$('remove').addEventListener('click', () => {
  $('remove-confirm').hidden = false;
  $('remove-yes').focus();
});
$('remove-no').addEventListener('click', () => { $('remove-confirm').hidden = true; });
$('remove-yes').addEventListener('click', async () => {
  $('remove-yes').disabled = true;
  fill($('remove-yes'), 'Removing…');
  const left = await device.remove().catch(() => false);
  await forget();
  showGone('This browser was removed', leftWords(left));
});

function select(account) {
  selected = account;
  selectedDay = null;
  if (account) {
    tab = 'people';
  } else if (map) {
    map.path([]);
    $('person-pane').dataset.drawn = '';
    map.overview();
  }
  render(); // a person's path and position are fitted in as their pane is drawn
}

function render() {
  if (!device || $('app').hidden) return;
  const now = api.clock.now();
  const st = states();
  if (!device.families().length) {
    showNoFamily();
    return;
  }
  const names = [...new Set(st.map(F.familyName).filter(Boolean))];
  fill($('family-name'), names.join(', ') || 'Your family');
  const conn = { open: 'Live', connecting: 'Connecting…', waiting: 'Offline: trying again soon', replaced: 'Open in another tab', too_old: 'This web map is too old for the server', closed: '' }[device.streamState] ?? '';
  fill($('conn'), conn);
  $('conn').classList.toggle('bad', device.streamState !== 'open');
  for (const t of ['people', 'events', 'settings']) $(`tab-${t}`).setAttribute('aria-pressed', String(tab === t));
  $('people-pane').hidden = tab !== 'people' || !!selected;
  $('person-pane').hidden = tab !== 'people' || !selected;
  $('events-pane').hidden = tab !== 'events';
  $('settings-pane').hidden = tab !== 'settings';

  const everyone = F.people(family, st, me(), now);
  renderSos(everyone, now);
  renderLogBanner();
  renderPqBanner();
  if (tab === 'people' && !selected) renderPeople(everyone, now);
  if (tab === 'people' && selected) renderPerson(everyone.find(p => p.account === selected), now);
  if (tab === 'events') renderEvents(now);
  if (tab === 'settings') renderSettings(st);
  if (map) {
    map.people(everyone, selected);
    const places = [];
    for (const s of st) places.push(...Object.values(family.places[hex(s.circle_id)] ?? {}));
    map.places(places);
  }
}

function statusLine(p, now) {
  const parts = [];
  const s = p.status;
  if (p.sos) parts.push(p.sos.cause === 'crash' ? 'SOS: possible crash' : 'SOS');
  if (p.walk) parts.push(F.walkLate(p.walk, now) ? `Not there yet: expected by ${clock(p.walk.until)}` : `On a safe walk until ${clock(p.walk.until)}`);
  if (s && (!p.seen || s.ts >= p.seen.ts) && s.mode !== 'sharing') {
    parts.push(s.honest ? (s.mode === 'paused' ? 'Paused' : 'Sharing approximately')
      : `Says ${s.mode === 'paused' ? 'paused' : 'approximate'}, with no approved pause`);
  }
  if (p.stopped) parts.push(`Turned sharing off ${ago(p.stopped, now)}`);
  if (p.quiet) parts.push(`No updates for over ${minutes(p.quiet)}`);
  for (const flag of s?.flags ?? []) if (PHONE_WORDS[flag]) parts.push(PHONE_WORDS[flag]);
  if (p.seen?.mock) parts.push('Simulated position');
  if (p.seen) parts.push(`${p.seen.approx ? 'Around here' : 'Seen'} ${ago(p.seen.ts, now)}`);
  else if (p.heard) parts.push(`Heard from ${ago(p.heard, now)}`);
  else parts.push('Nothing yet');
  const bat = s?.ts > (p.seen?.ts ?? 0) ? s.bat : p.seen?.bat;
  if (Number.isInteger(bat)) parts.push(`battery ${bat}%`);
  return parts.join(' · ');
}

function avatar(p) {
  const a = el('span', { class: 'avatar' + (p.sos ? ' sos' : ''), 'aria-hidden': 'true' }, initials(p.name ?? nameOf(p.account)));
  a.style.background = p.seen?.approx ? '#8A8F98' : p.color ?? '';
  return a;
}

function renderPeople(everyone, now) {
  fill($('people'), everyone.map(p => el('li', { 'data-key': p.account },
    el('button', { type: 'button', onclick: () => select(p.account) },
      avatar(p),
      el('span', {},
        el('span', { class: 'who' }, p.me ? `${nameOf(p.account)} (you)` : nameOf(p.account)),
        p.teen ? el('span', { class: 'badge' }, 'teen') : null,
        el('br'),
        el('span', { class: 'sub' }, statusLine(p, now)))))));
}

function renderPerson(p, now) {
  if (!p) {
    select(null);
    return;
  }
  fill($('person-name'), p.me ? `${nameOf(p.account)} (you)` : nameOf(p.account));
  fill($('person-line'), statusLine(p, now));
  const h = family.history[p.account] ?? [];
  const days = [...new Set(h.map(x => dayKey(x[0])))].sort().reverse();
  if (!selectedDay || !days.includes(selectedDay)) selectedDay = days[0] ?? null;
  fill($('person-days'), days.map(d => el('button', {
    type: 'button', 'data-key': d, 'aria-pressed': String(d === selectedDay),
    onclick: () => { selectedDay = d; render(); },
  }, new Date(d + 'T12:00').toLocaleDateString(undefined, { weekday: 'short', month: 'short', day: 'numeric' }))));
  const points = h.filter(x => dayKey(x[0]) === selectedDay);
  fill($('person-path-note'), points.length
    ? `${points.length} position${points.length === 1 ? '' : 's'}, ${clock(points[0][0])} to ${clock(points[points.length - 1][0])}. Kept for ${F.keepDays(states(), p.account, me())} days in this browser.`
    : 'No path kept yet. This browser keeps what reaches it from when it was added.');
  const shown = `${p.account}/${selectedDay}`;
  const was = $('person-pane').dataset.drawn ?? '';
  if (map && was !== `${shown}/${points.length}`) {
    map.path(points);
    // A newly chosen person or day is fitted in; a new point on the same path leaves the map be.
    if (!was.startsWith(shown + '/')) {
      const coords = points.map(x => [x[2] / 1e7, x[1] / 1e7]);
      const seen = family.seen[p.account];
      if (seen && selectedDay === days[0]) coords.push([seen.lon / 1e7, seen.lat / 1e7]);
      map.focus(coords);
    }
    $('person-pane').dataset.drawn = `${shown}/${points.length}`;
  }
  const drives = family.drives[p.account] ?? [];
  fill($('person-drives'), drives.length ? drives.map(d => el('li', { 'data-key': d.start }, el('div', {},
    el('span', { class: 'who' }, dateTime(d.start)),
    d.as === 'passenger' ? el('span', { class: 'badge' }, 'passenger') : null,
    el('br'),
    // "14.2 km · 22 min · top 87 km/h", then "1 hard brake · no rapid starts · 45 s on the phone", as the apps say it.
    el('span', { class: 'sub' }, [
      d.dist !== null ? km(d.dist) : null,
      duration(d.ts - d.start),
      d.top !== null ? `top ${kmh(d.top)} km/h` : null,
    ].filter(Boolean).join(' · ')),
    el('br'),
    el('span', { class: 'sub' }, [
      d.brakes !== null ? count(d.brakes, 'hard brake', 'hard brakes') : null,
      d.accels !== null ? count(d.accels, 'rapid start', 'rapid starts') : null,
      d.phone !== null ? (d.phone === 0 ? 'phone not used' : `${duration(d.phone * 1000)} on the phone`) : null,
    ].filter(Boolean).join(' · '))))) : el('li', {}, el('div', { class: 'sub' }, 'No drive reports.')));
}

const DEVICE_WORDS = {
  [KIND.PHONE]: 'phone', [KIND.TABLET]: 'tablet', [KIND.WEB]: 'web browser', [KIND.HOME_ASSISTANT]: 'Home Assistant install', [KIND.RECOVERY]: 'recovery kit',
};

/** A person's device as the apps name it: "Sam's phone", or "Your phone" for this browser's own person, and its name if it has one. */
function deviceOf(e, mine = 'Your') {
  const named = family.deviceNames[e.device];
  return `${e.account === me() ? mine : `${nameOf(e.account)}'s`} ${DEVICE_WORDS[e.kind] ?? 'device'}${named ? ` “${named}”` : ''}`;
}

/** The devices a `downgraded` event's sender sealed too weakly for, beside this browser's own copy: "Sam's phone", or how many. */
function receiversOf(e) {
  if (e.to.length !== 1) return `${e.to.length} of your family's devices`;
  return named(e.to);
}

/** Devices, each { account, kind }, in the middle of a sentence: "your tablet or Sam's phone". */
function named(devices, joined = 'or') {
  return devices.map(d => `${d.account === me() ? 'your' : `${nameOf(d.account)}'s`} ${DEVICE_WORDS[d.kind] ?? 'device'}`).join(` ${joined} `);
}

/** Who still gets what an `unheard` event's device sends, and who gets nothing. */
function unheardMeans(e) {
  const parts = [];
  if (e.goes) parts.push(`What it sends still goes to ${e.goes === 1 ? 'a device that was' : `${e.goes} devices that were`} removed from your family.`);
  if (e.misses.length) parts.push(`It sends nothing to ${named(e.misses)}.`);
  return parts.join(' ') || 'Devices came and went more than a day ago, and it doesn\'t know.';
}

/** What more an event about a device says, in the apps' words: `downgraded`, `unheard` and `unreadable` (PROTOCOL.md §7.6), `left_out` (§7.2) and `linked_classical` (§10.3). */
function eventDetail(e) {
  if (e.k === 'linked_classical') {
    const word = DEVICE_WORDS[e.kind] ?? 'device';
    return `That ${word} can no longer use post-quantum encryption, so your family's secrets came to this browser with today's encryption only, `
      + `which a future quantum computer could open from a recording. That ${word}'s key stays in use and can't be renewed: remove it from your family and add it again.`;
  }
  if (e.k === 'unreadable') {
    const word = DEVICE_WORDS[e.kind] ?? 'device';
    return `${F.UNREADABLE_TIMES} of its messages in a day were broken, or said what that ${word} may not say. It may have a fault, or run a changed app. `
      + `Your server can't tell such messages from real ones, so it may not say so if that ${word} goes quiet. `
      + `Update Kinfold on it, and if it keeps happening, remove that ${word} from your family and add it again.`;
  }
  if (!['downgraded', 'unheard', 'left_out'].includes(e.k)) return null;
  const check = e.account === me()
    ? `Check that your ${DEVICE_WORDS[e.kind] ?? 'device'} sees the same people and devices in the family as this browser`
    : 'Check with them in person that you both see the same people and devices in the family';
  if (e.k === 'unheard') {
    return `${unheardMeans(e)} Your server may be keeping your family's changes from that device. ${check}, and tell whoever runs your server.`;
  }
  if (e.k === 'left_out') {
    return `It sends nothing to ${named(e.misses)}. Kinfold always sends to everyone in the family, so that ${DEVICE_WORDS[e.kind] ?? 'device'} may be running `
      + `a changed app, and your server lets it. ${check}, and tell whoever runs your server.`;
  }
  const what = e.to
    ? `A message it sent to ${receiversOf(e)} wasn't protected against future quantum computers, though it should have been.`
    : 'A message from it wasn\'t protected against future quantum computers, though it should have been, so this browser didn\'t open it.';
  return `${what} Your server may be keeping your family's changes from that device. ${check}, and if it keeps happening, tell whoever runs your server.`;
}

function eventText(e) {
  if (e.k === 'downgraded') return `${deviceOf(e)} sent without post-quantum encryption`;
  if (e.k === 'unheard') return `${deviceOf(e)} hasn't heard of a change to your family`;
  if (e.k === 'unreadable') return `This browser can't read what ${deviceOf(e, 'your')} sends`;
  if (e.k === 'left_out') return `${deviceOf(e)} leaves someone out`;
  if (e.k === 'linked_classical') return `${deviceOf(e)} added this browser without post-quantum encryption`;
  const n = nameOf(e.account);
  const place = F.placeName(family, e.family, e.place) ?? 'a place';
  const passenger = e.as === 'passenger' ? ' (marked as a passenger)' : '';
  switch (e.k) {
    case 'arrive': return `${n} arrived at ${place}`;
    case 'leave': return `${n} left ${place}`;
    case 'drive_end': return `${n}'s phone finished a drive${passenger}`;
    case 'speed': return `${n}'s phone moved at ${kmh(e.spd)} km/h, over the ${e.limit} km/h alert${passenger}`;
    case 'phone_use': return `${n}'s phone was unlocked for ${e.dur} seconds while moving${passenger}`;
    case 'checkin': return `${n} checked in${e.note ? `: “${e.note}”` : ''}`;
    case 'sos': return e.cause === 'crash' ? `${n}'s phone detected a possible crash and started an SOS` : `${n} started an SOS`;
    case 'sos_end': return `${n}'s SOS ended`;
    case 'walk_start': return `${n} started a safe walk${e.place ? ` to ${place}` : ''}, expecting to be there by ${clock(e.until)}`;
    case 'walk_end': return `${n}'s safe walk ended`;
    case 'tamper': return `${n}'s phone says it is ${e.mode === 'paused' ? 'paused' : 'sharing approximately'}, but no pause or schedule allows it now`;
    default: return (ALERT_WORDS[e.k] ?? (x => `${x}: ${e.k}`))(n) + (e.detail ? ` (${e.detail})` : '');
  }
}

function renderEvents(now) {
  const list = family.events;
  fill($('events'), list.length ? list.map(e => el('li', { 'data-key': e.id }, el('div', {},
    el('span', {}, eventText(e)), el('br'),
    eventDetail(e) ? [el('span', { class: 'sub' }, eventDetail(e)), el('br')] : null,
    el('span', { class: 'sub' }, `${dateTime(e.ts)} (${ago(e.ts, now)})`))))
    : el('li', {}, el('div', { class: 'sub' }, 'Nothing yet. Arrivals, departures, check-ins and alerts show here as they reach this browser.')));
}

/** Who has an SOS on, when it last said so, and how old its position is if that is older: a phone without a new one sends the last it has, or none. */
function sosLine(p, now) {
  const s = p.sos, at = s.at ?? s.ts;
  return `${s.cause === 'crash' ? 'Possible crash: ' : 'SOS: '}${nameOf(p.account)}, ${ago(at, now)}`
    + `${s.lat === null ? ", their phone doesn't know where they are" : at - s.ts > 120_000 ? `, position from ${ago(s.ts, now)}` : ''}${s.note ? ` — “${s.note}”` : ''}`;
}

/** The banner: each SOS, then each teen this browser's person guards whose phone has gone quiet (§8.4). */
function renderSos(everyone, now) {
  const on = everyone.filter(p => p.sos);
  const quiet = everyone.filter(p => p.quiet && !p.sos);
  const b = $('sos-banner');
  b.hidden = !on.length && !quiet.length;
  if (b.hidden) return;
  fill(b,
    on.map(p => el('span', { 'data-key': p.account }, sosLine(p, now),
      el('button', { type: 'button', onclick: () => { select(p.account); if (p.sos.lat !== null) map?.show(p.sos.lat, p.sos.lon); } }, 'Show'))),
    quiet.map(p => el('span', { 'data-key': p.account },
      `No updates from ${nameOf(p.account)} for over ${minutes(p.quiet)}. Their phone may be off, out of battery or without a connection.`,
      el('button', { type: 'button', onclick: () => select(p.account) }, 'Show'))),
  );
}

function renderSettings(st) {
  const [familyRow, familyNote] = pqFamily(st);
  const rows = [
    ['Name', device.name],
    ['Families', st.map(s => F.familyName(s) ?? 'A family').join(', ')],
    ['Added', new Date(device.rec.linkedAt).toLocaleDateString(undefined, { dateStyle: 'medium' })],
    ['Server', device.rec.serverUrl],
    ['Device ID', b64uEncode(device.deviceId)],
    ['Post-quantum encryption', PQ_STATUS[device.postQuantum] ?? 'Checking…'],
    ['Your family requires it', familyRow],
  ];
  fill($('about'), rows.flatMap(([k, v]) => [el('dt', {}, k), el('dd', {}, v)]));
  fill($('pq-note'), pqExplain(device.postQuantum));
  $('pq-note').classList.toggle('error', device.postQuantum === 'lost' || device.postQuantumStalled);
  fill($('pq-family'), familyNote);
}

main();
