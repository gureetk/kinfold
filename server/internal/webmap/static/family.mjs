// SPDX-License-Identifier: AGPL-3.0-or-later

// What the web map shows, built from what reaches it: who is where, since when, their history
// and drives, the family's places, and what happened. Written from PROTOCOL.md §8, apart from
// the apps, and held to the same rules: §8.1's ignoring of what isn't known, §8.2's ranges and
// who sees a teen's driving, §8.4's check of a teen's paused heartbeat, and §5.5's history_days.
//
// Each function takes the model and gives it back changed; nothing here touches the network,
// the page or a key. Accounts, devices, places and families are keyed by their IDs in hex.

import { toHex as hex, b64uDecode, countTimes, hasPq, OPTION } from './kinfold.mjs';

const DAY = 86_400_000;
/** An SOS nobody ended is over this long after its last message, as on the phones. */
const SOS_LASTS = 12 * 3_600_000;
/** How long this browser keeps a history, unless a teen's rules say less (§5.5). */
export const HISTORY_DAYS = 7;
/** What happened, newest first, at most this many. */
export const MAX_EVENTS = 200;
const MAX_NAME = 64;
const MAX_NOTE = 500;
const MAX_PREV = 8;

export const ALERT_KINDS = new Set(['arrive', 'leave', 'drive_start', 'drive_end', 'speed', 'phone_use', 'loc_off', 'perm_low',
  'precise_off', 'bg_off', 'mock', 'saver_on', 'saver_off', 'clock', 'tz', 'stopped', 'resume']);
const MODES = ['sharing', 'paused', 'approx'];

export function emptyFamily() {
  return {
    names: {}, colors: {}, deviceNames: {},
    // A phone counts its envelopes in each family apart (§7.1), so a seq here goes with its family.
    seen: {},      // account → { ts, lat, lon, acc, approx, bat, chg, act, device, family }: the newest position
    seqs: {},      // family/device → the highest seq a position came with, as a string (§7.6)
    profileSeqs: {},   // family/device → the highest seq a profile came with
    status: {},    // account → { ts, mode, flags, bat, chg, honest, device, family, seq }: the newest heartbeat
    heard: {},     // account → when anything was last heard from them
    history: {},   // account → [[ts, lat, lon, acc, approx], …], oldest first
    places: {},    // family → place → { id, name, lat, lon, r, creator }
    events: [],    // { id, ts, family, account, k, … }, newest first
    drives: {},    // account → [{ start, ts, dist, top, brakes, accels, phone, as, sent }], newest first; sent: `start` as sent, which names the drive
    walks: {},     // account → { id, ts, until, place, note, family, device, seq }
    walksEnded: [],    // { account, id, at }: walks that ended in the last day, so that a start that comes late begins none of them again
    sos: {},       // account → the last message: { on, at, ts, lat, lon, acc, note, cause, family, device, seq }; at: when it was sent, ts: when its position was taken; lat, lon and acc null while their phone doesn't know where it is
    stopped: {},   // account → { ts, device, family, seq }: when their phone said it stopped sharing (§8.2 `stopped`), until it shares again
    downgradedAt: {},  // family/device → when a `downgraded` refusal from it was last shown, so it is shown once a day
    unheardAt: {},     // family/device → when, by the browser's own clock, it was last shown to have missed a change to the family
    unreadable: {},    // family/device → seq → when, by the same clock, a message of its failed by its sender's own doing
    unreadableAt: {},  // family/device → when, by the same clock, that was last shown
    leftOut: [],       // family/device/device → the second was shown to be left out by the first, so it is shown once
    nextEvent: 1,
  };
}

/**
 * What can't be seen and changes how the text around it reads, which someone's name or note leaves
 * out: control characters, line and paragraph separators, and the characters that turn the writing
 * direction.
 */
const HIDDEN = /[\p{Cc}\u2028\u2029\u061C\u200E\u200F\u202A-\u202E\u2066-\u2069]/gu;

/** v on one line, trimmed and at most max characters long; null if it isn't text or nothing is left. */
export const str = (v, max = MAX_NAME) => {
  if (typeof v !== 'string') return null;
  const s = [...v.replace(HIDDEN, '')].slice(0, max).join('').trim();
  return s || null;
};
/** A family's name as the page shows it; null if there is nothing to show. */
export const familyName = state => str(state?.name, 128);
const int = v => (Number.isSafeInteger(v) ? v : null);
const inRange = (v, lo, hi) => Number.isSafeInteger(v) && v >= lo && v <= hi;
const latOk = v => inRange(v, -900_000_000, 900_000_000);
const lonOk = v => inRange(v, -1_800_000_000, 1_800_000_000);

/** A member of a family's verified state, by account hex. */
const member = (state, account) => state?.members?.get(account) ?? null;
const isTeen = (state, account) => member(state, account)?.role === 'teen';
/** Whether `me` may see `teen`'s driving: the teen themselves, or one of their guardians (§8.2). */
const seesDriving = (state, teen, me) => teen === me || (member(state, teen)?.guardians ?? []).includes(me);

/**
 * How long a person's history is kept here: this browser's days, fewer for a teen whose rules
 * say so, and never more than the rules of this browser's own person if they are a teen (§5.5).
 */
export function keepDays(states, account, me, mine = HISTORY_DAYS) {
  let days = mine;
  for (const st of states) {
    const t = member(st, account);
    if (t?.role === 'teen' && t.rules) days = Math.min(days, t.rules.history_days);
    const self = member(st, me);
    if (self?.role === 'teen' && self.rules) days = Math.min(days, self.rules.history_days);
  }
  return days;
}

function event(f, e) {
  f.events.unshift({ id: f.nextEvent++, ...e });
  if (f.events.length > MAX_EVENTS) f.events.length = MAX_EVENTS;
}

/** One sender device's `downgraded` refusals are shown at most this often in each family. */
const DOWNGRADED_EVERY = DAY;

/**
 * Forgets what is too old to count: a `downgraded` notice from more than a day ago, and one dated
 * more than a day ahead, which only a clock that was moved can have made.
 */
function dropStaleDowngrades(f, now) {
  for (const [k, at] of Object.entries(f.downgradedAt ?? {})) if (Math.abs(now - at) >= DOWNGRADED_EVERY) delete f.downgradedAt[k];
}

/**
 * Whether to show what key names again, last shown at times[key]: at most once a day by the browser's
 * own clock, wall, which no server sets. If so, it counts as shown. A time ahead of the clock is
 * forgotten, as after the clock was set back.
 */
function tellAgain(times, key, wall) {
  for (const [k, at] of Object.entries(times)) if (at > wall || wall - at >= DAY) delete times[k];
  if (key in times) return false;
  times[key] = wall;
  return true;
}

/**
 * An envelope whose sender's signature verified was sealed without post-quantum encryption when the
 * family's log says the sender should have used it (§7.6 `downgraded`), which an honest server never
 * delivers, so a server may be keeping the family's changes from that device. It was so for this
 * browser, which refused it, or for r.receivers, beside a sound copy that this browser opened. Adds
 * an event naming the sender, at most once a day for each sender device in each family, however it
 * was noticed; false if it was shown within the day. r = { circleId, sender, receivers? }, each device
 * { accountId, deviceId, kind }, from the device's refusal or its onDowngraded, and now is trusted
 * time. Nothing of what the envelope held is kept, only who sent it and to whom.
 */
export function downgraded(f, r, now) {
  const account = hex(r.sender.accountId), device = hex(r.sender.deviceId), family = hex(r.circleId);
  dropStaleDowngrades(f, now);
  const seen = f.downgradedAt ?? (f.downgradedAt = {});
  const key = `${family}/${device}`;
  if (key in seen) return false;
  seen[key] = now;
  const to = r.receivers?.map(whose);
  event(f, { ts: now, family, account, k: 'downgraded', device, kind: r.sender.kind, ...(to ? { to } : {}) });
  return true;
}

/** A device in an event: whose, and what kind. */
const whose = d => ({ account: hex(d.accountId), kind: d.kind });

/**
 * A device sent by the family as it was before a change that this browser has known for more than a
 * day (§7.6): a server may be keeping it from that device, and what it sends may still go to someone
 * who was removed. Adds an event naming the sender, at most once a day for each sender device in each
 * family; false if it was shown within the day. r = { circleId, sender, goes, misses } from the
 * device's onUnheard, now is trusted time, and wall the browser's own clock.
 */
export function unheard(f, r, now, wall) {
  const account = hex(r.sender.accountId), device = hex(r.sender.deviceId), family = hex(r.circleId);
  if (!tellAgain(f.unheardAt ?? (f.unheardAt = {}), `${family}/${device}`, wall)) return false;
  event(f, { ts: now, family, account, k: 'unheard', device, kind: r.sender.kind, goes: r.goes, misses: r.misses.map(whose) });
  return true;
}

/** How many of one device's messages must fail by its own doing within a day before that is shown. */
export const UNREADABLE_TIMES = 5;

/**
 * A device's message failed by its own doing (§7.6): it couldn't be opened, or said what it may not. A
 * phone with a fault does that, or one with a changed app that means to look alive to the server. One
 * says little, so an event is added after UNREADABLE_TIMES within a day by the browser's own clock, wall,
 * each seq counted once however often the server delivers it, and at most once a day for each sender
 * device in each family; false otherwise. r = { circleId, sender, seq } from the device's onUnreadable, and
 * now is trusted time.
 */
export function unreadable(f, r, now, wall) {
  const account = hex(r.sender.accountId), device = hex(r.sender.deviceId), family = hex(r.circleId);
  const key = `${family}/${device}`, seq = String(r.seq);
  const at = f.unreadableAt ?? (f.unreadableAt = {}), all = f.unreadable ?? (f.unreadable = {});
  if (at[key] <= wall && wall - at[key] < DAY) return false;
  const seen = Object.fromEntries(Object.entries(all[key] ?? {}).filter(([, t]) => t <= wall && wall - t < DAY));
  all[key] = seen;
  if (seq in seen) return false;
  seen[seq] = wall;
  if (Object.keys(seen).length < UNREADABLE_TIMES) return false;
  delete all[key];
  tellAgain(at, key, wall);
  event(f, { ts: now, family, account, k: 'unreadable', device, kind: r.sender.kind });
  return true;
}

/**
 * A device sent to everyone in the family but r.devices, though its log had them (§7.2). Adds an event
 * naming it, once for each device left out; false if all were shown. r = { circleId, sender, devices }
 * from the device's onLeftOut, and now is trusted time.
 */
export function leftOut(f, r, now) {
  const account = hex(r.sender.accountId), device = hex(r.sender.deviceId), family = hex(r.circleId);
  const told = f.leftOut ?? (f.leftOut = []);
  const fresh = r.devices.map(d => `${family}/${device}/${hex(d.deviceId)}`).filter(k => !told.includes(k));
  if (!fresh.length) return false;
  told.push(...fresh);
  event(f, { ts: now, family, account, k: 'left_out', device, kind: r.sender.kind, misses: r.devices.map(whose) });
  return true;
}

/**
 * This browser was linked by a phone that had an X-Wing key and answered with suite 0x0001 though
 * this browser's request had one too (§10.3): the phone had lost post-quantum support, and what it
 * sent, the family's secrets, came under X25519 alone. Adds an event naming the phone, once for each
 * phone in each family; false if there is one. r = { circleId, sender: { accountId, deviceId, kind } }
 * from the device, and now is trusted time.
 */
export function linkedClassical(f, r, now) {
  const account = hex(r.sender.accountId), device = hex(r.sender.deviceId), family = hex(r.circleId);
  if (f.events.some(e => e.k === 'linked_classical' && e.family === family && e.device === device)) return false;
  event(f, { ts: now, family, account, k: 'linked_classical', device, kind: r.sender.kind });
  return true;
}

/** The events the page's banner keeps in view for a day, because a person who isn't looking at the events tab would miss them. */
const NOTICE_KINDS = new Set(['downgraded', 'linked_classical', 'unheard', 'left_out', 'unreadable']);

/**
 * The events of those kinds from the last day by trusted time now, newest first: the banner's
 * notices. One dated more than a day ahead, which only a clock that was moved can have made, is
 * left out, as dropStaleDowngrades leaves it.
 */
export function bannerNotices(f, now) {
  return f.events.filter(e => NOTICE_KINDS.has(e.k) && Math.abs(now - e.ts) < DAY);
}

/**
 * One delivery that passed every check of §7.6. ctx = { state: the family's verified state,
 * me: this browser's account in hex, now: trusted time }. Its times count as §8.2 says: none lies
 * ahead of when the envelope was sent, nor of now.
 */
export function deliver(f, d, ctx) {
  const { payload: p, sentAt } = countTimes(d.payload, Number(d.sentAt), Number(d.receivedAt), ctx.now);
  const account = hex(d.sender.accountId);
  const family = hex(d.circleId);
  const by = { device: hex(d.sender.deviceId), family, seq: String(d.seq) };
  switch (p.t) {
    case 'loc': position(f, p, account, by, ctx); break;
    case 'hb': heartbeat(f, p, account, by, ctx); break;
    case 'profile': profile(f, p, account, by, ctx.state); break;
    case 'evt': alert(f, p, account, by, family, ctx, d.payload.start); break;
    case 'checkin': checkin(f, p, account, family); break;
    case 'sos': sos(f, p, account, by, family, sentAt); break;
    case 'walk': walk(f, p, account, by, family, ctx.now); break;
    default: break; // §8.1: ignore what isn't known, or isn't for the map
  }
  return f;
}

/**
 * Whether what came in envelope by.seq from by.device, at the time ts, comes after what is kept,
 * old, from the time was (§8.2): by the envelopes' numbers from the same device in the same family,
 * whatever its clock did, and by the times otherwise, or for what was kept before its number was.
 */
function isAfter(old, by, ts, was = old.ts) {
  return sameSender(old, by) && old.seq !== undefined ? BigInt(by.seq) > BigInt(old.seq) : ts > was;
}

/** Whether old came from the same device as by, in the same family. What a page before this one kept names no family: phones numbered over all of theirs then. */
const sameSender = (old, by) => old.device === by.device && (old.family === undefined || old.family === by.family);

/**
 * The highest number kept in seqs for by's device in by's family, or undefined; and keeps by's if
 * it is higher. A page before this one kept them by device alone, from when phones numbered over
 * all their families, so a phone's numbers in each go on from there.
 */
function lastSeq(seqs, by) {
  const key = `${by.family}/${by.device}`;
  const last = seqs[key] ?? seqs[by.device];
  if (last === undefined || BigInt(by.seq) > BigInt(last)) seqs[key] = by.seq;
  return last;
}

function position(f, p, account, by, ctx) {
  const ts = int(p.ts);
  if (ts === null || !latOk(p.lat) || !lonOk(p.lon) || !(int(p.acc) >= 0)) return;
  // A lower seq never replaces what a higher one set (§7.6).
  const last = lastSeq(f.seqs, by);
  if (last !== undefined && BigInt(by.seq) <= BigInt(last)) return;
  const approx = p.prec === 'approx';
  heard(f, account, ts);
  sharesAgain(f, account, by, ts);
  const old = f.seen[account];
  // Between two positions from one device the one sent later is the later one (§8.2), as it is here.
  if (!old || old.ts < ts || (last !== undefined && sameSender(old, by))) {
    f.seen[account] = {
      ts, lat: p.lat, lon: p.lon, acc: p.acc, approx,
      bat: inRange(p.bat, 0, 100) ? p.bat : old?.bat ?? null,
      chg: typeof p.chg === 'boolean' ? p.chg : old?.chg ?? null,
      act: typeof p.act === 'string' ? p.act : null, device: by.device, family: by.family, mock: p.mock === true,
    };
  }
  const points = [[ts, p.lat, p.lon, p.acc, approx ? 1 : 0]];
  if (!approx && Array.isArray(p.prev)) {
    for (const q of p.prev.slice(0, MAX_PREV)) {
      if (Array.isArray(q) && q.length === 4 && int(q[0]) !== null && q[0] <= ts && latOk(q[1]) && lonOk(q[2]) && int(q[3]) >= 0) points.push([q[0], q[1], q[2], q[3], 0]);
    }
  }
  const h = f.history[account] ?? (f.history[account] = []);
  for (const pt of points) insert(h, pt);
}

/** Puts pt where it belongs in h, oldest first, unless h has one from its time: at the end nearly always. */
function insert(h, pt) {
  let lo = !h.length || h.at(-1)[0] < pt[0] ? h.length : 0, hi = h.length;
  while (lo < hi) {
    const mid = (lo + hi) >> 1;
    if (h[mid][0] < pt[0]) lo = mid + 1; else hi = mid;
  }
  if (h[lo]?.[0] !== pt[0]) h.splice(lo, 0, pt);
}

function heard(f, account, ts) {
  f.heard[account] = Math.max(f.heard[account] ?? 0, ts);
}

/** A position or heartbeat made at ts: a phone that said it stopped sharing before then shares again. */
function sharesAgain(f, account, by, ts) {
  const at = stoppedAt(f, account);
  if (at && isAfter(at, by, ts)) delete f.stopped[account];
}

/** When their phone said it stopped sharing, or null. A page before this one kept the time alone. */
function stoppedAt(f, account) {
  const at = f.stopped?.[account];
  return typeof at === 'number' ? { ts: at } : at ?? null;
}

function heartbeat(f, p, account, by, ctx) {
  const ts = int(p.ts);
  if (ts === null || !Array.isArray(p.flags)) return;
  const modes = p.flags.filter(x => MODES.includes(x));
  if (modes.length !== 1) return;
  heard(f, account, ts);
  sharesAgain(f, account, by, ts);
  const old = f.status[account];
  if (old && !isAfter(old, by, ts)) return;
  const mode = modes[0];
  const honest = mode === 'sharing' || pauseHonest(ctx.state, account, mode, ctx.me, ctx.now);
  f.status[account] = {
    ts, mode, flags: p.flags.filter(x => typeof x === 'string').slice(0, 16), honest,
    bat: inRange(p.bat, 0, 100) ? p.bat : null, chg: typeof p.chg === 'boolean' ? p.chg : null, ...by,
  };
  if (!honest && !(old && old.mode === mode && old.honest === false)) {
    event(f, { ts, family: hex(ctx.state.circle_id), account, k: 'tamper', mode });
  }
}

/**
 * §8.4: a guardian takes a teen's paused or approximate heartbeat as honest only if, by trusted
 * time, a stored pause of that kind is in force or a schedule window of that kind is open. Anyone
 * else takes it as it comes.
 */
export function pauseHonest(state, account, mode, me, now) {
  const teen = member(state, account);
  if (teen?.role !== 'teen' || !teen.guardians.includes(me)) return true;
  const kind = mode === 'paused' ? 1 : 2;
  for (const pz of teen.pauses?.values() ?? []) {
    if (pz.kind === kind && BigInt(now) >= BigInt(pz.start) && BigInt(now) < BigInt(pz.end)) return true;
  }
  return windowOpen(teen.rules, kind, now);
}

/** Whether a schedule window of kind is open at now in the rules' zone (§5.5). An unknown zone opens none. */
export function windowOpen(rules, kind, now) {
  if (!rules?.schedule?.length || !rules.tz) return false;
  let parts;
  try {
    parts = new Intl.DateTimeFormat('en-US', { timeZone: rules.tz, weekday: 'short', hour: 'numeric', minute: 'numeric', hourCycle: 'h23' })
      .formatToParts(new Date(now));
  } catch {
    return false;
  }
  const get = t => parts.find(x => x.type === t)?.value;
  const day = ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'].indexOf(get('weekday'));
  const minute = Number(get('hour')) * 60 + Number(get('minute'));
  if (day < 0 || !Number.isFinite(minute)) return false;
  return rules.schedule.some(w => w.kind === kind && (w.days >> day) & 1 && minute >= w.start_min && minute < w.end_min);
}

function profile(f, p, account, by, state) {
  const name = str(p.name);
  if (!name) return;
  // One that a later profile from the same device overtook names nothing any more (§7.6).
  const last = lastSeq(f.profileSeqs ??= {}, by);
  if (last !== undefined && BigInt(by.seq) < BigInt(last)) return;
  f.names[account] = name;
  if (typeof p.color === 'string' && /^#[0-9a-fA-F]{6}$/.test(p.color)) f.colors[account] = p.color.toLowerCase();
  if (p.devices && typeof p.devices === 'object' && !Array.isArray(p.devices)) {
    for (const [k, v] of Object.entries(p.devices)) {
      let id;
      try { id = hex(b64uDecode(k)); } catch { continue; }
      // Names for the sender's own phones and tablets only: no one names another's devices.
      const m = member(state, account);
      const dev = m?.devices.get(id);
      const n = str(v);
      if (dev && (dev.kind === 1 || dev.kind === 2) && n) f.deviceNames[id] = n;
    }
  }
}

/** The events that one thing on a phone makes, and that are shown once however often they come. */
const REPEATED = new Set(['arrive', 'leave', 'speed', 'phone_use']);

/** The place a payload names, as hex; null if it names none. */
function placeId(p) {
  if (typeof p.place !== 'string') return null;
  try { return hex(b64uDecode(p.place)); } catch { return null; }
}

function alert(f, p, account, by, family, ctx, sent) {
  const ts = int(p.ts);
  if (ts === null || !ALERT_KINDS.has(p.k)) return;
  heard(f, account, ts);
  const k = p.k;
  const teen = isTeen(ctx.state, account);
  const driving = k === 'speed' || k === 'phone_use' || (k === 'drive_end' && hasReport(p));
  if (driving && teen && !seesDriving(ctx.state, account, ctx.me)) return; // §8.2: discarded unseen
  const as = p.as === 'passenger' ? 'passenger' : null;
  // A phone whose upload's answer got lost sends the same again, in an envelope of its own (§8.2).
  if (REPEATED.has(k) && f.events.some(e => e.k === k && e.account === account && e.ts === ts && (e.place ?? null) === placeId(p))) return;
  switch (k) {
    case 'speed': {
      const rules = member(ctx.state, account)?.rules;
      if (!teen || !rules?.speed_alert_kmh || !inRange(p.spd, 0, 10_000) || !inRange(p.limit, 1, 300)) return;
      event(f, { ts, family, account, k, spd: p.spd, limit: p.limit, as });
      return;
    }
    case 'phone_use': {
      const rules = member(ctx.state, account)?.rules;
      if (!teen || !rules?.phone_use_alerts || !inRange(p.dur, 0, 86_400)) return;
      event(f, { ts, family, account, k, dur: p.dur, as });
      return;
    }
    case 'drive_end': {
      const report = driveReport(p, ts);
      if (report) {
        const list = f.drives[account] ?? (f.drives[account] = []);
        // A later report of the same drive, by its start as sent, replaces the earlier one (§8.2).
        const i = list.findIndex(x => (x.sent ?? x.start) === sent);
        if (i >= 0) list.splice(i, 1);
        list.push({ ...report, as, family, sent });
        list.sort((a, b) => b.start - a.start);
      }
      event(f, { ts, family, account, k, report: !!report, as });
      return;
    }
    case 'arrive':
    case 'leave': {
      event(f, { ts, family, account, k, place: placeId(p) });
      return;
    }
    default:
      if (k === 'stopped') {
        const at = stoppedAt(f, account);
        if (!at || isAfter(at, by, ts)) (f.stopped ??= {})[account] = { ts, ...by };
      }
      if (k === 'resume') sharesAgain(f, account, by, ts + 1);
      event(f, { ts, family, account, k, detail: str(p.detail, MAX_NOTE) });
  }
}

const hasReport = p => ['start', 'dist', 'top', 'brakes', 'accels', 'phone'].some(x => x in p);

/** A drive report within §8.2's ranges, or null: one outside them is ignored. */
export function driveReport(p, ts) {
  if (!hasReport(p)) return null;
  const start = p.start;
  if (!Number.isSafeInteger(start) || start >= ts || ts - start > DAY) return null;
  const opt = (v, hi) => (v === undefined ? null : inRange(v, 0, hi) ? v : undefined);
  const dist = opt(p.dist, 5_000_000), top = opt(p.top, 10_000), brakes = opt(p.brakes, 65_535), accels = opt(p.accels, 65_535);
  const phone = opt(p.phone, Math.floor((ts - start) / 1000));
  if ([dist, top, brakes, accels, phone].includes(undefined)) return null;
  return { start, ts, dist, top, brakes, accels, phone };
}

function checkin(f, p, account, family) {
  const ts = int(p.ts);
  if (ts === null || !latOk(p.lat) || !lonOk(p.lon) || !(int(p.acc) >= 0)) return;
  heard(f, account, ts);
  event(f, { ts, family, account, k: 'checkin', lat: p.lat, lon: p.lon, acc: p.acc, note: str(p.note, MAX_NOTE) });
}

/**
 * An SOS (§8.2 *SOS*): a person's messages count in the order they were sealed, by their envelopes
 * and not by the time of the position each carries. A start always starts one; an update does if
 * none was heard of, but once one ended, only with a position from after that. One without a
 * position is an SOS all the same, and leaves the last one it had. at: when this one was sent.
 */
function sos(f, p, account, by, family, at) {
  const ts = int(p.ts);
  if (ts === null || !['start', 'update', 'cancel'].includes(p.state)) return;
  heard(f, account, ts);
  const old = f.sos[account];
  // A page before this one kept no more than the time of the position, of an SOS that was on.
  const was = old?.at ?? old?.ts;
  if (old && !isAfter(old, by, at, was)) return;
  if (p.state === 'update' && old?.on === false && ts <= was) return;
  const active = old && old.on !== false && at - was < SOS_LASTS ? old : null;
  if (p.state === 'cancel') {
    if (active) event(f, { ts: at, family, account, k: 'sos_end' });
    // Kept, so that a start from before it that arrives later doesn't begin again what ended.
    f.sos[account] = { on: false, at, ts, family, ...by };
    return;
  }
  const there = latOk(p.lat) && lonOk(p.lon) && int(p.acc) >= 0 ? { ts, lat: p.lat, lon: p.lon, acc: p.acc }
    : active ? { ts: active.ts, lat: active.lat, lon: active.lon, acc: active.acc } : { ts, lat: null, lon: null, acc: null };
  const starts = p.state === 'start' || !active;
  // §8.2: a cause this map doesn't know makes an ordinary SOS.
  const cause = p.cause === 'crash' ? 'crash' : p.state === 'start' ? null : active?.cause ?? null;
  if (starts) event(f, { ts: at, family, account, k: 'sos', cause });
  f.sos[account] = { on: true, at, ...there, note: str(p.note, MAX_NOTE) ?? active?.note ?? null, cause, family, ...by };
}

/** The SOS someone has going on, or null: over once they end it, or 12 hours after its last message. */
export function sosOn(f, account, now) {
  const s = f.sos[account];
  return s && s.on !== false && (now === null || now - (s.at ?? s.ts) < SOS_LASTS) ? s : null;
}

const WALK_OVER = 12 * 3_600_000;
const MAX_WALKS_ENDED = 100;

function walk(f, p, account, by, family, now) {
  const ts = int(p.ts);
  if (ts === null || typeof p.id !== 'string') return;
  const old = f.walks[account];
  if (p.state === 'start') {
    // §8.2: until is after ts and at most 12 hours after it.
    if (!Number.isSafeInteger(p.until) || p.until <= ts || p.until - ts > 12 * 3_600_000) return;
    // Nor does one that comes after its walk's end, or once the walk is long over, begin it again.
    if (now >= p.until + WALK_OVER || f.walksEnded?.some(w => w.account === account && w.id === p.id)) return;
    if (old && !isAfter(old, by, ts)) return;
    const place = placeId(p);
    if (!old || old.id !== p.id) event(f, { ts, family, account, k: 'walk_start', until: p.until, place });
    f.walks[account] = { id: p.id, ts, until: p.until, place, note: str(p.note, MAX_NOTE), family, ...by };
  } else if (p.state === 'end') {
    // Kept also for a walk this browser doesn't know: its start may still come.
    f.walksEnded = [...(f.walksEnded ?? []).filter(w => now - w.at < DAY && !(w.account === account && w.id === p.id)), { account, id: p.id, at: now }].slice(-MAX_WALKS_ENDED);
    if (old?.id === p.id) {
      delete f.walks[account];
      event(f, { ts, family, account, k: 'walk_end' });
    }
  }
}

/** A walk is late once until has passed without an end, and over 12 hours after it (§8.2). */
export function walkLate(w, now) {
  return now > w.until && now <= w.until + WALK_OVER;
}

/** The walk someone is on, late or not, or null: one that nobody ended is over too. */
function walkOn(f, account, now) {
  const w = f.walks[account];
  return w && (now === null || now <= w.until + WALK_OVER) ? w : null;
}

/**
 * A stored place (§8.7) that passed every check: kept, replaced, or deleted. `place` objects
 * are the only type there is.
 */
export function placeObject(f, circleId, payload) {
  if (payload.t !== 'place' || typeof payload.id !== 'string') return f;
  let id;
  try { id = hex(b64uDecode(payload.id)); } catch { return f; }
  const family = hex(circleId);
  const places = f.places[family] ?? (f.places[family] = {});
  if (payload.del === true) {
    delete places[id];
    return f;
  }
  const name = str(payload.name);
  if (!name || !latOk(payload.lat) || !lonOk(payload.lon) || !inRange(payload.r, 1, 100_000)) return f;
  places[id] = { id, name, lat: payload.lat, lon: payload.lon, r: payload.r, creator: typeof payload.creator === 'string' ? payload.creator : null };
  return f;
}

/** A place by its ID, looked up in a family's places first, then in any. */
export function placeName(f, family, id) {
  if (!id) return null;
  return f.places[family]?.[id]?.name ?? Object.values(f.places).find(ps => ps[id])?.[id]?.name ?? null;
}

/**
 * Puts right the times kept that lie ahead of now (§8.4), taken while the clock was ahead or by a
 * page that took any time a report gave: each counts as now, and one more than a day ahead, which
 * was never a real time, is forgotten with what it dates. Ahead by the computer's own clock, wall,
 * too, so that a server whose clock went back doesn't empty the map.
 */
export function putRight(f, now, wall = Date.now()) {
  const right = ts => (ts <= now ? ts : ts - now > DAY && ts - wall > DAY ? null : now);
  const put = (x, name = 'ts') => {
    if (!(x[name] > now)) return true;
    const to = right(x[name]);
    if (to === null) return false;
    // What goes with it moves by as much, so that a walk and a drive stay as long as they were.
    const by = x[name] - to;
    for (const n of ['until', 'start']) if (typeof x[n] === 'number') x[n] -= by;
    x[name] = to;
    return true;
  };
  for (const map of [f.seen, f.status, f.walks, f.sos]) {
    for (const k of Object.keys(map)) if (!put(map[k]) || (map[k].at !== undefined && !put(map[k], 'at'))) delete map[k];
  }
  for (const k of Object.keys(f.heard)) {
    const to = right(f.heard[k]);
    if (to === null) delete f.heard[k]; else f.heard[k] = to;
  }
  for (const k of Object.keys(f.stopped ?? {})) {
    const at = stoppedAt(f, k);
    if (put(at)) f.stopped[k] = at; else delete f.stopped[k];
  }
  for (const k of Object.keys(f.history)) f.history[k] = f.history[k].filter(x => x[0] <= Math.max(now, wall));
  for (const k of Object.keys(f.drives)) f.drives[k] = f.drives[k].filter(x => put(x));
  f.events = f.events.filter(e => put(e));
  f.walksEnded = (f.walksEnded ?? []).filter(w => put(w, 'at'));
}

/**
 * Deletes what is older than it may be kept (§5.5), and the people no family of this browser
 * holds any more. states: the verified states of the families this browser is in.
 */
export function prune(f, states, me, now, mine = HISTORY_DAYS) {
  putRight(f, now);
  const members = new Set();
  for (const st of states) for (const k of st.members.keys()) members.add(k);
  for (const k of Object.keys(f.history)) {
    const cut = now - keepDays(states, k, me, mine) * DAY;
    f.history[k] = f.history[k].filter(x => x[0] >= cut);
    if (!f.history[k].length || !members.has(k)) delete f.history[k];
  }
  for (const k of Object.keys(f.drives)) {
    const cut = now - keepDays(states, k, me, mine) * DAY;
    f.drives[k] = f.drives[k].filter(x => x.ts >= cut);
    if (!f.drives[k].length || !members.has(k)) delete f.drives[k];
  }
  f.events = f.events.filter(e => e.ts >= now - keepDays(states, e.account, me, mine) * DAY && members.has(e.account));
  for (const map of [f.seen, f.status, f.walks, f.sos, f.heard, f.names, f.colors, f.stopped ?? {}]) {
    for (const k of Object.keys(map)) if (!members.has(k)) delete map[k];
  }
  for (const k of Object.keys(f.places)) if (!states.some(st => hex(st.circle_id) === k)) delete f.places[k];
  const devices = new Set();
  for (const st of states) {
    for (const m of st.members.values()) for (const k of m.devices.keys()) devices.add(k).add(`${hex(st.circle_id)}/${k}`);
  }
  for (const map of [f.seqs, f.profileSeqs ?? {}, f.deviceNames]) for (const k of Object.keys(map)) if (!devices.has(k)) delete map[k];
  for (const k of Object.keys(f.walks)) if (!walkOn(f, k, now)) delete f.walks[k];
  dropStaleDowngrades(f, now);
  for (const map of [f.unheardAt ?? {}, f.unreadable ?? {}, f.unreadableAt ?? {}]) for (const k of Object.keys(map)) if (!devices.has(k)) delete map[k];
  // A device that left the family has nobody to leave out, and nobody leaves it out.
  if (f.leftOut) {
    f.leftOut = f.leftOut.filter(k => {
      const [family, by, of] = k.split('/');
      return devices.has(`${family}/${by}`) && devices.has(`${family}/${of}`);
    });
  }
  return f;
}

/**
 * Whether the families require post-quantum encryption (option bit 3, §16.7), and the people with
 * a device that can't use it yet, which keeps a family from requiring it (§4.7). states: the
 * verified states of the families this browser is in. required: 'all', 'some' or 'none'; waitsFor:
 * account hexes, in the order the families list them.
 */
export function postQuantumFamily(states) {
  const requires = states.map(st => !!(st.options & OPTION.PQ_ONLY));
  const required = requires.every(Boolean) ? 'all' : requires.some(Boolean) ? 'some' : 'none';
  const waitsFor = [];
  for (const st of states) {
    for (const [account, m] of st.members) {
      // A recovery kit has no bundle, so no X-Wing key to want (§4.6).
      if ([...m.devices.values()].some(d => d.bundle && !hasPq(d)) && !waitsFor.includes(account)) waitsFor.push(account);
    }
  }
  return { required, waitsFor };
}

/**
 * What the settings say of the families' post-quantum encryption, as the apps put it: the row, and a
 * few words, from what postQuantumFamily found; nameOf gives the words for an account in waitsFor.
 *
 * This browser can't say whether a day for older devices (§16.7) is open: it keeps each family's
 * state, not the time of the entry that cleared bit 3. So the words are true with or without a day:
 * a day holds an admin's phone back for a day after that entry, and a device that can't use it, once
 * in, keeps the family from requiring it for as long as it stays, while anyone can add more.
 */
export function postQuantumFamilyWords({ required, waitsFor }, nameOf) {
  const row = { all: 'Yes', some: 'In some families', none: 'Not yet' }[required];
  if (required === 'all') return [row, 'Required: every device in your family uses it, and one that can\'t is added only if an admin allows it.'];
  if (required === 'some') {
    return [row, 'Required in some of your families, not in all of them.'
      + (waitsFor.length ? ` Not yet in the others, since some devices can't use it: ${waitsFor.map(nameOf).join(', ')}. `
        + 'While they stay, what those families share is only as strong as today\'s encryption, and anyone in them can add another device that can\'t use it.' : '')];
  }
  if (!waitsFor.length) {
    return [row, 'Not required yet. Every device in your family can use it, so an admin\'s phone will require it soon. If an admin let older devices in, it waits until a day after that.'];
  }
  return [row, `Not required yet, since some devices can't use it: ${waitsFor.map(nameOf).join(', ')}. `
    + 'While they stay in your family, what your family shares is only as strong as today\'s encryption, and anyone in your family can add another device that can\'t use it.'];
}

/**
 * For a browser that can't use post-quantum encryption: how it gets into a family that requires it.
 * An admin's yes lets older devices in for a day, less if an admin requires post-quantum encryption
 * again sooner, and for as long as such a device stays (§16.7).
 */
export const OLDER_BROWSER = 'If your family requires it, an admin\'s phone can add this browser after a warning. Anyone else\'s can once an admin lets older devices in, '
  + 'which lasts for a day, unless an admin requires it again sooner, and for as long as such a device stays. Chrome and Edge 155 and later have it.';

/**
 * Everyone in the families, for the list: account, name, devices, and where they were last seen.
 * For a teen this browser's person guards, quiet is their rules' silence time in minutes once
 * nothing has been heard from them for longer, by trusted time now (§8.4); otherwise null.
 */
export function people(f, states, me, now = null) {
  const out = new Map();
  for (const st of states) {
    for (const [k, m] of st.members) {
      const p = out.get(k) ?? {
        account: k, name: f.names[k] ?? null, color: f.colors[k] ?? null, me: k === me, teen: false, families: [],
        seen: f.seen[k] ?? null, status: f.status[k] ?? null, heard: f.heard[k] ?? null, sos: sosOn(f, k, now), walk: walkOn(f, k, now),
        stopped: stoppedAt(f, k)?.ts ?? null, quiet: null, devices: [],
      };
      p.teen ||= m.role === 'teen';
      const after = m.role === 'teen' && (m.guardians ?? []).includes(me) ? m.rules?.silence_alert_min ?? 0 : 0;
      if (after > 0 && now !== null && p.heard !== null && now - p.heard > after * 60_000) p.quiet = after;
      p.families.push(hex(st.circle_id));
      for (const [id, d] of m.devices) {
        if (!p.devices.some(x => x.id === id)) p.devices.push({ id, kind: d.kind, name: f.deviceNames[id] ?? null });
      }
      out.set(k, p);
    }
  }
  // This browser's person first, then by name, and those not yet named last.
  const rank = p => (p.me ? 0 : p.name ? 1 : 2);
  return [...out.values()].sort((a, b) => rank(a) - rank(b) || (a.name ?? '').localeCompare(b.name ?? ''));
}
