// SPDX-License-Identifier: AGPL-3.0-or-later

// Checks family.mjs against PROTOCOL.md §8: positions in order, the ranges of drive reports,
// who sees a teen's driving, a guardian's check of a teen's pause, places, walks and history_days.
// Run: node family_test.mjs (internal/webmap runs it when node is found).

import * as F from './family.mjs';
import { toHex, b64uEncode } from './kinfold.mjs';

let failed = 0;
const check = (what, ok) => { if (!ok) { failed++; console.error('FAIL', what); } };

const DAY = 86_400_000;
const NOW = 1_793_635_200_000;
const id = n => new Uint8Array(16).fill(n);
const circle = id(9);
const [ADULT, TEEN, GUARDIAN, OTHER] = [1, 2, 3, 4].map(id);
const rules = (o = {}) => ({ pause_mode: 1, approx_mode: 1, speed_alert_kmh: 0, phone_use_alerts: 0, history_days: 7, silence_alert_min: 60, tz: '', schedule: [], ...o });
const dev = (n, kind = 1) => [toHex(id(n)), { device_id: id(n), kind }];
function state(teenRules = rules(), pauses = new Map()) {
  const m = (acc, role, devices, extra = {}) => [toHex(acc), { account_id: acc, role, admin: role !== 'teen', guardians: [], rules: null, pauses: new Map(), devices: new Map(devices), ...extra }];
  return {
    circle_id: circle,
    members: new Map([
      m(ADULT, 'adult', [dev(11), dev(12, 3)]),
      m(TEEN, 'teen', [dev(21)], { guardians: [toHex(GUARDIAN)], rules: teenRules, pauses }),
      m(GUARDIAN, 'adult', [dev(31)]),
      m(OTHER, 'adult', [dev(41)]),
    ]),
  };
}
let sent = 100;
/** An envelope, sealed when its payload says unless sentAt says otherwise, each numbered after the last. */
const d = (account, device, payload, seq = ++sent, sentAt = payload.ts ?? NOW) =>
  ({ circleId: circle, payload, sender: { accountId: account, deviceId: id(device) }, seq: BigInt(seq), sentAt, receivedAt: sentAt });
const ctx = (me, st = state(), now = NOW + 60_000) => ({ state: st, me: toHex(me), now });

// Positions: the newest wins, a lower seq never replaces a higher one, and prev joins the history.
{
  const f = F.emptyFamily();
  F.deliver(f, d(ADULT, 11, { t: 'loc', ts: NOW - 1000, lat: 436532000, lon: -793832000, acc: 10, prec: 'exact', bat: 80,
    prev: [[NOW - 3000, 436531000, -793831000, 12], [NOW - 2000, 436531500, -793831500, 12], ['x', 1, 2, 3], [NOW - 2500, 999999999, 0, 1]] }, 5), ctx(GUARDIAN));
  const a = toHex(ADULT);
  check('a position is kept', f.seen[a]?.lat === 436532000 && f.seen[a].bat === 80 && !f.seen[a].approx);
  check('with the earlier fixes in range, oldest first', f.history[a].length === 3 && f.history[a][0][0] === NOW - 3000);
  F.deliver(f, d(ADULT, 11, { t: 'loc', ts: NOW, lat: 1, lon: 1, acc: 10, prec: 'exact' }, 4), ctx(GUARDIAN));
  check('a lower seq is ignored', f.seen[a].lat === 436532000);
  F.deliver(f, d(ADULT, 11, { t: 'loc', ts: NOW + 1000, lat: 2, lon: 2, acc: 2000, prec: 'approx', prev: [[NOW + 500, 3, 3, 3]] }, 6), ctx(GUARDIAN));
  check('a newer one replaces it, keeping the battery', f.seen[a].lat === 2 && f.seen[a].approx && f.seen[a].bat === 80);
  check('an approximate one brings no earlier fixes', !f.history[a].some(x => x[0] === NOW + 500));
  F.deliver(f, d(ADULT, 11, { t: 'loc', ts: NOW + 2000, lat: 900_000_001, lon: 0, acc: 1, prec: 'exact' }, 7), ctx(GUARDIAN));
  check('a latitude out of range is ignored', f.seen[a].lat === 2);
  F.deliver(f, d(ADULT, 11, { t: 'nonsense', ts: NOW }, 8), ctx(GUARDIAN));
  check('an unknown type is ignored', Object.keys(f.seen).length === 1);
}

// A history stays in order, one position for each time, whatever order they come in, and a long one costs little.
{
  const f = F.emptyFamily();
  const a = toHex(ADULT);
  const times = Array.from({ length: 400 }, (_, i) => NOW - 400_000 + ((i * 149) % 400) * 1000);
  times.forEach((ts, i) => F.deliver(f, d(ADULT, 11, { t: 'loc', ts, lat: i, lon: 1, acc: 5, prec: 'exact', prev: [[ts, 9, 9, 9], [times[0], 9, 9, 9]] }, 10 + i), ctx(GUARDIAN)));
  const got = f.history[a].map(x => x[0]);
  check('out of order, twice over: in order, each once', got.length === 400 && got.every((ts, i) => i === 0 || ts > got[i - 1]));
  check('and the first to come stays', f.history[a].find(x => x[0] === times[0])[1] === 0);
  const long = F.emptyFamily();
  const began = performance.now();
  for (let i = 0; i < 16_000; i++) F.deliver(long, d(ADULT, 11, { t: 'loc', ts: NOW - DAY + i * 5000, lat: i, lon: 1, acc: 5, prec: 'exact' }, 1000 + i, NOW), ctx(GUARDIAN));
  check('16,000 positions in well under two seconds', long.history[a].length === 16_000 && performance.now() - began < 2_000);
}

// The names of someone's devices go with the devices, not with their person.
{
  const f = F.emptyFamily();
  f.deviceNames = { [toHex(id(11))]: 'Pixel', [toHex(id(77))]: 'Sold' };
  F.prune(f, [state()], toHex(GUARDIAN), NOW);
  check('a device in the family keeps its name', f.deviceNames[toHex(id(11))] === 'Pixel');
  check('one that is gone does not', !(toHex(id(77)) in f.deviceNames));
  const st = state();
  st.members.delete(toHex(ADULT));
  F.prune(f, [st], toHex(GUARDIAN), NOW);
  check('nor do those of someone who left', Object.keys(f.deviceNames).length === 0);
}

// An older envelope changes neither a name nor a status, however late it comes (§7.6).
{
  const f = F.emptyFamily();
  const a = toHex(ADULT);
  const profile = name => ({ t: 'profile', name, devices: { [b64uEncode(id(11))]: `${name}'s phone` } });
  F.deliver(f, d(ADULT, 11, profile('Alice Smith'), 20), ctx(GUARDIAN));
  F.deliver(f, d(ADULT, 11, profile('Old name'), 5), ctx(GUARDIAN));
  check('an older profile names nothing', f.names[a] === 'Alice Smith' && f.deviceNames[toHex(id(11))] === 'Alice Smith\'s phone');
  F.deliver(f, d(ADULT, 11, profile('Alice Jones'), 21), ctx(GUARDIAN));
  check('a later one does', f.names[a] === 'Alice Jones');
  F.deliver(f, d(ADULT, 13, profile('Alice J.'), 3), ctx(GUARDIAN));
  check('the numbers of another device of theirs say nothing about this one\'s', f.names[a] === 'Alice J.');
  // A family stored before the numbers were has none of them.
  const old = F.emptyFamily();
  delete old.profileSeqs;
  F.deliver(old, d(ADULT, 11, profile('Alice'), 1), ctx(GUARDIAN));
  check('an older record takes it', old.names[a] === 'Alice' && Object.keys(old.profileSeqs).length === 1);
}

// A phone counts its envelopes in each family apart (§7.1), so its numbers in one say nothing about another.
{
  const f = F.emptyFamily();
  const a = toHex(ADULT), other = id(8);
  const loc = (ts, lat) => ({ t: 'loc', ts, lat, lon: 1, acc: 5, prec: 'exact' });
  const hb = (ts, mode) => ({ t: 'hb', ts, flags: [mode] });
  const sos = (ts, state) => ({ t: 'sos', ts, state, lat: 1, lon: 1, acc: 5 });
  const there = x => ({ ...x, circleId: other });
  const both = [state(), { ...state(), circle_id: other }];
  F.deliver(f, d(ADULT, 11, loc(NOW - 9000, 1), 500), ctx(GUARDIAN));
  F.deliver(f, there(d(ADULT, 11, loc(NOW - 8000, 2), 7)), ctx(GUARDIAN));
  check('a later position from another family is taken, whatever its number', f.seen[a].lat === 2 && f.history[a].length === 2);
  F.deliver(f, d(ADULT, 11, loc(NOW - 8500, 3), 501), ctx(GUARDIAN));
  check('between two families the time decides', f.seen[a].lat === 2);
  F.deliver(f, there(d(ADULT, 11, loc(NOW - 9500, 4), 8)), ctx(GUARDIAN));
  check('within one the number does', f.seen[a].lat === 4);
  F.deliver(f, there(d(ADULT, 11, loc(NOW - 1000, 5), 6)), ctx(GUARDIAN));
  check('and a lower one is ignored there', f.seen[a].lat === 4);
  F.deliver(f, d(ADULT, 11, hb(NOW - 7000, 'sharing'), 502), ctx(GUARDIAN));
  F.deliver(f, there(d(ADULT, 11, hb(NOW - 6000, 'paused'), 9)), ctx(GUARDIAN));
  check('so with how they share', f.status[a].mode === 'paused');
  F.deliver(f, d(ADULT, 11, sos(NOW - 5000, 'start'), 503), ctx(GUARDIAN));
  F.deliver(f, there(d(ADULT, 11, sos(NOW - 4000, 'cancel'), 10)), ctx(GUARDIAN));
  check('and with an SOS', !F.sosOn(f, a, NOW));
  F.deliver(f, d(ADULT, 11, { t: 'profile', name: 'Ann' }, 504), ctx(GUARDIAN));
  F.deliver(f, there(d(ADULT, 11, { t: 'profile', name: 'Anne' }, 11)), ctx(GUARDIAN));
  check('and with a name', f.names[a] === 'Anne');

  const kept = JSON.stringify(f.seqs);
  F.prune(f, both, toHex(GUARDIAN), NOW);
  check('pruning keeps the numbers of the families\' devices', JSON.stringify(f.seqs) === kept && Object.keys(f.seqs).length === 2);
  F.prune(f, [both[0]], toHex(GUARDIAN), NOW);
  check('and forgets another family\'s', Object.keys(f.seqs).join() === `${toHex(circle)}/${toHex(id(11))}` && Object.keys(f.profileSeqs).length === 1);

  // What a page before this one kept: phones numbered over all their families then, and go on from there in each.
  const old = F.emptyFamily();
  old.seqs[toHex(id(11))] = '40';
  old.seen[a] = { ts: NOW - 5000, lat: 1, lon: 1, acc: 5, device: toHex(id(11)) };
  old.status[a] = { ts: NOW - 5000, mode: 'sharing', flags: ['sharing'], honest: true, device: toHex(id(11)), seq: '41' };
  F.deliver(old, there(d(ADULT, 11, loc(NOW - 4000, 2), 39)), ctx(GUARDIAN));
  F.deliver(old, there(d(ADULT, 11, hb(NOW - 4000, 'paused'), 38)), ctx(GUARDIAN));
  check('an older envelope is still older than what an older page kept', old.seen[a].lat === 1 && old.status[a].mode === 'sharing');
  F.deliver(old, there(d(ADULT, 11, loc(NOW - 6000, 3), 42)), ctx(GUARDIAN));
  F.deliver(old, d(ADULT, 11, hb(NOW - 6000, 'paused'), 42), ctx(GUARDIAN));
  check('and a later one later', old.seen[a].lat === 3 && old.status[a].mode === 'paused');
}

// Drive reports and teen alerts (§8.2).
{
  const report = { t: 'evt', k: 'drive_end', ts: NOW, start: NOW - 1_800_000, dist: 12_000, top: 2_500, brakes: 1, accels: 0, phone: 30 };
  const teenAlerts = rules({ speed_alert_kmh: 100, phone_use_alerts: 1 });
  const f = F.emptyFamily();
  F.deliver(f, d(TEEN, 21, report), ctx(OTHER, state(teenAlerts)));
  F.deliver(f, d(TEEN, 21, { t: 'evt', k: 'speed', ts: NOW, spd: 3_500, limit: 100 }), ctx(OTHER, state(teenAlerts)));
  check('someone who isn\'t the teen\'s guardian keeps nothing of the teen\'s driving', !f.drives[toHex(TEEN)] && f.events.length === 0);
  F.deliver(f, d(TEEN, 21, report), ctx(GUARDIAN, state(teenAlerts)));
  F.deliver(f, d(TEEN, 21, { t: 'evt', k: 'speed', ts: NOW, spd: 3_500, limit: 100 }), ctx(GUARDIAN, state(teenAlerts)));
  F.deliver(f, d(TEEN, 21, { t: 'evt', k: 'phone_use', ts: NOW, dur: 12, as: 'passenger' }), ctx(GUARDIAN, state(teenAlerts)));
  check('a guardian keeps the report', f.drives[toHex(TEEN)]?.length === 1 && f.drives[toHex(TEEN)][0].dist === 12_000);
  check('and the alerts', f.events.filter(e => e.k === 'speed' || e.k === 'phone_use').length === 2 && f.events[0].as === 'passenger');
  const g = F.emptyFamily();
  F.deliver(g, d(TEEN, 21, { t: 'evt', k: 'speed', ts: NOW, spd: 3_500, limit: 100 }), ctx(GUARDIAN, state(rules())));
  check('a speed alert the teen\'s rules don\'t turn on is ignored', g.events.length === 0);
  F.deliver(g, d(ADULT, 11, { t: 'evt', k: 'speed', ts: NOW, spd: 3_500, limit: 100 }), ctx(GUARDIAN));
  check('so is one from an adult', g.events.length === 0);
  F.deliver(g, d(ADULT, 11, { ...report, start: NOW - 2 * DAY }), ctx(GUARDIAN));
  F.deliver(g, d(ADULT, 11, { ...report, top: 10_001 }), ctx(GUARDIAN));
  F.deliver(g, d(ADULT, 11, { ...report, phone: 1801 }), ctx(GUARDIAN));
  check('a report out of range is ignored, the drive_end kept', !g.drives[toHex(ADULT)] && g.events.length === 3);
  F.deliver(g, d(ADULT, 11, report), ctx(GUARDIAN));
  F.deliver(g, d(ADULT, 11, { ...report, ts: NOW + 60_000, as: 'passenger' }), ctx(GUARDIAN));
  check('a later report of the same drive replaces the earlier', g.drives[toHex(ADULT)].length === 1 && g.drives[toHex(ADULT)][0].as === 'passenger');
}

// A guardian checks a teen's paused heartbeat (§8.4).
{
  const hb = (ts, mode) => ({ t: 'hb', ts, flags: [mode, 'saver'] });
  const f = F.emptyFamily();
  F.deliver(f, d(TEEN, 21, hb(NOW, 'paused')), ctx(GUARDIAN));
  check('a pause nobody approved is flagged', f.status[toHex(TEEN)].honest === false && f.events[0]?.k === 'tamper');
  const pauses = new Map([['aa', { kind: 1, start: BigInt(NOW - 1000), end: BigInt(NOW + 1000) }]]);
  F.deliver(f, d(TEEN, 21, hb(NOW + 1, 'paused')), ctx(GUARDIAN, state(rules(), pauses), NOW + 1));
  check('an approved one is not', f.status[toHex(TEEN)].honest === true && f.events.length === 1);
  F.deliver(f, d(TEEN, 21, hb(NOW + 2, 'approx')), ctx(GUARDIAN, state(rules(), pauses), NOW + 2));
  check('a pause of the other kind doesn\'t allow approximate', f.status[toHex(TEEN)].honest === false);
  const g = F.emptyFamily();
  F.deliver(g, d(TEEN, 21, hb(NOW, 'paused')), ctx(OTHER));
  check('someone who isn\'t a guardian takes it as it comes', g.status[toHex(TEEN)].honest === true && g.events.length === 0);
  F.deliver(g, d(TEEN, 21, { t: 'hb', ts: NOW + 5, flags: ['paused', 'sharing'] }), ctx(OTHER));
  check('a heartbeat with two modes is ignored', g.status[toHex(TEEN)].ts === NOW);
}

// Schedule windows, in the rules' zone.
{
  // 2026-11-02 16:00 UTC is a Monday, 21:30 in Kolkata, which keeps no daylight time.
  const r = rules({ tz: 'Asia/Kolkata', schedule: [{ kind: 1, days: 0b0000001, start_min: 21 * 60, end_min: 22 * 60 }] });
  check('open on a Monday evening in Kolkata', F.windowOpen(r, 1, NOW));
  check('not for the other kind', !F.windowOpen(r, 2, NOW));
  check('closed an hour later', !F.windowOpen(r, 1, NOW + 3_600_000));
  check('closed on Tuesday', !F.windowOpen(r, 1, NOW + DAY));
  check('a zone nobody knows opens nothing', !F.windowOpen({ ...r, tz: 'Nowhere/Never' }, 1, NOW));
}

// Times that lie ahead (§8.2): one far ahead, from a tablet that isn't its owner's any more, holds nothing back.
{
  const f = F.emptyFamily();
  const a = toHex(ADULT), far = Number.MAX_SAFE_INTEGER;
  const at = (now, device, payload, sentAt = now) => F.deliver(f, d(ADULT, device, payload, undefined, sentAt), ctx(GUARDIAN, state(), now));
  const pos = { lat: 1, lon: 1, acc: 5 };
  const mine = { lat: 492_000_000, lon: 1, acc: 5 };
  const shown = now => F.people(f, [state()], toHex(GUARDIAN), now).find(p => p.account === a);
  at(NOW, 12, { t: 'sos', ts: far, state: 'cancel', ...pos });
  at(NOW, 12, { t: 'loc', ts: far, ...pos, prec: 'exact' });
  at(NOW, 12, { t: 'hb', ts: far, flags: ['paused'] });
  check('a time far ahead counts as when it was sent', f.seen[a].ts === NOW && f.heard[a] === NOW && f.status[a].ts === NOW);
  let now = NOW + 30 * DAY;
  at(now, 11, { t: 'loc', ts: now, ...mine, prec: 'exact' });
  at(now, 11, { t: 'hb', ts: now, flags: ['sharing'] });
  check('the person\'s own phone is heard', f.seen[a].lat === mine.lat && f.status[a].mode === 'sharing');
  at(now + 1000, 11, { t: 'sos', ts: now + 1000, state: 'start', ...mine });
  check('and so is its SOS', shown(now + 1000).sos?.lat === mine.lat);
  now += DAY;
  at(now, 12, { t: 'sos', ts: far, state: 'start', ...pos });
  at(now + 5000, 11, { t: 'sos', ts: now + 5000, state: 'cancel', ...pos });
  check('an SOS dated far ahead ends', shown(now + 5000).sos === null && f.events[0].k === 'sos_end');

  // A clock 20 seconds ahead, start and end opened in the same millisecond.
  now += DAY;
  at(now, 11, { t: 'sos', ts: now + 14_000, state: 'start', ...mine }, now + 14_000);
  at(now, 11, { t: 'sos', ts: now + 19_000, state: 'cancel', ...mine }, now + 19_000);
  check('an end opened with its start ends it', shown(now).sos === null);
  // Again within a minute, with a position from before the end, and then an update that was sealed late.
  at(now + 40_000, 11, { t: 'sos', ts: now - 5000, state: 'start', ...mine, note: 'Help' });
  check('a second SOS counts, whatever its position\'s time', shown(now + 40_000).sos?.at === now + 40_000 && f.events[0].k === 'sos');
  at(now + 50_000, 11, { t: 'sos', ts: now + 50_000, state: 'update', ...mine });
  check('an update keeps its note', shown(now + 50_000).sos?.note === 'Help' && f.events[0].k === 'sos' && f.events[0].ts === now + 40_000);
  check('it is over 12 hours after its last message', shown(now + 50_000 + 12 * 3_600_000).sos === null);
  at(now + 60_000, 11, { t: 'sos', ts: now + 60_000, state: 'cancel', ...mine });
  at(now + 60_010, 11, { t: 'sos', ts: now + 59_990, state: 'update', ...mine });
  check('an update with a position from before the end doesn\'t start it again', shown(now + 60_010).sos === null);
  F.deliver(f, d(ADULT, 11, { t: 'sos', ts: now + 55_000, state: 'start', ...mine }, 1, now + 55_000), ctx(GUARDIAN, state(), now + 70_000));
  check('nor does a start sent before the end that arrives after it', shown(now + 70_000).sos === null);
  at(now + 80_000, 12, { t: 'sos', ts: now, state: 'start', ...mine });
  check('one from another device after the end does', shown(now + 80_000).sos !== null);

  // A phone whose clock was put right goes on from an earlier time.
  const g = F.emptyFamily();
  F.deliver(g, d(ADULT, 11, { t: 'loc', ts: NOW, ...pos, prec: 'exact' }), ctx(GUARDIAN));
  F.deliver(g, d(ADULT, 11, { t: 'loc', ts: NOW - 50_000, ...mine, prec: 'exact' }), ctx(GUARDIAN));
  check('what a phone sent later counts, whatever its time', g.seen[a].lat === mine.lat);
  F.deliver(g, d(ADULT, 12, { t: 'loc', ts: NOW - 55_000, ...pos, prec: 'exact' }), ctx(GUARDIAN));
  check('between two devices the later time does', g.seen[a].lat === mine.lat);

  // Two reports of one drive, from a clock ahead of this browser's: lowered by different amounts, they are still one drive.
  for (const s of [30_000, 40_000]) {
    F.deliver(g, d(ADULT, 11, { t: 'evt', k: 'drive_end', ts: NOW + 20_000, start: NOW - 600_000, dist: 100 }, undefined, NOW + s), ctx(GUARDIAN, state(), NOW));
  }
  check('a drive goes by its start as sent', g.drives[a].length === 1 && g.drives[a][0].ts - g.drives[a][0].start === 620_000);
}

// Times kept from a page that took any (§8.4): up to a day ahead they count as now, and further ahead they are forgotten.
{
  const f = F.emptyFamily();
  const a = toHex(ADULT), t = toHex(TEEN), far = NOW + 400 * DAY, hour = 3_600_000;
  f.seen = { [a]: { ts: NOW + hour, lat: 1, lon: 1 }, [t]: { ts: far, lat: 1, lon: 1 } };
  f.heard = { [a]: NOW + hour, [t]: far };
  f.sos = { [a]: { ts: NOW + hour, lat: 1, lon: 1 }, [t]: { ts: far, lat: 1, lon: 1 } };
  f.stopped = { [a]: NOW + hour, [t]: far };
  f.walks = { [a]: { id: 'w', ts: NOW + hour, until: NOW + 3 * hour } };
  f.drives = { [a]: [{ start: NOW, ts: NOW + hour }, { start: far - hour, ts: far }] };
  f.events = [{ id: 2, ts: far, account: a, k: 'arrive' }, { id: 1, ts: NOW + hour, account: a, k: 'arrive' }];
  F.putRight(f, NOW, NOW);
  check('kept times up to a day ahead count as now', f.seen[a].ts === NOW && f.heard[a] === NOW && f.sos[a].ts === NOW && f.stopped[a].ts === NOW);
  check('what goes with them moves as far', f.walks[a].until === NOW + 2 * hour && f.drives[a].length === 1 && f.drives[a][0].start === NOW - hour);
  check('and further ahead they are forgotten', ![f.seen, f.heard, f.sos, f.stopped].some(m => t in m) && f.events.length === 1);
  check('an SOS kept without its envelope ends', !!F.sosOn(f, a, NOW));
  F.deliver(f, d(ADULT, 11, { t: 'sos', ts: NOW + 1000, state: 'cancel', lat: 1, lon: 1, acc: 1 }), ctx(GUARDIAN));
  check('as it should', !F.sosOn(f, a, NOW + 1000) && f.events[0].k === 'sos_end');
  // A server that went back a month: the computer's own clock says these times aren't ahead.
  const g = F.emptyFamily();
  g.seen = { [a]: { ts: NOW, lat: 1, lon: 1 } };
  g.history = { [a]: [[NOW - 1000, 1, 1, 1, 0]] };
  F.putRight(g, NOW - 30 * DAY, NOW);
  check('a clock set back a month empties nothing', !!g.seen[a] && g.history[a].length === 1);
}

// Places, walks, SOS and check-ins.
{
  const f = F.emptyFamily();
  const pid = b64uEncode(new Uint8Array(8).fill(7));
  F.placeObject(f, circle, { t: 'place', id: pid, creator: b64uEncode(ADULT), n: 'x', name: 'Home\u0007', lat: 1, lon: 2, r: 150 });
  check('a place is kept, without control characters', f.places[toHex(circle)][toHex(new Uint8Array(8).fill(7))].name === 'Home');
  F.deliver(f, d(ADULT, 11, { t: 'evt', k: 'arrive', ts: NOW, place: pid }), ctx(GUARDIAN));
  F.placeObject(f, circle, { t: 'place', id: pid, creator: b64uEncode(ADULT), n: 'x', name: '\u202EHo\nme\u2028\u2066', lat: 1, lon: 2, r: 150 });
  check('nor line breaks, nor what turns the writing direction', f.places[toHex(circle)][toHex(new Uint8Array(8).fill(7))].name === 'Home');
  check('nor does a family\'s name keep them', F.familyName({ name: 'Smi\u200Fth\u2029s' }) === 'Smiths' && F.familyName({ name: '\u202E' }) === null);
  check('an arrival names the place', F.placeName(f, f.events[0].family, f.events[0].place) === 'Home');
  F.placeObject(f, circle, { t: 'place', id: pid, del: true });
  check('a deletion deletes it', Object.keys(f.places[toHex(circle)]).length === 0);

  F.deliver(f, d(ADULT, 11, { t: 'walk', id: 'w1', ts: NOW, state: 'start', until: NOW + 13 * 3_600_000 }), ctx(GUARDIAN));
  check('a walk too long is ignored', !f.walks[toHex(ADULT)]);
  F.deliver(f, d(ADULT, 11, { t: 'walk', id: 'w1', ts: NOW, state: 'start', until: NOW + 1_800_000 }), ctx(GUARDIAN));
  check('a walk is followed', f.walks[toHex(ADULT)]?.until === NOW + 1_800_000);
  check('and is late once until passes', !F.walkLate(f.walks[toHex(ADULT)], NOW) && F.walkLate(f.walks[toHex(ADULT)], NOW + 1_800_001));
  F.deliver(f, d(ADULT, 11, { t: 'walk', id: 'w2', ts: NOW + 1, state: 'end' }), ctx(GUARDIAN));
  check('another walk\'s end leaves it', !!f.walks[toHex(ADULT)]);
  F.deliver(f, d(ADULT, 11, { t: 'walk', id: 'w1', ts: NOW + 2, state: 'end' }), ctx(GUARDIAN));
  check('its own ends it', !f.walks[toHex(ADULT)]);
  F.deliver(f, d(ADULT, 11, { t: 'walk', id: 'w1', ts: NOW + 3, state: 'start', until: NOW + 1_800_000 }), ctx(GUARDIAN));
  check('and a start that comes after its end begins it no more', !f.walks[toHex(ADULT)]);
  F.deliver(f, d(ADULT, 11, { t: 'walk', id: 'w2', ts: NOW + 3, state: 'start', until: NOW + 1_800_000 }), ctx(GUARDIAN));
  check('nor another walk whose end came first', !f.walks[toHex(ADULT)]);
  F.deliver(f, d(ADULT, 11, { t: 'walk', id: 'w3', ts: NOW - 14 * 3_600_000, state: 'start', until: NOW - 13 * 3_600_000 }), ctx(GUARDIAN));
  check('nor one that was over 13 hours ago', !f.walks[toHex(ADULT)]);
  // Nobody ended it: the page lets go of it 12 hours after its end, as the phones do.
  F.deliver(f, d(ADULT, 11, { t: 'walk', id: 'w4', ts: NOW + 4, state: 'start', until: NOW + 1_800_000 }), ctx(GUARDIAN));
  const until = NOW + 1_800_000, half = 12 * 3_600_000;
  const shown = now => F.people(f, [state()], toHex(GUARDIAN), now).find(p => p.account === toHex(ADULT)).walk;
  check('a walk nobody ended shows, late, for 12 hours', shown(until + half)?.id === 'w4' && F.walkLate(shown(until + half), until + half));
  check('and then no more', shown(until + half + 1) === null);
  F.prune(f, [state()], toHex(GUARDIAN), until + half);
  check('it is kept until then', !!f.walks[toHex(ADULT)]);
  F.prune(f, [state()], toHex(GUARDIAN), until + half + 1);
  check('and no longer', !f.walks[toHex(ADULT)]);
  const starts = () => f.events.filter(e => e.k === 'walk_start').length;
  const before = starts();
  for (const ts of [NOW + 4, NOW + 5]) F.deliver(f, d(ADULT, 11, { t: 'walk', id: 'w4', ts, state: 'start', until: NOW + 1_800_000 }), ctx(GUARDIAN));
  check('a walk told of twice is one', !!f.walks[toHex(ADULT)] && starts() === before + 1);

  const arrivals = () => f.events.filter(e => e.k === 'arrive').length;
  const one = arrivals();
  for (let i = 0; i < 2; i++) F.deliver(f, d(ADULT, 11, { t: 'evt', k: 'arrive', ts: NOW + 50, place: pid }), ctx(GUARDIAN));
  check('an arrival that comes twice is shown once', arrivals() === one + 1);
  F.deliver(f, d(ADULT, 11, { t: 'evt', k: 'arrive', ts: NOW + 60, place: pid }), ctx(GUARDIAN));
  check('and another one too', arrivals() === one + 2);

  F.deliver(f, d(OTHER, 41, { t: 'sos', ts: NOW, state: 'start', lat: 1, lon: 1, acc: 5, cause: 'meteor' }), ctx(GUARDIAN));
  check('an SOS with a cause nobody knows is an ordinary SOS', f.sos[toHex(OTHER)]?.cause === null);
  F.deliver(f, d(OTHER, 41, { t: 'sos', ts: NOW + 1, state: 'update', lat: 2, lon: 2, acc: 5, cause: 'crash' }), ctx(GUARDIAN));
  check('updated', f.sos[toHex(OTHER)].lat === 2 && f.sos[toHex(OTHER)].cause === 'crash');
  F.deliver(f, d(OTHER, 41, { t: 'sos', ts: NOW + 2, state: 'cancel' }), ctx(GUARDIAN));
  check('and ended', !F.sosOn(f, toHex(OTHER), NOW + 2) && f.events[0].k === 'sos_end');
  F.deliver(f, d(OTHER, 41, { t: 'sos', ts: NOW + 3, state: 'start' }), ctx(GUARDIAN));
  check('an SOS from a phone that doesn\'t know where it is', F.sosOn(f, toHex(OTHER), NOW + 3)?.lat === null && f.events[0].k === 'sos');
  F.deliver(f, d(OTHER, 41, { t: 'sos', ts: NOW + 4, state: 'update', lat: 3, lon: 3, acc: 5 }), ctx(GUARDIAN));
  F.deliver(f, d(OTHER, 41, { t: 'sos', ts: NOW + 5, state: 'update', lat: 3 }), ctx(GUARDIAN));
  check('and the last place it knew stays, with its time', f.sos[toHex(OTHER)].lat === 3 && f.sos[toHex(OTHER)].ts === NOW + 4 && f.sos[toHex(OTHER)].at === NOW + 5);
  F.deliver(f, d(OTHER, 41, { t: 'sos', ts: NOW + 6, state: 'cancel' }), ctx(GUARDIAN));
  F.deliver(f, d(OTHER, 41, { t: 'profile', name: '  Sam  ', color: '#AABBCC', devices: { [b64uEncode(id(41))]: 'Sam\'s phone', [b64uEncode(id(11))]: 'Not Sam\'s' } }), ctx(GUARDIAN));
  check('a profile names the person', f.names[toHex(OTHER)] === 'Sam' && f.colors[toHex(OTHER)] === '#aabbcc');
  check('and only their own phones', f.deviceNames[toHex(id(41))] === 'Sam\'s phone' && !f.deviceNames[toHex(id(11))]);
}

// history_days: a teen's rules shorten what is kept of them, and of everyone on a teen's own devices.
{
  const f = F.emptyFamily();
  const st = state(rules({ history_days: 2 }));
  for (const [acc, dv] of [[ADULT, 11], [TEEN, 21]]) {
    for (let i = 4; i >= 0; i--) F.deliver(f, d(acc, dv, { t: 'loc', ts: NOW - i * DAY, lat: i, lon: i, acc: 5, prec: 'exact' }, 100 - i), ctx(GUARDIAN, st));
  }
  F.prune(f, [st], toHex(GUARDIAN), NOW);
  check('a teen\'s history is cut to their history_days', f.history[toHex(TEEN)].length === 3);
  check('an adult\'s is cut to this browser\'s days', f.history[toHex(ADULT)].length === 5);
  check('a teen\'s own browser keeps nobody\'s longer', F.keepDays([st], toHex(ADULT), toHex(TEEN)) === 2);
  const gone = { ...st, members: new Map([...st.members].filter(([k]) => k !== toHex(ADULT))) };
  F.prune(f, [gone], toHex(GUARDIAN), NOW);
  check('someone who left is forgotten', !f.history[toHex(ADULT)] && !f.seen[toHex(ADULT)]);
}

// The list of people.
{
  const f = F.emptyFamily();
  f.names[toHex(OTHER)] = 'Ann';
  f.names[toHex(GUARDIAN)] = 'Zed';
  const list = F.people(f, [state()], toHex(GUARDIAN));
  check('this browser\'s person first, then by name', list[0].account === toHex(GUARDIAN) && list[0].me && list[1].name === 'Ann');
  check('a teen is marked', list.find(p => p.account === toHex(TEEN)).teen);
}

// What a phone says of itself (§8.2, §8.4): a simulated position, sharing turned off until it
// shares again, and a teen gone quiet for their guardian only.
{
  const f = F.emptyFamily();
  const t = toHex(TEEN);
  F.deliver(f, d(TEEN, 21, { t: 'loc', ts: NOW - 120 * 60_000, lat: 1, lon: 1, acc: 5, prec: 'exact', mock: true }, 1), ctx(GUARDIAN));
  check('a simulated position is marked', f.seen[t].mock === true);
  F.deliver(f, d(TEEN, 21, { t: 'evt', k: 'stopped', ts: NOW - 110 * 60_000 }, 2), ctx(GUARDIAN));
  check('sharing turned off is kept', f.stopped[t].ts === NOW - 110 * 60_000);
  let list = F.people(f, [state()], toHex(GUARDIAN), NOW);
  const teen = list.find(p => p.account === t);
  check('a teen quiet past their silence time, for their guardian', teen.quiet === 60 && teen.stopped === NOW - 110 * 60_000);
  check('not for someone else', F.people(f, [state()], toHex(OTHER), NOW).find(p => p.account === t).quiet === null);
  F.deliver(f, d(TEEN, 21, { t: 'hb', ts: NOW - 1000, flags: ['sharing', 'loc_off'] }, 3), ctx(GUARDIAN));
  list = F.people(f, [state()], toHex(GUARDIAN), NOW);
  check('a heartbeat since: sharing again, and not quiet', !f.stopped[t] && list.find(p => p.account === t).quiet === null);
  check('with its flags', f.status[t].flags.includes('loc_off'));
  F.deliver(f, d(TEEN, 21, { t: 'evt', k: 'stopped', ts: NOW }, 4), ctx(GUARDIAN));
  F.deliver(f, d(TEEN, 21, { t: 'evt', k: 'resume', ts: NOW + 1000 }, 5), ctx(GUARDIAN));
  check('turned on again', !f.stopped[t]);
  // A family stored before these existed has none of them.
  const old = F.emptyFamily();
  delete old.stopped;
  F.deliver(old, d(TEEN, 21, { t: 'evt', k: 'stopped', ts: NOW }, 1), ctx(GUARDIAN));
  F.prune(old, [state()], toHex(GUARDIAN), NOW);
  check('an older record takes it', old.stopped[t].ts === NOW);
}

// A `downgraded` refusal (§7.6) names its sender once a day for each sender device in each family, and
// keeps nothing of what the envelope held.
{
  const sender = { accountId: OTHER, deviceId: id(41), kind: 1 };
  const refusal = (over = {}) => ({ what: 'envelope', circleId: circle, error: 'downgraded', sender, ...over });
  const f = F.emptyFamily();
  check('shown the first time', F.downgraded(f, refusal(), NOW) === true && f.events.length === 1);
  const e = f.events[0];
  check('it names the person, the device and its kind', e.k === 'downgraded' && e.account === toHex(OTHER) && e.device === toHex(id(41)) && e.kind === 1
    && e.family === toHex(circle) && e.ts === NOW);
  check('and nothing else: no position, no message', Object.keys(e).sort().join() === 'account,device,family,id,k,kind,ts');
  check('not again within the day', F.downgraded(f, refusal(), NOW + DAY - 1) === false && f.events.length === 1);
  const reloaded = structuredClone(f);   // IndexedDB keeps a structured clone
  check('nor after a reload', F.downgraded(reloaded, refusal(), NOW + 1000) === false && reloaded.events.length === 1);
  check('another device of theirs is another notice', F.downgraded(f, refusal({ sender: { ...sender, deviceId: id(42) } }), NOW + 1000) === true && f.events.length === 2);
  check('and so is the same device in another family', F.downgraded(f, refusal({ circleId: id(8) }), NOW + 2000) === true && f.events.length === 3);
  check('a day later it is shown again', F.downgraded(f, refusal(), NOW + DAY) === true && f.events.length === 4);
  check('and then not again', F.downgraded(f, refusal(), NOW + DAY + 1) === false);
  // Noticed by another's copy, beside a sound one of this browser's: the same notice, under the same limit, with whom it was for.
  const others = { circleId: circle, sender, receivers: [{ accountId: ADULT, deviceId: id(11), kind: 1 }, { accountId: OTHER, deviceId: id(42), kind: 2 }] };
  check('another\'s copy: not within the day of its own', F.downgraded(f, others, NOW + DAY + 2) === false);
  const g2 = F.emptyFamily();
  check('another\'s copy: shown, with whom it was for', F.downgraded(g2, others, NOW) === true && g2.events[0].k === 'downgraded'
    && g2.events[0].device === toHex(id(41)) && JSON.stringify(g2.events[0].to) === JSON.stringify([{ account: toHex(ADULT), kind: 1 }, { account: toHex(OTHER), kind: 2 }]));
  check('another\'s copy: and nothing else', Object.keys(g2.events[0]).sort().join() === 'account,device,family,id,k,kind,to,ts');
  check('another\'s copy: its own refusal is then no news within the day', F.downgraded(g2, refusal(), NOW + 1) === false && g2.events.length === 1);
  // A clock that was moved far ahead can't silence it: a stamp more than a day away is forgotten.
  const ahead = F.emptyFamily();
  F.downgraded(ahead, refusal(), NOW + 30 * DAY);
  check('a stamp from far in the future doesn\'t hold it back', F.downgraded(ahead, refusal(), NOW) === true);
  // A family stored before this existed has no record of it.
  const old = F.emptyFamily();
  delete old.downgradedAt;
  check('an older record takes it', F.downgraded(old, refusal(), NOW) === true && Object.keys(old.downgradedAt).length === 1);
  // Pruning forgets the old stamps, and the events of someone who left.
  const st = state();
  F.prune(f, [st], toHex(GUARDIAN), NOW + 2 * DAY);
  check('pruning forgets stamps older than a day', Object.keys(f.downgradedAt).length === 0);
  const g = F.emptyFamily();
  F.downgraded(g, refusal(), NOW);
  F.prune(g, [{ ...st, members: new Map([...st.members].filter(([k]) => k !== toHex(OTHER))) }], toHex(GUARDIAN), NOW);
  check('someone who left: their notice goes', g.events.length === 0);
}

// A device that goes by the family as it was (§7.6) is named once a day for each family, and one that
// leaves others out (§7.2) once for each of them.
{
  const sender = { accountId: OTHER, deviceId: id(41), kind: 1 };
  const mine = { accountId: ADULT, deviceId: id(11), kind: 1 }, teens = { accountId: TEEN, deviceId: id(21), kind: 1 };
  const missed = (over = {}) => ({ circleId: circle, sender, goes: 1, misses: [mine], ...over });
  const f = F.emptyFamily();
  check('unheard: shown the first time', F.unheard(f, missed(), NOW, NOW) === true && f.events.length === 1);
  const e = f.events[0];
  check('unheard: whose device, how many it still sends to, and whom it misses', e.k === 'unheard' && e.account === toHex(OTHER) && e.device === toHex(id(41))
    && e.kind === 1 && e.goes === 1 && JSON.stringify(e.misses) === JSON.stringify([{ account: toHex(ADULT), kind: 1 }]));
  check('unheard: and nothing else', Object.keys(e).sort().join() === 'account,device,family,goes,id,k,kind,misses,ts');
  check('unheard: not again within the day, nor after a reload', F.unheard(f, missed(), NOW, NOW + DAY - 1) === false && F.unheard(structuredClone(f), missed(), NOW, NOW + 1) === false);
  check('unheard: another family is another notice', F.unheard(f, missed({ circleId: id(8) }), NOW, NOW) === true);
  check('unheard: a `downgraded` one of the same device has its own limit', F.downgraded(f, { circleId: circle, sender }, NOW) === true && f.events.length === 3);
  check('unheard: whatever the server\'s time says', F.unheard(f, missed(), NOW + 40 * DAY, NOW + 1) === false && F.unheard(f, missed(), NOW - 40 * DAY, NOW + 1) === false);
  check('unheard: a day later it is shown again', F.unheard(f, missed(), NOW, NOW + DAY) === true && f.events.length === 4);

  // Messages that fail by the device's own doing: shown after five within a day, each counted once, and then once a day.
  const u = F.emptyFamily();
  delete u.unreadable;
  delete u.unreadableAt;
  const noise = (family, seq, wall) => F.unreadable(family, { circleId: circle, sender, seq: BigInt(seq) }, NOW, wall);
  check('unreadable: four say nothing, however often one of them comes', [1, 2, 3, 4, 4, 4, 4].every(seq => noise(u, seq, NOW) === false) && u.events.length === 0);
  const later = structuredClone(u);
  check('unreadable: the fifth within the day is shown, after a reload too', noise(later, 5, NOW + DAY - 1) === true && later.events[0].k === 'unreadable'
    && Object.keys(later.events[0]).sort().join() === 'account,device,family,id,k,kind,ts');
  check('unreadable: not again within the day', [6, 7, 8, 9, 10, 11].every(seq => noise(later, seq, NOW + DAY) === false));
  check('unreadable: and after it, only for five more', [12, 13, 14, 15].every(seq => noise(later, seq, NOW + 2 * DAY) === false) && noise(later, 16, NOW + 2 * DAY) === true);
  check('unreadable: a day later the first four count no more', noise(u, 5, NOW + DAY) === false && Object.keys(Object.values(u.unreadable)[0]).join() === '5');
  check('unreadable: in the banner', F.bannerNotices(later, NOW).every(x => x.k === 'unreadable') && F.bannerNotices(later, NOW).length === 2);
  F.prune(later, [state()], toHex(GUARDIAN), NOW);
  check('unreadable: kept while the device is in the family', Object.keys(later.unreadableAt).length === 1);
  F.prune(later, [{ ...state(), members: new Map([...state().members].filter(([k]) => k !== toHex(OTHER))) }], toHex(GUARDIAN), NOW);
  check('unreadable: forgotten with it', Object.keys(later.unreadableAt).length === 0);

  const g = F.emptyFamily();
  delete g.unheardAt;
  delete g.leftOut;   // a family stored before these existed
  const out = (...devices) => ({ circleId: circle, sender, devices });
  check('left out: shown the first time', F.leftOut(g, out(mine), NOW) === true && g.events[0].k === 'left_out' && g.events[0].misses.length === 1);
  check('left out: not again, however long it goes on', F.leftOut(g, out(mine), NOW + 30 * DAY) === false && g.events.length === 1);
  check('left out: one more is news', F.leftOut(g, out(mine, teens), NOW) === true && g.events[0].misses.length === 2);
  check('left out: and an older record takes the other', F.unheard(g, missed(), NOW, NOW + 1) === true);
  check('banner: both are in it', F.bannerNotices(g, NOW + 2).map(x => x.k).join() === 'unheard,left_out,left_out');
  F.prune(g, [state()], toHex(GUARDIAN), NOW);
  check('left out: kept while both are in the family', g.leftOut.length === 2);
  F.prune(g, [{ ...state(), members: new Map([...state().members].filter(([k]) => k !== toHex(ADULT))) }], toHex(GUARDIAN), NOW);
  check('left out: forgotten with the one who was', g.leftOut.length === 1);
}

// A phone that linked this browser with suite 0x0001 though both had X-Wing keys (§10.3) is named once
// for each family; the banner keeps it and the `downgraded` refusals for a day.
{
  const sender = { accountId: ADULT, deviceId: id(11), kind: 1 };
  const linked = (over = {}) => ({ circleId: circle, sender, ...over });
  const f = F.emptyFamily();
  check('linked: shown the first time', F.linkedClassical(f, linked(), NOW) === true && f.events.length === 1);
  const e = f.events[0];
  check('linked: it names the person, the device and its kind', e.k === 'linked_classical' && e.account === toHex(ADULT) && e.device === toHex(id(11))
    && e.kind === 1 && e.family === toHex(circle) && e.ts === NOW);
  check('linked: and nothing else', Object.keys(e).sort().join() === 'account,device,family,id,k,kind,ts');
  check('linked: not again, a reload after the phone was told included',
    F.linkedClassical(f, linked(), NOW + 5 * DAY) === false && F.linkedClassical(structuredClone(f), linked(), NOW + 5 * DAY) === false && f.events.length === 1);
  check('linked: the same phone in another family is another notice', F.linkedClassical(f, linked({ circleId: id(8) }), NOW) === true && f.events.length === 2);
  check('linked: another phone is another notice', F.linkedClassical(f, linked({ sender: { ...sender, deviceId: id(12) } }), NOW) === true && f.events.length === 3);

  const g = F.emptyFamily();
  F.deliver(g, d(OTHER, 41, { t: 'hb', ts: NOW, mode: 'sharing', flags: 0, bat: 50, chg: false, honest: true }), ctx(GUARDIAN));
  check('banner: nothing yet', F.bannerNotices(g, NOW).length === 0);
  F.downgraded(g, { circleId: circle, sender: { accountId: OTHER, deviceId: id(41), kind: 1 } }, NOW);
  F.linkedClassical(g, linked(), NOW + 1000);
  const kinds = at => F.bannerNotices(g, at).map(x => x.k).join();
  check('banner: both, newest first', kinds(NOW + 2000) === 'linked_classical,downgraded');
  check('banner: still there a day less a second on', kinds(NOW + DAY - 1) === 'linked_classical,downgraded');
  check('banner: gone a day on, though the events tab still has them', kinds(NOW + DAY + 1000) === '' && g.events.length === 2);
  check('banner: an event dated far ahead of the clock isn\'t held up', kinds(NOW - 30 * DAY) === '');
  g.events.unshift({ id: 99, ts: NOW, family: toHex(circle), account: toHex(ADULT), k: 'arrive', place: 'x' });
  check('banner: other events aren\'t notices', kinds(NOW + 2000) === 'linked_classical,downgraded');
}

// Whether the families require post-quantum encryption (option bit 3), and who has a device that can't use it yet.
{
  const withKeys = (st, options, ...unready) => {
    const members = new Map([...st.members].map(([k, m]) => [k, { ...m, devices: new Map([...m.devices].map(([dk, dv]) => [dk,
      { ...dv, bundle: {}, pq_pub: unready.includes(k) ? new Uint8Array(0) : new Uint8Array(1216) }])) }]));
    return { ...st, members, options };
  };
  const everyone = withKeys(state(), 0);
  check('every device can use it, bit 3 clear: none, waiting for nobody', JSON.stringify(F.postQuantumFamily([everyone])) === '{"required":"none","waitsFor":[]}');
  const older = withKeys(state(), 0, toHex(OTHER));
  const w = F.postQuantumFamily([older]);
  check('one person without it: none, and who', w.required === 'none' && w.waitsFor.join() === toHex(OTHER));
  check('bit 3 set: required', F.postQuantumFamily([withKeys(state(), 8)]).required === 'all');
  check('bit 3 among other bits', F.postQuantumFamily([withKeys(state(), 1 | 8)]).required === 'all' && F.postQuantumFamily([withKeys(state(), 1 | 4)]).required === 'none');
  check('one family of two requires it: some', F.postQuantumFamily([withKeys(state(), 8), withKeys(state(), 0)]).required === 'some');
  check('a recovery kit has no key to want', F.postQuantumFamily([{ ...everyone, members: new Map([...everyone.members].map(([k, m]) => [k,
    { ...m, devices: new Map([...m.devices, ['kit', { device_id: id(99), kind: 5, bundle: null, pq_pub: null }]]) }])) }]).waitsFor.length === 0);
}

// The words about it (§16.7): true with or without a day for older devices, which this browser can't see.
{
  const name = a => (a === 'me' ? 'you' : 'Sam');
  const none = F.postQuantumFamilyWords({ required: 'none', waitsFor: [] }, name);
  check('every device can use it: the row says not yet', none[0] === 'Not yet');
  check('every device can use it: soon, unless a day was given', none[1].includes('will require it soon') && none[1].includes('If an admin let older devices in, it waits until a day after that'));
  const waits = F.postQuantumFamilyWords({ required: 'none', waitsFor: ['me', 'sam'] }, name);
  check('names those whose devices keep it from being required', waits[1].includes('you, Sam'));
  check('with one such device the family is as strong as today\'s encryption', waits[1].includes('what your family shares is only as strong as today\'s encryption'));
  check('anyone can add another while one stays', waits[1].includes('anyone in your family can add another device that can\'t use it'));
  check('it never promises the family will require it soon with one in', !waits[1].includes('soon'));
  check('required in all: yes', F.postQuantumFamilyWords({ required: 'all', waitsFor: [] }, name)[0] === 'Yes');
  check('required in some: says so', F.postQuantumFamilyWords({ required: 'some', waitsFor: [] }, name)[1].startsWith('Required in some'));
  const some = F.postQuantumFamilyWords({ required: 'some', waitsFor: ['sam'] }, name)[1];
  check('required in some: who keeps the others from it, and what that costs them', some.includes('Not yet in the others') && some.includes('Sam') && some.includes('only as strong as today\'s encryption'));
  // How an older browser gets in: for a day, which an admin can end sooner and such a device makes longer.
  const DAY_WORDS = 'for a day, unless an admin requires it again sooner, and for as long as such a device stays';
  check('an older browser: a day, less if an admin ends it, and as long as such a device stays', F.OLDER_BROWSER.includes(DAY_WORDS));
  check('an older browser: not just a day, nor at least a day', !F.OLDER_BROWSER.replace(DAY_WORDS, '').includes('for a day') && !F.OLDER_BROWSER.includes('at least a day'));
}

if (failed) process.exit(1);
console.log('family.mjs: ok');
