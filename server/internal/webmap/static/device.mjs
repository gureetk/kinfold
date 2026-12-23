// SPDX-License-Identifier: AGPL-3.0-or-later

// The web map as one of a person's devices, of kind web (PROTOCOL.md §6.3, §10). It makes its
// own keys, non-extractable WebCrypto keys that never leave this browser; a phone adds it to the
// person's account by scanning the code it shows (direction 2), and gives it the epoch secrets
// of the families that allow web devices, never the identity key. From then on it logs in,
// verifies each family's log, and opens what is sent to it. It can change nothing in a family:
// the protocol lets a web device publish its own new key and remove itself, and nothing else.
//
// Every protocol check is kinfold.mjs's, the independent implementation in reference/js that the
// vectors hold to the spec. This file only moves bytes between it, the server and the page.

import * as K from './kinfold.mjs';
import * as PQ from './pq.mjs';

const DAY = 86_400_000;
/** §4.5: a new bundle every 7 days, each valid for 14. */
export const RENEW_EVERY = 7 * DAY;
export const BUNDLE_LIFE = 14 * DAY;
/**
 * The features this browser's bundle advertises (§16.7): `presence`, since kinfold.mjs knows
 * presence devices. A family can let Home Assistant in only once every device says so (§4.7).
 */
export const FEATURES = 0x00000004;
/** A bundle starts an hour back, so that a server whose clock is a little behind still takes it. */
const BUNDLE_BACKDATE = 3_600_000;
/** §4.5: an old private key is kept until every envelope wrapped to it has expired. */
export const KEEP_RETIRED = 32 * DAY;
/** Direction 2's code lives at most 300 seconds (§10.1); this leaves room for clocks that differ. */
export const LINK_LIFE = 240_000;
/** A browser that isn't opened for this long removes itself from the families when it next is. */
export const IDLE_LIMIT = 30 * DAY;
/** How long a session is used before it ends: a new one is made a minute early. */
const SESSION_MARGIN = 60_000;
/**
 * The records kept to be tried again, per family (§7.6), the oldest going first: so many, and so
 * many of one sending device, which so can't push out the others'.
 */
export const MAX_PENDING = 512;
export const MAX_PENDING_OF_SENDER = 64;
/** The wait after the first failure, which doubles with each: for a log that couldn't be fetched, and for a page that couldn't act on a payload. */
const FIRST_WAIT = { log: 5_000, hand_over: 60_000 };
/** The longest a timer waits here; what is due later is looked at again then. */
const LONGEST_TIMER = DAY;
/** The time to live of what this device sends: a refresh_req matters for a day. */
const TTL_S = 86_400;
/** How long one call may take, answer and all: longer than the server holds a long poll, 25 seconds. Without an end, one that hangs would hold up everything that waits for it. */
export const CALL_LIMIT = 60_000;
/** How soon what came in is saved, all that came meanwhile with it. */
const SAVE_AFTER = 2_000;
/** The time of last use is saved at most this often: IDLE_LIMIT counts in days. */
const TOUCH_EVERY = 3_600_000;
/**
 * A family that the server has said for this long, by its own clock, that it doesn't have is
 * forgotten: a device that was removed can read of its removal for 30 days and gets that answer
 * from then on (API.md §6). So does every device of a family that the server has lost, and there
 * the phones put it back.
 */
export const MISSING_LIMIT = 30 * DAY;
/** A refresh_req is sent again at most this often. */
const ASK_EVERY = 10 * 60_000;

const enc = new TextEncoder();
const dec = new TextDecoder();
const b64 = K.b64uEncode;
const hex = K.toHex;

export class DeviceError extends Error {
  /** kind says what a family's log has against it (WebDevice.sync), where the error is about one. */
  constructor(message, kind = null) {
    super(message);
    this.kind = kind;
  }
}

/** An envelope by its sender and seq (§7.6 step 9), read from a delivery record's header; '' for one too short to have them. */
const sentAs = record => (record.length < 52 ? '' : hex(record.slice(28, 52)));

/** Whether a kept record is due by the browser's clock: for one whose log or secret has come, now; for one held for a secret, not before that. */
function dueIn(p, now) {
  if (p.ready) return 0;
  if (p.why === 'held') return Infinity;
  const wait = FIRST_WAIT[p.why] * 2 ** Math.min(p.tries - 1, 20);
  return now < p.triedAt ? 0 : Math.max(0, p.triedAt + wait - now); // the clock was set back since: it is over
}

/** A device in a family's log as the page names it: who, which device and what kind. */
const senderOf = ({ member, device }) => ({ accountId: member.account_id, deviceId: device.device_id, kind: device.kind });

/**
 * The phone added this browser, but the browser couldn't keep its keys: saving them failed, or
 * they didn't read back. The family has a device nobody holds until the phone removes it.
 */
export class NotSavedError extends DeviceError {
  constructor() { super('this browser couldn\'t save its keys'); }
}

/** The server deregistered this browser at login, after 31 days unused (API.md §5). */
export class IdleError extends DeviceError {
  constructor() { super('it wasn\'t used for 31 days, so the server ended it'); }
}

/** An answer outside 2xx (API.md §2). */
export class ApiError extends Error {
  constructor(status, code, message, body = {}, retryAfter = null) {
    super(message || code);
    this.status = status;
    this.code = code;
    this.body = body;
    this.retryAfter = retryAfter;
  }
}

/**
 * Trusted time (§8.4): the server's clock as last heard, carried forward by the page's own
 * monotonic clock. Before the server is heard from, the later of the wall clock and the last
 * server time this browser kept.
 *
 * It follows the server both ways, forward and back, which a phone's doesn't: whoever runs the
 * server also writes this page's code, so a bound here would keep nothing from them, and a clock
 * that only went forward would stay ahead for good after one wrong answer.
 */
export class TrustedClock {
  constructor(floor = 0) {
    this.server = null;
    this.mono = 0;
    this.floor = floor;
  }

  observe(t) {
    this.server = t;
    this.mono = performance.now();
  }

  get heard() { return this.server !== null; }

  now() {
    if (this.server !== null) return Math.round(this.server + (performance.now() - this.mono));
    return Math.max(Date.now(), this.floor);
  }
}

/**
 * The server's API as the page reaches it: through kinfold-web, under `base` (/api). `fetch`
 * and `WebSocket` are the browser's, or Node's in tests, where `headers` stands in for the ones
 * a browser adds itself, such as Origin.
 */
export class Api {
  constructor(base, { fetch: f, WebSocket: W, clock, headers = {} } = {}) {
    this.base = base.replace(/\/$/, '');
    this.fetch = f ?? globalThis.fetch.bind(globalThis);
    this.WebSocket = W ?? globalThis.WebSocket;
    this.clock = clock ?? new TrustedClock();
    this.headers = headers;
    this.token = null;
    this.tokenEnds = 0;
  }

  /** One call: { status, headers, bytes }, or ApiError. `body` is bytes or JSON. */
  async call(method, path, { body, auth = true } = {}) {
    const headers = { ...this.headers };
    if (path.startsWith('/v1/')) headers['Kinfold-Api'] = '1';
    if (auth && this.token) headers.Authorization = 'Bearer ' + this.token;
    let sent;
    if (body instanceof Uint8Array) {
      headers['Content-Type'] = 'application/octet-stream';
      sent = body;
    } else if (body !== undefined) {
      headers['Content-Type'] = 'application/json';
      sent = JSON.stringify(body);
    }
    const res = await this.fetch(this.base + path, { method, headers, body: sent, cache: 'no-store', credentials: 'omit', redirect: 'error', signal: AbortSignal.timeout(CALL_LIMIT) });
    // Not from a 503: it is what a server answers while its clock isn't synchronized, and one that
    // hasn't been updated says its wrong time with it (API.md §2).
    const t = res.status === 503 ? 0 : Number(res.headers.get('Kinfold-Time'));
    if (Number.isSafeInteger(t) && t > 0) this.clock.observe(t);
    const bytes = new Uint8Array(await res.arrayBuffer());
    if (!res.ok) {
      let j = {};
      try { j = JSON.parse(dec.decode(bytes)); } catch { /* not JSON */ }
      throw new ApiError(res.status, j.error ?? `http_${res.status}`, j.message ?? '', j, res.headers.get('Retry-After'));
    }
    return { status: res.status, headers: res.headers, bytes };
  }

  async json(method, path, opts) {
    const r = await this.call(method, path, opts);
    return r.bytes.length ? JSON.parse(dec.decode(r.bytes)) : null;
  }

  /** The stream's address: the page's own host, over ws: or wss: as the page is served. */
  streamUrl(since) {
    const base = new URL(this.base + '/v1/stream', globalThis.location?.href ?? this.base);
    base.protocol = base.protocol === 'https:' ? 'wss:' : 'ws:';
    if (since) base.searchParams.set('since', since);
    return base.toString();
  }
}

/** A body of frames: a u32 length, then that many bytes, repeated (API.md §1). */
export function unframe(bytes) {
  const out = [];
  let i = 0;
  while (i < bytes.length) {
    if (bytes.length - i < 4) throw new DeviceError('a frame is cut short');
    const n = ((bytes[i] << 24) >>> 0) + (bytes[i + 1] << 16) + (bytes[i + 2] << 8) + bytes[i + 3];
    i += 4;
    if (n > bytes.length - i) throw new DeviceError('a frame is cut short');
    out.push(bytes.slice(i, i + n));
    i += n;
  }
  return out;
}

/** Runs calls one after another, so that two never change the device's state at once. */
class Queue {
  constructor() { this.tail = Promise.resolve(); }
  run(fn) {
    const r = this.tail.then(fn);
    this.tail = r.catch(() => {});
    return r;
  }
}

/** The server's identity (§13.1), believed on first use: the phone that scans the code checks it. */
async function serverInfo(api) {
  const d = await api.json('GET', '/.well-known/kinfold', { auth: false });
  let info;
  try {
    info = K.parseServerInfo(K.b64uDecode(d.server_info));
  } catch {
    throw new DeviceError('the server\'s identity document is malformed');
  }
  if (!await K.verify(info.server_key, 'server-info', info.signed, info.sig)) throw new DeviceError('the server\'s identity isn\'t signed by its key');
  if (d.api && !(d.api.min <= 1 && 1 <= d.api.max)) throw new DeviceError('this web map is too old for the server');
  return { info, discovery: d };
}

// ---------------------------------------------------------------------------
// Linking: the new device's side of direction 2 (§10.2, §10.3)
// ---------------------------------------------------------------------------

/**
 * One attempt at becoming a device: start() makes the mailbox and the code to show; offer()
 * waits for a phone to scan it; request() makes this browser's keys and shows the six digits;
 * finish() waits for the phone's confirmation and keeps the keys.
 */
export class Linking {
  constructor(api, store, fields) {
    Object.assign(this, fields);
    this.api = api;
    this.store = store;
    this.xwing = PQ;
  }

  /** Makes the mailbox, without a session, and the code to show. 'off' when the server allows no web devices. */
  static async start(api, store) {
    const { info, discovery } = await serverInfo(api);
    if (!(discovery.features ?? []).includes('web_devices')) throw new DeviceError('off');
    const secret = K.randomBytes(16);
    const linkId = await K.linkId(secret);
    const expiresAt = api.clock.now() + LINK_LIFE;
    await api.call('POST', '/v1/links', { body: { link_id: b64(linkId), direction: 2, expires_at: expiresAt }, auth: false });
    const code = K.linkCodeText(K.serializeLink({
      direction: 2, server_url: info.server_url, server_key: info.server_key, secret, expires_at: BigInt(expiresAt),
    }));
    return new Linking(api, store, { serverUrl: info.server_url, serverKey: info.server_key, secret, linkId, expiresAt, code });
  }

  get expired() { return this.api.clock.now() >= this.expiresAt; }

  /** What a slot holds, waiting for it until the code expires; null once it has. */
  async slot(name, signal) {
    while (!this.expired) {
      if (signal?.aborted) return null;
      const r = await this.api.call('GET', `/v1/links/${b64(this.linkId)}/${name}?wait=25`, { auth: false });
      if (r.status === 200 && r.bytes.length) return r.bytes;
    }
    return null;
  }

  /** Waits for a phone to scan the code: true once it has offered its account. */
  async offer(signal) {
    const bytes = await this.slot('offer', signal);
    if (!bytes) return false;
    const m = await K.openLinkMessage(bytes, this.secret);
    if (m.msg_type !== K.LINK_OFFER) throw new DeviceError('the phone\'s offer is malformed');
    this.account = K.parseOffer(m.plaintext);
    return true;
  }

  /**
   * Makes this browser's keys, commits to its request, takes the phone's nonce and posts the
   * request: the six digits both screens show, or null if the code expired first. The bundle
   * has an X-Wing key if this browser has X-Wing, it passes the self-test, and the record that
   * keeps the key reads back from the store and opens a fresh round trip (§4.4).
   */
  async request(name, signal) {
    const now = this.api.clock.now();
    this.dsk = await K.generateSigningKey();
    this.dek = await K.generateDecryptionKey();
    this.notBefore = Math.max(0, now - BUNDLE_BACKDATE);
    this.name = name;
    const deviceId = await K.deviceIdOf(this.dsk.pub);
    const pq = await this.xwing.newXWingKey(null, deviceId, this.dek.pub);
    this.rec = await this.record(deviceId, pq);
    this.pqKey = pq ? await keptXWing(this.xwing, this.store, this.rec) : null;
    if (pq && !this.pqKey) this.rec = await this.record(deviceId, null);
    const body = K.concat(this.dsk.pub, K.u8(K.KIND.WEB), this.rec.bundle, K.vec16(enc.encode(name)));
    const rNew = K.randomBytes(32);
    const put = async (slot, type, pt) =>
      this.api.call('PUT', `/v1/links/${b64(this.linkId)}/${slot}`, { body: await K.sealLinkMessage(this.secret, type, pt), auth: false });
    await put('commit', K.LINK_COMMIT, await K.linkCommit(this.linkId, rNew, body));
    const nonce = await this.slot('nonce', signal);
    if (!nonce) return null;
    const m = await K.openLinkMessage(nonce, this.secret);
    if (m.msg_type !== K.LINK_NONCE || m.plaintext.length !== 32) throw new DeviceError('the phone\'s answer is malformed');
    await put('request', K.LINK_REQUEST, K.concat(rNew, body));
    return K.linkCode(this.linkId, m.plaintext, rNew, body);
  }

  /**
   * The device record this browser will keep, with pq, a new X-Wing key from newXWingKey, or
   * without one; finish() adds what the phone's response gives.
   */
  async record(deviceId, pq) {
    const bundle = await K.buildKeyBundle(this.dsk, {
      account_id: this.account.account_id, dek_pub: this.dek.pub, pq_pub: pq?.pub ?? new Uint8Array(0),
      not_before: BigInt(this.notBefore), not_after: BigInt(this.notBefore + BUNDLE_LIFE), features: FEATURES,
    });
    return {
      format: 1, serverUrl: this.serverUrl, serverKey: this.serverKey, accountId: this.account.account_id, ikPub: this.account.ik_pub,
      deviceId, cert: null, dsk: this.dsk, deks: [await decryptionKey(this.dek, pq)], sealingKey: pq?.sealingKey ?? null,
      bundle, notBefore: this.notBefore, name: this.name,
    };
  }

  /**
   * Waits for the phone's response and keeps what it gives: the new device, or null if the code
   * expired first. NotSavedError once the response checked out but the browser couldn't keep it.
   */
  async finish(signal) {
    const bytes = await this.slot('response', signal);
    if (!bytes) return null;
    const me = { dsk_pub: this.dsk.pub, device_kind: K.KIND.WEB, dek: { ...this.dek, pq: this.pqKey ?? undefined } };
    const r = await K.openLinkResponse(bytes, this.secret, me, this.account);
    if (!r.ok) throw new DeviceError('the phone\'s response doesn\'t check out: ' + r.failures.join(', '));
    if (r.payload.ik !== undefined || r.payload.chain !== undefined) throw new DeviceError('the phone sent an identity key, which a browser never takes');
    const circles = [];
    for (const c of r.payload.circles) {
      const id = K.b64uDecode(c.id);
      if (id.length !== 16 || !Array.isArray(c.epochs)) throw new DeviceError('the phone\'s response is malformed');
      const secrets = new Map();
      c.epochs.forEach((s, i) => {
        const b = typeof s === 'string' ? K.b64uDecode(s) : null;
        if (b?.length === 32) secrets.set(i, b);
      });
      circles.push({ id, secrets });
    }
    const now = this.api.clock.now();
    const rec = { ...this.rec, cert: r.cert.raw, linkedAt: now, usedAt: now, serverTime: now };
    // §10.3: suite 0x0001 though this request's bundle had an X-Wing key. Only the log tells whether
    // the phone should have used X-Wing, so the record keeps who answered until the first sync.
    if (r.suite === K.SUITE && K.hasPq(K.parseKeyBundle(this.rec.bundle))) rec.linkedBy = hex(r.sender);
    // From here the phone has added this browser to its families. If it can't keep what it was
    // given, nothing of it stays here, and the page says so: the phone wasn't late.
    try {
      await this.store.clear();
      await this.store.put('device', rec);
      for (const c of circles) await this.store.put('circle:' + hex(c.id), newCircle(c.id, c.secrets));
      // The page opens it, once it listens for what the device receives.
      const d = await WebDevice.load(this.api, this.store, this.xwing);
      if (d && (!this.pqKey || d.pqKeys.has(rec.deks[0].keyId) && !d.pqUnproven)) return d;
    } catch { /* below */ }
    await this.store.clear().catch(() => {});
    throw new NotSavedError();
  }
}

/** The store keeps a record under this key only while keptXWing reads it back. */
const PROBE = 'probe';

/**
 * §4.4, the self-test's last step on the X-Wing key as this browser keeps it. rec is a device
 * record whose newest decryption key has a new X-Wing key: it is written to the store under PROBE,
 * read back and deleted, and the key opened from the record as read back must open a fresh round
 * trip. That key, as { key }, or null: the browser then publishes no X-Wing key and stays
 * classical. Writing the record itself catches whatever in it the browser can't keep, as Chromium
 * couldn't keep a record that held a non-extractable X-Wing CryptoKey and read back null.
 */
async function keptXWing(xwing, store, rec) {
  const mine = rec.deks.at(-1);
  let back;
  try {
    await store.put(PROBE, rec);
    back = await store.get(PROBE);
  } catch {
    return null;
  } finally {
    await store.delete(PROBE).catch(() => {});
  }
  const kept = back?.deks?.at(-1);
  if (!back?.sealingKey || kept?.keyId !== mine.keyId || !kept.pq || !K.bytesEqual(kept.pq.pub, mine.pq.pub)) return null;
  return xwing.keptXWingKey(back.sealingKey, kept.pq, mine.pq.pub, rec.deviceId, K.fromHex(mine.keyId));
}

/**
 * One of this device's private keys as the record keeps it: the X25519 key, a CryptoKey, and, if
 * its bundle has one, the X-Wing key's public half and its seed, sealed under the record's
 * sealingKey (pq.mjs); the key ID covers both halves (§4.4). The record never holds an X-Wing
 * CryptoKey: the device opens each one when it loads (WebDevice.pqKeys).
 */
async function decryptionKey(dek, pq) {
  return {
    keyId: hex(await K.keyIdOf(dek.pub, pq?.pub)), key: dek.key, pub: dek.pub,
    pq: pq ? { pub: pq.pub, nonce: pq.nonce, sealed: pq.sealed } : null, retiredAt: null,
  };
}

/**
 * Whether the store holds something but no device record it can read: a record that reads back
 * as nothing, as Chromium read back one that held an X-Wing CryptoKey, with what the device kept
 * beside it. Without the device's keys none of it can be used.
 */
export async function holdsLostDevice(store) {
  return (await store.keys()).some(k => k !== PROBE) && !await store.get('device');
}

/**
 * Deletes the record keptXWing leaves behind if the page closed while it was writing, which is
 * no device and no sign of one. The page calls it when it starts, before it looks at the store.
 */
export async function dropStrayProbe(store) {
  await store.delete(PROBE).catch(() => {});
}

/**
 * This browser's post-quantum encryption, for the page to show (§4.4): 'on' when its bundle has
 * an X-Wing key and inLog says every family's verified log holds that bundle, since until then
 * senders still seal to the key the log has; 'lost' when it had a key and can no longer make
 * one, so it can't renew its key; otherwise 'unsupported' when the browser has no X-Wing,
 * 'failed' when its X-Wing failed the self-test, and 'starting' when it can and its X-Wing key
 * hasn't reached its families yet.
 */
export function postQuantumState(hasPq, status, lost, inLog = true) {
  if (lost) return 'lost';
  if (hasPq) return inLog ? 'on' : 'starting';
  return status === 'ready' ? 'starting' : status;
}

/**
 * How long a browser whose X-Wing key hasn't reached its families goes on saying 'starting' before
 * the page says that the server may be refusing it: a day by the browser's own clock, which no
 * server sets.
 */
export const PQ_STALL = DAY;

function newCircle(id, secrets = new Map()) {
  return {
    id, state: K.emptyState(), secrets, objects: new Map(), objectsCursor: null, seq: 0, pending: [], heldObjects: [],
    removed: false, askedAt: 0,
    // Device ID hex -> { seq, at }: when, by this browser's own clock, the entry that first gave each
    // device an X-Wing key first stood in its verified log of the family (§7.6).
    pqRecords: new Map(),
    // The seq of each entry that changed who receives the family's envelopes -> when, by the same clock,
    // it first stood in that log (§7.6).
    changesSeen: new Map(),
    trouble: null,   // why its last fetch of the log failed (WebDevice.sync), or null
    missingSince: null,  // since when, by the server's clock, it has said each time that it doesn't have the family (MISSING_LIMIT)
    behind: null,    // when, by the same clock, the server first served less of the log than this browser verified (§6.7)
    hidden: [],      // { head, device, account, kind }: heads that a device named and the server doesn't show (§7.7)
    letThrough: [],  // such heads, once the person has compared with whoever named them
  };
}

/** How long the server may serve less of a family's log than this browser verified before the page says so (§6.7): a day. */
export const BEHIND_TELL = DAY;
/** The most hidden heads kept for one device (§7.7): a server that shows one of its heads has shown those before it. */
const MAX_HIDDEN = 8;

/**
 * What the page says stands between this browser and c's log, at wall by the browser's own clock:
 * { k: 'hidden', devices } for a change that members' devices know of and the server doesn't show
 * (§7.7); { k: 'branched' } for another history than the one verified (§6.7); 'broken' for a log that
 * doesn't check out, and 'newer' for one that only a newer page can read; 'behind' for one that has been
 * shorter than the one verified for more than a day; 'missing' while the server says it doesn't have the
 * family; and 'failed' while the last fetch got no answer.
 */
export function troublesOf(c, wall) {
  const out = [];
  if (c.hidden?.length) {
    const devices = new Map(c.hidden.map(({ device, account, kind }) => [device, { device, account, kind }]));
    out.push({ k: 'hidden', devices: [...devices.values()] });
  }
  if (c.behind && wall - c.behind > BEHIND_TELL) out.push({ k: 'behind' });
  if (c.trouble) out.push({ k: c.trouble });
  return out;
}

/**
 * A family's record as this version keeps it. An older one kept the envelopes held for a secret
 * apart, as they came, in held.
 */
function current(c, now) {
  if (Array.isArray(c.pending)) return c;
  const { held, ...rest } = c;
  const pending = (held ?? []).map(record => ({ record, key: sentAs(record), why: 'held', tries: 0, triedAt: 0, ready: false, passedAt: now }));
  return { ...rest, pending: within(pending) };
}

/**
 * The replay record as this version keeps it, each key naming its family. An older one left the
 * family out: phones numbered over all of theirs then, so what it holds counts in each of families.
 */
function withFamilies(replay, families) {
  const all = new Map();
  for (const [key, v] of replay) {
    if (key.split(':').length === 3) all.set(key, v);
    else for (const family of families) all.set(`${family}:${key}`, v);
  }
  return all;
}

/** pending within the limits, once for each envelope, the oldest going first. */
function within(pending) {
  const kept = [], bySender = new Map(), seen = new Set();
  for (const p of [...pending].reverse()) {
    const sender = p.key.slice(0, 32), n = bySender.get(sender) ?? 0;
    if (seen.has(p.key) || kept.length >= MAX_PENDING || n >= MAX_PENDING_OF_SENDER) continue;
    seen.add(p.key);
    bySender.set(sender, n + 1);
    kept.push(p);
  }
  return kept.reverse();
}

/**
 * A family this browser is no longer in: what it keeps of it is that, and nothing of the family's
 * own, neither its log nor its secrets nor its places. missing: that no log said so, but the server
 * has long not had the family (MISSING_LIMIT), which the page says until it is told not to (dismiss).
 */
function leave(c, missing = false) {
  Object.assign(c, newCircle(c.id), { removed: true, missing });
}

// ---------------------------------------------------------------------------
// The device
// ---------------------------------------------------------------------------

/**
 * A linked browser. Listeners: onDelivery({ circleId, payload, sender, kind, seq, sentAt,
 * receivedAt }) for every payload that passed every check of §7.6; onObject({ circleId, objectId,
 * payload, author }) for every stored object accepted (§8.7); onChange() whenever a family's log,
 * this device or its stream changed; onAlert(push) for a silence alert (§14.2); onRefused(what);
 * onUnreadable({ circleId, sender, seq }) after the onRefused of an envelope that failed by its sender's
 * own doing (§7.6): the page counts them, each seq once;
 * onDowngraded({ circleId, sender, receivers }) before the onDelivery of an envelope whose copies for
 * other devices the sender should have sealed with post-quantum encryption and didn't (§7.6);
 * onUnheard({ circleId, sender, goes, misses }) before that of an envelope whose sender goes by the
 * family as it was before a change that this browser has known for more than a day (§7.6): goes is how
 * many devices it sent to that the log no longer holds, misses those of the log that it didn't;
 * onLeftOut({ circleId, sender, devices }) before that of one that names everyone but devices (§7.2);
 * onLinkedClassical({ circleId, sender }) once, when the first sync shows that the phone that linked
 * this browser had an X-Wing key and answered with suite 0x0001 (§10.3).
 */
export class WebDevice {
  constructor(api, store, rec) {
    this.api = api;
    this.store = store;
    this.rec = rec;
    this.circles = new Map();
    this.queue = new Queue();
    this.replay = new Map();
    this.cursor = null;
    /** What changed since it was last saved (commit): circles, and whether the replay record and the cursor did. */
    this.unsaved = { circles: new Set(), replay: false, cursor: false };
    /** What the page keeps of what the device gives it (keep.mjs), which is saved with the device's own. */
    this.page = null;
    /** The save going on, if any, and the one that waits for it to end. */
    this.saving = Promise.resolve();
    this.nextSave = null;
    this.saveTimer = null;
    /** Set once a record could be neither handled nor kept, as when the disk is full: the cursor stays until the inbox is read again. */
    this.missed = false;
    /**
     * The envelopes being handled now, by their keys in the replay record, so that a log fetched for
     * one doesn't start on it again, and none is saved as taken before the page has it.
     */
    this.handling = new Set();
    /** The next try after a catch-up that failed, and how long it waits (catchUpLater). */
    this.catchUpTimer = null;
    this.catchUpWait = 0;
    this.listeners = { onDelivery() {}, onObject() {}, onChange() {}, onAlert() {}, onRefused() {}, onUnreadable() {}, onDowngraded() {}, onUnheard() {}, onLeftOut() {}, onLinkedClassical() {} };
    this.stream = null;
    this.streamState = 'closed';
    this.xwing = PQ;
    /** The X-Wing keys of rec.deks by key ID, each { key }, opened from their sealed seeds (pq.mjs). */
    this.pqKeys = new Map();
    /** Set while the current X-Wing key opens but didn't open a fresh secret sealed to it as the page loaded (§4.4): renewKey replaces it at once. */
    this.pqUnproven = false;
    /** This browser's post-quantum encryption, once renewKey has looked: see postQuantumState. */
    this.postQuantum = null;
    /** What renewKey last found of X-Wing here, { status, lost }, which refreshPostQuantum judges the logs by. */
    this.pqVerdict = null;
    if (rec.serverTime) api.clock.floor = Math.max(api.clock.floor, rec.serverTime);
  }

  /** The device this browser holds, or null when it holds none. xwing is pq.mjs, or a stand-in in tests. */
  static async load(api, store, xwing = PQ) {
    const rec = await store.get('device');
    if (!rec) return null;
    const d = new WebDevice(api, store, rec);
    d.xwing = xwing;
    await d.openXWingKeys();
    for (const key of await store.keys('circle:')) {
      const c = await store.get(key);
      if (c) d.circles.set(hex(c.id), current(c, d.wallNow()));
    }
    d.replay = withFamilies((await store.get('replay')) ?? new Map(), [...d.circles.keys()]);
    d.cursor = (await store.get('cursor')) ?? null;
    return d;
  }

  /**
   * Opens the sealed X-Wing seed of each key the record keeps, once the self-test of §4.4 has run,
   * so that nothing is sealed or opened with X-Wing before it in any page. A seed that doesn't open
   * stays out of pqKeys: what is sealed to it doesn't open, and renewKey replaces it at once if it
   * is current. The current key also has to open a secret freshly sealed to it, as it did when it
   * was made: one that doesn't goes on opening what it can, until renewKey replaces it.
   */
  async openXWingKeys() {
    if (!this.rec.deks.some(k => k.pq)) return;
    await this.xwing.xwingStatus();
    for (const k of this.rec.deks) {
      if (!k.pq) continue;
      const keyId = K.fromHex(k.keyId);
      try {
        this.pqKeys.set(k.keyId, await this.xwing.openXWingKey(this.rec.sealingKey, k.pq, this.deviceId, keyId));
      } catch { continue; }
      if (k.retiredAt === null) this.pqUnproven = !await this.xwing.keptXWingKey(this.rec.sealingKey, k.pq, k.pq.pub, this.deviceId, keyId);
    }
  }

  get deviceId() { return this.rec.deviceId; }
  get accountId() { return this.rec.accountId; }
  get name() { return this.rec.name; }

  /**
   * Checks the server, logs in and catches up: every family's log and objects, then the inbox.
   * False, before logging in, if the browser went unused for IDLE_LIMIT by the server's clock,
   * which the computer's can't move: the page then removes it.
   */
  async open() {
    await this.checkServer();
    if (!this.api.clock.heard) throw new DeviceError('the server didn\'t say what time it is');
    if (this.idle) return false;
    await this.login();
    await this.catchUp();   // which leaves a family whose log can't be had to catchUpLater
    this.checkLinkedSuite();
    this.rec.usedAt = this.api.clock.now();
    await this.saveDevice();
    return true;
  }

  /**
   * §10.3, after the first sync of a browser that was linked with suite 0x0001 though its request's
   * bundle had an X-Wing key: if the phone that answered had an X-Wing key in a verified log when
   * it added this browser, it had lost support, and the family's secrets came under X25519 alone.
   * They have crossed by now, so the browser keeps them and tells its person, once. This browser's
   * own pq_seq is its ADD_DEVICE's seq, as its request's bundle had the key. The record names the
   * phone until this is settled, which takes the log of every family; the caller saves it.
   */
  checkLinkedSuite() {
    const phone = this.rec.linkedBy;
    if (!phone) return;
    let waits = false;
    for (const c of this.circles.values()) {
      if (c.removed) continue;
      if (c.state.empty) waits = true;
      const sender = K.findDevice(c.state, K.fromHex(phone));
      const mine = K.findDevice(c.state, this.deviceId)?.device;
      if (!sender || !K.hasPq(sender.device) || !K.hasPq(mine) || BigInt(sender.device.pq_seq) > BigInt(mine.pq_seq)) continue;
      delete this.rec.linkedBy;
      this.listeners.onLinkedClassical({ circleId: c.id, sender: senderOf(sender) });
      return;
    }
    if (!waits) delete this.rec.linkedBy;
  }

  /** §13.1: the server must still be the one the phone vouched for, at the same address. */
  async checkServer() {
    const { info } = await serverInfo(this.api);
    if (!K.bytesEqual(info.server_key, this.rec.serverKey) || info.server_url !== this.rec.serverUrl) {
      throw new DeviceError('the server isn\'t the one this browser was linked with');
    }
  }

  /** §13.2: signs the server's challenge only once the key it trusts has signed it. */
  async login() {
    const id = b64(this.deviceId);
    const ch = await this.api.json('POST', '/v1/auth/challenge', { body: { device_id: id }, auth: false });
    const challenge = K.b64uDecode(ch.challenge);
    if (!await K.verifyChallenge(this.rec.serverKey, challenge, this.deviceId, BigInt(ch.expires_at), K.b64uDecode(ch.challenge_sig))) {
      throw new DeviceError('the server\'s login challenge isn\'t signed by its key');
    }
    const sig = await K.signLogin(this.rec.dsk, this.rec.serverKey, challenge, this.deviceId);
    let s;
    try {
      s = await this.api.json('POST', '/v1/auth/session', { body: { device_id: id, challenge: ch.challenge, device_sig: b64(sig) }, auth: false });
    } catch (e) {
      if (e instanceof ApiError && e.code === 'device_idle') throw new IdleError();
      throw e;
    }
    this.api.token = s.token;
    this.api.tokenEnds = s.expires_at;
  }

  /** Runs call with a session: a new one first if it is about to end, and once more after a 401. */
  async authed(call) {
    if (!this.api.token || this.api.clock.now() + SESSION_MARGIN >= this.api.tokenEnds) await this.login();
    try {
      return await call();
    } catch (e) {
      if (!(e instanceof ApiError) || e.status !== 401) throw e;
      await this.login();
      return call();
    }
  }

  /**
   * Every family's log, then its objects; then what the inbox holds. A family that fails doesn't stop
   * the others, nor the inbox: what is wrong stays with the family (sync), for the page to say, and it
   * is tried again later. Only the inbox's failure, which is about no family, is thrown.
   */
  async catchUp() {
    let failed = false;
    try {
      await this.queue.run(async () => {
        for (const c of this.circles.values()) {
          if (c.removed) continue;
          try {
            await this.sync(c);
            await this.listObjects(c);
            await this.askForSecrets(c);
          } catch (e) {
            failed = true;
            await this.noteTrouble(c, e);
            this.listeners.onRefused({ what: 'catch_up', circleId: c.id, error: e.code ?? e.message });
          }
        }
      });
      await this.fetchInbox();
    } catch (e) {
      failed = true;
      throw e;
    } finally {
      this.catchUpLater(failed);
      this.listeners.onChange();
    }
  }

  /** A catch-up after the one that open() did, and what open() may have had to leave for it. */
  async catchUpAgain() {
    try {
      await this.catchUp();
      if (!this.rec.linkedBy || this.gone) return;
      this.checkLinkedSuite();
      await this.queue.run(() => this.saveDevice());
    } catch (e) {
      this.listeners.onRefused({ what: 'catch_up', error: e.message });
    }
  }

  /**
   * After a family's log or the inbox couldn't be had, has catchUpAgain run while the stream does:
   * after half a minute, then twice as long each time, an hour at most, until a catch-up works. A
   * new stream catches up anyway.
   */
  catchUpLater(failed) {
    if (!failed) {
      clearTimeout(this.catchUpTimer);
      this.catchUpTimer = null;
      this.catchUpWait = 0;
      return;
    }
    if (this.catchUpTimer || !this.stream || this.gone) return;
    this.catchUpWait = Math.min(this.catchUpWait * 2 || 30_000, 3_600_000);
    this.catchUpTimer = setTimeout(() => {
      this.catchUpTimer = null;
      this.catchUpAgain();
    }, this.catchUpWait);
    this.catchUpTimer.unref?.(); // Node would wait for it; a browser has no unref
  }

  // ---- logs ----

  /**
   * Fetches and verifies what c's log gained (§6.3), then tries again what waited for it. Under the
   * queue. What went wrong is kept with c until a fetch works (troublesOf).
   */
  async sync(c) {
    // Kept before this fetch, so the server had taken them, and the head each names: a log that
    // still lacks it after this is what the server chose to show (§7.7).
    const waiting = new Set((c.pending ?? []).filter(p => p.why === 'log').map(p => p.key));
    let changed;
    try {
      changed = await this.fetchLog(c);
    } catch (e) {
      await this.noteTrouble(c, e);
      throw e;
    }
    await this.noteTrouble(c, null);
    if (!c.removed) await this.nowReady(c, waiting);
    return changed;
  }

  /**
   * Keeps with c, across reloads, why its log couldn't be fetched: a DeviceError's kind, or 'failed'
   * for any other error; null once a fetch worked. A fetch that got no answer says nothing of the log,
   * so what the last one showed stands. It never throws: the page only says less then.
   */
  async noteTrouble(c, e) {
    if (c.removed) return;
    const had = c.trouble ?? null;
    const kind = e && ((e instanceof DeviceError && e.kind) || 'failed');
    if (e) this.catchUpLater(true);
    if (kind === had || (kind === 'failed' && had)) return;
    c.trouble = kind;
    await this.saveCircle(c).catch(() => {});
    this.listeners.onChange();
  }

  /**
   * Whether this browser has stopped sending to c, as the protocol asks: while the server's log is
   * another than the one it verified (§6.7), or lacks a head that a member's device named (§7.7). And
   * while the server doesn't have the family, since it wouldn't take it.
   */
  stoppedSending(c) { return c.trouble === 'branched' || c.trouble === 'missing' || !!c.hidden?.length; }

  /** Keeps head, which sender signed and the server doesn't show (§7.7), unless the person let it through. */
  async noteHidden(c, sender, head) {
    const h = hex(head), device = hex(sender.device.device_id);
    const all = c.hidden ?? [];
    if (c.state.hashes.has(h) || all.some(x => x.head === h) || c.letThrough?.includes(h)) return;
    const own = all.filter(x => x.device === device);
    const gone = new Set(own.slice(0, Math.max(0, own.length + 1 - MAX_HIDDEN)));
    c.hidden = [...all.filter(x => !gone.has(x)), { head: h, device, account: hex(sender.member.account_id), kind: sender.device.kind }];
    await this.saveOrMiss(c);
    this.listeners.onChange();
  }

  /** The person has compared the family with whoever named the hidden heads of c (§7.7): they count no more, and the browser sends again. */
  async letThrough(c) {
    await this.queue.run(async () => {
      c.letThrough = [...(c.letThrough ?? []), ...(c.hidden ?? []).map(x => x.head)].slice(-64);
      c.hidden = [];
      await this.saveCircle(c);
      await this.askForSecrets(c);
    });
    this.listeners.onChange();
  }

  /**
   * Drops the secrets that don't match c's log. The ones a linking phone sent come before the log does
   * (Linking.finish), and a wrong one that stayed would keep out the right one (takeSecrets), which
   * another phone sends once this browser asks for it (askForSecrets). True if there was one.
   */
  async dropWrongSecrets(c) {
    let dropped = false;
    for (const [epoch, secret] of [...c.secrets]) {
      const commit = c.state.commits?.get(epoch);
      if (!commit || K.bytesEqual(await K.epochCommit(epoch, secret), commit)) continue;
      c.secrets.delete(epoch);
      dropped = true;
    }
    return dropped;
  }

  async fetchLog(c) {
    let changed = false, noted = false;
    for (;;) {
      const after = c.state.empty ? '' : `?after=${c.state.seq}`;
      let r;
      try {
        r = await this.authed(() => this.api.call('GET', `/v1/circles/${b64(c.id)}/log${after}`));
      } catch (e) {
        if (!(e instanceof ApiError) || e.status !== 404) throw e;
        if (!this.missingTooLong(c)) throw new DeviceError('the server doesn\'t have this family', 'missing');
        leave(c, true);
        await this.saveCircle(c);
        return true;
      }
      if (c.missingSince != null) {
        c.missingSince = null;
        noted = true;
      }
      const frames = unframe(r.bytes);
      for (const raw of frames) {
        const before = c.state;
        const res = await K.processEntry(before, raw, { mode: 'client', secrets: c.secrets });
        if (res.result === 'fatal') {
          if (res.reason === 'bad_version' || res.reason === 'unknown_entry_type') {
            throw new DeviceError('this family needs a newer version of the web map', 'newer');
          }
          // An entry that doesn't follow the one this browser holds is of another history (§6.7).
          throw new DeviceError(`the family's log doesn't check out (${res.reason})`, res.reason === 'bad_prev_hash' ? 'branched' : 'broken');
        }
        c.state = res.state;
        await this.openEpochWrap(c, before, res);
        changed = true;
      }
      noted = this.noteTimes(c) || noted;
      const seq = BigInt(r.headers.get('Kinfold-Seq') ?? '-1');
      const head = r.headers.get('Kinfold-Head');
      if (c.state.seq >= seq) {
        if (c.state.seq === seq && head && !K.bytesEqual(K.b64uDecode(head), c.state.head)) {
          throw new DeviceError('the server shows another version of the family\'s log (§6.7)', 'branched');
        }
        // Shorter, and not the start of the one this browser verified: another history too.
        if (c.state.seq > seq && seq >= 0n && head && c.state.hashes.get(hex(K.b64uDecode(head))) !== seq) {
          throw new DeviceError('the server shows another version of the family\'s log (§6.7)', 'branched');
        }
        // Less than this browser verified (§6.7): it keeps its own, and the page says so after a day by the
        // browser's own clock. A time ahead of that clock, as after it was set back, starts from now.
        const behind = c.state.seq > seq ? Math.min(c.behind ?? Infinity, this.wallNow()) : null;
        noted = behind !== (c.behind ?? null) || noted;
        c.behind = behind;
        break;
      }
      if (!frames.length) throw new DeviceError('the server reports more of the log than it serves', 'broken');
    }
    // A head the server held back, now in the log, ends that trouble (§7.7).
    if (c.hidden?.some(x => c.state.hashes.has(x.head))) {
      c.hidden = c.hidden.filter(x => !c.state.hashes.has(x.head));
      noted = true;
    }
    if (await this.dropWrongSecrets(c)) noted = true;
    if (!K.findDevice(c.state, this.deviceId)) {
      // Removed, by a phone or by this browser itself: it read the log up to its removal.
      leave(c);
      await this.saveCircle(c);
      return true;
    }
    if (changed) {
      if (c.state.locked) c.state = await K.resumePrivate(c.state, c.secrets);
      await this.saveCircle(c);
      this.refreshPostQuantum();
    } else if (noted) {
      await this.saveCircle(c);
    }
    return changed;
  }

  /**
   * The server has just said that it doesn't have c. That is what a browser gets that was removed more
   * than 30 days ago, and what every device gets from a server restored from an old backup, or from
   * something else that answers at its address. So c keeps everything, its secrets too, until the
   * server has said nothing else for MISSING_LIMIT by its own clock; then this is true.
   */
  missingTooLong(c) {
    if (!this.api.clock.heard) return false;
    const now = this.api.clock.now();
    c.missingSince = Math.min(c.missingSince ?? now, now);
    return now - c.missingSince > MISSING_LIMIT;
  }

  /** The person has read that c was forgotten because the server didn't have it. */
  dismiss(c) {
    c.missing = false;
    return this.saveCircle(c);
  }

  /** This browser's own wall clock in ms, which no server sets (§7.6); a test replaces it. */
  wallNow() { return Date.now(); }

  /**
   * Notes the time, by this browser's own clock, at which each device's first X-Wing entry first stood
   * in c's verified log: one record for each device with an X-Wing key, for the entry at its pq_seq
   * (§7.6). A sender whose head lacked a key may still seal suite 0x0001 for a day after that entry,
   * and both of the times the log and the envelope give for that day are trusted times, which a server
   * moves: forward with any answer, and back by signing a time. The records and this clock are what
   * it can't move, and the day ends by them too (K.suiteRefusal).
   *
   * A record ahead of the clock is lowered to it: the clock was set back since. One for a device that
   * the log no longer shows with that entry is dropped. A family's record from before the others were
   * kept holds this browser's own alone, as pqSince, which is carried over. The caller saves c. True
   * if anything changed.
   */
  notePq(c) {
    const wall = this.wallNow();
    const had = c.pqRecords instanceof Map ? c.pqRecords : new Map();
    let changed = had !== c.pqRecords;
    if (c.pqSince) {
      if (!had.has(hex(this.deviceId))) had.set(hex(this.deviceId), c.pqSince);
      changed = true;
    }
    delete c.pqSince;
    const next = new Map();
    for (const d of K.activeDevices(c.state)) {
      if (!K.hasPq(d)) continue;
      const id = hex(d.device_id), seq = Number(d.pq_seq), kept = had.get(id);
      if (kept?.seq === seq && kept.at <= wall) next.set(id, kept);
      else {
        next.set(id, { seq, at: wall });
        changed = true;
      }
    }
    c.pqRecords = next;
    return changed || next.size !== had.size;
  }

  /**
   * Notes the time, by this browser's own clock, at which each entry that changed the set of receiving
   * devices first stood in c's verified log, by notePq's rules. A sender whose head is from before one
   * that has stood there for more than a day hasn't heard of it (§7.6). The caller saves c. True if
   * anything changed.
   */
  noteChanges(c) {
    const wall = this.wallNow();
    const had = c.changesSeen instanceof Map ? c.changesSeen : new Map();
    const next = new Map(K.receivingChanges(c.state).map(Number).map(seq => [seq, Math.min(had.get(seq) ?? wall, wall)]));
    const same = had === c.changesSeen && next.size === had.size && [...next].every(([seq, at]) => had.get(seq) === at);
    c.changesSeen = next;
    return !same;
  }

  /** Both kinds of this browser's own records for §7.6. The caller saves c. True if anything changed. */
  noteTimes(c) {
    const pq = this.notePq(c);
    return this.noteChanges(c) || pq;
  }

  /** §5.6: the secret of a new epoch, from this device's wrap in the entry that started it. */
  async openEpochWrap(c, before, res) {
    const e = res.entry;
    if (res.state.epoch === before.epoch || !res.body?.wraps?.length) return;
    const keys = this.keys();
    const opened = await K.openWrap(res.body.wraps, this.deviceId, keys,
      w => K.epochWrapInfo(e.circle_id, e.seq, e.prev_hash, e.epoch + 1, w.recipient_device_id, w.key_id, w.suite));
    if (opened.secret && K.bytesEqual(await K.epochCommit(res.state.epoch, opened.secret), res.state.commits.get(res.state.epoch))) {
      c.secrets.set(res.state.epoch, opened.secret);
    }
  }

  /** The epochs up to the current one whose secret this device lacks. */
  missingEpochs(c) {
    const out = [];
    for (let e = 0; e <= c.state.epoch && out.length < 256; e++) if (!c.secrets.has(e)) out.push(e);
    return out;
  }

  /** §8.5: asks the family's phones for the epoch secrets this device lacks, at most every ten minutes. */
  async askForSecrets(c) {
    if (c.removed || c.state.empty || this.stoppedSending(c)) return;
    const missing = this.missingEpochs(c);
    const now = this.api.clock.now();
    if (!missing.length || now - c.askedAt < ASK_EVERY) return;
    c.askedAt = now;
    await this.saveCircle(c);
    try {
      await this.send(c, { t: 'refresh_req', epochs: missing });
    } catch (e) {
      this.listeners.onRefused({ what: 'refresh_req', error: e.code ?? e.message });
    }
  }

  /** Seals payload as a circle envelope from this device (§7.5) and uploads it; once more after stale_head or bad_wraps. */
  async send(c, payload) {
    for (let attempt = 0; ; attempt++) {
      if (this.stoppedSending(c)) throw new DeviceError('this browser has stopped sending to the family (§7.7)');
      const recipients = K.receivingDevices(c.state).filter(d => !K.bytesEqual(d.device_id, this.deviceId));
      if (!recipients.length) return;
      c.seq += 1;
      await this.saveCircle(c); // a seq is used once it is stored (§7.5)
      const header = {
        kind: 1, circle_id: c.id, sender_device_id: this.deviceId, seq: BigInt(c.seq), sent_at: BigInt(this.api.clock.now()),
        ttl_s: TTL_S, log_head: c.state.head,
      };
      // The suite of each wrap follows from the bundles in the verified log, this device's included (§4.6).
      const senderPq = K.hasPq(K.findDevice(c.state, this.deviceId)?.device);
      const { upload } = await K.sealEnvelope({ header, recipients, payload: enc.encode(JSON.stringify(payload)), signer: this.rec.dsk, senderPq });
      try {
        await this.authed(() => this.api.call('POST', `/v1/circles/${b64(c.id)}/envelopes`, { body: upload }));
        return;
      } catch (e) {
        if (attempt > 0 || !(e instanceof ApiError) || !['stale_head', 'bad_wraps', 'unknown_log_head'].includes(e.code)) throw e;
        await this.sync(c);
      }
    }
  }

  // ---- envelopes ----

  /** This device's private keys by key ID: the current one and those it still keeps, each with its X-Wing key if it has one. */
  keys() {
    return new Map(this.rec.deks.map(k => [k.keyId, { key: k.key, pub: k.pub, pq: this.pqKeys.get(k.keyId) }]));
  }

  /** Fetches what the inbox holds after the last cursor (API.md §7). */
  async fetchInbox() {
    for (let pages = 0; pages < 64; pages++) {
      this.missed = false; // whatever was missed comes again, as the cursor stayed before it
      const q = this.cursor ? `?since=${encodeURIComponent(this.cursor)}` : '';
      const r = await this.authed(() => this.api.call('GET', `/v1/inbox${q}`));
      for (const rec of unframe(r.bytes)) await this.receive(rec);
      const cursor = r.headers.get('Kinfold-Cursor');
      if (cursor) await this.saveCursor(cursor);
      if (r.headers.get('Kinfold-More') !== '1') break;
    }
    await this.queue.run(() => this.retryPending());
  }

  /** One delivery record: u64 received_at ‖ copy, the envelope with this device's wrap body (API.md §7). */
  receive(record) {
    return this.queue.run(() => this.receiveNow(record));
  }

  /**
   * The server gives a record once, so one that can't be handled now is kept, and tried again: when
   * its log can't be fetched, when it waits for a secret, and when the page fails on it. Its pair
   * joins the replay record once the page has it.
   */
  async receiveNow(record) {
    if (record.length < 8 + 20) return;
    const receivedAt = Number(new K.Reader(record.slice(0, 8)).u64());
    const raw = record.slice(8);
    const c = this.circles.get(hex(raw.slice(4, 20)));
    if (!c || c.removed) return;
    const key = sentAs(record), one = `${hex(c.id)}:${key.slice(0, 32)}:${key ? BigInt('0x' + key.slice(32)) : ''}`;
    const kept = c.pending.find(p => p.key === key);
    // One the page failed on waits for its turn, however often the server gives it again.
    if (this.handling.has(one) || (kept?.why === 'hand_over' && dueIn(kept, this.wallNow()) > 0)) return;
    this.handling.add(one);
    try {
      await this.handle(c, record, raw, receivedAt, kept, one);
    } finally {
      this.handling.delete(one);
    }
  }

  async handle(c, record, raw, receivedAt, kept, one) {
    const open = async () => {
      // The records as they stand by the clock now, for the days of §7.6. An envelope that was kept
      // once it had passed step 11 is judged by when it did.
      if (this.noteTimes(c)) await this.saveOrMiss(c);
      return K.receiveEnvelope({
        state: c.state, now: this.api.clock.now(), deviceId: this.deviceId, keys: this.keys(), replay: this.replay,
        pqRecords: c.pqRecords, changesSeen: c.changesSeen, wallNow: kept?.passedAt ?? this.wallNow(),
      }, raw);
    };
    const later = async (why, what, e, passed = false) => {
      await this.keep(c, record, why, passed);
      this.listeners.onRefused({ what, circleId: c.id, error: e.code ?? e.message });
    };
    let r = await open();
    // Steps 5 and 7: a sender or head this device doesn't know yet means fetching the log first,
    // unless it was fetched since this record was kept.
    if (['unknown_log_head', 'sender_not_active'].includes(r.error) && !(kept?.why === 'log' && kept.ready)) {
      try {
        await this.sync(c);
      } catch (e) {
        return later('log', 'log', e);
      }
      if (c.removed) return;
      r = await open();
    }
    if (r.held) return this.keep(c, record, 'held', true);
    if (!r.ok) {
      // Still unknown after all the server offers, from a sender whose signature verified: a hidden change (§7.7).
      if (r.error === 'unknown_log_head') await this.noteHidden(c, r.sender, K.parseEnvelope(raw).log_head);
      await this.unkeep(c, sentAs(record));
      // Once the sender's signature has verified, the refusal names the sender: who it was, never what it held (§7.6).
      if (r.error !== 'replay') {
        this.listeners.onRefused({ what: 'envelope', circleId: c.id, error: r.error, ...(r.sender ? { sender: senderOf(r.sender) } : {}) });
      }
      if (r.against !== undefined) this.listeners.onUnreadable({ circleId: c.id, sender: senderOf(r.sender), seq: r.against });
      return;
    }
    const v = r.envelope;
    const sender = K.findDevice(c.state, v.sender_device_id);
    const t = r.payload.t;
    // This browser's copy was sound, but others' weren't, and a server that holds the log back from the
    // sender needn't have shown them to anyone: who sealed them, and for whom (§7.6).
    if (r.downgradedFor.length) {
      this.listeners.onDowngraded({ circleId: c.id, sender: senderOf(sender), receivers: r.downgradedFor.map(senderOf) });
    }
    // A sender that goes by the family as it was a day ago or more: a server may be keeping a removal from it.
    if (r.unheard.length) {
      const named = new Set([...v.recipients.map(x => x.device_id), v.sender_device_id, this.deviceId].map(hex));
      this.listeners.onUnheard({
        circleId: c.id, sender: senderOf(sender),
        goes: v.recipients.filter(x => !K.findDevice(c.state, x.device_id)).length,
        misses: K.receivingDevices(c.state).filter(d => !named.has(hex(d.device_id))).map(d => senderOf(K.findDevice(c.state, d.device_id))),
      });
    }
    if (r.leftOut.length) this.listeners.onLeftOut({ circleId: c.id, sender: senderOf(sender), devices: r.leftOut.map(senderOf) });
    let step = 'log';
    try {
      if (t === 'welcome' || t === 'refresh') {
        await this.takeSecrets(c, r.payload);
      } else {
        step = 'hand_over';
        this.listeners.onDelivery({
          circleId: c.id, payload: r.payload, kind: v.kind, seq: v.seq, sentAt: Number(v.sent_at), receivedAt,
          sender: senderOf(sender),
        });
      }
      // The page has it: from here a save has both what it brought and that it was taken, never one alone.
      this.handling.delete(one);
      this.unsaved.replay = true;
    } catch (e) {
      this.replay.delete(r.replayKey);
      return later(step, step === 'log' ? 'log' : 'delivery', e, true);
    }
    this.saveSoon();
    await this.unkeep(c, sentAs(record));
  }

  // ---- what is kept to be tried again (§7.6) ----

  /**
   * Keeps record, once for its envelope, to be tried again: after a wait that grows, or, held for a
   * secret, once that comes. passed says that it passed step 11 of §7.6, whose day is judged by the
   * first time it did. If it can't be kept either, the cursor stays before it.
   */
  async keep(c, record, why, passed) {
    if (c.removed) return;
    const key = sentAs(record), now = this.wallNow();
    const had = c.pending.find(p => p.key === key);
    const next = {
      record, key, why, ready: false, passedAt: had?.passedAt ?? (passed ? now : null),
      tries: (had?.tries ?? 0) + (why === 'held' ? 0 : 1), triedAt: now,
    };
    c.pending = within(had ? c.pending.map(p => (p === had ? next : p)) : [...c.pending, next]);
    await this.saveOrMiss(c);
    this.retryLater();
  }

  /** Saves c while a record is being handled. If it can't, the record isn't dealt with, and the cursor stays before it. */
  async saveOrMiss(c) {
    try {
      await this.saveCircle(c);
    } catch (e) {
      this.missed = true;
      throw e;
    }
  }

  /** Nothing more is to be done with the envelope key names. */
  async unkeep(c, key) {
    if (c.removed || !c.pending.some(p => p.key === key)) return;
    c.pending = c.pending.filter(p => p.key !== key);
    await this.saveCircle(c);
  }

  /** What some of c's records waited for has come, and they are tried again: the log for those in fetched, and a secret, unless the private state is frozen still. */
  async nowReady(c, fetched = new Set()) {
    let any = false;
    for (const p of c.pending) {
      if (!p.ready && ((p.why === 'log' && fetched.has(p.key)) || (p.why === 'held' && !c.state.locked))) p.ready = any = true;
    }
    if (any) await this.retry(c);
  }

  /** Tries again what of c's is due. Each record stays kept until it is dealt with, so that a page closed in between loses none. */
  async retry(c) {
    const due = c.pending.filter(p => dueIn(p, this.wallNow()) === 0);
    for (const p of due) if (!c.removed && c.pending.includes(p)) await this.receiveNow(p.record);
  }

  /** Tries again whatever is due, a family's log once for all of its records that wait for it. Under the queue. */
  async retryPending() {
    for (const c of this.activeCircles()) {
      const due = p => dueIn(p, this.wallNow()) === 0;
      if (c.pending.some(p => p.why === 'log' && !p.ready && due(p))) {
        try {
          await this.sync(c);
        } catch (e) {
          const now = this.wallNow();
          for (const p of c.pending) if (p.why === 'log' && !p.ready) Object.assign(p, { tries: p.tries + 1, triedAt: now });
          await this.saveCircle(c);
          this.listeners.onRefused({ what: 'log', circleId: c.id, error: e.code ?? e.message });
        }
      }
      await this.retry(c);
    }
    this.retryLater();
  }

  /** Has retryPending run when the next record is due, while the page is open. */
  retryLater() {
    clearTimeout(this.retryTimer);
    this.retryTimer = null;
    if (this.gone) return;
    const now = this.wallNow();
    const next = Math.min(...this.activeCircles().flatMap(c => c.pending.map(p => dueIn(p, now))));
    if (next === Infinity) return;
    this.retryTimer = setTimeout(() => {
      this.queue.run(() => this.retryPending()).then(() => this.listeners.onChange())
        .catch(e => this.listeners.onRefused({ what: 'retry', error: e.message }));
    }, Math.min(Math.max(next, 1000), LONGEST_TIMER));
    this.retryTimer.unref?.(); // Node would wait for it; a browser has no unref
  }

  /** §8.5: the secrets of a welcome or refresh, each checked against the log. */
  async takeSecrets(c, payload) {
    let got = await K.epochSecretsFrom(payload, c.state);
    if (got === null) {
      await this.sync(c);
      got = await K.epochSecretsFrom(payload, c.state);
      if (got === null) return;
    }
    let added = false;
    for (const [e, s] of got) {
      if (!c.secrets.has(e)) {
        c.secrets.set(e, s);
        added = true;
      }
    }
    if (!added) return;
    if (c.state.locked) c.state = await K.resumePrivate(c.state, c.secrets);
    await this.saveCircle(c);
    await this.nowReady(c);
    await this.openHeldObjects(c);
    this.listeners.onChange();
  }

  // ---- stored objects ----

  /** Lists c's objects that changed since its cursor (API.md §17) and accepts each that checks out (§8.7). */
  async listObjects(c) {
    if (c.removed || c.state.empty) return;
    for (let pages = 0; pages < 64; pages++) {
      const q = c.objectsCursor ? `?since=${encodeURIComponent(c.objectsCursor)}` : '';
      const r = await this.authed(() => this.api.call('GET', `/v1/circles/${b64(c.id)}/objects${q}`));
      for (const raw of unframe(r.bytes)) await this.takeObject(c, raw);
      const cursor = r.headers.get('Kinfold-Cursor');
      if (cursor) c.objectsCursor = cursor;
      await this.saveCircle(c);
      if (r.headers.get('Kinfold-More') !== '1') break;
    }
  }

  async takeObject(c, raw, again = false) {
    if (raw.length < 33) return;
    const id = hex(raw.slice(17, 33));
    const accepted = c.objects.get(id) ?? null;
    const r = await K.receiveObject({ state: c.state, secrets: c.secrets, accepted }, raw);
    if (r.held) {
      if (!c.heldObjects.some(x => K.bytesEqual(x, raw))) c.heldObjects.push(raw);
      return;
    }
    if (!r.ok) {
      if (!again && (r.error === 'unknown_log_head' || r.error === 'sender_not_active') && await this.sync(c)) {
        return this.takeObject(c, raw, true);
      }
      if (r.error === 'unknown_log_head') {
        const o = K.parseObject(raw), author = K.findDevice(c.state, o.author_device_id);
        if (author) await this.noteHidden(c, author, o.log_head);
      }
      // A lower revision than the one kept is a rollback (§8.7); the one kept stays.
      if (!(r.error === 'stale_rev' && accepted && K.bytesEqual(accepted.raw, raw))) {
        this.listeners.onRefused({ what: 'object', circleId: c.id, error: r.error });
      }
      return;
    }
    if (accepted && K.bytesEqual(accepted.raw, raw)) return;
    c.objects.set(id, { rev: r.object.rev, raw, payload: r.payload, author: r.object.author_device_id });
    this.listeners.onObject({ circleId: c.id, objectId: r.object.object_id, payload: r.payload, author: r.object.author_device_id });
  }

  async openHeldObjects(c) {
    const held = c.heldObjects;
    c.heldObjects = [];
    for (const raw of held) {
      try {
        await this.takeObject(c, raw);
      } catch (e) {
        // As when the log it needs couldn't be fetched: no listing brings it again, so it stays held.
        c.heldObjects.push(raw);
        this.listeners.onRefused({ what: 'object', circleId: c.id, error: e.code ?? e.message });
      }
    }
    await this.saveCircle(c);
  }

  // ---- the stream ----

  /**
   * Keeps the stream open (API.md §7) until stop(): each connection sends the session first, as
   * kinfold-web asks, then takes what comes. Backs off from 1 second to 5 minutes between tries.
   */
  runStream() {
    if (this.stream) return;
    let stopped = false;
    let delay = 1000;
    let socket = null;
    let timer = null;
    const set = s => { this.streamState = s; this.listeners.onChange(); };
    const again = (min = 0) => {
      if (stopped) return;
      const wait = Math.max(min, delay / 2 + Math.random() * delay / 2);
      delay = Math.min(delay * 2, 300_000);
      set('waiting');
      timer = setTimeout(connect, wait);
    };
    const connect = async () => {
      if (stopped) return;
      try {
        if (!this.api.token || this.api.clock.now() + SESSION_MARGIN >= this.api.tokenEnds) await this.login();
      } catch {
        again();
        return;
      }
      set('connecting');
      const ws = new this.api.WebSocket(this.api.streamUrl(this.cursor));
      socket = ws;
      ws.binaryType = 'arraybuffer';
      let opened = false;
      ws.onopen = () => ws.send(JSON.stringify({ token: this.api.token }));
      ws.onmessage = ev => {
        const msg = new Uint8Array(ev.data);
        if (!opened) {
          opened = true;
          delay = 1000;
          set('open');
          // Frames and events sent while there was no stream are gone: catch up (API.md §7).
          this.catchUpAgain();
        }
        this.onStreamMessage(msg).catch(e => this.listeners.onRefused({ what: 'stream', error: e.message }));
      };
      ws.onclose = ev => {
        if (socket !== ws) return;
        socket = null;
        if (stopped) return;
        switch (ev.code) {
          case 4401: this.api.token = null; again(); break;
          case 4409: stopped = true; set('replaced'); break; // this device opened a newer one, in another tab
          case 4426: stopped = true; set('too_old'); break;
          case 4429: again(60_000); break;
          default: again();
        }
      };
    };
    this.stream = {
      stop: () => {
        stopped = true;
        clearTimeout(timer);
        clearTimeout(this.catchUpTimer);
        this.catchUpTimer = null;
        socket?.close(1000);
        socket = null;
        this.stream = null;
        set('closed');
      },
    };
    connect();
  }

  stopStream() { this.stream?.stop(); }

  async onStreamMessage(msg) {
    const body = msg.slice(1);
    switch (msg[0]) {
      case 0x01: await this.receive(body); break;
      case 0x02: {
        // After the records before it: a cursor kept ahead of them would skip them next time.
        const cursor = dec.decode(body);
        await this.queue.run(() => this.moveCursor(cursor));
        break;
      }
      case 0x03: {
        const c = this.circles.get(hex(body.slice(0, 16)));
        if (c && !c.removed) {
          await this.queue.run(async () => {
            if (await this.sync(c)) await this.listObjects(c);
          });
          this.listeners.onChange();
        }
        break;
      }
      case 0x04: this.listeners.onAlert(body); break;
      case 0x05: {
        let ev = null;
        try { ev = JSON.parse(dec.decode(body)); } catch { /* not JSON */ }
        const c = typeof ev?.circle_id === 'string' ? this.circles.get(hex(K.b64uDecode(ev.circle_id))) : null;
        if (c && !c.removed && (ev.type === 'removed' || ev.type === 'objects')) {
          await this.queue.run(async () => {
            await this.sync(c);
            await this.listObjects(c);
          });
          this.listeners.onChange();
        }
        break;
      }
      case 0x06: {
        if (body.length === 8) this.api.clock.observe(Number(new K.Reader(body).u64()));
        break;
      }
      default: break;
    }
  }

  // ---- its own key, and leaving ----

  /**
   * §4.5: a new key every 7 days, published in every family with an UPDATE_KEY entry, the one
   * kind of entry a web device may write besides its own removal. The old private key is kept
   * until whatever was wrapped to it has expired. A browser linked before this page advertised
   * its features replaces its bundle at once, so that its family can let Home Assistant in.
   *
   * §4.4: each new bundle has an X-Wing key when this browser can make one that passes the
   * self-test, the last step on the key as read back from the store (keptXWing), and a
   * browser that gains X-Wing, such as by an update, replaces its bundle at once, as does one
   * whose current X-Wing key didn't open when it loaded, or didn't open a fresh secret. Once a bundle had one, every later bundle
   * must: a browser that can no longer make one renews nothing, and postQuantum says 'lost'.
   */
  renewKey(force = false) {
    return this.queue.run(async () => {
      const now = this.api.clock.now();
      if (!this.api.clock.heard) return false;
      const current = K.parseKeyBundle(this.rec.bundle);
      const had = K.hasPq(current);
      let status = await this.xwing.xwingStatus();
      let renewed = false, lost = had && status !== 'ready';
      const unopened = this.pqUnproven || this.rec.deks.some(k => k.retiredAt === null && k.pq && !this.pqKeys.has(k.keyId));
      const due = force || now - this.rec.notBefore >= RENEW_EVERY || current.features !== FEATURES || unopened;
      if (!lost && (due || (!had && status === 'ready'))) {
        const dek = await K.generateDecryptionKey();
        let next = null, pqKey = null;
        if (status === 'ready') {
          const pq = await this.xwing.newXWingKey(this.rec.sealingKey, this.deviceId, dek.pub);
          if (pq) {
            next = await this.nextRecord(now, dek, pq);
            pqKey = await keptXWing(this.xwing, this.store, next);
          }
          if (!pqKey) {
            status = 'failed';
            next = null;
          }
        }
        if (had && !next) {
          lost = true;
        } else if (due || next) {
          next ??= await this.nextRecord(now, dek, null);
          // Saved before it is used, and used only once saved: an UPDATE_KEY must never name a key
          // this browser lost, and after a save that fails, the next round sees the record as it was.
          await this.saveDevice(next);
          this.rec = next;
          if (pqKey) this.pqKeys.set(next.deks.at(-1).keyId, pqKey);
          this.pqUnproven = false;
          renewed = true;
        }
      }
      this.pqVerdict = { status, lost };
      const { keyId, pq } = this.rec.deks.find(k => k.retiredAt === null);
      // §4.4: a browser that lost X-Wing, or can't open its current X-Wing key, publishes nothing,
      // not even a bundle it made earlier that no log took: senders would seal to a key it can't use.
      const publish = !lost && (!pq || this.pqKeys.has(keyId) && !this.pqUnproven);
      let failed = null;
      for (const c of publish ? this.circles.values() : []) {
        if (c.removed) continue;
        const mine = K.findDevice(c.state, this.deviceId);
        if (!mine || mine.device.key_id && hex(mine.device.key_id) === keyId) continue;
        // One family that refuses the key doesn't keep it from the others.
        try {
          await this.append(c, K.ENTRY.UPDATE_KEY, K.serializeEntryBody(K.ENTRY.UPDATE_KEY, { bundle: this.rec.bundle }));
        } catch (e) {
          failed ??= e;
        }
      }
      // Whether or not the server took the entries, the page says what the families' logs hold now,
      // and the time the key began waiting is saved even when an entry failed (postQuantumStalled).
      this.refreshPostQuantum();
      // §4.5: a retired key is kept while any family's log still holds it, as senders seal to the
      // key in the log, and for KEEP_RETIRED after the last time it did.
      const held = new Set();
      for (const c of this.circles.values()) {
        const mine = !c.removed && K.findDevice(c.state, this.deviceId)?.device;
        if (mine?.key_id) held.add(hex(mine.key_id));
      }
      this.rec.deks = this.rec.deks
        .map(k => k.retiredAt === null ? k : { ...k, retiredAt: held.has(k.keyId) ? now : Math.min(k.retiredAt, now) })
        .filter(k => k.retiredAt === null || now - k.retiredAt < KEEP_RETIRED);
      for (const id of this.pqKeys.keys()) if (!this.rec.deks.some(k => k.keyId === id)) this.pqKeys.delete(id);
      await this.saveDevice();
      if (failed) throw failed;
      return renewed;
    });
  }

  /**
   * The record with a new current key, dek with pq or without, in a bundle from now: built beside
   * this.rec, which it leaves as it is. The keys before it are kept, retired from now (§4.5).
   */
  async nextRecord(now, dek, pq) {
    const notBefore = Math.max(0, now - BUNDLE_BACKDATE);
    const bundle = await K.buildKeyBundle(this.rec.dsk, {
      account_id: this.accountId, dek_pub: dek.pub, pq_pub: pq?.pub ?? new Uint8Array(0),
      not_before: BigInt(notBefore), not_after: BigInt(notBefore + BUNDLE_LIFE), features: FEATURES,
    });
    return {
      ...this.rec, bundle, notBefore, sealingKey: pq?.sealingKey ?? this.rec.sealingKey ?? null,
      deks: [...this.rec.deks.map(k => ({ ...k, retiredAt: k.retiredAt ?? now })), await decryptionKey(dek, pq)],
    };
  }

  /**
   * Whether every family this browser is in holds, in its verified log, this browser's current
   * bundle with an X-Wing key: only then do senders seal to the X-Wing key (§4.6). The key ID
   * covers both halves of the key (§4.4). A log that never came yet shows nothing of the kind.
   */
  inEveryLog() {
    const keyId = this.rec.deks.find(k => k.retiredAt === null).keyId;
    for (const c of this.circles.values()) {
      if (c.removed) continue;
      if (c.state.empty) return false;
      const mine = K.findDevice(c.state, this.deviceId)?.device;
      if (mine && !(K.hasPq(mine) && mine.key_id && hex(mine.key_id) === keyId)) return false;
    }
    return K.hasPq(K.parseKeyBundle(this.rec.bundle));
  }

  /**
   * Sets postQuantum from the verdict renewKey last took and what the logs hold, which a log that
   * catches up can change at once: 'on' only once every family has the key.
   */
  refreshPostQuantum() {
    if (!this.pqVerdict) return;
    const { status, lost } = this.pqVerdict;
    this.setPostQuantum(postQuantumState(K.hasPq(K.parseKeyBundle(this.rec.bundle)), status, lost, this.inEveryLog()));
  }

  setPostQuantum(state) {
    // The browser's own clock, when its key began waiting to reach its families (postQuantumStalled).
    // A time ahead of the clock, as after the clock was set back, starts again from now.
    if (state === 'starting') this.rec.pqWaitingSince = Math.min(this.rec.pqWaitingSince ?? Infinity, this.wallNow());
    else delete this.rec.pqWaitingSince;
    if (state === this.postQuantum) return;
    this.postQuantum = state;
    this.listeners.onChange();
  }

  /**
   * Whether the key has waited a day, by this browser's own clock, to reach its families, which is
   * longer than a server that works takes: it may be refusing the key (§4.5).
   */
  get postQuantumStalled() {
    const since = this.rec.pqWaitingSince;
    return this.postQuantum === 'starting' && since !== undefined && this.wallNow() - since >= PQ_STALL;
  }

  /** Appends one entry this device wrote, on the head it holds; after a conflict, catches up and builds it again. */
  async append(c, type, body) {
    for (let attempt = 0; attempt < 4; attempt++) {
      const header = {
        type, circle_id: c.id, seq: c.state.seq + 1n, prev_hash: c.state.head, created_at: BigInt(this.api.clock.now()),
        author: this.deviceId, epoch: c.state.epoch,
      };
      const raw = await K.buildEntry(header, body, this.rec.dsk);
      try {
        await this.authed(() => this.api.call('POST', `/v1/circles/${b64(c.id)}/log`, { body: raw }));
        await this.sync(c);
        return;
      } catch (e) {
        if (!(e instanceof ApiError) || e.status !== 409 || e.code !== 'conflict') throw e;
        await this.sync(c);
      }
    }
    throw new DeviceError('the family\'s log kept changing');
  }

  /**
   * Removes this browser from every family it is in, deregisters it, and forgets everything it
   * holds. What the server refuses doesn't stop the forgetting. True if every family's log took the
   * browser out; otherwise a family lists it until someone removes it on a phone.
   */
  remove() {
    return this.queue.run(async () => {
      let left = true;
      this.stopStream();
      for (const c of this.circles.values()) {
        if (c.removed) continue;
        try {
          await this.sync(c);
          if (c.removed) continue;
          const body = K.serializeEntryBody(K.ENTRY.REMOVE_DEVICE, { device_id: this.deviceId, epoch_commit: new Uint8Array(32), wraps: [] });
          await this.append(c, K.ENTRY.REMOVE_DEVICE, body);
        } catch (e) {
          left = false;
          this.listeners.onRefused({ what: 'remove', error: e.code ?? e.message });
        }
      }
      try {
        await this.authed(() => this.api.call('DELETE', `/v1/devices/${b64(this.deviceId)}`));
      } catch (e) {
        this.listeners.onRefused({ what: 'deregister', error: e.code ?? e.message });
      }
      this.api.token = null;
      await this.forgetAll();
      return left;
    });
  }

  /**
   * Forgets everything this browser holds, once it is in no family: the stream stops, nothing
   * waiting to be saved is saved, and the store is cleared. Under the queue, or with nothing else
   * running.
   */
  async forgetAll() {
    this.gone = true;
    this.pqKeys.clear();
    this.stopStream();
    clearTimeout(this.saveTimer);
    clearTimeout(this.retryTimer);
    clearTimeout(this.catchUpTimer);
    this.saveTimer = this.retryTimer = this.catchUpTimer = null;
    await this.store.clear();
  }

  /** forgetAll, after whatever the queue is doing. */
  async forget() {
    await this.queue.run(() => this.forgetAll());
  }

  /**
   * Notes that the browser is in use now (IDLE_LIMIT) and saves it, once an hour, under the queue, so
   * that it never saves a record that renewKey is replacing.
   */
  touch() {
    return this.queue.run(async () => {
      const now = this.api.clock.now();
      if (Math.abs(now - this.rec.usedAt) < TOUCH_EVERY) return;
      this.rec.usedAt = now;
      await this.saveDevice();
    });
  }

  /** Whether this browser has gone unused for so long that it should leave (IDLE_LIMIT). */
  get idle() { return this.api.clock.now() - this.rec.usedAt > IDLE_LIMIT; }

  /** The families this device was added to and hasn't left, those whose log it could never fetch yet too. */
  families() { return [...this.circles.values()].filter(c => !c.removed); }

  /** The families this device is in now, by their logs. */
  activeCircles() { return [...this.circles.values()].filter(c => !c.removed && !c.state.empty); }

  // ---- storage ----

  // Once forgotten (forgetAll), nothing is saved again.

  /** Saves rec, this device's record unless renewKey gives the one that is to replace it. */
  async saveDevice(rec = this.rec) {
    if (this.gone) return;
    rec.serverTime = Math.max(rec.serverTime ?? 0, this.api.clock.now());
    await this.store.put('device', rec);
  }

  /** Saves c, and with it whatever else has changed (commit). */
  async saveCircle(c) {
    this.unsaved.circles.add(c);
    await this.commit();
  }

  /** What came before cursor has been dealt with, unless something of it was missed. */
  moveCursor(cursor) {
    if (this.missed) return;
    this.cursor = cursor;
    this.unsaved.cursor = true;
    this.saveSoon();
  }

  async saveCursor(cursor) {
    this.moveCursor(cursor);
    await this.commit();
  }

  /** Has what changed saved within SAVE_AFTER. */
  saveSoon() {
    if (this.saveTimer || this.gone) return;
    this.saveTimer = setTimeout(() => {
      // What couldn't be saved is tried again with the next change; until then the server has it still.
      this.commit().catch(() => {});
    }, SAVE_AFTER);
    this.saveTimer.unref?.(); // Node would wait for it; a browser has no unref
  }

  /**
   * Saves everything that changed, the page's records with the device's, all of it or nothing: what
   * a message brought, that it was taken, and how far the inbox was read. A page closed at any
   * moment so finds, when it opens again, what it had at one moment before, and the server gives it
   * what came after. One save goes on at a time, and all that ask for one meanwhile share the next.
   */
  commit() {
    this.nextSave ??= this.saving.then(() => {
      this.nextSave = null;
      const done = this.write();
      this.saving = done.catch(() => {});
      return done;
    });
    return this.nextSave;
  }

  async write() {
    clearTimeout(this.saveTimer);
    this.saveTimer = null;
    if (this.gone) return;
    const { circles, replay, cursor } = this.unsaved;
    const page = this.page?.changes() ?? null;
    if (!circles.size && !replay && !cursor && !page) return;
    this.unsaved = { circles: new Set(), replay: false, cursor: false };
    const puts = [...circles].map(c => ['circle:' + hex(c.id), c]);
    if (replay) {
      K.pruneReplayRecord(this.replay, this.api.clock.now());
      puts.push(['replay', new Map([...this.replay].filter(([key]) => !this.handling.has(key)))]);
    }
    if (cursor) puts.push(['cursor', this.cursor]);
    try {
      await this.store.write([...puts, ...page?.puts ?? []], page?.drops);
      page?.done(true);
    } catch (e) {
      for (const c of circles) this.unsaved.circles.add(c);
      this.unsaved.replay ||= replay;
      this.unsaved.cursor ||= cursor;
      page?.done(false);
      throw e;
    }
  }
}
