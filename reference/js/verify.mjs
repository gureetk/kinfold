#!/usr/bin/env node
// Checks spec/vectors/kinfold-v0.json against kinfold.mjs.
// Usage: node verify.mjs [path/to/kinfold-v0.json]
// A relative path is tried against the working directory, then the repository root, then this
// script's directory, so `node reference/js/verify.mjs spec/vectors/kinfold-v0.json` works from
// the repository root and from anywhere else.

import { readFile, access } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { dirname, isAbsolute, resolve } from 'node:path';
import * as K from './kinfold.mjs';

const { fromHex: X, toHex, bytesEqual, concat, utf8 } = K;

async function findVectors(arg) {
  const here = dirname(fileURLToPath(import.meta.url));
  const repoRoot = resolve(here, '../..');
  if (!arg) return resolve(repoRoot, 'spec/vectors/kinfold-v0.json');
  if (isAbsolute(arg)) return arg;
  for (const base of [process.cwd(), repoRoot, here]) {
    const p = resolve(base, arg);
    try { await access(p); return p; } catch { /* try the next base */ }
  }
  return resolve(process.cwd(), arg);
}
const vectorPath = await findVectors(process.argv[2]);
const V = JSON.parse(await readFile(vectorPath, 'utf8'));

// ---------------------------------------------------------------------------
// Reporting
// ---------------------------------------------------------------------------

const groups = new Map();
const notes = [];
let current = null;
function group(name) {
  if (!groups.has(name)) groups.set(name, { pass: 0, fail: 0, failures: [] });
  current = groups.get(name);
}
function check(name, ok, detail = '') {
  if (ok) current.pass++;
  else { current.fail++; current.failures.push(detail ? `${name}: ${detail}` : name); }
  return !!ok;
}
function norm(x) {
  if (x instanceof Uint8Array) return toHex(x);
  if (typeof x === 'bigint') return Number(x);
  if (Array.isArray(x)) return x.map(norm);
  if (x && typeof x === 'object') {
    const o = {};
    for (const k of Object.keys(x).sort()) o[k] = norm(x[k]);
    return o;
  }
  return x;
}
const canon = x => JSON.stringify(norm(x));
function diff(a, b, path = '$', out = []) {
  if (out.length >= 6) return out;
  const na = norm(a), nb = norm(b);
  if (JSON.stringify(na) === JSON.stringify(nb)) return out;
  if (na && nb && typeof na === 'object' && typeof nb === 'object' && Array.isArray(na) === Array.isArray(nb)) {
    const keys = new Set([...Object.keys(na), ...Object.keys(nb)]);
    for (const k of keys) diff(na[k], nb[k], `${path}.${k}`, out);
    return out;
  }
  const show = v => { const s = JSON.stringify(v); return s && s.length > 200 ? s.slice(0, 200) + '…' : s; };
  out.push(`${path}: got ${show(na)} want ${show(nb)}`);
  return out;
}
function checkEq(name, got, want) {
  const ok = canon(got) === canon(want);
  return check(name, ok, ok ? '' : diff(got, want).join('; '));
}
async function attempt(name, fn) {
  try { return await fn(); } catch (e) { check(name, false, 'threw ' + (e?.stack ?? e)); return undefined; }
}
function throws(fn) { try { fn(); return false; } catch { return true; } }

// §3.3: an implementation's Ed25519 signatures needn't repeat. WebKit's WebCrypto, like CryptoKit,
// adds randomness to each one, so there a structure signed again can't repeat a vector's bytes.
// KINFOLD_SIGNATURES_REPEAT=0 takes that path on a platform whose signatures do repeat, to test it.
const signsDeterministically = process.env?.KINFOLD_SIGNATURES_REPEAT === '0' ? false : await (async () => {
  const signer = await K.importSigningKey(new Uint8Array(32).fill(7));
  const label = V.primitives.sign[0].label, data = utf8('kinfold');
  return bytesEqual(await K.signLabeled(signer, label, data), await K.signLabeled(signer, label, data));
})();
if (!signsDeterministically) {
  notes.push("This platform's Ed25519 signatures don't repeat (§3.3), so a structure signed again is checked "
    + 'against the vector up to its signature, at the end, and its new signature must verify.');
}

// Suite 0x0002 needs WebCrypto's X-Wing (Node 26.10 or later). Without it, the checks that seal or
// open with X-Wing are skipped and counted, and everything else runs; KINFOLD_REQUIRE_XWING=1 turns
// a missing X-Wing into a failure. X-Wing seals take fresh randomness, so nothing sealed with it is
// rebuilt byte for byte: it is sealed afresh and must open, and pass the checks the vector passes.
const XWING = K.xwingAvailable();
const REQUIRE_XWING = process.env?.KINFOLD_REQUIRE_XWING === '1';
let xwingSkipped = 0;
const skipXWing = what => { xwingSkipped++; return what; };

/**
 * Checks `again`, which this platform has just signed, against a vector's bytes, `want` in hex. Where
 * signatures repeat, they are the same bytes. Where they don't, they are the same up to the last
 * `sigBytes`, the signature, and `verifies(again)` must hold.
 */
async function checkSignedAgain(name, again, want, verifies, sigBytes = 64) {
  if (signsDeterministically) return checkEq(name, toHex(again), want);
  const w = X(want), n = w.length - sigBytes;
  const same = again.length === w.length && bytesEqual(again.slice(0, n), w.slice(0, n));
  check(`${name}, up to its signature`, same, same ? '' : diff(toHex(again), want).join('; '));
  return check(`${name}: its signature verifies`, await verifies(again));
}

// ---------------------------------------------------------------------------
// Identities (also builds the key tables every later group uses)
// ---------------------------------------------------------------------------

const people = new Map();          // name -> person
const personOfAccount = new Map(); // account_id hex -> person
const devices = new Map();         // label -> device
const devicesById = new Map();     // device_id hex -> device
const dekByKeyId = new Map();      // key_id hex -> { sk, pub, pq_seed, pq_pub, key_id, device, imported }

/** The signer for one of a person's identity keys, past or current. */
const ikSignerFor = (person, ikPubHex) => person.ikSigners[person.ik_pubs.indexOf(ikPubHex)];
/** The person's identity chain as it stood when `ikPubHex` was their current key. */
const chainUpTo = (person, ikPubHex) => X(person.chain).slice(0, K.LINK_LEN * person.ik_pubs.indexOf(ikPubHex));

group('identities');
for (const [pname, p] of Object.entries(V.identities)) {
  const person = { name: pname, ...p, ikSigners: [] };
  people.set(pname, person);
  personOfAccount.set(p.account_id, person);
  await attempt(`${pname} identity keys`, async () => {
    checkEq(`${pname} one public key per seed`, p.ik_pubs.length, p.ik_seeds.length);
    for (const [i, seed] of p.ik_seeds.entries()) {
      checkEq(`${pname} ik_pubs[${i}] from ik_seeds[${i}]`, toHex(await K.ed25519PublicFromSeed(X(seed))), p.ik_pubs[i]);
      person.ikSigners.push(await K.importSigningKey(X(seed), X(p.ik_pubs[i])));
    }
    person.ikSigner = person.ikSigners.at(-1);
    checkEq(`${pname} ik_seed / ik_pub are the current (last) key`, [p.ik_seed, p.ik_pub], [p.ik_seeds.at(-1), p.ik_pubs.at(-1)]);
    // §4.2: the account ID comes from the first identity key and never changes.
    checkEq(`${pname} account_id = H(account-id, first identity key)`, toHex(await K.accountIdOf(X(p.ik_pubs[0]))), p.account_id);
    const links = K.parseChain(X(p.chain));
    checkEq(`${pname} chain has one link per rotation`, links.length, p.ik_seeds.length - 1);
    const rebuilt = [];
    for (const [i, l] of links.entries()) {
      checkEq(`${pname} link ${i} joins key ${i} to key ${i + 1}`, [l.old_ik_pub, l.new_ik_pub], [p.ik_pubs[i], p.ik_pubs[i + 1]]);
      check(`${pname} link ${i} valid`, await K.identityLinkValid(X(p.account_id), l));
      check(`${pname} link ${i} is not valid for another account`, !await K.identityLinkValid(X(p.account_id).fill(7, 0, 1), l));
      rebuilt.push(await K.buildIdentityLink(X(p.account_id), person.ikSigners[i], person.ikSigners[i + 1]));
    }
    if (signsDeterministically) checkEq(`${pname} chain rebuilt (both keys sign each link)`, toHex(concat(...rebuilt)), p.chain);
    for (const [i, link] of signsDeterministically ? [] : rebuilt.entries()) {
      await checkSignedAgain(`${pname} link ${i} rebuilt (both keys sign it)`, link, toHex(X(p.chain).slice(i * K.LINK_LEN, (i + 1) * K.LINK_LEN)),
        async b => K.identityLinkValid(X(p.account_id), K.parseChain(b)[0]), 128);
    }
  });
  for (const [dname, d] of Object.entries(p.devices)) {
    const dev = { ...d, person };
    devices.set(d.label, dev);
    devicesById.set(d.device_id, dev);
    await attempt(`${d.label}`, async () => {
      checkEq(`${d.label} label`, d.label, `${pname}/${dname}`);
      checkEq(`${d.label} dsk_pub from dsk_seed`, toHex(await K.ed25519PublicFromSeed(X(d.dsk_seed))), d.dsk_pub);
      checkEq(`${d.label} device_id`, toHex(await K.deviceIdOf(X(d.dsk_pub))), d.device_id);
      dev.signer = await K.importSigningKey(X(d.dsk_seed), X(d.dsk_pub));

      const cert = K.parseDeviceCert(X(d.cert));
      checkEq(`${d.label} cert fields`,
        { version: cert.version, suite: cert.suite, account_id: cert.account_id, dsk_pub: cert.dsk_pub, kind: cert.device_kind, ik_pub: cert.ik_pub },
        { version: 0, suite: 1, account_id: p.account_id, dsk_pub: d.dsk_pub, kind: d.kind, ik_pub: p.ik_pub });
      check(`${d.label} cert well-formed`, await K.deviceCertWellFormed(cert));
      check(`${d.label} cert proves the account with the person's chain`, await K.chainProves(cert, K.parseChain(X(p.chain))));
      if (p.ik_seeds.length > 1) check(`${d.label} cert does not prove the account without the chain`, !await K.chainProves(cert, []));
      await checkSignedAgain(`${d.label} cert rebuilt (Sign IK over first 60 bytes)`,
        await K.buildDeviceCert(person.ikSigner, { account_id: cert.account_id, device_kind: cert.device_kind, issued_at: cert.issued_at, dsk_pub: cert.dsk_pub }), d.cert,
        async b => K.deviceCertWellFormed(K.parseDeviceCert(b)));

      checkEq(`${d.label} bundles/deks count`, d.bundles.length, d.deks.length);
      // §4.1: a recovery device signs and never receives, so it has no encryption key.
      check(`${d.label} has an encryption key unless it is a recovery device`, (d.kind === K.KIND.RECOVERY) === (d.deks.length === 0));
      for (const [i, k] of d.deks.entries()) {
        checkEq(`${d.label} dek[${i}] pub from sk`, toHex(await K.x25519PublicFromPrivate(X(k.sk))), k.pub);
        checkEq(`${d.label} dek[${i}] key_id = H(key-id, pub ‖ pq_pub)`, toHex(await K.keyIdOf(X(k.pub), X(k.pq_pub))), k.key_id);
        const imported = await K.importDecryptionKey(X(k.sk), X(k.pub));
        check(`${d.label} dek[${i}] JWK import`, !!imported);
        if (k.pq_seed) {
          check(`${d.label} dek[${i}] X-Wing key is valid (§3.5)`, !K.xwingKeyInvalid(X(k.pq_pub)));
          if (XWING) {
            checkEq(`${d.label} dek[${i}] pq_pub from pq_seed`, toHex(await K.xwingPublicFromSeed(X(k.pq_seed))), k.pq_pub);
            imported.pq = await K.importXWingKey(X(k.pq_seed));
          } else skipXWing();
        }
        dekByKeyId.set(k.key_id, { ...k, device: dev, imported });
      }
      for (const [i, hexBundle] of d.bundles.entries()) {
        const b = K.parseKeyBundle(X(hexBundle));
        checkEq(`${d.label} bundle[${i}] fields`,
          { version: b.version, suite: b.suite, account_id: b.account_id, device_id: b.device_id, dek_pub: b.dek_pub, pq_pub: b.pq_pub },
          { version: 0, suite: 1, account_id: p.account_id, device_id: d.device_id, dek_pub: d.deks[i]?.pub, pq_pub: d.deks[i]?.pq_pub });
        checkEq(`${d.label} bundle[${i}] length`, b.raw.length, b.pq_pub.length ? K.BUNDLE_PQ_LEN : K.BUNDLE_LEN);
        check(`${d.label} bundle[${i}] valid for device`, await K.keyBundleValidFor(b, X(d.dsk_pub), X(p.account_id)));
        await checkSignedAgain(`${d.label} bundle[${i}] rebuilt`,
          await K.buildKeyBundle(dev.signer, { account_id: b.account_id, dek_pub: b.dek_pub, not_before: b.not_before,
            not_after: b.not_after, proto_max: b.proto_max, features: b.features, pq_pub: b.pq_pub }),
          hexBundle, async again => K.keyBundleValidFor(K.parseKeyBundle(again), X(d.dsk_pub), X(p.account_id)));
      }
    });
  }
}

async function keysFor(map) {
  // receiver key tables: key_id hex -> { key, pub } imported through JWK, and pq: { key } where the private
  // key is 64 bytes, the X25519 key and then the X-Wing seed (vectors/README.md)
  const keys = new Map();
  for (const [kid, hex] of Object.entries(map)) {
    const sk = X(hex);
    const pub = dekByKeyId.get(kid)?.pub ? X(dekByKeyId.get(kid).pub) : await K.x25519PublicFromPrivate(sk.slice(0, 32));
    const k = await K.importDecryptionKey(sk.slice(0, 32), pub);
    if (sk.length === 64 && XWING) k.pq = await K.importXWingKey(sk.slice(32));
    keys.set(kid, k);
  }
  return keys;
}

// ---------------------------------------------------------------------------
// Primitives
// ---------------------------------------------------------------------------

group('primitives');
checkEq('label prefix', V.primitives.label_prefix, K.LABEL_PREFIX);
for (const t of V.primitives.H) checkEq(`H(${t.label})`, toHex(await K.hashLabeled(t.label, X(t.data))), t.out);
for (const t of V.primitives.kdf) checkEq(`KDF(${t.label}, ${t.length})`, toHex(await K.kdfLabeled(X(t.ikm), t.label, t.length)), t.out);
for (const t of V.primitives.sign) {
  await attempt('sign', async () => {
    const signer = await K.importSigningKey(X(t.seed));
    await checkSignedAgain(`Sign(${t.label})`, await K.signLabeled(signer, t.label, X(t.data)), t.sig,
      async sig => K.verifyLabeled(signer.pub, t.label, X(t.data), sig));
    check(`Verify(${t.label})`, await K.verifyLabeled(signer.pub, t.label, X(t.data), X(t.sig)));
    check('Verify rejects a modified message', !await K.verifyLabeled(signer.pub, t.label, X(t.data + '00'), X(t.sig)));
    // §3.3: S + L is the same signature with a non-canonical S and MUST be rejected.
    const sig = X(t.sig);
    let s = 0n;
    for (let i = 63; i >= 32; i--) s = (s << 8n) | BigInt(sig[i]);
    s += (1n << 252n) + 27742317777372353535851937790883648493n;
    const bad = sig.slice();
    for (let i = 32; i < 64; i++) { bad[i] = Number(s & 0xffn); s >>= 8n; }
    check('Verify rejects S >= L', !await K.verifyLabeled(signer.pub, t.label, X(t.data), bad));
  });
}
for (const t of V.primitives.b64u) {
  checkEq(`b64u encode ${t.bytes || '(empty)'}`, K.b64uEncode(X(t.bytes)), t.text);
  checkEq(`b64u decode ${JSON.stringify(t.text)}`, toHex(K.b64uDecode(t.text)), t.bytes);
}
for (const bad of ['-w==', '-w=', '-x', 'A', '+_8', '-/8', '-_8 ', 'AAAAA']) check(`b64u decoder rejects ${JSON.stringify(bad)}`, throws(() => K.b64uDecode(bad)));

// ---------------------------------------------------------------------------
// HPKE (RFC 9180 test case)
// ---------------------------------------------------------------------------

group('hpke_rfc9180');
await attempt('hpke', async () => {
  const h = V.hpke_rfc9180;
  checkEq('suite', [h.mode, h.kem_id, h.kdf_id, h.aead_id], [0, 0x20, 1, 2]);
  const kpE = await K.hpkeDeriveKeyPair(X(h.ikmE));
  checkEq('DeriveKeyPair(ikmE)', kpE, { sk: h.skEm, pk: h.pkEm });
  const kpR = await K.hpkeDeriveKeyPair(X(h.ikmR));
  checkEq('DeriveKeyPair(ikmR)', kpR, { sk: h.skRm, pk: h.pkRm });
  const ctxS = await K.hpkeSetupS(X(h.pkRm), X(h.info), X(h.ikmE));
  checkEq('SetupS enc / shared_secret / key / base_nonce',
    { enc: ctxS.enc, ss: ctxS.sharedSecret, key: ctxS.key, n: ctxS.baseNonce },
    { enc: h.enc, ss: h.shared_secret, key: h.key, n: h.base_nonce });
  const ctxR = await K.hpkeSetupR(X(h.enc), await K.importDecryptionKey(X(h.skRm), X(h.pkRm)), X(h.info));
  checkEq('SetupR shared_secret / key / base_nonce',
    { ss: ctxR.sharedSecret, key: ctxR.key, n: ctxR.baseNonce }, { ss: h.shared_secret, key: h.key, n: h.base_nonce });
  for (const [i, x] of h.encryptions.entries()) {
    checkEq(`encryption ${i} nonce`, toHex(K.hpkeNonce(ctxS.baseNonce, i)), x.nonce);
    checkEq(`encryption ${i} seal`, toHex(await K.hpkeContextSeal(ctxS, i, X(x.aad), X(x.pt))), x.ct);
    checkEq(`encryption ${i} open`, toHex(await K.hpkeContextOpen(ctxR, i, X(x.aad), X(x.ct)) ?? new Uint8Array()), x.pt);
  }
});

// ---------------------------------------------------------------------------
// Ed25519 and X25519 edge cases (§3.3, §3.5)
// ---------------------------------------------------------------------------

/** What this platform's Ed25519 says when handed the bytes directly, with none of §3.3's byte checks. */
async function platformVerify(pub, msg, sig) {
  try {
    const k = await globalThis.crypto.subtle.importKey('raw', pub, { name: 'Ed25519' }, true, ['verify']);
    return await globalThis.crypto.subtle.verify({ name: 'Ed25519' }, k, sig, msg);
  } catch {
    return false;
  }
}

group('ed25519');
{
  const lax = [];      // refused by §3.3, accepted by the platform alone
  const strict = [];   // accepted by the bare equation, refused by the platform alone
  for (const t of V.ed25519.signatures) {
    const [pub, msg, sig] = [X(t.pub), X(t.msg), X(t.sig)];
    checkEq(`${t.name} (${t.description})`, await K.verifyRaw(pub, msg, sig), t.valid);
    const bare = await platformVerify(pub, msg, sig);
    // Where the byte checks pass, the verdict is the library's own: no cofactor, k reduced mod L.
    if (t.valid) check(`${t.name}: the platform alone accepts it too`, bare);
    if (!t.valid && bare) lax.push(t.name);
    if (t.without_byte_checks && !bare) strict.push(t.name);
  }
  notes.push(`Ed25519 on this platform, without kinfold.mjs's byte checks: accepts ${lax.length} of the `
    + `${V.ed25519.signatures.filter(t => !t.valid).length} signatures §3.3 refuses`
    + (lax.length ? ` (${lax.join(', ')})` : '') + '. The byte checks in verifyRaw are what make every platform agree.');
  if (strict.length) notes.push(`It refuses on its own: ${strict.join(', ')}.`);
  for (const t of V.ed25519.keys) checkEq(`key ${t.pub.slice(0, 16)}… (${t.note}) invalid`, K.ed25519KeyInvalid(X(t.pub)), t.invalid);
  check('a key of the wrong length is invalid', K.ed25519KeyInvalid(new Uint8Array(31)) && K.ed25519KeyInvalid(new Uint8Array(33)));
}

group('x25519');
for (const t of V.x25519.keys) checkEq(`key ${t.pub.slice(0, 16)}… (${t.note}) invalid`, K.x25519KeyInvalid(X(t.pub)), t.invalid);
await attempt('x25519 low-order keys in HPKE', async () => {
  // §3.5: sealing to an invalid key must never be attempted; a bundle with one is not valid.
  const jordan = devices.get('jordan/phone');
  const good = K.parseKeyBundle(X(jordan.bundles[0]));
  for (const t of V.x25519.keys.filter(k => k.invalid)) {
    const forged = await K.buildKeyBundle(jordan.signer, { account_id: good.account_id, dek_pub: X(t.pub), not_before: good.not_before, not_after: good.not_after });
    check(`a correctly signed bundle with the key ${t.pub.slice(0, 16)}… (${t.note}) is not valid`,
      !await K.keyBundleValidFor(K.parseKeyBundle(forged), X(jordan.dsk_pub), good.account_id));
  }
});

// ---------------------------------------------------------------------------
// Log: main entries and cases, client mode and public (server) mode
// ---------------------------------------------------------------------------

const L = V.log;
const baseSecrets = new Map(Object.entries(L.epoch_secrets).map(([k, v]) => [Number(k), X(v)]));
// vectors/README.md: the public state is the state JSON without these private fields.
const PRIVATE_STATE_FIELDS = ['name', 'flags', 'private_unknown_from', 'state_hash'];
const PRIVATE_MEMBER_FIELDS = ['role', 'teen_until', 'guardians', 'rules', 'pauses'];
const without = (o, keys) => Object.fromEntries(Object.entries(o).filter(([k]) => !keys.includes(k)));
const publicSubset = st => ({
  ...without(st, PRIVATE_STATE_FIELDS),
  members: st.members.map(m => without(m, PRIVATE_MEMBER_FIELDS)),
});

/** The entry's framing and body, or null if it doesn't parse. */
function parseEntry(raw) {
  try {
    const e = K.parseEntryFraming(raw);
    return { e, b: K.parseEntryBody(e.type, e.body) };
  } catch (x) {
    if (x instanceof K.ParseError) return null;
    throw x;
  }
}

/** Decrypt an entry's details with the known epoch secrets (for details_plaintext checks). */
async function decryptDetails(raw, secrets) {
  const p = parseEntry(raw);
  if (!p || !p.b.details || !secrets.has(p.e.epoch)) return null;
  return K.openDetailsWith(secrets.get(p.e.epoch), p.e.header, p.b.details);
}

/**
 * Checks shared by main-log entries and case entries. `secrets` are what the client under test
 * holds (a case's withheld epochs removed); `allSecrets` also open withheld details for the
 * details_plaintext check. Returns the new {client, pub} states.
 */
async function checkEntry(tag, ent, states, secrets, allSecrets = secrets) {
  const raw = X(ent.raw);
  checkEq(`${tag} hash`, toHex(await K.entryHash(raw)), ent.hash);
  const rc = await K.processEntry(states.client, raw, { mode: 'client', secrets });
  const rp = await K.processEntry(states.pub, raw, { mode: 'public' });
  checkEq(`${tag} client outcome`, [rc.result, rc.reason], [ent.result, ent.reason]);
  if (rc.result !== 'fatal') check(`${tag} private state frozen exactly when deferred`, rc.privateUnknown === (ent.result === 'deferred'));
  checkEq(`${tag} public outcome`, [rp.result, rp.reason], [ent.public_result, ent.public_reason]);
  if (rc.result !== 'fatal') checkEq(`${tag} seq field`, Number(rc.entry.seq), ent.seq);
  const authorDev = devices.get(ent.author);
  if (rc.entry && authorDev) checkEq(`${tag} author field`, toHex(rc.entry.author), authorDev.device_id);
  if ('state_after' in ent) {
    checkEq(`${tag} client state_after`, K.stateToJSON(rc.state), ent.state_after);
    checkEq(`${tag} public state_after`, K.stateToJSON(rp.state, { publicOnly: true }), publicSubset(ent.state_after));
  }
  if (ent.result === 'fatal') {
    checkEq(`${tag} fatal leaves client state unchanged`, K.stateToJSON(rc.state), K.stateToJSON(states.client));
    checkEq(`${tag} fatal leaves public state unchanged`, K.stateToJSON(rp.state, { publicOnly: true }), K.stateToJSON(states.pub, { publicOnly: true }));
  }
  if ('details_plaintext' in ent) {
    // Details either open to details_plaintext, or don't open at all (then the outcome is bad_details).
    const pt = await attempt(`${tag} details decrypt`, () => decryptDetails(raw, allSecrets));
    if (pt === null) check(`${tag} details that don't open under the circle's key give bad_details`, ent.reason === 'bad_details' || ent.result === 'fatal');
    else if (pt !== undefined) checkEq(`${tag} details_plaintext`, toHex(pt), ent.details_plaintext);
  }
  const parsed = parseEntry(raw);
  if ('invite_secret' in ent && parsed) {
    checkEq(`${tag} invite_id = H(invite-id, invite_secret)`, toHex(await K.inviteId(X(ent.invite_secret))), ent.invite_id);
    checkEq(`${tag} body invite_id`, toHex(parsed.b.invite_id), ent.invite_id);
  }
  if ('terms_commit' in ent) {
    checkEq(`${tag} terms_commit = H(member-terms, terms_salt ‖ terms)`, toHex(await K.termsCommit(X(ent.terms_salt), X(ent.terms))), ent.terms_commit);
  }
  if ('new_epoch_secret' in ent && parsed && parsed.b.epoch_commit) {
    checkEq(`${tag} new_epoch = epoch + 1`, ent.new_epoch, parsed.e.epoch + 1);
    if (ent.result !== 'fatal') {
      checkEq(`${tag} epoch_commit`, toHex(await K.epochCommit(ent.new_epoch, X(ent.new_epoch_secret))), toHex(parsed.b.epoch_commit));
    }
  }
  return { client: rc.state, pub: rp.state, rc };
}

group('log');
const mainStates = []; // client/public state after each main entry
const preStates = [];  // client state before each main entry
{
  let states = { client: K.emptyState(), pub: K.emptyState() };
  for (const [i, ent] of L.entries.entries()) {
    preStates.push(states.client);
    checkEq(`entry ${i} seq`, ent.seq, i);
    check(`entry ${i} has a state_after`, 'state_after' in ent);
    const r = await attempt(`entry ${i}`, () => checkEntry(`entry ${i} (${ent.description})`, ent, states, baseSecrets));
    if (r) states = { client: r.client, pub: r.pub };
    mainStates.push(states);
  }
  const final = mainStates.at(-1).client;
  checkEq('final_seq', Number(final.seq), L.final_seq);
  checkEq('circle_id', toHex(final.circle_id), L.circle_id);
  for (const [ep, secret] of baseSecrets) {
    checkEq(`epoch ${ep} secret matches the log's commitment`,
      toHex(await K.epochCommit(ep, secret)), final.commits.get(ep) ? toHex(final.commits.get(ep)) : null);
  }
  checkEq('epoch_secrets cover every epoch', [...baseSecrets.keys()].sort(), [...final.commits.keys()].sort());
  // §6.9: the state hash two clients compare.
  const sh = L.state_hash;
  const at = mainStates[sh.log_seq].client;
  checkEq(`state bytes at seq ${sh.log_seq}`, toHex(K.stateBytes(at)), sh.state_bytes);
  checkEq(`state hash at seq ${sh.log_seq}`, toHex((await K.H('state-hash', K.stateBytes(at))).slice(0, 8)), sh.state_hash);
  checkEq('state hash is the one in state_after', sh.state_hash, L.entries[sh.log_seq].state_after.state_hash);
  check('the public (server) state carries no state hash', !('state_hash' in K.stateToJSON(mainStates[sh.log_seq].pub, { publicOnly: true })));
}

group('log cases');
const caseCounts = { fatal: 0, rejected: 0, accepted: 0, deferred: 0 };
const caseBases = {};
for (const c of L.cases) {
  await attempt(`case ${c.name}`, async () => {
    const allSecrets = new Map(baseSecrets);
    for (const [k, v] of Object.entries(c.new_epoch_secrets ?? {})) allSecrets.set(Number(k), X(v));
    // `withheld_epochs`: the client under test never received these secrets (§6.5).
    const secrets = new Map(allSecrets);
    for (const ep of c.withheld_epochs ?? []) secrets.delete(Number(ep));
    // `wrong_epoch_secrets`: it holds these instead, which don't match the log's commitments, so it must discard them.
    for (const [k, v] of Object.entries(c.wrong_epoch_secrets ?? {})) secrets.set(Number(k), X(v));
    caseBases[c.base_seq] = (caseBases[c.base_seq] ?? 0) + 1;
    check(`case ${c.name} starts from an empty log, the base log or the whole log`, [-1, L.base_seq, L.final_seq].includes(c.base_seq));
    let states = c.base_seq === -1 ? { client: K.emptyState(), pub: K.emptyState() } : { ...mainStates[c.base_seq] };
    for (const [i, ent] of c.entries.entries()) {
      const r = await checkEntry(`case ${c.name} [${i}]`, ent, states, secrets, allSecrets);
      states = { client: r.client, pub: r.pub };
    }
    const last = c.entries.at(-1);
    caseCounts[last.result]++;
    check(`case ${c.name}: its last entry shows the state it leaves, unless that entry is fatal`, ('state_after' in last) === (last.result !== 'fatal'));
  });
}
checkEq('case counts by the outcome of the last entry (spec/vectors/README.md)', caseCounts, { fatal: 112, rejected: 45, accepted: 55, deferred: 3 });
checkEq('case counts by starting point: empty log, base log, whole log',
  [caseBases[-1], caseBases[L.base_seq], caseBases[L.final_seq]], [12, 148, 55]);

// ---------------------------------------------------------------------------
// Epoch wraps: every recipient opens its wrap and checks the commitment
// ---------------------------------------------------------------------------

group('epoch wraps');
const epochEntries = [
  ...L.entries.map((ent, i) => ({ tag: `entry ${i}`, ent })),
  ...L.cases.flatMap(c => c.entries.map((ent, i) => ({ tag: `case ${c.name} [${i}]`, ent }))),
].filter(x => 'new_epoch_secret' in x.ent && x.ent.result !== 'fatal');
for (const { tag, ent } of epochEntries) {
  await attempt(tag, async () => {
    const e = K.parseEntryFraming(X(ent.raw));
    const b = K.parseEntryBody(e.type, e.body);
    checkEq(`${tag} wrap recipients = wrap_ikm keys`, b.wraps.map(w => toHex(w.recipient_device_id)), Object.keys(ent.wrap_ikm).sort());
    for (const w of b.wraps) {
      const did = toHex(w.recipient_device_id);
      const dek = dekByKeyId.get(toHex(w.key_id));
      if (!check(`${tag} wrap for ${did}: key_id is one of that device's DEKs`, dek && dek.device.device_id === did)) continue;
      check(`${tag} no wrap goes to a recovery device`, dek.device.kind !== K.KIND.RECOVERY);
      const opened = await K.openWrap(b.wraps, w.recipient_device_id, new Map([[dek.key_id, dek.imported]]),
        x => K.epochWrapInfo(e.circle_id, e.seq, e.prev_hash, e.epoch + 1, x.recipient_device_id, x.key_id, x.suite));
      checkEq(`${tag} ${dek.device.label} opens its wrap`, opened.secret ? toHex(opened.secret) : opened.error, ent.new_epoch_secret);
      if (opened.secret) {
        checkEq(`${tag} ${dek.device.label} secret matches epoch_commit`,
          toHex(await K.epochCommit(e.epoch + 1, opened.secret)), toHex(b.epoch_commit));
      }
    }
  });
}

// ---------------------------------------------------------------------------
// Byte-exact rebuild of every main log entry (certificates and identity links re-signed from the
// seeds, details re-sealed with the nonce found in the entry, epoch wraps re-sealed from
// wrap_ikm, consent and signatures recomputed)
// ---------------------------------------------------------------------------

group('log rebuild (seal)');
// Where signatures don't repeat, an entry signed again matches the vector only up to its own
// signature at the end, so the certificates, consents and links inside it are the log's own: the
// identities and invite groups check those signed again.
/** Re-issue a certificate found in the log, under the identity key it names. */
async function reissue(cert) {
  if (!signsDeterministically) return cert.raw;
  const person = personOfAccount.get(toHex(cert.account_id));
  return K.buildDeviceCert(ikSignerFor(person, toHex(cert.ik_pub)),
    { account_id: cert.account_id, device_kind: cert.device_kind, issued_at: cert.issued_at, dsk_pub: cert.dsk_pub });
}
const rebuiltTypes = new Set();
for (const [i, ent] of L.entries.entries()) {
  await attempt(`rebuild entry ${i}`, async () => {
    const raw = X(ent.raw);
    const st = preStates[i];
    const e = K.parseEntryFraming(raw);
    const b = K.parseEntryBody(e.type, e.body);
    const author = devices.get(ent.author);
    const header = { type: e.type, circle_id: e.circle_id, seq: e.seq, prev_hash: e.prev_hash, created_at: e.created_at, author: X(author.device_id), epoch: e.epoch };
    const hdr = K.serializeEntryHeader(header);
    const reseal = async () => K.sealDetails(baseSecrets.get(e.epoch), hdr, X(ent.details_plaintext), b.details.slice(0, 12));
    const identityBundleFor = (dev, dekPub) => {
      const idx = dev.deks.findIndex(k => k.pub === toHex(dekPub));
      return X(dev.bundles[idx]);
    };
    const epochWraps = async required => {
      const senderPq = K.hasPq(K.findDevice(st, X(author.device_id)).device);
      return K.sealWraps(
        required.map(d => ({ ...d, suite: K.wrapSuite(senderPq, K.hasPq(d)), ikmE: X(ent.wrap_ikm[toHex(d.device_id)]) })),
        X(ent.new_epoch_secret),
        r => K.epochWrapInfo(e.circle_id, e.seq, e.prev_hash, e.epoch + 1, r.device_id, r.key_id, r.suite));
    };
    // Epoch secrets go to the receiving devices (kinds 1 to 4); a recovery device has no key.
    const receiving = K.receivingDevices(st);
    let nb;
    switch (e.type) {
      case K.ENTRY.GENESIS:
        nb = { founder_cert: await reissue(b.founder_cert), chain: chainUpTo(author.person, toHex(b.founder_cert.ik_pub)),
          founder_bundle: identityBundleFor(author, b.founder_bundle.dek_pub),
          epoch_commit: await K.epochCommit(0, baseSecrets.get(0)), details: await reseal() };
        break;
      case K.ENTRY.ADD_MEMBER: {
        const dev = devicesById.get(toHex(await K.deviceIdOf(b.cert.dsk_pub)));
        const ik = toHex(b.cert.ik_pub);
        const invId = await K.inviteId(X(ent.invite_secret));
        const cert = await reissue(b.cert), bundle = identityBundleFor(dev, b.bundle.dek_pub);
        const commit = await K.termsCommit(X(ent.terms_salt), X(ent.terms));
        checkEq(`entry ${i} details are terms_salt ‖ terms`, ent.details_plaintext, ent.terms_salt + ent.terms);
        nb = { cert, chain: chainUpTo(dev.person, ik), bundle, invite_id: invId, terms_commit: commit,
          consent_sig: signsDeterministically ? await K.joinConsent(ikSignerFor(dev.person, ik), st.circle_id, invId, cert, bundle, commit) : b.consent_sig,
          admin: b.admin, details: await reseal() };
        break;
      }
      case K.ENTRY.REMOVE_MEMBER:
        // A removal that starts no epoch (§6.4) carries a zero commitment and no wraps.
        nb = ent.new_epoch_secret
          ? { account_id: b.account_id, epoch_commit: await K.epochCommit(e.epoch + 1, X(ent.new_epoch_secret)),
            wraps: await epochWraps(receiving.filter(d => !bytesEqual(d.account_id, b.account_id))) }
          : { account_id: b.account_id, epoch_commit: new Uint8Array(32), wraps: [] };
        break;
      case K.ENTRY.ADD_DEVICE: {
        const dev = devicesById.get(toHex(await K.deviceIdOf(b.cert.dsk_pub)));
        nb = { cert: await reissue(b.cert), bundle: identityBundleFor(dev, b.bundle.dek_pub) };
        break;
      }
      case K.ENTRY.REMOVE_DEVICE:
        nb = ent.new_epoch_secret
          ? { device_id: b.device_id, epoch_commit: await K.epochCommit(e.epoch + 1, X(ent.new_epoch_secret)),
            wraps: await epochWraps(receiving.filter(d => !bytesEqual(d.device_id, b.device_id))) }
          : { device_id: b.device_id, epoch_commit: new Uint8Array(32), wraps: [] };
        break;
      case K.ENTRY.UPDATE_KEY:
        nb = { bundle: identityBundleFor(author, b.bundle.dek_pub) };
        break;
      case K.ENTRY.POLICY:
        nb = { details: await reseal() };
        break;
      case K.ENTRY.REKEY:
        nb = { epoch_commit: await K.epochCommit(e.epoch + 1, X(ent.new_epoch_secret)), wraps: await epochWraps(receiving) };
        break;
      case K.ENTRY.SET_ADMIN:
        nb = { account_id: b.account_id, admin: b.admin };
        break;
      case K.ENTRY.ADD_RECOVERY:
        nb = { cert: await reissue(b.cert) };
        break;
      case K.ENTRY.SET_OPTIONS:
        nb = { options: b.options };
        break;
      case K.ENTRY.ROTATE_IDENTITY: {
        const person = author.person;
        nb = { link: signsDeterministically
          ? await K.buildIdentityLink(X(person.account_id), ikSignerFor(person, toHex(b.link.old_ik_pub)), ikSignerFor(person, toHex(b.link.new_ik_pub)))
          : b.link.raw };
        break;
      }
    }
    rebuiltTypes.add(e.type);
    const rebuilt = await K.buildEntry(header, K.serializeEntryBody(e.type, nb), author.signer);
    await checkSignedAgain(`entry ${i} (${ent.description}) rebuilt byte-for-byte`, rebuilt, ent.raw, async b => {
      const f = K.parseEntryFraming(b);
      return K.verify(author.signer.pub, 'log-entry', f.signed, f.sig);
    });
  });
}
checkEq('the main log uses, and this rebuilds, every entry type but REMOVE_MEMBER',
  [...rebuiltTypes].sort((a, b) => a - b), Object.values(K.ENTRY).filter(t => t !== K.ENTRY.REMOVE_MEMBER));

// ---------------------------------------------------------------------------
// Envelopes
// ---------------------------------------------------------------------------

group('envelopes');
const NOW = V.envelopes.receiver_now;
const receiverCtx = async (logSeq, deviceId, keyMap) =>
  ({ state: mainStates[logSeq].client, now: NOW, deviceId: X(deviceId), keys: await keysFor(keyMap), replay: K.newReplayRecord() });
// The server works from the public state only.
const serverCtx = logSeq => ({ state: mainStates[logSeq].pub, now: NOW, replay: K.newReplayRecord() });
const outcome = r => (r.ok ? 'ok' : r.error);
// §7.5: a first post is stored; the same bytes again succeed as a duplicate.
const serverOutcome = r => (r.ok ? (r.duplicate ? 'duplicate' : 'stored') : r.error);
const typesSeen = new Set();
// A valid vector lists its recipients in the envelope's order: the upload is the envelope and their
// bodies in turn, and a recipient's copy is the envelope and its own body (§7.1).
const uploadOf = ev => concat(X(ev.envelope), ...ev.recipients.map(r => X(r.body)));
const copyOf = (ev, rcp) => concat(X(ev.envelope), X(rcp.body));
for (const ev of V.envelopes.valid) {
  await attempt(`envelope ${ev.name}`, async () => {
    const st = mainStates[ev.log_seq].client;
    const upload = uploadOf(ev);
    checkEq(`${ev.name} stored by the server (§7.5)`, serverOutcome(await K.serverCheckEnvelope(serverCtx(ev.log_seq), upload)), 'stored');
    const sender = devices.get(ev.sender);
    const env = K.parseEnvelope(X(ev.envelope));
    checkEq(`${ev.name} the envelope alone has nothing after its signature`, env.rest.length, 0);
    checkEq(`${ev.name} header fields`,
      { kind: env.kind, circle: env.circle_id, sender: env.sender_device_id, seq: env.seq, sent_at: env.sent_at, ttl_s: env.ttl_s, head: env.log_head },
      { kind: ev.kind, circle: L.circle_id, sender: sender.device_id, seq: ev.seq, sent_at: ev.sent_at, ttl_s: ev.ttl_s, head: ev.log_head });
    const headSeq = st.hashes.get(ev.log_head);
    check(`${ev.name} log_head is an entry of the log at log_seq`, headSeq !== undefined);
    // §7.5: a circle envelope's head is no older than the last change to the set of receiving devices.
    if (ev.kind === 1) check(`${ev.name} circle envelope: log_head is current enough`, headSeq >= st.receivingChangedSeq);
    const wrapIds = env.recipients.map(x => toHex(x.device_id));
    checkEq(`${ev.name} recipients, in the envelope's order`, wrapIds, ev.recipients.map(r => r.device_id));
    checkEq(`${ev.name} recipients = wrap_ikm keys`, wrapIds, Object.keys(ev.wrap_ikm).sort());
    if (ev.kind === 1) {
      checkEq(`${ev.name} circle envelope goes to every receiving device but the sender (§7.2)`, wrapIds,
        K.receivingDevices(st).map(d => toHex(d.device_id)).filter(id => id !== sender.device_id));
    }
    checkEq(`${ev.name} padded_length`, K.pad(X(ev.payload_bytes)).length, ev.padded_length);
    typesSeen.add(ev.payload.t);
    for (const rcp of ev.recipients) {
      checkEq(`${ev.name} recipient ${rcp.device} device_id`, devices.get(rcp.device)?.device_id, rcp.device_id);
      checkEq(`${ev.name} the server's copy for ${rcp.device}`, toHex(K.copyFor(upload, X(rcp.device_id))), toHex(copyOf(ev, rcp)));
      const res = await K.receiveEnvelope(await receiverCtx(ev.log_seq, rcp.device_id, rcp.keys), copyOf(ev, rcp));
      if (!check(`${ev.name} opened by ${rcp.device}`, res.ok, res.error)) continue;
      checkEq(`${ev.name} ${rcp.device} payload`, res.payload, ev.payload);
      checkEq(`${ev.name} ${rcp.device} payload bytes`, toHex(res.payloadBytes), ev.payload_bytes);
      checkEq(`${ev.name} ${rcp.device} padded length`, res.padded.length, ev.padded_length);
    }
    // Byte-exact rebuild (§3.5 "seal" check: fixed message secret and HPKE ephemeral keys).
    const recipients = env.recipients.map(x => ({ ...K.findDevice(st, x.device_id).device, suite: x.suite, ikmE: X(ev.wrap_ikm[toHex(x.device_id)]) }));
    const rebuilt = await K.sealEnvelope({
      header: { kind: ev.kind, circle_id: X(L.circle_id), sender_device_id: X(sender.device_id), seq: ev.seq, sent_at: ev.sent_at, ttl_s: ev.ttl_s, log_head: X(ev.log_head) },
      recipients, payload: X(ev.payload_bytes), signer: sender.signer, messageSecret: X(ev.message_secret),
    });
    checkEq(`${ev.name} bodies rebuilt byte-for-byte`, rebuilt.bodies.map(b => toHex(b.body)), ev.recipients.map(r => r.body));
    await checkSignedAgain(`${ev.name} rebuilt byte-for-byte`, rebuilt.envelope, ev.envelope, async b => {
      const v = K.parseEnvelope(b);
      return K.verify(sender.signer.pub, 'envelope', v.signed, v.sig);
    });
  });
}
for (const ev of V.envelopes.invalid) {
  await attempt(`invalid envelope ${ev.name}`, async () => {
    const res = await K.receiveEnvelope(await receiverCtx(ev.log_seq, ev.receiver_device_id, ev.receiver_keys), X(ev.copy));
    checkEq(`invalid ${ev.name} (${ev.description})`, outcome(res), ev.error);
    check(`invalid ${ev.name}: against the sender, by its seq`, res.against === (ev.against_sender ? K.parseEnvelope(X(ev.copy)).seq : undefined));
    checkEq(`invalid ${ev.name} receiver_device_id`, devices.get(ev.receiver)?.device_id, ev.receiver_device_id);
    // `server_error` is what a server answers to the upload (§7.5); null means it has no grounds to refuse and stores it.
    checkEq(`invalid ${ev.name}: server outcome`, serverOutcome(await K.serverCheckEnvelope(serverCtx(ev.log_seq), X(ev.upload))), ev.server_error ?? 'stored');
  });
}
await attempt('a forged envelope with a long recipient list', async () => {
  // §7.6 steps 6 and 10: a list as long as the record is refused for its signature, with the same
  // reason as before, and isn't built until the signature has verified and the count is known to be short.
  const ev = V.envelopes.valid[0];
  const rcp = ev.recipients[0];
  const real = X(ev.envelope);
  const n = 70000;
  const forge = list => concat(real.slice(0, 88), K.vec32(list), K.vec32(new Uint8Array(272)), new Uint8Array(64));
  const forged = forge(new Uint8Array(n * K.RECIPIENT_LEN).fill(1));
  checkEq('a forged long list: its count comes from its length', K.parseEnvelope(forged).recipientCount, n);
  // Parsing makes one copy of the record, and every part is a view of it.
  const parts = K.parseEnvelope(forged);
  checkEq('a parsed envelope is one copy, apart from the bytes parsed',
    [parts.header, parts.throughRecipients, parts.ciphertext, parts.envelope, parts.signed, parts.rest].every(x => x.buffer === parts.envelope.buffer)
      && parts.envelope.buffer !== forged.buffer && parts.envelope.buffer.byteLength === forged.length, true);
  const ctx = await receiverCtx(ev.log_seq, rcp.device_id, rcp.keys);
  checkEq('a forged long list is refused for its signature', outcome(await K.receiveEnvelope(ctx, forged)), 'bad_signature');
  checkEq('a list cut off mid-recipient is malformed', outcome(await K.receiveEnvelope(ctx, forge(new Uint8Array(n * K.RECIPIENT_LEN - 1)))), 'malformed');
});
await attempt('replay', async () => {
  const rp = V.envelopes.replay;
  const ctx = await receiverCtx(rp.log_seq, rp.receiver_device_id, rp.receiver_keys);
  const results = [];
  for (const raw of rp.sequence) results.push(outcome(await K.receiveEnvelope(ctx, X(raw))));
  checkEq('replay sequence', results, rp.results);
  // Retention (§7.6): the pair may be forgotten 31 days after sent_at, when step 8 refuses it anyway.
  const sentAt = Number(K.parseEnvelope(X(rp.sequence[0])).sent_at);
  const later = sentAt + Number(K.MAX_ENVELOPE_AGE_MS) + 1;
  K.pruneReplayRecord(ctx.replay, later);
  checkEq('after pruning, the old envelope is refused as expired', outcome(await K.receiveEnvelope({ ...ctx, now: later }, X(rp.sequence[0]))), 'expired');
});
await attempt('server_repost', async () => {
  // §7.5: posting is idempotent. The same bytes again are a success; other bytes under the same (sender, seq) are a replay.
  const rp = V.envelopes.server_repost;
  const sctx = serverCtx(rp.log_seq);
  const results = [];
  for (const raw of rp.sequence) results.push(serverOutcome(await K.serverCheckEnvelope(sctx, X(raw))));
  checkEq('server repost sequence', results, rp.results);
});
for (const ev of V.envelopes.server_rejects) {
  await attempt(`server_rejects ${ev.name}`, async () => {
    checkEq(`server_rejects ${ev.name} (${ev.description}): server`, serverOutcome(await K.serverCheckEnvelope(serverCtx(ev.log_seq), X(ev.upload))), ev.server_error);
    const res = await K.receiveEnvelope(await receiverCtx(ev.log_seq, ev.receiver_device_id, ev.receiver_keys), X(ev.copy));
    if (check(`server_rejects ${ev.name}: ${ev.receiver} still opens it`, res.ok, res.error)) {
      checkEq(`server_rejects ${ev.name}: payload`, res.payload, ev.payload);
    }
  });
}
for (const ev of V.envelopes.tells) {
  await attempt(`tells ${ev.name}`, async () => {
    const ctx = await receiverCtx(ev.log_seq, ev.receiver_device_id, ev.receiver_keys);
    ctx.changesSeen = new Map(ev.changes_seen.map(c => [Number(c.seq), c.at]));
    ctx.wallNow = ev.wall_now;
    const res = await K.receiveEnvelope(ctx, X(ev.copy));
    if (!check(`tells ${ev.name} (${ev.description}): opened`, res.ok, res.error)) return;
    checkEq(`tells ${ev.name}: payload`, res.payload, ev.payload);
    checkEq(`tells ${ev.name}: unheard`, res.unheard, ev.unheard.map(Number));
    checkEq(`tells ${ev.name}: left out`, res.leftOut.map(d => toHex(d.device.device_id)).sort(), ev.left_out);
    // A state kept from before every change was listed knows of the last alone.
    const old = { ...ctx.state };
    delete old.receivingChanges;
    checkEq(`tells ${ev.name}: from an older state`, (await K.receiveEnvelope({ ...ctx, state: old, replay: K.newReplayRecord() }, X(ev.copy))).unheard,
      ev.unheard.map(Number).filter(s => BigInt(s) === ctx.state.receivingChangedSeq));
  });
}
await attempt('payload limits', async () => {
  // §8.1, by hand: the edges on both sides, independent of the vectors.
  const ok = o => K.parsePayloadJSON(utf8(typeof o === 'string' ? o : JSON.stringify(o))) !== null;
  const nest = n => { let v = 1; for (let i = 1; i < n; i++) v = { a: v }; return { t: 'x', v }; };
  check('8 levels are accepted and 9 refused', ok(nest(8)) && !ok(nest(9)));
  check('a 4,096-byte string is accepted and 4,097 refused', ok({ t: 'x', s: 'a'.repeat(4096) }) && !ok({ t: 'x', s: 'a'.repeat(4097) }));
  check('string length is counted in UTF-8 bytes', !ok({ t: 'x', s: 'é'.repeat(2049) }) && ok({ t: 'x', s: 'é'.repeat(2048) }));
  check('a key longer than 4,096 bytes is refused', !ok({ t: 'x', ['k'.repeat(4097)]: 1 }));
  check('a top-level avatar may hold 43,700 bytes, and no more', ok({ t: 'profile', avatar: 'A'.repeat(43700) }) && !ok({ t: 'profile', avatar: 'A'.repeat(43701) })
    && !ok({ t: 'profile', avatar: 'é'.repeat(21851) }));
  check('an avatar deeper down is an ordinary string', !ok({ t: 'profile', x: { avatar: 'A'.repeat(4097) } }));
  check('256 array items are accepted and 257 refused', ok({ t: 'x', a: new Array(256).fill(0) }) && !ok({ t: 'x', a: new Array(257).fill(0) }));
  check('whole numbers up to 2^53 - 1 either side of zero', ok('{"t":"x","n":9007199254740991}') && ok('{"t":"x","n":-9007199254740991}')
    && !ok('{"t":"x","n":9007199254740992}') && !ok('{"t":"x","n":-9007199254740992}'));
  check('1.0 and 1e3 are whole; 1.5 and 1e-1 are not', ok('{"t":"x","n":1.0}') && ok('{"t":"x","n":1e3}') && !ok('{"t":"x","n":1.5}') && !ok('{"t":"x","n":1e-1}'));
  check('true, false and null are allowed', ok('{"t":"x","a":true,"b":false,"c":null}'));
  check('an unpaired surrogate is refused, in a value, a key or an avatar',
    !ok('{"t":"x","s":"\\ud800"}') && !ok('{"t":"x","\\udc00":1}') && !ok('{"t":"profile","avatar":"\\ud800"}') && ok('{"t":"x","s":"\\ud83d\\ude00"}'));
  check('NaN and Infinity are not JSON', !ok('{"t":"x","n":NaN}') && !ok('{"t":"x","n":Infinity}'));
  check('the top level must be an object with a string "t"', !ok('[1]') && !ok('"x"') && !ok('{"t":1}') && !ok('{}') && ok('{"t":""}'));
  check('a key twice in one object is refused: at the top, deeper down, in an array\'s item, with an escape, beyond the BMP, and the empty key',
    !ok('{"t":"x","a":1,"a":2}') && !ok('{"t":"x","t":"y"}') && !ok('{"t":"x","o":{"a":1,"a":1}}') && !ok('{"t":"x","l":[{"a":1,"a":2}]}')
    && !ok('{"t":"x","a":1,"\\u0061":2}') && !ok('{"t":"x","\ud83d\ude00":1,"\\ud83d\\ude00":2}') && !ok('{"t":"x","":1,"":2}')
    && !ok('{"t":"x","a\\"b":1,"a\\u0022b":2}'));
  check('the same key in different objects is no repeat, nor is a value that reads like a key',
    ok('{"t":"x","a":{"t":"x","a":1},"b":{"a":2},"l":[{"a":1},{"a":2}]}') && ok('{"t":"x","a":"t","b":["a","a","{\\"a\\":1,\\"a\\":2}"]}')
    && ok('{"t":"x","a":[[],{}],"b":{},"c":[{},{"a":[]}]}') && ok(' { "t" : "x" , "a" : [ 1 , { "a" : 1 } ] , "b" : 1 } '));
});
checkEq('the valid envelopes carry every payload type of §8.2, a type nobody knows and the limits test',
  [...typesSeen].sort(),
  ['chat', 'checkin', 'evt', 'future_thing', 'hb', 'ik', 'loc', 'pause_deny', 'pause_req', 'presence', 'profile', 'refresh',
    'refresh_req', 'sig', 'sos', 'test_limits', 'walk', 'watch_grant', 'welcome']);

// ---------------------------------------------------------------------------
// Stored objects (§8.7)
// ---------------------------------------------------------------------------

group('stored_objects');
const SO = V.stored_objects;
const objState = mainStates[SO.log_seq];
const objOutcome = r => (r.ok ? 'ok' : r.held ? 'held' : r.error);
const objServer = async (raw, { holds = null, state = objState.pub, repair = false } = {}) => {
  const store = new Map(holds ? [[toHex(X(holds).slice(17, 33)), X(holds)]] : []);
  const r = await K.serverCheckObject({ state, store, repair }, X(raw));
  return r.ok ? (r.duplicate ? 'duplicate' : null) : r.error;
};
const objOpen = (raw, { state = objState.client, secrets = baseSecrets, accepted = null } = {}) =>
  K.receiveObject({ state, secrets, accepted }, X(raw));
for (const o of SO.valid) {
  await attempt(`object ${o.name}`, async () => {
    const res = await objOpen(o.raw);
    if (check(`${o.name} opened (${o.description})`, res.ok, objOutcome(res))) {
      checkEq(`${o.name} payload`, res.payload, o.payload);
      checkEq(`${o.name} payload bytes`, toHex(res.payloadBytes), o.payload_bytes);
    }
    checkEq(`${o.name} server outcome`, await objServer(o.raw, { holds: o.server_holds }), o.server_error);
    const parsed = K.parseObject(X(o.raw));
    checkEq(`${o.name} fields`, { id: parsed.object_id, rev: parsed.rev, epoch: parsed.epoch, head: parsed.log_head, nonce: parsed.nonce },
      { id: o.object_id, rev: o.rev, epoch: o.epoch, head: o.log_head, nonce: o.nonce });
    checkEq(`${o.name} object ID from its type and id`, toHex(await K.objectId(o.payload.t, K.b64uDecode(o.payload.id))), o.object_id);
    checkEq(`${o.name} padded_length`, K.pad(X(o.payload_bytes)).length, o.padded_length);
    const author = devices.get(o.author);
    const rebuilt = await K.sealObject({
      header: { circle_id: X(L.circle_id), object_id: X(o.object_id), rev: BigInt(o.rev), author_device_id: X(author.device_id),
        epoch: o.epoch, log_head: X(o.log_head) },
      payload: X(o.payload_bytes), epochSecret: baseSecrets.get(o.epoch), signer: author.signer, nonce: X(o.nonce),
    });
    await checkSignedAgain(`${o.name} rebuilt byte-for-byte`, rebuilt, o.raw, async b => {
      const v = K.parseObject(b);
      return K.verify(author.signer.pub, 'object', v.signed, v.sig);
    });
  });
}
for (const o of SO.invalid) {
  await attempt(`invalid object ${o.name}`, async () => {
    const accepted = o.accepted_rev ? { rev: BigInt(o.accepted_rev), raw: null } : null;
    checkEq(`invalid ${o.name} (${o.description})`, objOutcome(await objOpen(o.raw, { accepted })), o.error);
    checkEq(`invalid ${o.name}: server outcome`, await objServer(o.raw, { holds: o.server_holds }), o.server_error);
  });
}
for (const q of SO.sequences) {
  await attempt(`object sequence ${q.name}`, async () => {
    const accepted = new Map(), got = [];
    for (const raw of q.sequence) {
      const id = raw.slice(34, 66);   // object_id, bytes 17 to 33, in hex
      const r = await objOpen(raw, { accepted: accepted.get(id) ?? null });
      if (r.ok) accepted.set(id, { rev: r.object.rev, raw: X(raw) });
      got.push(objOutcome(r));
    }
    checkEq(`sequence ${q.name} (${q.description})`, got, q.results);
  });
}
for (const q of SO.server_sequences) {
  await attempt(`object server sequence ${q.name}`, async () => {
    const store = new Map(q.holds.map(h => [toHex(X(h).slice(17, 33)), X(h)]));
    const got = [];
    for (const raw of q.sequence) {
      const r = await K.serverCheckObject({ state: objState.pub, store, repair: q.repair }, X(raw));
      got.push(r.ok ? (r.duplicate ? 'duplicate' : 'stored') : r.error);
    }
    checkEq(`server sequence ${q.name} (${q.description})`, got, q.results);
  });
}
for (const o of SO.server_rejects) {
  await attempt(`object server_rejects ${o.name}`, async () => {
    let { client, pub } = objState;
    for (const raw of o.extra_entries) {
      client = (await K.processEntry(client, X(raw), { mode: 'client', secrets: baseSecrets })).state;
      pub = (await K.processEntry(pub, X(raw), { mode: 'public' })).state;
    }
    checkEq(`server_rejects ${o.name}: server`, await objServer(o.raw, { state: pub }), o.server_error);
    const res = await objOpen(o.raw, { state: client });
    if (check(`server_rejects ${o.name}: devices still open it`, res.ok, objOutcome(res))) checkEq(`server_rejects ${o.name}: payload`, res.payload, o.payload);
  });
}
await attempt('objects held', async () => {
  // Beyond the vectors: a device without the epoch's secret, or whose private state is frozen, holds an object.
  const byName = name => [...SO.valid, ...SO.invalid].find(o => o.name === name);
  const current = objState.client.epoch;
  const without = new Map([...baseSecrets].filter(([e]) => e !== current));
  checkEq('held without the epoch secret', objOutcome(await objOpen(byName('o1').raw, { secrets: without })), 'held');
  checkEq("held with a secret that doesn't match the commitment",
    objOutcome(await objOpen(byName('o1').raw, { secrets: new Map([...baseSecrets, [current, baseSecrets.get(0)]]) })), 'held');
  checkEq("opened without a later epoch's secret", objOutcome(await objOpen(byName('o5').raw, { secrets: without })), 'ok');
  let frozen = K.emptyState();
  for (const ent of L.entries) frozen = (await K.processEntry(frozen, X(ent.raw), { mode: 'client', secrets: new Map([[0, baseSecrets.get(0)]]) })).state;
  check('a state frozen from the first entry with details in epoch 1', frozen.locked !== null);
  checkEq('held while frozen: a place', objOutcome(await objOpen(byName('o2').raw, { state: frozen })), 'held');
  checkEq("held while frozen: a teen's change to another's place", objOutcome(await objOpen(byName('not_allowed_teen_changes_other').raw, { state: frozen })), 'held');
  checkEq('refused while frozen: not an object type', objOutcome(await objOpen(byName('wrong_object_envelope_type').raw, { state: frozen })), 'wrong_object');
  checkEq('the largest object', K.MAX_OBJECT, 93 + 12 + 4 + 65536 + 16 + 64);
});

// ---------------------------------------------------------------------------
// The secrets a device keeps from a welcome or refresh (§8.5)
// ---------------------------------------------------------------------------

group('welcomes');
for (const c of V.welcomes) {
  await attempt(`welcome ${c.name}`, async () => {
    const payload = K.parsePayloadJSON(utf8(JSON.stringify(c.payload)));
    check(`${c.name}: the payload parses`, payload !== null);
    const got = await K.epochSecretsFrom(payload, mainStates[c.log_seq].client);
    if (c.head_unknown) {
      check(`${c.name}: the head isn't in the log yet`, got === null);
      return;
    }
    checkEq(`${c.name}: the epochs kept`, got === null ? null : [...got.keys()].sort((a, b) => a - b), c.keeps);
    for (const [e, secret] of got ?? []) checkEq(`${c.name}: the secret of epoch ${e}`, toHex(secret), toHex(baseSecrets.get(e)));
  });
}

// ---------------------------------------------------------------------------
// Padding, approx, safety codes
// ---------------------------------------------------------------------------

group('padding');
for (const t of V.padding.valid) {
  const p = new Uint8Array(t.payload_length).fill(parseInt(t.payload_byte, 16));
  const padded = K.pad(p);
  checkEq(`pad(${t.payload_length}) length`, padded.length, t.padded_length);
  checkEq(`pad(${t.payload_length}) sha256`, toHex(await K.sha256(padded)), t.padded_sha256);
  checkEq(`unpad(pad(${t.payload_length}))`, toHex(K.unpad(padded) ?? new Uint8Array([0xde, 0xad])), toHex(p));
}
for (const t of V.padding.pad_to) {
  // §7.4 PadTo: a fixed size, used for log details (512) and pushes (2,560).
  const p = new Uint8Array(t.payload_length).fill(parseInt(t.payload_byte, 16));
  const padded = K.padTo(p, t.to);
  checkEq(`padTo(${t.payload_length}, ${t.to}) length`, padded.length, t.to);
  checkEq(`padTo(${t.payload_length}, ${t.to}) sha256`, toHex(await K.sha256(padded)), t.padded_sha256);
  checkEq(`unpadTo(padTo(${t.payload_length}, ${t.to}))`, toHex(K.unpadTo(padded, t.to) ?? new Uint8Array([0xde, 0xad])), toHex(p));
  check(`unpadTo(${t.to}) refuses another length`, K.unpadTo(concat(padded, new Uint8Array(1)), t.to) === null && K.unpadTo(padded.slice(0, -1), t.to) === null);
}
for (const t of V.padding.invalid) check(`unpad rejects: ${t.description}`, K.unpad(X(t.padded)) === null);
check('pad rejects 65,536 bytes', throws(() => K.pad(new Uint8Array(65536))));
check('padTo rejects a payload that leaves no room for the marker', throws(() => K.padTo(new Uint8Array(512), 512)) && !throws(() => K.padTo(new Uint8Array(511), 512)));

group('approx');
for (const t of V.approx) checkEq(`approx(${t.lat}, ${t.lon})`, K.approxPosition(t.lat, t.lon), { lat: t.approx_lat, lon: t.approx_lon });

group('report_times');
for (const t of V.report_times) {
  const before = JSON.stringify(t.payload);
  const got = K.countTimes(t.payload, t.sent_at, t.received_at, t.now);
  checkEq(`times: ${t.name}`, { payload: got.payload, sent_at: got.sentAt, received_at: got.receivedAt }, t.counted);
  checkEq(`times: ${t.name} leaves what was sent as it is`, JSON.stringify(t.payload), before);
}

group('safety_codes');
for (const t of V.safety_codes) {
  await attempt(`safety ${t.a}/${t.b}`, async () => {
    // §11: the code follows each person's current identity key.
    checkEq(`${t.a} ik_pub`, t.ik_pub_a, people.get(t.a).ik_pub);
    checkEq(`${t.b} ik_pub`, t.ik_pub_b, people.get(t.b).ik_pub);
    checkEq(`half(${t.a})`, await K.safetyHalf(X(t.ik_pub_a)), t.half_a);
    checkEq(`half(${t.b})`, await K.safetyHalf(X(t.ik_pub_b)), t.half_b);
    const ab = await K.safetyCode(X(t.ik_pub_a), X(t.ik_pub_b));
    const ba = await K.safetyCode(X(t.ik_pub_b), X(t.ik_pub_a));
    checkEq(`code(${t.a}, ${t.b})`, ab.display, t.code);
    checkEq(`code(${t.b}, ${t.a})`, ba.display, t.code);
    check(`code(${t.a}, ${t.b}) is 60 digits in twelve groups of five`, /^(\d{5} ){11}\d{5}$/.test(t.code) && ab.digits.length === 60);
    checkEq(`qr(${t.a}, ${t.b})`, ab.qr, t.qr);
    checkEq(`qr(${t.b}, ${t.a})`, ba.qr, t.qr);
    const [lo, hi] = [t.ik_pub_a, t.ik_pub_b].sort();
    checkEq(`qr(${t.a}, ${t.b}) holds version 0 and both keys, lower first`, toHex(K.readCode('KFV0', t.qr)), '00' + lo + hi);
  });
}

// ---------------------------------------------------------------------------
// Invite, join request and join result
// ---------------------------------------------------------------------------

group('invite');
await attempt('invite', async () => {
  const iv = V.invite;
  const bytes = X(iv.invite);
  const f = K.parseInvite(bytes);
  checkEq('invite fields', {
    server_url: f.server_url, server_key: f.server_key, circle_id: f.circle_id, secret: f.secret,
    inviter_ik_pub: f.inviter_ik_pub, expires_at: f.expires_at, reg_token: f.reg_token, terms_salt: f.terms_salt,
    terms: f.terms_bytes, circle_name: f.circle_name, inviter_name: f.inviter_name, guardian_names: f.guardian_names,
  }, iv.fields);
  // The terms travel in the invite, so the invitee sees what they are agreeing to before they join.
  checkEq('invite terms', { role: f.terms.role, teen_until: f.terms.teen_until, guardians: f.terms.guardians, rules: f.terms.rules }, iv.terms);
  checkEq('terms re-serialized', toHex(K.serializeMemberTerms(f.terms)), iv.fields.terms);
  check('one guardian name per guardian', f.guardian_names.length === f.terms.guardians.length);
  checkEq('invite re-serialized', toHex(K.serializeInvite(f)), iv.invite);
  checkEq('code', K.inviteCode(bytes), iv.code);
  checkEq('code read back', toHex(K.readCode('KFI0', iv.code)), iv.invite);
  check('a code with another prefix is refused', throws(() => K.readCode('KFL0', iv.code)));
  checkEq('link', K.inviteLink(iv.link_base, bytes), iv.link);
  check('the link is on the app\'s own origin, never the family\'s server', !iv.link.startsWith(f.server_url) && iv.link.startsWith(iv.link_base + '/join#'));
  checkEq('invite_id', toHex(await K.inviteId(f.secret)), iv.invite_id);
  checkEq('join_key', toHex(await K.joinKey(f.secret)), iv.join_key);
  checkEq('join_result_key', toHex(await K.joinResultKey(f.secret)), iv.join_result_key);
  checkEq('terms_commit', toHex(await K.termsCommit(f.terms_salt, f.terms_bytes)), iv.terms_commit);
  checkEq('invite circle_id is the log circle', toHex(f.circle_id), L.circle_id);
  checkEq('invite server_key is the server key', toHex(f.server_key), V.auth.server_key);

  const jrv = iv.join_request;
  const jr = await K.openJoinRequest(X(jrv.message), f.secret);
  checkEq('join request contents',
    { nonce: jr.nonce, cert: jr.cert, chain: jr.chain, bundle: jr.bundle, commit: jr.terms_commit, consent: jr.consent_sig, name: jr.name },
    { nonce: jrv.nonce, cert: jrv.cert, chain: jrv.chain, bundle: jrv.bundle, commit: iv.terms_commit, consent: jrv.consent, name: jrv.name });
  checkEq('join request invite_id', toHex(jr.invite_id), iv.invite_id);
  const c = await K.checkJoinRequest(jr, f, jrv.now);
  check('join request certificate well-formed, proves its account, from a phone or tablet', c.certValid);
  check('join request bundle valid for the certificate and current', c.bundleValid);
  check('join request commits to the terms in the invite', c.termsMatch);
  check('join request consent signature valid', c.consentValid);
  const other = { ...f, terms_bytes: K.serializeMemberTerms({ ...f.terms, teen_until: f.terms.teen_until + 1n }) };
  check('the same request against other terms is refused', !(await K.checkJoinRequest(jr, other, jrv.now)).termsMatch);
  const maya = people.get('maya');
  await checkSignedAgain('consent recomputed with the invitee IK',
    await K.joinConsent(maya.ikSigner, f.circle_id, jr.invite_id, jr.cert, jr.bundle, jr.terms_commit), jrv.consent,
    async sig => (await K.checkJoinRequest({ ...jr, consent_sig: sig }, f, jrv.now)).consentValid);
  checkEq('join request rebuilt byte-for-byte',
    toHex(await K.sealJoinRequest(f.secret, { cert: jr.cert, chain: jr.chain, bundle: jr.bundle, terms_commit: jr.terms_commit, consent_sig: jr.consent_sig, name: jr.name }, jr.nonce)), jrv.message);

  // The log entry that adds Maya carries the same invite, terms commitment and consent.
  const ent = L.entries[iv.log_entry_seq];
  const e = K.parseEntryFraming(X(ent.raw));
  const b = K.parseEntryBody(e.type, e.body);
  checkEq(`log entry ${iv.log_entry_seq} is ADD_MEMBER with the same invite_id, terms_commit, consent, cert and bundle`,
    { type: e.type, invite_id: b.invite_id, commit: b.terms_commit, consent: b.consent_sig, cert: b.cert.raw, bundle: b.bundle.raw },
    { type: K.ENTRY.ADD_MEMBER, invite_id: iv.invite_id, commit: iv.terms_commit, consent: jrv.consent, cert: jrv.cert, bundle: jrv.bundle });
  checkEq(`log entry ${iv.log_entry_seq} invite_secret`, ent.invite_secret, iv.fields.secret);
  checkEq(`log entry ${iv.log_entry_seq} terms are the invite's`, [ent.terms_salt, ent.terms], [iv.fields.terms_salt, iv.fields.terms]);

  // §9.3: the inviter's device answers through the same mailbox.
  for (const [name, r] of Object.entries(iv.join_result)) {
    const got = await K.openJoinResult(X(r.message), f.secret);
    checkEq(`join result ${name}`, { outcome: got.outcome, head: got.head, nonce: got.nonce }, { outcome: r.outcome, head: r.head, nonce: r.nonce });
    checkEq(`join result ${name} rebuilt byte-for-byte`, toHex(await K.sealJoinResult(f.secret, r.outcome, X(r.head), X(r.nonce))), r.message);
  }
  checkEq('join result "added" carries the hash of the ADD_MEMBER entry', iv.join_result.added.head, ent.hash);
  checkEq('join result outcomes', [iv.join_result.added.outcome, iv.join_result.declined.outcome], [K.JOIN_ADDED, K.JOIN_DECLINED]);
  check('a join result is not readable with the join request key',
    await K.aeadOpen(await K.joinKey(f.secret), X(iv.join_result.added.nonce), X(iv.join_result.added.message).slice(33), X(iv.join_result.added.message).slice(0, 17)) === null);

  // §9.2 checks by the new member's client.
  checkEq('genesis hash gives the invite circle_id', toHex((await K.H('circle-id', X(L.entries[0].raw))).slice(0, 16)), toHex(f.circle_id));
  const authorAtAdd = K.findDevice(mainStates[iv.log_entry_seq - 1].client, e.author);
  checkEq('ADD_MEMBER authored by a device of inviter_ik_pub', authorAtAdd ? toHex(authorAtAdd.member.ik_pub) : null, toHex(f.inviter_ik_pub));
  const me = mainStates[iv.log_entry_seq].client.members.get(toHex(c.cert.account_id));
  checkEq('the log gives the new member exactly the terms of the invite',
    { role: me?.role, teen_until: me?.teen_until, guardians: me?.guardians, rules: me?.rules },
    { role: f.terms.role === 2 ? 'teen' : 'adult', teen_until: f.terms.teen_until, guardians: f.terms.guardians.map(toHex), rules: f.terms.rules });
});

// ---------------------------------------------------------------------------
// Device linking
// ---------------------------------------------------------------------------

/** One device_link exchange, `D`, whose ADD_DEVICE entry is in the log `logV` with the states after each of its entries. */
async function checkLink(vname, D, logV, logStates) {
  await attempt(`device_link.${vname}`, async () => {
    const T = s => `${vname}: ${s}`;
    const existing = devices.get(D.existing_device);
    const fresh = devices.get(D.new_device);
    const person = existing.person;
    const linkBytes = X(D.link);
    const link = K.parseLink(linkBytes);
    checkEq(T('link fields'),
      { direction: link.direction, secret: link.secret, server_key: link.server_key, server_url: link.server_url },
      { direction: D.direction, secret: D.secret, server_key: V.auth.server_key, server_url: V.auth.server_url });
    checkEq(T('link re-serialized'), toHex(K.serializeLink(link)), D.link);
    checkEq(T('code text'), K.linkCodeText(linkBytes), D.code_text);
    checkEq(T('code text read back'), toHex(K.readCode('KFL0', D.code_text)), D.link);
    check(T('the code is not a URL'), !/^[a-z][a-z0-9+.-]*:/i.test(D.code_text));
    checkEq(T('link_id'), toHex(await K.linkId(link.secret)), D.link_id);
    checkEq(T('link_key'), toHex(await K.linkKey(link.secret)), D.link_key);
    checkEq(T('link_confirm'), toHex(await K.linkConfirm(link.secret)), D.confirm);
    const lid = X(D.link_id);

    // Who the account is: in the code itself (direction 1), or in the existing device's offer (direction 2).
    let who;
    if (link.direction === 1) {
      who = { account_id: link.account_id, ik_pub: link.ik_pub };
      check(T('direction 1 has no offer'), !('offer' in D));
    } else {
      check(T('a direction 2 code names no account'), link.account_id === undefined && link.ik_pub === undefined);
      const offer = await K.openLinkMessage(X(D.offer), link.secret);
      checkEq(T('offer type / nonce'), { t: offer.msg_type, nonce: offer.nonce }, { t: K.LINK_OFFER, nonce: D.offer_nonce });
      who = K.parseOffer(offer.plaintext);
      checkEq(T('offer rebuilt byte-for-byte'), toHex(await K.sealLinkMessage(link.secret, K.LINK_OFFER, offer.plaintext, X(D.offer_nonce))), D.offer);
    }
    checkEq(T('account and identity key'), who, { account_id: D.account_id, ik_pub: D.ik_pub });
    checkEq(T('they are the existing device\'s account and its current identity key'), [D.account_id, D.ik_pub], [person.account_id, person.ik_pub]);

    // §10.2: commit, then the existing device's nonce, then the request. Neither side can steer the code.
    const messages = [
      ['commit', K.LINK_COMMIT, D.commit_message, D.commit_nonce, D.commit],
      ['nonce', K.LINK_NONCE, D.nonce_message, D.nonce_nonce, D.r_old],
      ['request', K.LINK_REQUEST, D.request, D.request_nonce, D.r_new + D.request_body],
    ];
    for (const [what, type, message, nonce, plaintext] of messages) {
      const m = await K.openLinkMessage(X(message), link.secret);
      checkEq(T(`${what} type / nonce / plaintext`), { t: m.msg_type, nonce: m.nonce, pt: m.plaintext }, { t: type, nonce, pt: plaintext });
      checkEq(T(`${what} rebuilt byte-for-byte`), toHex(await K.sealLinkMessage(link.secret, type, X(plaintext), X(nonce))), message);
    }
    checkEq(T('commit = H(link-commit, link_id ‖ r_new ‖ request body)'), toHex(await K.linkCommit(lid, X(D.r_new), X(D.request_body))), D.commit);
    checkEq(T('6-digit code'), await K.linkCode(lid, X(D.r_old), X(D.r_new), X(D.request_body)), D.code);
    check(T('the code depends on both nonces'),
      await K.linkCode(lid, X(D.r_new), X(D.r_old), X(D.request_body)) !== D.code || D.r_new === D.r_old);

    const chk = await K.checkLinkRequest({ secret: link.secret, direction: link.direction, accountId: who.account_id,
      commitMessage: X(D.commit_message), rOld: X(D.r_old), requestMessage: X(D.request), now: D.now });
    if (!check(T('the existing device accepts the request'), chk.ok, chk.error)) return;
    checkEq(T('the existing device computes the same code'), chk.code, D.code);
    const rq = chk.request;
    checkEq(T('request names the new device'), { dsk_pub: rq.dsk_pub, kind: rq.device_kind, name: rq.device_name },
      { dsk_pub: fresh.dsk_pub, kind: fresh.kind, name: D.device_name });
    check(T('request bundle is one of the new device\'s bundles'), fresh.bundles.includes(toHex(rq.bundle)));
    check(T('the kind fits the direction: phones and tablets scan, browsers and Home Assistant show'),
      link.direction === 1 ? K.isPhoneOrTablet(rq.device_kind) : rq.device_kind === K.KIND.WEB || K.isPresenceKind(rq.device_kind));

    // The new device's private key: X25519, then for a bundle with an X-Wing key its seed.
    const sk = X(D.new_device_dek_sk);
    const dekPub = await K.x25519PublicFromPrivate(sk.slice(0, 32));
    const reqBundle = K.parseKeyBundle(rq.bundle);
    checkEq(T('new_device_dek_sk is the key in the request bundle'), toHex(dekPub), toHex(reqBundle.dek_pub));
    checkEq(T('new_device_dek_sk holds an X-Wing seed exactly when the request bundle has an X-Wing key'), sk.length, reqBundle.pq_pub.length ? 64 : 32);
    const me = { dsk_pub: rq.dsk_pub, device_kind: rq.device_kind, dek: await K.importDecryptionKey(sk.slice(0, 32), dekPub) };
    const resp = K.parseLinkResponse(X(D.response));
    checkEq(T('response suite (§10.3)'), resp.suite, Number(D.suite ?? K.SUITE));
    checkEq(T('X-Wing exactly when the request bundle has an X-Wing key'), resp.suite === K.SUITE_XWING, K.hasPq(reqBundle));
    if (resp.suite === K.SUITE_XWING) {
      if (!XWING) return skipXWing();
      me.dek.pq = await K.importXWingKey(sk.slice(32));
      checkEq(T('the X-Wing seed is the key in the request bundle'), toHex(await K.xwingPublicFromSeed(sk.slice(32))), toHex(reqBundle.pq_pub));
    }
    const res = await K.openLinkResponse(X(D.response), link.secret, me, who);
    check(T('response passes the new device\'s checks'), res.ok, res.failures.join(', '));
    checkEq(T('response plaintext = response_payload'), res.plaintext ? new TextDecoder().decode(res.plaintext) : null, D.response_payload);
    checkEq(T('sender_cert is the existing device\'s certificate'), toHex(resp.sender_cert.raw), existing.cert);
    checkEq(T('response cert is the new device\'s certificate'), res.cert ? toHex(res.cert.raw) : null, fresh.cert);
    if (link.direction === 1) {
      // A phone or tablet gets the identity key, and the chain that ties it to the account ID.
      checkEq(T('response carries the identity key seed'), res.payload?.ik === undefined ? null : toHex(K.b64uDecode(res.payload.ik)), person.ik_seed);
      checkEq(T('response carries the identity chain'), res.payload?.chain === undefined ? null : toHex(K.b64uDecode(res.payload.chain)), person.chain);
    } else {
      check(T('response carries no identity key (web and Home Assistant never hold it)'), !!res.payload && !('ik' in res.payload) && !('chain' in res.payload));
    }
    // "fetches each circle's log, finds its ADD_DEVICE entry and checks each epoch secret against the log"
    const circles = res.payload?.circles ?? [];
    checkEq(T('response lists the one circle'), circles.map(c => toHex(K.b64uDecode(c.id))), [logV.circle_id]);
    const addIdx = logV.entries.findIndex(en => {
      const p = parseEntry(X(en.raw));
      return p.e.type === K.ENTRY.ADD_DEVICE && toHex(p.b.cert.raw) === fresh.cert && toHex(p.b.bundle.raw) === toHex(rq.bundle);
    });
    if (check(T('the log has the ADD_DEVICE entry with this cert and the request bundle'), addIdx >= 0)) {
      const at = logStates[addIdx].client;
      for (const c of circles) {
        for (const [ep, s] of c.epochs.entries()) {
          checkEq(T(`epoch ${ep} secret from the response matches the log`), toHex(await K.epochCommit(ep, K.b64uDecode(s))), at.commits.get(ep) ? toHex(at.commits.get(ep)) : null);
        }
        // §10.3: a Home Assistant install gets the circle's ID and no epoch secret.
        checkEq(T('response has every epoch up to the ADD_DEVICE entry, or none for a presence device'), c.epochs.length,
          K.isPresenceKind(rq.device_kind) ? 0 : at.epoch + 1);
      }
    }
    const rebuilt = await K.sealLinkResponse({
      lid, senderCert: X(existing.cert), senderSigner: existing.signer, newDeviceId: X(fresh.device_id),
      newDekPub: dekPub, newPqPub: reqBundle.pq_pub, suite: resp.suite, payload: utf8(D.response_payload), ikmE: X(D.response_ikm),
    });
    if (resp.suite === K.SUITE) {
      await checkSignedAgain(T('response rebuilt byte-for-byte'), rebuilt, D.response,
        async b => (await K.openLinkResponse(b, link.secret, me, who)).ok);
    } else {
      const again = await K.openLinkResponse(rebuilt, link.secret, me, who);
      check(T('a response sealed afresh with X-Wing opens'), again.ok && new TextDecoder().decode(again.plaintext) === D.response_payload,
        again.failures?.join(', '));
      const classical = { ...me, dek: { key: me.dek.key, pub: me.dek.pub } };
      check(T('without its X-Wing key the new device can\'t open it'), !(await K.openLinkResponse(X(D.response), link.secret, classical, who)).ok);
    }
    // The same response is refused by a device expecting another identity key.
    const wrong = await K.openLinkResponse(X(D.response), link.secret, me, { account_id: who.account_id, ik_pub: X(people.get('maya').ik_pub) });
    check(T('response refused when the identity key is not the expected one'), !wrong.ok);
    // A suite other than the two is malformed (§10.3).
    const r = X(D.response), at = 1 + 16 + K.CERT_LEN;
    r[at] = 0; r[at + 1] = 3;
    check(T('a response of suite 3 is malformed'), throws(() => K.parseLinkResponse(r)));
  });
}

group('device_link');
for (const vname of ['from_existing', 'from_new', 'from_new_home_assistant', 'from_existing_rotated']) {
  await checkLink(vname, V.device_link[vname], L, mainStates);
}
for (const t of V.device_link.refused) {
  await attempt(`device_link refused ${t.name}`, async () => {
    const r = await K.checkLinkRequest({ secret: X(t.secret), direction: t.direction, accountId: X(t.account_id),
      commitMessage: X(t.commit_message), rOld: X(t.r_old), requestMessage: X(t.request), now: t.now });
    check(`refused: ${t.name} (${t.description})`, !r.ok);
  });
}

// ---------------------------------------------------------------------------
// Recovery kits, setup codes, server moves
// ---------------------------------------------------------------------------

group('recovery_kits');
for (const t of V.recovery_kits) {
  await attempt(`recovery kit ${t.owner}`, async () => {
    const owner = people.get(t.owner);
    const bytes = K.readCode('KFR0', t.code);
    checkEq(`${t.owner} code holds the kit`, toHex(bytes), t.kit);
    checkEq(`${t.owner} code`, K.recoveryCode(X(t.kit)), t.code);
    const kit = K.parseRecoveryKit(bytes);
    checkEq(`${t.owner} kit fields`,
      { server_url: kit.server_url, server_key: kit.server_key, account_id: kit.account_id, ik_seed: kit.ik_seed, chain: kit.chain,
        recovery_dsk_seed: kit.recovery_dsk_seed, created_at: kit.created_at },
      { server_url: V.auth.server_url, server_key: V.auth.server_key, account_id: t.account_id, ik_seed: t.ik_seed, chain: t.chain,
        recovery_dsk_seed: t.recovery_dsk_seed, created_at: t.created_at });
    checkEq(`${t.owner} kit re-serialized`, toHex(K.serializeRecoveryKit(kit)), t.kit);
    checkEq(`${t.owner} kit is the owner's account, current identity key and chain`, [t.account_id, t.ik_seed, t.chain], [owner.account_id, owner.ik_seed, owner.chain]);
    const recoveryPub = await K.ed25519PublicFromSeed(kit.recovery_dsk_seed);
    checkEq(`${t.owner} recovery device ID`, toHex(await K.deviceIdOf(recoveryPub)), t.recovery_device_id);
    // What the kit is for: with nothing else, its holder can certify a new phone that the log will accept.
    const ik = await K.importSigningKey(kit.ik_seed);
    const cert = K.parseDeviceCert(await K.buildDeviceCert(ik, { account_id: kit.account_id, device_kind: K.KIND.PHONE, issued_at: kit.created_at, dsk_pub: recoveryPub }));
    check(`${t.owner} a certificate made from the kit is well-formed and proves the account`, await K.deviceCertWellFormed(cert) && await K.chainProves(cert, kit.links));
  });
}
await attempt('recovery kit in the log', async () => {
  const jr = devices.get('jordan/recovery');
  const kit = V.recovery_kits.find(k => k.owner === 'jordan');
  checkEq('Jordan\'s kit holds the recovery device of the log', [kit.recovery_device_id, kit.recovery_dsk_seed], [jr.device_id, jr.dsk_seed]);
  const f = K.findDevice(mainStates[L.final_seq].client, X(jr.device_id));
  check('it is active in the final state, as kind 5 with no encryption key', !!f && f.device.kind === K.KIND.RECOVERY && f.device.key_id === null);
});

group('setup');
await attempt('setup', async () => {
  const su = V.setup;
  const bytes = K.readCode('KFS0', su.code);
  checkEq('code holds the setup bytes', toHex(bytes), su.setup);
  checkEq('code', K.setupCode(X(su.setup)), su.code);
  const s = K.parseSetup(bytes);
  checkEq('setup fields', { server_url: s.server_url, server_key: s.server_key, reg_token: s.reg_token, expires_at: s.expires_at },
    { server_url: su.server_url, server_key: su.server_key, reg_token: su.reg_token, expires_at: su.expires_at });
  checkEq('setup re-serialized', toHex(K.serializeSetup(s)), su.setup);
  checkEq('setup names the server of these vectors', [su.server_url, su.server_key], [V.auth.server_url, V.auth.server_key]);
});

group('server_moves');
for (const t of V.server_moves) {
  await attempt(`server move ${t.name}`, async () => {
    const m = K.parseServerMove(X(t.move));
    checkEq(`${t.name} fields`, { old_url: m.old_url, old_key: m.old_key, new_url: m.new_url, new_key: m.new_key, issued_at: m.issued_at },
      { old_url: t.old_url, old_key: t.old_key, new_url: t.new_url, new_key: t.new_key, issued_at: t.issued_at });
    // §13.3: followed only when the key the client already trusts signed it.
    checkEq(`${t.name} (${t.description}) accepted by a client that trusts the old key`,
      await K.checkServerMove(X(t.move), X(V.auth.server_key), V.auth.server_url), t.valid);
    check(`${t.name} refused by a client that trusts another key`, !await K.checkServerMove(X(t.move), X(t.new_key === t.old_key ? people.get('jordan').ik_pub : t.new_key), V.auth.server_url));
    check(`${t.name} refused by a client that used another URL`, !await K.checkServerMove(X(t.move), X(V.auth.server_key), t.new_url));
    if (t.valid) {
      const server = await K.importSigningKey(X(V.auth.server_seed));
      await checkSignedAgain(`${t.name} rebuilt`, await K.buildServerMove(server, { old_url: t.old_url, new_url: t.new_url, new_key: X(t.new_key), issued_at: t.issued_at }), t.move,
        async b => K.checkServerMove(b, X(V.auth.server_key), V.auth.server_url));
    }
  });
}

// ---------------------------------------------------------------------------
// Share link
// ---------------------------------------------------------------------------

group('share_link');
await attempt('share_link', async () => {
  const sl = V.share_link;
  const secret = X(sl.secret);
  checkEq('link_id', toHex(await K.shareLinkId(secret)), sl.link_id);
  checkEq('share_key', toHex(await K.shareKey(secret)), sl.share_key);
  checkEq('url', await K.shareUrl(sl.server_url, secret), sl.url);
  const u = await K.openShareUpdate(X(sl.update.message), secret);
  checkEq('update fields', { seq: u.seq, expires_at: u.expires_at, nonce: u.nonce }, { seq: sl.update.seq, expires_at: sl.update.expires_at, nonce: sl.update.nonce });
  checkEq('update payload bytes', toHex(u.payloadBytes), sl.payload_bytes);
  checkEq('update payload', u.payload, sl.update.payload);
  checkEq('payload is a loc object plus name', u.payload.t, 'loc');
  checkEq('update rebuilt byte-for-byte',
    toHex(await K.sealShareUpdate(secret, { seq: sl.update.seq, expires_at: sl.update.expires_at }, X(sl.payload_bytes), X(sl.update.nonce))),
    sl.update.message);
  // Updates a viewer refuses (§12): the reason is the vector's, with a space for its underscore.
  for (const t of sl.refused) {
    const why = await K.openShareUpdate(X(t.message), secret).then(() => null, x => x.message);
    checkEq(`update refused: ${t.name} (${t.description})`, why, t.error.replace(/_/g, ' '));
  }
});

// ---------------------------------------------------------------------------
// Server identity and login
// ---------------------------------------------------------------------------

group('auth');
await attempt('auth', async () => {
  const a = V.auth;
  const serverKey = X(a.server_key);
  checkEq('server_key from server_seed', toHex(await K.ed25519PublicFromSeed(X(a.server_seed))), a.server_key);
  checkEq('the server key\'s fingerprint', await K.serverFingerprint(serverKey), a.fingerprint);
  const server = await K.importSigningKey(X(a.server_seed), serverKey);
  const info = K.parseServerInfo(X(a.server_info));
  checkEq('server_info fields', { url: info.server_url, key: info.server_key }, { url: a.server_url, key: a.server_key });
  check('server_info issued_at < expires_at', info.issued_at < info.expires_at);
  check('server_info verifies against the trusted key and URL', await K.checkServerInfo(X(a.server_info), serverKey, a.server_url));
  check('server_info rejected for another URL', !await K.checkServerInfo(X(a.server_info), serverKey, a.server_url + '/'));
  check('server_info rejected for another key', !await K.checkServerInfo(X(a.server_info), X(people.get('jordan').ik_pub), a.server_url));
  await checkSignedAgain('server_info rebuilt', await K.buildServerInfo(server, { server_url: info.server_url, issued_at: info.issued_at, expires_at: info.expires_at }), a.server_info,
    async b => K.checkServerInfo(b, serverKey, a.server_url));
  const dev = devices.get(a.device);
  checkEq('device_id', a.device_id, dev.device_id);
  check('challenge_sig verifies', await K.verifyChallenge(serverKey, X(a.challenge), X(a.device_id), a.expires_at, X(a.challenge_sig)));
  await checkSignedAgain('challenge_sig recomputed', await K.signChallenge(server, X(a.challenge), X(a.device_id), a.expires_at), a.challenge_sig,
    async sig => K.verifyChallenge(serverKey, X(a.challenge), X(a.device_id), a.expires_at, sig));
  check('device_sig verifies', await K.verifyLogin(X(dev.dsk_pub), serverKey, X(a.challenge), X(a.device_id), X(a.device_sig)));
  await checkSignedAgain('device_sig recomputed', await K.signLogin(dev.signer, serverKey, X(a.challenge), X(a.device_id)), a.device_sig,
    async sig => K.verifyLogin(X(dev.dsk_pub), serverKey, X(a.challenge), X(a.device_id), sig));
  check('device_sig does not verify for another server key', !await K.verifyLogin(X(dev.dsk_pub), X(people.get('jordan').ik_pub), X(a.challenge), X(a.device_id), X(a.device_sig)));
  check('time_sig verifies', await K.verifyTime(serverKey, X(a.nonce), a.server_time, X(a.time_sig)));
  await checkSignedAgain('time_sig recomputed', await K.signTime(server, X(a.nonce), a.server_time), a.time_sig,
    async sig => K.verifyTime(serverKey, X(a.nonce), a.server_time, sig));
  check('time_sig does not verify for another time', !await K.verifyTime(serverKey, X(a.nonce), a.server_time + 1, X(a.time_sig)));
});

// ---------------------------------------------------------------------------
// Silence watches, pushes and the relay signature (§14)
// ---------------------------------------------------------------------------

group('watch_grants');
await attempt('watch_grants', async () => {
  const W = V.watch_grants;
  // A server judges a grant from the public log alone.
  const st = mainStates[W.log_seq].pub;
  for (const t of W.grants) {
    checkEq(`${t.name} length`, X(t.grant).length, K.WATCH_GRANT_LEN);
    checkEq(`${t.name} (${t.description})`, await K.watchGrantValid(X(t.grant), st, W.now), t.valid);
  }
  const g = K.parseWatchGrant(X(W.grants[0].grant));
  checkEq('fields of the first grant',
    { circle_id: g.circle_id, watched_device_id: g.watched_device_id, watcher_account_id: g.watcher_account_id, after_min: g.after_min, issued_at: g.issued_at, not_after: g.not_after },
    W.fields);
  const watched = devicesById.get(W.fields.watched_device_id);
  await checkSignedAgain('the first grant rebuilt with the watched device\'s key',
    await K.buildWatchGrant(watched.signer, { circle_id: g.circle_id, watched_device_id: g.watched_device_id,
      watcher_account_id: g.watcher_account_id, after_min: g.after_min, issued_at: g.issued_at, not_after: g.not_after }), W.grants[0].grant,
    async b => K.watchGrantValid(b, st, W.now));
  check('a grant that is cut short is not valid', !await K.watchGrantValid(X(W.grants[0].grant).slice(0, -1), st, W.now));
  check('the first grant stops being valid at not_after', await K.watchGrantValid(X(W.grants[0].grant), st, W.fields.not_after - 1)
    && !await K.watchGrantValid(X(W.grants[0].grant), st, W.fields.not_after));
});

group('push');
await attempt('push', async () => {
  const P = V.push;
  const serverKey = X(P.server_key);
  checkEq('server_key is the server of these vectors', P.server_key, V.auth.server_key);
  const server = await K.importSigningKey(X(V.auth.server_seed), serverKey);
  for (const t of P.valid) {
    const sealed = X(t.sealed);
    checkEq(`${t.name} sealed length`, sealed.length, K.PUSH_SEALED);
    const got = await K.openPush(sealed, X(t.device_id), await keysFor(t.keys), serverKey, t.now);
    if (!check(`${t.name} (${t.description}) opens`, got.ok, got.error)) continue;
    checkEq(`${t.name} type / sent_at / body`, { type: got.type, sent_at: got.sent_at, body: got.body }, { type: t.type, sent_at: t.sent_at, body: t.body });
    const kid = toHex(sealed.slice(0, 8));
    // Sealed again for the same device and opened as a device opens it, which checks the signature.
    await checkSignedAgain(`${t.name} push rebuilt (server signature over device_id ‖ push)`, await K.buildPush(server, X(t.device_id), t.type, t.sent_at, X(t.body)), t.push,
      async b => (await K.openPush(await K.sealPush(b, X(t.device_id), X(dekByKeyId.get(kid).pub), X(t.ikm), X(dekByKeyId.get(kid).pq_pub)), X(t.device_id), await keysFor(t.keys), serverKey, t.now)).ok);
    checkEq(`${t.name} sealed rebuilt byte-for-byte`,
      toHex(await K.sealPush(X(t.push), X(t.device_id), X(dekByKeyId.get(kid).pub), X(t.ikm), X(dekByKeyId.get(kid).pq_pub))), t.sealed);
    if (t.type === K.PUSH.RECORDS) {
      checkEq(`${t.name} records re-serialized`,
        toHex(concat(...got.records.map(r => K.vec32(concat(K.u64(r.received_at), r.copy))))), t.body);
      // Each record is the device's copy of an envelope, which it treats like any other (§7.6).
      for (const r of got.records) {
        const ev = V.envelopes.valid.find(e => e.recipients.some(rcp => rcp.device_id === t.device_id && toHex(copyOf(e, rcp)) === toHex(r.copy)));
        if (!check(`${t.name} record is ${t.device}'s copy of one of the valid envelopes`, !!ev)) continue;
        const res = await K.receiveEnvelope(await receiverCtx(ev.log_seq, t.device_id, t.keys), r.copy);
        check(`${t.name} record opens on ${t.device}`, res.ok, res.error);
      }
    }
    if (t.type === K.PUSH.SILENCE) {
      checkEq(`${t.name} body`, toHex(concat(got.circle_id, got.watched_device_id, K.u64(got.last_seen_at))), t.body);
      checkEq(`${t.name} names the circle`, toHex(got.circle_id), L.circle_id);
    }
    check(`${t.name} is dropped by a device with another ID`, !(await K.openPush(sealed, X(devices.get('maya/phone').device_id), await keysFor(t.keys), serverKey, t.now)).ok);
  }
  for (const t of P.invalid) {
    const got = await K.openPush(X(t.sealed), X(t.device_id), await keysFor(t.keys), serverKey, t.now);
    check(`dropped: ${t.name} (${t.description})`, !got.ok);
  }
  const R = P.relay;
  const args = [X(R.capability), X(R.sealed), R.sent_at];
  check('relay signature verifies for its delivery type', await K.verifyRelayPush(serverKey, ...args, R.delivery, X(R.sig)));
  for (const d of Object.values(K.RELAY_DELIVERY).filter(x => x !== R.delivery)) {
    check(`relay signature does not verify as delivery ${d}`, !await K.verifyRelayPush(serverKey, ...args, d, X(R.sig)));
  }
  await checkSignedAgain('relay signature recomputed', await K.signRelayPush(server, ...args, R.delivery), R.sig,
    async sig => K.verifyRelayPush(serverKey, ...args, R.delivery, sig));
  check('relay refuses a delivery type it does not know', !await K.verifyRelayPush(serverKey, ...args, 4, await K.signRelayPush(server, ...args, 4)));
});

// ---------------------------------------------------------------------------
// Self-tests of the sending side with fresh randomness (not from the vectors): what a real
// client does, with random message secrets, details nonces and HPKE ephemeral keys.
// ---------------------------------------------------------------------------

group('fresh round trips');
await attempt('fresh round trips', async () => {
  const st = mainStates[L.final_seq].client;
  const keysOf = d => { const k = dekByKeyId.get(toHex(d.key_id)); return new Map([[k.key_id, k.imported]]); };
  // A circle envelope from Alex to every other receiving device.
  const sender = devices.get('alex/phone');
  const recipients = K.receivingDevices(st).filter(d => toHex(d.device_id) !== sender.device_id);
  const payload = utf8(JSON.stringify({ t: 'chat', id: K.b64uEncode(K.randomBytes(8)), text: 'dinner at 7?' }));
  const { upload } = await K.sealEnvelope({
    header: { kind: 1, circle_id: st.circle_id, sender_device_id: X(sender.device_id), seq: 99, sent_at: 1793808360000, ttl_s: 86400, log_head: st.head },
    recipients, payload, signer: sender.signer, senderPq: K.hasPq(K.findDevice(st, X(sender.device_id))?.device),
  });
  checkEq('fresh envelope stored by the server', serverOutcome(await K.serverCheckEnvelope({ state: mainStates[L.final_seq].pub, now: 1793808370000, replay: K.newReplayRecord() }, upload)), 'stored');
  for (const d of recipients) {
    const res = await K.receiveEnvelope({ state: st, now: 1793808370000, deviceId: d.device_id, keys: keysOf(d), replay: K.newReplayRecord() }, K.copyFor(upload, d.device_id));
    check(`fresh envelope opened by ${devicesById.get(toHex(d.device_id)).label}`, res.ok && bytesEqual(res.payloadBytes, payload), res.error);
  }
  check('no fresh envelope goes to the recovery device', !recipients.some(d => d.kind === K.KIND.RECOVERY) && K.activeDevices(st).some(d => d.kind === K.KIND.RECOVERY));
  // A REKEY by Jordan (an admin) with a fresh secret, processed in both modes and opened by every
  // receiving device; the same entry from Maya (not an admin) is fatal.
  const jordan = devices.get('jordan/phone');
  const secret = K.randomBytes(32);
  const buildRekey = async dev => {
    const hdr = { type: K.ENTRY.REKEY, circle_id: st.circle_id, seq: st.seq + 1n, prev_hash: st.head, created_at: 1793808420000n, author: X(dev.device_id), epoch: st.epoch };
    const wr = await K.sealWraps(K.receivingDevices(st), secret,
      r => K.epochWrapInfo(hdr.circle_id, hdr.seq, hdr.prev_hash, hdr.epoch + 1, r.device_id, r.key_id, r.suite));
    return { hdr, raw: await K.buildEntry(hdr, K.serializeEntryBody(K.ENTRY.REKEY, { epoch_commit: await K.epochCommit(st.epoch + 1, secret), wraps: wr }), dev.signer) };
  };
  const { hdr: header, raw: rekey } = await buildRekey(jordan);
  const secrets = new Map(baseSecrets).set(st.epoch + 1, secret);
  const byMaya = await K.processEntry(st, (await buildRekey(devices.get('maya/phone'))).raw, { mode: 'public' });
  checkEq('fresh REKEY by a non-admin is fatal', [byMaya.result, byMaya.reason], ['fatal', 'not_admin']);
  const byWeb = await K.processEntry(st, (await buildRekey(devices.get('jordan/web'))).raw, { mode: 'public' });
  checkEq('fresh REKEY by an admin\'s browser is fatal: a web device may not write it', [byWeb.result, byWeb.reason], ['fatal', 'kind_not_allowed']);
  const rc = await K.processEntry(st, rekey, { mode: 'client', secrets });
  const rp = await K.processEntry(mainStates[L.final_seq].pub, rekey, { mode: 'public' });
  checkEq('fresh REKEY outcome (client, public)', [rc.result, rp.result, rc.state.epoch], ['accepted', 'accepted', st.epoch + 1]);
  for (const d of K.receivingDevices(st)) {
    const o = await K.openWrap(rc.body.wraps, d.device_id, keysOf(d),
      w => K.epochWrapInfo(header.circle_id, header.seq, header.prev_hash, header.epoch + 1, w.recipient_device_id, w.key_id, w.suite));
    check(`fresh epoch wrap opened by ${devicesById.get(toHex(d.device_id)).label}`, o.secret && bytesEqual(o.secret, secret), o.error);
  }
  // A rename by Jordan in the new epoch, details sealed with a random nonce.
  const h2 = { type: K.ENTRY.POLICY, circle_id: st.circle_id, seq: header.seq + 1n, prev_hash: rc.hash, created_at: 1793808480000n, author: X(jordan.device_id), epoch: st.epoch + 1 };
  const name = 'Rivera–Okafor family';
  const det = await K.sealDetails(secret, K.serializeEntryHeader(h2), concat(K.u8(K.POLICY_SUBTYPE.SET_CIRCLE_NAME), K.vec16(utf8(name))));
  checkEq('fresh details are always 540 bytes', det.length, K.DETAILS_LEN);
  const rename = await K.buildEntry(h2, K.serializeEntryBody(K.ENTRY.POLICY, { details: det }), jordan.signer);
  const r2 = await K.processEntry(rc.state, rename, { mode: 'client', secrets });
  checkEq('fresh rename accepted in the new epoch', [r2.result, r2.state.name], ['accepted', name]);
  const r3 = await K.processEntry(rc.state, rename, { mode: 'client', secrets: baseSecrets });
  checkEq('same rename without the new epoch secret: deferred, private state frozen at its last known values (§6.5)',
    [r3.result, r3.reason, K.stateToJSON(r3.state).name, K.stateToJSON(r3.state).private_unknown_from, K.stateToJSON(r3.state).state_hash],
    ['deferred', null, K.stateToJSON(rc.state).name, Number(h2.seq), null]);

  // A fresh identity rotation (§4.3): a new key, a link both keys sign, a certificate under the new key.
  const oldIk = await K.generateSigningKey(), newIk = await K.generateSigningKey(), dsk = await K.generateSigningKey();
  const acc = await K.accountIdOf(oldIk.pub);
  const link = await K.buildIdentityLink(acc, oldIk, newIk);
  const cert = K.parseDeviceCert(await K.buildDeviceCert(newIk, { account_id: acc, device_kind: K.KIND.PHONE, issued_at: 1793808000000, dsk_pub: dsk.pub }));
  check('fresh rotation: the chain proves the certificate', await K.deviceCertWellFormed(cert) && await K.chainProves(cert, K.parseChain(link)));
  check('fresh rotation: without the chain it does not', !await K.chainProves(cert, []));
  check('fresh rotation: a link made for another account does not', !await K.chainProves(cert, K.parseChain(await K.buildIdentityLink(K.randomBytes(16), oldIk, newIk))));
  check('fresh rotation: a chain of nine links is refused', throws(() => K.parseChain(new Uint8Array(K.LINK_LEN * 9))) && !throws(() => K.parseChain(new Uint8Array(K.LINK_LEN * 8))));

  // A fresh push, sealed with a random ephemeral key.
  const server = await K.importSigningKey(X(V.auth.server_seed));
  const jd = K.findDevice(st, X(jordan.device_id)).device;
  const body = concat(st.circle_id, X(devices.get('maya/phone').device_id), K.u64(1793808000000));
  const sealed = await K.sealPush(await K.buildPush(server, jd.device_id, K.PUSH.SILENCE, 1793808400000, body), jd.device_id, jd.dek_pub);
  const opened = await K.openPush(sealed, jd.device_id, keysOf(jd), server.pub, 1793808400000);
  check('fresh push opens and is always 2,616 bytes', opened.ok && sealed.length === K.PUSH_SEALED && opened.type === K.PUSH.SILENCE, opened.error);
  check('fresh push: the largest body fits and one byte more does not',
    (await K.buildPush(server, jd.device_id, K.PUSH.RECORDS, 1, new Uint8Array(K.PUSH_BODY_MAX))).length === K.PUSH_PLAIN - 1
    && await K.buildPush(server, jd.device_id, K.PUSH.RECORDS, 1, new Uint8Array(K.PUSH_BODY_MAX + 1)).then(() => false, () => true));
});

// ---------------------------------------------------------------------------
// §6.5 "Missing secrets" (the vectors hold one deferred case; these go further)
// ---------------------------------------------------------------------------

group('missing secrets');
await attempt('missing secrets', async () => {
  const replayWith = async secrets => {
    let st = K.emptyState();
    const results = [];
    for (const ent of L.entries) {
      const r = await K.processEntry(st, X(ent.raw), { mode: 'client', secrets });
      results.push(r);
      st = r.state;
    }
    return { st, results };
  };
  const parsed = L.entries.map(ent => K.parseEntryFraming(X(ent.raw)));
  const withDetails = t => t === K.ENTRY.GENESIS || t === K.ENTRY.ADD_MEMBER || t === K.ENTRY.POLICY;
  // Only entries with details need a secret, so the freeze starts at the first of those in the epoch.
  const firstNeeding = ep => parsed.findIndex(e => e.epoch === ep && withDetails(e.type));
  const scenarios = [
    { name: 'only the epoch-0 secret', secrets: new Map([[0, baseSecrets.get(0)]]), from: firstNeeding(1) },
    { name: 'a wrong epoch-2 secret (discarded)', secrets: new Map(baseSecrets).set(2, baseSecrets.get(1)), from: firstNeeding(2) },
    { name: 'a wrong epoch-0 secret (discarded)', secrets: new Map(baseSecrets).set(0, baseSecrets.get(2)), from: 0 },
  ];
  // The frozen state: public fields as the log goes on, private fields as they were before the freeze.
  const frozenExpectation = (i, from) => {
    const now = L.entries[i].state_after;
    const before = from > 0 ? L.entries[from - 1].state_after : { name: '', flags: [], members: [] };
    const priv = new Map(before.members.map(m => [m.account_id, m]));
    const dflt = { role: 'adult', teen_until: 0, guardians: [], rules: null, pauses: [] };
    return {
      ...publicSubset(now), name: before.name, flags: before.flags, private_unknown_from: from, state_hash: null,
      members: now.members.map(m => {
        const p = priv.get(m.account_id) ?? dflt;
        return { ...without(m, PRIVATE_MEMBER_FIELDS), role: p.role, teen_until: p.teen_until, guardians: p.guardians, rules: p.rules, pauses: p.pauses };
      }),
    };
  };
  for (const sc of scenarios) {
    const { st, results } = await replayWith(sc.secrets);
    check(`${sc.name}: the log has an entry with details in that epoch`, sc.from >= 0);
    checkEq(`${sc.name}: the first deferred entry is the first one with details in that epoch`, results.findIndex(r => r.result === 'deferred'), sc.from);
    check(`${sc.name}: before it, outcomes and state match the vectors`, results.every((r, i) =>
      i >= sc.from || (r.result === L.entries[i].result && r.reason === L.entries[i].reason && canon(K.stateToJSON(r.state)) === canon(L.entries[i].state_after))));
    check(`${sc.name}: from it on, every entry is deferred (never bad_details or rejected)`,
      results.every((r, i) => i < sc.from || (r.result === 'deferred' && r.reason === null)));
    check(`${sc.name}: public state unaffected`, results.every((r, i) =>
      canon(K.stateToJSON(r.state, { publicOnly: true })) === canon(publicSubset(L.entries[i].state_after))));
    check(`${sc.name}: frozen private fields keep their last known values, and there is no state hash`, results.every((r, i) =>
      i < sc.from || canon(K.stateToJSON(r.state)) === canon(frozenExpectation(i, sc.from))));
    const resumed = await K.resumePrivate(st, baseSecrets);
    checkEq(`${sc.name}: once the secret arrives, re-running the private rules gives the full state`, K.stateToJSON(resumed), L.entries.at(-1).state_after);
  }
  // §7.6: a client with frozen private state can't judge the sender rules that need roles. It holds
  // those payloads, neither accepting nor refusing them, and opens them once it has caught up.
  {
    const { st: frozen } = await replayWith(new Map([[0, baseSecrets.get(0)]]));
    const byName = name => [...V.envelopes.valid, ...V.envelopes.invalid].find(e => e.name === name);
    const open = async (state, ev, rcp) => K.receiveEnvelope(
      { state, now: NOW, deviceId: X(rcp.device_id ?? rcp.receiver_device_id), keys: await keysFor(rcp.keys ?? rcp.receiver_keys), replay: K.newReplayRecord() },
      ev.copy ? X(ev.copy) : copyOf(ev, rcp));
    for (const [name, what] of [['f9', 'pause_deny'], ['not_allowed_pause_request_from_adult', 'pause_req']]) {
      const ev = byName(name);
      const r = await open(frozen, ev, ev.recipients ? ev.recipients[0] : ev);
      check(`frozen client holds a ${what} (${name})`, !r.ok && r.held === true && r.error === undefined);
    }
    for (const name of ['f1', 'f5', 'f6', 'f7', 'f10']) {
      const ev = byName(name);
      const r = await open(frozen, ev, ev.recipients[0]);
      check(`frozen client still opens ${name} (${ev.payload.t}): its rule needs no roles`, r.ok, r.error);
    }
    const web = byName('not_allowed_web_sends_location');
    checkEq('frozen client still refuses a location from a web device', (await open(frozen, web, web)).error, 'not_allowed');
    const place = byName('not_allowed_place_in_envelope');
    checkEq('frozen client still refuses a place in an envelope', (await open(frozen, place, place)).error, 'not_allowed');
    const caughtUp = await K.resumePrivate(frozen, baseSecrets);
    const f9 = byName('f9'), bad = byName('not_allowed_pause_request_from_adult');
    check('once caught up, the held pause_deny is accepted', (await open(caughtUp, f9, f9.recipients[0])).ok);
    checkEq('once caught up, the held pause request from an adult is refused', (await open(caughtUp, bad, bad)).error, 'not_allowed');
  }
  // The vectors' deferred case, resumed once the withheld secret arrives.
  const dc = L.cases.find(c => c.withheld_epochs?.length);
  if (check('a case withholds an epoch secret', !!dc)) {
    const all = new Map(baseSecrets);
    for (const [k, v] of Object.entries(dc.new_epoch_secrets ?? {})) all.set(Number(k), X(v));
    const held = new Map(all);
    for (const ep of dc.withheld_epochs) held.delete(Number(ep));
    let frozen = mainStates[dc.base_seq].client;
    let full = mainStates[dc.base_seq].client;
    for (const ent of dc.entries) {
      frozen = (await K.processEntry(frozen, X(ent.raw), { mode: 'client', secrets: held })).state;
      full = (await K.processEntry(full, X(ent.raw), { mode: 'client', secrets: all })).state;
    }
    checkEq(`${dc.name}: resuming with the withheld secret equals processing with every secret`,
      K.stateToJSON(await K.resumePrivate(frozen, all)), K.stateToJSON(full));
    check(`${dc.name}: and then nothing is frozen`, K.stateToJSON(full).private_unknown_from === null && K.stateToJSON(full).state_hash !== null);
  }
});

// ---------------------------------------------------------------------------
// Post-quantum: suite 0x0002, X-Wing (§3.5, §4.4, §4.6, §6.4, §7.5, §7.6, §10.3)
// ---------------------------------------------------------------------------

group('post_quantum');
const PQ = V.post_quantum;
if (REQUIRE_XWING) check('this platform has X-Wing (KINFOLD_REQUIRE_XWING=1)', XWING);
for (const t of PQ.xwing_keys) checkEq(`X-Wing key ${t.name} (${t.description}) invalid`, K.xwingKeyInvalid(X(t.pub)), t.invalid);
// §3.5: a key that fails the check is refused by the sealing function itself, before WebCrypto sees it.
for (const t of PQ.xwing_keys.filter(k => k.invalid)) {
  check(`sealing to X-Wing key ${t.name} is refused`, await K.xwingSeal(X(t.pub), new Uint8Array(0), new Uint8Array(32)).then(() => false, e => e instanceof RangeError));
}
// Nothing seals a suite by default: a caller that leaves the sender's X-Wing status, or a suite, out gets an error,
// not suite 0x0001.
{
  const st = mainStates[L.final_seq].client;
  const dev = K.receivingDevices(st)[0];
  const alex = devices.get('alex/phone');
  const header = { kind: 1, circle_id: st.circle_id, sender_device_id: X(alex.device_id), seq: 1, sent_at: 0, ttl_s: 3600, log_head: st.head };
  const refused = async f => { try { await f(); return false; } catch (e) { return e instanceof TypeError; } };
  check('sealEnvelope without senderPq or a suite is refused', await refused(() => K.sealEnvelope({ header, recipients: [dev], payload: new Uint8Array(0), signer: alex.signer })));
  check('sealLinkResponse without a suite is refused', await refused(() => K.sealLinkResponse({ lid: new Uint8Array(16), senderCert: new Uint8Array(0),
    senderSigner: alex.signer, newDeviceId: dev.device_id, newDekPub: dev.dek_pub, payload: new Uint8Array(0) })));
  check('envelopeWrapInfo without a suite is refused', await refused(() => K.envelopeWrapInfo(new Uint8Array(0), dev.device_id, dev.key_id)));
}
await attempt('self-test', async () => {
  // §4.4: open a known wrap, then seal to the key and open again.
  const t = PQ.self_test;
  check('the self-test key is valid', !K.xwingKeyInvalid(X(t.pub)));
  checkEq('the self-test wrap is 1,120 + 48 bytes', [X(t.enc).length, X(t.ct).length], [K.XWING_ENC_LEN, 48]);
  if (!XWING) return skipXWing();
  checkEq('the self-test key from its seed', toHex(await K.xwingPublicFromSeed(X(t.seed))), t.pub);
  const key = await K.importXWingKey(X(t.seed));
  const opened = await K.xwingOpen(X(t.enc), key, X(t.info), X(t.ct));
  checkEq('the self-test wrap opens to its secret', opened ? toHex(opened) : null, t.secret);
  const fresh = await K.xwingSeal(X(t.pub), X(t.info), X(t.secret));
  const again = await K.xwingOpen(fresh.enc, key, X(t.info), fresh.ct);
  checkEq('a fresh seal to the self-test key opens again', again ? toHex(again) : null, t.secret);
  check('a fresh seal takes fresh randomness', !bytesEqual(fresh.enc, X(t.enc)));
  check('under another info it does not open', await K.xwingOpen(X(t.enc), key, concat(X(t.info), K.u8(0)), X(t.ct)) === null);
  const bad = X(t.enc);
  bad.fill(0, K.XWING_ENC_LEN - 32);
  check('an enc whose X25519 half is zero does not open', await K.xwingOpen(bad, key, X(t.info), X(t.ct)) === null);
});

const PQL = PQ.log;
const pqSecrets = new Map(Object.entries(PQL.epoch_secrets).map(([k, v]) => [Number(k), X(v)]));
const pqStates = [];
const pqPre = [];
{
  let states = { client: K.emptyState(), pub: K.emptyState() };
  for (const [i, ent] of PQL.entries.entries()) {
    pqPre.push(states);
    checkEq(`pq entry ${i} seq`, ent.seq, i);
    const r = await attempt(`pq entry ${i}`, () => checkEntry(`pq entry ${i} (${ent.description})`, ent, states, pqSecrets));
    if (r) states = { client: r.client, pub: r.pub };
    pqStates.push(states);
  }
  const final = pqStates.at(-1).client;
  checkEq('pq final_seq', Number(final.seq), PQL.final_seq);
  checkEq('pq circle_id', toHex(final.circle_id), PQL.circle_id);
  for (const [ep, secret] of pqSecrets) {
    checkEq(`pq epoch ${ep} secret matches the log's commitment`, toHex(await K.epochCommit(ep, secret)), toHex(final.commits.get(ep) ?? new Uint8Array()));
  }
  check('the pq log ends locked: bit 3 set, and every device with a bundle has an X-Wing key',
    (final.options & K.OPTION.PQ_ONLY) && K.activeDevices(final).every(d => !d.bundle || K.hasPq(d)));
}
for (const c of PQL.cases) {
  await attempt(`pq case ${c.name}`, async () => {
    let states = { ...pqStates[c.base_seq] };
    for (const [i, ent] of c.entries.entries()) {
      const r = await checkEntry(`pq case ${c.name} [${i}] (${c.description})`, ent, states, pqSecrets);
      states = { client: r.client, pub: r.pub };
    }
  });
}
// Each epoch's wraps: every recipient opens its own. Wraps of suite 0x0001 are also rebuilt byte for
// byte; a list with X-Wing wraps is sealed afresh, and the entry built with it must be accepted.
for (const [i, ent] of PQL.entries.entries()) {
  if (!('new_epoch_secret' in ent)) continue;
  await attempt(`pq entry ${i} wraps`, async () => {
    const e = K.parseEntryFraming(X(ent.raw));
    const b = K.parseEntryBody(e.type, e.body);
    const st = pqPre[i].client;
    const author = devices.get(ent.author);
    const senderPq = K.hasPq(K.findDevice(st, X(author.device_id)).device);
    const info = w => K.epochWrapInfo(e.circle_id, e.seq, e.prev_hash, e.epoch + 1, w.recipient_device_id ?? w.device_id, w.key_id, w.suite);
    checkEq(`pq entry ${i}: wrap_ikm holds the X25519 wraps`, Object.keys(ent.wrap_ikm).sort(),
      b.wraps.filter(w => w.suite === K.SUITE).map(w => toHex(w.recipient_device_id)));
    for (const w of b.wraps) {
      const dek = dekByKeyId.get(toHex(w.key_id));
      const f = K.findDevice(st, w.recipient_device_id);
      checkEq(`pq entry ${i} wrap to ${dek?.device.label}: its suite follows from both bundles (§4.6)`, w.suite, K.wrapSuite(senderPq, K.hasPq(f?.device)));
      if (w.suite === K.SUITE_XWING && !XWING) { skipXWing(); continue; }
      const opened = await K.openWrap(b.wraps, w.recipient_device_id, new Map([[dek.key_id, dek.imported]]), info);
      checkEq(`pq entry ${i}: ${dek.device.label} opens its suite ${w.suite} wrap`, opened.secret ? toHex(opened.secret) : opened.error, ent.new_epoch_secret);
    }
    const ikm = id => (ent.wrap_ikm[toHex(id)] ? X(ent.wrap_ikm[toHex(id)]) : undefined);
    const required = b.wraps.map(w => ({ ...K.findDevice(st, w.recipient_device_id).device, suite: w.suite, ikmE: ikm(w.recipient_device_id) }));
    if (b.wraps.every(w => w.suite === K.SUITE)) {
      const again = await K.sealWraps(required, X(ent.new_epoch_secret), info);
      checkEq(`pq entry ${i}: X25519 wraps rebuilt byte-for-byte`, toHex(K.serializeWraps(again)), toHex(K.serializeWraps(b.wraps)));
      return;
    }
    if (!XWING) return skipXWing();
    const wraps = await K.sealWraps(required, X(ent.new_epoch_secret), info);
    const header = { type: e.type, circle_id: e.circle_id, seq: e.seq, prev_hash: e.prev_hash, created_at: e.created_at, author: e.author, epoch: e.epoch };
    const rebuilt = await K.buildEntry(header, K.serializeEntryBody(e.type, { ...b, wraps }), author.signer);
    const rp = await K.processEntry(pqPre[i].pub, rebuilt, { mode: 'public' });
    checkEq(`pq entry ${i}: sealed afresh, X-Wing wraps included, the entry is accepted`, [rp.result, rp.reason], ['accepted', null]);
    for (const w of wraps) {
      const dek = dekByKeyId.get(toHex(w.key_id));
      const o = await K.openWrap(wraps, w.recipient_device_id, new Map([[dek.key_id, dek.imported]]), info);
      checkEq(`pq entry ${i}: ${dek.device.label} opens its fresh suite ${w.suite} wrap`, o.secret ? toHex(o.secret) : o.error, ent.new_epoch_secret);
    }
  });
}

const PQE = PQ.envelopes;
const pqReceiver = async (logSeq, deviceId, keyMap) =>
  ({ state: pqStates[logSeq].client, now: PQE.receiver_now, deviceId: X(deviceId), keys: await keysFor(keyMap), replay: K.newReplayRecord() });
const pqServer = logSeq => ({ state: pqStates[logSeq].pub, now: PQE.receiver_now, replay: K.newReplayRecord() });
for (const ev of PQE.valid) {
  await attempt(`pq envelope ${ev.name}`, async () => {
    const st = pqStates[ev.log_seq].client;
    const upload = uploadOf(ev);
    checkEq(`pq ${ev.name} stored by the server (§7.5)`, serverOutcome(await K.serverCheckEnvelope(pqServer(ev.log_seq), upload)), 'stored');
    const sender = devices.get(ev.sender);
    const senderDev = K.findDevice(st, X(sender.device_id)).device;
    const env = K.parseEnvelope(X(ev.envelope));
    checkEq(`pq ${ev.name} recipients, in the envelope's order`, env.recipients.map(x => toHex(x.device_id)), ev.recipients.map(r => r.device_id));
    for (const x of env.recipients) {
      checkEq(`pq ${ev.name} to ${toHex(x.device_id)}: the suite §4.6 requires`, x.suite,
        K.wrapSuite(K.hasPq(senderDev), K.hasPq(K.findDevice(st, x.device_id).device)));
    }
    checkEq(`pq ${ev.name}: rebuild says whether every body is X25519`, ev.rebuild, env.recipients.every(x => x.suite === K.SUITE));
    for (const [j, rcp] of ev.recipients.entries()) {
      checkEq(`pq ${ev.name} the server's copy for ${rcp.device}`, toHex(K.copyFor(upload, X(rcp.device_id))), toHex(copyOf(ev, rcp)));
      if (env.recipients[j].suite === K.SUITE_XWING && !XWING) { skipXWing(); continue; }
      const res = await K.receiveEnvelope(await pqReceiver(ev.log_seq, rcp.device_id, rcp.keys), copyOf(ev, rcp));
      if (check(`pq ${ev.name} opened by ${rcp.device}`, res.ok, res.error)) {
        checkEq(`pq ${ev.name} ${rcp.device} payload`, res.payload, ev.payload);
        checkEq(`pq ${ev.name} ${rcp.device}: nobody's copy downgraded`, res.downgradedFor, []);
      }
    }
    const header = { kind: ev.kind, circle_id: X(PQL.circle_id), sender_device_id: X(sender.device_id), seq: ev.seq, sent_at: ev.sent_at,
      ttl_s: ev.ttl_s, log_head: X(ev.log_head) };
    const ikm = id => (ev.wrap_ikm[toHex(id)] ? X(ev.wrap_ikm[toHex(id)]) : undefined);
    const recipients = env.recipients.map(x => ({ ...K.findDevice(st, x.device_id).device, ikmE: ikm(x.device_id) }));
    const seal = messageSecret => K.sealEnvelope({ header, recipients, payload: X(ev.payload_bytes), signer: sender.signer,
      senderPq: K.hasPq(senderDev), messageSecret });
    if (ev.rebuild) {
      const rebuilt = await seal(X(ev.message_secret));
      checkEq(`pq ${ev.name} bodies rebuilt byte-for-byte`, rebuilt.bodies.map(b => toHex(b.body)), ev.recipients.map(r => r.body));
      await checkSignedAgain(`pq ${ev.name} rebuilt byte-for-byte`, rebuilt.envelope, ev.envelope, async b => {
        const v = K.parseEnvelope(b);
        return K.verify(sender.signer.pub, 'envelope', v.signed, v.sig);
      });
      return;
    }
    if (!XWING) return skipXWing();
    // Sealed afresh: each recipient's suite follows from the bundles, the server stores it, and every recipient opens it.
    const fresh = await seal(K.randomBytes(32));
    checkEq(`pq ${ev.name} sealed afresh: the same suites`, K.parseEnvelope(fresh.envelope).recipients.map(x => x.suite), env.recipients.map(x => x.suite));
    checkEq(`pq ${ev.name} sealed afresh: stored by the server`, serverOutcome(await K.serverCheckEnvelope(pqServer(ev.log_seq), fresh.upload)), 'stored');
    for (const rcp of ev.recipients) {
      const res = await K.receiveEnvelope(await pqReceiver(ev.log_seq, rcp.device_id, rcp.keys), K.copyFor(fresh.upload, X(rcp.device_id)));
      check(`pq ${ev.name} sealed afresh: opened by ${rcp.device}`, res.ok && canon(res.payload) === canon(ev.payload), res.error);
    }
  });
}
for (const ev of PQE.invalid) {
  await attempt(`pq invalid envelope ${ev.name}`, async () => {
    checkEq(`pq invalid ${ev.name}: server outcome`, serverOutcome(await K.serverCheckEnvelope(pqServer(ev.log_seq), X(ev.upload))), ev.server_error ?? 'stored');
    // A refusal before the body is opened needs no X-Wing; one that comes from opening an X-Wing body does.
    const mine = K.parseEnvelope(X(ev.copy)).recipients.find(x => toHex(x.device_id) === ev.receiver_device_id);
    if (mine?.suite === K.SUITE_XWING && ev.error === 'bad_wrap' && !XWING) return skipXWing();
    const res = await K.receiveEnvelope(await pqReceiver(ev.log_seq, ev.receiver_device_id, ev.receiver_keys), X(ev.copy));
    checkEq(`pq invalid ${ev.name} (${ev.description})`, outcome(res), ev.error);
    check(`pq invalid ${ev.name}: against the sender, by its seq`, res.against === (ev.against_sender ? K.parseEnvelope(X(ev.copy)).seq : undefined));
    // The sender signed it, so the refusal names the sender, as the device in the receiver's log (§7.6).
    check(`pq invalid ${ev.name}: the refusal names the sender`,
      !res.ok && res.sender && bytesEqual(res.sender.device.device_id, K.parseEnvelope(X(ev.copy)).sender_device_id)
      && res.sender.member.account_id.length === 16);
  });
}
const idsOf = found => found.map(d => toHex(d.device.device_id));
for (const ev of PQE.server_rejects) {
  await attempt(`pq server_rejects ${ev.name}`, async () => {
    checkEq(`pq server_rejects ${ev.name} (${ev.description}): server`, serverOutcome(await K.serverCheckEnvelope(pqServer(ev.log_seq), X(ev.upload))), ev.server_error);
    const mine = K.parseEnvelope(X(ev.copy)).recipients.find(x => toHex(x.device_id) === ev.receiver_device_id);
    if (mine.suite === K.SUITE_XWING && !XWING) return skipXWing();
    const res = await K.receiveEnvelope(await pqReceiver(ev.log_seq, ev.receiver_device_id, ev.receiver_keys), X(ev.copy));
    if (!check(`pq server_rejects ${ev.name}: ${ev.receiver} still opens it`, res.ok, res.error)) return;
    checkEq(`pq server_rejects ${ev.name}: payload`, res.payload, ev.payload);
    // The others whose copies were sealed too weakly, which this receiver tells of though its own was sound (§7.6).
    checkEq(`pq server_rejects ${ev.name}: downgraded for`, idsOf(res.downgradedFor), ev.downgraded_for ?? []);
  });
}
await attempt('pq downgrade edges', async () => {
  // §7.6 step 11 by hand, on two devices with X-Wing keys: `a`, whose key entered the log first, and
  // `b`, judged at a head that holds both keys and at the head just before b's.
  const st = pqStates[PQL.final_seq].client;
  const pqs = K.receivingDevices(st).filter(d => K.hasPq(d)).sort((x, y) => (x.pq_seq < y.pq_seq ? -1 : 1));
  const [a, b] = [pqs[0], pqs[pqs.length - 1]];
  const day = K.PQ_GRACE_MS;
  const both = b.pq_seq, before = b.pq_seq - 1n;
  checkEq('X25519 on a head with both keys: downgraded at once', K.suiteRefusal(K.SUITE, a, b, b.pq_at, both), 'downgraded');
  checkEq('X-Wing on a head with both keys: allowed', K.suiteRefusal(K.SUITE_XWING, a, b, b.pq_at + 2n * day, both), null);
  for (const [s, r, who] of [[a, b, 'receiver'], [b, a, 'sender']]) {
    checkEq(`X-Wing on a head before the ${who}'s key: bad_wraps`, K.suiteRefusal(K.SUITE_XWING, s, r, b.pq_at, before), 'bad_wraps');
    checkEq(`X25519 before the ${who}'s key: allowed`, K.suiteRefusal(K.SUITE, s, r, b.pq_at - 1n, before), null);
    checkEq(`X25519 in the last millisecond of the ${who}'s day: allowed`, K.suiteRefusal(K.SUITE, s, r, b.pq_at + day - 1n, before), null);
    checkEq(`X25519 a day after the ${who}'s key: downgraded`, K.suiteRefusal(K.SUITE, s, r, b.pq_at + day, before), 'downgraded');
  }
  const classical = { ...b, pq_pub: new Uint8Array(0) };
  checkEq('X-Wing to a device without one: bad_wraps', K.suiteRefusal(K.SUITE_XWING, a, classical, a.pq_at, both), 'bad_wraps');
  checkEq('X25519 to a device without one: allowed', K.suiteRefusal(K.SUITE, a, classical, b.pq_at + 30n * day, both), null);
});
await attempt('pq own clock', async () => {
  // §7.6: a receiver's own day runs from the earlier of the time its own clock gave its X-Wing key and
  // that key's pq_at, so a server that pushed the trusted time forward can't stretch it. By hand:
  const st = pqStates[PQL.final_seq].client;
  const pqs = K.receivingDevices(st).filter(d => K.hasPq(d)).sort((x, y) => (x.pq_seq < y.pq_seq ? -1 : 1));
  const [a, b] = [pqs[0], pqs[pqs.length - 1]];
  const day = K.PQ_GRACE_MS, before = b.pq_seq - 1n;
  const own = since => K.suiteRefusal(K.SUITE, a, b, b.pq_at + day - 1n, before, since);
  checkEq('own time not kept: the last millisecond of the day is allowed', own(null), null);
  checkEq('own time not given: the same', own(undefined), null);
  checkEq('own time an hour before pq_at: that millisecond is past the day', own(b.pq_at - 3_600_000n), 'downgraded');
  checkEq('own time as a number', own(Number(b.pq_at - 3_600_000n)), 'downgraded');
  checkEq('own time exactly a millisecond before pq_at: past the day', own(b.pq_at - 1n), 'downgraded');
  checkEq('own time at pq_at: the same day', own(b.pq_at), null);
  checkEq('own time later than pq_at does not stretch the day', own(b.pq_at + 5n * day), null);
  checkEq('a later own time does not stretch it past the day either',
    K.suiteRefusal(K.SUITE, a, b, b.pq_at + day, before, b.pq_at + 5n * day), 'downgraded');
  // Only the receiver's half: the sender's day runs from the sender's pq_at, whatever the receiver's own time.
  checkEq('the own time is the receiver\'s alone', K.suiteRefusal(K.SUITE, b, a, b.pq_at + day - 1n, before, 0n), null);
  checkEq('and with a head holding both keys, no grace to shorten', K.suiteRefusal(K.SUITE_XWING, a, b, b.pq_at, b.pq_seq, 0n), null);
  // The same through receiveEnvelope: an X25519 body half a day after the receiver's key, which it opens.
  const ev = PQE.server_rejects.find(x => x.name === 'grace');
  const sentAt = K.parseEnvelope(X(ev.copy)).sent_at;
  const receive = async since => {
    const ctx = await pqReceiver(ev.log_seq, ev.receiver_device_id, ev.receiver_keys);
    if (since !== undefined) ctx.pqSince = since;
    return K.receiveEnvelope(ctx, X(ev.copy));
  };
  const plain = await receive();
  check('receiveEnvelope: opened with no own time', plain.ok, plain.error);
  const late = await receive(sentAt - day);
  checkEq('receiveEnvelope: an own time a day before sent_at refuses it', [late.ok, late.error], [false, 'downgraded']);
  check('receiveEnvelope: the refusal names the sender', late.sender
    && bytesEqual(late.sender.device.device_id, K.parseEnvelope(X(ev.copy)).sender_device_id));
  const edge = await receive(sentAt - day + 1n);
  check('receiveEnvelope: an own time a millisecond short of that day opens it', edge.ok, edge.error);
});
await checkLink('post_quantum.device_link', PQ.device_link, PQL, pqStates);
// Link responses the new device refuses (§10.3, §3.5): `error` where §10.3 names the reason (a suite it doesn't
// define is malformed, and so is a plaintext that repeats a key, which opens first); the others don't open.
for (const t of PQ.device_link_refused) {
  await attempt(`post_quantum.device_link_refused ${t.name}`, async () => {
    const fresh = devices.get(t.new_device);
    const sk = X(t.new_device_dek_sk);
    const who = { account_id: X(t.account_id), ik_pub: X(t.ik_pub) };
    if (t.error === 'malformed' && throws(() => K.parseLinkResponse(X(t.response)))) {
      check(`link response refused: ${t.name} (${t.description}) is malformed`, true);
      return;
    }
    const dekPub = await K.x25519PublicFromPrivate(sk.slice(0, 32));
    const me = { dsk_pub: X(fresh.dsk_pub), device_kind: fresh.kind, dek: await K.importDecryptionKey(sk.slice(0, 32), dekPub) };
    if (sk.length > 32) {
      if (!XWING) return skipXWing();
      me.dek.pq = await K.importXWingKey(sk.slice(32));
    }
    const res = await K.openLinkResponse(X(t.response), X(t.secret), me, who);
    // Past the framing, `malformed` is a plaintext that opens and isn't the JSON §10.3 asks for.
    const want = t.error === 'malformed' ? 'payload JSON' : 'does not decrypt';
    checkEq(`link response refused: ${t.name} (${t.description})`, res.ok ? ['ok'] : res.failures, [want]);
  });
}
await attempt('pq own records', async () => {
  // §7.6: the receiver's own records and wall clock, which no vector holds. By hand, on two devices with
  // X-Wing keys: `a`, whose key entered the log first, and `b`, judged on the head just before its own.
  const st = pqStates[PQL.final_seq].client;
  const pqs = K.receivingDevices(st).filter(d => K.hasPq(d)).sort((x, y) => (x.pq_seq < y.pq_seq ? -1 : 1));
  const [a, b] = [pqs[0], pqs[pqs.length - 1]];
  const day = K.PQ_GRACE_MS, hour = 3_600_000n, before = b.pq_seq - 1n, at = b.pq_at;
  // The record is for b, the device that lacked X-Wing at the head, as the receiver and as the sender.
  const judges = {
    receiver: (sentAt, since, wall) => K.suiteRefusal(K.SUITE, a, b, sentAt, before, since, null, wall),
    sender: (sentAt, since, wall) => K.suiteRefusal(K.SUITE, b, a, sentAt, before, null, since, wall),
  };
  for (const [who, judge] of Object.entries(judges)) {
    const T = text => `own record, ${who}: ${text}`;
    checkEq(T('none kept: the log\'s day alone, whatever the wall clock'), judge(at + day - 1n, null, at + 40n * day), null);
    // The wall clock a day after the record, where its own test hasn't ended the day yet.
    checkEq(T('one an hour before pq_at ends the day an hour sooner'), judge(at + day - hour, at - hour, at - hour + day), 'downgraded');
    checkEq(T('and not a millisecond before that'), judge(at + day - hour - 1n, at - hour, at - hour + day), null);
    checkEq(T('one after pq_at does not lengthen the day'), judge(at + day, at + hour, at + day), 'downgraded');
    // A sender held back and given a signed old time keeps sent_at inside the day; the wall clock ends it
    // a day after the record, however long the envelope lives.
    checkEq(T('an old sent_at, a day after the record: allowed'), judge(at + hour, at, at + day), null);
    checkEq(T('a millisecond later by the wall clock: downgraded'), judge(at + hour, at, at + day + 1n), 'downgraded');
    checkEq(T('with no wall clock only sent_at is judged'), judge(at + hour, at, null), null);
    checkEq(T('with no record the wall clock ends nothing'), judge(at + hour, null, at + 40n * day), null);
    // An entry dated a week ahead of the time this device saw it: the day began when it saw it.
    checkEq(T('an entry dated ahead does not put the day off'), judge(at - 6n * day, at - 7n * day, at - 6n * day), 'downgraded');
    checkEq(T('nor does it cut the day short'), judge(at - 6n * day - 1n, at - 7n * day, at - 6n * day), null);
    // A record later than the wall clock: the clock was set back since, and the day counts from the clock.
    checkEq(T('one ahead of the wall clock counts from the clock'), judge(at - hour, at + 5n * day, at - day - hour), 'downgraded');
    checkEq(T('and no sooner'), judge(at - hour - 1n, at + 5n * day, at - day - hour), null);
    checkEq(T('times as numbers'), judge(at + hour, Number(at), Number(at + day + 1n)), 'downgraded');
  }
  checkEq('own record: only the device that lacked X-Wing at the head is judged by its record',
    K.suiteRefusal(K.SUITE, a, b, at + hour, before, at, 0n, at + hour), null);
  checkEq('own record: X-Wing on a head with both keys, whatever the records', K.suiteRefusal(K.SUITE_XWING, a, b, at, b.pq_seq, 0n, 0n, at + 40n * day), null);
  checkEq('own record: X-Wing on a head before the key is bad_wraps, whatever the records', K.suiteRefusal(K.SUITE_XWING, a, b, at, before, at, at, at), 'bad_wraps');
  // A record belongs to one pq_seq: a device added again has another, and its old record isn't its own.
  const kept = (seq, t) => new Map([[toHex(b.device_id), { seq, at: t }]]);
  checkEq('pqRecord: the record for the device\'s pq_seq', K.pqRecord(kept(Number(b.pq_seq), 5), b), 5);
  checkEq('pqRecord: a seq as a bigint', K.pqRecord(kept(b.pq_seq, 5n), b), 5n);
  checkEq('pqRecord: none for another pq_seq', K.pqRecord(kept(Number(b.pq_seq) - 1, 5), b), null);
  checkEq('pqRecord: none for another device', K.pqRecord(kept(Number(b.pq_seq), 5), a), null);
  checkEq('pqRecord: none kept at all', K.pqRecord(undefined, b), null);
  checkEq('pqRecord: none for a device without an X-Wing key', K.pqRecord(kept(Number(b.pq_seq), 5), { ...b, pq_pub: new Uint8Array(0) }), null);

  // The same through receiveEnvelope: an X25519 body in the last millisecond of the receiver's day, on a
  // head from before both devices' entries, which the receiver opens by the log alone.
  const ev = PQE.server_rejects.find(x => x.name === 'two_days_last_ms');
  const env = K.parseEnvelope(X(ev.copy));
  const state = pqStates[ev.log_seq].client;
  const sender = K.findDevice(state, env.sender_device_id).device, me = K.findDevice(state, X(ev.receiver_device_id)).device;
  check('own record: both devices lacked X-Wing at the vector\'s head, the receiver\'s day being the earlier',
    sender.pq_seq > state.hashes.get(toHex(env.log_head)) && me.pq_seq > state.hashes.get(toHex(env.log_head)) && me.pq_at < sender.pq_at);
  const receive = async (records, wallNow) => {
    const ctx = await pqReceiver(ev.log_seq, ev.receiver_device_id, ev.receiver_keys);
    if (records) ctx.pqRecords = new Map(records.map(([d, seq, t]) => [toHex(d.device_id), { seq: Number(seq), at: t }]));
    if (wallNow !== undefined) ctx.wallNow = wallNow;
    const res = await K.receiveEnvelope(ctx, X(ev.copy));
    return res.ok ? 'opened' : res.error;
  };
  checkEq('receiveEnvelope: opened by the log alone', await receive(), 'opened');
  checkEq('receiveEnvelope: records at the log\'s times, a day after the earlier by the wall clock',
    await receive([[sender, sender.pq_seq, sender.pq_at], [me, me.pq_seq, me.pq_at]], me.pq_at + day), 'opened');
  checkEq('receiveEnvelope: a millisecond past a day after the sender\'s record',
    await receive([[sender, sender.pq_seq, sender.pq_at]], sender.pq_at + day + 1n), 'downgraded');
  checkEq('receiveEnvelope: the same after its own record',
    await receive([[me, me.pq_seq, me.pq_at]], me.pq_at + day + 1n), 'downgraded');
  // The vector's envelope lives an hour; a day after the record, that hour gives nothing more.
  checkEq('receiveEnvelope: not a day and the envelope\'s lifetime',
    await receive([[me, me.pq_seq, me.pq_at]], me.pq_at + day + BigInt(env.ttl_s) * 1000n), 'downgraded');
  checkEq('receiveEnvelope: its own record a millisecond before pq_at ends its day',
    await receive([[me, me.pq_seq, me.pq_at - 1n]], env.sent_at), 'downgraded');
  checkEq('receiveEnvelope: the sender\'s record a day before sent_at ends the sender\'s day',
    await receive([[sender, sender.pq_seq, env.sent_at - day]], env.sent_at), 'downgraded');
  checkEq('receiveEnvelope: a record for the entry that first added the sender is not for this one',
    await receive([[sender, 3n, 0n]], env.sent_at + 40n * day), 'opened');
  checkEq('receiveEnvelope: records with no wall clock judge sent_at alone',
    await receive([[sender, sender.pq_seq, sender.pq_at], [me, me.pq_seq, me.pq_at]]), 'opened');

  // And for another recipient's entry: a circle envelope sent in the last millisecond of Lena's day, which
  // names nobody by the log alone, judged by the records of the phone that got it.
  if (!XWING) return skipXWing();
  const other = PQE.server_rejects.find(x => x.name === 'other_copy_last_ms');
  const mine = K.findDevice(pqStates[other.log_seq].client, X(other.receiver_device_id)).device;
  const lena = K.receivingDevices(pqStates[other.log_seq].client).reduce((x, y) => (x.pq_seq > y.pq_seq ? x : y));
  const named = async (records, wallNow) => {
    const ctx = await pqReceiver(other.log_seq, other.receiver_device_id, other.receiver_keys);
    ctx.pqRecords = new Map(records.map(([d, seq, t]) => [toHex(d.device_id), { seq: Number(seq), at: t }]));
    ctx.wallNow = wallNow;
    const res = await K.receiveEnvelope(ctx, X(other.copy));
    return res.ok ? idsOf(res.downgradedFor) : res.error;
  };
  const day0 = lena.pq_at, hers = toHex(lena.device_id);
  checkEq('downgradedFor: a day after her record', await named([[lena, lena.pq_seq, day0]], day0 + day), []);
  checkEq('downgradedFor: a millisecond later', await named([[lena, lena.pq_seq, day0]], day0 + day + 1n), [hers]);
  checkEq('downgradedFor: a record a millisecond before pq_at', await named([[lena, lena.pq_seq, day0 - 1n]], day0), [hers]);
  checkEq('downgradedFor: a record for another pq_seq', await named([[lena, lena.pq_seq - 1n, 0n]], day0 + 40n * day), []);
  checkEq('downgradedFor: the receiver\'s own record plays no part', await named([[mine, mine.pq_seq, 0n]], day0 + 40n * day), []);
});

// ---------------------------------------------------------------------------
// Summary
// ---------------------------------------------------------------------------

let totalFail = 0;
let totalPass = 0;
console.log(`Kinfold v0 vectors (${V.status}): ${vectorPath}\n`);
for (const [name, g] of groups) {
  totalPass += g.pass;
  totalFail += g.fail;
  console.log(`${name.padEnd(20)} ${String(g.pass).padStart(4)} passed  ${g.fail ? `${g.fail} FAILED` : ''}`);
}
console.log(`${'total'.padEnd(20)} ${String(totalPass).padStart(4)} passed  ${totalFail ? `${totalFail} FAILED` : ''}`);
if (!XWING) notes.push(`This platform has no X-Wing in WebCrypto, so ${xwingSkipped} checks that seal or open with suite 0x0002 were skipped (Node 26.10 or later has it).`);
if (notes.length) console.log('\n' + notes.map(n => `note: ${n}`).join('\n'));
if (totalFail) {
  console.log('\nFailures:');
  for (const [name, g] of groups) for (const f of g.failures) console.log(`  [${name}] ${f}`);
  process.exitCode = 1;
}
