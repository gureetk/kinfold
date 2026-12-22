#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Generate the protocol test vectors (spec/vectors/kinfold-v0.json).

Deterministic: every key, nonce and secret comes from rnd(tag), so running this
twice gives identical output. Each expected outcome is asserted here, so the
vectors record intended behaviour rather than whatever the code happened to do.

Usage: gen_vectors.py OUT.json RFC9180_TEST_VECTORS.json [--new-seals]

Suite 0x0002 (X-Wing) seals can't be made again byte for byte: no library fixes their randomness.
Each one is kept in xwing_seals.json beside this script, by a hash of the key, info and plaintext it
seals, and used again while those are unchanged. A seal the table lacks stops the run, unless
--new-seals is given: then the library makes it, and the table is written again with exactly the
seals this run used.
"""
import copy
import hashlib
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from kinfold_ref import envelope as ev  # noqa: E402
from kinfold_ref import identity as idn  # noqa: E402
from kinfold_ref import log as lg  # noqa: E402
from kinfold_ref import objects as ob  # noqa: E402
from kinfold_ref import push as ps  # noqa: E402
from kinfold_ref import rendezvous as rv  # noqa: E402
from kinfold_ref.crypto import (ED25519_L, H, LABEL_PREFIX, P25519, aead_seal, ed25519_key_invalid,  # noqa: E402
                                ed25519_public, hpke_key_schedule, hpke_open, hpke_setup_sender, kdf, sign,
                                verify_raw, x25519_key_invalid, x25519_public, xwing_open, xwing_public)
from kinfold_ref.crypto import X25519_LOW_ORDER  # noqa: E402
from kinfold_ref.crypto import xwing_seal as library_xwing_seal  # noqa: E402
from kinfold_ref.encoding import Reader, b64u, pad_to, u8, u16, u32, u64, unb64u, vec16, vec32  # noqa: E402

assert hpke_key_schedule       # imported so a typo there fails here, not in a checker


def rnd(tag: str, n: int = 32) -> bytes:
    """Deterministic test bytes: SHA-256("kinfold-test-vector/" || tag), extended with "/1", "/2"... past 32."""
    out, i = b"", 0
    while len(out) < n:
        out += hashlib.sha256(b"kinfold-test-vector/" + tag.encode() + (f"/{i}".encode() if i else b"")).digest()
        i += 1
    return out[:n]


NEW_SEALS = "--new-seals" in sys.argv[3:]
SEALS_PATH = Path(__file__).resolve().parent / "xwing_seals.json"
SEALS = json.loads(SEALS_PATH.read_text()) if SEALS_PATH.exists() else {}
USED_SEALS = {}
PQ_SEEDS = {}                   # X-Wing public key -> its seed, for every test key


def xwing_seal(pub: bytes, info: bytes, pt: bytes):
    """Seal(0x0002, pub, info, pt) from the table (see the module's docstring), checked by opening it."""
    tag = hashlib.sha256(pub + info + pt).hexdigest()
    if tag not in SEALS:
        if not NEW_SEALS:
            sys.exit(f"gen_vectors: no X-Wing seal for {tag} in {SEALS_PATH.name}; run again with --new-seals")
        enc, ct = library_xwing_seal(pub, info, pt)
        SEALS[tag] = (enc + ct).hex()
    sealed = bytes.fromhex(SEALS[tag])
    enc, ct = sealed[:1120], sealed[1120:]
    assert xwing_open(enc, PQ_SEEDS[pub], info, ct) == pt, "a kept X-Wing seal no longer opens"
    USED_SEALS[tag] = SEALS[tag]
    return enc, ct


class Keyset:
    """A bundle's public keys without the bundle: for wraps to keys no device published."""

    def __init__(self, dek_pub: bytes, pq_pub: bytes = b""):
        self.dek_pub, self.pq_pub = dek_pub, pq_pub
        self.key_id, self.pq = idn.key_id(dek_pub, pq_pub), bool(pq_pub)


T0 = 1_793_635_200_000          # 2026-11-02T16:00:00Z
MIN, HOUR, DAY = 60_000, 3_600_000, 86_400_000
U64_MAX = 2 ** 64 - 1           # the last millisecond a u64 can hold
TEEN_UNTIL = 1_939_248_000_000  # 2031-06-15T00:00:00Z
SERVER_URL = "https://family.example"
LINK_BASE = "https://link.kinfold.example"
SERVER_SEED = rnd("server/key")
SERVER_KEY = ed25519_public(SERVER_SEED)


class Device:
    def __init__(self, person, name, kind, pq=False):
        self.person, self.name, self.kind = person, name, kind
        self.label = f"{person.name}/{name}"
        self.dsk = rnd(f"{self.label}/dsk")
        self.dsk_pub = ed25519_public(self.dsk)
        self.id = idn.device_id(self.dsk_pub)
        self.deks, self.bundles = [], []
        self.recert()
        if kind != idn.RECOVERY:                 # a recovery device has no encryption key
            self.new_key(T0 - DAY, pq=pq)

    def recert(self):
        """(Re)issue the certificate under the person's current identity key."""
        self.cert = idn.make_cert(self.person.ik, self.dsk_pub, self.kind, T0 - DAY, self.person.acc)

    def new_key(self, not_before, pq=False, **kw):
        """A new bundle; pq: with an X-Wing key beside the X25519 key (4.4)."""
        n = len(self.deks)
        sk = rnd(f"{self.label}/dek/{n}")
        seed = rnd(f"{self.label}/pq/{n}") if pq else b""
        pq_pub = xwing_public(seed) if pq else b""
        if pq:
            PQ_SEEDS[pq_pub] = seed
        self.deks.append((sk, x25519_public(sk), seed, pq_pub))
        b = idn.make_bundle(self.dsk, self.person.acc, self.deks[-1][1], not_before, not_before + 14 * DAY,
                            pq_pub=pq_pub, **kw)
        self.bundles.append(b)
        return b

    @property
    def bundle(self):
        return self.bundles[-1]

    @property
    def bundle_obj(self):
        return idn.read_bundle(Reader(self.bundle))

    @property
    def dek_pub(self):
        return self.deks[-1][1]

    @property
    def pq_pub(self):
        return self.deks[-1][3]

    def keyset(self, index=-1):
        return Keyset(self.deks[index][1], self.deks[index][3])

    def keys(self, index=-1) -> dict:
        """key_id -> the private key: the X25519 key, then the X-Wing seed for a bundle with one."""
        sk, pub, seed, pq_pub = self.deks[index]
        return {idn.key_id(pub, pq_pub).hex(): (sk + seed).hex()}

    def all_keys(self) -> dict:
        return {idn.key_id(pub, pq_pub).hex(): (sk + seed).hex() for sk, pub, seed, pq_pub in self.deks}

    def json(self):
        return dict(label=self.label, kind=self.kind, dsk_seed=self.dsk.hex(), dsk_pub=self.dsk_pub.hex(),
                    device_id=self.id.hex(), cert=self.cert.hex(),
                    deks=[dict(sk=sk.hex(), pub=pub.hex(), pq_seed=seed.hex(), pq_pub=pq_pub.hex(),
                               key_id=idn.key_id(pub, pq_pub).hex()) for sk, pub, seed, pq_pub in self.deks],
                    bundles=[b.hex() for b in self.bundles])


class Person:
    def __init__(self, name, devices):
        self.name = name
        self.iks = [rnd(f"{name}/ik")]            # identity seeds, oldest first
        self.acc = idn.account_id(ed25519_public(self.iks[0]))
        self.chain = b""                          # one IdentityLink per rotation
        self.dev = {}
        for spec in devices:                      # (name, kind) or (name, kind, pq)
            self.dev[spec[0]] = Device(self, *spec)

    @property
    def ik(self):
        return self.iks[-1]

    @property
    def ik_pub(self):
        return ed25519_public(self.ik)

    def add(self, name, kind, pq=False):
        self.dev[name] = Device(self, name, kind, pq)
        return self.dev[name]

    def rotate(self) -> bytes:
        """A new identity key; returns the IdentityLink. Devices keep the certificates they have."""
        new = rnd(f"{self.name}/ik/{len(self.iks)}")
        link = idn.make_identity_link(self.acc, self.ik, new)
        self.iks.append(new)
        self.chain += link
        return link

    def json(self):
        return dict(ik_seeds=[s.hex() for s in self.iks], ik_pubs=[ed25519_public(s).hex() for s in self.iks],
                    ik_seed=self.ik.hex(), ik_pub=self.ik_pub.hex(), account_id=self.acc.hex(),
                    chain=self.chain.hex(), devices={n: d.json() for n, d in self.dev.items()})


J = Person("jordan", [("phone", 1), ("tablet", 2), ("web", 3), ("ha", 6), ("recovery", 5)])
A = Person("alex", [("phone", 1), ("tablet", 2)])
M = Person("maya", [("phone", 1)])
S = Person("sam", [("phone", 1)])
jp, jt, jw, jh, jr = (J.dev[n] for n in ("phone", "tablet", "web", "ha", "recovery"))
ap, at, mp, sp = A.dev["phone"], A.dev["tablet"], M.dev["phone"], S.dev["phone"]


class LogBuilder:
    def __init__(self):
        self.state, self.pstate = lg.State(), lg.State()
        self.secrets = {0: rnd("circle/epoch/0")}
        self.records, self.raws = [], []
        self.clock = T0 - 10 * MIN
        self.withheld = set()
        self.wrong = {}                           # epoch -> a secret the device holds that doesn't match the log

    def fork(self):
        b = LogBuilder()
        b.state, b.pstate, b.secrets = copy.deepcopy(self.state), copy.deepcopy(self.pstate), dict(self.secrets)
        b.clock = self.clock
        b.withheld = set(self.withheld)
        b.wrong = dict(self.wrong)
        return b

    def head(self, t, author, created_at=None, **over):
        s = self.state
        self.clock = created_at if created_at is not None else self.clock + 10 * MIN
        created_at = self.clock
        f = dict(t=t, circle_id=s.circle_id or lg.ZERO16, seq=s.seq + 1, prev_hash=s.head,
                 created_at=created_at, author=author.id, epoch=s.epoch, version=0)
        f.update(over)
        hdr = lg.header(f["t"], f["circle_id"], f["seq"], f["prev_hash"], f["created_at"], f["author"], f["epoch"])
        if f["version"]:
            hdr = u8(f["version"]) + hdr[1:]
        return hdr, f

    def details(self, hdr, f, pt, secret=None, padded=None):
        """The 540-byte details field. padded: the exact 512 bytes to encrypt, to build bad padding."""
        sec = secret or self.secrets[f["epoch"]]
        nonce = rnd(f"log/{f['seq']}/{f['t']}/details-nonce", 12)
        if padded is not None:
            return nonce + aead_seal(lg.log_key(sec), nonce, padded, hdr)
        return lg.seal_details(sec, hdr, pt, nonce)

    def suite(self, author, device):
        """The suite 4.6 requires for an epoch wrap from `author` to `device`, by the builder's log."""
        st = self.state
        return idn.wrap_suite(st.device(author.id).pq, st.device(device.id).pq)

    def keys(self, device):
        """The keys of `device`'s current bundle in the builder's log, which wrap coverage requires (6.4); a
        fork may be built on after the generator has made the device a newer key. Its newest keys if it has
        no bundle there."""
        d = self.state.device(device.id)
        return Keyset(d.bundle.dek_pub, d.bundle.pq_pub) if d is not None and d.bundle is not None else device.keyset()

    def wraps(self, f, devices, secret, new_epoch, tag="", author=None, suites=None):
        """suites: device -> a suite to use instead of the one the log requires."""
        info = lambda rid, kid, suite: lg.epoch_wrap_info(f["circle_id"], f["seq"], f["prev_hash"], new_epoch, rid,
                                                          kid, suite)
        ikm = lambda rid: rnd(f"log/{f['seq']}{tag}/wrap/{rid.hex()}")
        recips = [(d.id, self.keys(d), (suites or {}).get(d) or self.suite(author, d)) for d in devices]
        return (idn.make_wraps(recips, info, secret, ikm, xwing_seal),
                {r[0].hex(): ikm(r[0]).hex() for r in recips if r[2] == idn.SUITE})   # X-Wing seals take no ikm

    def commit(self, desc, author, raw, expect, reason=None, details_pt=None, extra=None, quiet=False):
        """Apply `raw` as a client and as a server, assert the outcome, and record it.
        quiet: leave the state out of the record (bulk set-up entries)."""
        held = {k: self.wrong.get(k, v) for k, v in self.secrets.items() if k not in self.withheld}
        try:
            new, res, why = lg.apply(self.state, raw, held)
        except lg.Fatal as e:
            new, res, why = None, "fatal", e.reason
        try:
            pnew, pres, pwhy = lg.apply(self.pstate, raw, None)
        except lg.Fatal as e:
            pnew, pres, pwhy = None, "fatal", e.reason
        assert (res, why) == (expect, reason), (desc, res, why)
        assert (pres, pwhy) == (("accepted", None) if expect != "fatal" else ("fatal", reason)), (desc, pres, pwhy)
        rec = dict(seq=int.from_bytes(raw[20:28], "big") if len(raw) >= 28 else None, author=author.label,
                   description=desc, raw=raw.hex(), hash=lg.entry_hash(raw).hex(),
                   result=res, reason=why, public_result=pres, public_reason=pwhy)
        if details_pt is not None:
            rec["details_plaintext"] = details_pt.hex()
        if extra:
            rec.update(extra)
        if new is not None:
            if not quiet:
                rec["state_after"] = lg.state_json(new)
            self.state, self.pstate = new, pnew
            self.raws.append(raw)
        self.records.append(rec)
        return rec


ADULT_TERMS = lg.enc_terms(lg.ADULT, 0, [], lg.DEFAULT_RULES)


def teen_terms(guardians, rules=lg.DEFAULT_RULES, teen_until=TEEN_UNTIL, sort=True):
    return lg.enc_terms(lg.TEEN, teen_until, sorted(guardians) if sort else guardians, rules)


def policy(b, author, desc, pt, expect="accepted", reason=None, created_at=None, secret=None, padded=None,
           quiet=False, **over):
    hdr, f = b.head(lg.POLICY, author, created_at, **over)
    raw = lg.build_entry(author.dsk, hdr, b.details(hdr, f, pt, secret, padded))
    return b.commit(desc, author, raw, expect, reason, details_pt=pt, quiet=quiet)


def add_member(b, author, new_dev, invite_secret, admin, terms, desc, expect="accepted", reason=None,
               consent_circle=None, created_at=None, details_secret=None, details_terms=None, cert=None,
               bundle=None, chain=None, signer_ik=None, quiet=False, padded=None):
    """terms: the MemberTerms the invitee signed. details_terms: what the admin wrote instead, if different."""
    p = new_dev.person
    hdr, f = b.head(lg.ADD_MEMBER, author, created_at)
    iid = rv.invite_id(invite_secret)
    salt = kdf(invite_secret, "test", 16)                     # any 16 bytes; derived so vectors stay small
    commit = lg.terms_commit(salt, terms)
    cert = cert or new_dev.cert
    bundle = bundle or new_dev.bundle
    chain = p.chain if chain is None else chain
    consent = rv.consent_sig(signer_ik or p.ik, consent_circle or b.state.circle_id, iid, cert, bundle, commit)
    details_pt = lg.enc_member_details(salt, terms if details_terms is None else details_terms)
    body = (cert + vec16(chain) + bundle + iid + commit + consent + u8(admin)
            + b.details(hdr, f, details_pt, details_secret, padded))
    raw = lg.build_entry(author.dsk, hdr, body)
    return b.commit(desc, author, raw, expect, reason, details_pt=details_pt, quiet=quiet,
                    extra=dict(invite_secret=invite_secret.hex(), invite_id=iid.hex(), terms_salt=salt.hex(),
                               terms=terms.hex(), terms_commit=commit.hex()))


def epoch_entry(b, t, author, desc, target, devices, expect="accepted", reason=None, tag="", suites=None, **over):
    new_epoch = b.state.epoch + 1
    secret = rnd(f"circle/epoch/{new_epoch}{tag}")
    hdr, f = b.head(t, author, **over)
    wraps, ikms = b.wraps(f, devices, secret, new_epoch, tag, author, suites)
    body = (target or b"") + lg.epoch_commit(new_epoch, secret) + vec32(wraps)
    raw = lg.build_entry(author.dsk, hdr, body)
    b.secrets[new_epoch] = secret
    return b.commit(desc, author, raw, expect, reason,
                    extra=dict(new_epoch=new_epoch, new_epoch_secret=secret.hex(), wrap_ikm=ikms))


def pending_removal(b, t, author, desc, target, expect="accepted", reason=None):
    """A removal that starts no epoch: no commitment, no wraps (6.4)."""
    hdr, f = b.head(t, author)
    raw = lg.build_entry(author.dsk, hdr, target + lg.ZERO32 + vec32(b""))
    return b.commit(desc, author, raw, expect, reason)


def simple(b, t, author, body, desc, expect="accepted", reason=None, created_at=None, quiet=False, **over):
    """An entry whose body needs no encryption."""
    hdr, f = b.head(t, author, created_at, **over)
    return b.commit(desc, author, lg.build_entry(author.dsk, hdr, body), expect, reason, quiet=quiet)


def set_admin(b, author, acc, flag, desc, expect="accepted", reason=None):
    return simple(b, lg.SET_ADMIN, author, acc + u8(flag), desc, expect, reason)


def add_device(b, author, dev, desc, expect="accepted", reason=None, cert=None, bundle=None, **kw):
    return simple(b, lg.ADD_DEVICE, author, (cert or dev.cert) + (bundle or dev.bundle), desc, expect, reason, **kw)


# ======================= the main log ==========================================
B = LogBuilder()
RULES = dict(pause_mode=2, approx_mode=1, speed_alert_kmh=110, phone_use_alerts=1, history_days=14,
             silence_alert_min=60, tz="America/Vancouver",
             schedule=[dict(kind=1, days=0b0011111, start_min=930, end_min=1020)])
PAUSE1 = rnd("pause/1", 8)
INVITE_ALEX, INVITE_MAYA = rnd("invite/alex", 16), rnd("invite/maya", 16)
MAYA_TERMS = teen_terms([J.acc, A.acc])

hdr, f = B.head(lg.GENESIS, jp, T0)
pt = lg.enc_genesis_details("Family")
raw = lg.build_entry(jp.dsk, hdr, jp.cert + vec16(b"") + jp.bundle + lg.epoch_commit(0, B.secrets[0])
                     + B.details(hdr, f, pt))
B.commit("Jordan creates the circle \"Family\" (epoch 0)", jp, raw, "accepted", details_pt=pt)
CID = B.state.circle_id

add_member(B, jp, ap, INVITE_ALEX, 1, ADULT_TERMS, "Jordan adds Alex as an adult admin")
add_member(B, ap, mp, INVITE_MAYA, 0, MAYA_TERMS, "Alex adds Maya as a teen; guardians Jordan and Alex")
policy(B, jp, "Jordan sets Maya's rules", lg.enc_policy(lg.SET_RULES, M.acc, rules=RULES))
policy(B, ap, "Alex grants Maya a 2-hour pause",
       lg.enc_policy(lg.GRANT_PAUSE, M.acc, pause_id=PAUSE1, kind=1, start=T0 + 2 * HOUR, end=T0 + 4 * HOUR))
add_device(B, jp, jt, "Jordan adds a tablet")
mp.new_key(T0 + DAY)
simple(B, lg.UPDATE_KEY, mp, mp.bundle, "Maya's phone rotates its encryption key", created_at=T0 + DAY)
epoch_entry(B, lg.REMOVE_DEVICE, jp, "Jordan removes the tablet (epoch 1)", jt.id, [jp, ap, mp])
set_admin(B, jp, A.acc, 0, "Jordan makes Alex a non-admin")
policy(B, jp, "Jordan renames the circle", lg.enc_policy(lg.SET_CIRCLE_NAME, name="Rivera family"))
epoch_entry(B, lg.REKEY, jp, "Jordan's phone starts a new epoch (epoch 2)", None, [jp, ap, mp])
policy(B, jp, "Jordan revokes Maya's pause", lg.enc_policy(lg.REVOKE_PAUSE, M.acc, pause_id=PAUSE1))
policy(B, mp, "Maya tries to grant herself a pause: rejected, stays in the chain as a no-op",
       lg.enc_policy(lg.GRANT_PAUSE, M.acc, pause_id=rnd("pause/self", 8), kind=1, start=T0 + 3 * HOUR,
                     end=T0 + 5 * HOUR), expect="rejected", reason="not_guardian")
policy(B, ap, "Alex hands guardianship of Maya to Jordan alone",
       lg.enc_policy(lg.SET_GUARDIANS, M.acc, guardians=[J.acc]))
BASE = B.state.seq
assert BASE == 13
B13 = B.fork()                  # most cases start here: Jordan admin, Alex not, Maya a teen, epoch 2
S13, HEAD13 = B13.state, B13.state.head

# ======================= cases ====================================================
cases = []


def case(name, desc, fn, base="13"):
    """base: "13" (after entry 13), "final" (after the whole main log) or "empty"."""
    b = {"13": B13.fork, "final": B.fork, "empty": LogBuilder}[base]()
    fn(b)
    base_seq = BASE if base == "13" else -1 if base == "empty" else FINAL
    rec = dict(name=name, description=desc, base_seq=base_seq, entries=b.records)
    if b.withheld:
        rec["withheld_epochs"] = sorted(b.withheld)
    if b.wrong:
        rec["wrong_epoch_secrets"] = {str(k): v.hex() for k, v in sorted(b.wrong.items())}
    added = {str(k): v.hex() for k, v in b.secrets.items() if k not in B.secrets and k <= b.state.epoch}
    if added:
        rec["new_epoch_secrets"] = added
    cases.append(rec)


def fresh_bundle(b, dev, dek_tag, acc=None, **kw):
    """A bundle for a new key, current at the builder's next entry."""
    return idn.make_bundle(dev.dsk, acc or dev.person.acc, x25519_public(rnd(dek_tag)), b.clock, b.clock + 14 * DAY,
                           **kw)


def fatal_policy(b, **over):
    hdr, f = b.head(lg.POLICY, jp, **over)
    pt = lg.enc_policy(lg.SET_CIRCLE_NAME, name="Never applied")
    return lg.build_entry(jp.dsk, hdr, b.details(hdr, f, pt, b.secrets[b.state.epoch]))


def c_prev(b):
    b.commit("prev_hash does not match the head", jp, fatal_policy(b, prev_hash=lg.ZERO32), "fatal", "bad_prev_hash")


def c_seq(b):
    b.commit("seq skips one", jp, fatal_policy(b, seq=BASE + 2), "fatal", "bad_seq")


def c_sig(b):
    raw = fatal_policy(b)
    b.commit("last signature byte flipped", jp, raw[:-1] + bytes([raw[-1] ^ 1]), "fatal", "bad_signature")


def c_epoch(b):
    b.commit("epoch is behind the circle's", jp, fatal_policy(b, epoch=1), "fatal", "bad_epoch")


def c_cid(b):
    b.commit("circle_id of another circle", jp, fatal_policy(b, circle_id=rnd("other-circle", 16)), "fatal",
             "bad_circle_id")


def c_version(b):
    b.commit("version 1: a client reports that the circle needs a newer app, not tampering", jp,
             fatal_policy(b, version=1), "fatal", "bad_version")


def c_trunc(b):
    b.commit("entry cut short by 10 bytes", jp, fatal_policy(b)[:-10], "fatal", "malformed")


def c_unknown_type(b):
    simple(b, 0x0D, jp, b"", "entry type 0x0D", "fatal", "unknown_entry_type")


def c_too_large(b):
    hdr, f = b.head(lg.POLICY, jp)
    raw = lg.build_entry(jp.dsk, hdr, bytes(lg.MAX_ENTRY + 1 - lg.HEADER_LEN - 4 - 64))
    assert len(raw) == lg.MAX_ENTRY + 1
    b.commit("an entry of 327,681 bytes, refused before anything in it is read", jp, raw, "fatal", "too_large")


def c_details_length(b):
    hdr, f = b.head(lg.POLICY, jp)
    body = b.details(hdr, f, lg.enc_policy(lg.SET_CIRCLE_NAME, name="Short"))[:-1]
    b.commit("POLICY whose details field is 539 bytes", jp, lg.build_entry(jp.dsk, hdr, body), "fatal", "malformed")


def genesis_entry(b, author, cert, bundle, signer, details_secret=None, chain=b"", name="Family", **over):
    hdr, f = b.head(lg.GENESIS, author, **over)
    pt = lg.enc_genesis_details(name)
    body = (cert + vec16(chain) + bundle + lg.epoch_commit(0, b.secrets[0])
            + b.details(hdr, f, pt, details_secret or b.secrets[0]))
    return lg.build_entry(signer, hdr, body), pt


def c_genesis(b):
    raw, _ = genesis_entry(b, sp, sp.cert, sp.bundle, sp.dsk, details_secret=rnd("x"))
    b.commit("a second GENESIS", sp, raw, "fatal", "unexpected_genesis")


def c_removed_author(b):
    set_admin(b, jt, J.acc, 1, "signed by the removed tablet", "fatal", "author_not_active")


def c_not_admin_add(b):
    add_member(b, ap, sp, rnd("invite/sam", 16), 0, ADULT_TERMS, "Alex (no longer an admin) adds Sam", "fatal",
               "not_admin")


def c_bad_consent(b):
    add_member(b, jp, sp, rnd("invite/sam", 16), 0, ADULT_TERMS,
               "Sam's consent was signed for a different circle", "fatal", "bad_consent",
               consent_circle=rnd("other-circle", 16))


def c_already(b):
    add_member(b, jp, ap, rnd("invite/alex2", 16), 0, ADULT_TERMS, "Alex added a second time", "fatal",
               "already_member")


class Forged:
    dsk = rnd("forged/dsk")
    dsk_pub = ed25519_public(dsk)
    id = idn.device_id(dsk_pub)
    label = "forged/device"


def forged_cert(acc, ik_pub_field, signer_ik):
    tbs = u8(0) + u16(1) + acc + Forged.dsk_pub + u8(1) + u64(T0)
    return tbs + ik_pub_field + sign(signer_ik, "device-cert", tbs)


def c_bad_cert(b):
    cert = forged_cert(A.acc, A.ik_pub, J.ik)            # carries Alex's identity key, signed by Jordan's
    bundle = idn.make_bundle(Forged.dsk, A.acc, x25519_public(rnd("forged/dek")), b.clock, b.clock + DAY)
    add_device(b, ap, None, "certificate carries Alex's identity key but was signed by Jordan's", "fatal",
               "bad_cert", cert=cert, bundle=bundle)


def c_wrong_account(b):
    add_device(b, ap, jw, "Alex's phone posts a well-formed certificate for one of Jordan's devices", "fatal",
               "wrong_account")


def c_bad_bundle(b):
    bundle = idn.make_bundle(ap.dsk, A.acc, x25519_public(rnd("alex/phone/dek/long")), b.clock, b.clock + 40 * DAY)
    simple(b, lg.UPDATE_KEY, ap, bundle, "key bundle valid for 40 days (limit 35)", "fatal", "bad_bundle")


def c_bad_wraps(b):
    epoch_entry(b, lg.REKEY, jp, "REKEY without a wrap for Maya's phone", None, [jp, ap], "fatal", "bad_wraps")


def c_last_admin(b):
    epoch_entry(b, lg.REMOVE_MEMBER, jp, "Jordan, the only admin, tries to leave while others remain",
                J.acc, [ap, mp], "fatal", "last_admin")


def c_last_device(b):
    epoch_entry(b, lg.REMOVE_DEVICE, ap, "Alex removes his only device", ap.id, [jp, mp], "fatal", "last_device")


def c_unknown_device(b):
    epoch_entry(b, lg.REMOVE_DEVICE, jp, "removing a device that is not in the circle", rnd("nobody", 16),
                [jp, ap, mp], "fatal", "unknown_device")


def c_not_member_admin(b):
    set_admin(b, jp, S.acc, 1, "SET_ADMIN for someone outside the circle", "fatal", "not_member")


# rejected POLICY entries: servers accept them, clients treat them as no-ops
def rj(subtype_pt, author, reason, desc, **kw):
    return lambda b: policy(b, author, desc, subtype_pt, expect="rejected", reason=reason, **kw)


def c_bad_details(b):
    policy(b, jp, "details encrypted under the wrong key", lg.enc_policy(lg.REVOKE_PAUSE, M.acc, pause_id=PAUSE1),
           expect="rejected", reason="bad_details", secret=rnd("wrong-key"))


def c_details_padding(b):
    pt = lg.enc_policy(lg.SET_CIRCLE_NAME, name="No marker")
    policy(b, jp, "details whose 512 bytes have no 0x80 padding marker", pt, expect="rejected",
           reason="bad_details", padded=pt + bytes(lg.DETAILS_PLAIN - len(pt)))


# accepted edge cases
def c_teen_leaves(b):
    pending_removal(b, lg.REMOVE_MEMBER, mp, "Maya leaves on her own: valid, and everyone is alerted; she would know any "
                    "key she made, so the epoch stays and a rekey is pending", M.acc)


def c_add_bad_details(b):
    add_member(b, jp, sp, rnd("invite/sam", 16), 0, teen_terms([J.acc]),
               "Sam is added with details that do not decrypt: added as an adult and flagged",
               reason="bad_details", details_secret=rnd("wrong-key"))
    assert b.state.flags[-1] == (BASE + 1, "bad_details")


def c_terms_mismatch(b):
    add_member(b, jp, sp, rnd("invite/sam", 16), 0, ADULT_TERMS,
               "Sam agreed to join as an adult, but the admin wrote teen terms into the entry: the details don't "
               "match the commitment Sam signed, so Sam is added as an adult and the entry is flagged",
               reason="bad_details", details_terms=teen_terms([J.acc]))
    assert member(b, S)["role"] == "adult"


def c_invite_reused(b):
    add_member(b, jp, sp, INVITE_ALEX, 0, ADULT_TERMS, "Sam is added with the invite Alex already used", "fatal",
               "invite_reused")


def c_consent_other_terms(b):
    hdr, f = b.head(lg.ADD_MEMBER, jp)
    iid, salt = rv.invite_id(rnd("invite/sam", 16)), rnd("invite/sam/salt", 16)
    signed, written = lg.terms_commit(salt, ADULT_TERMS), lg.terms_commit(salt, teen_terms([J.acc]))
    consent = rv.consent_sig(S.ik, b.state.circle_id, iid, sp.cert, sp.bundle, signed)
    body = (sp.cert + vec16(b"") + sp.bundle + iid + written + consent + u8(0)
            + b.details(hdr, f, lg.enc_member_details(salt, teen_terms([J.acc]))))
    b.commit("the entry commits to teen terms, but Sam's consent covers the adult terms he was shown", jp,
             lg.build_entry(jp.dsk, hdr, body), "fatal", "bad_consent")


def c_end_teen_teen(b):
    policy(b, mp, "Maya ends her own teen settings once teen_until has passed",
           lg.enc_policy(lg.END_TEEN, M.acc), created_at=TEEN_UNTIL)


def c_end_teen_guardian(b):
    policy(b, jp, "Jordan, her guardian, ends Maya's teen settings early", lg.enc_policy(lg.END_TEEN, M.acc))


def member(b, person):
    st = lg.state_json(b.state)
    return next(m for m in st["members"] if m["account_id"] == person.acc.hex())


def maya(b):
    return member(b, M)


def c_repair(b):
    set_admin(b, jp, A.acc, 1, "Jordan makes Alex an admin again")
    pending_removal(b, lg.REMOVE_MEMBER, jp, "Jordan leaves; Maya's only guardian is gone, so guardianship passes to "
                    "the remaining adult admin, Alex", J.acc)
    assert maya(b)["guardians"] == [A.acc.hex()]


def c_first_not_genesis(b):
    set_admin(b, jp, J.acc, 1, "the first entry is not GENESIS", "fatal", "bad_seq")


def c_genesis_author(b):
    raw, _ = genesis_entry(b, ap, jp.cert, jp.bundles[0], ap.dsk)
    b.commit("GENESIS whose author is not the founder's device", ap, raw, "fatal", "bad_author")


def c_genesis_prev(b):
    raw, _ = genesis_entry(b, jp, jp.cert, jp.bundles[0], jp.dsk, prev_hash=rnd("prev"))
    b.commit("GENESIS with a non-zero prev_hash", jp, raw, "fatal", "bad_prev_hash")


def c_genesis_cert(b):
    cert = forged_cert(A.acc, J.ik_pub, J.ik)             # well-formed, but Jordan's key doesn't prove Alex's account
    bundle = idn.make_bundle(Forged.dsk, A.acc, x25519_public(rnd("forged/dek")), T0 - DAY, T0 + DAY)
    raw, _ = genesis_entry(b, Forged, cert, bundle, Forged.dsk)
    b.commit("GENESIS whose certificate names Alex's account under Jordan's identity key, with no chain to prove it",
             Forged, raw, "fatal", "bad_cert")


def c_genesis_details(b):
    raw, pt = genesis_entry(b, jp, jp.cert, jp.bundles[0], jp.dsk, details_secret=rnd("wrong-key"))
    b.commit("GENESIS whose details don't decrypt: accepted with no name, and flagged", jp, raw, "accepted",
             "bad_details", details_pt=pt)


def c_genesis_kind(kind_dev):
    def fn(b):
        bundle = kind_dev.bundle if kind_dev.bundles else idn.make_bundle(
            kind_dev.dsk, J.acc, x25519_public(rnd("recovery/pretend-dek")), T0 - DAY, T0 + DAY)
        raw, _ = genesis_entry(b, kind_dev, kind_dev.cert, bundle, kind_dev.dsk)
        b.commit(f"GENESIS written by a {idn.DEVICE_KINDS[kind_dev.kind]} device", kind_dev, raw, "fatal",
                 "kind_not_allowed")
    return fn


def c_genesis_unknown_kind(b):
    cert = idn.make_cert(J.ik, jp.dsk_pub, 9, T0 - DAY)
    raw, _ = genesis_entry(b, jp, cert, jp.bundles[0], jp.dsk)
    b.commit("GENESIS whose founder certificate says kind 9: the kind check (step 8) comes before the "
             "certificate check (step 9)", jp, raw, "fatal", "kind_not_allowed")


def c_genesis_retired_kind(b):
    cert = idn.make_cert(J.ik, jp.dsk_pub, idn.RETIRED_HOME_ASSISTANT, T0 - DAY)
    raw, _ = genesis_entry(b, jp, cert, jp.bundles[0], jp.dsk)
    b.commit("GENESIS whose founder certificate says kind 4, which is retired: like any kind outside the registry, "
             "it may write nothing", jp, raw, "fatal", "kind_not_allowed")


def c_device_active_member(b):
    cert = idn.make_cert(S.ik, ap.dsk_pub, 1, T0)
    bundle = fresh_bundle(b, ap, "sam/alex-device/dek", acc=S.acc)
    add_member(b, jp, sp, rnd("invite/sam", 16), 0, ADULT_TERMS,
               "Sam joins with a certificate for Alex's phone, which is already in the circle", "fatal",
               "device_active", cert=cert, bundle=bundle)


def c_device_active_device(b):
    add_device(b, jp, jp, "Jordan adds his phone a second time", "fatal", "device_active", bundle=jp.bundles[0])


def c_last_admin_flag(b):
    set_admin(b, jp, J.acc, 0, "Jordan, the only admin, drops his own admin flag", "fatal", "last_admin")


def c_same_key(b):
    bundle = idn.make_bundle(ap.dsk, A.acc, ap.dek_pub, b.clock, b.clock + DAY)
    simple(b, lg.UPDATE_KEY, ap, bundle, "UPDATE_KEY that republishes the current key", "fatal", "bad_bundle")


def c_repair_adults(b):
    set_admin(b, jp, M.acc, 1, "Jordan makes Maya an admin")
    pending_removal(b, lg.REMOVE_MEMBER, jp, "Jordan leaves; no adult admin remains, so guardianship passes to every "
                    "adult member: Alex", J.acc)
    assert maya(b)["guardians"] == [A.acc.hex()]


def c_repair_none(b):
    set_admin(b, jp, M.acc, 1, "Jordan makes Maya an admin")
    epoch_entry(b, lg.REMOVE_MEMBER, jp, "Jordan removes Alex (epoch 3)", A.acc, [jp, mp])
    pending_removal(b, lg.REMOVE_MEMBER, jp, "Jordan leaves; no adult remains, so Maya's teen settings end", J.acc)
    assert maya(b)["role"] == "adult" and maya(b)["rules"] is None


def c_repair_two_teens(b):
    set_admin(b, jp, M.acc, 1, "Jordan makes Maya an admin")
    add_member(b, jp, sp, rnd("invite/sam", 16), 0, teen_terms([J.acc]), "Jordan adds Sam as a second teen")
    epoch_entry(b, lg.REMOVE_MEMBER, jp, "Jordan removes Alex (epoch 3)", A.acc, [jp, mp, sp])
    pending_removal(b, lg.REMOVE_MEMBER, jp, "Jordan leaves; no adult remains. Both teens' settings end in the same "
                    "pass, so neither becomes the other's guardian", J.acc)
    assert maya(b)["role"] == member(b, S)["role"] == "adult" and not maya(b)["guardians"] + member(b, S)["guardians"]


def leave_maya(b):
    pending_removal(b, lg.REMOVE_MEMBER, mp, "Maya leaves; a rekey is now pending", M.acc)


def c_removal_clears_pending(b):
    leave_maya(b)
    epoch_entry(b, lg.REMOVE_MEMBER, jp, "Jordan removes Alex (epoch 3), which also clears the pending rekey", A.acc,
                [jp])
    assert lg.state_json(b.state)["rekey_pending"] is False


def c_admin_device_removes_itself(b):
    add_device(b, jp, jt, "Jordan adds his tablet back")
    pending_removal(b, lg.REMOVE_DEVICE, jt, "The tablet removes itself: Jordan is an admin, but this device is "
                    "leaving, so a rekey is pending", jt.id)


def c_pending_with_commit(b):
    simple(b, lg.REMOVE_MEMBER, mp, M.acc + rnd("leaver-commit") + vec32(b""),
           "Maya leaves with a commitment but no wraps", "fatal", "bad_wraps")


def c_rekey_not_admin(b):
    epoch_entry(b, lg.REKEY, mp, "Maya (not an admin) starts a new epoch", None, [jp, ap, mp], "fatal", "not_admin")


def c_self_leave_with_key(b):
    epoch_entry(b, lg.REMOVE_MEMBER, mp, "Maya leaves and hands out a new key she would know", M.acc, [jp, ap],
                "fatal", "bad_wraps")


def c_pending_policy(b):
    leave_maya(b)
    policy(b, jp, "Jordan renames the circle before anyone rekeys", lg.enc_policy(lg.SET_CIRCLE_NAME, name="Riveras"),
           expect="fatal", reason="rekey_pending")


def c_pending_add(b):
    leave_maya(b)
    add_member(b, jp, sp, rnd("invite/sam", 16), 0, ADULT_TERMS, "Jordan adds Sam before anyone rekeys", "fatal",
               "rekey_pending")


def c_pending_cleared(b):
    leave_maya(b)
    epoch_entry(b, lg.REKEY, jp, "Jordan rekeys (epoch 3), which clears the pending flag", None, [jp, ap])
    policy(b, jp, "Jordan renames the circle in the new epoch", lg.enc_policy(lg.SET_CIRCLE_NAME, name="Riveras"))


def c_own_device(b):
    add_device(b, ap, at, "Alex adds a tablet")
    pending_removal(b, lg.REMOVE_DEVICE, ap, "Alex (not an admin) removes his tablet: no new key; a rekey is pending",
                    at.id)


def c_last_member(b):
    epoch_entry(b, lg.REMOVE_MEMBER, jp, "Jordan removes Alex (epoch 3)", A.acc, [jp, mp])
    epoch_entry(b, lg.REMOVE_MEMBER, jp, "Jordan removes Maya (epoch 4)", M.acc, [jp])
    pending_removal(b, lg.REMOVE_MEMBER, jp, "Jordan, the last member, leaves: the circle is closed", J.acc)


def c_details_unsorted(b):
    policy(b, jp, "SET_GUARDIANS whose list is out of order",
           lg.enc_policy(lg.SET_GUARDIANS, M.acc, guardians=sorted([J.acc, A.acc], reverse=True)),
           expect="rejected", reason="bad_details")


def c_details_schedule(b):
    pt = lg.enc_policy(lg.SET_RULES, M.acc, rules={**RULES, "schedule": []})
    pt = pt[:-2] + vec16(bytes([1, 31, 3, 162, 4]))
    policy(b, jp, "SET_RULES whose schedule is 5 bytes long", pt, expect="rejected", reason="bad_details")


def c_add_unsorted(b):
    add_member(b, jp, sp, rnd("invite/sam", 16), 0,
               teen_terms(sorted([J.acc, A.acc], reverse=True), sort=False),
               "Sam is added as a teen with guardians out of order: added as an adult and flagged",
               reason="bad_details")


def c_add_nine_guardians(b):
    nine = sorted([J.acc] + [rnd(f"guardian/{i}", 16) for i in range(8)])
    add_member(b, jp, sp, rnd("invite/sam", 16), 0, teen_terms(nine),
               "Sam is added as a teen with nine guardians (limit 8): added as an adult and flagged",
               reason="bad_details")


def c_repair_admin_only(b):
    set_admin(b, jp, A.acc, 1, "Jordan makes Alex an admin again")
    add_member(b, jp, sp, rnd("invite/sam", 16), 0, ADULT_TERMS, "Jordan adds Sam as an adult who isn't an admin")
    pending_removal(b, lg.REMOVE_MEMBER, jp, "Jordan leaves; guardianship passes to the adult admins (Alex), not to "
                    "every adult", J.acc)
    assert maya(b)["guardians"] == [A.acc.hex()]


def c_deferred(b):
    b.withheld = {3}
    epoch_entry(b, lg.REKEY, jp, "Jordan rekeys (epoch 3); this device never receives the new secret", None,
                [jp, ap, mp])
    set_admin(b, jp, A.acc, 1, "Jordan makes Alex an admin in epoch 3: no details, so this device still applies it "
                               "in full")
    policy(b, jp, "Jordan changes Maya's rules in epoch 3; this device can't read them, so its private state "
                  "freezes until the secret arrives", lg.enc_policy(lg.SET_RULES, M.acc, rules={**RULES, "history_days": 7}),
           expect="deferred")
    assert lg.state_json(b.state)["state_hash"] is None


# --- limits (16.6) -------------------------------------------------------------------------------

def c_too_many_members(b):
    for i in range(lg.MAX_MEMBERS - len(b.state.members)):
        extra = Person(f"extra{i}", [("phone", 1)])
        add_member(b, jp, extra.dev["phone"], rnd(f"invite/extra{i}", 16), 0, ADULT_TERMS,
                   f"Jordan adds member {len(b.state.members) + 1} of 32", quiet=True)
    assert len(b.state.members) == 32
    add_member(b, jp, sp, rnd("invite/sam", 16), 0, ADULT_TERMS, "a 33rd member", "fatal", "too_many_members")


def c_too_many_devices(b):
    for i in range(2, lg.MAX_DEVICES + 1):
        add_device(b, jp, Device(J, f"phone{i}", 1), f"Jordan adds device {i} of 8", quiet=True)
    assert len(b.state.members[J.acc].devices) == 8
    add_device(b, jp, Device(J, "phone9", 1), "a ninth device for one account", "fatal", "too_many_devices")


def c_pause_cap(b):
    ids = sorted(rnd(f"pause/cap/{i}", 8) for i in range(17))
    for i in reversed(range(16)):                # from the highest ID down; the two highest end first, together
        end = T0 + 3 * DAY + (0 if i >= 14 else 16 - i) * HOUR
        policy(b, jp, f"Jordan grants pause {16 - i} of 16",
               lg.enc_policy(lg.GRANT_PAUSE, M.acc, pause_id=ids[i], kind=1, start=end - HOUR, end=end), quiet=True)
    policy(b, jp, "a 17th pause: the stored pause that ends earliest is dropped, though it has neither the lowest ID "
                  "nor the oldest grant; of the two that end together, the one with the lower ID",
           lg.enc_policy(lg.GRANT_PAUSE, M.acc, pause_id=ids[16], kind=2, start=T0 + 9 * DAY, end=T0 + 9 * DAY + HOUR))
    kept = {p["id"] for p in maya(b)["pauses"]}
    assert len(kept) == 16 and ids[14].hex() not in kept and {ids[0].hex(), ids[15].hex(), ids[16].hex()} <= kept


# --- key bundles (4.4) ---------------------------------------------------------------------------

def c_bundle_expired(b):
    old = idn.make_bundle(ap.dsk, A.acc, x25519_public(rnd("alex/phone/dek/old")), T0 - 30 * DAY, T0 - 16 * DAY)
    simple(b, lg.UPDATE_KEY, ap, old, "a bundle that expired before the entry was written (a replayed old bundle)",
           "fatal", "bad_bundle")


def c_bundle_future(b):
    t = b.clock + 10 * MIN                       # the entry's created_at
    late = idn.make_bundle(ap.dsk, A.acc, x25519_public(rnd("alex/phone/dek/late")), t + 10 * MIN + 1, t + 14 * DAY)
    simple(b, lg.UPDATE_KEY, ap, late, "a bundle that starts 10 minutes and 1 ms after the entry", "fatal",
           "bad_bundle")


def c_bundle_edge(b):
    t = b.clock + 10 * MIN
    edge = idn.make_bundle(ap.dsk, A.acc, x25519_public(rnd("alex/phone/dek/edge")), t + 10 * MIN, t + 14 * DAY)
    simple(b, lg.UPDATE_KEY, ap, edge, "a bundle that starts exactly 10 minutes after the entry: the latest accepted")


def c_bundle_low_order(b):
    low = bytes.fromhex("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800")
    simple(b, lg.UPDATE_KEY, ap, idn.make_bundle(ap.dsk, A.acc, low, b.clock, b.clock + 14 * DAY),
           "a bundle whose encryption key is a low-order point nobody could seal to", "fatal", "bad_bundle")


def c_bundle_end_of_time(b):
    t = U64_MAX - 2 * MIN                        # the entry's created_at
    last = idn.make_bundle(ap.dsk, A.acc, x25519_public(rnd("alex/phone/dek/end-of-time")), t - MIN, U64_MAX)
    simple(b, lg.UPDATE_KEY, ap, last, "an entry and a bundle in the last minutes a u64 can hold: valid and current, "
           "though not_before + 35 days and created_at + 10 minutes both pass 2^64", created_at=t)


def c_bundle_features(b):
    simple(b, lg.UPDATE_KEY, ap, fresh_bundle(b, ap, "alex/phone/dek/features", proto_max=3, features=0x80000001),
           "a bundle advertising protocol version 3 and feature bits this version doesn't know: still valid")


# --- device kinds and options (6.3, 16.7) --------------------------------------------------------

def c_web_without_option(b):
    add_device(b, jp, jw, "a web device while the circle's options don't allow them", "fatal", "kind_not_allowed")


def c_ha_not_allowed(b):
    simple(b, lg.SET_OPTIONS, jp, u32(lg.OPT_WEB), "Jordan allows web devices only")
    add_device(b, jp, jh, "a Home Assistant device while only web devices are allowed", "fatal", "kind_not_allowed")


def c_add_device_recovery_kind(b):
    bundle = idn.make_bundle(jr.dsk, J.acc, x25519_public(rnd("recovery/pretend-dek")), b.clock, b.clock + DAY)
    add_device(b, jp, jr, "ADD_DEVICE with a recovery certificate (ADD_RECOVERY is the entry for those)", "fatal",
               "kind_not_allowed", bundle=bundle)


def c_add_member_web(b):
    cert = idn.make_cert(S.ik, sp.dsk_pub, idn.WEB, T0)
    add_member(b, jp, sp, rnd("invite/sam", 16), 0, ADULT_TERMS, "a new member whose first device is a web device",
               "fatal", "kind_not_allowed", cert=cert)


def c_bad_options(b):
    simple(b, lg.SET_OPTIONS, jp, u32(16), "SET_OPTIONS with a bit this version doesn't define", "fatal",
           "bad_options")


def c_retired_option(b):
    simple(b, lg.SET_OPTIONS, jp, u32(lg.OPT_WEB | lg.OPT_RETIRED_HOME_ASSISTANT),
           "SET_OPTIONS with bit 1, which allowed the retired kind 4", "fatal", "bad_options")


def c_add_retired_kind(b):
    simple(b, lg.SET_OPTIONS, jp, u32(lg.OPT_WEB | lg.OPT_HOME_ASSISTANT), "Jordan allows web and Home Assistant devices")
    dev = Device(J, "ha-retired", idn.RETIRED_HOME_ASSISTANT)
    add_device(b, jp, None, "a device of the retired kind 4, which would have received everything: its certificate "
               "names a kind outside the registry", "fatal", "bad_cert", cert=dev.cert,
               bundle=fresh_bundle(b, dev, "ha-retired/dek"))


def c_options_not_admin(b):
    simple(b, lg.SET_OPTIONS, ap, u32(lg.OPT_WEB), "Alex (not an admin) changes the circle's options", "fatal",
           "not_admin")


# --- identity rotation (4.3, 6.4) ----------------------------------------------------------------

def rotation(acc, old_seed, new_seed, new_pub=None, break_new_sig=False):
    link = idn.make_identity_link(acc, old_seed, new_seed)
    if new_pub is not None:
        link = link[:32] + new_pub + link[64:]
    if break_new_sig:
        link = link[:-1] + bytes([link[-1] ^ 1])
    return link


def c_rotation(reason_desc, make):
    return lambda b: simple(b, lg.ROTATE_IDENTITY, ap, make(), reason_desc, "fatal", "bad_rotation")


# --- rules (5.5) ---------------------------------------------------------------------------------

def bad_rules(desc, **change):
    return rj(lg.enc_policy(lg.SET_RULES, M.acc, rules={**RULES, **change}), jp, "bad_rules", desc)


def tz_bytes_rules(tz: bytes) -> bytes:
    """SET_RULES with arbitrary bytes for the time zone."""
    return lg.enc_policy(lg.SET_RULES, M.acc, rules={**RULES, "tz": tz.decode("latin-1")})


def win(start, end, kind=1, days=0b0011111):
    """One schedule window (5.5); by default a pause window on weekdays."""
    return dict(kind=kind, days=days, start_min=start, end_min=end)


UPPER_RULES = dict(pause_mode=2, approx_mode=2, speed_alert_kmh=300, phone_use_alerts=1, history_days=30,
                   silence_alert_min=1440, tz="Az09/_-+" * 8,          # 64 bytes, every kind of allowed character
                   schedule=[win(i * 45, 1440 if i == 31 else i * 45 + 30, kind=1 + i % 2, days=127)
                             for i in range(32)])
LOWER_RULES = dict(pause_mode=0, approx_mode=0, speed_alert_kmh=0, phone_use_alerts=0, history_days=1,
                   silence_alert_min=15, tz="UTC", schedule=[win(0, 1, days=1)])


# --- the edges of the private rules, of wrap coverage and of epoch secrets (5.5, 5.6, 6.4 to 6.6) ---

NAME_128 = "é" * 64                  # 128 bytes of UTF-8 in 64 characters: the limit counts bytes
LONG_NAME = NAME_128 + "s"           # 129 bytes in 65 characters
STRANGER = rnd("stranger/account", 16)   # an account ID that belongs to no member
P3 = T0 + 3 * DAY                    # when test pauses start, after everything in the main log


def rename(name: bytes) -> bytes:
    """SET_CIRCLE_NAME with arbitrary bytes for the name."""
    return u8(lg.SET_CIRCLE_NAME) + vec16(name)


def grant(tag, start, end, kind=1):
    """GRANT_PAUSE for Maya, with the pause ID derived from `tag`."""
    return lg.enc_policy(lg.GRANT_PAUSE, M.acc, pause_id=rnd(tag, 8), kind=kind, start=start, end=end)


def add_sam(desc, terms):
    """Jordan adds Sam with terms that break a rule of 6.5: Sam joins as an adult and the entry is flagged."""
    return lambda b: add_member(b, jp, sp, rnd("invite/sam", 16), 0, terms, desc, reason="bad_details")


def add_adults(b, n, tag, admin=0):
    """n more adult members with one phone each, added by Jordan to set a case up; returns their account IDs."""
    accs = []
    for i in range(n):
        p = Person(f"{tag}{i}", [("phone", 1)])
        add_member(b, jp, p.dev["phone"], rnd(f"invite/{tag}{i}", 16), admin, ADULT_TERMS,
                   f"Jordan adds {p.name}, an adult{' admin' if admin else ''}", quiet=True)
        accs.append(p.acc)
    return accs


def wrap_bytes(w) -> bytes:
    rid, kid, suite, body = w
    return rid + kid + u16(suite) + vec16(body)


def bad_rekey(b, desc, recipients, reverse=False, author=None, hook=None, reason="bad_wraps"):
    """A REKEY by Jordan's phone (or `author`) whose wraps go to `recipients`: (device, Keyset, suite)
    triples, or (device, Keyset) pairs sealed with suite 0x0001. hook changes the parsed wraps."""
    author = author or jp
    new_epoch = b.state.epoch + 1
    secret = rnd(f"circle/epoch/{new_epoch}/bad-wraps")
    hdr, f = b.head(lg.REKEY, author)
    info = lambda rid, kid, suite: lg.epoch_wrap_info(f["circle_id"], f["seq"], f["prev_hash"], new_epoch, rid, kid,
                                                      suite)
    recips = [(r[0].id, r[1], r[2] if len(r) > 2 else idn.SUITE) for r in recipients]
    wraps = idn.make_wraps(recips, info, secret, lambda rid: rnd(f"log/{f['seq']}/bad-wrap/{rid.hex()}"), xwing_seal)
    parsed = idn.parse_wraps(wraps)
    if reverse:
        parsed = parsed[::-1]
    if hook:
        parsed = hook(parsed)
    raw = lg.build_entry(author.dsk, hdr, lg.epoch_commit(new_epoch, secret) + vec32(b"".join(map(wrap_bytes, parsed))))
    b.commit(desc, author, raw, "fatal", reason)


def c_recovery_ninth_device(b):
    for i in range(2, lg.MAX_DEVICES + 1):
        add_device(b, jp, Device(J, f"phone{i}", 1), f"Jordan adds device {i} of 8", quiet=True)
    simple(b, lg.ADD_RECOVERY, jp, jr.cert, "a recovery device as the ninth: an account holds at most 8 devices, its "
           "recovery device among them", "fatal", "too_many_devices")


def c_shared_identity_key(b):
    twin = Person("twin", [("phone", 1)])
    twin.chain += idn.make_identity_link(twin.acc, twin.ik, J.ik)   # a new account rotated to Jordan's key
    twin.iks.append(J.ik)
    twin.dev["phone"].recert()
    add_member(b, jp, twin.dev["phone"], rnd("invite/twin", 16), 0, ADULT_TERMS,
               "a new account whose identity chain ends at Jordan's identity key", "fatal", "already_member")


def c_genesis_long_name(b):
    raw, pt = genesis_entry(b, jp, jp.cert, jp.bundles[0], jp.dsk, name=LONG_NAME)
    b.commit("GENESIS whose name is 129 bytes in 65 characters: accepted with no name, and flagged", jp, raw,
             "accepted", "bad_details", details_pt=pt)


def c_genesis_wrong_secret(b):
    b.wrong = {0: rnd("circle/epoch/0/wrong")}
    raw, pt = genesis_entry(b, jp, jp.cert, jp.bundles[0], jp.dsk)
    b.commit("GENESIS, read by a device whose epoch-0 secret doesn't match the entry's commitment: it discards the "
             "secret, applies only the public effects, and its private state is unknown from here", jp, raw,
             "deferred", details_pt=pt)


def c_wrong_secret(b):
    b.wrong = {3: rnd("circle/epoch/3/wrong")}
    epoch_entry(b, lg.REKEY, jp, "Jordan rekeys (epoch 3); the secret this device holds for epoch 3 doesn't match "
                "the entry's commitment", None, [jp, ap, mp])
    policy(b, jp, "Jordan changes Maya's rules in epoch 3; this device discards its secret, so it is as if it had "
                  "none: its private state freezes",
           lg.enc_policy(lg.SET_RULES, M.acc, rules={**RULES, "history_days": 7}), expect="deferred")
    assert lg.state_json(b.state)["state_hash"] is None


def c_add_teen_until_now(b):
    now = b.clock + 10 * MIN                     # the next entry's created_at (LogBuilder.head)
    add_member(b, jp, sp, rnd("invite/sam", 16), 0, teen_terms([J.acc], teen_until=now),
               "Sam is added as a teen whose teen_until is the entry's own created_at, not after it: added as an "
               "adult and flagged", reason="bad_details")


def c_add_teen_until_next_ms(b):
    now = b.clock + 10 * MIN                     # the next entry's created_at (LogBuilder.head)
    add_member(b, jp, sp, rnd("invite/sam", 16), 0, teen_terms([J.acc], teen_until=now + 1),
               "Sam is added as a teen whose teen_until is 1 ms after the entry's created_at")
    assert member(b, S)["role"] == "teen"


def c_add_nine_adult_guardians(b):
    extra = add_adults(b, 7, "adult")
    kim = Person("kim", [("phone", 1)])
    add_member(b, jp, kim.dev["phone"], rnd("invite/kim", 16), 0, teen_terms([J.acc, A.acc] + extra[:6]),
               "Jordan adds Kim as a teen with eight adult guardians: the limit", quiet=True)
    add_member(b, jp, sp, rnd("invite/sam", 16), 0, teen_terms([J.acc, A.acc] + extra),
               "Sam is added as a teen with nine adult guardians: added as an adult and flagged", reason="bad_details")
    assert member(b, kim)["role"] == "teen" and member(b, S)["role"] == "adult"


def c_nine_guardians(b):
    extra = add_adults(b, 7, "adult")
    policy(b, jp, "Jordan names eight adult members as Maya's guardians: the limit",
           lg.enc_policy(lg.SET_GUARDIANS, M.acc, guardians=sorted([J.acc, A.acc] + extra[:6])), quiet=True)
    policy(b, jp, "and then nine", lg.enc_policy(lg.SET_GUARDIANS, M.acc, guardians=sorted([J.acc, A.acc] + extra)),
           expect="rejected", reason="bad_guardians")
    assert len(maya(b)["guardians"]) == 8


def c_pause_id_reused(b):
    policy(b, jp, "Jordan grants Maya a pause", grant("pause/twice", P3, P3 + HOUR), quiet=True)
    policy(b, jp, "Jordan grants another pause under the same ID", grant("pause/twice", P3 + 2 * HOUR, P3 + 3 * HOUR),
           expect="rejected", reason="bad_pause")


def c_revoke_one(b):
    policy(b, jp, "Jordan grants Maya a pause", grant("pause/keep/1", P3, P3 + HOUR), quiet=True)
    policy(b, jp, "and a second one", grant("pause/keep/2", P3 + 2 * HOUR, P3 + 3 * HOUR), quiet=True)
    policy(b, jp, "Jordan revokes the first; the second stays",
           lg.enc_policy(lg.REVOKE_PAUSE, M.acc, pause_id=rnd("pause/keep/1", 8)))
    assert [p["id"] for p in maya(b)["pauses"]] == [rnd("pause/keep/2", 8).hex()]


def c_repair_first_eight(b):
    extra = add_adults(b, 9, "admin", admin=1)
    pending_removal(b, lg.REMOVE_MEMBER, jp, "Jordan, Maya's only guardian, leaves; of the nine adult admins left, "
                    "the first eight by account ID become her guardians", J.acc)
    assert maya(b)["guardians"] == [a.hex() for a in sorted(extra)[:8]]


def c_repair_first_eight_adults(b):
    simple(b, lg.SET_ADMIN, jp, M.acc + u8(1), "Jordan makes Maya an admin", quiet=True)
    extra = add_adults(b, 9, "adult")
    pending_removal(b, lg.REMOVE_MEMBER, jp, "Jordan leaves; no adult admin remains, so the first eight of the ten "
                    "adults by account ID become Maya's guardians", J.acc)
    assert maya(b)["guardians"] == [a.hex() for a in sorted([A.acc] + extra)[:8]]


EMPTY_CASES = [
    ("fatal_first_not_genesis", "a log that doesn't start with GENESIS", c_first_not_genesis),
    ("fatal_genesis_bad_author", "GENESIS author is not the founder device", c_genesis_author),
    ("fatal_genesis_bad_prev_hash", "GENESIS with a prev_hash", c_genesis_prev),
    ("fatal_genesis_bad_cert", "GENESIS whose certificate doesn't prove its account", c_genesis_cert),
    ("accepted_genesis_bad_details", "GENESIS with unreadable details", c_genesis_details),
    ("fatal_genesis_by_web", "a web device can't found a circle", c_genesis_kind(jw)),
    ("fatal_genesis_by_home_assistant", "a Home Assistant device can't found a circle", c_genesis_kind(jh)),
    ("fatal_genesis_by_recovery", "a recovery device can't found a circle", c_genesis_kind(jr)),
    ("fatal_genesis_unknown_kind", "a device kind outside the registry may write nothing", c_genesis_unknown_kind),
    ("fatal_genesis_retired_kind", "kind 4 is retired", c_genesis_retired_kind),
    ("accepted_genesis_name_too_long", "GENESIS with a 129-byte name", c_genesis_long_name),
    ("deferred_genesis_wrong_secret", "an epoch-0 secret that doesn't match the commitment counts as missing",
     c_genesis_wrong_secret),
]
CASES = [
    ("fatal_device_active_member", "new member's device is already active", c_device_active_member),
    ("fatal_device_active_device", "device added twice", c_device_active_device),
    ("fatal_last_admin_set_admin", "only admin drops the flag", c_last_admin_flag),
    ("fatal_not_admin_remove_member", "non-admin removes another member",
     lambda b: epoch_entry(b, lg.REMOVE_MEMBER, ap, "Alex (not an admin) removes Maya", M.acc, [jp, ap], "fatal",
                           "not_admin")),
    ("fatal_not_admin_remove_device", "non-admin removes another person's device",
     lambda b: epoch_entry(b, lg.REMOVE_DEVICE, ap, "Alex (not an admin) removes Jordan's phone", jp.id, [ap, mp],
                           "fatal", "not_admin")),
    ("fatal_update_key_unchanged", "key rotation to the same key", c_same_key),
    ("fatal_bad_prev_hash", "prev_hash does not match", c_prev),
    ("fatal_bad_seq", "seq skips", c_seq),
    ("fatal_bad_signature", "signature does not verify", c_sig),
    ("fatal_bad_epoch", "wrong epoch", c_epoch),
    ("fatal_bad_circle_id", "wrong circle", c_cid),
    ("fatal_bad_version", "unknown version", c_version),
    ("fatal_malformed", "truncated entry", c_trunc),
    ("fatal_too_large", "an entry over 327,680 bytes", c_too_large),
    ("fatal_details_wrong_length", "a details field that isn't 540 bytes", c_details_length),
    ("fatal_unknown_entry_type", "unknown entry type", c_unknown_type),
    ("fatal_unexpected_genesis", "a second genesis", c_genesis),
    ("fatal_author_not_active", "author device was removed", c_removed_author),
    ("fatal_not_admin", "non-admin adds a member", c_not_admin_add),
    ("fatal_bad_consent", "join consent for another circle", c_bad_consent),
    ("fatal_bad_consent_other_terms", "join consent for other terms than the entry commits to", c_consent_other_terms),
    ("fatal_invite_reused", "an invite ID used twice", c_invite_reused),
    ("fatal_already_member", "member added twice", c_already),
    ("fatal_bad_cert", "certificate signed by the wrong identity key", c_bad_cert),
    ("fatal_wrong_account", "device certificate for another account", c_wrong_account),
    ("fatal_bad_bundle", "key bundle validity window too long", c_bad_bundle),
    ("fatal_bundle_expired", "key bundle no longer current", c_bundle_expired),
    ("fatal_bundle_not_yet_current", "key bundle that starts too far ahead", c_bundle_future),
    ("accepted_bundle_starts_10_minutes_ahead", "the edge of \"current\"", c_bundle_edge),
    ("fatal_bundle_low_order_key", "key bundle with an invalid X25519 key", c_bundle_low_order),
    ("accepted_bundle_unknown_features", "proto_max and features never affect validity", c_bundle_features),
    ("accepted_bundle_at_end_of_time", "times at the top of the u64 range, which a check written as a sum gets wrong",
     c_bundle_end_of_time),
    ("fatal_bad_wraps", "epoch wraps miss a device", c_bad_wraps),
    ("fatal_last_admin", "last admin leaves", c_last_admin),
    ("fatal_last_device", "account's last device removed", c_last_device),
    ("fatal_unknown_device", "removing an unknown device", c_unknown_device),
    ("fatal_not_member", "SET_ADMIN for a non-member", c_not_member_admin),
    ("fatal_too_many_members", "a circle holds at most 32 members", c_too_many_members),
    ("fatal_too_many_devices", "an account holds at most 8 devices", c_too_many_devices),
    ("fatal_web_device_not_allowed", "web devices need the circle's option", c_web_without_option),
    ("fatal_home_assistant_not_allowed", "each kind has its own option bit", c_ha_not_allowed),
    ("fatal_add_device_retired_kind", "kind 4 is retired", c_add_retired_kind),
    ("fatal_add_device_recovery_kind", "ADD_DEVICE takes kinds 1, 2, 3 and 6", c_add_device_recovery_kind),
    ("fatal_add_member_web_device", "a member's first device is a phone or tablet", c_add_member_web),
    ("fatal_bad_options", "undefined option bit", c_bad_options),
    ("fatal_retired_option", "option bit 1 is retired", c_retired_option),
    ("fatal_set_options_not_admin", "only admins change options", c_options_not_admin),
    ("fatal_rotation_wrong_old_key", "the link's old key isn't the author's current identity key",
     c_rotation("a rotation from a key that isn't Alex's current identity key",
                lambda: rotation(A.acc, rnd("stranger/ik"), rnd("alex/ik/x")))),
    ("fatal_rotation_to_members_key", "the new key already belongs to a member",
     c_rotation("Alex rotates to Jordan's identity key", lambda: rotation(A.acc, A.ik, J.ik))),
    ("fatal_rotation_bad_new_signature", "the new key didn't sign the link",
     c_rotation("a rotation whose new-key signature is damaged",
                lambda: rotation(A.acc, A.ik, rnd("alex/ik/x"), break_new_sig=True))),
    ("fatal_rotation_small_order_key", "the new key is an invalid key",
     c_rotation("a rotation to a small-order key",
                lambda: rotation(A.acc, A.ik, rnd("alex/ik/x"), new_pub=bytes([1]) + bytes(31)))),
    ("fatal_rotation_same_key", "the new key equals the old one",
     c_rotation("a rotation to the same key", lambda: rotation(A.acc, A.ik, A.ik))),
    ("rejected_not_guardian", "Alex is no longer Maya's guardian",
     rj(lg.enc_policy(lg.SET_RULES, M.acc, rules=lg.DEFAULT_RULES), ap, "not_guardian",
        "Alex (no longer a guardian) changes Maya's rules")),
    ("rejected_teen_self_rules", "a teen changes her own rules",
     rj(lg.enc_policy(lg.SET_RULES, M.acc, rules={**RULES, "pause_mode": 2, "schedule": []}), mp, "not_guardian",
        "Maya changes her own rules")),
    ("rejected_bad_pause", "pause longer than 24 hours",
     rj(lg.enc_policy(lg.GRANT_PAUSE, M.acc, pause_id=rnd("pause/long", 8), kind=1, start=T0, end=T0 + DAY + 1),
        jp, "bad_pause", "Jordan grants a pause 1 ms longer than 24 hours")),
    ("rejected_bad_guardians_empty", "empty guardian list",
     rj(lg.enc_policy(lg.SET_GUARDIANS, M.acc, guardians=[]), jp, "bad_guardians", "Jordan removes every guardian")),
    ("rejected_bad_guardians_teen", "a teen as guardian",
     rj(lg.enc_policy(lg.SET_GUARDIANS, M.acc, guardians=[M.acc]), jp, "bad_guardians",
        "Jordan makes Maya her own guardian")),
    ("rejected_bad_guardians_nine", "more than 8 guardians",
     rj(lg.enc_policy(lg.SET_GUARDIANS, M.acc, guardians=sorted(rnd(f"guardian/{i}", 16) for i in range(9))), jp,
        "bad_guardians", "Jordan names nine guardians")),
    ("rejected_unknown_policy", "unknown POLICY subtype",
     rj(u8(0x63) + M.acc, jp, "unknown_policy", "POLICY subtype 0x63")),
    ("rejected_teen_until_not_reached", "teen ends her settings early",
     rj(lg.enc_policy(lg.END_TEEN, M.acc), mp, "teen_until_not_reached", "Maya tries END_TEEN before teen_until")),
    ("rejected_bad_details", "details do not decrypt", c_bad_details),
    ("rejected_details_bad_padding", "details that decrypt but aren't padded", c_details_padding),
    ("rejected_not_teen", "teen rules for an adult",
     rj(lg.enc_policy(lg.SET_RULES, A.acc, rules=RULES), jp, "not_teen", "Jordan sets teen rules for Alex")),
    ("rejected_not_admin_rename", "non-admin renames the circle",
     rj(lg.enc_policy(lg.SET_CIRCLE_NAME, name="Alex's circle"), ap, "not_admin", "Alex renames the circle")),
    ("rejected_unknown_pause", "revoking a pause that does not exist",
     rj(lg.enc_policy(lg.REVOKE_PAUSE, M.acc, pause_id=rnd("pause/none", 8)), jp, "unknown_pause",
        "Jordan revokes an unknown pause")),
    ("rejected_bad_rules", "history_days 0", bad_rules("Jordan sets history to 0 days", history_days=0)),
    ("rejected_bad_rules_silence", "a silence alert under 15 minutes",
     bad_rules("Jordan sets the silence alert to 14 minutes", silence_alert_min=14)),
    ("rejected_bad_rules_no_time_zone", "a schedule with no time zone",
     bad_rules("Jordan sets a schedule but no time zone", tz="")),
    ("rejected_bad_rules_time_zone_characters", "a time zone with a byte outside the allowed set",
     rj(tz_bytes_rules(b"Europe/Z\xfcrich"), jp, "bad_rules", "a time zone holding the byte 0xFC")),
    ("rejected_bad_rules_time_zone_length", "a time zone over 64 bytes",
     rj(tz_bytes_rules(b"A" * 65), jp, "bad_rules", "a 65-byte time zone")),
    ("rejected_not_member", "teen rules for a non-member",
     rj(lg.enc_policy(lg.SET_RULES, S.acc, rules=RULES), jp, "not_member", "Jordan sets rules for Sam")),
    ("accepted_rules_silence_off", "a silence alert of 0 switches it off",
     lambda b: policy(b, jp, "Jordan switches Maya's silence alert off",
                      lg.enc_policy(lg.SET_RULES, M.acc, rules={**RULES, "silence_alert_min": 0}))),
    ("accepted_teen_leaves", "a teen may leave; the protocol makes it visible", c_teen_leaves),
    ("accepted_add_member_bad_details", "undecryptable member details", c_add_bad_details),
    ("accepted_add_member_terms_mismatch", "details that aren't the terms the new member signed", c_terms_mismatch),
    ("accepted_end_teen_by_teen", "teen ends her settings at teen_until", c_end_teen_teen),
    ("accepted_end_teen_by_guardian", "guardian ends teen settings", c_end_teen_guardian),
    ("accepted_guardian_repair", "last guardian leaves; an adult admin takes over", c_repair),
    ("accepted_guardian_repair_adults", "last guardian leaves; no adult admin, so every adult", c_repair_adults),
    ("accepted_guardian_repair_no_adults", "no adult remains; teen settings end", c_repair_none),
    ("accepted_guardian_repair_two_teens", "repair judges every teen against the same snapshot", c_repair_two_teens),
    ("accepted_guardian_repair_admin_only", "repair prefers adult admins over other adults", c_repair_admin_only),
    ("accepted_pause_cap", "at most 16 stored pauses: the one that ends first goes, whatever its ID or age",
     c_pause_cap),
    ("fatal_rekey_not_admin", "only admins start epochs", c_rekey_not_admin),
    ("fatal_pending_removal_with_commit", "a removal that starts no epoch carries no commitment", c_pending_with_commit),
    ("accepted_removal_clears_pending", "a removal that starts an epoch clears the pending flag",
     c_removal_clears_pending),
    ("accepted_admin_device_removes_itself", "a device removing itself never creates the next key",
     c_admin_device_removes_itself),
    ("fatal_self_removal_with_key", "a leaving member must not create the next key", c_self_leave_with_key),
    ("fatal_rekey_pending_policy", "no encrypted entries while a rekey is pending", c_pending_policy),
    ("fatal_rekey_pending_add_member", "no new members while a rekey is pending", c_pending_add),
    ("accepted_rekey_clears_pending", "an admin's rekey clears the pending flag", c_pending_cleared),
    ("accepted_non_admin_removes_own_device", "a non-admin's removal leaves a rekey pending", c_own_device),
    ("accepted_last_member_leaves", "the circle closes", c_last_member),
    ("rejected_details_unsorted_ids", "an ID list out of order inside details", c_details_unsorted),
    ("rejected_details_bad_schedule", "a schedule that isn't a multiple of 6 bytes", c_details_schedule),
    ("accepted_add_member_unsorted_guardians", "member details that don't parse", c_add_unsorted),
    ("accepted_add_member_nine_guardians", "member details with too many guardians", c_add_nine_guardians),
    ("deferred_missing_secret", "a device without the epoch secret defers private rules", c_deferred),
    # public rules (6.4)
    ("fatal_recovery_ninth_device", "a recovery device counts toward the 8", c_recovery_ninth_device),
    ("fatal_already_member_identity_key", "a new account that shares a member's identity key", c_shared_identity_key),
    # wrap coverage (6.4)
    ("fatal_bad_wraps_order", "wraps for the right devices, out of order",
     lambda b: bad_rekey(b, "REKEY with a wrap for every receiving device, in descending device-ID order",
                         [(d, d.keyset()) for d in (jp, ap, mp)], reverse=True)),
    ("fatal_bad_wraps_extra", "a wrap for a device outside the set",
     lambda b: bad_rekey(b, "REKEY with a wrap for every receiving device and one for the removed tablet",
                         [(d, d.keyset()) for d in (jp, ap, mp, jt)])),
    ("fatal_bad_wraps_old_key", "a wrap to a key its device has replaced",
     lambda b: bad_rekey(b, "REKEY that wraps Maya's copy to the key her phone replaced",
                         [(jp, jp.keyset()), (ap, ap.keyset()), (mp, mp.keyset(0))])),
    # epoch secrets (5.6, 6.5)
    ("deferred_wrong_secret", "a secret that doesn't match its commitment counts as missing", c_wrong_secret),
    # circle names (5.5, 6.5)
    ("rejected_circle_name_empty", "a circle name of 0 bytes",
     rj(rename(b""), jp, "bad_details", "Jordan renames the circle to an empty name")),
    ("rejected_circle_name_too_long", "a circle name of 129 bytes",
     rj(rename(LONG_NAME.encode()), jp, "bad_details", "a name of 129 bytes in 65 characters: the limit counts bytes")),
    ("accepted_circle_name_one_byte", "a circle name of 1 byte",
     lambda b: policy(b, jp, "Jordan renames the circle to a one-byte name", rename(b"R"))),
    ("accepted_circle_name_128_bytes", "a circle name at the limit",
     lambda b: policy(b, jp, "Jordan renames the circle to a name of 128 bytes in 64 characters",
                      rename(NAME_128.encode()))),
    ("rejected_circle_name_not_utf8", "a circle name that isn't UTF-8",
     rj(rename(b"Rivera \xff"), jp, "bad_details", "a name holding the byte 0xFF")),
    ("rejected_circle_name_surrogate", "a circle name holding an encoded surrogate, which UTF-8 excludes",
     rj(rename(b"Rivera \xed\xa0\x80"), jp, "bad_details",
        "a name holding ED A0 80, the bytes of the surrogate U+D800")),
    # rules (5.5): each field one past its limit, then every field at its limits
    ("rejected_bad_rules_pause_mode", "pause_mode 3", bad_rules("Jordan sets pause_mode 3", pause_mode=3)),
    ("rejected_bad_rules_approx_mode", "approx_mode 3", bad_rules("Jordan sets approx_mode 3", approx_mode=3)),
    ("rejected_bad_rules_speed", "a speed alert over 300 km/h",
     bad_rules("Jordan sets the speed alert to 301 km/h", speed_alert_kmh=301)),
    ("rejected_bad_rules_phone_use", "phone_use_alerts 2",
     bad_rules("Jordan sets phone_use_alerts to 2", phone_use_alerts=2)),
    ("rejected_bad_rules_history_long", "history_days 31",
     bad_rules("Jordan sets history to 31 days", history_days=31)),
    ("rejected_bad_rules_silence_long", "a silence alert over 1440 minutes",
     bad_rules("Jordan sets the silence alert to 1441 minutes", silence_alert_min=1441)),
    ("rejected_bad_rules_windows_33", "33 schedule windows (limit 32)",
     bad_rules("Jordan sets 33 schedule windows", schedule=[win(i * 40, i * 40 + 30) for i in range(33)])),
    ("rejected_bad_rules_window_kind_0", "a window of kind 0",
     bad_rules("a schedule window of kind 0", schedule=[win(930, 1020, kind=0)])),
    ("rejected_bad_rules_window_kind_3", "a window of kind 3",
     bad_rules("a schedule window of kind 3", schedule=[win(930, 1020, kind=3)])),
    ("rejected_bad_rules_window_no_days", "a window on no day of the week",
     bad_rules("a schedule window with days 0", schedule=[win(930, 1020, days=0)])),
    ("rejected_bad_rules_window_days_128", "a window whose days set bit 7",
     bad_rules("a schedule window with days 128: bit 7 names no day", schedule=[win(930, 1020, days=128)])),
    ("rejected_bad_rules_empty_window", "a window that ends when it starts",
     bad_rules("a schedule window from 15:30 to 15:30", schedule=[win(930, 930)])),
    ("rejected_bad_rules_window_across_midnight", "a window crossing midnight, which must be two windows",
     bad_rules("a schedule window from 22:00 to 07:00", schedule=[win(1320, 420)])),
    ("rejected_bad_rules_window_past_midnight", "a window that ends after minute 1440",
     bad_rules("a schedule window from 22:00 to minute 1441", schedule=[win(1320, 1441)])),
    ("accepted_rules_upper_limits", "every field of Rules at its largest valid value",
     lambda b: policy(b, jp, "Jordan sets rules with every field at its upper limit, with a 64-byte time zone and 32 "
                             "windows, the last ending at minute 1440",
                      lg.enc_policy(lg.SET_RULES, M.acc, rules=UPPER_RULES))),
    ("accepted_rules_lower_limits", "every field of Rules at its smallest valid value",
     lambda b: policy(b, jp, "Jordan sets rules with every field at its lower limit, with a one-minute window on "
                             "Mondays", lg.enc_policy(lg.SET_RULES, M.acc, rules=LOWER_RULES))),
    # pauses (6.5)
    ("rejected_bad_pause_kind_0", "a pause of kind 0",
     rj(grant("pause/kind0", P3, P3 + HOUR, kind=0), jp, "bad_pause", "Jordan grants a pause of kind 0")),
    ("rejected_bad_pause_kind_3", "a pause of kind 3",
     rj(grant("pause/kind3", P3, P3 + HOUR, kind=3), jp, "bad_pause", "Jordan grants a pause of kind 3")),
    ("rejected_bad_pause_empty", "a pause that ends when it starts",
     rj(grant("pause/empty", P3, P3), jp, "bad_pause", "Jordan grants a pause whose end is its start")),
    ("accepted_pause_one_ms", "a pause of 1 ms",
     lambda b: policy(b, jp, "Jordan grants a pause that ends 1 ms after it starts", grant("pause/ms", P3, P3 + 1))),
    ("accepted_pause_24_hours", "a pause of exactly 24 hours",
     lambda b: policy(b, jp, "Jordan grants a pause of exactly 24 hours", grant("pause/day", P3, P3 + DAY))),
    ("rejected_bad_pause_id_reused", "a pause ID that is already stored", c_pause_id_reused),
    ("accepted_revoke_pause_keeps_others", "revoking one pause leaves the others", c_revoke_one),
    # guardians (6.4 to 6.6)
    ("rejected_bad_guardians_not_member", "a guardian from outside the circle",
     rj(lg.enc_policy(lg.SET_GUARDIANS, M.acc, guardians=sorted([J.acc, STRANGER])), jp, "bad_guardians",
        "Jordan names himself and an account outside the circle")),
    ("rejected_bad_guardians_nine_adults", "eight adult members as guardians, then nine", c_nine_guardians),
    ("accepted_add_member_teen_guardian", "a teen among a new teen's guardians",
     add_sam("Sam is added as a teen with Jordan and Maya, herself a teen, as guardians: added as an adult and flagged",
             teen_terms([J.acc, M.acc]))),
    ("accepted_add_member_own_guardian", "a new teen as one of their own guardians",
     add_sam("Sam is added as a teen with Jordan and himself as guardians; the new member doesn't count: added as an "
             "adult and flagged", teen_terms([J.acc, S.acc]))),
    ("accepted_add_member_guardian_not_member", "a guardian from outside the circle",
     add_sam("Sam is added as a teen with Jordan and an account outside the circle as guardians: added as an adult "
             "and flagged", teen_terms([J.acc, STRANGER]))),
    ("accepted_add_member_teen_no_guardians", "a teen with no guardians",
     add_sam("Sam is added as a teen with no guardians: added as an adult and flagged", teen_terms([]))),
    ("accepted_add_member_nine_adult_guardians", "a new teen with eight adult guardians, then one with nine",
     c_add_nine_adult_guardians),
    ("accepted_add_member_teen_until_now", "teen_until that isn't after created_at", c_add_teen_until_now),
    ("accepted_add_member_teen_until_next_ms", "teen_until 1 ms after created_at", c_add_teen_until_next_ms),
    ("accepted_add_member_teen_bad_rules", "a teen with invalid rules",
     add_sam("Sam is added as a teen whose rules keep 0 days of history: added as an adult and flagged",
             teen_terms([J.acc], rules={**RULES, "history_days": 0}))),
    ("accepted_add_member_adult_teen_until", "an adult with a teen_until",
     add_sam("Sam is added as an adult whose terms carry a teen_until: flagged",
             lg.enc_terms(lg.ADULT, TEEN_UNTIL, [], lg.DEFAULT_RULES))),
    ("accepted_add_member_adult_guardians", "an adult with a guardian",
     add_sam("Sam is added as an adult whose terms name a guardian: flagged",
             lg.enc_terms(lg.ADULT, 0, [J.acc], lg.DEFAULT_RULES))),
    ("accepted_add_member_adult_bad_rules", "an adult whose rules, though ignored, are invalid",
     add_sam("Sam is added as an adult whose terms carry rules with 0 days of history: flagged",
             lg.enc_terms(lg.ADULT, 0, [], {**lg.DEFAULT_RULES, "history_days": 0}))),
    ("accepted_guardian_repair_first_eight", "repair names at most eight admins", c_repair_first_eight),
    ("accepted_guardian_repair_first_eight_adults", "repair names at most eight adults", c_repair_first_eight_adults),
]
for name, desc, fn in EMPTY_CASES:
    case(name, desc, fn, base="empty")
for name, desc, fn in CASES:
    case(name, desc, fn)


# Draft 0.3 entry types, continuing the same log
simple(B, lg.SET_OPTIONS, jp, u32(lg.OPT_WEB | lg.OPT_HOME_ASSISTANT),
       "Jordan allows web and Home Assistant devices in this circle")
add_device(B, jp, jw, "Jordan's phone links his browser (a web device)")
add_device(B, jp, jh, "Jordan's phone links a Home Assistant install")
simple(B, lg.ADD_RECOVERY, jp, jr.cert, "Jordan makes a recovery kit: its key joins as a recovery device")
jw.new_key(B.clock + 10 * MIN)
simple(B, lg.UPDATE_KEY, jw, jw.bundle, "The browser rotates its own encryption key")
ALEX_LINK = A.rotate()
simple(B, lg.ROTATE_IDENTITY, ap, ALEX_LINK,
       "Alex replaces his identity key after losing a phone; his account ID stays the same")
at.recert()                     # the tablet joins under Alex's new identity key
add_device(B, ap, at, "Alex adds a tablet, certified by his new identity key")
FINAL = B.state.seq
assert FINAL == 20 and B.state.receiving_changed_seq == 20
SF, HEADF = B.state, B.state.head
assert lg.state_json(SF)["members"][0]


# ======================= cases on the whole main log ==================================
j2 = J.add("phone2", 1)          # the phone Jordan sets up from his recovery kit
R = Person("riley", [("phone", 1)])
R.rotate()                       # Riley replaced an identity key before ever joining this circle
rp = R.dev["phone"]
rp.recert()


def c_web_leaves(b):
    pending_removal(b, lg.REMOVE_DEVICE, jw, "The browser removes itself. It can't create the next key, so a rekey "
                    "is pending", jw.id)


def c_recovery(b):
    add_device(b, jr, j2, "Jordan lost his phone. A new phone, holding the recovery kit, signs as the recovery "
                          "device and adds itself: that is all a recovery device writes")
    epoch_entry(b, lg.REMOVE_DEVICE, j2, "Signing as itself, the new phone removes the lost one. Jordan is an "
                "admin, so this starts epoch 3", jp.id, [j2, jw, ap, at, mp])
    assert b.state.epoch == 3 and not b.state.rekey_pending


def c_recovery_removes_phone(b):
    add_device(b, jr, j2, "A new phone, holding Jordan's recovery kit, signs as the recovery device and adds itself")
    epoch_entry(b, lg.REMOVE_DEVICE, jr, "Still signing as the recovery device, it removes Jordan's phone and "
                "starts epoch 3, with a secret that whoever holds the kit chose", jp.id, [j2, jw, ap, at, mp],
                "fatal", "kind_not_allowed")
    assert b.state.epoch == 2 and b.state.device(jp.id) is not None


def c_recovery_other_account(b):
    pending_removal(b, lg.REMOVE_DEVICE, jr, "the recovery device tries to remove Alex's tablet", at.id, "fatal",
                    "kind_not_allowed")


def c_second_recovery(b):
    simple(b, lg.ADD_RECOVERY, jp, Device(J, "recovery2", 5).cert, "a second recovery device for one account",
           "fatal", "too_many_devices")


def c_recovery_wrong_kind(b):
    simple(b, lg.ADD_RECOVERY, jp, j2.cert, "ADD_RECOVERY with a phone's certificate", "fatal", "kind_not_allowed")


def c_remove_recovery(b):
    pending_removal(b, lg.REMOVE_DEVICE, jp, "Jordan retires the recovery kit. A recovery device never held an "
                    "epoch secret, so the epoch stays and no rekey is pending", jr.id)
    assert b.state.epoch == 2 and not b.state.rekey_pending


def c_remove_recovery_with_wraps(b):
    epoch_entry(b, lg.REMOVE_DEVICE, jp, "removing a recovery device with a new epoch attached", jr.id,
                [jp, jw, ap, at, mp], "fatal", "bad_wraps")


def c_remove_presence(b):
    pending_removal(b, lg.REMOVE_DEVICE, jp, "Jordan removes the Home Assistant install. It never held an epoch "
                    "secret, so the epoch stays and no rekey is pending", jh.id)
    assert b.state.epoch == 2 and not b.state.rekey_pending


def c_presence_removes_itself(b):
    pending_removal(b, lg.REMOVE_DEVICE, jh, "The Home Assistant install removes itself: no rekey is pending, so "
                    "nothing waits for an admin", jh.id)
    assert b.state.epoch == 2 and not b.state.rekey_pending


def c_remove_presence_with_wraps(b):
    epoch_entry(b, lg.REMOVE_DEVICE, jp, "removing the Home Assistant install with a new epoch attached", jh.id,
                [jp, jw, ap, at, mp], "fatal", "bad_wraps")


def c_rekey_wraps_presence(b):
    epoch_entry(b, lg.REKEY, jp, "a rekey that also wraps the new secret to the Home Assistant install, which "
                "never receives one", None, [jp, jw, jh, ap, at, mp], "fatal", "bad_wraps")


def c_removal_wraps_presence(b):
    epoch_entry(b, lg.REMOVE_DEVICE, jp, "Jordan removes Alex's tablet and wraps the new secret to the Home "
                "Assistant install too", at.id, [jp, jw, jh, ap, mp], "fatal", "bad_wraps")


def c_old_identity_cert(b):
    old_cert = idn.make_cert(A.iks[0], Forged.dsk_pub, 1, T0, A.acc)
    bundle = idn.make_bundle(Forged.dsk, A.acc, x25519_public(rnd("forged/dek")), b.clock, b.clock + DAY)
    add_device(b, ap, None, "a device certified by the identity key Alex has retired", "fatal", "wrong_account",
               cert=old_cert, bundle=bundle)


def c_chain(b):
    add_member(b, jp, rp, rnd("invite/riley", 16), 0, ADULT_TERMS,
               "Riley joins. Her identity key isn't her first, so the entry carries the chain that ties it to her "
               "account ID")
    m = member(b, R)
    assert m["ik_pub"] == R.ik_pub.hex() != ed25519_public(R.iks[0]).hex()


def c_chain_missing(b):
    add_member(b, jp, rp, rnd("invite/riley", 16), 0, ADULT_TERMS, "the same certificate with no chain", "fatal",
               "bad_cert", chain=b"")


def c_chain_wrong(b):
    other = idn.make_identity_link(R.acc, rnd("stranger/ik"), R.ik)
    add_member(b, jp, rp, rnd("invite/riley", 16), 0, ADULT_TERMS,
               "a chain that starts from a key that isn't the account's first", "fatal", "bad_cert", chain=other)


def c_chain_too_long(b):
    add_member(b, jp, rp, rnd("invite/riley", 16), 0, ADULT_TERMS, "a chain of nine links (limit 8)", "fatal",
               "malformed", chain=R.chain * 9)


def c_options_cleared(b):
    simple(b, lg.SET_OPTIONS, jp, u32(0), "Jordan switches web and Home Assistant devices off again. Devices "
           "already in the circle stay until someone removes them")
    assert jw.id.hex() in [d["device_id"] for d in member(b, J)["devices"]]
    add_device(b, jp, Device(J, "web2", 3), "a new web device after the option was cleared", "fatal",
               "kind_not_allowed")


def kind_case(dev, t):
    """One entry of type t written by a web, Home Assistant or recovery device (the table in 6.3)."""
    kind = idn.DEVICE_KINDS[dev.kind]
    name = lg.ENTRY_NAMES[t]

    def fn(b):
        no = ("fatal", "kind_not_allowed")
        desc = f"{name} written by a {kind} device"
        if t == lg.ADD_MEMBER:
            add_member(b, dev, sp, rnd("invite/sam", 16), 0, ADULT_TERMS, desc, *no)
        elif t == lg.REMOVE_MEMBER:
            pending_removal(b, t, dev, desc, M.acc, *no)
        elif t == lg.ADD_DEVICE:
            ok = dev.kind == idn.RECOVERY
            add_device(b, dev, j2, desc + (": allowed" if ok else ""), *(("accepted", None) if ok else no))
        elif t == lg.REMOVE_DEVICE:
            ok = dev.kind != idn.RECOVERY
            pending_removal(b, t, dev, f"{name} of itself by a {kind} device" + (": allowed" if ok else ""), dev.id,
                            *(("accepted", None) if ok else no))
        elif t == lg.UPDATE_KEY:
            if dev.kind == idn.RECOVERY:
                simple(b, t, dev, idn.make_bundle(dev.dsk, J.acc, x25519_public(rnd("recovery/pretend-dek")), b.clock,
                                                  b.clock + DAY), desc, *no)
            else:
                simple(b, t, dev, fresh_bundle(b, dev, f"{dev.label}/dek/kind-case"), desc + ": allowed")
        elif t == lg.POLICY:
            policy(b, dev, desc, lg.enc_policy(lg.SET_CIRCLE_NAME, name="From the web"), *no)
        elif t == lg.REKEY:
            epoch_entry(b, t, dev, desc, None, [jp, jw, ap, at, mp], *no)
        elif t == lg.SET_ADMIN:
            set_admin(b, dev, A.acc, 1, desc, *no)
        elif t == lg.ADD_RECOVERY:
            simple(b, t, dev, Device(J, "recovery2", 5).cert, desc, *no)
        elif t == lg.SET_OPTIONS:
            simple(b, t, dev, u32(0), desc, *no)
        elif t == lg.ROTATE_IDENTITY:
            simple(b, t, dev, idn.make_identity_link(J.acc, J.ik, rnd("jordan/ik/x")), desc, *no)
    return f"kind_{kind.replace('-', '_')}_{name.lower()}", f"{name} from a {kind} device", fn


def kind_remove_other(dev):
    kind = idn.DEVICE_KINDS[dev.kind]
    return (f"kind_{kind.replace('-', '_')}_remove_device_other", f"a {kind} device removing another device",
            lambda b: pending_removal(b, lg.REMOVE_DEVICE, dev, f"a {kind} device removes Maya's phone", mp.id,
                                      "fatal", "kind_not_allowed"))


FINAL_CASES = [
    ("accepted_web_device_removes_itself", "a web device may remove itself", c_web_leaves),
    ("accepted_recovery_kit_used", "a recovery device adds a phone, and that phone removes the lost one", c_recovery),
    ("fatal_recovery_removes_phone", "a recovery device adds a device and writes nothing else: it can't remove its "
     "own account's phone, which for an admin's account would start an epoch", c_recovery_removes_phone),
    ("fatal_recovery_removes_other_account", "a recovery device can't remove a device of another account",
     c_recovery_other_account),
    ("fatal_second_recovery_device", "one recovery device per account", c_second_recovery),
    ("fatal_add_recovery_wrong_kind", "ADD_RECOVERY takes kind 5 only", c_recovery_wrong_kind),
    ("accepted_remove_recovery_device", "removing a recovery device never changes the epoch", c_remove_recovery),
    ("fatal_remove_recovery_with_wraps", "removing a recovery device carries no secret", c_remove_recovery_with_wraps),
    ("accepted_remove_home_assistant", "removing a presence device never changes the epoch", c_remove_presence),
    ("accepted_home_assistant_removes_itself", "a presence device's self-removal leaves no rekey pending",
     c_presence_removes_itself),
    ("fatal_remove_home_assistant_with_wraps", "removing a presence device carries no secret",
     c_remove_presence_with_wraps),
    ("fatal_rekey_wraps_home_assistant", "epoch secrets go to receiving devices only", c_rekey_wraps_presence),
    ("fatal_removal_wraps_home_assistant", "a removal's new epoch goes to receiving devices only",
     c_removal_wraps_presence),
    ("fatal_add_device_retired_identity", "after a rotation only the new identity key certifies devices",
     c_old_identity_cert),
    ("accepted_add_member_with_chain", "a member whose identity key has rotated", c_chain),
    ("fatal_add_member_chain_missing", "the account ID isn't the hash of the certificate's key", c_chain_missing),
    ("fatal_add_member_chain_wrong", "a chain that doesn't start at the account's first key", c_chain_wrong),
    ("fatal_add_member_chain_too_long", "more than eight links", c_chain_too_long),
    ("fatal_options_cleared", "clearing an option stops new devices of that kind, not existing ones",
     c_options_cleared),
]
KIND_TYPES = [t for t in sorted(lg.ENTRY_NAMES) if t != lg.GENESIS]
for name, desc, fn in FINAL_CASES + [kind_case(d, t) for d in (jw, jh, jr) for t in KIND_TYPES] \
        + [kind_remove_other(d) for d in (jw, jh, jr)]:
    case(name, desc, fn, base="final")

# ======================= envelopes ======================================================
HEAD6 = bytes.fromhex(B.records[6]["hash"])
RECEIVER_NOW = T0 + 2 * DAY + 5 * MIN
SERVER_REASONS = {"malformed", "bad_version", "bad_kind", "wrong_circle", "sender_not_active", "bad_signature",
                  "unknown_log_head", "expired", "bad_time", "replay", "bad_wraps", "bad_ttl", "stale_head",
                  "bad_wrap_body"}
LOGS = {BASE: (S13, HEAD13), FINAL: (SF, HEADF)}


def keymap(d):
    return {bytes.fromhex(a): bytes.fromhex(b) for a, b in d.items()}


def open_env(raw, st, dev, keys=None, seen=None):
    return ev.open_envelope(raw, st, dev.id, keymap(keys or dev.all_keys()), set() if seen is None else seen,
                            RECEIVER_NOW)


def server(raw, st, seen=None):
    try:
        ev.server_check(raw, st, RECEIVER_NOW, {} if seen is None else seen)
        return None
    except ev.EnvelopeError as e:
        return e.reason


class Sealed:
    """An envelope as its sender builds it: the signed Envelope and each recipient's wrap body, in the
    envelope's order (7.1). The server gets the upload; each recipient gets its copy."""

    def __init__(self, envelope: bytes, bodies: list):
        self.envelope, self.bodies = envelope, bodies          # bodies: (device_id, body) pairs

    def upload(self) -> bytes:
        return self.envelope + b"".join(b for _, b in self.bodies)

    def copy(self, device_id: bytes) -> bytes:
        """The envelope with this device's body; with none for a device it doesn't name."""
        return self.envelope + dict(self.bodies).get(device_id, b"")

    def with_envelope(self, fn):
        """The same bodies after an envelope that `fn` changed."""
        return Sealed(fn(self.envelope), self.bodies)


def as_recipients(st, sender, recipients, suites=None):
    """Devices, wrapped to their current keys in the log `st` with the suite 4.6 requires by it;
    (device_id, Keyset or X25519 key) pairs, sealed with suite 0x0001; or (device_id, Keyset, suite)
    triples. suites: device_id -> a suite to use instead.

    A device's keys are those of its bundle in `st`, the log the envelope's head names, not the newest the
    generator has made for it: a sender whose log ends at that head knows no later key (7.2). A device not
    in `st` gets its newest keys."""
    sd = st.device(sender.id)
    out = []
    for r in recipients:
        if isinstance(r, Device):
            d = st.device(r.id)
            keys = Keyset(d.bundle.dek_pub, d.bundle.pq_pub) if d is not None and d.bundle is not None else r.keyset()
            r = (r.id, keys, idn.wrap_suite(sd is not None and sd.pq, d is not None and d.pq))
        elif len(r) == 2:
            r = (r[0], r[1] if isinstance(r[1], Keyset) else Keyset(r[1]), idn.SUITE)
        if suites and r[0] in suites:
            r = (r[0], r[1], suites[r[0]])
        out.append(r)
    return out


def env(tag, sender, kind, recipients, payload_obj, seq=1, head=None, cid=None, pad_override=None,
        payload_secret=None, wrap_hook=None, recips_hook=None, reorder=False, sent_at=T0 + 2 * DAY,
        ttl=7 * 86400, at_seq=BASE, logs=None, suites=None):
    """recipients: as as_recipients takes them. logs: the LOGS table to build against (the main log's
    by default). wrap_hook changes the (device_id, key_id, suite, body) list before the recipients are
    hashed and signed; recips_hook changes the recipients' bytes before they are signed."""
    logs = logs or LOGS
    recipients = as_recipients(logs[at_seq][0], sender, recipients, suites)
    hdr = ev.env_header(kind, cid or CID, sender.id, seq, sent_at, ttl, head or logs[at_seq][1])
    secret = rnd(f"env/{tag}/secret")
    ikm = lambda rid: rnd(f"env/{tag}/wrap/{rid.hex()}")
    sealed = ev.seal_bodies(hdr, recipients, secret, ikm, xwing_seal)
    if wrap_hook:
        sealed = wrap_hook(sealed)
    if reorder:
        sealed = sealed[1:] + sealed[:1]
    recips = ev.recipients_blob(sealed)
    if recips_hook:
        recips = recips_hook(recips)
    pb = payload_obj if isinstance(payload_obj, bytes) else ev.payload_bytes(payload_obj)
    padded = pad_override if pad_override is not None else ev.pad(pb)
    envelope = ev.assemble(sender.dsk, hdr, recips, ev.seal_payload(hdr, recips, padded, payload_secret or secret))
    meta = dict(sender=sender.label, kind=kind, seq=seq, sent_at=sent_at, ttl_s=ttl,
                log_head=(head or logs[at_seq][1]).hex(), message_secret=secret.hex(),
                wrap_ikm={r[0].hex(): ikm(r[0]).hex() for r in recipients if r[2] == idn.SUITE},
                payload_bytes=pb.hex(), padded_length=len(padded), envelope=envelope.hex())
    return Sealed(envelope, [(x[0], x[3]) for x in sealed]), meta


LOC = {"t": "loc", "ts": T0 + 2 * DAY - 4000, "lat": 436532000, "lon": -793832000, "acc": 12, "spd": 0,
       "bat": 81, "chg": False, "act": "still", "prec": "exact"}
alat, alon = ev.approx_e7(436612345, -794098765)
LOC_APPROX = {"t": "loc", "ts": T0 + 2 * DAY - 9000, "lat": alat, "lon": alon, "acc": 2000, "bat": 64,
              "prec": "approx"}
PAUSE_REQ = {"t": "pause_req", "id": b64u(rnd("pause/2", 8)), "kind": 1, "start": T0 + 2 * DAY + HOUR,
             "end": T0 + 2 * DAY + 3 * HOUR, "note": "Study group at the library"}
LIVE_REQ = {"t": "sig", "k": "live_req", "until": T0 + 2 * DAY + 5 * MIN}
CHECKIN_REQ = {"t": "sig", "k": "checkin_req"}
# What a Home Assistant install receives (8.2): whether someone is at the place its owner's profile names.
PRESENCE_HOME = {"t": "presence", "state": "home", "ts": T0 + 2 * DAY - 25 * MIN, "name": "Jordan"}
PRESENCE_AWAY = {"t": "presence", "state": "away", "ts": T0 + 2 * DAY - 3 * 3600_000, "name": "Maya"}
PRESENCE_UNKNOWN = {"t": "presence", "state": "unknown"}
GRANT_ISSUED = T0 + 2 * DAY      # when Maya's phone signed GRANT: as it sent it
GRANT = ps.make_watch_grant(mp.dsk, CID, mp.id, J.acc, 60, GRANT_ISSUED, RECEIVER_NOW + 7 * DAY)
PLACE_N = rnd("place/1/n", 8)
PLACE = {"t": "place", "id": b64u(ev.place_id(M.acc, PLACE_N)), "creator": b64u(M.acc), "n": b64u(PLACE_N),
         "name": "Library", "lat": 436677000, "lon": -793948000, "r": 120}
EVT = {"t": "evt", "ts": T0 + 2 * DAY - 60000, "k": "arrive", "place": PLACE["id"]}
CHECKIN = {"t": "checkin", "ts": T0 + 2 * DAY - 30000, "lat": 436677000, "lon": -793948000, "acc": 9,
           "place": PLACE["id"], "note": "Made it"}
SOS = {"t": "sos", "ts": T0 + 2 * DAY - 5000, "state": "start", "lat": 436532000, "lon": -793832000, "acc": 8}
CHAT = {"t": "chat", "id": b64u(rnd("chat/1", 8)), "text": "Dinner at 7? \U0001F35D"}
# Driving and safe walks (8.2): a drive report, a teen's speed alert, a crash SOS and a safe walk
DRIVE_END = {"t": "evt", "ts": T0 + 2 * DAY - 120000, "k": "drive_end", "start": T0 + 2 * DAY - 1500000,
             "dist": 18400, "top": 2780, "brakes": 1, "accels": 0}
SPEED = {"t": "evt", "ts": T0 + 2 * DAY - 90000, "k": "speed", "spd": 3450, "limit": 110}
SOS_CRASH = {"t": "sos", "ts": T0 + 2 * DAY - 4000, "state": "update", "lat": 436532100, "lon": -793832100, "acc": 6,
             "cause": "crash"}
# A phone that doesn't know where it is starts an SOS all the same (8.2): no `lat`, `lon` or `acc`
SOS_NOWHERE = {"t": "sos", "ts": T0 + 2 * DAY - 3000, "state": "start"}
WALK = {"t": "walk", "id": b64u(rnd("walk/1", 8)), "ts": T0 + 2 * DAY - 60000, "state": "start",
        "until": T0 + 2 * DAY + 20 * MIN, "place": PLACE["id"], "note": "Walking home from the library"}
EPOCHS = [b64u(B.secrets[e]) for e in sorted(B.secrets)]
ALL_F = [jp, jw, ap, at, mp]                     # the receiving devices after the whole main log


def others(sender):
    return [d for d in ALL_F if d is not sender]


def nest(depth):
    """A value nested `depth` levels deep, counting the payload object itself as level 1."""
    v = 1
    for _ in range(depth - 1):
        v = [v]
    return v


valid_envs = []
SEALED = {}
VALID = [
    # (tag, description, sender, kind, recipients, payload, sent_at, log seq, head)
    ("e1", "Jordan's location to the circle", jp, ev.CIRCLE, [ap, mp], LOC, None, BASE, None),
    ("e2", "Maya asks for a pause. The request goes to the whole circle, so who her guardians are doesn't show in "
           "who receives it", mp, ev.CIRCLE, [jp, ap], PAUSE_REQ, None, BASE, None),
    ("e3", "Maya shares an approximate location", mp, ev.CIRCLE, [jp, ap], LOC_APPROX, None, BASE, None),
    ("e4", "Jordan's location sent exactly 31 days before the receiver's clock: the oldest accepted", jp, ev.CIRCLE,
     [ap, mp], LOC, RECEIVER_NOW - 31 * DAY, BASE, None),
    ("e5", "Jordan's location dated exactly 1 day after the receiver's clock: the furthest ahead accepted", jp,
     ev.CIRCLE, [ap, mp], LOC, RECEIVER_NOW + DAY, BASE, None),
    ("e6", "Maya asks Jordan's phone for a live location (direct)", mp, ev.DIRECT, [jp], LIVE_REQ, None, BASE, None),
    ("e7", "a payload at every limit of section 8.1: 8 levels, a 4,096-byte string, a 256-item array, 2^53 - 1, and "
           "a whole number written as 1.0", jp, ev.CIRCLE, [ap, mp],
     ('{"t":"test_limits","deep":' + json.dumps(nest(8), separators=(",", ":")) + ',"s":"' + "a" * 4096
      + '","list":' + json.dumps([0] * 256, separators=(",", ":")) + ',"big":9007199254740991,"whole":1.0}').encode(),
     None, BASE, None),
    ("e8", "the same key in different objects isn't a repeat: in an object and the object around it, in two objects "
           "side by side, and in the items of an array", jp, ev.CIRCLE, [ap, mp],
     b'{"t":"test_limits","a":{"t":1,"k":1},"b":{"t":2,"k":2},"list":[{"k":1},{"k":2}]}', None, BASE, None),
    ("f1", "Jordan's location after the whole log: a circle envelope names every receiving device", jp, ev.CIRCLE,
     others(jp), LOC, None, FINAL, None),
    ("f2", "Jordan's browser asks Maya's phone for a live location: a web device may send `sig`", jw, ev.DIRECT, [mp],
     LIVE_REQ, None, FINAL, None),
    ("f3", "Jordan's browser asks for epoch secrets it lacks", jw, ev.CIRCLE, others(jw),
     {"t": "refresh_req", "epochs": [1, 2]}, None, FINAL, None),
    ("f4", "Jordan's phone answers with a refresh, to the whole circle", jp, ev.CIRCLE, others(jp),
     {"t": "refresh", "epochs": EPOCHS, "head": b64u(HEADF)}, None, FINAL, None),
    ("f5", "Alex's phone welcomes the tablet it added in entry 20", ap, ev.DIRECT, [at],
     {"t": "welcome", "epochs": EPOCHS, "head": b64u(HEADF)}, None, FINAL, None),
    ("f6", "Alex's phone hands his new identity key and its chain to his tablet", ap, ev.DIRECT, [at],
     {"t": "ik", "ik": b64u(A.ik), "chain": b64u(A.chain)}, None, FINAL, None),
    ("f7", "Maya's phone issues a watch grant for Jordan", mp, ev.CIRCLE, others(mp),
     {"t": "watch_grant", "grant": b64u(GRANT)}, None, FINAL, None),
    ("f9", "Jordan, Maya's guardian, declines her pause request", jp, ev.CIRCLE, others(jp),
     {"t": "pause_deny", "id": PAUSE_REQ["id"], "teen": b64u(M.acc), "note": "After dinner"}, None, FINAL, None),
    ("f10", "Maya's heartbeat: flags are a list, and it carries her phone's state hash", mp, ev.CIRCLE, others(mp),
     {"t": "hb", "ts": T0 + 2 * DAY - 2000, "flags": ["sharing", "saver", "precise_off"], "bat": 18, "chg": False,
      "tz": -480, "sh": b64u(lg.state_hash(SF))}, None, FINAL, None),
    ("f11", "a payload type this version doesn't know: it passes every check and the app ignores it", jp, ev.CIRCLE,
     others(jp), {"t": "future_thing", "x": 1}, None, FINAL, None),
    ("f12", "a direct envelope may carry an older log head; only circle envelopes must be current", jp, ev.DIRECT,
     [mp], LIVE_REQ, None, FINAL, HEAD13),
    ("f13", "Maya's phone reports that she arrived at the library", mp, ev.CIRCLE, others(mp), EVT, None, FINAL, None),
    ("f14", "Alex checks in from his tablet", at, ev.CIRCLE, others(at), CHECKIN, None, FINAL, None),
    ("f15", "Maya starts an SOS", mp, ev.CIRCLE, others(mp), SOS, None, FINAL, None),
    ("f16", "Jordan's profile, with names for his devices", jp, ev.CIRCLE, others(jp),
     {"t": "profile", "name": "Jordan", "color": "#2f6f4f",
      "devices": {b64u(jp.id): "Jordan's phone", b64u(jw.id): "Jordan's browser", b64u(jh.id): "Home Assistant"},
      "homes": {b64u(jh.id): PLACE["id"]}},
     None, FINAL, None),
    ("f17", "a chat message; text is UTF-8, written as it is rather than in \\u escapes", ap, ev.CIRCLE, others(ap),
     CHAT, None, FINAL, None),
    ("f18", "Alex's phone reports a drive he shares: its report rides on `drive_end`", ap, ev.CIRCLE, others(ap),
     DRIVE_END, None, FINAL, None),
    ("f19", "Maya's phone: a speed alert her rules turn on", mp, ev.CIRCLE, others(mp), SPEED, None, FINAL, None),
    ("f20", "an update to Maya's SOS, started by her phone's crash detection", mp, ev.CIRCLE, others(mp), SOS_CRASH,
     None, FINAL, None),
    ("f21", "Maya starts a safe walk home", mp, ev.CIRCLE, others(mp), WALK, None, FINAL, None),
    ("f22", "Jordan asks Maya to check in: direct to her phone, which has the checkin_ask feature, and kept by the "
            "server for 15 minutes at most", jp, ev.DIRECT, [mp], CHECKIN_REQ, None, FINAL, None),
    ("f23", "Jordan's phone tells his Home Assistant install he's home: direct, to it alone, kept exactly a day", jp,
     ev.DIRECT, [jh], PRESENCE_HOME, None, FINAL, None),
    ("f24", "Maya's phone tells Jordan's install she's away; she allowed it to see her", mp, ev.DIRECT, [jh],
     PRESENCE_AWAY, None, FINAL, None),
    ("f25", "Alex's tablet, which he shares from, says it doesn't know: `unknown` carries no time", at, ev.DIRECT,
     [jh], PRESENCE_UNKNOWN, None, FINAL, None),
    ("f26", "`presence` that reaches phones is a type they don't use: it passes, and the app ignores it", jp,
     ev.CIRCLE, others(jp), PRESENCE_HOME, None, FINAL, None),
    ("f27", "Maya starts an SOS from a phone that doesn't know where it is: without a position, it counts like any other",
     mp, ev.CIRCLE, others(mp), SOS_NOWHERE, None, FINAL, None),
]
# Envelopes kept for less than the usual week (section 8.2: a request to check in).
TTL = {"f22": 900, "f23": 86_400, "f24": 86_400, "f25": 86_400}
for tag, desc, sender, kind, recips, payload, sent, at_seq, head in VALID:
    st = LOGS[at_seq][0]
    sealed, meta = env(tag, sender, kind, recips, payload, sent_at=sent or T0 + 2 * DAY, ttl=TTL.get(tag, 7 * 86400),
                       at_seq=at_seq, head=head)
    expect = ev.parse_payload(payload) if isinstance(payload, bytes) else payload
    upload = sealed.upload()
    assert server(upload, st) is None, tag
    rec = []
    for d in sorted(recips, key=lambda x: x.id):                  # the envelope's order
        mine = sealed.copy(d.id)
        assert ev.copy_for(upload, d.id) == mine, tag
        got = open_env(mine, st, d)
        assert got == expect, (tag, got)
        rec.append(dict(device=d.label, device_id=d.id.hex(), keys=d.all_keys(), body=dict(sealed.bodies)[d.id].hex()))
    assert upload == sealed.envelope + b"".join(bytes.fromhex(r["body"]) for r in rec), tag
    SEALED[tag] = sealed
    valid_envs.append(dict(name=tag, description=desc, log_seq=at_seq, **meta, payload=expect, recipients=rec))

E1, E6 = SEALED["e1"], SEALED["e6"]
invalid_envs = []


def bad(name, desc, sealed, receiver, reason, keys=None, at_seq=BASE, server_reason="same"):
    """An envelope the receiver must refuse with `reason`. sealed: a Sealed, or the (copy, upload) pair
    the receiver and the server get. server_reason: what a server answers (None = it stores the upload);
    by default the same code when a server can see the fault."""
    copy, upload = sealed if isinstance(sealed, tuple) else (sealed.copy(receiver.id), sealed.upload())
    st = LOGS[at_seq][0]
    k = keys or receiver.all_keys()
    try:
        open_env(copy, st, receiver, k)
        got = "ok"
    except ev.EnvelopeError as e:
        got = e.reason
    assert got == reason, (name, got)
    if server_reason == "same":
        server_reason = reason if reason in SERVER_REASONS else None
    assert server(upload, st) == server_reason, (name, server(upload, st))
    invalid_envs.append(dict(name=name, description=desc, log_seq=at_seq, copy=copy.hex(), upload=upload.hex(),
                             receiver=receiver.label, receiver_device_id=receiver.id.hex(), receiver_keys=k,
                             error=reason, server_error=server_reason,
                             against_sender=ev.against_sender(copy, st, receiver.id, reason)))


def flip(b: bytes, i: int) -> bytes:
    return b[:i] + bytes([b[i] ^ 1]) + b[i + 1:]


both = [ap, mp]
bad("malformed", "cut short, inside the signature", (E1.envelope[:-3], E1.envelope[:-3]), ap, "malformed")
bad("malformed_recipients", "a list of recipients one byte longer than a whole number of them",
    env("mr", jp, 1, both, LOC, recips_hook=lambda r: r + b"\x00")[0], ap, "malformed")
bad("bad_version", "version byte 1 (signature not reached)", E1.with_envelope(lambda b: b"\x01" + b[1:]), ap,
    "bad_version")
bad("bad_kind", "kind 3", env("k3", jp, 3, both, LOC)[0], ap, "bad_kind")
bad("wrong_circle", "another circle's ID", env("wc", jp, 1, both, LOC, cid=rnd("other-circle", 16))[0], ap,
    "wrong_circle")
bad("sender_not_active", "from the removed tablet",
    env("na", jt, 1, [jp] + both, LOC, head=HEAD6)[0], ap, "sender_not_active")
bad("sender_before_log_head", "from the removed tablet, with a log head nobody knows: the sender check comes first",
    env("nb", jt, 1, [jp] + both, LOC, head=rnd("nohead"))[0], ap, "sender_not_active")
bad("bad_signature", "seq changed after signing", E1.with_envelope(lambda b: flip(b, 36)), ap, "bad_signature")
UNKNOWN_HEAD = env("ul", jp, 1, both, LOC, head=rnd("nohead"))[0]
bad("signature_before_log_head", "an unknown log head and a damaged signature: the signature check comes first, so "
    "no fork alarm rests on an envelope nobody signed", UNKNOWN_HEAD.with_envelope(lambda b: flip(b, len(b) - 1)),
    ap, "bad_signature")
bad("unknown_log_head", "validly signed, with a log head that isn't in the receiver's log", UNKNOWN_HEAD, ap,
    "unknown_log_head")
bad("expired", "sent 31 days and 1 ms before the receiver's clock",
    env("ex", jp, 1, both, LOC, sent_at=RECEIVER_NOW - 31 * DAY - 1)[0], ap, "expired")
bad("bad_time", "sent more than a day after the receiver's clock",
    env("ft", jp, 1, both, LOC, sent_at=RECEIVER_NOW + DAY + 1)[0], ap, "bad_time")
bad("bad_time_end_of_time", "sent at the last millisecond a u64 can hold: far ahead of the receiver's clock, though "
    "sent_at + 31 days, wrapped around, would look long past", env("et", jp, 1, both, LOC, sent_at=U64_MAX)[0], ap,
    "bad_time")
bad("bad_wraps", "recipients not sorted by device ID", env("ro", jp, 1, both, LOC, reorder=True)[0], ap, "bad_wraps")
bad("bad_wraps_none", "no recipients at all", env("nw", jp, 2, [], LOC)[0], ap, "bad_wraps")
crowd = [(rnd(f"crowd/{i}", 16), x25519_public(rnd(f"crowd/{i}/dek"))) for i in range(254)]
bad("bad_wraps_256", "256 recipients (limit 255)", env("cw", jp, 2, both + crowd, LIVE_REQ)[0], ap, "bad_wraps")


def suite_for(dev, suite):
    def hook(sealed):
        return [(rid, kid, suite if rid == dev.id else s, body) for rid, kid, s, body in sealed]
    return hook


bad("bad_wrap_suite", "Alex's own recipient entry names suite 0x0003, which no draft defines: the sender signed a "
    "suite he can't open (the body is an ordinary one)", env("sa", jp, 1, both, LOC, wrap_hook=suite_for(ap, 3))[0],
    ap, "bad_wrap", server_reason="bad_wraps")
bad("not_a_recipient", "Jordan's copy of a direct envelope for him, delivered to Alex's phone",
    (E6.copy(jp.id), E6.upload()), ap, "not_a_recipient")
# What only the server or the network can do: the receiver's body doesn't match the signed list (7.6)
E1_AP = E1.copy(ap.id)
bad("bad_wrap_body", "Alex's phone gets the copy meant for Maya's phone: the body is hers",
    (E1.copy(mp.id), E1.upload()), ap, "bad_wrap_body", server_reason=None)
bad("bad_wrap_body_changed", "a byte of Alex's body changed after the sender hashed it",
    (flip(E1_AP, len(E1_AP) - 20), E1.upload()), ap, "bad_wrap_body", server_reason=None)
bad("bad_wrap_body_short", "Alex's body without its last byte", (E1_AP[:-1], E1.upload()), ap, "bad_wrap_body",
    server_reason=None)
bad("bad_wrap_body_long", "a byte after Alex's body", (E1_AP + b"\x00", E1.upload()), ap, "bad_wrap_body",
    server_reason=None)
bad("bad_wrap_body_missing", "the envelope without Alex's body", (E1.envelope, E1.upload()), ap, "bad_wrap_body",
    server_reason=None)
bad("bad_wrap_body_before_key", "a changed body, for a receiver that doesn't hold the key it names: the body is "
    "checked first", (flip(E1_AP, len(E1_AP) - 20), E1.upload()), ap, "bad_wrap_body", keys=jp.all_keys(),
    server_reason=None)
bad("bad_signature_before_bodies", "a damaged signature, and an upload without its last body: a server checks the "
    "bodies only after steps 1 to 10", (E1.with_envelope(lambda b: flip(b, len(b) - 1)).copy(ap.id),
                                        flip(E1.envelope, len(E1.envelope) - 1) + E1.bodies[0][1]), ap,
    "bad_signature")
bad("unknown_key", "wrapped to Maya's retired key", env("uk", jp, 1, [ap, (mp.id, mp.deks[0][1])], LOC)[0], mp,
    "unknown_key", keys=mp.keys())


def garble_for(dev):
    def hook(sealed):
        return [(rid, kid, s, body[:32] + rnd("garbage", 48) if rid == dev.id else body)
                for rid, kid, s, body in sealed]
    return hook


bad("bad_wrap", "Alex's body holds garbage, and its recipient entry carries the garbage's hash: the sender signed it",
    env("bw", jp, 1, both, LOC, wrap_hook=garble_for(ap))[0], ap, "bad_wrap")
bad("bad_ciphertext", "payload sealed under a different message secret",
    env("bc", jp, 1, both, LOC, payload_secret=rnd("other-secret"))[0], ap, "bad_ciphertext")
bad("bad_padding", "no 0x80 marker", env("bp", jp, 1, both, LOC, pad_override=ev.payload_bytes(LOC) + bytes(
    256 - len(ev.payload_bytes(LOC))))[0], ap, "bad_padding")
bad("bad_padding_size", "padded correctly, but to 300 bytes, which is no bucket",
    env("bs", jp, 1, both, LOC, pad_override=pad_to(ev.payload_bytes(LOC), 300))[0], ap, "bad_padding")
bad("bad_payload", "payload is not a JSON object with \"t\"", env("bj", jp, 1, both, b"[1,2,3]")[0], ap,
    "bad_payload")
for tag, desc, text in [
        ("depth", "nested 9 levels deep", '{"t":"test_limits","deep":' + json.dumps(nest(9), separators=(",", ":")) + "}"),
        ("string", "a 4,097-byte string", '{"t":"chat","id":"AAAAAAAAAAA","text":"' + "a" * 4097 + '"}'),
        ("array", "an array of 257 items", '{"t":"test_limits","list":' + json.dumps([0] * 257, separators=(",", ":")) + "}"),
        ("fraction", "a number that isn't whole", '{"t":"loc","lat":436532000.5}'),
        ("range", "the number 2^53", '{"t":"loc","ts":9007199254740992}'),
        ("type", "\"t\" is not a string", '{"t":7}'),
        ("utf8", "bytes that aren't UTF-8", b'{"t":"chat","text":"\xff"}'),
        ("surrogate", "half of a surrogate pair, written as a \\u escape: valid JSON, but not text",
         '{"t":"chat","id":"AAAAAAAAAAA","text":"\\ud83c"}'),
        # A key twice in one object (8.1): one reader would take the first value and another the last.
        ("repeated_key", "a key twice in the payload object", '{"t":"hb","ts":1,"ts":2}'),
        ("repeated_type", "`t` twice: the type itself would depend on the reader", '{"t":"hb","t":"loc"}'),
        ("repeated_nested_key", "a key twice in an object inside the payload", '{"t":"hb","x":{"a":1,"a":2}}'),
        ("repeated_escaped_key", "a key twice, once with a \\u escape: keys are compared as the strings they stand for",
         '{"t":"hb","ts":1,"t\\u0073":2}')]:
    bad(f"bad_payload_{tag}", desc, env(f"bl/{tag}", jp, 1, both, text if isinstance(text, bytes) else text.encode())[0],
        ap, "bad_payload")

# who may send what (8.2), checked last
DENY = [
    ("web_sends_location", "a web device sends a location", jw, ev.CIRCLE, others(jw), LOC, ap),
    ("location_in_direct_envelope", "a location addressed to one device: `loc` is a circle payload", jp, ev.DIRECT,
     [mp], LOC, mp),
    ("signal_in_circle_envelope", "a live request sent to everyone: `sig` is a direct payload", jp, ev.CIRCLE,
     others(jp), LIVE_REQ, mp),
    ("pause_request_from_adult", "a pause request from Jordan, who isn't a teen", jp, ev.CIRCLE, others(jp), PAUSE_REQ,
     ap),
    ("pause_denied_by_non_guardian", "Alex, no longer Maya's guardian, declines her pause", ap, ev.CIRCLE, others(ap),
     {"t": "pause_deny", "id": PAUSE_REQ["id"], "teen": b64u(M.acc)}, mp),
    ("pause_denied_for_adult", "a pause_deny naming Alex, who isn't a teen", jp, ev.CIRCLE, others(jp),
     {"t": "pause_deny", "id": PAUSE_REQ["id"], "teen": b64u(A.acc)}, mp),
    ("pause_denied_without_teen", "a pause_deny with no `teen` field", jp, ev.CIRCLE, others(jp),
     {"t": "pause_deny", "id": PAUSE_REQ["id"]}, mp),
    ("welcome_from_other_account", "a welcome for Alex's tablet from Jordan, who didn't add it", jp, ev.DIRECT, [at],
     {"t": "welcome", "epochs": EPOCHS, "head": b64u(HEADF)}, at),
    ("watch_grant_relayed", "Maya's watch grant sent by Jordan's phone instead of the phone it names", jp, ev.CIRCLE,
     others(jp), {"t": "watch_grant", "grant": b64u(GRANT)}, ap),
    ("identity_key_wrong_seed", "an `ik` whose seed isn't the identity key the log shows", ap, ev.DIRECT, [at],
     {"t": "ik", "ik": b64u(A.iks[0]), "chain": b64u(A.chain)}, at),
    ("identity_key_other_account", "an `ik` from another person's phone, holding that person's own key", jp,
     ev.DIRECT, [at], {"t": "ik", "ik": b64u(J.ik), "chain": b64u(J.chain)}, at),
    ("place_in_envelope", "a place sent in a circle envelope: places are stored objects (section 8.7), never "
     "envelopes", jp, ev.CIRCLE, others(jp), PLACE, ap),
    ("walk_in_direct_envelope", "a safe walk sent to one device: `walk` is a circle payload", jp, ev.DIRECT, [mp],
     WALK, mp),
]
for name, desc, sender, kind, recips, payload, receiver in DENY:
    bad("not_allowed_" + name, desc, env("deny/" + name, sender, kind, recips, payload, at_seq=FINAL)[0], receiver,
        "not_allowed", at_seq=FINAL)
bad("sender_is_recovery_device", "signed by Jordan's recovery device, which never sends",
    env("rs", jr, 1, ALL_F, LOC, at_seq=FINAL)[0], ap, "sender_not_active", at_seq=FINAL)
bad("sender_is_home_assistant", "a Home Assistant install asks for a live location: it isn't a receiving device, so "
    "it sends nothing", env("hs", jh, ev.DIRECT, [mp], LIVE_REQ, at_seq=FINAL)[0], mp, "sender_not_active",
    at_seq=FINAL)
bad("home_assistant_asks_for_secrets", "a Home Assistant install asks for epoch secrets, which it never holds",
    env("hr", jh, ev.CIRCLE, ALL_F, {"t": "refresh_req", "epochs": [1, 2]}, at_seq=FINAL)[0], ap,
    "sender_not_active", at_seq=FINAL)
# What a Home Assistant install takes (8.2): `presence`, direct, from a phone or tablet. Nothing else.
DAY_S = 86_400
bad("presence_device_refuses_welcome", "a welcome sent to the install, which takes nothing but `presence`",
    env("hw", jp, ev.DIRECT, [jh], {"t": "welcome", "epochs": EPOCHS, "head": b64u(HEADF)}, ttl=DAY_S,
        at_seq=FINAL)[0], jh, "not_allowed", at_seq=FINAL, server_reason=None)
bad("presence_device_refuses_unknown_type", "a type the install doesn't know", env("hu", jp, ev.DIRECT, [jh],
    {"t": "future_thing"}, ttl=DAY_S, at_seq=FINAL)[0], jh, "not_allowed", at_seq=FINAL, server_reason=None)
bad("presence_from_web", "Jordan's browser sends the install a `presence`: only a phone or tablet may, and the server "
    "refuses it too", env("hb", jw, ev.DIRECT, [jh], PRESENCE_HOME, ttl=DAY_S, at_seq=FINAL)[0], jh, "not_allowed",
    at_seq=FINAL, server_reason="bad_wraps")
bad("presence_bad_state", "a `state` the install doesn't know", env("hx", jp, ev.DIRECT, [jh],
    {"t": "presence", "state": "asleep"}, ttl=DAY_S, at_seq=FINAL)[0], jh, "not_allowed", at_seq=FINAL,
    server_reason=None)
bad("presence_home_without_time", "`home` with no `ts`", env("ht", jp, ev.DIRECT, [jh],
    {"t": "presence", "state": "home"}, ttl=DAY_S, at_seq=FINAL)[0], jh, "not_allowed", at_seq=FINAL,
    server_reason=None)
bad("presence_name_not_text", "a `name` that isn't a string", env("hn", jp, ev.DIRECT, [jh],
    {"t": "presence", "state": "away", "ts": T0, "name": 7}, ttl=DAY_S, at_seq=FINAL)[0], jh, "not_allowed",
    at_seq=FINAL, server_reason=None)
bad("presence_from_web_to_phone", "Jordan's browser sends Maya's phone a `presence`: a type a web device may not "
    "send", env("hp", jw, ev.DIRECT, [mp], PRESENCE_HOME, at_seq=FINAL)[0], mp, "not_allowed", at_seq=FINAL)

seen = set()
first = open_env(E1_AP, S13, ap, seen=seen)
try:
    open_env(E1_AP, S13, ap, seen=seen)
    raise AssertionError("replay accepted")
except ev.EnvelopeError as e:
    assert e.reason == "replay"
replay_case = dict(name="replay", description="the same envelope delivered twice", log_seq=BASE,
                   receiver=ap.label, receiver_device_id=ap.id.hex(), receiver_keys=ap.all_keys(),
                   sequence=[E1_AP.hex(), E1_AP.hex()], results=["ok", "replay"])

E1B = env("e1-other", jp, ev.CIRCLE, both, LOC_APPROX)[0].upload()   # the same seq as E1, different bytes
sseen = {}
got = []
E1_CHANGED = E1.envelope + E1.bodies[0][1] + flip(E1.bodies[1][1], 40)   # E1's envelope, its last body changed
for raw in (E1.upload(), E1.upload(), E1B, E1_CHANGED):
    try:
        got.append(ev.server_check(raw, S13, RECEIVER_NOW, sseen))
    except ev.EnvelopeError as e:
        got.append(e.reason)
assert got == ["stored", "duplicate", "replay", "replay"]
server_repost = dict(name="repost", description="a server takes the same upload again as a success (a retry after a "
                     "lost reply) and refuses different bytes under the same seq: another envelope, or the same "
                     "envelope with a body changed", log_seq=BASE,
                     sequence=[E1.upload().hex(), E1.upload().hex(), E1B.hex(), E1_CHANGED.hex()], results=got)

server_rejects = []


def server_only(name, desc, sealed, reason, receiver, at_seq=BASE, note="; recipients can still open it"):
    """An upload a server refuses with `reason`, whose copy for `receiver` still opens. sealed: a Sealed,
    or the (copy, upload) pair."""
    copy, upload = sealed if isinstance(sealed, tuple) else (sealed.copy(receiver.id), sealed.upload())
    st = LOGS[at_seq][0]
    assert server(upload, st) == reason, (name, server(upload, st))
    payload = open_env(copy, st, receiver)
    server_rejects.append(dict(name=name, description=desc + note, log_seq=at_seq,
                               copy=copy.hex(), upload=upload.hex(), server_error=reason, receiver=receiver.label,
                               receiver_device_id=receiver.id.hex(), receiver_keys=receiver.all_keys(),
                               payload=payload))


server_only("ttl_too_short", "ttl_s of 30 seconds (minimum 60)", env("tt", jp, 1, both, LOC, ttl=30)[0], "bad_ttl", ap)
server_only("ttl_too_long", "ttl_s one second over 30 days", env("tm", jp, 1, both, LOC, ttl=2_592_001)[0], "bad_ttl",
            ap)
server_only("inactive_recipient", "also wrapped to the removed tablet", env("ir", jp, 1, both + [jt], LOC)[0],
            "bad_wraps", ap)
server_only("recovery_recipient", "a direct envelope also wrapped to the recovery device, which isn't a receiving "
            "device", env("rr", jp, 2, [mp, (jr.id, x25519_public(rnd("recovery/pretend-dek")))], LIVE_REQ,
                          at_seq=FINAL)[0], "bad_wraps", mp, FINAL)
server_only("stale_head", "a circle envelope built on entry 13, before devices were added",
            env("sh", jp, 1, both, LOC, head=HEAD13, at_seq=FINAL)[0], "stale_head", ap, FINAL)
server_only("circle_leaves_one_out", "a circle envelope that leaves out Maya's phone",
            env("lo", jp, 1, [jw, ap, at], LOC, at_seq=FINAL)[0], "bad_wraps", ap, FINAL)
server_only("circle_to_presence_device", "a circle envelope also wrapped to the Home Assistant install, which "
            "never receives one", env("hc", jp, 1, others(jp) + [jh], LOC, at_seq=FINAL)[0], "bad_wraps", ap, FINAL)
server_only("presence_device_not_alone", "a `presence` wrapped to the install and to Maya's phone: an envelope to an "
            "install names it alone", env("ha", jp, 2, [jh, mp], PRESENCE_HOME, ttl=86_400, at_seq=FINAL)[0],
            "bad_wraps", jh, FINAL)
server_only("presence_device_ttl", "a `presence` kept for an hour: every envelope to an install is kept exactly a "
            "day, so its lifetime says nothing", env("hl", jp, 2, [jh], PRESENCE_HOME, ttl=3600, at_seq=FINAL)[0],
            "bad_ttl", jh, FINAL)
# The bodies of an upload (7.5): a suite the server knows, exactly one body for each recipient, each matching its
# hash, checked before the server's other checks
(R1, B1), (R2, B2) = E1.bodies
FIRST = ap if R1 == ap.id else mp
FIRST_ONLY = "; the first recipient's copy still opens"
server_only("upload_unknown_suite", "Maya's recipient entry names suite 0x0003, which no draft defines: a server "
            "can't cut her copy, and Alex's opens, since another device's suite is no concern of his",
            env("su", jp, 1, both, LOC, wrap_hook=suite_for(mp, 3))[0], "bad_wraps", ap, note="")
server_only("upload_body_changed", "the second body of the upload changed after the sender hashed it",
            (E1.copy(R1), E1.envelope + B1 + flip(B2, 40)), "bad_wrap_body", FIRST, note=FIRST_ONLY)
server_only("upload_body_missing", "an upload without its last body", (E1.copy(R1), E1.envelope + B1), "malformed",
            FIRST, note=FIRST_ONLY)
server_only("upload_body_short", "an upload whose last body is a byte short", (E1.copy(R1), E1.upload()[:-1]),
            "malformed", FIRST, note=FIRST_ONLY)
server_only("upload_extra_byte", "an upload with a byte after its bodies", (E1.copy(R1), E1.upload() + b"\x00"),
            "malformed", FIRST)
TT = env("tb", jp, 1, both, LOC, ttl=30)[0]
server_only("upload_body_missing_before_ttl", "an upload without its last body and with a ttl_s of 30: the bodies "
            "are checked before the lifetime", (TT.copy(TT.bodies[0][0]), TT.envelope + TT.bodies[0][1]), "malformed",
            ap if TT.bodies[0][0] == ap.id else mp, note=FIRST_ONLY)
SH = env("sb", jp, 1, both, LOC, head=HEAD13, at_seq=FINAL)[0]
server_only("upload_body_changed_before_head", "a circle envelope on a stale head whose last body changed: the "
            "bodies are checked before the head", (SH.copy(SH.bodies[0][0]),
                                                   SH.envelope + SH.bodies[0][1] + flip(SH.bodies[1][1], 40)),
            "bad_wrap_body", ap if SH.bodies[0][0] == ap.id else mp, FINAL, note=FIRST_ONLY)

# What a receiver tells its person of an envelope it accepts (7.6): changes to the set of receiving devices that
# the sender hasn't heard of though this receiver has known them for more than a day, and devices left out.
HEAD9 = bytes.fromhex(B.records[9]["hash"])      # epoch 1, before the rekey of entry 10
HEAD17 = bytes.fromhex(B.records[17]["hash"])
assert SF.receiving_changes == [0, 1, 2, 5, 7, 15, 20]
SEEN = T0 + 40 * DAY         # when the receiver's log first held each entry below, by its own wall clock
tells = []


def tell(name, desc, sealed, receiver, changes_seen, wall_now, unheard, left_out=(), at_seq=FINAL):
    copy, st = sealed.copy(receiver.id), LOGS[at_seq][0]
    payload = open_env(copy, st, receiver)
    assert isinstance(payload, dict), (name, payload)
    out = sorted(d.id for d in left_out)
    assert ev.unheard_changes(copy, st, changes_seen, wall_now) == unheard, name
    assert ev.left_out(copy, st, receiver.id) == out, name
    tells.append(dict(name=name, description=desc, log_seq=at_seq, copy=copy.hex(), receiver=receiver.label,
                      receiver_device_id=receiver.id.hex(), receiver_keys=receiver.all_keys(),
                      changes_seen=[dict(seq=s, at=t) for s, t in sorted(changes_seen.items())], wall_now=wall_now,
                      payload=payload, unheard=unheard, left_out=[x.hex() for x in out]))


ALL_SEEN = {s: SEEN for s in SF.receiving_changes}
TELL_OLD = env("tell/old", jp, ev.CIRCLE, both, LOC, head=HEAD13, at_seq=FINAL)[0]
tell("unheard_changes", "a circle envelope on the head of entry 13, a day and a millisecond after this phone's log "
     "held Jordan's browser and Alex's tablet: the sender has heard of neither", TELL_OLD, ap, ALL_SEEN,
     SEEN + DAY + 1, [15, 20])
tell("unheard_changes_last_ms", "the same exactly a day after: nothing is said yet", TELL_OLD, ap, ALL_SEEN,
     SEEN + DAY, [])
tell("unheard_change_one_new", "the same, where the tablet reached this phone's log an hour later than the browser: "
     "only the browser is old news", TELL_OLD, ap, {**ALL_SEEN, 20: SEEN + HOUR}, SEEN + DAY + 1, [15])
tell("unheard_changes_not_noted", "the same on a phone that holds no time for either entry: nothing is said, however "
     "old they are by the log's own times", TELL_OLD, ap, {s: SEEN for s in (0, 1, 2, 5, 7)}, SEEN + 400 * DAY, [])
tell("unheard_changes_clock_behind", "the same on a phone whose clock now stands before the times it noted",
     TELL_OLD, ap, ALL_SEEN, SEEN - 400 * DAY, [])
tell("unheard_change_later_head", "a circle envelope on the head of entry 17, which has the browser and not the tablet",
     env("tell/later", jp, ev.CIRCLE, [ap, mp, jw], LOC, head=HEAD17, at_seq=FINAL)[0], ap, ALL_SEEN, SEEN + 2 * DAY,
     [20])
tell("unheard_removal", "a circle envelope on the head of entry 6, before Jordan's tablet was removed, and still "
     "wrapped to it", env("tell/removal", jp, ev.CIRCLE, both + [jt], LOC, head=bytes.fromhex(B.records[6]["hash"]),
                          at_seq=BASE)[0], ap, {s: SEEN for s in (0, 1, 2, 5, 7)}, SEEN + 2 * DAY, [7], at_seq=BASE)
tell("heard_all", "a circle envelope on the newest head names everyone: nothing to tell, however long ago the changes "
     "were", env("tell/all", jp, ev.CIRCLE, others(jp), LOC, at_seq=FINAL)[0], ap, ALL_SEEN, SEEN + 400 * DAY, [])
tell("direct_on_an_old_head", "a direct envelope on the head of entry 13: only a circle envelope is held to the set of "
     "receiving devices", env("tell/direct", jp, ev.DIRECT, [mp], LIVE_REQ, head=HEAD13, at_seq=FINAL)[0], mp,
     ALL_SEEN, SEEN + 2 * DAY, [])
tell("leaves_one_out", "a circle envelope on the newest head that leaves out Maya's phone",
     env("tell/out", jp, ev.CIRCLE, [jw, ap, at], LOC, at_seq=FINAL)[0], ap, ALL_SEEN, SEEN + 2 * DAY, [], [mp])
tell("leaves_two_out", "one that names this phone alone", env("tell/two", jp, ev.CIRCLE, [ap], LOC, at_seq=FINAL)[0], ap,
     ALL_SEEN, SEEN + 2 * DAY, [], [jw, at, mp])
tell("leaves_one_out_on_an_old_head", "a circle envelope on the head of entry 17 that leaves out Maya's phone, which "
     "was there: this phone goes by the set it knows now, so it says only that a change wasn't heard of",
     env("tell/old-out", jp, ev.CIRCLE, [ap, jw], LOC, head=HEAD17, at_seq=FINAL)[0], ap, ALL_SEEN, SEEN + 2 * DAY, [20])

# ======================= stored objects ======================================================


def place(creator, tag, **fields):
    n = rnd(f"object/{tag}/n", 8)
    return {"t": "place", "id": b64u(ev.place_id(creator, n)), "creator": b64u(creator), "n": b64u(n), **fields}


def place_oid(p):
    return ob.object_id("place", unb64u(p["id"]))


def obj(tag, author, payload_obj, rev, oid=None, epoch=None, head=None, cid=None, pad_override=None, secret=None):
    """A stored object; by default a place at its own object ID, under the current epoch and head."""
    epoch = SF.epoch if epoch is None else epoch
    pb = payload_obj if isinstance(payload_obj, bytes) else ev.payload_bytes(payload_obj)
    oid = place_oid(payload_obj) if oid is None else oid
    hdr = ob.object_header(cid or CID, oid, rev, author.id, epoch, head or HEADF)
    nonce = rnd(f"object/{tag}/nonce", 12)
    padded = pad_override if pad_override is not None else ev.pad(pb)
    raw = ob.build_object(author.dsk, hdr, secret or B.secrets[epoch], nonce, padded)
    meta = dict(author=author.label, object_id=oid.hex(), rev=rev, epoch=epoch, log_head=(head or HEADF).hex(),
                nonce=nonce.hex(), payload_bytes=pb.hex(), padded_length=len(padded), raw=raw.hex())
    return raw, meta


def open_obj(raw, st=SF, secrets=None, accepted=None):
    try:
        return ob.open_object(raw, st, B.secrets if secrets is None else secrets, accepted)
    except ob.ObjectError as e:
        return e.reason


def server_obj(raw, st=SF, holds=None, repair=False):
    store = {} if holds is None else {holds[17:33]: holds}
    try:
        return ob.server_check(raw, st, store, repair)
    except ob.ObjectError as e:
        return e.reason


HOME = place(J.acc, "jordan-home", name="Home", lat=436532000, lon=-793832000, r=80)
LIBRARY2 = {**PLACE, "r": 150}
LIBRARY_DELETED = {"t": "place", "id": PLACE["id"], "creator": PLACE["creator"], "n": PLACE["n"], "del": True}
SCHOOL = place(J.acc, "jordan-school", name="School", lat=436612000, lon=-794011000, r=200)

valid_objs = []
VALID_OBJS = [
    # (tag, description, author, payload, rev, epoch, head)
    ("o1", "Jordan creates a place", jp, HOME, 1, None, None),
    ("o2", "Maya, a teen, creates a place of her own", mp, PLACE, 1, None, None),
    ("o3", "Alex changes Maya's place from his tablet: an adult may change any place", at, LIBRARY2, 2, None, None),
    ("o4", "Maya deletes her place: a deletion is a revision like any other, and the server can't tell it from an "
           "edit", mp, LIBRARY_DELETED, 3, None, None),
    ("o5", "a place Jordan wrote in epoch 1, before the rekey of entry 10: still readable, but a server takes it only "
           "on the repair path", jp, SCHOOL, 1, 1, HEAD9),
]
OBJ = {}
for tag, desc, author, payload, rev, epoch, head in VALID_OBJS:
    raw, meta = obj(tag, author, payload, rev, epoch=epoch, head=head)
    assert open_obj(raw) == payload, tag
    OBJ[tag] = raw
    holds = OBJ.get({"o3": "o2", "o4": "o3"}.get(tag))
    meta.update(payload=payload, server_holds=holds.hex() if holds else None,
                server_error=None if server_obj(raw, holds=holds) == "stored" else server_obj(raw, holds=holds))
    valid_objs.append(dict(name=tag, description=desc, **meta))
assert [o["server_error"] for o in valid_objs] == [None, None, None, None, "bad_epoch"]
# The largest object, 65,725 bytes, holds a payload that fills the largest bucket. Left out of the file to keep it small.
CABIN = place(J.acc, "jordan-cabin", name="Cabin", lat=450128000, lon=-787690000, r=300)
CABIN["notes"] = ["a" * 4096] * 15                # a field the app ignores
CABIN["notes"].append("a" * (65535 - len(ev.payload_bytes({**CABIN, "notes": CABIN["notes"] + [""]}))))
assert len(ev.payload_bytes(CABIN)) == 65535 and len(obj("o6", jp, CABIN, 1)[0]) == ob.MAX_OBJECT == 65725
assert open_obj(obj("o6", jp, CABIN, 1)[0]) == CABIN

invalid_objs = []


def bad_obj(name, desc, raw, reason, accepted_rev=0, holds=None, server_reason="same"):
    """An object every device refuses with `reason`. holds: the revision the server holds; server_reason: what a
    server answers (None: it stores the object), by default the same code when a server can see the fault."""
    got = open_obj(raw, accepted=(accepted_rev, None) if accepted_rev else None)
    assert got == reason, (name, got)
    if server_reason == "same":
        server_reason = reason if reason in ("malformed", "bad_version", "wrong_circle", "sender_not_active",
                                             "bad_signature", "unknown_log_head", "bad_epoch", "stale_rev") else None
    s = server_obj(raw, holds=holds)
    assert (None if s == "stored" else s) == server_reason, (name, s)
    invalid_objs.append(dict(name=name, description=desc, raw=raw.hex(), accepted_rev=accepted_rev, error=reason,
                             server_holds=holds.hex() if holds else None, server_error=server_reason))


O1, O2 = OBJ["o1"], OBJ["o2"]
bad_obj("malformed", "cut short", O1[:-3], "malformed")
bad_obj("malformed_trailing", "a byte left over after the signature", O1 + b"\x00", "malformed")
bad_obj("bad_version", "version byte 1 (signature not reached)", b"\x01" + O1[1:], "bad_version")
bad_obj("wrong_circle", "another circle's ID", obj("wc", jp, HOME, 1, cid=rnd("other-circle", 16))[0], "wrong_circle")
bad_obj("sender_not_active", "written by Jordan's tablet, removed at entry 7, with a log head from before",
        obj("na", jt, HOME, 1, head=HEAD6)[0], "sender_not_active")
bad_obj("sender_is_web_device", "written by Jordan's browser: only phones and tablets write stored objects",
        obj("nw", jw, HOME, 1)[0], "sender_not_active")
bad_obj("sender_is_recovery_device", "signed by Jordan's recovery device", obj("nr", jr, HOME, 1)[0],
        "sender_not_active")
bad_obj("bad_signature", "rev changed after signing", O1[:40] + bytes([O1[40] ^ 2]) + O1[41:], "bad_signature")
bad_obj("unknown_log_head", "validly signed, with a log head that isn't in the device's log",
        obj("ul", jp, HOME, 1, head=rnd("nohead"))[0], "unknown_log_head")
bad_obj("stale_rev", "a second revision 2 of Maya's place, to a device that has accepted a revision 2 already; the "
        "server, holding revision 1, would take it", obj("sr", ap, {**PLACE, "name": "Main library"}, 2)[0],
        "stale_rev", accepted_rev=2, holds=O2, server_reason=None)
bad_obj("stale_rev_zero", "rev 0, which is never higher than anything", obj("r0", jp, HOME, 0)[0], "stale_rev")
bad_obj("bad_epoch", "epoch 3, which the log hasn't reached", obj("e3", jp, HOME, 1, epoch=3,
                                                                  secret=rnd("object/epoch-3"))[0], "bad_epoch")
bad_obj("bad_ciphertext", "says epoch 2 but sealed under epoch 1's key",
        obj("bc", jp, HOME, 1, secret=B.secrets[1])[0], "bad_ciphertext")
bad_obj("bad_padding", "no 0x80 marker", obj("bp", jp, HOME, 1, pad_override=ev.payload_bytes(HOME) + bytes(
    256 - len(ev.payload_bytes(HOME))))[0], "bad_padding")
bad_obj("bad_padding_size", "padded correctly, but to 300 bytes, which is no bucket",
        obj("bs", jp, HOME, 1, pad_override=pad_to(ev.payload_bytes(HOME), 300))[0], "bad_padding")
bad_obj("bad_payload", "the payload is not a JSON object with \"t\"",
        obj("bj", jp, b"[1,2,3]", 1, oid=place_oid(HOME))[0], "bad_payload")
bad_obj("bad_payload_repeated_key", "Jordan's place with `name` twice: a device that took the first would show "
        "another place than one that took the last (8.1)",
        obj("rk", jp, ev.payload_bytes(HOME)[:-1] + b',"name":"Somewhere else"}', 1, oid=place_oid(HOME))[0],
        "bad_payload")
bad_obj("wrong_object", "Maya's place, written at the object ID of Jordan's", obj("wo", mp, PLACE, 1,
                                                                                    oid=place_oid(HOME))[0],
        "wrong_object")
bad_obj("wrong_object_type", "Jordan's place at an object ID hashed with the type \"profile\"",
        obj("wt", jp, HOME, 1, oid=ob.object_id("profile", unb64u(HOME["id"])))[0], "wrong_object")
bad_obj("wrong_object_envelope_type", "a location written as a stored object: `loc` travels only in envelopes",
        obj("wl", jp, LOC, 1, oid=rnd("object/loc-id", 16))[0], "wrong_object")
bad_obj("wrong_object_no_id", "a place without its `id`",
        obj("wn", jp, {k: v for k, v in HOME.items() if k != "id"}, 1, oid=place_oid(HOME))[0], "wrong_object")
bad_obj("not_allowed_teen_changes_other", "Maya, a teen, renames Jordan's place",
        obj("nt", mp, {**HOME, "name": "Not home"}, 2)[0], "not_allowed", holds=O1)
bad_obj("not_allowed_teen_claims_other_creator", "Maya, a teen, creates a place whose creator is Jordan",
        obj("nc", mp, place(J.acc, "maya-claims", name="Park", lat=436540000, lon=-793840000, r=60), 1)[0],
        "not_allowed")
bad_obj("not_allowed_place_id_mismatch", "a place whose id isn't the hash of its creator and n",
        obj("ni", jp, {**HOME, "creator": b64u(A.acc)}, 1)[0], "not_allowed")


def obj_sequence(name, desc, tags):
    """One device processes the objects in order, keeping what it accepts."""
    accepted, got = {}, []
    for tag in tags:
        raw = OBJ[tag]
        out = open_obj(raw, accepted=accepted.get(raw[17:33]))
        if isinstance(out, dict):
            accepted[raw[17:33]] = (ob.parse_object(raw)["rev"], raw)
        got.append(out if isinstance(out, str) else "ok")
    return dict(name=name, description=desc, sequence=[OBJ[t].hex() for t in tags], results=got)


OBJ["sr"] = bytes.fromhex(next(o["raw"] for o in invalid_objs if o["name"] == "stale_rev"))
obj_sequences = [
    obj_sequence("same_bytes", "the same revision twice: not an error, and nothing changes", ["o2", "o2"]),
    obj_sequence("lower_rev", "revision 1 after revision 2: refused", ["o3", "o2"]),
    obj_sequence("deleted_stays_deleted", "an older revision can't bring a deleted place back", ["o4", "o3"]),
    obj_sequence("same_rev_other_bytes", "two different revisions numbered 2: the second is refused", ["o3", "sr"]),
]
assert [s["results"] for s in obj_sequences] == [["ok", "ok"], ["ok", "stale_rev"], ["ok", "stale_rev"],
                                                  ["ok", "stale_rev"]]


def server_sequence(name, desc, tags, holds=(), repair=False):
    store = {OBJ[t][17:33]: OBJ[t] for t in holds}
    got = []
    for tag in tags:
        try:
            got.append(ob.server_check(OBJ[tag], SF, store, repair))
        except ob.ObjectError as e:
            got.append(e.reason)
    return dict(name=name, description=desc, holds=[OBJ[t].hex() for t in holds], repair=repair,
                sequence=[OBJ[t].hex() for t in tags], results=got)


JUMP = 3 + ob.REPAIR_MAX_JUMP
OBJ["far"] = obj("far", mp, LIBRARY_DELETED, JUMP)[0]
OBJ["too_far"] = obj("too_far", mp, LIBRARY_DELETED, JUMP + ob.REPAIR_MAX_JUMP + 1)[0]
assert open_obj(OBJ["far"]) == LIBRARY_DELETED and open_obj(OBJ["too_far"]) == LIBRARY_DELETED
obj_server = [
    server_sequence("one_more", "a server takes revision 1, then exactly one more each time; the same bytes again "
                    "are a success (a retry after a lost reply), and any other rev is stale",
                    ["o2", "o2", "o4", "o3", "sr", "o4", "o3", "o4"]),
    server_sequence("repair", "in repair mode, after a restore left the server holding revision 1 of Maya's place: it "
                    "takes any higher rev, up to 2^32 above the one it holds, and an older epoch",
                    ["o4", "o3", "o5", "far", "too_far", "far"], holds=["o2"], repair=True),
]
assert [s["results"] for s in obj_server] == [
    ["stored", "duplicate", "stale_rev", "stored", "stale_rev", "stored", "stale_rev", "duplicate"],
    ["stored", "stale_rev", "stored", "stored", "stale_rev", "duplicate"]]

# A rekey is pending once Alex's tablet removes itself: a server takes no object until an admin rekeys
# (6.4), though a device that has the entry can read one written meanwhile.
PB = B.fork()
pending_removal(PB, lg.REMOVE_DEVICE, at, "Alex's tablet removes itself; a rekey is now pending", at.id)
assert PB.state.rekey_pending
PENDING_RAW = obj("rp", jp, place(J.acc, "jordan-work", name="Work", lat=436480000, lon=-793810000, r=100), 1,
                  head=PB.state.head)
assert server_obj(PENDING_RAW[0], PB.pstate) == "rekey_pending"
obj_server_rejects = [dict(name="rekey_pending", description="written while a rekey is pending; devices can still "
                           "read it", extra_entries=[PB.raws[-1].hex()], raw=PENDING_RAW[0].hex(),
                           server_error="rekey_pending", payload=open_obj(PENDING_RAW[0], PB.state))]
assert isinstance(obj_server_rejects[0]["payload"], dict)

# ======================= small vectors ======================================================
padding = []
for n in (0, 1, 254, 255, 256, 511, 1000, 65535):
    padded = ev.pad(b"a" * n)
    padding.append(dict(payload_length=n, payload_byte="61", padded_length=len(padded),
                        padded_sha256=hashlib.sha256(padded).hexdigest()))
pad_to_vec = [dict(payload_length=n, payload_byte="61", to=size,
                   padded_sha256=hashlib.sha256(pad_to(b"a" * n, size)).hexdigest())
              for n, size in ((0, 512), (130, 512), (511, 512), (76, 2560), (2559, 2560))]
unpad_invalid = [dict(description="all zeros", padded=bytes(256).hex()),
                 dict(description="length 300 is not a bucket", padded=(b"x" + b"\x80" + bytes(298)).hex()),
                 dict(description="last non-zero byte is not 0x80", padded=(b"x\x81" + bytes(254)).hex())]
for u in unpad_invalid:
    assert ev.unpad(bytes.fromhex(u["padded"])) is None

approx = []
for lat, lon in [(436612345, -794098765), (436532000, -793832000), (-338688000, 1512093000), (0, 0), (-1, -1),
                 (199999, 200000), (900000000, 1800000000), (-900000000, -1800000000)]:
    a, o = ev.approx_e7(lat, lon)
    approx.append(dict(lat=lat, lon=lon, approx_lat=a, approx_lon=o))

# --- times that lie ahead (8.2) --------------------------------------------------------------------
report_times = []


def report_time(name, description, payload, sent_at, received_at=None, now=RECEIVER_NOW):
    received_at = sent_at if received_at is None else received_at
    counted, sent, received = ev.count_times(payload, sent_at, received_at, now)
    report_times.append(dict(name=name, description=description, payload=payload, sent_at=sent_at, received_at=received_at,
                             now=now, counted=dict(payload=counted, sent_at=sent, received_at=received)))


RT = RECEIVER_NOW
RT_LOC = {"t": "loc", "ts": RT - 1000, "lat": 436532000, "lon": -793832000, "acc": 8, "prec": "exact",
          "prev": [[RT - 61000, 436530000, -793830000, 9], [RT - 31000, 436531000, -793831000, 9]]}
RT_SOS = {"t": "sos", "ts": RT + 20000, "state": "start", "lat": 436532000, "lon": -793832000, "acc": 8}
RT_FAR = 2**53 - 1
report_time("as_sent", "nothing lies ahead, so every time stays as sent", RT_LOC, RT - 500)
report_time("taken_long_before_it_was_sent", "a position older than its envelope keeps its age",
            {**RT_SOS, "ts": RT - 7200000}, RT - 500)
report_time("sender_ahead", "the sender's clock is 20 seconds ahead of the receiver's: all its times go down by as much",
            {**RT_LOC, "ts": RT + 19000, "prev": [[RT - 41000, 436530000, -793830000, 9], [RT + 9000, 436531000, -793831000, 9]]},
            RT + 20000, received_at=RT - 100)
report_time("ts_after_sent_at", "a position dated after its own envelope counts as taken when it was sent", RT_SOS, RT - 500)
report_time("both_ahead", "a ts after a sent_at that is itself ahead: first to sent_at, then down with it", {**RT_SOS, "ts": RT + 90000},
            RT + 20000)
report_time("ts_far_ahead", "the latest time a payload can hold still tells of an SOS, now", {**RT_SOS, "ts": RT_FAR}, RT - 500)
report_time("cancel_far_ahead", "the end of an SOS dated far ahead ends the one going on and no later one",
            {**RT_SOS, "ts": RT_FAR, "state": "cancel"}, RT - 500)
report_time("received_at_ahead", "received_at is the server's word, and counts as now at most", RT_LOC, RT - 500, received_at=RT + 3600000)
report_time("walk_keeps_its_length", "until goes down by as much as ts, here to exactly 12 hours after it",
            {"t": "walk", "id": b64u(rnd("walk/ahead", 8)), "ts": RT + 600000, "state": "start", "until": RT + 600000 + 43200000}, RT + 600000)
report_time("drive_keeps_its_length", "a drive_end's start goes down by as much as ts",
            {"t": "evt", "k": "drive_end", "ts": RT + 600000, "start": RT - 1200000, "dist": 9000}, RT)
report_time("other_events_have_no_start", "start means nothing in another event, and stays as sent",
            {"t": "evt", "k": "arrive", "ts": RT + 600000, "start": RT + 600000}, RT)
report_time("plans_stay_as_sent", "what a pause_req asks for is a time by the clock on the wall",
            {"t": "pause_req", "id": b64u(rnd("pause/ahead", 8)), "kind": 1, "start": RT + 3600000, "end": RT + 7200000}, RT + 20000)

safety = []
for x, y, note in [(J, A, "after Alex's rotation: his half follows his current identity key"), (A, M, ""), (M, J, "")]:
    safety.append(dict(a=x.name, b=y.name, ik_pub_a=x.ik_pub.hex(), ik_pub_b=y.ik_pub.hex(),
                       half_a=idn.safety_half(x.ik_pub), half_b=idn.safety_half(y.ik_pub),
                       code=idn.safety_code(x.ik_pub, y.ik_pub), qr=idn.safety_qr(x.ik_pub, y.ik_pub), note=note))
assert len(safety[0]["code"].replace(" ", "")) == 60 and len(safety[0]["half_a"]) == 30
assert idn.safety_half(ed25519_public(A.iks[0])) != idn.safety_half(A.ik_pub)

# invite and join (Maya's invite, matching log entry 2; Alex invited her before he rotated his identity key)
ALEX_IK0 = ed25519_public(A.iks[0])
MAYA_SALT = kdf(INVITE_MAYA, "test", 16)
NAMES = {J.acc: "Jordan", A.acc: "Alex"}
invite = rv.make_invite(SERVER_URL, SERVER_KEY, CID, INVITE_MAYA, ALEX_IK0, T0 + 7 * DAY,
                        b"reg-token-from-the-server-admin", MAYA_SALT, MAYA_TERMS, "Family", "Alex",
                        [NAMES[g] for g in sorted([J.acc, A.acc])])
inv = rv.parse_invite(invite)
assert inv["terms"]["role"] == lg.TEEN and inv["terms_bytes"] == MAYA_TERMS
iid_m = rv.invite_id(INVITE_MAYA)
commit_m = lg.terms_commit(MAYA_SALT, MAYA_TERMS)
consent_m = rv.consent_sig(M.ik, CID, iid_m, mp.cert, mp.bundles[0], commit_m)
join_nonce = rnd("join/maya/nonce", 12)
join_msg = rv.make_join_request(INVITE_MAYA, mp.cert, b"", mp.bundles[0], commit_m, consent_m, "Maya", join_nonce)
opened = rv.open_join_request(inv, join_msg, T0 + 20 * MIN)
entry2 = lg.parse_body(lg.ADD_MEMBER, lg.parse_entry(B.raws[2]).body_bytes)
assert opened["name"] == "Maya" and entry2["consent"] == consent_m and entry2["terms_commit"] == commit_m \
    and entry2["invite_id"] == iid_m
res_nonce, dec_nonce = rnd("join/maya/result-nonce", 12), rnd("join/maya/declined-nonce", 12)
join_added = rv.make_join_result(INVITE_MAYA, rv.JOIN_ADDED, bytes.fromhex(B.records[2]["hash"]), res_nonce)
join_declined = rv.make_join_result(INVITE_MAYA, rv.JOIN_DECLINED, bytes(32), dec_nonce)
assert rv.open_join_result(INVITE_MAYA, join_added)["head"].hex() == B.records[2]["hash"]
assert rv.open_join_result(INVITE_MAYA, join_declined)["outcome"] == rv.JOIN_DECLINED
invite_vec = dict(
    invite=invite.hex(), code=rv.invite_code(invite), link_base=LINK_BASE, link=rv.invite_link(LINK_BASE, invite),
    fields=dict(server_url=SERVER_URL, server_key=SERVER_KEY.hex(), circle_id=CID.hex(), secret=INVITE_MAYA.hex(),
                inviter_ik_pub=ALEX_IK0.hex(), expires_at=T0 + 7 * DAY,
                reg_token=b"reg-token-from-the-server-admin".hex(), terms_salt=MAYA_SALT.hex(),
                terms=MAYA_TERMS.hex(), circle_name="Family", inviter_name="Alex",
                guardian_names=inv["guardian_names"]),
    terms=dict(role=2, teen_until=TEEN_UNTIL, guardians=[g.hex() for g in inv["terms"]["guardians"]],
               rules=lg.rules_json(inv["terms"]["rules"])),
    invite_id=iid_m.hex(), join_key=rv.join_key(INVITE_MAYA).hex(),
    join_result_key=rv.join_result_key(INVITE_MAYA).hex(), terms_commit=commit_m.hex(),
    join_request=dict(now=T0 + 20 * MIN, cert=mp.cert.hex(), chain="", bundle=mp.bundles[0].hex(),
                      consent=consent_m.hex(), name="Maya", nonce=join_nonce.hex(), message=join_msg.hex()),
    join_result=dict(added=dict(nonce=res_nonce.hex(), message=join_added.hex(), outcome=1,
                                head=B.records[2]["hash"]),
                     declined=dict(nonce=dec_nonce.hex(), message=join_declined.hex(), outcome=2, head=bytes(32).hex())),
    log_entry_seq=2)


# device linking (10): commit, nonce, request, code, response
def link_vector(tag, direction, existing, new, name, epochs, expires, now, send_ik, suite=idn.SUITE, cid=None):
    """existing: the phone that confirms; new: the device being added."""
    p = existing.person
    secret = rnd(f"link/{tag}", 16)
    link = (rv.make_link(direction, SERVER_URL, SERVER_KEY, secret, expires, p.acc, p.ik_pub)
            if direction == rv.LINK_FROM_EXISTING else rv.make_link(direction, SERVER_URL, SERVER_KEY, secret, expires))
    out = dict(direction=direction, link=link.hex(), code_text=rv.link_code_text(link), secret=secret.hex(),
               link_id=rv.link_id(secret).hex(), link_key=rv.link_key(secret).hex(),
               confirm=rv.link_confirm(secret).hex(), existing_device=existing.label, new_device=new.label,
               new_device_dek_sk=(new.deks[0][0] + new.deks[0][2]).hex(), account_id=p.acc.hex(),
               ik_pub=p.ik_pub.hex(), now=now, suite=suite)
    n = lambda what: rnd(f"link/{tag}/{what}-nonce", 12)
    if direction == rv.LINK_FROM_NEW:
        offer = rv.link_seal(secret, rv.MSG_OFFER, p.acc + p.ik_pub, n("offer"))
        assert rv.open_link_offer(secret, offer) == dict(account_id=p.acc, ik_pub=p.ik_pub)
        out.update(offer_nonce=n("offer").hex(), offer=offer.hex())
    r_new, r_old = rnd(f"link/{tag}/r-new"), rnd(f"link/{tag}/r-old")
    body = rv.link_request_body(new.dsk_pub, new.kind, new.bundles[0], name)
    commit = rv.link_commit(secret, r_new, body)
    commit_msg = rv.link_seal(secret, rv.MSG_COMMIT, commit, n("commit"))
    nonce_msg = rv.link_seal(secret, rv.MSG_NONCE, r_old, n("nonce"))
    request_msg = rv.link_seal(secret, rv.MSG_REQUEST, r_new + body, n("request"))
    assert rv.link_open(secret, rv.MSG_NONCE, nonce_msg) == r_old
    req = rv.open_link_request(secret, direction, p.acc, commit_msg, r_old, request_msg, now)
    assert req["name"] == name and req["kind"] == new.kind
    payload = {"cert": b64u(new.cert)}
    if send_ik:
        payload.update(ik=b64u(p.ik), chain=b64u(p.chain))
    payload.update(confirm=b64u(rv.link_confirm(secret)), circles=[{"id": b64u(cid or CID), "epochs": epochs}])
    payload = ev.payload_bytes(payload)
    ikm = rnd(f"link/{tag}/response-ikm")
    response = rv.make_link_response(secret, existing.dsk, existing.cert, new.keyset(0), new.id, payload, ikm,
                                     suite, xwing_seal)
    got = rv.open_link_response(secret, p.ik_pub, response, new.deks[0][0] + new.deks[0][2], new.dsk_pub, new.kind,
                                p.acc)
    assert ("ik" in got) == send_ik
    out.update(r_new=r_new.hex(), r_old=r_old.hex(), request_body=body.hex(), device_name=name,
               commit=commit.hex(), commit_nonce=n("commit").hex(), commit_message=commit_msg.hex(),
               nonce_nonce=n("nonce").hex(), nonce_message=nonce_msg.hex(),
               request_nonce=n("request").hex(), request=request_msg.hex(), code=req["code"],
               response_payload=payload.decode(), response_ikm=ikm.hex(), response=response.hex())
    return out, (secret, commit_msg, r_old, request_msg, body, r_new)


ap.recert()          # after the rotation Alex's phone re-issued its own certificate under the new key (4.3)
link_t, parts_t = link_vector("tablet", rv.LINK_FROM_EXISTING, jp, jt, "Jordan's iPad", [b64u(B.secrets[0])],
                              T0 + 50 * MIN + 120_000, T0 + 50 * MIN, True)
link_w, parts_w = link_vector("web", rv.LINK_FROM_NEW, jp, jw, "Jordan's browser", EPOCHS,
                              T0 + DAY + 90 * MIN + 300_000, T0 + DAY + 90 * MIN, False)
link_a, _ = link_vector("alex-tablet", rv.LINK_FROM_EXISTING, ap, at, "Alex's tablet", EPOCHS,
                        T0 + DAY + 140 * MIN + 120_000, T0 + DAY + 140 * MIN, True)
# A Home Assistant install, like a browser, shows the code; it gets the circle's ID and no epoch secret (10.3).
link_h, parts_h = link_vector("home-assistant", rv.LINK_FROM_NEW, jp, jh, "Home Assistant", [],
                              T0 + DAY + 90 * MIN + 300_000, T0 + DAY + 90 * MIN, False)
assert json.loads(link_h["response_payload"])["circles"] == [{"id": b64u(CID), "epochs": []}]
assert json.loads(link_a["response_payload"])["chain"] == b64u(A.chain) != ""
link_refused = []
for name, desc, direction, args, why in [
        ("request_not_committed", "the request isn't the one the new device committed to",
         rv.LINK_FROM_EXISTING, (parts_t[1], parts_t[2],
                                 rv.link_seal(parts_t[0], rv.MSG_REQUEST, rnd("link/other-r-new") + parts_t[4],
                                              rnd("link/refused/1", 12))), "bad_commit"),
        ("kind_does_not_fit_direction", "a web device asking through a code that an existing phone showed",
         rv.LINK_FROM_EXISTING, None, "kind_not_allowed")]:
    secret = parts_t[0]
    if args is None:
        body = rv.link_request_body(jw.dsk_pub, jw.kind, jw.bundles[0], "Jordan's browser")
        r_new = rnd("link/refused/r-new")
        args = (rv.link_seal(secret, rv.MSG_COMMIT, rv.link_commit(secret, r_new, body), rnd("link/refused/2", 12)),
                parts_t[2], rv.link_seal(secret, rv.MSG_REQUEST, r_new + body, rnd("link/refused/3", 12)))
    try:
        rv.open_link_request(secret, direction, J.acc, args[0], args[1], args[2], T0 + 50 * MIN)
        raise AssertionError(name)
    except rv.RendezvousError as e:
        assert e.reason == why, (name, e.reason)
    link_refused.append(dict(name=name, description=desc, secret=secret.hex(), direction=direction,
                             account_id=J.acc.hex(), now=T0 + 50 * MIN, commit_message=args[0].hex(),
                             r_old=args[1].hex(), request=args[2].hex()))
# A device of the retired kind 4 asking through a code it showed itself, as an install of an old app would.
retired = Device(J, "ha-retired-link", idn.RETIRED_HOME_ASSISTANT)
secret, now = parts_h[0], T0 + DAY + 90 * MIN
body = rv.link_request_body(retired.dsk_pub, retired.kind, retired.bundles[0], "Home Assistant")
r_new = rnd("link/refused/retired/r-new")
args = (rv.link_seal(secret, rv.MSG_COMMIT, rv.link_commit(secret, r_new, body), rnd("link/refused/4", 12)),
        parts_h[2], rv.link_seal(secret, rv.MSG_REQUEST, r_new + body, rnd("link/refused/5", 12)))
try:
    rv.open_link_request(secret, rv.LINK_FROM_NEW, J.acc, args[0], args[1], args[2], now)
    raise AssertionError("retired kind linked")
except rv.RendezvousError as e:
    assert e.reason == "kind_not_allowed", e.reason
link_refused.append(dict(name="retired_kind", description="a device of the retired kind 4, which would receive "
                         "everything, asking through a code it showed", secret=secret.hex(),
                         direction=rv.LINK_FROM_NEW, account_id=J.acc.hex(), now=now, commit_message=args[0].hex(),
                         r_old=args[1].hex(), request=args[2].hex()))
link_vec = dict(from_existing=link_t, from_new=link_w, from_new_home_assistant=link_h, from_existing_rotated=link_a,
                refused=link_refused)

# recovery kits, setup codes, server moves
kit_j = rv.make_recovery_kit(SERVER_URL, SERVER_KEY, J.acc, J.ik, J.chain, jr.dsk, T0 + DAY + 100 * MIN)
kit_a = rv.make_recovery_kit(SERVER_URL, SERVER_KEY, A.acc, A.ik, A.chain, rnd("alex/recovery/dsk"), T0 + 2 * DAY)
pk = rv.parse_recovery_kit(kit_j)
assert ed25519_public(pk["recovery_dsk_seed"]) == jr.dsk_pub and ed25519_public(pk["ik_seed"]) == J.ik_pub
assert len(rv.parse_recovery_kit(kit_a)["chain"]) == 1
recovery_vec = [dict(owner=p.name, kit=k.hex(), code=rv.recovery_code(k), account_id=p.acc.hex(),
                     ik_seed=p.ik.hex(), chain=p.chain.hex(), recovery_dsk_seed=seed.hex(),
                     recovery_device_id=idn.device_id(ed25519_public(seed)).hex(), created_at=t)
                for p, k, seed, t in ((J, kit_j, jr.dsk, T0 + DAY + 100 * MIN),
                                      (A, kit_a, rnd("alex/recovery/dsk"), T0 + 2 * DAY))]
setup = idn.make_setup(SERVER_URL, SERVER_KEY, b"first-account-token", T0 + HOUR)
assert idn.parse_setup(idn.read_code("KFS0", idn.setup_code(setup)))["server_key"] == SERVER_KEY
setup_vec = dict(setup=setup.hex(), code=idn.setup_code(setup), server_url=SERVER_URL, server_key=SERVER_KEY.hex(),
                 reg_token=b"first-account-token".hex(), expires_at=T0 + HOUR)
NEW_SERVER_SEED = rnd("server/key/2")
NEW_URL = "https://kinfold.family.example"
moves = []
for name, desc, signer, new_key, ok in [
        ("new_address_and_key", "the server moves and replaces its key", SERVER_SEED,
         ed25519_public(NEW_SERVER_SEED), True),
        ("new_address_only", "only the address changes: new_key equals old_key", SERVER_SEED, SERVER_KEY, True),
        ("signed_by_the_new_key", "a notice the old key didn't sign", NEW_SERVER_SEED,
         ed25519_public(NEW_SERVER_SEED), False)]:
    raw = idn.make_server_move(signer, SERVER_URL, NEW_URL, new_key, T0 + 30 * DAY)
    if not ok:                                    # names the old key, but carries the new key's signature
        raw = raw[:1] + vec16(SERVER_URL.encode()) + SERVER_KEY + raw[1 + 2 + len(SERVER_URL) + 32:]
    mv = idn.parse_server_move(raw)
    assert mv["sig_ok"] == ok and mv["old_key"] == SERVER_KEY and mv["new_url"] == NEW_URL
    moves.append(dict(name=name, description=desc, move=raw.hex(), old_url=SERVER_URL, old_key=SERVER_KEY.hex(),
                      new_url=NEW_URL, new_key=new_key.hex(), issued_at=T0 + 30 * DAY, valid=ok))

# share link
SHARE = rnd("share/1", 16)
share_payload = {"t": "loc", "ts": T0 + 3 * HOUR, "lat": 436532000, "lon": -793832000, "acc": 15, "prec": "exact",
                 "name": "Jordan"}
share_nonce = rnd("share/1/nonce/1", 12)
share_msg = rv.make_share_update(SHARE, 1, T0 + 5 * HOUR, ev.payload_bytes(share_payload), share_nonce)
assert rv.open_share_update(SHARE, share_msg)["payload"] == share_payload
# An update is a payload (8.1): one that repeats a key is refused, by the app and by the viewer page alike.
share_twice = ev.payload_bytes(share_payload)[:-1] + b',"lat":0,"lon":0}'
share_bad = rv.make_share_update(SHARE, 2, T0 + 5 * HOUR, share_twice, rnd("share/1/nonce/2", 12))
try:
    rv.open_share_update(SHARE, share_bad)
    raise AssertionError("a share update that repeats a key")
except rv.RendezvousError as e:
    assert e.reason == "bad_payload"
share_vec = dict(server_url=SERVER_URL, secret=SHARE.hex(), link_id=rv.share_id(SHARE).hex(),
                 share_key=rv.share_key(SHARE).hex(), payload_bytes=ev.payload_bytes(share_payload).hex(),
                 url=rv.share_url(SERVER_URL, SHARE), update=dict(seq=1, expires_at=T0 + 5 * HOUR,
                                                                   nonce=share_nonce.hex(), payload=share_payload,
                                                                   message=share_msg.hex()),
                 refused=[dict(name="repeated_key", description="an update whose payload holds `lat` and `lon` "
                               "twice: read by their last values it would put Jordan somewhere else",
                               payload_bytes=share_twice.hex(), message=share_bad.hex(), error="bad_payload")])

# server identity and login
info = idn.make_server_info(SERVER_SEED, SERVER_URL, T0 - 30 * DAY, T0 + 365 * DAY)
assert idn.parse_server_info(info)["sig_ok"]
challenge = rnd("auth/challenge")
nonce = rnd("auth/nonce", 16)[:16]
FINGERPRINT = idn.server_fingerprint(SERVER_KEY)
assert len(FINGERPRINT) == 35 and FINGERPRINT.replace(" ", "") != idn.safety_half(SERVER_KEY)  # labels keep them apart
auth_vec = dict(server_seed=SERVER_SEED.hex(), server_key=SERVER_KEY.hex(), fingerprint=FINGERPRINT, server_info=info.hex(),
                server_url=SERVER_URL, challenge=challenge.hex(), device=jp.label, device_id=jp.id.hex(),
                expires_at=T0 + MIN, challenge_sig=idn.challenge_sig(SERVER_SEED, challenge, jp.id, T0 + MIN).hex(),
                device_sig=idn.auth_sig(jp.dsk, SERVER_KEY, challenge, jp.id).hex(),
                nonce=nonce.hex(), server_time=T0 + 123, time_sig=idn.time_sig(SERVER_SEED, nonce, T0 + 123).hex())

# silence-watch grants (14.1), judged against the whole main log at the envelopes' clock
grants = []
NOW = RECEIVER_NOW


def grant(after_min=60, issued_at=GRANT_ISSUED, not_after=NOW + 7 * DAY, dsk=mp.dsk, cid=None, watched=mp.id,
          watcher=J.acc):
    return ps.make_watch_grant(dsk, cid or CID, watched, watcher, after_min, issued_at, not_after)


for name, desc, raw, ok in [
        ("maya_grants_jordan", "Maya's phone lets Jordan be told after 60 minutes of silence", GRANT, True),
        ("shortest_interval", "15 minutes, the shortest interval, for the longest life: 35 days from issued_at",
         grant(15, NOW, NOW + 35 * DAY), True),
        ("signed_by_another_device", "names Maya's phone but was signed by Jordan's", grant(dsk=jp.dsk), False),
        ("interval_too_short", "after_min of 14", grant(14), False),
        ("interval_too_long", "after_min of 1,441", grant(1441), False),
        ("expired", "not_after has passed", grant(not_after=NOW), False),
        ("lasts_too_long", "not_after more than 35 days after issued_at",
         grant(issued_at=NOW, not_after=NOW + 35 * DAY + 1), False),
        ("issued_long_ago", "issued 30 days ago and good for 35 days from then",
         grant(issued_at=NOW - 30 * DAY, not_after=NOW + 5 * DAY), True),
        ("issued_long_ago_lasts_too_long", "issued 30 days ago and good for 37 days from then: the 35 days count "
         "from issued_at, not from now", grant(issued_at=NOW - 30 * DAY, not_after=NOW + 7 * DAY), False),
        ("issued_10_minutes_ahead", "issued_at exactly 10 minutes ahead of the server's clock: the latest accepted",
         grant(issued_at=NOW + 10 * MIN, not_after=NOW + 7 * DAY), True),
        ("issued_in_the_future", "issued_at 10 minutes and 1 ms ahead of the server's clock",
         grant(issued_at=NOW + 10 * MIN + 1, not_after=NOW + 7 * DAY), False),
        ("ends_before_issued", "not_after is still ahead but comes before issued_at",
         grant(issued_at=NOW + 5 * MIN, not_after=NOW + MIN), False),
        ("web_device", "a browser can't be watched: it doesn't share a location",
         grant(dsk=jw.dsk, watched=jw.id, watcher=A.acc), False),
        ("watcher_not_a_member", "the watcher isn't in the circle", grant(watcher=S.acc), False),
        ("other_circle", "a grant for another circle", grant(cid=rnd("other-circle", 16)), False)]:
    assert ps.watch_grant_ok(raw, SF, RECEIVER_NOW) == ok, name
    grants.append(dict(name=name, description=desc, grant=raw.hex(), valid=ok))
grant_vec = dict(log_seq=FINAL, now=RECEIVER_NOW, grants=grants,
                 fields=dict(circle_id=CID.hex(), watched_device_id=mp.id.hex(), watcher_account_id=J.acc.hex(),
                             after_min=60, issued_at=GRANT_ISSUED, not_after=RECEIVER_NOW + 7 * DAY))

# push messages (14.2) and the relay signature (14.4)
PUSH_AT = RECEIVER_NOW
RECORD = (PUSH_AT - 1500, E6.copy(jp.id))       # e6: Maya's live request, as Jordan's phone gets it
pushes = []
for name, desc, dev, ptype, body in [
        ("wake", "connect and fetch the inbox", jp, ps.WAKE, b""),
        ("records", "one delivery record: Maya's live request (envelope e6)", jp, ps.RECORDS,
         ps.records_body([RECORD])),
        ("silence", "Maya's phone has been quiet", jp, ps.SILENCE, ps.silence_body(CID, mp.id, PUSH_AT - 62 * MIN))]:
    push = ps.make_push(SERVER_SEED, dev.id, ptype, PUSH_AT, body)
    ikm = rnd(f"push/{name}/ikm")
    sealed = ps.seal_push(push, dev.id, dev.dek_pub, ikm, dev.pq_pub)
    got = ps.open_push(sealed, dev.id, keymap(dev.all_keys()), SERVER_KEY, PUSH_AT + 30_000)
    assert len(sealed) == ps.PUSH_SEALED and got["type"] == ptype
    pushes.append(dict(name=name, description=desc, device=dev.label, device_id=dev.id.hex(), keys=dev.all_keys(),
                       type=ptype, sent_at=PUSH_AT, body=body.hex(), push=push.hex(), ikm=ikm.hex(),
                       sealed=sealed.hex(), now=PUSH_AT + 30_000))
assert ps.open_push(bytes.fromhex(pushes[1]["sealed"]), jp.id, keymap(jp.all_keys()), SERVER_KEY, PUSH_AT)["records"] \
    == [RECORD]
WAKE_PUSH, WAKE_SEALED = bytes.fromhex(pushes[0]["push"]), bytes.fromhex(pushes[0]["sealed"])
bad_pushes = []
for name, desc, sealed, dev, now in [
        ("other_server", "signed by a key that isn't this device's server",
         ps.seal_push(ps.make_push(NEW_SERVER_SEED, jp.id, ps.WAKE, PUSH_AT, b""), jp.id, jp.dek_pub,
                      rnd("push/bad/1")), jp, PUSH_AT),
        ("for_another_device", "sealed to Jordan's phone, but signed for Alex's",
         ps.seal_push(ps.make_push(SERVER_SEED, ap.id, ps.WAKE, PUSH_AT, b""), jp.id, jp.dek_pub,
                      rnd("push/bad/2")), jp, PUSH_AT),
        ("stale", "sent 10 minutes and 1 ms before the device's trusted time", WAKE_SEALED, jp,
         PUSH_AT + 10 * MIN + 1),
        ("wrong_size", "one byte short", WAKE_SEALED[:-1], jp, PUSH_AT),
        ("unknown_type", "type 9", ps.seal_push(ps.make_push(SERVER_SEED, jp.id, 9, PUSH_AT, b""), jp.id, jp.dek_pub,
                                               rnd("push/bad/3")), jp, PUSH_AT),
        ("wake_with_body", "a wake that carries bytes", ps.seal_push(
            ps.make_push(SERVER_SEED, jp.id, ps.WAKE, PUSH_AT, b"x"), jp.id, jp.dek_pub, rnd("push/bad/4")), jp,
         PUSH_AT)]:
    try:
        ps.open_push(sealed, dev.id, keymap(dev.all_keys()), SERVER_KEY, now)
        raise AssertionError(name)
    except ps.PushError:
        pass
    bad_pushes.append(dict(name=name, description=desc, device=dev.label, device_id=dev.id.hex(),
                           keys=dev.all_keys(), sealed=sealed.hex(), now=now))
CAPABILITY = rnd("relay/capability", 180)          # opaque to everyone but the relay
relay = dict(capability=CAPABILITY.hex(), sealed=WAKE_SEALED.hex(), sent_at=PUSH_AT, delivery=3,
             sig=ps.relay_sig(SERVER_SEED, CAPABILITY, WAKE_SEALED, PUSH_AT, 3).hex(),
             note="delivery 3 is a location push; the same signature fails for any other delivery type")
assert ps.relay_sig_ok(SERVER_KEY, CAPABILITY, WAKE_SEALED, PUSH_AT, 3, bytes.fromhex(relay["sig"]))
assert not ps.relay_sig_ok(SERVER_KEY, CAPABILITY, WAKE_SEALED, PUSH_AT, 1, bytes.fromhex(relay["sig"]))
push_vec = dict(server_key=SERVER_KEY.hex(), valid=pushes, invalid=bad_pushes, relay=relay)

# state hash (6.9): the bytes that are hashed, for the state after the whole main log
state_hash_vec = dict(log_seq=FINAL, state_bytes=lg.state_bytes(SF).hex(), state_hash=lg.state_hash(SF).hex())

# ======================= Ed25519 and X25519 edge cases (3.3, 3.5) ==========================
# A small, slow Ed25519 in affine coordinates, used only to build keys and signatures that
# no ordinary library will produce, and to state the expected verdict from the equation itself.
P, L = P25519, ED25519_L
ED_D = -121665 * pow(121666, -1, P) % P
SQRT_M1 = pow(2, (P - 1) // 4, P)
IDENT = (0, 1)


def ed_add(p1, p2):
    (x1, y1), (x2, y2) = p1, p2
    k = ED_D * x1 * x2 * y1 * y2 % P
    return ((x1 * y2 + x2 * y1) * pow(1 + k, -1, P) % P, (y1 * y2 + x1 * x2) * pow(1 - k, -1, P) % P)


def ed_mul(k, pt):
    acc = IDENT
    while k:
        if k & 1:
            acc = ed_add(acc, pt)
        pt = ed_add(pt, pt)
        k >>= 1
    return acc


def ed_decode(b, strict):
    """The point, or None. With strict=False a y of p or more is reduced first, as a lax library does."""
    y, sign = int.from_bytes(b, "little") & ((1 << 255) - 1), b[31] >> 7
    if y >= P:
        if strict:
            return None
        y -= P
    x2 = (y * y - 1) * pow(ED_D * y * y + 1, -1, P) % P
    x = pow(x2, (P + 3) // 8, P)
    if (x * x - x2) % P:
        x = x * SQRT_M1 % P
    if (x * x - x2) % P:
        return None
    return ((P - x) % P if x & 1 != sign else x, y)


def ed_encode(pt):
    return (pt[1] | ((pt[0] & 1) << 255)).to_bytes(32, "little")


BASE_PT = ed_decode((4 * pow(5, -1, P) % P).to_bytes(32, "little"), True)
T8 = ed_decode(bytes.fromhex("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05"), True)
SMALL = [ed_mul(i, T8) for i in range(8)]          # the eight small-order points; SMALL[0] is the identity
assert ed_mul(8, T8) == IDENT != ed_mul(4, T8) and ed_mul(L, BASE_PT) == IDENT
assert {ed_encode(t)[:31] + bytes([ed_encode(t)[31] & 0x7F]) for t in SMALL} \
    == {bytes.fromhex(h) for h in ("00" * 32, "01" + "00" * 31, "ec" + "ff" * 30 + "7f",
                                   "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
                                   "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a")}
T2 = SMALL[4]
assert T2 == (0, P - 1)


def order(pt):
    return next(m for m in (1, 2, 4, 8) if ed_mul(m, pt) == IDENT)


ED_SEED = rnd("ed25519/edge/seed")
_h = hashlib.sha512(ED_SEED).digest()
ED_A = int.from_bytes(bytes([_h[0] & 248]) + _h[1:31] + bytes([(_h[31] & 63) | 64]), "little")   # the clamped scalar
ED_PUB = ed_encode(ed_mul(ED_A, BASE_PT))
assert ED_PUB == ed25519_public(ED_SEED)


def k_of(r_enc, pub, msg):
    k = int.from_bytes(hashlib.sha512(r_enc + pub + msg).digest(), "little")
    return k % L, k


def find_msg(tag, r_enc, pub, want):
    """A message whose (k mod L, k) satisfies `want`."""
    for i in range(100_000):
        msg = f"kinfold ed25519 edge case: {tag} #{i}".encode()
        if want(*k_of(r_enc, pub, msg)):
            return msg
    raise AssertionError(tag)


def equation(pub, msg, sig, strict):
    """[S]B = R + [k]A with k reduced mod L: section 3.3 when strict, otherwise with none of its byte checks."""
    r_enc, s = sig[:32], int.from_bytes(sig[32:], "little")
    if strict and (s >= L or ed25519_key_invalid(pub) or ed25519_key_invalid(r_enc)):
        return False
    a_pt, r_pt = ed_decode(pub, strict), ed_decode(r_enc, strict)
    if a_pt is None or r_pt is None:
        return False
    return ed_mul(s, BASE_PT) == ed_add(r_pt, ed_mul(k_of(r_enc, pub, msg)[0], a_pt))


ed_cases = []


def ed_case(name, desc, pub, msg, r_enc, s, valid, lax, cofactored=None):
    """valid: the verdict section 3.3 requires. lax: what the bare equation gives without the byte checks,
    which is what some libraries return. cofactored: noted where multiplying by 8 would change the answer."""
    sig = r_enc + s.to_bytes(32, "little")
    assert equation(pub, msg, sig, True) == valid, name
    assert equation(pub, msg, sig, False) == lax, name
    assert verify_raw(pub, msg, sig) == valid, (name, "the reference's library disagrees")
    rec = dict(name=name, description=desc, pub=pub.hex(), msg=msg.hex(), sig=sig.hex(), valid=valid,
               without_byte_checks=lax)
    if cofactored is not None:
        rec["cofactored"] = cofactored
    ed_cases.append(rec)


def nonce_r(tag):
    r = int.from_bytes(rnd(f"ed25519/edge/r/{tag}", 64), "little") % L
    return r, ed_mul(r, BASE_PT)


# 1. an ordinary signature, and the same with S + L
msg = b"kinfold ed25519 edge case: ordinary"
r = int.from_bytes(hashlib.sha512(_h[32:] + msg).digest(), "little") % L          # RFC 8032's own nonce
r_enc = ed_encode(ed_mul(r, BASE_PT))
s_val = (r + k_of(r_enc, ED_PUB, msg)[0] * ED_A) % L
ed_case("ordinary", "a signature as RFC 8032 makes it", ED_PUB, msg, r_enc, s_val, True, True)
ed_case("s_not_reduced", "the same signature with L added to S (check 1)", ED_PUB, msg, r_enc, s_val + L, False, True)

# 2. small-order keys: with R = [r]B and S = r the equation holds whenever [k]A is the identity
for i, t in enumerate(SMALL):
    r, r_pt = nonce_r(f"small-key/{i}")
    pub, r_enc = ed_encode(t), ed_encode(r_pt)
    msg = find_msg(f"small-order key {i}", r_enc, pub, lambda k, _: k % order(t) == 0)
    ed_case(f"small_order_key_{i}", f"the key is a point of order {order(t)} (check 3)", pub, msg, r_enc, r, False,
            True)

# 3. keys in a second, non-canonical spelling (y of p or more, or x = 0 with the sign bit set)
for i, (pub, what) in enumerate([
        (bytes.fromhex("01" + "00" * 30 + "80"), "y = 1 with the sign bit set"),
        (bytes.fromhex("ec" + "ff" * 31), "y = p - 1 with the sign bit set"),
        (bytes.fromhex("ed" + "ff" * 30 + "7f"), "y = p"),
        (bytes.fromhex("ed" + "ff" * 31), "y = p with the sign bit set"),
        (bytes.fromhex("ee" + "ff" * 30 + "7f"), "y = p + 1"),
        (bytes.fromhex("ee" + "ff" * 31), "y = p + 1 with the sign bit set")]):
    t = ed_decode(pub, False)
    r, r_pt = nonce_r(f"noncanonical-key/{i}")
    r_enc = ed_encode(r_pt)
    msg = find_msg(f"non-canonical key {i}", r_enc, pub, lambda k, _: k % order(t) == 0)
    ed_case(f"noncanonical_key_{i}", f"the key is written as {what} (checks 2 and 3)", pub, msg, r_enc, r, False, True)

# 4. small-order and non-canonical R
r_enc = ed_encode(IDENT)
msg = b"kinfold ed25519 edge case: R is the identity"
ed_case("small_order_r_identity", "R is the identity and S = k*a (check 3)", ED_PUB, msg, r_enc,
        k_of(r_enc, ED_PUB, msg)[0] * ED_A % L, False, True)
r_enc = bytes.fromhex("ee" + "ff" * 30 + "7f")
msg = b"kinfold ed25519 edge case: R is the identity, written as y = p + 1"
ed_case("noncanonical_r", "R is the identity written as y = p + 1 (check 2)", ED_PUB, msg, r_enc,
        k_of(r_enc, ED_PUB, msg)[0] * ED_A % L, False, True)
MIXED8 = ed_encode(ed_add(ed_mul(ED_A, BASE_PT), T8))          # a key with a torsion part of order 8
for i in (1, 4):
    r_enc = ed_encode(SMALL[i])
    msg = find_msg(f"small-order R {i}", r_enc, MIXED8, lambda k, _: ed_add(SMALL[i], ed_mul(k % 8, T8)) == IDENT)
    ed_case(f"small_order_r_{i}", f"R is a point of order {order(SMALL[i])}; the key's torsion part cancels it "
            "(check 3)", MIXED8, msg, r_enc, k_of(r_enc, MIXED8, msg)[0] * ED_A % L, False, True)

# 5. mixed-order keys pass the byte checks, so the verdict is the equation's: no cofactor, k reduced mod L
MIXED2 = ed_encode(ed_add(ed_mul(ED_A, BASE_PT), T2))
for name, desc, pub, want, valid in [
        ("mixed_key_torsion_cancels", "key = [a]B + (a point of order 2); k mod L is even, so the torsion part drops "
         "out", MIXED2, lambda k, _: k % 2 == 0, True),
        ("mixed_key_torsion_remains", "the same key; k mod L is odd. A verifier that multiplies by the cofactor "
         "would accept this", MIXED2, lambda k, _: k % 2 == 1, False),
        ("mixed_key_k_reduced_first", "the same key; k mod L is even but the unreduced 512-bit k is odd. Accepting "
         "it shows k is reduced before it multiplies the key", MIXED2, lambda k, full: k % 2 == 0 and full % 2 == 1,
         True),
        ("mixed_key_k_reduced_first_reject", "the same key; k mod L is odd but the unreduced k is even", MIXED2,
         lambda k, full: k % 2 == 1 and full % 2 == 0, False),
        ("mixed_key_order_8_cancels", "key = [a]B + (a point of order 8); k mod L is a multiple of 8", MIXED8,
         lambda k, _: k % 8 == 0, True),
        ("mixed_key_order_8_remains", "the same key; k mod L is 4 mod 8", MIXED8, lambda k, _: k % 8 == 4, False)]:
    r, r_pt = nonce_r(name)
    r_enc = ed_encode(r_pt)
    msg = find_msg(name, r_enc, pub, want)
    ed_case(name, desc, pub, msg, r_enc, (r + k_of(r_enc, pub, msg)[0] * ED_A) % L, valid, valid, cofactored=True)
r, r_pt = nonce_r("mixed-r")
r_enc = ed_encode(ed_add(r_pt, T2))
msg = find_msg("mixed R and key", r_enc, MIXED2, lambda k, _: k % 2 == 1)
ed_case("mixed_key_and_r", "R and the key both carry the point of order 2, and k mod L is odd, so the two cancel",
        MIXED2, msg, r_enc, (r + k_of(r_enc, MIXED2, msg)[0] * ED_A) % L, True, True, cofactored=True)
not_on_curve = next(bytes([y]) + bytes(31) for y in range(2, 256) if ed_decode(bytes([y]) + bytes(31), True) is None)
ed_case("key_not_on_curve", "the key's y is on no curve point: it passes the byte checks, and nothing verifies "
        "under it", not_on_curve, b"kinfold ed25519 edge case: not on the curve", ed_encode(nonce_r("off")[1]), 1,
        False, False)
assert not ed25519_key_invalid(not_on_curve) and not ed25519_key_invalid(MIXED2)

ed_keys = [dict(pub=ed_encode(t).hex(), invalid=True, note=f"order {order(t)}") for t in SMALL]
ed_keys += [dict(pub=c["pub"], invalid=True, note="non-canonical") for c in ed_cases
            if c["name"].startswith("noncanonical_key")]
ed_keys += [dict(pub=ED_PUB.hex(), invalid=False, note="an ordinary key"),
            dict(pub=MIXED2.hex(), invalid=False, note="mixed order: not caught by the byte checks, and allowed"),
            dict(pub=not_on_curve.hex(), invalid=False, note="not on the curve: no separate check (3.3)")]
for k in ed_keys:
    assert ed25519_key_invalid(bytes.fromhex(k["pub"])) == k["invalid"]

x_good = x25519_public(rnd("x25519/edge/sk"))
x_keys = [dict(pub=h, invalid=True, note=n) for h, n in [
    ("00" * 32, "0: low order"), ("01" + "00" * 31, "1: low order"),
    ("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800", "low order"),
    ("5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157", "low order"),
    ("ec" + "ff" * 30 + "7f", "p - 1: low order"),
    ("ed" + "ff" * 30 + "7f", "p: not below p"), ("ee" + "ff" * 30 + "7f", "p + 1: not below p"),
    ("ff" * 31 + "7f", "2^255 - 1: not below p"),
    ((x_good[:31] + bytes([x_good[31] | 0x80])).hex(), "an ordinary key with the top bit set")]]
x_keys.append(dict(pub=x_good.hex(), invalid=False, note="an ordinary key"))
for k in x_keys:
    assert x25519_key_invalid(bytes.fromhex(k["pub"])) == k["invalid"], k

# primitives
prims = dict(
    label_prefix=LABEL_PREFIX,
    H=[dict(label="kinfold/v0/test", data="616263", out=H("test", b"abc").hex())],
    kdf=[dict(label="kinfold/v0/test", ikm=bytes(range(32)).hex(), length=42, out=kdf(bytes(range(32)), "test",
                                                                                         42).hex())],
    sign=[dict(label="kinfold/v0/test", seed=J.ik.hex(), data="616263", sig=sign(J.ik, "test", b"abc").hex())],
    b64u=[dict(bytes="", text=""), dict(bytes="fb", text="-w"), dict(bytes="fbff", text="-_8"),
          dict(bytes="fbffbf", text="-_-_")])

# RFC 9180: check our HPKE against every encryption in the official case for this suite
# --- the secrets a device keeps from a welcome or refresh (8.5) ----------------------------------------------
SEC = [b64u(B.secrets[e]) for e in sorted(B.secrets)]
assert len(SEC) == 3                            # the main log ends in epoch 2
NOT_A_SECRET = b64u(rnd("welcome/not-a-secret", 32))


def welcome_case(name, desc, payload, seq=FINAL):
    payload = {**payload, "head": b64u(HEADF)}
    state = {FINAL: SF, BASE: S13}[seq]
    got = ev.epoch_secrets_from(ev.parse_payload(json.dumps(payload).encode()), state)
    rec = dict(name=name, description=desc, log_seq=seq, payload=payload)
    if got is None:
        rec["head_unknown"] = True
    else:
        assert all(B.secrets[e] == x for e, x in got.items())
        rec["keeps"] = sorted(got)
    return rec


welcomes = [
    welcome_case("every_epoch", "a welcome with every secret from epoch 0, `first` left out",
                 {"t": "welcome", "epochs": SEC}),
    welcome_case("first_zero", "the same with `first` written out", {"t": "welcome", "first": 0, "epochs": SEC}),
    welcome_case("later_run", "a refresh that starts at epoch 1", {"t": "refresh", "first": 1, "epochs": SEC[1:]}),
    welcome_case("shifted", "every secret one place off, so none matches its commitment",
                 {"t": "refresh", "first": 1, "epochs": SEC}),
    welcome_case("past_the_log", "a run that goes past the log's last epoch: the item with no commitment is dropped",
                 {"t": "refresh", "first": 2, "epochs": [SEC[2], NOT_A_SECRET]}),
    welcome_case("one_wrong", "a secret that doesn't match its commitment is dropped and the others kept",
                 {"t": "welcome", "epochs": [SEC[0], NOT_A_SECRET, SEC[2]]}),
    welcome_case("short_secret", "a 31-byte item is dropped and the others kept",
                 {"t": "welcome", "epochs": [b64u(B.secrets[0][:31]), SEC[1], SEC[2]]}),
    welcome_case("not_strings", "items that aren't strings are dropped and the others kept",
                 {"t": "refresh", "epochs": [None, 7, SEC[2]]}),
    welcome_case("first_negative", "a negative `first` gives nothing, though the items after the first would match",
                 {"t": "refresh", "first": -1, "epochs": [NOT_A_SECRET] + SEC}),
    welcome_case("first_a_string", "a `first` that is a string gives nothing", {"t": "refresh", "first": "1",
                                                                               "epochs": SEC[1:]}),
    welcome_case("first_true", "`true` isn't a number either", {"t": "refresh", "first": True, "epochs": SEC[1:]}),
    welcome_case("first_null", "nor is `null`: only a `first` left out means 0", {"t": "refresh", "first": None,
                                                                                 "epochs": SEC}),
    welcome_case("first_at_the_top", "the largest `first` a payload can carry: no epoch is there",
                 {"t": "refresh", "first": 2 ** 53 - 1, "epochs": SEC[:1]}),
    welcome_case("epochs_not_an_array", "`epochs` that isn't an array gives nothing",
                 {"t": "welcome", "epochs": SEC[0]}),
    welcome_case("head_unknown", "a head this device hasn't verified: it verifies the log up to it, then looks again",
                 {"t": "welcome", "epochs": SEC}, seq=BASE),
]
no_head = dict(name="no_head", description="a welcome without `head` gives nothing", log_seq=FINAL,
               payload={"t": "welcome", "epochs": SEC})
assert ev.epoch_secrets_from(no_head["payload"], SF) == {}
welcomes.append({**no_head, "keeps": []})
assert [len(c.get("keeps", ())) for c in welcomes] == [3, 3, 2, 0, 1, 2, 2, 1, 0, 0, 0, 0, 0, 0, 0, 0]

rfc = json.load(open(sys.argv[2]))
case_ = next(c for c in rfc if c["mode"] == 0 and c["kem_id"] == 0x20 and c["kdf_id"] == 1 and c["aead_id"] == 2)
X = {k: bytes.fromhex(v) for k, v in case_.items() if isinstance(v, str)}
enc_, ss_, key_, nonce_ = hpke_setup_sender(X["pkRm"], X["info"], X["ikmE"])
assert (enc_, ss_, key_, nonce_) == (X["enc"], X["shared_secret"], X["key"], X["base_nonce"])
for i, e in enumerate(case_["encryptions"]):
    n = bytes(a ^ b for a, b in zip(nonce_, i.to_bytes(12, "big")))
    assert aead_seal(key_, n, bytes.fromhex(e["pt"]), bytes.fromhex(e["aad"])).hex() == e["ct"]
assert hpke_open(X["enc"], X["skRm"], X["info"], bytes.fromhex(case_["encryptions"][0]["aad"]),
                 bytes.fromhex(case_["encryptions"][0]["ct"])) == bytes.fromhex(case_["encryptions"][0]["pt"])
hpke_vec = {k: case_[k] for k in ("mode", "kem_id", "kdf_id", "aead_id", "info", "ikmE", "pkEm", "skEm", "ikmR",
                                  "pkRm", "skRm", "enc", "shared_secret", "key", "base_nonce")}
hpke_vec["encryptions"] = case_["encryptions"][:2]
hpke_vec["source"] = ("RFC 9180 test vectors (github.com/cfrg/draft-irtf-cfrg-hpke, test-vectors.json): mode 0, "
                      "KEM 0x0020, KDF 0x0001, AEAD 0x0002; first 2 of 257 encryptions")

# ======================= post-quantum (suite 0x0002) ==============================
# A circle of its own (3.5, 4.4, 4.6, 6.4, 7.5, 7.6, 10.3, 16.7): founded on a phone with an X-Wing key, locked,
# opened to an older browser and phone, mixed, then locked again once every device has an X-Wing key.
QN = Person("nora", [("phone", 1, True), ("tablet", 2, True), ("web", 3), ("recovery", 5)])
QT = Person("theo", [("phone", 1, True)])
QL = Person("lena", [("phone", 1)])
qnp, qnt, qnw, qnr = (QN.dev[n] for n in ("phone", "tablet", "web", "recovery"))
qtp, qlp = QT.dev["phone"], QL.dev["phone"]
QB = LogBuilder()
QB.secrets = {0: rnd("pq/epoch/0")}
hdr, f = QB.head(lg.GENESIS, qnp, T0)
pt = lg.enc_genesis_details("Ahmadi family")
raw = lg.build_entry(qnp.dsk, hdr, qnp.cert + vec16(b"") + qnp.bundle + lg.epoch_commit(0, QB.secrets[0])
                     + QB.details(hdr, f, pt))
QB.commit("Nora founds the circle on a phone with an X-Wing key (epoch 0)", qnp, raw, "accepted", details_pt=pt)
QCID = QB.state.circle_id
simple(QB, lg.SET_OPTIONS, qnp, u32(lg.OPT_PQ_ONLY), "Nora's phone sets bit 3, since every device has an X-Wing "
       "key: a rekey is now pending")
assert QB.state.rekey_pending
epoch_entry(QB, lg.REKEY, qnp, "Nora's phone rekeys (epoch 1): a secret that never travelled under X25519", None,
            [qnp], tag="/pq")
add_device(QB, qnp, qnt, "Nora adds her tablet, which has an X-Wing key")
add_member(QB, qnp, qtp, rnd("pq/invite/theo", 16), 1, ADULT_TERMS, "Nora adds Theo, an adult admin whose phone has "
           "an X-Wing key")
QLOCKED = QB.fork()
simple(QB, lg.SET_OPTIONS, qnp, u32(lg.OPT_WEB), "Nora clears bit 3, to admit devices without X-Wing keys, and "
       "allows web devices; everyone is told (6.8)")
add_device(QB, qnp, qnw, "Nora adds a browser that has no X-Wing key")
add_member(QB, qnp, qlp, rnd("pq/invite/lena", 16), 0, ADULT_TERMS, "Nora adds Lena, whose phone has no X-Wing key")
QOPEN = QB.fork()
epoch_entry(QB, lg.REKEY, qtp, "Theo's phone rekeys (epoch 2): X-Wing wraps to the devices with X-Wing keys, "
            "X25519 wraps to the browser and Lena's phone", None, [qnp, qnt, qtp, qnw, qlp], tag="/pq")
QMIXED = QB.state.seq
QLOGS = {QMIXED: (QB.fork().state, QB.state.head)}
qlp.new_key(T0 + DAY, pq=True)
simple(QB, lg.UPDATE_KEY, qlp, qlp.bundle, "Lena's phone gains an X-Wing key and publishes it at once",
       created_at=T0 + DAY)
QLENA = QB.fork()
epoch_entry(QB, lg.REMOVE_DEVICE, qnp, "Nora removes the browser (epoch 3): every device left has an X-Wing key, so "
            "every wrap is X-Wing", qnw.id, [qnp, qnt, qtp, qlp], tag="/pq")
simple(QB, lg.SET_OPTIONS, qtp, u32(lg.OPT_PQ_ONLY), "Theo sets bit 3 again, since every device has an X-Wing key (his "
       "phone wouldn't by itself, less than a day after Nora cleared it); a rekey is pending")
epoch_entry(QB, lg.REKEY, qnp, "Nora's phone rekeys (epoch 4)", None, [qnp, qnt, qtp, qlp], tag="/pq")
simple(QB, lg.ADD_RECOVERY, qnp, qnr.cert, "Nora adds a recovery device, which has no bundle")
QRECOVERY = QB.fork()
epoch_entry(QB, lg.REMOVE_DEVICE, qnp, "Nora's phone removes her tablet (epoch 5)", qnt.id, [qnp, qtp, qlp], tag="/pq")
QFINAL = QB.state.seq
QEND = QB.fork()                              # the log through entry QFINAL, for the cases built on it
QLOGS[QFINAL] = (QEND.state, QEND.state.head)
assert QB.state.options & lg.OPT_PQ_ONLY and all(d.pq for d in QB.state.receiving_devices())
QLENA_SEQ = QMIXED + 1
QLOGS[QLENA_SEQ] = (QLENA.state, QLENA.state.head)
assert (QB.state.device(qlp.id).pq_seq, QB.state.device(qlp.id).pq_at) == (QLENA_SEQ, T0 + DAY)
assert (QB.state.device(qnp.id).pq_seq, QB.state.device(qnp.id).pq_at) == (0, T0)
QLOGS[QRECOVERY.state.seq] = (QRECOVERY.state, QRECOVERY.state.head)
QTABLET_FIRST = QRECOVERY.state.device(qnt.id)
# pq_seq and pq_at count from the entry that last added the device, never from an earlier time in the circle (6.1).
add_device(QB, qnp, qnt, "Nora adds her tablet again, with the bundle it had: its pq_seq and pq_at are this entry's, "
           "not those of entry 3, which first added it")
QREADDED = QB.state.seq
QLOGS[QREADDED] = (QB.fork().state, QB.state.head)
QTABLET_AT = QB.state.device(qnt.id).pq_at
assert (QTABLET_FIRST.pq_seq, QB.state.device(qnt.id).pq_seq) == (3, QREADDED) and QTABLET_AT > QTABLET_FIRST.pq_at
assert QB.state.options & lg.OPT_PQ_ONLY and all(d.pq for d in QB.state.receiving_devices())

PRETEND_PQ_SEED = rnd("pq/pretend-seed")
PRETEND_PQ = xwing_public(PRETEND_PQ_SEED)
PQ_SEEDS[PRETEND_PQ] = PRETEND_PQ_SEED
q_cases = []


def q_case(name, desc, base, fn):
    b = base.fork()
    fn(b)
    rec = dict(name=name, description=desc, base_seq=base.state.seq, entries=b.records)
    added = {str(k): v.hex() for k, v in b.secrets.items() if k not in QB.secrets and k <= b.state.epoch}
    if added:
        rec["new_epoch_secrets"] = added
    q_cases.append(rec)


def mlkem_value(pub: bytes, i: int, v: int) -> bytes:
    """pub with its i-th twelve-bit ML-KEM value set to v (3.5)."""
    b = bytearray(pub)
    k = 3 * (i // 2)
    if i % 2 == 0:
        b[k], b[k + 1] = v & 0xFF, (b[k + 1] & 0xF0) | (v >> 8)
    else:
        b[k + 1], b[k + 2] = (b[k + 1] & 0x0F) | ((v & 0x0F) << 4), v >> 4
    return bytes(b)


def pq_bundle(b, dev, pq_pub, tag):
    """A bundle for dev with a new X25519 key and the given X-Wing key, current at the builder's next entry."""
    return idn.make_bundle(dev.dsk, dev.person.acc, x25519_public(rnd(tag)), b.clock, b.clock + 14 * DAY,
                           pq_pub=pq_pub)


QOLD = Device(QN, "old-tablet", 2)            # a tablet without an X-Wing key, never in the main circle
q_case("pq_required_device", "while bit 3 is set, a device without an X-Wing key can't be added", QLOCKED,
       lambda b: add_device(b, qnp, QOLD, "Nora adds a tablet that has no X-Wing key", "fatal", "pq_required"))
q_case("pq_required_member", "while bit 3 is set, a member whose phone has no X-Wing key can't be added", QLOCKED,
       lambda b: add_member(b, qnp, qlp, rnd("pq/invite/lena-early", 16), 0, ADULT_TERMS, "Nora adds Lena, whose "
                            "phone has no X-Wing key", "fatal", "pq_required", bundle=qlp.bundles[0]))
q_case("ratchet", "a device that had an X-Wing key publishes a bundle without one", QLOCKED,
       lambda b: simple(b, lg.UPDATE_KEY, qnt, pq_bundle(b, qnt, b"", "pq/ratchet/dek"),
                        "Nora's tablet publishes a bundle with no X-Wing key", "fatal", "bad_bundle"))
q_case("ratchet_unlocked", "the ratchet holds in a circle without bit 3 too", QOPEN,
       lambda b: simple(b, lg.UPDATE_KEY, qtp, pq_bundle(b, qtp, b"", "pq/ratchet2/dek"),
                        "Theo's phone publishes a bundle with no X-Wing key", "fatal", "bad_bundle"))
q_case("invalid_xwing_key", "an X-Wing key with an ML-KEM value of 3,329", QLOCKED,
       lambda b: simple(b, lg.UPDATE_KEY, qnt, pq_bundle(b, qnt, mlkem_value(qnt.pq_pub, 0, 3329), "pq/bad1/dek"),
                        "Nora's tablet publishes an X-Wing key whose first ML-KEM value is 3,329", "fatal",
                        "bad_bundle"))
q_case("invalid_xwing_x25519_half", "an X-Wing key whose X25519 half is a low-order point", QOPEN,
       lambda b: simple(b, lg.UPDATE_KEY, qnt, pq_bundle(b, qnt, qnt.pq_pub[:1184] + bytes(32), "pq/bad2/dek"),
                        "Nora's tablet publishes an X-Wing key whose X25519 half is zero", "fatal", "bad_bundle"))
q_case("xwing_key_edge", "an X-Wing key with an ML-KEM value of 3,328, the highest allowed", QOPEN,
       lambda b: simple(b, lg.UPDATE_KEY, qnt, pq_bundle(b, qnt, mlkem_value(qnt.pq_pub, 1, 3328), "pq/edge/dek"),
                        "Nora's tablet publishes an X-Wing key whose second ML-KEM value is 3,328"))
q_case("lock_too_early", "bit 3 while some device has no X-Wing key", QOPEN,
       lambda b: simple(b, lg.SET_OPTIONS, qnp, u32(lg.OPT_WEB | lg.OPT_PQ_ONLY), "Nora sets bit 3 while the "
                        "browser and Lena's phone have no X-Wing key", "fatal", "bad_options"))
q_case("lock_kept", "SET_OPTIONS that keeps bit 3 set starts no rekey", QLOCKED,
       lambda b: simple(b, lg.SET_OPTIONS, qnp, u32(lg.OPT_PQ_ONLY | lg.OPT_WEB), "Nora allows web devices and "
                        "keeps bit 3"))
QSTATE_KEPT = q_cases[-1]["entries"][-1]["state_after"]
assert QSTATE_KEPT["rekey_pending"] is False
X1, X2 = idn.SUITE, idn.SUITE_XWING
q_case("rekey_classical_to_xwing_device", "an X25519 wrap to a device with an X-Wing key, from one with an X-Wing key",
       QOPEN, lambda b: bad_rekey(b, "Theo's phone rekeys with an X25519 wrap to Nora's phone",
                                  [(qnp, qnp.keyset(), X1), (qnt, qnt.keyset(), X2), (qtp, qtp.keyset(), X2),
                                   (qnw, qnw.keyset(), X1), (qlp, qlp.keyset(0), X1)], author=qtp))
q_case("rekey_xwing_to_classical_device", "an X-Wing wrap to a device without an X-Wing key", QOPEN,
       lambda b: bad_rekey(b, "Theo's phone rekeys with an X-Wing wrap, under Lena's key ID, to her phone",
                           [(qnp, qnp.keyset(), X2), (qnt, qnt.keyset(), X2), (qtp, qtp.keyset(), X2),
                            (qnw, qnw.keyset(), X1), (qlp, Keyset(qlp.deks[0][1], PRETEND_PQ), X2)], author=qtp,
                           hook=lambda ws: [(w[0], qlp.keyset(0).key_id, w[2], w[3]) if w[0] == qlp.id else w
                                            for w in ws]))
q_case("rekey_short_xwing_body", "an X-Wing wrap a byte short", QOPEN,
       lambda b: bad_rekey(b, "Theo's phone rekeys with Nora's X-Wing wrap a byte short",
                           [(qnp, qnp.keyset(), X2), (qnt, qnt.keyset(), X2), (qtp, qtp.keyset(), X2),
                            (qnw, qnw.keyset(), X1), (qlp, qlp.keyset(0), X1)], author=qtp,
                           hook=lambda ws: [(w[0], w[1], w[2], w[3][:-1]) if w[0] == qnp.id else w for w in ws]))
q_case("rekey_unknown_suite", "a wrap of a suite this version doesn't define", QOPEN,
       lambda b: bad_rekey(b, "Theo's phone rekeys with suite 3 on Lena's wrap",
                           [(qnp, qnp.keyset(), X2), (qnt, qnt.keyset(), X2), (qtp, qtp.keyset(), X2),
                            (qnw, qnw.keyset(), X1), (qlp, qlp.keyset(0), X1)], author=qtp,
                           hook=lambda ws: [(w[0], w[1], 3, w[3]) if w[0] == qlp.id else w for w in ws]))
q_case("malformed_wrap_list", "a wrap list that ends inside a wrap", QOPEN,
       lambda b: (lambda hdr_f: b.commit(
           "Theo's phone rekeys with a wrap list cut short", qtp,
           lg.build_entry(qtp.dsk, hdr_f[0], lg.epoch_commit(3, rnd("pq/cut")) + vec32(bytes(16 + 8) + u16(1) + u16(80)
                                                                                        + bytes(79))),
           "fatal", "malformed"))(b.head(lg.REKEY, qtp)))


def clear_lock(b, options=0):
    """Nora's phone clears bit 3, leaving `options`."""
    allows = " and allows Home Assistant installs" if options & lg.OPT_HOME_ASSISTANT else ""
    simple(b, lg.SET_OPTIONS, qnp, u32(options), f"Nora clears bit 3{allows}; everyone is told (6.8)")


q_case("lock_with_recovery", "bit 3 may be set while a recovery device, which has no bundle, is in the circle",
       QRECOVERY,
       lambda b: (clear_lock(b), simple(b, lg.SET_OPTIONS, qtp, u32(lg.OPT_PQ_ONLY), "Theo's phone sets bit 3 again; "
                                        "a rekey is pending")))
QHA = Device(QN, "ha", idn.HOME_ASSISTANT)    # a Home Assistant install without an X-Wing key
QHA_PQ = Device(QN, "ha-pq", idn.HOME_ASSISTANT, pq=True)     # and one with an X-Wing key
q_case("lock_with_home_assistant", "bit 3 while a Home Assistant install has no X-Wing key", QRECOVERY,
       lambda b: (clear_lock(b, lg.OPT_HOME_ASSISTANT),
                  add_device(b, qnp, QHA, "Nora adds a Home Assistant install that has no X-Wing key"),
                  simple(b, lg.SET_OPTIONS, qnp, u32(lg.OPT_HOME_ASSISTANT | lg.OPT_PQ_ONLY), "Nora sets bit 3 again",
                         "fatal", "bad_options")))
q_case("lock_with_home_assistant_xwing", "bit 3 while a Home Assistant install has an X-Wing key: every device has "
       "one, so the bit is set", QRECOVERY,
       lambda b: (clear_lock(b, lg.OPT_HOME_ASSISTANT),
                  add_device(b, qnp, QHA_PQ, "Nora adds a Home Assistant install that has an X-Wing key"),
                  simple(b, lg.SET_OPTIONS, qnp, u32(lg.OPT_HOME_ASSISTANT | lg.OPT_PQ_ONLY), "Nora sets bit 3 again; "
                         "a rekey is pending")))
assert q_cases[-1]["entries"][-1]["state_after"]["rekey_pending"] is True
q_case("pq_required_home_assistant", "while bit 3 is set, a Home Assistant install without an X-Wing key can't be "
       "added", QRECOVERY,
       lambda b: (simple(b, lg.SET_OPTIONS, qnp, u32(lg.OPT_PQ_ONLY | lg.OPT_HOME_ASSISTANT), "Nora allows Home "
                         "Assistant installs and keeps bit 3"),
                  add_device(b, qnp, QHA, "Nora adds a Home Assistant install that has no X-Wing key", "fatal",
                             "pq_required")))
# pq_pub is a vec16, so a key of the wrong length parses (step 4) and is refused with the bundle (step 9). Both
# devices had no X-Wing key, so neither entry would break a rule if the key were read as none.
q_case("xwing_key_short", "an X-Wing key of 1,215 bytes in UPDATE_KEY, from a phone that had none", QOPEN,
       lambda b: simple(b, lg.UPDATE_KEY, qlp, pq_bundle(b, qlp, qnt.pq_pub[:-1], "pq/short/dek"),
                        "Lena's phone publishes an X-Wing key a byte short", "fatal", "bad_bundle"))
q_case("xwing_key_long", "an X-Wing key of 1,217 bytes in ADD_DEVICE, while bit 3 is clear", QOPEN,
       lambda b: add_device(b, qnp, QOLD, "Nora adds a tablet whose X-Wing key is a byte long", "fatal", "bad_bundle",
                            bundle=pq_bundle(b, QOLD, qnt.pq_pub + b"\0", "pq/long/dek")))
# The same for a device added again without an X-Wing key: it counts from the entry that then gives it one (6.1).
QREADD_PQ = xwing_public(rnd("pq/readd/pq-seed"))
q_case("readded_without_xwing", "Nora's tablet, removed in entry 14, added again without an X-Wing key, which it then "
       "publishes: its pq_seq is that UPDATE_KEY's", QEND,
       lambda b: (clear_lock(b),
                  add_device(b, qnp, qnt, "Nora adds her tablet again, with a bundle that has no X-Wing key",
                             bundle=pq_bundle(b, qnt, b"", "pq/readd/dek/0")),
                  simple(b, lg.UPDATE_KEY, qnt, pq_bundle(b, qnt, QREADD_PQ, "pq/readd/dek/1"),
                         "Nora's tablet publishes an X-Wing key")))

# More of the public rules in a circle with X-Wing keys (6.1, 6.3, 6.4, 16.7): what each kind of author may write
# there, and which reason an entry gets when it breaks two rules at once. The devices below are only in these
# cases. Each writes an entry or gets a wrap, so they are among the identities.
QTAB2 = QN.add("tablet2", 2, pq=True)         # a second tablet of Nora's, which renews its X-Wing key twice
QTAB2.new_key(T0 + 50 * MIN, pq=True)
QTAB2.new_key(T0 + 70 * MIN, pq=True)
QWEB2 = QN.add("web2", 3, pq=True)            # a browser with an X-Wing key
QWEB2.new_key(T0 + 70 * MIN, pq=True)
QLTAB, QLTAB2 = QL.add("tablet", 2), QL.add("tablet2", 2, pq=True)        # Lena's: without an X-Wing key, and with


def q_renew(b):
    add_device(b, qnp, QTAB2, "Nora adds a second tablet, which has an X-Wing key", bundle=QTAB2.bundles[0])
    added = b.state.device(QTAB2.id)
    simple(b, lg.UPDATE_KEY, QTAB2, QTAB2.bundles[1], "The tablet publishes a new X-Wing key")
    epoch_entry(b, lg.REKEY, qtp, "Theo's phone rekeys (epoch 2), with an X-Wing wrap to the tablet's new key", None,
                [qnp, qnt, qtp, QTAB2], tag="/pq")
    simple(b, lg.UPDATE_KEY, QTAB2, QTAB2.bundles[2], "The tablet publishes a third X-Wing key")
    now = b.state.device(QTAB2.id)
    assert (now.pq_seq, now.pq_at) == (added.pq_seq, added.pq_at) == (5, T0 + 50 * MIN)
    assert now.bundle.key_id == QTAB2.keyset(2).key_id != added.bundle.key_id


q_case("renew_xwing_key", "a device with an X-Wing key publishes new ones: its pq_seq and pq_at stay those of the "
       "entry that added it", QLOCKED, q_renew)


def q_old_key(b):
    add_device(b, qnp, QTAB2, "Nora adds a second tablet, which has an X-Wing key", bundle=QTAB2.bundles[0])
    simple(b, lg.UPDATE_KEY, QTAB2, QTAB2.bundles[1], "The tablet publishes a new X-Wing key")
    bad_rekey(b, "Theo's phone rekeys with an X-Wing wrap to the key the tablet had before",
              [(d, b.keys(d), X2) for d in (qnp, qnt, qtp)] + [(QTAB2, QTAB2.keyset(0), X2)], author=qtp)


q_case("rekey_old_xwing_key", "a wrap to the X-Wing key a device had before it published a new one", QLOCKED, q_old_key)


def q_lock_while_pending(b):
    clear_lock(b)
    simple(b, lg.SET_OPTIONS, qtp, u32(lg.OPT_PQ_ONLY), "Theo sets bit 3 again; a rekey is pending")
    simple(b, lg.SET_OPTIONS, qnp, u32(lg.OPT_PQ_ONLY | lg.OPT_WEB), "Nora allows web devices and keeps bit 3, while "
           "the rekey is still pending")
    add_device(b, qnp, QTAB2, "Nora adds a tablet with an X-Wing key while the rekey is pending",
               bundle=QTAB2.bundles[0])
    add_device(b, qnp, QOLD, "Nora adds a tablet without an X-Wing key while the rekey is pending", "fatal",
               "pq_required")
    simple(b, lg.SET_OPTIONS, qtp, u32(lg.OPT_WEB), "Theo clears bit 3 while the rekey is pending: it stays pending")
    assert b.state.rekey_pending and not b.state.options & lg.OPT_PQ_ONLY
    simple(b, lg.SET_OPTIONS, qtp, u32(lg.OPT_PQ_ONLY | lg.OPT_WEB), "Theo sets bit 3 again")
    epoch_entry(b, lg.REKEY, qnp, "Nora's phone rekeys (epoch 5)", None, [qnp, qnt, qtp, qlp, QTAB2], tag="/pq")
    assert not b.state.rekey_pending and b.state.options == lg.OPT_PQ_ONLY | lg.OPT_WEB


q_case("lock_while_pending", "bit 3 set, kept, cleared and set while a rekey is pending", QRECOVERY,
       q_lock_while_pending)


def q_readded_member(b):
    epoch_entry(b, lg.REMOVE_MEMBER, qnp, "Nora removes Theo (epoch 5)", QT.acc, [qnp, qnt, qlp], tag="/pq")
    add_member(b, qnp, qtp, rnd("pq/invite/theo-again", 16), 1, ADULT_TERMS, "Nora adds Theo again, with the phone "
               "and the bundle he had", bundle=qtp.bundles[0])
    again = b.state.device(qtp.id)
    assert (again.pq_seq, again.pq_at) == (b.state.seq, b.clock) and QRECOVERY.state.device(qtp.id).pq_seq == 4


q_case("readded_member", "a member removed and added again: his phone's pq_seq and pq_at are the new entry's, not "
       "those of entry 4, which first added him", QRECOVERY, q_readded_member)


def q_web_with_xwing(b):
    simple(b, lg.SET_OPTIONS, qnp, u32(lg.OPT_PQ_ONLY | lg.OPT_WEB), "Nora allows web devices and keeps bit 3")
    add_device(b, qnp, QWEB2, "Nora adds a browser that has an X-Wing key", bundle=QWEB2.bundles[0])
    epoch_entry(b, lg.REKEY, qtp, "Theo's phone rekeys (epoch 2), with an X-Wing wrap to the browser", None,
                [qnp, qnt, qtp, QWEB2], tag="/pq")
    simple(b, lg.UPDATE_KEY, QWEB2, pq_bundle(b, QWEB2, b"", "pq/web2/dek"), "The browser publishes a bundle with no "
           "X-Wing key", "fatal", "bad_bundle")
    simple(b, lg.UPDATE_KEY, QWEB2, QWEB2.bundles[1], "The browser publishes a new X-Wing key")
    simple(b, lg.SET_OPTIONS, QWEB2, u32(lg.OPT_WEB), "The browser clears bit 3", "fatal", "kind_not_allowed")


q_case("web_with_xwing", "a browser with an X-Wing key while bit 3 is set: it gets an X-Wing wrap and renews its "
       "key, and can neither drop the key nor clear the bit", QLOCKED, q_web_with_xwing)


def q_recovery_adds_locked(b):
    add_device(b, qnr, QOLD, "Nora's recovery device adds a tablet without an X-Wing key while bit 3 is set", "fatal",
               "pq_required")
    add_device(b, qnr, QTAB2, "Nora's recovery device adds a tablet with an X-Wing key", bundle=QTAB2.bundles[0])


q_case("recovery_adds_under_lock", "a recovery device adding devices while bit 3 is set: only one with an X-Wing key",
       QRECOVERY, q_recovery_adds_locked)


def q_recovery_adds_unlocked(b):
    clear_lock(b)
    add_device(b, qnr, QOLD, "Nora's recovery device adds a tablet without an X-Wing key while bit 3 is clear")
    simple(b, lg.SET_OPTIONS, qtp, u32(lg.OPT_PQ_ONLY), "Theo sets bit 3 while that tablet is in the circle", "fatal",
           "bad_options")


q_case("recovery_adds_unlocked", "a recovery device adding a device without an X-Wing key while bit 3 is clear, "
       "after which the bit can't be set", QRECOVERY, q_recovery_adds_unlocked)


def q_non_admin_locked(b):
    simple(b, lg.SET_OPTIONS, qlp, u32(0), "Lena, who isn't an admin, clears bit 3", "fatal", "not_admin")
    add_device(b, qlp, QLTAB, "Lena adds a tablet without an X-Wing key while bit 3 is set", "fatal", "pq_required")
    add_device(b, qlp, QLTAB2, "Lena adds a tablet with an X-Wing key while bit 3 is set")
    simple(b, lg.UPDATE_KEY, QLTAB2, pq_bundle(b, QLTAB2, b"", "pq/lena-tablet2/dek"), "Lena's tablet publishes a "
           "bundle with no X-Wing key", "fatal", "bad_bundle")


q_case("non_admin_under_lock", "what a member who isn't an admin can write while bit 3 is set", QRECOVERY,
       q_non_admin_locked)


def q_non_admin_unlocked(b):
    clear_lock(b)
    add_device(b, qlp, QLTAB, "Lena, who isn't an admin, adds a tablet without an X-Wing key once an admin has "
               "cleared bit 3")
    simple(b, lg.SET_OPTIONS, qlp, u32(lg.OPT_PQ_ONLY), "Lena sets bit 3", "fatal", "not_admin")


q_case("non_admin_unlocked", "what a member who isn't an admin can write while bit 3 is clear", QRECOVERY,
       q_non_admin_unlocked)


def q_lock_with_other_bits(b):
    no = ("fatal", "bad_options")
    simple(b, lg.SET_OPTIONS, qnp, u32(lg.OPT_PQ_ONLY | 16), "Nora keeps bit 3 and sets bit 4, which isn't defined",
           *no)
    simple(b, lg.SET_OPTIONS, qnp, u32(lg.OPT_PQ_ONLY | lg.OPT_RETIRED_HOME_ASSISTANT), "Nora keeps bit 3 and sets "
           "bit 1, which is retired", *no)
    simple(b, lg.SET_OPTIONS, qnp, u32(lg.OPT_PQ_ONLY | 1 << 31), "Nora keeps bit 3 and sets bit 31", *no)


q_case("lock_with_other_bits", "bit 3 beside bits that aren't defined", QRECOVERY, q_lock_with_other_bits)


# A recovery device adds a device and writes nothing else (6.3): no removal and no rekey, with bit 3 set or clear.
# Whoever holds a kit takes a device out, or chooses an epoch's secret, only from a device they first add with it,
# which everyone is told about (6.8).
def q_recovery_removes_last_phone(b):
    no = ("fatal", "kind_not_allowed")
    epoch_entry(b, lg.REMOVE_DEVICE, qnp, "Nora's phone removes her tablet (epoch 5)", qnt.id, [qnp, qtp, qlp],
                tag="/pq")
    epoch_entry(b, lg.REMOVE_DEVICE, qnr, "Nora's recovery device removes her phone, the last device of hers that "
                "receives, and starts epoch 6 with a secret that whoever holds the kit chose", qnp.id, [qtp, qlp], *no,
                tag="/pq")
    pending_removal(b, lg.REMOVE_DEVICE, qnr, "Nora's recovery device removes itself", qnr.id, *no)
    assert b.state.epoch == 5 and b.state.device(qnp.id) is not None and b.state.device(qnr.id) is not None


q_case("recovery_removes_last_phone", "a recovery device of an admin's account can't remove that account's only "
       "phone, nor itself", QRECOVERY, q_recovery_removes_last_phone)


def q_recovery_starts_no_epoch(b):
    no = ("fatal", "kind_not_allowed")
    clear_lock(b)
    epoch_entry(b, lg.REMOVE_DEVICE, qnr, "Nora's recovery device removes her tablet, with X25519 wraps, while bit 3 "
                "is clear", qnt.id, [qnp, qtp, qlp], *no, tag="/pq")
    simple(b, lg.SET_OPTIONS, qtp, u32(lg.OPT_PQ_ONLY), "Theo sets bit 3: a rekey is pending")
    epoch_entry(b, lg.REKEY, qtp, "Theo's phone rekeys (epoch 5), with X-Wing wraps", None, [qnp, qnt, qtp, qlp],
                tag="/pq")
    epoch_entry(b, lg.REKEY, qnr, "Nora's recovery device rekeys", None, [qnp, qnt, qtp, qlp], *no, tag="/pq")
    assert b.state.epoch == 5 and b.state.device(qnt.id) is not None


q_case("recovery_starts_no_epoch", "a recovery device starts no epoch: not by a removal while bit 3 is clear, and not "
       "by a rekey once it is set", QRECOVERY, q_recovery_starts_no_epoch)


def q_ninth_device(b):
    for n in range(4, lg.MAX_DEVICES + 1):
        add_device(b, qnp, Device(QN, f"tablet{n}", 2, pq=True), f"Nora adds device {n} of 8, a tablet with an X-Wing "
                   "key", quiet=True)
    add_device(b, qnp, QOLD, "Nora adds a ninth device, which has no X-Wing key, while bit 3 is set", "fatal",
               "too_many_devices")


q_case("ninth_device_without_xwing", "two rules broken at once, a ninth device and one without an X-Wing key while "
       "bit 3 is set: the limit is checked first", QRECOVERY, q_ninth_device)
q_case("web_not_allowed_without_xwing", "two rules broken at once, a web device where none is allowed and one "
       "without an X-Wing key while bit 3 is set: the kind is checked first", QLOCKED,
       lambda b: add_device(b, qnp, qnw, "Nora adds a browser without an X-Wing key while bit 3 is set and web "
                            "devices aren't allowed", "fatal", "kind_not_allowed", bundle=qnw.bundles[0]))
q_case("expired_bundle_without_xwing", "two rules broken at once, a bundle that has run out and one without an X-Wing "
       "key while bit 3 is set: the bundle is checked first", QLOCKED,
       lambda b: add_device(b, qnp, QOLD, "Nora adds a tablet whose bundle has run out and has no X-Wing key, while "
                            "bit 3 is set", "fatal", "bad_bundle",
                            bundle=idn.make_bundle(QOLD.dsk, QN.acc, QOLD.dek_pub, T0 - 30 * DAY, T0 - 16 * DAY)))

# keys (3.5)
QK = qnp.pq_pub
xwing_keys = [dict(name="valid", description="Nora's phone's X-Wing key", pub=QK.hex(), invalid=False),
              dict(name="value_3328", description="an ML-KEM value of 3,328, the highest allowed",
                   pub=mlkem_value(QK, 1, 3328).hex(), invalid=False),
              dict(name="value_3329", description="an ML-KEM value of 3,329 (q)", pub=mlkem_value(QK, 0, 3329).hex(),
                   invalid=True),
              dict(name="value_4095", description="an ML-KEM value of 4,095, in the second place of three bytes",
                   pub=mlkem_value(QK, 767, 4095).hex(), invalid=True),
              dict(name="short", description="1,215 bytes", pub=QK[:-1].hex(), invalid=True),
              dict(name="long", description="1,217 bytes", pub=(QK + b"\0").hex(), invalid=True),
              dict(name="x25519_top_bit", description="an X25519 half with its top bit set",
                   pub=(QK[:-1] + bytes([QK[-1] | 0x80])).hex(), invalid=True),
              dict(name="x25519_p", description="an X25519 half equal to p",
                   pub=(QK[:1184] + (P25519).to_bytes(32, "little")).hex(), invalid=True)]
for i, low in enumerate(sorted(X25519_LOW_ORDER)):
    xwing_keys.append(dict(name=f"x25519_low_order_{i}", description="an X25519 half of low order",
                           pub=(QK[:1184] + low).hex(), invalid=True))
for k in xwing_keys:
    assert idn.xwing_key_invalid(bytes.fromhex(k["pub"])) == k["invalid"], k["name"]
SELF_SEED = rnd("pq/self-test/seed")
SELF_PUB = xwing_public(SELF_SEED)
PQ_SEEDS[SELF_PUB] = SELF_SEED
SELF_INFO, SELF_SECRET = H("test", b"self-test"), rnd("pq/self-test/secret")
SELF_ENC, SELF_CT = xwing_seal(SELF_PUB, SELF_INFO, SELF_SECRET)
self_test = dict(description="a suite 0x0002 wrap with a known answer, for the self-test of 4.4: open it with the "
                 "seed and info to get the secret", seed=SELF_SEED.hex(), pub=SELF_PUB.hex(), info=SELF_INFO.hex(),
                 enc=SELF_ENC.hex(), ct=SELF_CT.hex(), secret=SELF_SECRET.hex())

# envelopes (7.5, 7.6)
q_valid, q_invalid, q_server_rejects = [], [], []
QSENT = T0 + 2 * DAY


def q_env(tag, sender, kind, recips, payload, at_seq, **kw):
    return env("pq/" + tag, sender, kind, recips, payload, at_seq=at_seq, logs=QLOGS, cid=QCID, **kw)


def q_open(copy, st, dev):
    try:
        return open_env(copy, st, dev)
    except ev.EnvelopeError as e:
        return e.reason


def q_record_valid(name, desc, sealed, meta, recips, at_seq, payload):
    st = QLOGS[at_seq][0]
    upload = sealed.upload()
    assert server(upload, st) is None, name
    # Each body is sealed to the key its device had at the head, the only one a sender there knows (7.2).
    for r in ev.read_recipients(ev.parse_envelope(upload))["recipients"]:
        assert r[1] == st.device(r[0]).bundle.key_id, (name, r[0].hex())
    rec = []
    for d in sorted(recips, key=lambda x: x.id):
        mine = sealed.copy(d.id)
        assert ev.copy_for(upload, d.id) == mine and q_open(mine, st, d) == payload, (name, q_open(mine, st, d))
        assert ev.downgraded_for(mine, st, d.id) == [], (name, d.label)
        rec.append(dict(device=d.label, device_id=d.id.hex(), keys=d.all_keys(), body=dict(sealed.bodies)[d.id].hex()))
    q_valid.append(dict(name=name, description=desc, log_seq=at_seq, **meta, payload=payload, recipients=rec,
                        rebuild=all(r[2] == idn.SUITE for r in as_recipients(QLOGS[at_seq][0], sender_of(meta),
                                                                             recips))))


def sender_of(meta):
    return next(d for p in (QN, QT, QL) for d in p.dev.values() if d.label == meta["sender"])


def q_record(group, name, desc, copy, upload, receiver, at_seq, error, server_error, downgraded_for=None):
    """downgraded_for: for a copy the receiver takes, the devices whose copies it tells its person were downgraded
    (7.6). Left out of the vector where the case isn't about them: then there are none."""
    st = QLOGS[at_seq][0]
    got = q_open(copy, st, receiver)
    assert got == error if error else isinstance(got, dict), (name, got)
    assert server(upload, st) == server_error, (name, server(upload, st))
    others = sorted(d.id for d in downgraded_for or [])
    assert error or ev.downgraded_for(copy, st, receiver.id) == others, name
    rec = dict(name=name, description=desc, log_seq=at_seq, copy=copy.hex(), upload=upload.hex(),
               receiver=receiver.label, receiver_device_id=receiver.id.hex(), receiver_keys=receiver.all_keys(),
               server_error=server_error)
    rec.update(dict(error=error, against_sender=ev.against_sender(copy, st, receiver.id, error)) if error
               else dict(payload=got))
    if downgraded_for is not None:
        rec["downgraded_for"] = [x.hex() for x in others]
    group.append(rec)


for name, desc, sender, kind, recips, payload, at_seq in [
        ("mixed", "a circle envelope from a phone with an X-Wing key: X-Wing bodies to the devices with X-Wing keys, "
         "X25519 to the browser and Lena's phone", qnp, ev.CIRCLE, [qnt, qtp, qnw, qlp], LOC, QMIXED),
        ("classical_sender", "a circle envelope from Lena's phone, which has no X-Wing key: X25519 bodies to "
         "everyone, those with X-Wing keys too", qlp, ev.CIRCLE, [qnp, qnt, qtp, qnw], LOC, QMIXED),
        ("all_xwing", "a circle envelope in the locked circle: every body X-Wing", qtp, ev.CIRCLE, [qnp, qlp], LOC,
         QFINAL)]:
    sealed, meta = q_env(name, sender, kind, recips, payload, at_seq, sent_at=QSENT)
    q_record_valid(name, desc, sealed, meta, recips, at_seq, payload)

# Theo's phone hasn't seen Lena's X-Wing key: its log ends at entry QMIXED, so its body to her is X25519.
GRACE, _ = q_env("grace", qtp, ev.DIRECT, [qlp], LIVE_REQ, QMIXED, sent_at=T0 + DAY + 12 * HOUR)
q_record(q_server_rejects, "grace", "an X25519 body to Lena's phone half a day after her X-Wing key entered the log, "
         "from a phone whose log hadn't shown it yet, sealed to the earlier key that log held for her, which her phone "
         "keeps (4.5): Lena's phone takes it; a server, which has her new key, refuses it",
         GRACE.copy(qlp.id), GRACE.upload(), qlp, QFINAL, None, "bad_wraps")
BEFORE, _ = q_env("before", qlp, ev.DIRECT, [qtp], LIVE_REQ, QMIXED, sent_at=T0 + DAY - HOUR)
q_record(q_server_rejects, "before_sender_key", "an X25519 body from Lena's phone, sent before it had an X-Wing key "
         "and posted after: Theo's phone takes it; a server refuses it, and Lena's phone builds it again",
         BEFORE.copy(qtp.id), BEFORE.upload(), qtp, QFINAL, None, "bad_wraps")
LATE, _ = q_env("late", qtp, ev.DIRECT, [qlp], LIVE_REQ, QMIXED, sent_at=QSENT)
q_record(q_invalid, "downgraded", "an X25519 body to Lena's phone a day after her X-Wing key entered the log, from a "
         "phone whose log still hadn't shown it", LATE.copy(qlp.id), LATE.upload(), qlp, QFINAL, "downgraded",
         "bad_wraps")
NOW_X1, _ = q_env("now-x25519", qtp, ev.DIRECT, [qnp], LIVE_REQ, QFINAL, sent_at=QSENT, suites={qnp.id: X1})
q_record(q_invalid, "downgraded_current_head", "an X25519 body between two phones with X-Wing keys, from a sender "
         "whose log was up to date", NOW_X1.copy(qnp.id), NOW_X1.upload(), qnp, QFINAL, "downgraded", "bad_wraps")

# The receiver judges the suite at the envelope's head (7.6). Lena's X-Wing key entered the log at entry QLENA_SEQ,
# made at T0 + DAY, so on the head before it either side may still seal with X25519, for a day after that entry.
LENA_AT = T0 + DAY
LENA_OLD = (qlp.id, qlp.keyset(0), X1)        # the key Theo's log held for Lena before that entry


def q_head_case(group, name, desc, tag, sender, receiver, recips, at_seq, sent_at, error, server_error,
                log_seq=QFINAL, **kw):
    """A direct envelope sealed on the head of entry at_seq, judged by a receiver and a server whose log ends at
    entry log_seq."""
    sealed, _ = q_env(tag, sender, ev.DIRECT, recips, LIVE_REQ, at_seq, sent_at=sent_at, **kw)
    q_record(group, name, desc, sealed.copy(receiver.id), sealed.upload(), receiver, log_seq, error, server_error)


q_head_case(q_server_rejects, "grace_last_ms", "an X25519 body to Lena's phone, on the head before her X-Wing key, "
            "sent in the last millisecond of the day after that key entered the log: Lena's phone takes it",
            "grace-last", qtp, qlp, [LENA_OLD], QMIXED, LENA_AT + DAY - 1, None, "bad_wraps")
q_head_case(q_server_rejects, "before_receiver_key", "an X25519 body to Lena's phone, sent an hour before her X-Wing "
            "key entered the log and opened after it: Lena's phone takes it", "before-receiver", qtp, qlp, [LENA_OLD],
            QMIXED, LENA_AT - HOUR, None, "bad_wraps")
q_head_case(q_server_rejects, "sender_key_in_flight", "an X25519 body from Lena's phone, on the head before her own "
            "UPDATE_KEY, sealed 30 seconds after that entry was made and after its bundle's not_before, while the entry "
            "was still on its way: Theo's phone takes it; a server refuses it, and Lena's phone builds it again",
            "in-flight", qlp, qtp, [qtp], QMIXED, LENA_AT + 30_000, None, "bad_wraps")
q_head_case(q_server_rejects, "sender_grace_last_ms", "an X25519 body from Lena's phone, on the head before her own "
            "X-Wing key, sent in the last millisecond of the day after that key entered the log: Theo's phone takes it",
            "sender-grace-last", qlp, qtp, [qtp], QMIXED, LENA_AT + DAY - 1, None, "bad_wraps")
q_head_case(q_invalid, "downgraded_sender", "an X25519 body from Lena's phone, on the head before her own X-Wing key, "
            "a day after that key entered the log, as from a phone that a server keeps telling its UPDATE_KEY failed",
            "sender-late", qlp, qtp, [qtp], QMIXED, LENA_AT + DAY, "downgraded", "bad_wraps")
q_head_case(q_invalid, "downgraded_known_keys", "an X25519 body to Lena's phone, on a head that holds both phones' "
            "X-Wing keys, half a day after hers entered the log: the sender's own head shows her key, so there is no "
            "grace", "known-keys", qtp, qlp, [qlp], QLENA_SEQ, LENA_AT + 12 * HOUR, "downgraded", "bad_wraps",
            suites={qlp.id: X1})
q_head_case(q_invalid, "xwing_before_receiver_key", "an X-Wing body to Lena's phone, on the head before her X-Wing key, "
            "which that head doesn't hold: her phone refuses it; a server, which judges by its own log, stores it",
            "xwing-early-receiver", qtp, qlp, [(qlp.id, qlp.keyset(), X2)], QMIXED, LENA_AT + 12 * HOUR, "bad_wraps",
            None)
q_head_case(q_invalid, "xwing_before_sender_key", "an X-Wing body from Lena's phone, on the head before her own X-Wing "
            "key: Theo's phone refuses it; a server, which judges by its own log, stores it", "xwing-early-sender", qlp,
            qtp, [qtp], QMIXED, LENA_AT + 12 * HOUR, "bad_wraps", None, suites={qtp.id: X2})
# Two devices that lacked X-Wing at the head, with different days. Lena's key entered the log at entry QLENA_SEQ.
# Nora's tablet had one at the head of entry QMIXED, but was removed and added again in entry QREADDED, an hour after
# Lena's entry, and counts from there (6.1): by this log it lacked X-Wing at that head too. An X25519 body between
# the two is allowed until the earlier of the two days ends, whichever of them sent it.
assert QTABLET_AT == LENA_AT + HOUR
q_head_case(q_server_rejects, "two_days_last_ms", "an X25519 body from Nora's tablet to Lena's phone, on a head from "
            "before Lena's X-Wing key and before the tablet was removed and added again, sent in the last millisecond "
            "of Lena's day, an hour before the tablet's ends: Lena's phone takes it", "two-days-last", qnt, qlp,
            [LENA_OLD], QMIXED, LENA_AT + DAY - 1, None, "bad_wraps", log_seq=QREADDED)
q_head_case(q_invalid, "downgraded_two_days", "the same a millisecond later: Lena's day, the receiver's, is over, "
            "though the tablet's, the sender's, has an hour left", "two-days", qnt, qlp, [LENA_OLD], QMIXED,
            LENA_AT + DAY, "downgraded", "bad_wraps", log_seq=QREADDED)
q_head_case(q_invalid, "downgraded_two_days_sender", "an X25519 body from Lena's phone to Nora's tablet on that head, "
            "sent a day after Lena's X-Wing key entered the log: her day, the sender's, is over, though the tablet's, "
            "the receiver's, has an hour left", "two-days-sender", qlp, qnt, [qnt], QMIXED, LENA_AT + DAY,
            "downgraded", "bad_wraps", log_seq=QREADDED)
# A device that was removed and added again lacked X-Wing, by the log, on every head before the entry that added it
# again, whatever key it had then. A sender on such a head sealed suite 0x0002, honestly; the receiver refuses it
# as bad_wraps, and doesn't count it against the sender (7.6).
QBEFORE_REMOVAL = QRECOVERY.state.seq
QBETWEEN = T0 + DAY + 45 * MIN                # after entry QBEFORE_REMOVAL was made, before the removal
q_head_case(q_invalid, "xwing_before_readded_receiver", "an X-Wing body to Nora's tablet, sealed on the head before "
            "the tablet was removed, by a phone that knew its X-Wing key; the tablet was then removed and added "
            "again, and counts from that entry: it refuses the body; a server, which judges by its own log, stores it",
            "xwing-readded-receiver", qtp, qnt, [qnt], QBEFORE_REMOVAL, QBETWEEN, "bad_wraps", None,
            log_seq=QREADDED)
q_head_case(q_invalid, "xwing_before_readded_sender", "an X-Wing body from Nora's tablet, sealed on the head before "
            "it was removed and added again: Theo's phone refuses it; a server stores it",
            "xwing-readded-sender", qnt, qtp, [qtp], QBEFORE_REMOVAL, QBETWEEN, "bad_wraps", None, log_seq=QREADDED)
# Every recipient's suite is among what the sender signed, so each receiver judges the others' entries too, by the
# same rule, and tells its person of a downgrade though its own copy is sound and it opens it (7.6).


def q_others_case(name, desc, tag, sender, receiver, recips, at_seq, sent_at, server_error, downgraded_for,
                  log_seq=QFINAL, **kw):
    """A circle envelope sealed on the head of entry at_seq, whose receiver takes its own copy and judges the
    others' entries, by a log that ends at entry log_seq."""
    sealed, _ = q_env(tag, sender, ev.CIRCLE, recips, LOC, at_seq, sent_at=sent_at, **kw)
    q_record(q_server_rejects, name, desc, sealed.copy(receiver.id), sealed.upload(), receiver, log_seq, None,
             server_error, downgraded_for)


q_others_case("other_copy_downgraded", "a circle envelope from Theo's phone, whose log was up to date, with an X-Wing "
              "body for Nora's phone and an X25519 body for Lena's: Nora's phone opens its own, and names Lena's phone "
              "as one the sender sealed too weakly for, which a dishonest server needn't have shown Lena's phone",
              "others", qtp, qnp, [qnp, qlp], QFINAL, QSENT, "bad_wraps", [qlp], suites={qlp.id: X1})
q_others_case("other_copy_late_head", "a circle envelope from Theo's phone on the head before Lena's X-Wing key, a day "
              "after that key entered the log: Nora's phone opens its own copy and names Lena's phone; the browser and "
              "Nora's tablet, which her log no longer holds, aren't judged", "others-late", qtp, qnp,
              [qnp, qnt, qnw, qlp], QMIXED, LENA_AT + DAY, "bad_wraps", [qlp])
q_others_case("other_copy_last_ms", "the same a millisecond earlier, in the last of Lena's day: nobody is named",
              "others-last", qtp, qnp, [qnp, qnt, qnw, qlp], QMIXED, LENA_AT + DAY - 1, "bad_wraps", [])
q_others_case("other_copies_late_sender", "a circle envelope from Lena's phone on the head before her own X-Wing key, "
              "a day after that key entered the log, as from a phone that a server keeps telling its UPDATE_KEY "
              "failed: the browser, which has no X-Wing key itself, opens its own copy and names every device that has "
              "one", "others-sender", qlp, qnw, [qnp, qnt, qtp, qnw], QMIXED, LENA_AT + DAY, "bad_wraps",
              [qnp, qnt, qtp], log_seq=QLENA_SEQ)
q_others_case("other_copy_readded", "a circle envelope from Theo's phone on the head before Nora's tablet was removed "
              "and added again, with an X-Wing body for the tablet, which would refuse it as bad_wraps: Nora's phone "
              "opens its own copy and names nobody, since only a downgrade counts", "others-readded", qtp, qnp,
              [qnp, qnt, qlp], QBEFORE_REMOVAL, QBETWEEN, "stale_head", [], log_seq=QREADDED)
q_others_case("other_copy_unknown_suite", "a circle envelope from Theo's phone in which Lena's entry names suite "
              "0x0003, which no draft defines: Nora's phone opens its own copy and names nobody", "others-suite", qtp,
              qnp, [qnp, qlp], QFINAL, QSENT, "bad_wraps", [], wrap_hook=suite_for(qlp, 3))
TO_WEB, _ = q_env("to-web", qnp, ev.DIRECT, [(qnw.id, Keyset(qnw.dek_pub, PRETEND_PQ), X2)], LIVE_REQ, QMIXED,
                  sent_at=QSENT)
q_record(q_invalid, "xwing_to_classical", "an X-Wing body to the browser, which has no X-Wing key",
         TO_WEB.copy(qnw.id), TO_WEB.upload(), qnw, QMIXED, "bad_wraps", "bad_wraps")


def enc_x25519_half(change):
    """A wrap hook: Nora's phone's X-Wing body with change(the X25519 half of its enc) in that half's place."""
    return lambda ws: [(w[0], w[1], w[2], w[3][:1088] + change(w[3][1088:1120]) + w[3][1120:]) if w[0] == qnp.id else w
                       for w in ws]


# One envelope, the same X-Wing seal, with the X25519 half of its enc made invalid in each way of 3.5.
for name, desc, change in [
        ("xwing_enc_low_order", "an X-Wing body whose X25519 half of enc is zero", lambda x: bytes(32)),
        ("xwing_enc_top_bit", "an X-Wing body whose X25519 half of enc has its top bit set",
         lambda x: x[:31] + bytes([x[31] | 0x80])),
        ("xwing_enc_p", "an X-Wing body whose X25519 half of enc is p", lambda x: P25519.to_bytes(32, "little"))]:
    LOW, _ = q_env("low-order", qtp, ev.DIRECT, [qnp], LIVE_REQ, QFINAL, sent_at=QSENT,
                   wrap_hook=enc_x25519_half(change))
    q_record(q_invalid, name, desc + ", refused before the library (3.5); the sender signed it, so a server stores it",
             LOW.copy(qnp.id), LOW.upload(), qnp, QFINAL, "bad_wrap", None)


def wrong_info(ws):
    secret = rnd("env/pq/wrong-info/secret")
    enc, ct = xwing_seal(qnp.pq_pub, H("test", b"another info"), secret)
    return [(w[0], w[1], w[2], enc + ct) if w[0] == qnp.id else w for w in ws]


WRONG, _ = q_env("wrong-info", qtp, ev.DIRECT, [qnp], LIVE_REQ, QFINAL, sent_at=QSENT, wrap_hook=wrong_info)
q_record(q_invalid, "xwing_wrong_info", "an X-Wing body sealed under another info", WRONG.copy(qnp.id),
         WRONG.upload(), qnp, QFINAL, "bad_wrap", None)
SHORT, _ = q_env("short", qtp, ev.DIRECT, [qnp], LIVE_REQ, QFINAL, sent_at=QSENT)
q_record(q_invalid, "xwing_body_short", "an X-Wing body a byte short on the way", SHORT.copy(qnp.id)[:-1],
         SHORT.upload()[:-1], qnp, QFINAL, "bad_wrap_body", "malformed")

# linking (10.3)
q_link, _ = link_vector("pq-tablet", rv.LINK_FROM_EXISTING, qnp, qnt, "Nora's tablet",
                        [b64u(QB.secrets[0]), b64u(QB.secrets[1])], T0 + 30 * MIN + 120_000, T0 + 30 * MIN, True, suite=X2, cid=QCID)

# Link responses the new device must refuse (10.3, 3.5), each signed by the existing device. §10.3 names the reason
# for an unknown suite; the others fail to open.
q_link_refused = []
LINK_SUITE_AT = 17 + idn.CERT_LEN               # version, link_id and sender_cert come before the suite


def q_link_refusal(name, desc, link, existing, new, response, error=None):
    new_sk = bytes.fromhex(link["new_device_dek_sk"])
    try:
        rv.open_link_response(bytes.fromhex(link["secret"]), bytes.fromhex(link["ik_pub"]), response, new_sk,
                              new.dsk_pub, new.kind, bytes.fromhex(link["account_id"]))
        raise AssertionError(name)
    except rv.RendezvousError as e:
        assert e.reason == (error or "bad_ciphertext"), (name, e.reason)
    rec = dict(name=name, description=desc, secret=link["secret"], account_id=link["account_id"], ik_pub=link["ik_pub"],
               existing_device=existing.label, new_device=new.label, new_device_dek_sk=new_sk.hex(),
               response=response.hex())
    if error:
        rec["error"] = error
    q_link_refused.append(rec)


def resigned(dsk, response):
    """The response with its signature made again over what it now holds."""
    return response[:-64] + sign(dsk, "link-response", response[:-64])


QLINK_RESPONSE = bytes.fromhex(q_link["response"])
q_link_refusal("unknown_suite", "Nora's phone answers her tablet with suite 3, which 3.1 doesn't define", q_link, qnp,
               qnt, resigned(qnp.dsk, QLINK_RESPONSE[:LINK_SUITE_AT] + u16(3) + QLINK_RESPONSE[LINK_SUITE_AT + 2:]),
               "malformed")
x_half = LINK_SUITE_AT + 2 + 1119               # the last byte of enc, the top of its X25519 half
q_link_refusal("xwing_enc_top_bit", "Nora's phone answers her tablet with suite 0x0002, and the X25519 half of enc has "
               "its top bit set: it fails before the library (3.5)", q_link, qnp, qnt,
               resigned(qnp.dsk, QLINK_RESPONSE[:x_half] + bytes([QLINK_RESPONSE[x_half] | 0x80])
                        + QLINK_RESPONSE[x_half + 1:]))
# Jordan's tablet offered no X-Wing key in its request, so a suite 0x0002 response can only be sealed to some other.
q_link_refusal("xwing_to_classical", "Jordan's phone answers his tablet, whose request offered no X-Wing key, with "
               "suite 0x0002 sealed to another device's X-Wing key: the tablet has none to open it with", link_t, jp,
               jt, rv.make_link_response(bytes.fromhex(link_t["secret"]), jp.dsk, jp.cert,
                                         Keyset(jt.deks[0][1], PRETEND_PQ), jt.id, link_t["response_payload"].encode(),
                                         None, X2, xwing_seal))
# A response whose JSON repeats a key is refused as a payload that does is (10.3, 8.1).
q_link_refusal("repeated_key", "Jordan's phone answers his tablet with a response whose JSON holds `circles` twice",
               link_t, jp, jt,
               rv.make_link_response(bytes.fromhex(link_t["secret"]), jp.dsk, jp.cert, jt.keyset(0), jt.id,
                                     link_t["response_payload"].encode()[:-1] + b',"circles":[]}',
                                     rnd("link/refused/repeated-key/response-ikm"), X1, xwing_seal), "malformed")

# What counts against a sender (7.6): a body it sealed with a suite the log never allowed does, and one between two
# devices that both have X-Wing now, on a head from before either did, doesn't; nor does a downgrade, or a changed body.
assert {t["name"] for t in q_invalid if t["against_sender"]} == {
    "xwing_to_classical", "xwing_enc_low_order", "xwing_enc_top_bit", "xwing_enc_p", "xwing_wrong_info"}
assert {t["error"] for t in invalid_envs if t["against_sender"]} == {
    "bad_wrap", "bad_ciphertext", "bad_padding", "bad_payload", "not_allowed"}

post_quantum = dict(
    xwing_keys=xwing_keys, self_test=self_test,
    log=dict(circle_id=QCID.hex(), epoch_secrets={str(k): v.hex() for k, v in QB.secrets.items()}, entries=QB.records,
             final_seq=QB.state.seq, cases=q_cases),
    envelopes=dict(receiver_now=RECEIVER_NOW, valid=q_valid, invalid=q_invalid, server_rejects=q_server_rejects),
    device_link=q_link, device_link_refused=q_link_refused)
if NEW_SEALS:
    SEALS_PATH.write_text(json.dumps(dict(sorted(USED_SEALS.items())), indent=1) + "\n")
elif set(SEALS) != set(USED_SEALS):
    sys.exit(f"gen_vectors: {len(set(SEALS) - set(USED_SEALS))} unused seals in {SEALS_PATH.name}; "
             "run again with --new-seals")


out = dict(
    protocol="kinfold/v0", status="draft 0.3", license="CC0-1.0",
    generated_by="reference/python/gen_vectors.py",
    conventions=["Byte strings are lowercase hex. Codes, links, URLs, names, digit codes and JSON text are plain "
                 "strings; decoded payloads are JSON objects.",
                 "Times are milliseconds since the Unix epoch, UTC.",
                 "Every secret and nonce here comes from SHA-256(\"kinfold-test-vector/\" || tag); "
                 "never reuse them outside tests."],
    primitives=prims, hpke_rfc9180=hpke_vec,
    ed25519=dict(signatures=ed_cases, keys=ed_keys), x25519=dict(keys=x_keys),
    identities={p.name: p.json() for p in (J, A, M, S, R, QN, QT, QL)},
    log=dict(circle_id=CID.hex(), epoch_secrets={str(k): v.hex() for k, v in B.secrets.items()},
             entries=B.records, base_seq=BASE, final_seq=FINAL, cases=cases, state_hash=state_hash_vec),
    envelopes=dict(receiver_now=RECEIVER_NOW, valid=valid_envs, invalid=invalid_envs, replay=replay_case,
                   server_repost=server_repost, server_rejects=server_rejects, tells=tells),
    stored_objects=dict(log_seq=FINAL, valid=valid_objs, invalid=invalid_objs, sequences=obj_sequences,
                        server_sequences=obj_server, server_rejects=obj_server_rejects),
    welcomes=welcomes,
    padding=dict(valid=padding, pad_to=pad_to_vec, invalid=unpad_invalid),
    approx=approx, report_times=report_times, safety_codes=safety, invite=invite_vec, device_link=link_vec, recovery_kits=recovery_vec,
    setup=setup_vec, server_moves=moves, share_link=share_vec, auth=auth_vec, watch_grants=grant_vec,
    push=push_vec, post_quantum=post_quantum)
Path(sys.argv[1]).write_text(json.dumps(out, indent=1, ensure_ascii=False) + "\n")
print("wrote", sys.argv[1], "entries", len(B.records), "cases", len(cases), "envelopes",
      len(valid_envs), "+", len(invalid_envs), "+", len(server_rejects), "ed25519", len(ed_cases))
