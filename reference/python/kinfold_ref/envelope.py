# SPDX-License-Identifier: Apache-2.0
"""Envelopes (PROTOCOL.md section 7) and payloads (section 8)."""
import hashlib
import json

from .crypto import SUITE, SUITE_XWING, VERSION, H, aead_open, aead_seal, ed25519_public, kdf, sign, verify
from .encoding import BUCKETS, MAX_PAYLOAD, DecodeError, Reader, pad, u8, u16, u32, u64, unb64u, unpad, vec32
from .identity import (BODY_LEN, DAY_MS, PHONE, PRESENCE_KINDS, RECEIVING_KINDS, TABLET, WEB, open_body, seal_body,
                       strictly_ascending, wrap_suite)
from .log import TEEN, epoch_commit
from .push import GRANT_LEN, parse_watch_grant

CIRCLE, DIRECT = 1, 2
ENV_HEADER_LEN = 88
MAX_RECIPIENTS = 255
RECIPIENT_LEN = 58
PQ_GRACE_MS = DAY_MS               # how long an X25519 body may follow a key its sender's head lacked (7.6)
UNHEARD_AFTER_MS = DAY_MS          # how long a receiver knows of a change before a sender that doesn't is named (7.6)
__all__ = ["BUCKETS", "MAX_PAYLOAD", "pad", "unpad"]      # re-exported: section 7.4 lives in encoding.py


class EnvelopeError(Exception):
    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


# --- building ------------------------------------------------------------------------

def env_header(kind, circle_id, sender, seq, sent_at, ttl_s, log_head) -> bytes:
    return (u8(VERSION) + u16(SUITE) + u8(kind) + circle_id + sender + u64(seq) + u64(sent_at)
            + u32(ttl_s) + log_head)


def wrap_info(hdr: bytes, rid: bytes, kid: bytes, suite: int) -> bytes:
    return H("wrap", hdr + rid + kid + u16(suite))


def body_hash(body: bytes) -> bytes:
    return H("wrap-body", body)


def payload_keys(message_secret: bytes):
    return kdf(message_secret, "payload-key", 32), kdf(message_secret, "payload-nonce", 12)


def seal_bodies(hdr, recipients, message_secret, ikm_fn, xwing_seal=None) -> list:
    """recipients: (device_id, bundle, suite) tuples. Returns (device_id, key_id, suite, body) tuples
    sorted by device ID, each body sealing message_secret to its device (4.6, 7.3)."""
    out = []
    for rid, bundle, suite in sorted(recipients, key=lambda x: x[0]):
        kid = bundle.key_id
        body = seal_body(suite, bundle, wrap_info(hdr, rid, kid, suite), message_secret, ikm_fn(rid), xwing_seal)
        out.append((rid, kid, suite, body))
    return out


def recipients_blob(sealed) -> bytes:
    """The Recipient structs (4.6) for (device_id, key_id, suite, body) tuples, in the order given."""
    return b"".join(rid + kid + u16(suite) + body_hash(body) for rid, kid, suite, body in sealed)


def seal_payload(hdr: bytes, recips: bytes, padded: bytes, message_secret: bytes) -> bytes:
    key, nonce = payload_keys(message_secret)
    return aead_seal(key, nonce, padded, H("env-aad", hdr + vec32(recips)))


def assemble(sender_dsk_seed: bytes, hdr: bytes, recips: bytes, ct: bytes) -> bytes:
    """The signed Envelope of 7.1, without the bodies that travel beside it."""
    signed = hdr + vec32(recips) + vec32(ct)
    return signed + sign(sender_dsk_seed, "envelope", signed)


def build_envelope(sender_dsk_seed, hdr, recipients, payload: bytes, message_secret, ikm_fn, xwing_seal=None):
    """Returns (envelope, bodies), the bodies in the envelope's order. The upload is
    envelope + b"".join(bodies); a recipient's copy is envelope + its body (7.1)."""
    sealed = seal_bodies(hdr, recipients, message_secret, ikm_fn, xwing_seal)
    recips = recipients_blob(sealed)
    envelope = assemble(sender_dsk_seed, hdr, recips, seal_payload(hdr, recips, pad(payload), message_secret))
    return envelope, [s[3] for s in sealed]


def split_upload(upload: bytes):
    """Returns (envelope, recipients, bodies) for an upload whose bodies are exactly as its recipients
    say; raises DecodeError otherwise. Every recipient's suite must be known (7.5)."""
    env = read_recipients(parse_envelope(upload))
    rest, bodies = env["rest"], []
    for _, _, suite, _ in env["recipients"]:
        n = BODY_LEN.get(suite)
        if n is None:
            raise DecodeError("a suite this implementation doesn't know")
        if len(rest) < n:
            raise DecodeError("upload cut short")
        bodies.append(rest[:n])
        rest = rest[n:]
    if rest:
        raise DecodeError("bytes after the bodies")
    return env["envelope"], env["recipients"], bodies


def copy_for(upload: bytes, device_id: bytes) -> bytes:
    """What a server delivers to one recipient (7.5): the envelope with that device's body alone."""
    envelope, recipients, bodies = split_upload(upload)
    for (rid, _, _, _), body in zip(recipients, bodies):
        if rid == device_id:
            return envelope + body
    raise KeyError("not a recipient")


# --- receiving (section 7.6) ---------------------------------------------------------------

def parse_recipients(blob: bytes) -> list:
    """(device_id, key_id, suite, body_hash) for each Recipient struct (4.6)."""
    if len(blob) % RECIPIENT_LEN:
        raise DecodeError("recipient list length")
    return [(blob[i:i + 16], blob[i + 16:i + 24], int.from_bytes(blob[i + 24:i + 26], "big"),
             blob[i + 26:i + 58]) for i in range(0, len(blob), RECIPIENT_LEN)]


def parse_envelope(raw: bytes) -> dict:
    """Parses the Envelope at the start of a copy or an upload; `rest` is whatever follows it:
    the receiver's body in a copy, every body in an upload.

    The list of recipients stays as bytes, with its count taken from its length, until
    read_recipients builds it: a receiver does that only after the signature has verified and the
    count is known to be at most 255 (7.6 steps 6 and 10), so that a list as long as the record
    itself costs nothing until then."""
    r = Reader(raw)
    version, suite, kind = r.u8(), r.u16(), r.u8()
    cid, sender, seq, sent_at, ttl, head = r.take(16), r.take(16), r.u64(), r.u64(), r.u32(), r.take(32)
    recips = r.vec32()
    if len(recips) % RECIPIENT_LEN:
        raise DecodeError("recipient list length")
    recips_end = r.pos
    ct, sig = r.vec32(), r.take(64)
    return dict(version=version, suite=suite, kind=kind, circle_id=cid, sender=sender, seq=seq,
                sent_at=sent_at, ttl_s=ttl, log_head=head, header=raw[:ENV_HEADER_LEN],
                recipient_bytes=recips, recipient_count=len(recips) // RECIPIENT_LEN,
                recipients_part=raw[:recips_end], ct=ct, sig=sig,
                envelope=raw[:r.pos], rest=raw[r.pos:])


def read_recipients(env: dict) -> dict:
    """Builds the recipients of a parsed envelope, `env["recipients"]`, and returns the envelope."""
    env["recipients"] = parse_recipients(env["recipient_bytes"])
    return env


MAX_AGE_MS = 31 * 86_400_000         # 30-day maximum TTL plus a day of clock skew
MAX_AHEAD_MS = 86_400_000            # sent_at at most a day ahead of the receiver's clock
TTL_MIN, TTL_MAX = 60, 2_592_000


def _common_checks(raw: bytes, state, now: int, seen) -> dict:
    """Section 7.6 steps 1-10 on the envelope at the start of `raw`, shared by receivers and servers.

    A device judges `expired` by its highest time and `bad_time` by its trusted time (section 8.4);
    `now` stands for both, as it does in the vectors, which hold one clock for the receiver."""
    try:
        env = parse_envelope(raw)                                         # 1
    except DecodeError:
        raise EnvelopeError("malformed")
    if env["version"] != VERSION or env["suite"] != SUITE:                # 2
        raise EnvelopeError("bad_version")
    if env["kind"] not in (CIRCLE, DIRECT):                               # 3
        raise EnvelopeError("bad_kind")
    if env["circle_id"] != state.circle_id:                               # 4
        raise EnvelopeError("wrong_circle")
    dev = state.device(env["sender"])                                     # 5
    if dev is None or dev.kind not in RECEIVING_KINDS:
        raise EnvelopeError("sender_not_active")
    if not verify(dev.dsk_pub, "envelope", env["envelope"][:-64], env["sig"]):    # 6
        raise EnvelopeError("bad_signature")
    if env["log_head"] not in state.hashes:                               # 7
        raise EnvelopeError("unknown_log_head")
    if env["sent_at"] + MAX_AGE_MS < now:                                 # 8
        raise EnvelopeError("expired")
    if env["sent_at"] > now + MAX_AHEAD_MS:
        raise EnvelopeError("bad_time")
    if (env["sender"], env["seq"]) in seen:                               # 9
        raise EnvelopeError("replay")
    # 10: the count comes from the length, so the list is built only once it is known to be short
    if not 1 <= env["recipient_count"] <= MAX_RECIPIENTS:
        raise EnvelopeError("bad_wraps")
    if not strictly_ascending([x[0] for x in read_recipients(env)["recipients"]]):
        raise EnvelopeError("bad_wraps")
    env["sender_device"] = dev
    return env


def suite_refusal(suite: int, sender, receiver, sent_at: int, head_seq: int,
                  receiver_since=None, sender_since=None, wall_now=None):
    """The suite the log allows for one receiver's body (7.6): None, "bad_wraps" or "downgraded".
    The device that judges is that receiver, or another recipient of the same envelope
    (downgraded_for), and everything it judges by is its own: sender and receiver are Devices in
    its current log; head_seq is the seq of the envelope's log_head in that log, the log as the
    sender saw it. suite is one it supports (0x0001 or 0x0002).

    receiver_since and sender_since are that device's own records for the two devices: when, by
    its own wall clock (ms), the entry at that device's pq_seq first stood in its verified log, or
    None where it holds none for that pq_seq. wall_now is that wall clock now; without a wall
    clock, as in the vectors, only the log's times are judged. The envelope's ttl_s plays no part:
    a server can sign a sender it holds back an old time, which keeps sent_at inside the day, and a
    lifetime added to the wall clock's day would then have the receiver open what that sender seals
    for as long as its envelopes say they live."""
    both = sender.pq and receiver is not None and receiver.pq
    if not both:
        return "bad_wraps" if suite == SUITE_XWING else None
    late = [(d, r) for d, r in ((sender, sender_since), (receiver, receiver_since))
            if d.pq_seq > head_seq]                                   # no X-Wing key yet at that head
    if not late:
        # Both keys were in the log the sender signed: X-Wing, with no grace.
        return None if suite == SUITE_XWING else "downgraded"
    if suite == SUITE_XWING:
        return "bad_wraps"
    for d, record in late:
        if record is not None and wall_now is not None and record > wall_now:
            record = wall_now                     # the clock was set back since: count from it
        # A day after the key entered the log, or after this device saw it there if that is earlier;
        # sent_at before it is within the day.
        start = d.pq_at if record is None else min(d.pq_at, record)
        if sent_at - start >= PQ_GRACE_MS:
            return "downgraded"
        # And a day after this device first saw the entry, by its own clock, whatever sent_at and
        # ttl_s say.
        if record is not None and wall_now is not None and wall_now - record > PQ_GRACE_MS:
            return "downgraded"
    return None


def pq_record(records, device):
    """The receiver's own record for a device (7.6), from records: device_id -> (pq_seq, time by
    its own wall clock). A record for another pq_seq is not this device's."""
    kept = (records or {}).get(device.device_id) if device is not None else None
    return kept[1] if kept is not None and kept[0] == device.pq_seq else None


def downgraded_for(raw: bytes, state, me: bytes, records=None, wall_now=None) -> list:
    """For an envelope that device `me` accepted (open_envelope), given its copy: the device IDs of the
    other recipients whose entries name suite 0x0001 where the log no longer allowed it (7.6), by
    `me`'s log, records and wall clock. Every recipient's suite is among what the sender signed, so
    each receiver can tell of a downgrade that a dishonest server keeps from the device it was for.
    Only "downgraded" counts, never "bad_wraps", which can be the honest sealing of a sender that
    knew a device before it was removed and added again. A device the log no longer holds, and a
    suite that 3.1 doesn't define, aren't judged."""
    env = read_recipients(parse_envelope(raw))
    sender, head_seq = state.device(env["sender"]), state.hashes.index(env["log_head"])
    out = []
    for rid, _, suite, _ in env["recipients"]:
        dev = state.device(rid)
        if rid == me or suite != SUITE or dev is None:
            continue
        if suite_refusal(suite, sender, dev, env["sent_at"], head_seq, pq_record(records, dev),
                         pq_record(records, sender), wall_now) == "downgraded":
            out.append(rid)
    return out


def unheard_changes(raw: bytes, state, changes_seen: dict, wall_now: int) -> list:
    """For an envelope a device accepted (open_envelope), given its copy: the changes to the set of
    receiving devices that its sender hasn't heard of though they are old news (7.6), each as the seq
    of its entry. A circle envelope's head is the log as its sender saw it, and an honest server
    takes none on a head from before such a change (7.5).

    changes_seen: seq -> when, by the receiver's own wall clock (ms), the entry at that seq first
    stood in its verified log; wall_now: that wall clock now, or when the envelope first got this far
    if it was kept since. A change counts once it has stood there for more than a day. Only the
    receiver's own times are asked: a server moves sent_at, by the time it signs its sender, and
    writes received_at itself."""
    env = parse_envelope(raw)
    if env["kind"] != CIRCLE:
        return []
    head_seq = state.hashes.index(env["log_head"])
    return [seq for seq in state.receiving_changes
            if seq > head_seq and seq in changes_seen and wall_now - changes_seen[seq] > UNHEARD_AFTER_MS]


def left_out(raw: bytes, state, me: bytes) -> list:
    """For an envelope that device `me` accepted, given its copy: the device IDs of the receiving
    devices it leaves out (7.2). Judged only where the sender's head is at or after the last change to
    the set of receiving devices in `me`'s log: then both know the same set."""
    env = read_recipients(parse_envelope(raw))
    if env["kind"] != CIRCLE or state.hashes.index(env["log_head"]) < state.receiving_changed_seq:
        return []
    named = {x[0] for x in env["recipients"]}
    return [d.device_id for d in state.receiving_devices() if d.device_id not in named | {env["sender"], me}]


def against_sender(raw: bytes, state, me: bytes, reason: str) -> bool:
    """For the copy of an envelope that device `me` refused for `reason` (open_envelope): whether the
    refusal counts against its sender (7.6), as one that is faulty or sends noise. Everything from the
    suite at step 11 to the payload at step 15 is among what the sender signed. A changed body, a key
    this device no longer holds and a downgrade say nothing like that of it, and neither does an X-Wing
    body between two devices that both have such a key now, on a head from before either did: one of
    them was removed and added again. A device that can't open an X-Wing body because it has lost
    X-Wing itself counts nothing either, which its caller sees to."""
    if reason in ("bad_ciphertext", "bad_padding", "bad_payload", "not_allowed", "bad_wrap"):
        return True
    if reason != "bad_wraps":
        return False
    env = parse_envelope(raw)
    if not 1 <= env["recipient_count"] <= MAX_RECIPIENTS \
            or not strictly_ascending([x[0] for x in read_recipients(env)["recipients"]]):
        return False                              # step 10, about the whole list, which every server refuses
    sender, receiver = state.device(env["sender"]), state.device(me)
    return not (sender.pq and receiver is not None and receiver.pq)


def open_wrap_body(env: dict, state, me: bytes, my_keys: dict, records=None, wall_now=None):
    """Step 11 of 7.6 on a parsed copy. Returns (message_secret or None, reason or None).
    records and wall_now are the receiver's own records and wall clock (suite_refusal)."""
    mine = [x for x in env["recipients"] if x[0] == me]
    if not mine:
        return None, "not_a_recipient"
    rid, kid, suite, digest = mine[0]
    if suite not in BODY_LEN:
        return None, "bad_wrap"                   # not 0x0001 or 0x0002 (7.6 step 11)
    sender, receiver = env["sender_device"], state.device(me)
    why = suite_refusal(suite, sender, receiver, env["sent_at"], state.hashes.index(env["log_head"]),
                        pq_record(records, receiver), pq_record(records, sender), wall_now)
    if why:
        return None, why
    body = env["rest"]
    if len(body) != BODY_LEN[suite] or body_hash(body) != digest:
        return None, "bad_wrap_body"
    sk = my_keys.get(kid)
    if sk is None:
        return None, "unknown_key"
    secret = open_body(suite, body, sk, wrap_info(env["header"], rid, kid, suite))
    if secret is None or len(secret) != 32:
        return None, "bad_wrap"
    return secret, None


def open_envelope(raw: bytes, state, me: bytes, my_keys: dict, seen: set, now: int,
                  records=None, wall_now=None) -> dict:
    """Validate and decrypt the copy of an envelope delivered to device `me` (section 7.6).

    state: the receiver's log State (with its private fields); my_keys: key_id ->
    private key (the X25519 key, then for a bundle with an X-Wing key its seed); seen: (sender_device_id, seq) pairs already accepted, updated
    on success; now: the receiver's clock (ms); records and wall_now: its own records of when
    each device's first X-Wing entry reached its log, and its own wall clock (step 11). Returns the
    payload; raises EnvelopeError, or Held when the payload has to wait for this device's private
    state (6.5).
    """
    env = _common_checks(raw, state, now, seen)
    secret, why = open_wrap_body(env, state, me, my_keys, records, wall_now)                        # 11
    if secret is None:
        raise EnvelopeError(why)
    key, nonce = payload_keys(secret)
    padded = aead_open(key, nonce, env["ct"], H("env-aad", env["recipients_part"]))                 # 12
    if padded is None:
        raise EnvelopeError("bad_ciphertext")
    payload = unpad(padded)                                                                         # 13
    if payload is None:
        raise EnvelopeError("bad_padding")
    obj = parse_payload(payload)                                                                    # 14
    if not sender_may_send(obj, env["kind"], env["sender_device"], state, me):                      # 15 (may raise Held)
        raise EnvelopeError("not_allowed")
    seen.add((env["sender"], env["seq"]))
    return obj


def server_check(raw: bytes, state, now: int, seen: dict) -> str:
    """What a server checks before storing an upload (section 7.5).

    seen: (sender_device_id, seq) -> SHA-256 of the stored upload. Returns "stored",
    or "duplicate" when exactly these bytes were stored before; raises EnvelopeError.
    """
    digest = hashlib.sha256(raw).digest()
    try:
        env = _common_checks(raw, state, now, seen)
    except EnvelopeError as e:
        if e.reason == "replay":
            p = parse_envelope(raw)
            if seen[(p["sender"], p["seq"])] == digest:
                return "duplicate"                # posting is idempotent
        raise
    recips = env["recipients"]
    if any(x[2] not in BODY_LEN for x in recips):
        raise EnvelopeError("bad_wraps")          # a suite this server doesn't know: it can't cut the copies
    try:
        _, _, bodies = split_upload(raw)
    except DecodeError:
        raise EnvelopeError("malformed")          # the bodies aren't exactly as the recipients say
    if any(body_hash(b) != x[3] for x, b in zip(recips, bodies)):
        raise EnvelopeError("bad_wrap_body")
    receiving = {d.device_id for d in state.receiving_devices()}
    presence = {d.device_id for d in state.presence_devices()}
    named = [x[0] for x in recips]
    if any(rid in presence for rid in named):
        # A presence device gets one thing: a direct envelope, to it alone, from a phone or tablet,
        # with a fixed lifetime that says nothing about what it carries (7.5).
        if env["kind"] != DIRECT or len(named) != 1 or env["sender_device"].kind not in (PHONE, TABLET):
            raise EnvelopeError("bad_wraps")
        if env["ttl_s"] != PRESENCE_TTL_S:
            raise EnvelopeError("bad_ttl")
    elif any(rid not in receiving for rid in named):
        raise EnvelopeError("bad_wraps")
    if not TTL_MIN <= env["ttl_s"] <= TTL_MAX:
        raise EnvelopeError("bad_ttl")
    if env["kind"] == CIRCLE:
        if state.hashes.index(env["log_head"]) < state.receiving_changed_seq:
            raise EnvelopeError("stale_head")
        if set(named) != receiving - {env["sender"]}:
            raise EnvelopeError("bad_wraps")      # a circle envelope names every receiving device
    sender_pq = env["sender_device"].pq
    if any(x[2] != wrap_suite(sender_pq, state.device(x[0]).pq) for x in recips):
        raise EnvelopeError("bad_wraps")          # the suite 4.6 requires, by the server's current bundles
    seen[(env["sender"], env["seq"])] = digest
    return "stored"


# --- payloads (section 8) -------------------------------------------------------------------

MAX_DEPTH, MAX_STRING, MAX_AVATAR, MAX_ARRAY, MAX_INT = 8, 4096, 43_700, 256, 2**53 - 1
CIRCLE_TYPES = frozenset(("loc", "hb", "evt", "checkin", "sos", "profile", "chat", "walk", "pause_req", "pause_deny",
                          "watch_grant", "refresh_req", "refresh"))
DIRECT_TYPES = frozenset(("sig", "welcome", "ik"))
OBJECT_TYPES = {"place": ("id", 8)}        # stored objects only (8.7): type -> identity field and its size in bytes
KIND_MAY_SEND = {WEB: frozenset(("sig", "refresh_req"))}      # a Home Assistant device sends nothing (step 5)
PRESENCE_TTL_S = 86_400                    # every envelope to a presence device lives exactly a day (7.5)
PRESENCE_STATES = ("home", "away", "unknown")
ROLE_RULES = frozenset(("pause_req", "pause_deny"))        # types whose sender rule needs roles


class Held(Exception):
    """The last check needs roles this device doesn't know, because its private state is frozen
    (6.5; step 15 of 7.6, step 10 of 8.7), or a stored object needs an epoch secret the device
    lacks (step 8 of 8.7). The envelope or object is neither accepted nor refused; the caller
    keeps it and opens it again once the device has caught up."""


def payload_bytes(obj: dict) -> bytes:
    """Compact JSON, UTF-8, keys in insertion order (any order is valid on receipt)."""
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _bad_constant(_):
    raise ValueError("NaN and Infinity are not JSON")


def _within_limits(v, depth: int, avatar: bool = False):
    """Returns v with whole floats turned into ints; raises ValueError outside the limits of 8.1."""
    if isinstance(v, bool) or v is None:
        return v
    if isinstance(v, str):
        # encode() raises ValueError on an unpaired surrogate, which JSON's \u escapes can smuggle in
        if len(v.encode("utf-8")) > (MAX_AVATAR if avatar else MAX_STRING):
            raise ValueError("string too long")
        return v
    if isinstance(v, (int, float)):
        if isinstance(v, float):
            if v != v or v in (float("inf"), float("-inf")) or v != int(v):
                raise ValueError("not a whole number")
            v = int(v)
        if abs(v) > MAX_INT:
            raise ValueError("number out of range")
        return v
    if depth > MAX_DEPTH:
        raise ValueError("nested too deeply")
    if isinstance(v, list):
        if len(v) > MAX_ARRAY:
            raise ValueError("array too long")
        return [_within_limits(x, depth + 1) for x in v]
    out = {}
    for k, x in v.items():
        if len(k.encode("utf-8")) > MAX_STRING:
            raise ValueError("key too long")
        out[k] = _within_limits(x, depth + 1, avatar=(depth == 1 and k == "avatar"))
    return out


def no_repeated_keys(pairs):
    """An object as json.loads builds it, refusing one that repeats a key (8.1), so that no two readers of
    one payload can disagree about which value counts. json.loads hands over each key as the string it
    decodes to, so a key written with a \\u escape repeats its plain form."""
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("a key repeats")
    return obj


def parse_payload(raw: bytes) -> dict:
    """Step 14: UTF-8 JSON, an object with a string "t", within the limits of section 8.1."""
    try:
        obj = json.loads(raw.decode("utf-8"), parse_constant=_bad_constant, object_pairs_hook=no_repeated_keys)
        if not isinstance(obj, dict) or not isinstance(obj.get("t"), str):
            raise ValueError("not an object with a type")
        return _within_limits(obj, 1)
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise EnvelopeError("bad_payload")


def _b64_field(obj: dict, name: str, size: int):
    v = obj.get(name)
    if not isinstance(v, str):
        return None
    try:
        b = unb64u(v)
    except DecodeError:
        return None
    return b if len(b) == size else None


def epoch_secrets_from(obj: dict, state):
    """Section 8.5: the epoch secrets a `welcome` or `refresh` gives, each checked against the log.

    Item i of `epochs` is the secret of epoch `first` + i, where `first` is 0 when absent. Returns
    None when the log doesn't hold the payload's `head` yet: the device verifies the log up to it
    and looks again. Otherwise returns {epoch: secret} for the items that match their commitments.
    An item that isn't a 32-byte base64url secret, has no commitment or doesn't match is dropped on
    its own; a payload without a usable `head`, `first` or `epochs` gives nothing."""
    head = _b64_field(obj, "head", 32)
    if head is None:
        return {}
    if head not in state.hashes:
        return None
    first, epochs = obj.get("first", 0), obj.get("epochs")
    if type(first) is not int or first < 0 or not isinstance(epochs, list):      # bool is not a number here
        return {}
    out = {}
    for i, item in enumerate(epochs):
        epoch, secret = first + i, _b64_field({"s": item}, "s", 32)
        commit = state.commits.get(epoch)
        if secret is not None and commit is not None and epoch_commit(epoch, secret) == commit:
            out[epoch] = secret
    return out


def sender_may_send(obj: dict, kind: int, sender, state, me: bytes) -> bool:
    """Step 15: the Kind and Sent by columns of section 8.2 and the rules under the table.
    sender: the sending Device; me: the receiving device's ID. Raises Held when the rule
    needs roles and this device's private state is frozen."""
    t = obj["t"]
    mine = state.device(me)
    if mine is not None and mine.kind in PRESENCE_KINDS:
        return _presence_ok(obj, kind, sender)
    # On a receiving device `presence` is a type this document doesn't define here: it passes from
    # a phone or tablet, in either kind of envelope, and the app ignores it (8.2).
    if sender.kind in KIND_MAY_SEND and t not in KIND_MAY_SEND[sender.kind]:
        return False
    if (t in CIRCLE_TYPES and kind != CIRCLE) or (t in DIRECT_TYPES and kind != DIRECT) or t in OBJECT_TYPES:
        return False
    if t in ROLE_RULES and state.private_unknown_from is not None:
        raise Held()
    member = state.members[sender.account_id]
    if t == "pause_req":
        return member.role == TEEN
    if t == "pause_deny":
        teen = state.members.get(_b64_field(obj, "teen", 16))
        return teen is not None and teen.role == TEEN and sender.account_id in teen.guardians
    if t == "welcome":
        mine = state.device(me)
        return mine is not None and mine.added_by == sender.account_id
    if t == "watch_grant":
        raw = _b64_field(obj, "grant", GRANT_LEN)
        return raw is not None and parse_watch_grant(raw)["watched_device_id"] == sender.device_id
    if t == "ik":
        mine, seed = state.device(me), _b64_field(obj, "ik", 32)
        return (mine is not None and seed is not None and mine.account_id == sender.account_id
                and ed25519_public(seed) == member.ik_pub)
    return True


def _presence_ok(obj: dict, kind: int, sender) -> bool:
    """Step 15 on a presence device: only `presence`, direct, from a phone or tablet, with a
    `state` it knows; with `home` or `away` a whole-number `ts`; a `name`, if any, a string."""
    if obj["t"] != "presence" or kind != DIRECT or sender.kind not in (PHONE, TABLET):
        return False
    state = obj.get("state")
    if state not in PRESENCE_STATES:
        return False
    if state != "unknown" and (type(obj.get("ts")) is not int or obj["ts"] < 0):
        return False
    return "name" not in obj or isinstance(obj["name"], str)


def place_id(creator: bytes, n: bytes) -> bytes:
    return H("place-id", creator + n)[:8]


def count_times(payload: dict, sent_at: int, received_at: int, now: int):
    """How a receiver counts the times in an envelope it opened at `now` (section 8.2, times that lie ahead).

    Returns the payload with its times lowered, and what `sent_at` and `received_at` count as.
    """
    ahead = max(0, sent_at - now)
    counted = dict(payload)
    ts = payload.get("ts")
    if type(ts) is int:
        by = ahead + max(0, ts - sent_at)
        counted["ts"] = ts - by
        kind = payload.get("t")
        if kind == "loc" and isinstance(payload.get("prev"), list):
            counted["prev"] = [[p[0] - by] + p[1:] if isinstance(p, list) and p and type(p[0]) is int else p
                               for p in payload["prev"]]
        goes_along = {("walk", None): "until", ("evt", "drive_end"): "start"}.get(
            (kind, payload.get("k") if kind == "evt" else None))
        if goes_along and type(payload.get(goes_along)) is int:
            counted[goes_along] = payload[goes_along] - by
    return counted, sent_at - ahead, min(received_at, now)


APPROX_CELL_E7 = 200_000            # 0.02 degrees
APPROX_MIN_ACCURACY_M = 2000


def approx_e7(lat_e7: int, lon_e7: int):
    """Snap a position to the centre of its 0.02-degree grid cell (section 8.3)."""
    lat = min(lat_e7, 899_999_999)
    lon = lon_e7 - 3_600_000_000 if lon_e7 >= 1_800_000_000 else lon_e7
    c = APPROX_CELL_E7
    return (lat // c) * c + c // 2, (lon // c) * c + c // 2
