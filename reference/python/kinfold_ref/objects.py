# SPDX-License-Identifier: Apache-2.0
"""Stored objects (PROTOCOL.md section 8.7)."""
from .crypto import VERSION, H, aead_open, aead_seal, kdf, sign, verify
from .encoding import DecodeError, Reader, unpad, u8, u32, u64, vec32
from .envelope import OBJECT_TYPES, EnvelopeError, Held, _b64_field, parse_payload, place_id
from .identity import PHONE, TABLET
from .log import TEEN, epoch_commit

OBJECT_HEADER_LEN = 93                     # the AEAD's associated data: version to log_head
MAX_OBJECT = 93 + 12 + 4 + 65536 + 16 + 64  # 65,725 bytes: a payload in the largest bucket
REPAIR_MAX_JUMP = 2 ** 32                  # how far one revision may raise rev in repair mode
WRITERS = (PHONE, TABLET)                  # the device kinds that write stored objects


class ObjectError(Exception):
    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


def object_key(epoch_secret: bytes) -> bytes:
    return kdf(epoch_secret, "object-key", 32)


def object_id(t: str, key: bytes) -> bytes:
    """object_id = H("object-id", t || 0x00 || key)[0:16]: the type and its identity field."""
    return H("object-id", t.encode("utf-8") + b"\x00" + key)[:16]


# --- writing ------------------------------------------------------------------------------

def object_header(circle_id, oid, rev, author, epoch, log_head) -> bytes:
    return u8(VERSION) + circle_id + oid + u64(rev) + author + u32(epoch) + log_head


def build_object(author_dsk_seed: bytes, hdr: bytes, epoch_secret: bytes, nonce: bytes, padded: bytes) -> bytes:
    """hdr: object_header(...); padded: Pad(payload), or other bytes to build a faulty object."""
    body = hdr + nonce + vec32(aead_seal(object_key(epoch_secret), nonce, padded, hdr))
    return body + sign(author_dsk_seed, "object", body)


# --- reading -------------------------------------------------------------------------------

def parse_object(raw: bytes) -> dict:
    r = Reader(raw)
    version, cid, oid, rev = r.u8(), r.take(16), r.take(16), r.u64()
    author, epoch, head, nonce = r.take(16), r.u32(), r.take(32), r.take(12)
    ct, sig = r.vec32(), r.take(64)
    r.end()
    return dict(version=version, circle_id=cid, object_id=oid, rev=rev, author=author, epoch=epoch, log_head=head,
                nonce=nonce, ct=ct, sig=sig)


def _common_checks(raw: bytes, state) -> dict:
    """Steps 1 to 6, which a server makes too."""
    try:
        o = parse_object(raw)                                             # 1
    except DecodeError:
        raise ObjectError("malformed")
    if o["version"] != VERSION:                                           # 2
        raise ObjectError("bad_version")
    if o["circle_id"] != state.circle_id:                                 # 3
        raise ObjectError("wrong_circle")
    dev = state.device(o["author"])                                       # 4
    if dev is None or dev.kind not in WRITERS:
        raise ObjectError("sender_not_active")
    if not verify(dev.dsk_pub, "object", raw[:-64], o["sig"]):            # 5
        raise ObjectError("bad_signature")
    if o["log_head"] not in state.hashes:                                 # 6
        raise ObjectError("unknown_log_head")
    o["author_device"] = dev
    return o


def open_object(raw: bytes, state, secrets: dict, accepted: tuple = None) -> dict:
    """Check and decrypt a stored object for a device (section 8.7, steps 1 to 10).

    state: the device's log State, with its private fields; secrets: {epoch: secret} for the epoch
    secrets it holds; accepted: (rev, raw) of the latest revision of this object the device has
    accepted, or None. Returns the payload. Raises ObjectError, or Held when the object has to wait
    for an epoch secret or for this device's private state (6.5).
    """
    o = _common_checks(raw, state)
    acc_rev, acc_raw = accepted or (0, None)
    if raw != acc_raw and o["rev"] <= acc_rev:                            # 7
        raise ObjectError("stale_rev")
    if o["epoch"] > state.epoch:                                          # 8
        raise ObjectError("bad_epoch")
    secret = secrets.get(o["epoch"])
    if secret is None or epoch_commit(o["epoch"], secret) != state.commits.get(o["epoch"]):
        raise Held("epoch secret")                # ask with refresh_req (8.5) and look again when it arrives
    padded = aead_open(object_key(secret), o["nonce"], o["ct"], raw[:OBJECT_HEADER_LEN])
    if padded is None:
        raise ObjectError("bad_ciphertext")
    payload = unpad(padded)
    if payload is None:
        raise ObjectError("bad_padding")
    try:
        obj = parse_payload(payload)
    except EnvelopeError:
        raise ObjectError("bad_payload")
    t = obj["t"]                                                          # 9
    field = OBJECT_TYPES.get(t)
    key = _b64_field(obj, *field) if field else None
    if key is None or object_id(t, key) != o["object_id"]:
        raise ObjectError("wrong_object")
    if state.private_unknown_from is not None:                            # 10: every object type's rule needs roles
        raise Held("frozen")
    if not may_write(obj, o["author_device"], state):
        raise ObjectError("not_allowed")
    return obj


def may_write(obj: dict, author, state) -> bool:
    """Step 10: the rules of section 8.2 for the object's type. author: the writing Device."""
    member = state.members[author.account_id]
    if obj["t"] == "place":
        creator, n, pid = _b64_field(obj, "creator", 16), _b64_field(obj, "n", 8), _b64_field(obj, "id", 8)
        if creator is None or n is None or pid != place_id(creator, n):
            return False
        return member.role != TEEN or creator == author.account_id
    return False


def server_check(raw: bytes, state, store: dict, repair: bool = False) -> str:
    """What a server checks before storing a revision (section 8.7).

    store: object_id -> the raw revision the server holds, updated on success. repair: the repair
    path, open only while the server is in repair mode. Returns "stored", or "duplicate" when these
    are the very bytes it holds (a retry after a lost reply); raises ObjectError.
    """
    held = store.get(raw[17:33])
    if held == raw:
        return "duplicate"
    o = _common_checks(raw, state)
    held_rev = parse_object(held)["rev"] if held is not None else 0
    if repair:
        if o["epoch"] > state.epoch:
            raise ObjectError("bad_epoch")
        if not held_rev < o["rev"] <= held_rev + REPAIR_MAX_JUMP:
            raise ObjectError("stale_rev")
    else:
        if o["epoch"] != state.epoch:
            raise ObjectError("bad_epoch")
        if state.rekey_pending:
            raise ObjectError("rekey_pending")
        if o["rev"] != held_rev + 1:
            raise ObjectError("stale_rev")
    store[o["object_id"]] = raw
    return "stored"
