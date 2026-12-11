# SPDX-License-Identifier: Apache-2.0
"""Primitives for suites 0x0001 and 0x0002 (PROTOCOL.md section 3).

H, Sign and KDF are domain-separated by ASCII labels "kinfold/v0/<purpose>".
Suite 0x0001's HPKE is RFC 9180 base mode with DHKEM(X25519, HKDF-SHA256),
HKDF-SHA256 and AES-256-GCM, implemented here from the RFC and checked against
its vectors. Suite 0x0002's is the same with X-Wing (KEM 0x647A) in place of
DHKEM, done by the `cryptography` library (OpenSSL); only the byte checks of
section 3.5 and the expansion of a seed into the library's key are done here.
"""
import hashlib
import hmac

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey, MLKEM768PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.hpke import (AEAD, KDF, KEM, MLKEM768X25519PrivateKey, MLKEM768X25519PublicKey,
                                                 Suite)

from .encoding import u8, u16, vec16

LABEL_PREFIX = "kinfold/v0/"   # rename the project -> change this and regenerate the vectors
VERSION = 0
SUITE = 0x0001          # every structure's suite, and the X25519 wraps'
SUITE_XWING = 0x0002    # X-Wing wraps (3.1)

_RAW = dict(encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw)


def label(purpose: str) -> bytes:
    return (LABEL_PREFIX + purpose).encode("ascii")


def H(purpose: str, data: bytes) -> bytes:
    """H(label, data) = SHA-256(vec16(label) || data)."""
    return hashlib.sha256(vec16(label(purpose)) + data).digest()


# --- Ed25519 -----------------------------------------------------------------

def ed25519_public(seed: bytes) -> bytes:
    return Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes(**_RAW)


def sign(seed: bytes, purpose: str, data: bytes) -> bytes:
    """Sign(sk, label, data) = Ed25519(sk, vec16(label) || data)."""
    return Ed25519PrivateKey.from_private_bytes(seed).sign(vec16(label(purpose)) + data)


ED25519_L = 2**252 + 27742317777372353535851937790883648493      # order of the base point
P25519 = 2**255 - 19
ED25519_SMALL_ORDER_Y = frozenset(bytes.fromhex(h) for h in (       # y of the 8 small-order points
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0100000000000000000000000000000000000000000000000000000000000000",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"))


def ed25519_point_rejected(enc: bytes) -> bool:
    """Checks 2 and 3 of section 3.3 on a public key or on R: true when the
    encoding is non-canonical (y >= p) or names a small-order point."""
    if len(enc) != 32:
        return True
    y = bytes(enc[:31]) + bytes([enc[31] & 0x7F])       # clear the sign bit
    return int.from_bytes(y, "little") >= P25519 or y in ED25519_SMALL_ORDER_Y


def ed25519_key_invalid(pub: bytes) -> bool:
    """An "invalid key" in the sense of section 3.3."""
    return ed25519_point_rejected(pub)


def verify_raw(pub: bytes, msg: bytes, sig: bytes) -> bool:
    """Strict Ed25519 verification (section 3.3): the byte checks first, then the
    library's single-signature, cofactorless check."""
    if len(sig) != 64 or int.from_bytes(sig[32:], "little") >= ED25519_L:
        return False
    if ed25519_point_rejected(pub) or ed25519_point_rejected(sig[:32]):
        return False
    try:
        Ed25519PublicKey.from_public_bytes(pub).verify(sig, msg)
        return True
    except (InvalidSignature, ValueError):
        return False


def verify(pub: bytes, purpose: str, data: bytes, sig: bytes) -> bool:
    return verify_raw(pub, vec16(label(purpose)) + data, sig)


# --- X25519, HKDF, AES-GCM -----------------------------------------------------

X25519_LOW_ORDER = frozenset(bytes.fromhex(h) for h in (
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0100000000000000000000000000000000000000000000000000000000000000",
    "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
    "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"))


def x25519_key_invalid(pub: bytes) -> bool:
    """An "invalid key" in the sense of section 3.5: top bit set, not below p, or low order."""
    return (len(pub) != 32 or pub[31] & 0x80 != 0 or int.from_bytes(pub, "little") >= P25519
            or bytes(pub) in X25519_LOW_ORDER)


def x25519_public(sk: bytes) -> bytes:
    return X25519PrivateKey.from_private_bytes(sk).public_key().public_bytes(**_RAW)


def hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    return hmac.new(salt if salt else bytes(32), ikm, hashlib.sha256).digest()


def hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes:
    out, block, i = b"", b"", 1
    while len(out) < length:
        block = hmac.new(prk, block + info + bytes([i]), hashlib.sha256).digest()
        out += block
        i += 1
    return out[:length]


def kdf(ikm: bytes, purpose: str, length: int) -> bytes:
    """KDF(ikm, label, L) = HKDF-Expand(HKDF-Extract(zeros, ikm), vec16(label), L)."""
    return hkdf_expand(hkdf_extract(b"", ikm), vec16(label(purpose)), length)


def aead_seal(key: bytes, nonce: bytes, pt: bytes, aad: bytes) -> bytes:
    return AESGCM(key).encrypt(nonce, pt, aad)


def aead_open(key: bytes, nonce: bytes, ct: bytes, aad: bytes):
    """Returns the plaintext, or None if authentication fails."""
    try:
        return AESGCM(key).decrypt(nonce, ct, aad)
    except InvalidTag:
        return None


# --- HPKE (RFC 9180), base mode, single-shot ------------------------------------

KEM_ID, KDF_ID, AEAD_ID = 0x0020, 0x0001, 0x0002
_KEM = b"KEM" + u16(KEM_ID)
_HPKE = b"HPKE" + u16(KEM_ID) + u16(KDF_ID) + u16(AEAD_ID)


def _lx(salt, sid, lab, ikm):
    return hkdf_extract(salt, b"HPKE-v1" + sid + lab + ikm)


def _le(prk, sid, lab, info, length):
    return hkdf_expand(prk, u16(length) + b"HPKE-v1" + sid + lab + info, length)


def hpke_derive_key_pair(ikm: bytes):
    sk = _le(_lx(b"", _KEM, b"dkp_prk", ikm), _KEM, b"sk", b"", 32)
    return sk, x25519_public(sk)


def _dh(sk: bytes, pk: bytes) -> bytes:
    # cryptography raises ValueError when the shared secret is all zeros (RFC 9180 7.1.4)
    return X25519PrivateKey.from_private_bytes(sk).exchange(X25519PublicKey.from_public_bytes(pk))


def _shared_secret(dh: bytes, enc: bytes, pk_r: bytes) -> bytes:
    return _le(_lx(b"", _KEM, b"eae_prk", dh), _KEM, b"shared_secret", enc + pk_r, 32)


def hpke_key_schedule(shared_secret: bytes, info: bytes):
    ctx = u8(0) + _lx(b"", _HPKE, b"psk_id_hash", b"") + _lx(b"", _HPKE, b"info_hash", info)
    secret = _lx(shared_secret, _HPKE, b"secret", b"")
    return _le(secret, _HPKE, b"key", ctx, 32), _le(secret, _HPKE, b"base_nonce", ctx, 12)


def hpke_setup_sender(pk_r: bytes, info: bytes, ikm_e: bytes):
    """Returns (enc, shared_secret, key, base_nonce). ikm_e must be 32 fresh random
    bytes in production; test vectors fix it so the output is reproducible."""
    sk_e, pk_e = hpke_derive_key_pair(ikm_e)
    ss = _shared_secret(_dh(sk_e, pk_r), pk_e, pk_r)
    key, base_nonce = hpke_key_schedule(ss, info)
    return pk_e, ss, key, base_nonce


def hpke_seal(pk_r: bytes, info: bytes, aad: bytes, pt: bytes, ikm_e: bytes):
    enc, _, key, nonce = hpke_setup_sender(pk_r, info, ikm_e)
    return enc, aead_seal(key, nonce, pt, aad)


def hpke_open(enc: bytes, sk_r: bytes, info: bytes, aad: bytes, ct: bytes):
    """Returns the plaintext, or None on any failure."""
    try:
        dh = _dh(sk_r, enc)
    except ValueError:
        return None
    ss = _shared_secret(dh, enc, x25519_public(sk_r))
    key, nonce = hpke_key_schedule(ss, info)
    return aead_open(key, nonce, ct, aad)


# --- X-Wing (suite 0x0002) --------------------------------------------------------

XWING_PK_LEN, XWING_ENC_LEN, XWING_SEED_LEN = 1216, 1120, 32
MLKEM_Q = 3329
_XWING = Suite(KEM.MLKEM768_X25519, KDF.HKDF_SHA256, AEAD.AES_256_GCM)


def xwing_key_invalid(pub: bytes) -> bool:
    """An "invalid key" in the sense of section 3.5: not 1,216 bytes, an ML-KEM value of 3,329
    or more in the first 1,152 bytes, or an invalid X25519 key in the last 32."""
    if len(pub) != XWING_PK_LEN:
        return True
    for i in range(0, 1152, 3):
        b0, b1, b2 = pub[i], pub[i + 1], pub[i + 2]
        if b0 + 256 * (b1 & 0x0F) >= MLKEM_Q or (b1 >> 4) + 16 * b2 >= MLKEM_Q:
            return True
    return x25519_key_invalid(pub[1184:])


def _xwing_private(seed: bytes):
    """X-Wing's key generation from a 32-byte seed: SHAKE256(seed, 96) gives the ML-KEM-768
    seed (64 bytes) and the X25519 private key (32). The library builds the key from both."""
    exp = hashlib.shake_256(seed).digest(96)
    return MLKEM768X25519PrivateKey(MLKEM768PrivateKey.from_seed_bytes(exp[:64]),
                                    X25519PrivateKey.from_private_bytes(exp[64:]))


def xwing_public(seed: bytes) -> bytes:
    exp = hashlib.shake_256(seed).digest(96)
    m = MLKEM768PrivateKey.from_seed_bytes(exp[:64]).public_key().public_bytes(**_RAW)
    return m + x25519_public(exp[64:])


def xwing_seal(pub: bytes, info: bytes, pt: bytes):
    """Seal(0x0002, ...): (enc, ct) with fresh randomness from the library. A key that fails
    xwing_key_invalid is refused before the library sees it (3.5)."""
    if xwing_key_invalid(pub):
        raise ValueError("sealing to an invalid X-Wing key")
    key = MLKEM768X25519PublicKey(MLKEM768PublicKey.from_public_bytes(pub[:1184]),
                                  X25519PublicKey.from_public_bytes(pub[1184:]))
    out = _XWING.encrypt(pt, key, info=info)
    return out[:XWING_ENC_LEN], out[XWING_ENC_LEN:]


def xwing_open(enc: bytes, seed: bytes, info: bytes, ct: bytes):
    """Open(0x0002, ...): the plaintext, or None. An enc whose X25519 half is an invalid
    key fails before the library is called (3.5)."""
    if len(enc) != XWING_ENC_LEN or x25519_key_invalid(enc[-32:]):
        return None
    try:
        return _XWING.decrypt(enc + ct, _xwing_private(seed), info=info)
    except Exception:           # the library raises InvalidTag, or ValueError on a bad encapsulation
        return None
