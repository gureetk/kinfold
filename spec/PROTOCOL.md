# Kinfold protocol, version 0

**Status:** draft 0.3, November 2026. Not stable: anything here may change before 1.0, and v0 makes no promise of compatibility with later versions. Draft 0.3 applies the November 2026 design review; Appendix D lists what changed since draft 0.2, and Appendix E what has changed since, on the way to draft 0.4. The test vectors and the three reference implementations in the repository implement this draft with those changes (§17).
**License:** [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Test vectors: CC0 1.0.
**Labels:** every domain-separation label starts with `kinfold/v0/` (one constant in the reference implementation).

This document specifies the bytes that Kinfold apps, servers and web devices exchange: identities and devices, the circle member log, encrypted envelopes, payloads, invites, device linking, recovery kits, safety codes, share links, server login, silence watches and push. The HTTP API that carries these objects is in [API.md](API.md). Test vectors are in [vectors/kinfold-v0.json](vectors/kinfold-v0.json). The reference implementation is in `reference/python`; `reference/js` and `reference/go` are written from this document alone and check the same vectors.

---

## Contents

1. Introduction
2. Encoding
3. Cryptography
4. Accounts and devices
5. The member log: format
6. The member log: validation
7. Envelopes
8. Payloads
9. Invites and joining
10. Linking devices and recovery
11. Safety codes
12. Share links
13. Server identity and login
14. Silence watches, wake-ups and push
15. Security considerations
16. Registries
17. Test vectors and conformance
- Appendix A. Design decisions
- Appendix B. Open questions
- Appendix C. Implementation notes
- Appendix D. Changes since draft 0.2
- Appendix E. Changes after draft 0.3

---

## 1. Introduction

### 1.1 Goals

- **The server can't read what families share.** Locations, names, avatars, places, chat, roles, guardian relationships, teen rules and pauses are encrypted on the device.
- **The server can't change who is in a circle.** Membership lives in a hash-chained log of entries signed by members' devices. Phones encrypt only to devices that appear in a log they have verified.
- **Every device reaches the same conclusion.** Given the same log and the same keys, every honest client computes the same members, roles and rules, including for entries that break the rules.
- **Implementable with platform crypto.** Everything uses primitives available in CryptoKit (iOS 17+), Tink or the Android platform, Go's standard library and browser WebCrypto: X25519, Ed25519, HKDF-SHA-256, AES-256-GCM, SHA-256/512 and HPKE (RFC 9180) built from them.

### 1.2 What the server learns

The server is given: account IDs and identity public keys; device IDs, device kinds, public keys, and the protocol version and features each device advertises; which accounts are in which circle; **which members are circle admins** (§6.4 explains why this flag is public); each circle's public options and the invite IDs it has used (§6.4); when membership changes and when a new key epoch starts; envelope sizes (padded to buckets), timing, kind, sender device, recipient devices and time-to-live; which uploads ask for a wake-up (§14.3); silence-watch grants and registrations (§14.1); for stored objects, their IDs, padded sizes, revision numbers and authors, and the account that wrote each one first (§8.7); IP addresses at connection time. Where the operator has installed address search (API.md §13), it is also given the text of every search a person makes for an address, and the middle of the downloaded map it is made on, which is what a search is near.

The server is never given: positions, names, avatars, places, chat, check-ins, SOS details, the circle's name, who is a teen, who guards whom, teen rules, pauses, or the content of any policy change.

**What it can still infer.** Padding hides sizes and types, not relationships or rhythm:

- Silence watches point from guardians to teens' phones, and only guardians and admins author `POLICY` entries, so a server can usually work out who is a teen and who guards them.
- An upload that asks for a wake-up is an alert of some kind (§14.3), though the server can't tell an SOS from an arrival. In context it can guess more: a wake-up in the middle of a drive from a phone it takes for a teen's is probably a speed or phone-use alert, and a wake-up followed by uploads every few seconds is probably an SOS, or a safe walk running late. A device that has asked for forty wake-ups within an hour and asks for another has an SOS, a check-in, a request for one or a safe walk to tell of, since it keeps its last ones for those (§14.3).
- Upload rhythm shows whether a phone is still, walking or driving. IP addresses show roughly where a phone is and whether it is on its home network.
- A direct envelope that asks for a wake-up with `notify` is either a `welcome`, right after someone joins or adds a device, or a request to check in (§8.2). So the server sees who asks whom to check in, and roughly when the person asked answers, since a check-in is an alert too.
- Device features (§16.7) show which phones can follow a safe walk, and which can be asked to check in.
- An envelope to a Home Assistant install is a `presence` (§8.2), and which phones send them shows who lets the install see them. A phone sends one at once only with an arrival at or departure from the install's place, and otherwise once every 15 minutes beside an upload it makes anyway. So a `presence` right after an alert, off that rhythm, tells the server that someone came to or left that place, usually the family's home. The install connects from the home's own network, so the server also learns that address.

- A web device's map draws from tiles it fetches from the server (API.md §13), so the server sees which area the map shows. When the map moves by itself, to follow the circle or show one person, it MUST show whole blocks: the zoom-11 tiles that hold the positions, fitted in the map and no closer, so that every position inside a block fetches the same tiles. A block is about 20 km across at the equator and about 13 km at latitude 49°. So the server still learns which block each person in view is in, and, from when the map moves, roughly when someone in view crosses into another block. A person who zooms in further shows the server the smaller area they look at. Phones draw from regions they downloaded whole, and show the server nothing this way.

A Home Assistant install learns the public log, as the server has it, and `presence` from those who allow it (§15).

Hiding these is out of scope for v0. Documentation for users SHOULD say so plainly and SHOULD NOT claim that the server learns nothing.

### 1.3 Conventions

The key words MUST, MUST NOT, SHOULD, SHOULD NOT and MAY are to be interpreted as described in BCP 14 (RFC 2119, RFC 8174) when, and only when, they appear in all capitals.

- **Account:** a person, identified by an identity key.
- **Device:** a phone, tablet, web browser, Home Assistant install or recovery key acting for an account, with its own keys (§16.3).
- **Receiving device:** a device of kind 1–3 (phone, tablet, web). It receives circle envelopes and the circle's epoch secrets.
- **Presence device:** a device of kind 6 (a Home Assistant install). It has an encryption key, but receives only `presence` envelopes (§8.2) and never an epoch secret.
- A recovery device (kind 5) has no encryption key and never receives anything.
- **Circle:** a group of accounts sharing with each other, defined by its member log.
- **Client:** software on a device. **Server:** the family's Kinfold server.
- `‖` is byte concatenation. `x[a:b]` is bytes a (inclusive) to b (exclusive) of x.

### 1.4 Overview

```mermaid
flowchart LR
  IK["Identity key (per person)"] -->|signs| CERT["Device certificate"]
  CERT -->|introduces| DSK["Device signing key"]
  DSK -->|signs| BUNDLE["Key bundle: device encryption key"]
  DSK -->|signs| ENTRY["Member log entries"]
  DSK -->|signs| ENV["Envelopes"]
  ENTRY -->|"add/remove members and devices,<br/>encrypted roles and rules"| STATE["Circle state"]
  STATE -->|"who to encrypt to"| ENV
  BUNDLE -->|"HPKE wraps"| ENV
```

---

## 2. Encoding

All structures are byte strings built by concatenating fields in order, with no padding and no tags.

| Notation | Meaning |
| --- | --- |
| `u8`, `u16`, `u32`, `u64` | Unsigned integers, big-endian |
| `bytes x[N]` | Exactly N bytes |
| `vec16 x` | `u16` length in bytes, then that many bytes |
| `vec32 x` | `u32` length in bytes, then that many bytes |
| `ids x` | A `vec16` holding 16-byte IDs; its length MUST be a multiple of 16 and the IDs MUST be strictly ascending (bytewise), so lists never contain duplicates |
| `flag x` | A `u8` that MUST be 0 or 1 |
| strings | UTF-8 inside a `vec16`, no terminator |

**Parsing.** A parser MUST reject input that ends before a field is complete, a length that runs past the end of the input, a `flag` other than 0 or 1, an `ids` list that is not a multiple of 16 bytes or not strictly ascending, and any bytes left over after the last field. These failures have the reason code `malformed`.

**Limits.** The sizes and counts that every implementation must agree on are listed in §16.6. Going over one is an error with the reason code shown there, on every platform alike.

**Text forms.** Binary values shown to people or put in URLs use base64url without padding (RFC 4648 §5). Decoders MUST reject padding, characters outside `A–Z a–z 0–9 - _`, and non-canonical encodings (input whose re-encoding differs).

**Codes.** Structures that people scan travel as QR codes holding a four-character prefix followed by base64url:

| Prefix | Structure | Section |
| --- | --- | --- |
| `KFI0` | Invite | 9.1 |
| `KFL0` | Link code | 10.1 |
| `KFR0` | Recovery kit | 10.4 |
| `KFV0` | Safety code | 11 |
| `KFS0` | Server setup | 13.1 |

None of these is a URL. Apps MUST read `KFL0` and `KFR0` codes only through their own scanner (§10.1).

**Time.** Timestamps are `u64` milliseconds since 1970-01-01T00:00:00Z, ignoring leap seconds.

---

## 3. Cryptography

### 3.1 Cipher suites

| Function | Algorithm |
| --- | --- |
| Signatures | Ed25519 (RFC 8032), pure mode. Private keys are 32-byte seeds |
| Key agreement | X25519 (RFC 7748). Private keys are 32 bytes, clamped by X25519 itself |
| Hash | SHA-256; SHA-512 for safety codes only |
| KDF | HKDF-SHA-256 (RFC 5869) |
| AEAD | AES-256-GCM, 12-byte nonce, 16-byte tag |
| Public-key encryption | HPKE (RFC 9180) base mode: KEM 0x0020 DHKEM(X25519, HKDF-SHA256), KDF 0x0001 HKDF-SHA256, AEAD 0x0002 AES-256-GCM |

Every structure carries `version = 0` and, where it matters, `suite = 0x0001`. A receiver MUST reject other values.

**Suite 0x0002** is suite 0x0001 with one change: public-key encryption is HPKE base mode with KEM 0x647A, X-Wing (ML-KEM-768 with X25519, `draft-connolly-cfrg-xwing-kem`, written out in §3.5), KDF 0x0001 HKDF-SHA256 and AEAD 0x0002 AES-256-GCM. It names only how a secret is sealed to one device, so it appears only on a wrap (§4.6) and a link response (§10.3). Signatures, hashes, the KDF and the AEAD are those of suite 0x0001, and every other structure carries `suite = 0x0001`.

X-Wing is a hybrid: a recording of what was sealed with it stays closed while either ML-KEM-768 or X25519 holds, so it is no weaker than suite 0x0001 if ML-KEM turns out to be. It protects against someone who records traffic today and gets a quantum computer later. It does nothing about forged signatures (§15).

*Why AES-256-GCM:* browsers' WebCrypto offers AES-GCM but not ChaCha20-Poly1305, phones have AES hardware, and Apple's post-quantum HPKE suite (X-Wing) also uses AES-256-GCM. *Why this X-Wing suite:* it is the one combination every target platform offers: CryptoKit's only X-Wing ciphersuite, the only KDF Tink and Conscrypt offer with X-Wing, and in Go's standard library and Python's `cryptography`.

### 3.2 Labels

Every hash, signature and derived key is bound to its purpose by an ASCII label of the form `kinfold/v0/<purpose>`. Section 16.4 lists them all. In this document, `"purpose"` in a function call means the full label `kinfold/v0/purpose`.

### 3.3 Hash, sign, derive

```text
H(label, data)           = SHA-256( vec16(label) ‖ data )
Sign(sk, label, data)    = Ed25519-Sign( sk, vec16(label) ‖ data )
Verify(pk, label, data, sig)
KDF(ikm, label, L)       = HKDF-Expand( HKDF-Extract(salt = 32 zero bytes, ikm), info = vec16(label), L )
```

`vec16(label)` is the label's length as a `u16` followed by its ASCII bytes; for `kinfold/v0/log-hash` that is `00 13` then 19 bytes. Truncated hashes such as `H(…)[0:16]` take the first bytes.

**Strict verification.** Members choose their own keys, and Ed25519 libraries disagree about unusual keys and signatures. A single member could otherwise write a log entry that some phones accept and others call broken. So every implementation MUST make the same checks itself before calling its platform's Ed25519 code.

Read a 32-byte public key, or `R` (the first 32 bytes of a signature), as a little-endian integer and clear its top bit (bit 7 of the last byte) to get `y`. `Verify` MUST return false when any of these holds:

1. `S`, the last 32 bytes of the signature as a little-endian integer, is not below the group order `L = 2^252 + 27742317777372353535851937790883648493`.
2. `y` of the public key or of `R` is not below `p = 2^255 − 19`.
3. `y` of the public key or of `R`, written again as 32 little-endian bytes, is one of the five small-order values:

```text
0000000000000000000000000000000000000000000000000000000000000000
0100000000000000000000000000000000000000000000000000000000000000
26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05
c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a
ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f
```

Otherwise the result is that of RFC 8032 §5.1.7 for a single signature, using the equation without the cofactor, `[S]B = R + [k]A`, with `k` reduced modulo `L` before it is used. Implementations MUST NOT use batch verification. An Ed25519 public key that fails check 2 or 3 is an **invalid key** wherever this document asks for a key check (§4.3, §6.4). A key that passes them but is not a point on the curve needs no separate check: no signature verifies under it.

These checks remove the known differences between the libraries this protocol targets, which verify one signature at a time without multiplying by the cofactor. The W3C Web Cryptography specification asks browsers for the same checks, but an implementation can't rely on its platform for them: Node.js 22, for one, accepts small-order keys. The vectors carry the edge cases, every implementation MUST return the same verdict on each (§17), and a platform's library is trusted only once it has been run against them (Appendix C).

**Signatures needn't repeat.** RFC 8032 signs deterministically, but CryptoKit adds randomness to every signature, so the same key and message give a different signature each time. Every verifier accepts both kinds. Nothing in this protocol signs the same thing twice and expects the same bytes, so an implementation keeps the bytes it signed wherever they must match later: the key bundle a new device commits to while linking (§10.2), or the certificate a phone hands over and then puts in the log (§10.3, §9.4). The vectors hold deterministic signatures; a platform that adds randomness checks that its own signatures verify instead of matching them (§17).

### 3.4 AEAD

`AEAD-Seal(key, nonce, plaintext, aad)` and `AEAD-Open(…)` are AES-256-GCM. Every key in this protocol is either used for exactly one message (with a derived nonce) or used with fresh random 12-byte nonces carried next to the ciphertext.

### 3.5 HPKE

All HPKE use is single-shot base mode with **empty `aad`**; context goes in `info`, which is always a 32-byte `H(…)` value. (Tink's public hybrid API exposes only `info`, called "context info", and RFC 9180 only guarantees `info` up to 64 bytes.)

```text
Seal(suite, pk_R, info, pt)  -> enc, ct (len(pt) + 16 bytes)
Open(suite, enc, sk_R, info, ct) -> pt or failure

suite 0x0001: pk_R is an X25519 key (32 bytes); enc is 32 bytes
suite 0x0002: pk_R is an X-Wing key (1,216 bytes); enc is 1,120 bytes; sk_R is X-Wing's 32-byte seed
```

**X-Wing.** KEM 0x647A is X-Wing as `draft-connolly-cfrg-xwing-kem` defines it, in its revision -06 and the later ones, which have the same bytes (-11 was the latest when this was written); earlier revisions are not covered. A platform's library does all of this; what follows is for checking a library against the vectors, not a recipe for building one.

- A public key is an ML-KEM-768 encapsulation key (1,184 bytes) then an X25519 public key (32): 1,216 bytes. `enc` is an ML-KEM-768 ciphertext (1,088 bytes) then the sender's ephemeral X25519 public key (32): 1,120 bytes.
- The 32-byte private key is a seed. SHAKE-256 over it gives 96 bytes: the first 64 are ML-KEM-768's key-generation seed, and the last 32 are the X25519 private key.
- The shared secret is SHA3-256 over `ss_M ‖ ss_X ‖ ct_X ‖ pk_X ‖ label`: the ML-KEM-768 shared secret (32 bytes), the X25519 shared secret of the sender's ephemeral key and the recipient's X25519 key (32), the ephemeral public key, the recipient's X25519 public key, and the 6-byte label `5c2e2f2f5e5c` (the ASCII characters `\.//^\`), last. It is 32 bytes.
- That shared secret goes straight into RFC 9180's key schedule (§5.1) as the KEM's output, with no DHKEM extract-and-expand, under the suite ID `"HPKE" ‖ 0x647A ‖ 0x0001 ‖ 0x0002`. The KEM ID is 0x647A, not DHKEM's 0x0020; a library that uses another one, or puts the label first, doesn't open the self-test of §4.4.

The sender's encapsulation randomness MUST be fresh for every seal. For suite 0x0001, test vectors fix the ephemeral key by giving `ikmE`, from which RFC 9180 `DeriveKeyPair` produces it; platforms that can't inject an ephemeral key (CryptoKit, Tink, most others) skip the byte-exact "seal" checks and run the "open" checks, which are mandatory. No library fixes X-Wing's randomness, so for suite 0x0002 there are only "open" checks (§17).

**Key check.** Sealing to a low-order X25519 key fails on every platform, so one member publishing such a key could stop everyone else from sending. An X25519 public key is an **invalid key** when its top bit is set, when it is not below `p = 2^255 − 19` as a little-endian integer, or when it is one of these five values:

```text
0000000000000000000000000000000000000000000000000000000000000000
0100000000000000000000000000000000000000000000000000000000000000
e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800
5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157
ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f
```

A key bundle that carries an invalid key is not valid (§4.4).

**X-Wing key check.** The same holds for X-Wing, whose libraries refuse some keys at import and others only when sealing. An X-Wing public key is an **invalid key** unless all three hold:

1. it is exactly 1,216 bytes: an ML-KEM-768 encapsulation key of 1,184 bytes, then an X25519 key of 32;
2. read three bytes at a time from the start, as `b0`, `b1`, `b2`, the 768 twelve-bit values `b0 + 256·(b1 mod 16)` and `⌊b1 / 16⌋ + 16·b2` in its first 1,152 bytes are each below 3,329 (the encoding check of FIPS 203);
3. its last 32 bytes are not an invalid X25519 key under the check above.

These are integer comparisons on the raw bytes, made before any library sees the key, as §3.3's are. X-Wing doesn't ask for the third, yet the libraries this protocol targets refuse to seal to a low-order X25519 half, so it can't be left to them.

**Opening suite 0x0002.** The last 32 bytes of `enc` are the sender's X25519 ephemeral key. If they are an invalid X25519 key, opening fails before the library is called.

### 3.6 Randomness

Secrets, nonces and HPKE ephemeral keys MUST come from the platform's cryptographically secure random generator.

---

## 4. Accounts and devices

### 4.1 Keys

| Key | Type | Held by | Purpose |
| --- | --- | --- | --- |
| Identity key (IK) | Ed25519 | The person's phones and tablets, and their recovery kit if they made one | Vouches for the account's devices; its public half is the basis of safety codes |
| Device signing key (DSK) | Ed25519 | One device; never leaves it | Signs log entries, envelopes, key bundles, watch grants and logins |
| Device encryption key (DEK) | X25519, and beside it an X-Wing key on a device that supports suite 0x0002 | One receiving or presence device; rotated | Receives HPKE wraps |
| Recovery signing key | Ed25519 | Only the printed recovery kit | The DSK of a recovery device (§10.4) |
| Server key | Ed25519 | The server | Signs the server's identity document, login challenges, pushes and move notices |

The first device creates the IK when the account is created. Linking a phone or tablet (§10) copies the IK to it over an encrypted channel, so any of a person's phones can add devices and replacing a phone doesn't change their safety code. Web and Home Assistant devices never receive the IK.

**Storage.** Private keys are stored sealed by the device's security hardware where it has any (the Secure Enclave on iPhone; StrongBox or the TEE on Android) and are excluded from backups. This document requires that they never leave the device except as stated here, and two things more:

- The DSK and DEK have to work while the phone is locked in a pocket. On an iPhone they are sealed under a key in the Keychain that stays on the phone and can be used once the phone was first unlocked after it started. The IK does not have to: it is needed only to link a device, join a circle, make a recovery kit or rotate the identity. A phone or tablet MUST seal the IK under a hardware key that asks for the device passcode or biometrics on every use. Android 10 can't tie a key to each use, so there the hardware key works for 15 seconds after the person last unlocked the phone or passed its check; from Android 11 on it asks every time.
- An app can run as several processes, as an iPhone's app, its two push extensions and its home-screen widget do. A process that doesn't use the DSK or the DEK, as the widget doesn't, MUST NOT be able to use the key they are sealed under: what it shows is sealed under another. An extension has no use for the IK and can't seal one, because the hardware key's record can be read only while the phone is unlocked. So an extension that gets an `ik` message (§8.2) MUST NOT keep the key it carries. It keeps the message as it came, sealed to the device, and the app takes the key from there and seals it the next time it runs.
- So a phone or tablet without a passcode or screen lock MUST NOT set up an account, join a circle with a new account, be linked to an account (§10, direction 1) or recover one with a kit (§10.4). The app asks for a lock first, and checks before it reads a code or asks the server anything, so that nothing is left half done. A lock turned off during one of those steps leaves the IK kept like the device's other keys, and the device seals it as soon as there is a lock again. A lock removed later makes the platform delete the hardware key, and the sealed IK with it: the device goes on seeing and sharing with its circles, and the steps that need the IK tell the person to use another of their phones, or to replace the key (§6.4, `ROTATE_IDENTITY`), which gives this device the new one.
- A device whose security hardware can hold an Ed25519 key without exporting it MAY keep its DSK there instead of sealing it.

**After a loss.** Removing a lost or stolen phone from a circle removes its device key, not its knowledge of the IK. Apps MUST offer to rotate the identity key (§6.4, `ROTATE_IDENTITY`) whenever a phone or tablet is removed as lost. The new key goes to every phone and tablet of the account that a circle's log lists, from the phone that rotates and again from each that gets it. So a phone MUST NOT start a rotation, or send a new key (`ik`, §8.2), while a device of the account that its person removed on it, or called lost, is still in a circle. It keeps trying to take that device out, says that it is still in, and names the phones and tablets that will get the new key before the person agrees to it.

### 4.2 Identifiers

```text
account_id = H("account-id", ik_pub)[0:16]      // of the account's first identity key
device_id  = H("device-id",  dsk_pub)[0:16]
key_id     = H("key-id",     dek_pub ‖ pq_pub)[0:8]     // pq_pub is empty for a bundle without an X-Wing key
```

An account keeps its ID for life. When its identity key rotates, an identity chain (§4.3) ties the new key back to the first one.

### 4.3 Device certificate and identity chain

The account's IK states that a signing key belongs to one of its devices.

```text
struct DeviceCert {                 // 156 bytes
  u8    version = 0;
  u16   suite = 0x0001;
  bytes account_id[16];
  bytes dsk_pub[32];
  u8    device_kind;                // 1 phone, 2 tablet, 3 web, 5 recovery, 6 home-assistant; 4 is retired (§16.3)
  u64   issued_at;
  bytes ik_pub[32];
  bytes sig[64];                    // Sign(IK, "device-cert", the first 60 bytes)
}
```

A certificate is **well-formed** when `version` and `suite` are as shown, `device_kind` is in the registry (§16.3), `ik_pub` and `dsk_pub` are not invalid keys (§3.3), and `sig` verifies under `ik_pub`. Its device ID is `H("device-id", dsk_pub)[0:16]`.

Each rotation of an identity key produces one link:

```text
struct IdentityLink {               // 192 bytes
  bytes old_ik_pub[32];
  bytes new_ik_pub[32];
  bytes old_sig[64];                // Sign(old IK, "identity-rotate", account_id ‖ old_ik_pub ‖ new_ik_pub)
  bytes new_sig[64];                // Sign(new IK, "identity-rotate", account_id ‖ old_ik_pub ‖ new_ik_pub)
}
```

An **identity chain** is a `vec16` of 0 to 8 links. It **proves the account** of a certificate when:

- it is empty and `cert.account_id == H("account-id", cert.ik_pub)[0:16]`; or
- the first link's `old_ik_pub` hashes to `cert.account_id`, each later link's `old_ik_pub` is the link before's `new_ik_pub`, the last `new_ik_pub` is `cert.ik_pub`, no key in it is an invalid key, and every signature verifies with `cert.account_id`.

A person's phones keep the chain with the IK and hand both to newly linked phones (§10.3). An account that has rotated eight times starts a new identity for any further circle.

**After a rotation.** A certificate names the identity key that signed it, so the certificates issued before a rotation no longer name the account's current key. Devices already in a circle's log are not affected: the log knows them by their device keys. But a certificate that is presented again — in `ADD_DEVICE` or `ADD_RECOVERY` for another circle (§6.4), in a join request (§9.2) or as the `sender_cert` of a link response (§10.3) — MUST be under the current identity key. Any phone or tablet that holds the identity key can sign a new certificate for any of the account's devices, its own included, and does so before one is needed.

### 4.4 Key bundle

A device's DSK publishes its current encryption keys and what its software supports.

```text
struct KeyBundle {                  // 154 bytes, or 1,370 with an X-Wing key
  u8    version = 0;
  u16   suite = 0x0001;
  bytes account_id[16];
  bytes device_id[16];
  bytes dek_pub[32];                // X25519
  u64   not_before;
  u64   not_after;
  u8    proto_max;                  // highest protocol version the device's software supports; 0 today
  u32   features;                   // optional features it supports, §16.7; unknown bits are ignored
  vec16 pq_pub;                     // empty, or an X-Wing public key of exactly 1,216 bytes
  bytes sig[64];                    // Sign(DSK, "key-bundle", everything before sig)
}
```

A bundle is **valid for** a device (`dsk_pub`, `account_id`) when `version` and `suite` are as shown, `device_id == H("device-id", dsk_pub)[0:16]`, `account_id` matches, `dek_pub` is not an invalid key (§3.5), `pq_pub` is empty or not an invalid X-Wing key (§3.5), `not_before < not_after ≤ not_before + 35 days` (3,024,000,000 ms), and `sig` verifies under `dsk_pub`. `proto_max` and `features` never affect validity.

**Post-quantum.** A bundle with an X-Wing key says that the device opens suite 0x0002 wraps and makes them; there is no separate feature bit, so a bit and a key can never disagree. A device that can use suite 0x0002 MUST put an X-Wing key in every bundle it publishes, so post-quantum is on wherever both ends can use it, with nothing to choose. Before it first publishes one, and each time the app starts, it MUST run a self-test: open a fixed suite 0x0002 wrap whose answer it knows (the vectors hold one, `post_quantum.self_test`, §17), fail to open that same wrap under another `info`, and seal a secret to its own new key and open it again. In that last step, the device opens the secret with the key as it reads it back from where it keeps it. If any of these fails, or the device can't read its key back, it publishes no X-Wing key, says so where its person can see it, and is a classical device. A phone being linked sends its bundle before it has a certificate to keep its keys under (§10.2), so it reads its key back as soon as it has stored it, and if that fails, it says so and has lost support (below). A phone being recovered (§10.4) holds its certificate before its bundle goes anywhere, so it stores its keys and reads its key back first, as at setup. It runs at each start, not only after an update, because the library can change while the app and the operating system's version stay as they were: Android's Conscrypt and ART are updated through Google Play system updates. Every process that opens or seals with X-Wing runs it first, an iPhone app's extensions as much as the app, and a device that has an X-Wing key already takes that key, as it reads it from where it keeps it, for the last step. A web page runs it each time it loads. A library that follows another version of X-Wing, or a platform that can't keep the key, can then never put a device into a circle as post-quantum, and neither can a library that ignores `info` or doesn't check the tag.

**What one run finds holds for that run.** A device that made an X-Wing key and stored it, and whose self-test fails in a later run, MUST NOT let a bundle with that key leave it, in any way a bundle can: when it registers, in the `GENESIS` of a circle it founds, in a request to join one (§9.2), in an `ADD_DEVICE`, or in an `UPDATE_KEY`. Every other device would seal to that key from then on. While no circle's log holds an X-Wing key of the device, it makes new keys without one instead, and is a classical device from then until it passes again.

**Once a device has an X-Wing key in a circle, every later bundle it publishes there has one** (§6.4, `UPDATE_KEY`). A device whose X-Wing key a circle's log holds and which then fails the self-test, as after a system update, has **lost support**:

- It goes on opening and sealing with what it has, as §4.6 gives the suite: a library that fails the test may still do both, and the device sends nothing weaker than it should. But it may as well reach nobody and open nothing, so it MUST tell its person that until it is put right the circle may get nothing it sends and it may show nothing of theirs, an SOS included, and say so again where an SOS or a check-in goes out from it.
- It MUST NOT write an entry that starts an epoch (§6.4) in a circle whose log holds its X-Wing key. The other devices may not be able to open what the library that failed seals to them, and would be left without the circle's secret until another admin's device rekeys. So it removes nobody whose removal starts an epoch, and doesn't rekey: another phone or tablet of the account does, or another admin, and a person who is the only admin makes someone else one first, which starts no epoch.
- It publishes no new bundle, so it can't renew its keys. Senders keep sealing to its last bundle (§4.5) until it is removed, so that key stays in use and is never renewed, and the bound §4.5 puts on what a stolen device can open no longer holds for it.
- It MUST NOT seal a link response to a device whose request bundle has an X-Wing key (§10.3).
- It tells its person, and it SHOULD be removed: it asks its person to remove it, or to remove it and add it again as a new device, from another device. Under §6.3 and §6.4, a `REMOVE_DEVICE` naming it can come from another phone or tablet of the same account or from an admin's phone or tablet; a web device can also remove itself (§6.3), and the web map offers it. Where it is its account's only device, the member is removed instead (`last_device`), by themselves or an admin, and joins again; a person with a recovery kit can instead use it to add a phone, saying this device is lost, and that phone removes it (§10.4). Every member sees the removal and the addition.

Neither the Secure Enclave nor Android's Keystore holds an X-Wing key that HPKE can use, so a device keeps its X-Wing seed as it keeps the X25519 private key: sealed by its security hardware (§4.1). A web device keeps it sealed under a key that its browser won't export (Appendix C).

A bundle is **current at** a time `t` when `not_before ≤ t + 600,000` and `t < not_after`. A bundle must be current when it enters the log (§6.4), so an old one can't be replayed; binding the account ID stops a bundle from being replayed under a different account.

### 4.5 Rotation and deletion

- A receiving or presence device SHOULD publish a new bundle (an `UPDATE_KEY` entry, §5.3, in every circle it belongs to) every 7 days, with `not_after = not_before + 14 days`. A device that has just become able to use suite 0x0002 publishes one at once, without waiting. Both keys of a bundle are new each time.
- A device that can use suite 0x0002 is post-quantum in a circle only once a bundle of its own with an X-Wing key is in its verified log of that circle: until then every wrap to it and from it there is suite 0x0001 (§4.6). It MUST NOT tell its person that post-quantum encryption is on before that holds in every circle it belongs to. Whether an `UPDATE_KEY` enters a log is the server's to decide, and a server that refuses a device's first one, or takes it and keeps telling the device it failed, keeps that device classical in its own log with nothing for the device itself to refuse (§7.6, §15). So a device that could publish an X-Wing key and, a day later by its own wall clock, which no server sets, still doesn't find it in some circle's verified log MUST tell its person, and go on saying so until it does.
- Senders always use the **current** bundle in the log, even if `not_after` has passed; a stale key only means the device has been offline. Clients MAY show "hasn't been online since …".
- A device counts both, the 7 days and the 30 days below, by the highest time held on the server's signature (§8.4) and by its own wall clock, and goes by whichever count is over first. By the first alone, a server that signs the time of the same day at each login would stop the count, and with it every renewal, and keep the device's old keys on it for as long as it liked, with nothing for the person to see. A wall clock can be wrong too, so the device adds up the time between its rounds, no more than 2 days for any one of them, and doesn't compare dates: a clock that is set years ahead for a moment then neither replaces a key each round nor deletes one that is still needed. It dates the new bundle by its highest time all the same (§8.4). Web devices, whose code their server serves (§12), MAY count by trusted time alone.
- A device MUST keep an old DEK private key, and the X-Wing seed beside it, until every envelope that could be wrapped to it has expired: at least 30 days (the longest envelope time-to-live) after the bundle that replaced it appeared. It SHOULD delete the key then. This bounds what a stolen phone can decrypt. Every envelope to a presence device lives exactly a day (§7.5), so one MAY delete an old key 2 days after the bundle that replaced it appeared.
- Recovery devices have no bundle and no DEK.

### 4.6 Wraps

A **wrap** carries a 32-byte secret to one device, sealed with one suite (§3.5) to that device's current key:

```text
body = enc ‖ ct                     // Seal(suite, key, info, secret); ct is 48 bytes
                                    // suite 0x0001: 80 bytes, sealed to dek_pub
                                    // suite 0x0002: 1,168 bytes, sealed to pq_pub
```

`info` depends on the context (§5.6, §7.3) and always ends with the wrap's suite. To open its wrap, a device finds the entry with its own device ID (none: `not_a_recipient`), looks up the private key for `key_id` (none: `unknown_key`), and opens the body with the suite's half of that key (failure, or a result that isn't 32 bytes: `bad_wrap`).

**Which suite.** For each receiving device, the sender looks at two bundles in its verified log: the receiver's current one, and its own.

- If both have an X-Wing key, the wrap MUST be suite 0x0002.
- Otherwise it is suite 0x0001.

A sender always has a bundle: only a phone or tablet writes a log entry that carries wraps (§6.3), and only a receiving device sends an envelope (§7.6). A sender takes the suite from its verified log and nothing else, never from a server's answer. A device whose bundle has an X-Wing key and whose sender's has none gets suite 0x0001, so an older phone keeps sending to a newer one. The server and the receiver check the choice (§6.4, §7.5, §7.6).

**In the log.** Log entries carry their epoch wraps whole, since every device reads the whole log:

```text
struct Wrap {                       // 108 bytes for suite 0x0001, 1,196 for suite 0x0002
  bytes recipient_device_id[16];
  bytes key_id[8];                  // key_id of the recipient's current bundle
  u16   suite;
  vec16 body;
}
```

A list of wraps is a `vec32` of `Wrap`s with nothing left over (else `malformed`); writers sort wraps by `recipient_device_id`. Every device parses every wrap whatever its suite; whether the suite is the right one, and the body as long as that suite says, is part of wrap coverage (§6.4).

**In an envelope.** An envelope splits each wrap in two (§7.1): a **recipient**, which the signed envelope lists for every device, and the **body**, which travels beside it and reaches only the device it is for.

```text
struct Recipient {                  // 58 bytes
  bytes device_id[16];
  bytes key_id[8];                  // key_id of the recipient's current bundle
  u16   suite;                      // how the body is sealed
  bytes body_hash[32];              // H("wrap-body", body)
}
```

A list of recipients is a `vec32` whose length MUST be a multiple of 58 (else `malformed`). A receiver parses every recipient whatever its suite, since it needs the list, and opens only its own: a suite it doesn't know on another device's entry is no concern of its own. That is what lets one envelope carry bodies of different suites to devices of different ages.

**The weakest wrap.** Whoever opens any one wrap of an envelope or an epoch has its secret. So one suite 0x0001 wrap leaves a recording of the whole envelope, or of everything the epoch secret protects, as weak as X25519, however many suite 0x0002 wraps sit beside it. Option bit 3 (§16.7) is how a circle whose devices all have X-Wing keys stays that way.

### 4.7 Versions and features

Every receiving device advertises, in its current bundle, the highest protocol version its software supports and the optional features it has (§16.7). v0 defines version 0 and three features, `walk`, `checkin_ask` and `presence`. Three rules make later upgrades safe:

- An author MUST NOT write a log entry type, policy subtype, circle option bit, device kind or required payload field that some receiving device in the circle doesn't advertise, nor seal a wrap with a suite its own recipient's bundle doesn't advertise (§4.6). Until every device has updated, the circle keeps working the old way. Option bit 2 and device kind 6 come with the `presence` feature: an admin MUST NOT set bit 2 until every receiving device's current bundle has it, and while bit 2 is set no one may write an `ADD_MEMBER` or `ADD_DEVICE` for a receiving device whose bundle lacks it. Only receiving devices count for this rule: a presence device that meets something it doesn't know stops and asks to be updated, and the family carries on without it.
- A client that meets `bad_version` or `unknown_entry_type` in a log (§6.3) MUST tell the person that this circle needs a newer version of the app, and MUST NOT present it as tampering.
- A later version will add a log entry that raises a circle's version once every device advertises it.

---

## 5. The member log: format

### 5.1 Model

Each circle has one append-only log. Entry 0 is `GENESIS`; each later entry names the hash of the one before it. The log has a public part, which the server can check, and an encrypted part — `details` — readable only by members.

Members share an **epoch secret** (32 random bytes). It encrypts the log's details. Epoch 0 starts at genesis. A `REKEY` by an admin, or an admin removing someone else's member or device, starts the next epoch, with the new secret wrapped to every remaining receiving device. Any other removal — someone leaving, a device removing itself, or a non-admin removing a device — can't choose the next secret, because the person or device leaving would know it, and only admins create secrets; it marks a **rekey pending** instead, and no encrypted entry may be written until an admin rekeys (§6.4). Either way, a removed member can't read details added after they left. New members and devices receive all past epoch secrets when they join, so they can verify the whole log.

### 5.2 Entry

```text
struct LogEntry {                   // at most 327,680 bytes
  // header: 88 bytes
  u8    version = 0;
  u16   suite = 0x0001;
  u8    entry_type;                 // §16.1
  bytes circle_id[16];              // all zero in GENESIS
  u64   seq;                        // 0 for GENESIS, then +1
  bytes prev_hash[32];              // all zero in GENESIS
  u64   created_at;                 // the author's trusted time (§8.4)
  bytes author_device_id[16];
  u32   epoch;                      // the circle's current epoch when written
  // ---
  vec32 body;                       // §5.3
  bytes sig[64];                    // Sign(author DSK, "log-entry", everything before sig)
}

entry_hash = H("log-hash", entire entry including sig)
circle_id  = H("circle-id", entire GENESIS entry)[0:16]
```

### 5.3 Entry types and bodies

| Code | Type | Body |
| --- | --- | --- |
| 0x01 | `GENESIS` | `DeviceCert founder_cert; vec16 chain; KeyBundle founder_bundle; bytes epoch_commit[32]; bytes details[540]` |
| 0x02 | `ADD_MEMBER` | `DeviceCert cert; vec16 chain; KeyBundle bundle; bytes invite_id[16]; bytes terms_commit[32]; bytes consent_sig[64]; flag admin; bytes details[540]` |
| 0x03 | `REMOVE_MEMBER` | `bytes account_id[16]; bytes epoch_commit[32]; vec32 wraps` |
| 0x04 | `ADD_DEVICE` | `DeviceCert cert; KeyBundle bundle` |
| 0x05 | `REMOVE_DEVICE` | `bytes device_id[16]; bytes epoch_commit[32]; vec32 wraps` |
| 0x06 | `UPDATE_KEY` | `KeyBundle bundle` |
| 0x07 | `POLICY` | `bytes details[540]` |
| 0x08 | `REKEY` | `bytes epoch_commit[32]; vec32 wraps` |
| 0x09 | `SET_ADMIN` | `bytes account_id[16]; flag admin` |
| 0x0A | `ADD_RECOVERY` | `DeviceCert cert` |
| 0x0B | `SET_OPTIONS` | `u32 options` |
| 0x0C | `ROTATE_IDENTITY` | `IdentityLink link` |

A body MUST be exactly as listed, with no bytes left over; a `chain` MUST be a multiple of 192 bytes and at most 1,536. Failures are `malformed`. In a removal that doesn't start an epoch (§6.4), `epoch_commit` is 32 zero bytes and `wraps` is empty.

- **ADD_MEMBER** adds one account with its first device. `invite_id`, `terms_commit` and `consent_sig` come from the join request (§9): `consent_sig = Sign(new member's IK, "join-consent", circle_id ‖ invite_id ‖ cert ‖ bundle ‖ terms_commit)`. It proves the person asked to join *this* circle with *these* keys on *these* terms, and it can be used once.
- **ADD_DEVICE** adds a receiving or presence device to the author's own account. **ADD_RECOVERY** adds a recovery device, which has no key bundle (§10.4).
- **POLICY** changes encrypted state only: rules, guardians, pauses, the circle's name (§5.5).
- **SET_ADMIN** grants or removes the admin flag. **SET_OPTIONS** replaces the circle's public options (§16.7).
- **ROTATE_IDENTITY** replaces the author's identity key (§4.3).

### 5.4 Encrypted details

```text
log_key(e) = KDF(epoch_secret_e, "log-key", 32)
details    = nonce[12] ‖ AEAD-Seal(log_key(entry.epoch), nonce, PadTo(plaintext, 512), aad = the entry's 88-byte header)
```

`PadTo` is defined in §7.4. Every `details` field is therefore exactly 540 bytes whatever it holds, so its length says nothing about a member's role or about which policy changed.

The nonce MUST be 12 fresh random bytes for every encryption. (A deterministic nonce would repeat when an append loses a race and is rebuilt at the same `seq`, §6.7.) The header as AAD binds the details to this exact position, author and epoch.

### 5.5 Private structures

These are the plaintexts inside `details`, before padding.

```text
struct GenesisDetails { vec16 circle_name; }            // UTF-8, 1–128 bytes

struct MemberTerms {                // what a new member is asked to accept (§9)
  u8    role;                       // 1 adult, 2 teen
  u64   teen_until;                 // teen: when teen settings may end (> created_at); adult: 0
  ids   guardians;                  // teen: 1–8 adult members; adult: empty
  Rules rules;                      // teen: initial rules; adult: any valid Rules, ignored
}
struct MemberDetails {
  bytes terms_salt[16];             // from the invite
  MemberTerms terms;
}
terms_commit = H("member-terms", terms_salt ‖ MemberTerms)

struct Rules {
  u8    pause_mode;                 // 0 never, 1 ask each time, 2 ask, or pause freely inside schedule windows
  u8    approx_mode;                // same values, for approximate location
  u16   speed_alert_kmh;            // 0 off, at most 300
  u8    phone_use_alerts;           // 0 or 1
  u8    history_days;               // 1–30
  u16   silence_alert_min;          // 0 off, otherwise 15–1440
  vec16 tz;                         // IANA time zone for the schedule, such as "America/Vancouver"; 0–64 bytes
  vec16 schedule;                   // 0–32 Window structs, 6 bytes each
}
struct Window {
  u8    kind;                       // 1 pause allowed, 2 approximate allowed
  u8    days;                       // bit 0 Monday … bit 6 Sunday; 1–127
  u16   start_min;                  // minutes after midnight in the zone `tz` names
  u16   end_min;                    // start_min < end_min ≤ 1440
}

struct Policy {
  u8 subtype;                       // §16.2
  select (subtype) {
    case SET_RULES:       bytes target[16]; Rules rules;
    case SET_GUARDIANS:   bytes target[16]; ids guardians;      // 1–8
    case GRANT_PAUSE:     bytes target[16]; bytes pause_id[8]; u8 kind; u64 start; u64 end;
    case REVOKE_PAUSE:    bytes target[16]; bytes pause_id[8];
    case END_TEEN:        bytes target[16];
    case SET_CIRCLE_NAME: vec16 name;   // UTF-8, 1–128 bytes
  }
}
```

`Rules` is **valid** when every field is within the ranges in the comments, `tz` uses only the characters `A–Z a–z 0–9 / _ - +`, and `tz` is not empty when `schedule` is not. Defaults for a new teen: pause_mode 1, approx_mode 1, speed off, phone-use alerts off, 7 days of history, silence alert after 60 minutes, empty `tz`, no schedule. An adult's `MemberTerms` SHOULD carry these defaults.

`history_days` is how long a teen's positions are kept, and with them the teen's drive reports and speed and phone-use alerts (§8.2). Histories live on devices only; the server keeps none, and an envelope goes when its time to live ends. A device that keeps a history of positions MUST delete a teen's positions, drive reports and driving alerts once they are more than `history_days` old by its trusted time, and a teen's own devices keep nobody's positions longer than that. An adult chooses how long their own devices keep histories, from 1 to 30 days.

Schedule windows are read in the time zone that `tz` names, by trusted time (§8.4), never by the phone's own clock or zone setting. A device that doesn't know the zone treats every window as closed and says so in its heartbeat. A window crossing midnight is written as two windows. In `GRANT_PAUSE`, kind 1 pauses sharing (heartbeats only) and kind 2 allows approximate location; `pause_id` is the teen's request ID (§8.4).

### 5.6 Epochs and epoch wraps

```text
epoch_commit = H("epoch-commit", u32(epoch) ‖ epoch_secret)
```

`GENESIS` commits to epoch 0. A `REKEY`, and a removal by an admin who stays in the circle (§6.4), start epoch `n + 1` (where `n` is the entry's `epoch` field), commit to its secret, and carry one wrap of the new secret for **every receiving device active after the entry**, using that device's current key (a presence device never gets one):

```text
info = H("epoch-wrap", circle_id ‖ u64(seq) ‖ prev_hash ‖ u32(n + 1) ‖ recipient_device_id ‖ key_id ‖ u16(suite))
```

where `circle_id`, `seq` and `prev_hash` are this entry's. A recipient MUST check that the opened secret matches `epoch_commit`; if its wrap fails to open or the secret doesn't match, the device is **locked out** of that epoch: it follows §6.5's rule for missing secrets and asks the circle for a `refresh` (§8.5). The commitment also guarantees that every member received the same secret.

---

## 6. The member log: validation

### 6.1 State

A circle's state after an entry is:

- `circle_id`, `seq`, `head` (hash of the last entry), the set of all entry hashes, `epoch`, the commitment for each epoch, `rekey_pending`, the circle's `options` (§16.7) and the set of invite IDs already used. *(Public.)*
- **Members**, by account ID, each with: current identity public key; `admin` flag; devices (device ID, DSK public key, kind and, for receiving and presence devices, the current key bundle, and `pq_seq` and `pq_at`: the `seq` and `created_at` of the entry that first gave the device an X-Wing key since it was added — the `GENESIS`, `ADD_MEMBER` or `ADD_DEVICE` that added it with one, or its first `UPDATE_KEY` with one — or none). *(Public.)*
- Per member, private: `role` (adult or teen), `teen_until`, `guardians`, `rules` (teens only), and stored `pauses` (`pause_id` → kind, start, end; at most 16, whether or not in force). The circle's `name`. A list of **flags**: `(seq, reason)` for every rejected entry and every entry accepted with unreadable details. `private_unknown_from`: the `seq` from which this client couldn't run the private rules (§6.5), normally none.

An **active device** is a device of a current member. A **receiving device** is an active device of kind 1–3, and a **presence device** one of kind 6. A **current admin** is a member whose admin flag is set.

### 6.2 Outcomes

Each entry has exactly one outcome:

| Outcome | Meaning | Who can tell |
| --- | --- | --- |
| **fatal** | The log is broken at this entry. A server MUST refuse to append it. A client that receives it MUST NOT apply it or anything after it. For `bad_version` and `unknown_entry_type` it tells the person the circle needs a newer app (§4.7); for anything else, that the circle's history can't be verified. | Server and clients |
| **accepted** | Applied. | Server and clients |
| **accepted, flagged `bad_details`** | Public effects applied; the encrypted details were unreadable or invalid, so a default is used (§6.5). | Clients |
| **rejected** | Only `POLICY` entries can be rejected. The entry stays in the chain (its hash becomes the head) but changes nothing else, and is flagged. | Clients |
| **deferred** | The client lacks the epoch secret for this entry's details, or its private state is already frozen (§6.5): public effects applied, private rules wait for the secret. | Clients |

Every fatal reason is detectable from public data, so an honest server never stores a fatal entry; seeing one means the server misbehaved or the app is out of date. Everything that depends on encrypted data can only *reject* or *flag*, never break the chain, so a misbehaving member can't lock a family out of its own circle. All honest clients holding the same epoch secrets reach the same outcome for every entry; one missing a secret defers instead (§6.5) and catches up when the secret arrives.

A server runs §6.3 steps 1–9 and applies the public effects in step 11 ("public mode"); a client runs all of it. Servers also check `created_at` against their own clock (§6.7); the vectors leave that check out because it depends on the clock.

### 6.3 Processing order

To process an entry, perform these checks in order; the first failure determines the outcome and reason code.

1. The entry is at most 327,680 bytes (→ fatal `too_large`). Parse the entry framing (§5.2): header, `vec32 body`, 64-byte signature, nothing left over. → fatal `malformed`
2. `version == 0` and `suite == 0x0001`. → fatal `bad_version`
3. `entry_type` is in §16.1. → fatal `unknown_entry_type`
4. Parse the body for its type (§5.3), including the certificates, chains, bundles and wrap lists inside it. → fatal `malformed`
5. Position. If the log is empty: the entry MUST be `GENESIS` and its `seq` 0 (either failure → `bad_seq`), `prev_hash` all zero (→ `bad_prev_hash`), `circle_id` all zero (→ `bad_circle_id`) and `epoch` 0 (→ `bad_epoch`). Otherwise: not `GENESIS` (→ `unexpected_genesis`), `seq` = previous `seq` + 1 (→ `bad_seq`), `prev_hash` = current head (→ `bad_prev_hash`), `circle_id` matches (→ `bad_circle_id`), `epoch` = current epoch (→ `bad_epoch`). All fatal.
6. Author. In `GENESIS`, `author_device_id` MUST equal the founder certificate's device ID (→ fatal `bad_author`) and the author's key is that certificate's `dsk_pub`. Otherwise the author MUST be an active device (→ fatal `author_not_active`).
7. `sig` verifies under the author's DSK (§3.3). → fatal `bad_signature`
8. The author device's kind may write this entry (table below). → fatal `kind_not_allowed`
9. The type's public rules (§6.4), in the order listed. → fatal, with the reason shown.
10. *(Clients.)* The type's private rules (§6.5).
11. Apply the entry's effects, set `seq` and `head`, then *(clients)* run guardian repair (§6.6).

| Author's device kind | May author |
| --- | --- |
| phone, tablet | Every entry type |
| web, home-assistant | `UPDATE_KEY`; `REMOVE_DEVICE` naming the author device itself |
| recovery | `ADD_DEVICE` |

In `GENESIS` the author's kind is the founder certificate's, so only a phone or tablet can found a circle; a kind outside the registry (§16.3) may author nothing. Step 8 comes before the rules of step 9, so a web device naming a device that isn't active gets `kind_not_allowed`, not `unknown_device`. The table holds whatever software drives the device: a web session or a Home Assistant box can never add or remove people, change admins, options or teen rules, or take its owner's phone out of a circle. A recovery device adds a device to its own account and writes nothing else: it removes no device, not even itself, and never writes an entry that starts an epoch. So whoever finds a recovery kit changes a circle only through a device they first add with it, which every member is told about with the kit named (§6.8). That device is a device of the account like any other, and can then remove the account's other devices (§6.4, §10.4).

### 6.4 Public rules

"The author" means the author device's account.

**GENESIS** — `founder_cert` is well-formed and `chain` proves its account (§4.3) (`bad_cert`); `founder_bundle` is valid for it and current at `created_at` (`bad_bundle`). *Effect:* `circle_id` is computed (§5.2); the founder becomes the only member, an admin, with one device, whose `pq_seq` and `pq_at` (§6.1) are this entry's if its bundle has an X-Wing key; epoch 0's commitment is recorded; `options` is 0 and no invite ID is used.

**ADD_MEMBER** — the author is an admin (`not_admin`); no rekey is pending (`rekey_pending`); the circle has fewer than 32 members (`too_many_members`); `cert` is well-formed and `chain` proves its account (`bad_cert`); `cert.device_kind` is 1 or 2 (`kind_not_allowed`); `bundle` is valid for `cert`'s device and account and current at `created_at` (`bad_bundle`); if option bit 3 is set, `bundle` has an X-Wing key (`pq_required`); `cert.account_id` is not a current member and `cert.ik_pub` is no current member's identity key (`already_member`); `cert`'s device is not an active device (`device_active`); `invite_id` has not been used in this circle (`invite_reused`); `consent_sig` verifies under `cert.ik_pub` over `circle_id ‖ invite_id ‖ cert ‖ bundle ‖ terms_commit` (`bad_consent`). *Effect:* the account becomes a member, admin if `admin` is 1, with one device, and `invite_id` is recorded as used. If `bundle` has an X-Wing key, this entry's `seq` and `created_at` become the device's `pq_seq` and `pq_at`.

**REMOVE_MEMBER** — `account_id` is a current member (`not_member`); the author is an admin, or is that account (`not_admin`); if the target is an admin and the only one, it is also the only member (`last_admin`). If the author is an admin and not the target, the wraps (below) cover every receiving device of the remaining members (`bad_wraps`), the epoch advances and any pending rekey is cleared; otherwise `epoch_commit` is all zero and there are no wraps (`bad_wraps`), and the circle is marked rekey pending. *Effect:* the member and their devices are removed.

**ADD_DEVICE** — `cert` is well-formed (`bad_cert`); `cert.account_id` is the author's account and `cert.ik_pub` is that member's current identity key (`wrong_account`); `cert.device_kind` is 1, 2, 3 or 6, and the circle's options allow it if it is 3 or 6 (`kind_not_allowed`); the account has fewer than 8 devices (`too_many_devices`); `bundle` is valid for `cert`'s device and account and current at `created_at` (`bad_bundle`); if option bit 3 is set, `bundle` has an X-Wing key (`pq_required`); the device is not already active (`device_active`). *Effect:* the device is added to the author's account. If `bundle` has an X-Wing key, this entry's `seq` and `created_at` become the device's `pq_seq` and `pq_at`.

**ADD_RECOVERY** — `cert` is well-formed (`bad_cert`); `cert.account_id` is the author's account and `cert.ik_pub` is that member's current identity key (`wrong_account`); `cert.device_kind` is 5 (`kind_not_allowed`); the account has no recovery device and fewer than 8 devices (`too_many_devices`); the device is not already active (`device_active`). *Effect:* the recovery device is added to the author's account, with no key bundle.

**REMOVE_DEVICE** — `device_id` is an active device (`unknown_device`); it belongs to the author's account, or the author is an admin (`not_admin`); it is not its account's only device — remove the member instead (`last_device`). Then one of three cases:

- The device is a recovery device or a presence device: `epoch_commit` is all zero and there are no wraps (`bad_wraps`). Nothing else changes, because neither ever held an epoch secret.
- The author is an admin writing from a device other than the one being removed: the wraps cover every other receiving device (`bad_wraps`), the epoch advances and any pending rekey is cleared.
- Otherwise: `epoch_commit` is all zero and there are no wraps (`bad_wraps`), and the circle is marked rekey pending.

*Effect:* the device is removed.

**UPDATE_KEY** — `bundle` is valid for the author device and its account and current at `created_at`, its `key_id` differs from the device's current one, and it has an X-Wing key if the device's current bundle has one (`bad_bundle`). *Effect:* the bundle becomes the device's current key, and if it is the device's first with an X-Wing key, this entry's `seq` and `created_at` become the device's `pq_seq` and `pq_at`.

**POLICY** — no rekey is pending (`rekey_pending`). Its effect is private (§6.5).

**REKEY** — the author is an admin (`not_admin`); the wraps cover every receiving device (`bad_wraps`). *Effect:* the epoch advances and any pending rekey is cleared.

**SET_ADMIN** — the author is an admin (`not_admin`); `account_id` is a current member (`not_member`); the entry doesn't remove the admin flag from the only admin (`last_admin`). *Effect:* the flag is set to `admin`.

**SET_OPTIONS** — the author is an admin (`not_admin`); `options` sets no bit that §16.7 leaves undefined (`bad_options`); if it sets bit 3, every active device with a bundle has an X-Wing key in it (`bad_options`). *Effect:* the circle's options are replaced. Clearing a bit doesn't remove devices already added; apps SHOULD offer to remove them. Setting bit 3 where it was clear also marks the circle rekey pending, so that the next epoch's secret has never travelled under suite 0x0001.

**ROTATE_IDENTITY** — `link.old_ik_pub` is the author's current identity key; `link.new_ik_pub` is not an invalid key (§3.3), differs from it and is no current member's identity key; both signatures verify with the author's account ID (§4.3). Any failure is `bad_rotation`. *Effect:* the author's identity key becomes `link.new_ik_pub`. The account ID and the account's devices don't change. The phone that rotates gives the new key and chain to the account's other phones and tablets (§8.2, `ik`), appends the same link to every circle the account is in, signs new certificates as they are needed (§4.3), and takes out any recovery kit (§10.4), since a kit made before the rotation holds the old key and can no longer add a device; what of that fails it tries again until it is done. It does none of this while a device its person removed is still in a circle (§4.1).

**Who creates epoch secrets.** Only an admin who stays in the circle, writing from a phone or tablet (§6.3) that hasn't lost support for the suite of its own key (§4.4). A member who leaves or removes their own device would know any secret they created, so their removal starts no epoch; a recovery device writes no removal and no rekey (§6.3), so nobody chooses a secret with a recovery kit alone: its holder first has to add a phone or tablet, which every member is told about (§6.8); and since only the recipient can tell whether a wrap opens, limiting who hands out wraps limits who could hand out ones that don't. While a rekey is pending, `ADD_MEMBER` and `POLICY` entries are refused; every admin phone or tablet that sees the flag SHOULD append a `REKEY` after a random delay of up to a minute (the append conflict of §6.7 lets only one through). The cost: until an admin's device is online, guardians can't change rules or grant pauses either, which is one reason guardians should be admins (below).

**Wrap coverage** (`bad_wraps`): the wraps are strictly ascending by device ID, there is exactly one for each device in the required set and none for any other device, each wrap's `key_id` is the key ID of that device's current bundle, each wrap's suite is the one §4.6 requires, with the entry's author as the sender, and each body is as long as its suite says. The server can check all of this; only the recipient can check that its own wrap opens (§5.6).

**Why the admin flag is public.** Membership changes have public effects: the server must stop serving a removed member, and an ex-partner who has been removed shouldn't keep seeing even the timing of the family's updates. If the right to add or remove people depended on encrypted data, the server couldn't tell a real removal from a forged one, and the server's view of the circle could drift from the members' view. So every entry with a public effect is decided by public rules only, and the facts those rules need — who is an admin, which device kinds the circle allows, which invites are spent — are public. Teen status, guardianship and rules stay private, and only `POLICY` entries depend on them. Three consequences follow, all deliberate:

- **Anyone can leave.** A self-removal from a phone or tablet is valid for every member, including a teen, and leaves a rekey pending. The one exception is the only admin while others remain, who must first make someone else an admin (`last_admin`). When the last member leaves, the circle is closed: with no active devices no entry can follow, and the server MAY delete it. The protocol can't stop a phone from going silent anyway; what it guarantees is that leaving is visible. The app offers teens "Ask to leave" rather than "Leave", and when a teen's self-removal appears, every client MUST show it to the teen's guardians (§6.8).
- **Admin is a public permission, not a role.** The protocol lets an admin make any member an admin; apps offer it only for adults.
- **A circle needs more than one admin.** If the only admin's only phone is lost, nobody can remove it, invite, rekey or appoint another admin. Apps SHOULD make every guardian an admin, and MUST warn while a circle has a single admin whose account has neither a second phone or tablet nor a recovery device (§10.4).

### 6.5 Private rules (clients)

Clients normally hold every epoch secret up to the current one (from joining, wraps or a `refresh`) and use `key = log_key(entry.epoch)`.

**Missing secrets.** A secret counts only if it matches the log's `epoch_commit`; a client MUST discard one that doesn't. Only entries with details — `GENESIS`, `ADD_MEMBER` and `POLICY` — need their epoch's secret. A client that lacks it for such an entry MUST apply only the public effects of that entry and every later one (their outcome is **deferred**), MUST treat its private state (roles, guardians, rules, pauses, the circle's name) as unknown from that entry on, and MUST NOT author `POLICY` or `ADD_MEMBER` entries from it. Once it obtains the secret, it runs the private rules again from that entry, in order. This keeps every client's private state identical: a missing secret never produces `bad_details`. In the vectors, a frozen state has `private_unknown_from` set to the first such `seq`, and its private fields keep their last known values.

A frozen device does not drop the rules it already knew. If its own account was a teen when its state froze, it keeps following the rules it last knew, MUST NOT begin a pause that would need a new approval, and reports `locked_out` in its heartbeats (§8.4) until it catches up. Other clients keep showing members under their last known roles.

**Failures inside details.** Failing to open the ciphertext or to remove the padding, and any structural failure while parsing — a length, an `ids` list out of order, a `flag` out of range, a `schedule` whose length isn't a multiple of 6, bytes left over — is `bad_details`. The other reasons below are for values that parse but break a rule.

**GENESIS** — open `details`, parse `GenesisDetails`, check the name. If any step fails, the circle's name is empty and the entry is flagged `bad_details` (still accepted). The client MUST check `epoch_commit` against the epoch-0 secret it was given.

**ADD_MEMBER** — open `details` and parse `MemberDetails`. The details are valid when `H("member-terms", terms_salt ‖ terms) == terms_commit` and either

- `role` is 1 (adult), `teen_until` is 0, `guardians` is empty and `rules` is valid; or
- `role` is 2 (teen), `teen_until > created_at`, there are 1 to 8 guardians, every guardian is a current member whose role is adult (the new member doesn't count), and `rules` is valid.

If valid, the new member gets that role, `teen_until`, guardians and (for teens) rules. Otherwise the member is added as an **adult** and the entry is flagged `bad_details`. This is the only way teen status is ever set: it can't be applied to an existing member, and because the new member signed `terms_commit`, nobody can be given a role, guardians, an end date or rules other than the ones their join screen showed them (§9).

**POLICY** — checks in order; the first failure rejects the entry with the reason shown:

1. `details` opens and parses as `Policy` (for a known subtype, nothing left over). → `bad_details`
2. `subtype` is in §16.2; an unknown subtype is not parsed further. → `unknown_policy`
3. `SET_CIRCLE_NAME`: the author is an admin (→ `not_admin`) and the name is 1–128 bytes of valid UTF-8 (→ `bad_details`). *Effect:* the circle's name changes. Stop here.
4. `target` is a current member (→ `not_member`) whose role is teen (→ `not_teen`).
5. `END_TEEN`: the author must be one of the target's guardians; or the target themselves, provided `created_at ≥ teen_until` (→ `teen_until_not_reached`); anyone else → `not_guardian`. *Effect:* the target becomes an adult; `teen_until`, guardians, rules and pauses are cleared. Stop here.
6. The author is one of the target's guardians. → `not_guardian`
7. By subtype:
   - `SET_RULES`: `rules` is valid (→ `bad_rules`). *Effect:* the rules are replaced.
   - `SET_GUARDIANS`: the list has 1 to 8 entries and every entry is a current adult member (→ `bad_guardians`). *Effect:* the guardians are replaced.
   - `GRANT_PAUSE`: `kind` is 1 or 2, `start < end ≤ start + 24 hours` (86,400,000 ms), and `pause_id` is not one of the target's stored pauses (→ `bad_pause`). *Effect:* if the target already has 16 stored pauses, the one with the earliest `end` is dropped (ties: the lowest `pause_id`); then the pause is added.
   - `REVOKE_PAUSE`: `pause_id` is one of the target's stored pauses (→ `unknown_pause`). *Effect:* it is removed.

`created_at` is the author's clock, checked by an honest server to within 10 minutes (§6.7), which is why a teen can end their own teen settings only once `teen_until` has passed by that clock. A pause is in force while `start ≤ now < end` by the teen device's trusted time (§8.4); expired pauses have no effect.

### 6.6 Guardian repair

After applying every non-fatal entry, clients repair guardianship. Let *A* be the current members whose role is adult and *D* those of them who are admins, both as they stand before the repair. For each teen:

1. Drop from their guardians anyone who is not in *A*.
2. If none remain, their guardians become *D*, in ascending order of account ID (the first 8).
3. If there are still none, *A* (the first 8).
4. If there are still none, the teen's teen settings end, as with `END_TEEN`.

Every teen is judged against the same *A* and *D*; a teen whose settings end in step 4 becomes an adult only after the pass, so one teen never becomes another's guardian through repair.

This keeps the rule "a teen always has at least one guardian" true even when the last guardian leaves, which the protocol can't prevent (§6.4). Apps SHOULD make a guardian hand over guardianship before leaving, so repair is a fallback.

### 6.7 Appending

- To append, a client builds the entry on the head it knows and posts it. The server MUST check §6.3 steps 1–9 and that `created_at` is within 10 minutes of its own clock (`bad_time`), and MUST append entries one at a time. If the head has moved, the server answers with a conflict; the client fetches the new entries, validates them, re-checks that its change still makes sense, and rebuilds its entry from scratch — new `seq`, `prev_hash`, details nonce, wraps and signature.
- A client MUST validate entries it authors with the full rules before posting. Honest clients never author fatal entries, and SHOULD NOT author entries they know will be rejected.
- Clients MUST keep the highest `seq` and head they have verified and MUST NOT accept a log that is shorter or that diverges from it (rollback protection).
- A new member's welcome (§8.5) carries the head it was sent at; the joining device fetches and verifies the log from genesis to at least that head.
- Servers limit how often one device may append (API.md). A junk `POLICY` entry is rejected by clients but stays in the chain, so the limit is what keeps a member from bloating the log.

**Repair after a server loses entries.** A server restored from a backup holds logs that are prefixes of what clients hold. Clients keep their own verified logs and never adopt the shorter one. While the operator has switched on repair mode (API.md), a client whose verified log extends the server's re-posts the missing entries in order, and the server takes no new entries, so that a phone that has been offline since the backup can't start a second branch. The server checks each with §6.3 steps 1–9 and appends it; in repair mode `created_at` may be older than the server's clock by any amount but still MUST NOT be more than 10 minutes ahead of it, nor more than 10 minutes after repair mode began: what the server lost was made before it was restored, so a later entry is new, and the server MUST refuse it (`bad_time`). A `GENESIS` made after then is a new circle, which waits for repair mode to end (`repair_mode`). These bounds hold only for honest clocks: a member's phone writes whatever `created_at` it likes, so it can still slip a new entry in during repair mode. What keeps the circle whole is the branch rule below: a phone whose verified log the server's no longer extends stops sending and tells the person.

**A server that stays behind.** Outside repair mode, a log that ends before the one a device verified is a rollback attempt, or comes from a restored server whose operator hasn't switched repair mode on. The device can't tell which. It keeps its own log and goes on sending by it, which an honest server refuses (`unknown_log_head`) until its log is whole again, and it tries again at each fetch of the log. When a fetch finds the server still behind more than a day, by the device's own clock, after the first that did, the device MUST tell its person, once, until a fetch reaches the device's log again: what it sends may not get through, and whoever runs the server can put that right.

A device that finds the server's log branched from the one it verified (the server's entry at a `seq` the device has verified is another, or the entry after the device's head doesn't follow it) MUST stop sending to the circle until the server serves the log the device verified, and tell the person at once. It keeps the mark across restarts, so that no part of the app sends meanwhile. The usual cause is a server restored from a backup that took new entries before every phone had put back what it lost; the operator puts the phones' log back by restoring again and repairing, and the device sends again by itself once the server serves its log. Meanwhile it can't append, so a person who leaves the circle from it only makes the device forget the circle. Stored objects are repaired the same way, on a path of their own (§8.7).

### 6.8 Alerts

Everyone is told when the circle changes; that is part of the protocol, not an app nicety. A client MUST show, to every member:

- a member added or leaving or removed; a device added or removed, with its kind; a recovery device added. The alert for an entry that a recovery device wrote says that a recovery kit was used, whatever the entry changed; the one entry it may write adds a device (§6.3). Where the member's or device's bundle has no X-Wing key, the alert also says that it can't use post-quantum encryption and that, while it stays, what the circle shares is only as strong as X25519 (§4.6); for a presence device, which gets no circle envelope, only what is sent to it;
- an identity key rotated, and any other change of safety code;
- a change to the circle's options, such as web devices being allowed, and above all bit 3 being cleared: that the circle no longer requires post-quantum keys, who cleared it, and what §16.7 has the admin told: that everything the circle shares from then on is only as strong as X25519, since every circle envelope goes to the older device too (§4.6); that the circle's settings and places from before can be read with that device's key, since it gets every earlier epoch secret; and that positions and messages sent before stay protected;
- for teens' guardians in particular: a teen leaving on their own, a teen's new device, guardianship changes, and teen settings ending.

Clients SHOULD show admins any rejected or flagged entry ("Maya tried to change her own rules"). Clients SHOULD remember identity keys that a rotation retired and warn if one ever appears as someone's current key.

### 6.9 State hash

Private state that differs between two honest clients would be silent: neither breaks the chain. So that differences show up, clients compute a short hash of the whole state and send it in heartbeats (§8.2):

```text
state_hash = H("state-hash", StateBytes)[0:8]

StateBytes =
  circle_id[16] ‖ u64 seq ‖ head[32] ‖ u32 epoch ‖ flag rekey_pending ‖ u32 options ‖ vec16 name ‖
  u16 member_count ‖ for each member, ascending by account ID:
    account_id[16] ‖ ik_pub[32] ‖ flag admin ‖ u8 role ‖ u64 teen_until ‖ ids guardians ‖
    vec16 rules ‖                       // the Rules bytes for a teen; empty for an adult
    u16 pause_count ‖ for each stored pause, ascending by pause_id: pause_id[8] ‖ u8 kind ‖ u64 start ‖ u64 end ‖
    u16 device_count ‖ for each device, ascending by device ID: device_id[16] ‖ u8 kind ‖ key_id[8] ‖ flag pq ‖ u64 pq_seq ‖ u64 pq_at
```

A recovery device's `key_id` is 8 zero bytes. `pq` is 1 when the device's current bundle has an X-Wing key, and `pq_seq` and `pq_at` are then as in §6.1; otherwise all three are zero. A client with frozen private state (§6.5) sends no state hash. A client that receives a heartbeat whose `log_head` it has processed, and whose state hash differs from its own at that head, SHOULD record the mismatch and tell the circle's admins that two devices disagree about the circle; it MUST NOT change its own state because of it.

---

## 7. Envelopes

An envelope carries one encrypted payload from one device to some devices of a circle.

### 7.1 Structure

```text
struct EnvelopeHeader {             // 88 bytes
  u8    version = 0;
  u16   suite = 0x0001;
  u8    kind;                       // 1 circle (everyone), 2 direct (chosen devices)
  bytes circle_id[16];
  bytes sender_device_id[16];
  u64   seq;                        // per sender device and circle; strictly increasing; starts at 1
  u64   sent_at;                    // the sender's trusted time (§8.4), the clock of its entries' created_at
  u32   ttl_s;                      // seconds the server keeps it: 60 to 2,592,000 (30 days)
  bytes log_head[32];               // the sender's verified log head
}

struct Envelope {
  EnvelopeHeader header;
  vec32 recipients;                 // Recipient structs (§4.6), strictly ascending by device ID
  vec32 ciphertext;
  bytes sig[64];                    // Sign(sender DSK, "envelope", everything before sig)
}

upload = Envelope ‖ the body of each recipient, in the order of recipients
copy   = Envelope ‖ the body of the device it is delivered to
```

The sender posts the upload; the server keeps every body and delivers to each device a copy, the envelope with that device's body alone (§7.5), so that a device downloads one wrap whatever the size of the circle. Every device still sees the whole list of recipients, which it needs for the checks of §7.2. The signature covers each body through its hash, so the server can't change one without the receiver seeing it, and a body that matches its hash but doesn't open is the sender's doing.

**A counter for each circle.** A device counts its `seq` in each circle apart, so that no circle learns how much it sends in another. It keeps a circle's counter when it leaves the circle, and goes on from there if it comes back: the others may still hold the numbers it used. A device that counted over all its circles before starts each circle's counter at the number it had reached, so that it uses none twice. Whatever a receiver keeps by `seq` it keeps for each circle apart as well.

### 7.2 Recipients

- **kind 1 (circle):** every receiving device at `log_head` except the sender device itself — including the sender's other devices. Never a presence device.
- **kind 2 (direct):** any non-empty set of receiving devices, for example one member's devices or a newly joined device; or, for a `presence` from a phone or tablet, one presence device alone (§8.2).

A sender MUST be a receiving device, and MUST use only devices from a log it has verified and each device's current key. A receiver SHOULD tell its person, naming the sender, when a circle envelope that it accepts omits a receiving device, once for each device left out. It judges that only where the envelope's `log_head` is at or after the last entry in its log that changed the set of receiving devices: there both know the same set, while a sender on an earlier head may not have heard of the change (§7.6). It MUST NOT reject the envelope for that reason. The server does enforce the rule (§7.5), so an honest one never delivers such an envelope.

### 7.3 Encryption

```text
message_secret = 32 random bytes, new for every envelope
wrap info      = H("wrap", header ‖ device_id ‖ key_id ‖ u16(suite))      // of the recipient
payload_key    = KDF(message_secret, "payload-key", 32)
payload_nonce  = KDF(message_secret, "payload-nonce", 12)
aad            = H("env-aad", header ‖ vec32(recipients)) // the envelope's bytes up to the end of recipients
ciphertext     = AEAD-Seal(payload_key, payload_nonce, Pad(payload), aad)
```

Each recipient's body seals `message_secret` (§4.6), and its recipient entry carries the body's hash. Because `message_secret` is used for one envelope only, the derived nonce is safe.

### 7.4 Padding

Padding hides the payload's type and size. The buckets are 256, 512, 1024, 2048, 4096, 8192, 16384 and 65536 bytes; payloads may be at most 65,535 bytes.

```text
PadTo(p, n) = p ‖ 0x80 ‖ zero bytes, to exactly n bytes; len(p) MUST be at most n − 1
Pad(p)      = PadTo(p, the smallest bucket ≥ len(p) + 1)
Unpad(x)    = strip trailing 0x00 bytes; the last byte left MUST be 0x80; remove it
```

Before `Unpad`, the length of `x` MUST be a bucket size for envelopes, stored objects and share updates, exactly 512 for log details (§5.4) and exactly 2,560 for pushes (§14.2).

### 7.5 Sending

The sender builds the header, the bodies and recipients, the ciphertext and the signature in that order and posts the upload. Before storing it, the server runs §7.6 steps 1–10 on the envelope with its own clock (it holds the whole log, so nothing needs fetching), and then checks that:

- every recipient's suite is one the server knows (→ `bad_wraps`); after the envelope come exactly the recipients' bodies, each as long as its suite says (→ `malformed`); and each body matches its recipient's `body_hash` (→ `bad_wrap_body`). These come first, so that a server never stores an upload whose copies can't be cut or won't open as they were signed;
- every recipient is a receiving device (→ `bad_wraps`), with one exception: an envelope may name a presence device if it is direct, names that device alone and comes from a phone or tablet (→ `bad_wraps`), and its `ttl_s` is exactly 86,400 (→ `bad_ttl`), so that its lifetime says nothing about what it carries;
- `ttl_s` is in range (→ `bad_ttl`);
- for a circle envelope, `log_head` is at or after the last entry that changed the circle's set of receiving devices (→ `stale_head`), and the recipients are exactly the receiving devices except the sender (→ `bad_wraps`);
- each recipient's suite is the one §4.6 requires, judged by the current bundles in the server's log (→ `bad_wraps`).

The coverage check means a phone can't quietly leave someone out of its updates, and it lets silence watches count circle envelopes only (§14.1). The suite check means a server never stores a suite 0x0001 body for a device that should have had suite 0x0002, so a sender whose log is merely behind learns at once, and one that has been held back can't be served to anyone by an honest server. An envelope to a presence device never asks for a wake-up, and the server counts those envelopes apart from the others (API.md). A sender that gets `stale_head` or `bad_wraps` fetches the log and builds the envelope again.

Posting is idempotent: the same upload again succeeds, and different bytes for a recorded `(sender_device_id, seq)` are a `replay`. A sender MUST store a `seq` as used before it posts with it. The server keeps the upload until `ttl_s` has passed and delivers to each recipient its copy, with the time it received the upload (API.md). It never needs to understand the payload.

**How long an envelope lives.** The server reads `ttl_s`, so a lifetime of its own would name a payload to it. Kinfold's phones therefore choose by what the server sees anyway, whether the envelope asks for a `notify` wake-up (§14.3):

- one that does lives 14 days, so that a phone that was off for a week or two still gets what was meant for its person, such as an SOS, a check-in or a chat message. It is the same for all of them, whatever they carry. The one exception is `checkin_req`, whose 900 seconds are a rule (§8.2);
- everything else lives a day: a position, a heartbeat or a profile of longer ago is no loss, since later ones follow. A lifetime that a payload's own rule sets comes first, as for `ik` (30 days) and `presence` (exactly a day).

### 7.6 Receiving

A receiver with a verified log runs these checks in order; the first failure discards the envelope with the reason shown.

1. Parse the copy (§7.1): the envelope, recipients length a multiple of 58, then the body, which is what is left. → `malformed`
2. `version == 0`, `suite == 0x0001`. → `bad_version`
3. `kind` is 1 or 2. → `bad_kind`
4. `circle_id` is this circle. → `wrong_circle`
5. The sender is a receiving device **at the receiver's current head**; if the receiver doesn't know the sender, it fetches new log entries first and looks again. → `sender_not_active`
6. `sig` verifies under the sender's DSK (§3.3). → `bad_signature`
7. `log_head` is an entry hash in the receiver's log; if not, fetch new log entries first and look again. → `unknown_log_head` (see §7.7)
8. `sent_at` is no more than 31 days (2,678,400,000 ms) before the receiver's highest time (→ `expired`) and no more than 1 day after its trusted time (→ `bad_time`) (§8.4).
9. `(sender_device_id, seq)` has not been accepted before in this circle. → `replay`
10. There are 1 to 255 recipients, strictly ascending by device ID. → `bad_wraps`
11. Find the receiver's own recipient (→ `not_a_recipient`); its suite is 0x0001 or 0x0002 (→ `bad_wrap`); its suite is the one the log allows at the envelope's `log_head` (→ `bad_wraps` or `downgraded`, below); check that the body is as long as that suite says and matches `body_hash` (→ `bad_wrap_body`); look up the private key for `key_id` (→ `unknown_key`); open the body (failure, or a result that isn't 32 bytes: → `bad_wrap`).
12. Derive the payload key and nonce; open the ciphertext. → `bad_ciphertext`
13. Unpad. → `bad_padding`
14. Parse the payload within the limits of §8.1: UTF-8 JSON whose top level is an object with a string `"t"`. → `bad_payload`
15. The sender may send this payload type, in this kind of envelope (§8.2). → `not_allowed`

**The suite at step 11.** "A suite" in the first check of step 11 means one that §3.1 defines, 0x0001 or 0x0002, whether or not this device has an X-Wing key: any other value is `bad_wrap`. A recipient entry of suite 0x0002 for a device with no X-Wing key passes that check, and the log check then refuses it (`bad_wraps`), since the log allows that device only suite 0x0001. The receiver judges the suite by the log as the sender saw it: at the envelope's signed `log_head`, which step 7 found in the receiver's log at some `seq`, here `s_h`. A device **has X-Wing at the head** when its current bundle in the receiver's log has an X-Wing key and its `pq_seq` (§6.1) is at most `s_h`.

- If the sender and the receiver both have X-Wing at the head, the suite MUST be 0x0002, and suite 0x0001 is `downgraded`, with no grace: the head the sender signed shows that it knew both keys.
- Otherwise the suite MUST be 0x0001 (→ `bad_wraps`). If both devices' current bundles have an X-Wing key, suite 0x0001 is allowed only within the day of each of the two that lacked X-Wing at the head (→ `downgraded`).

**The day.** For a device that lacked X-Wing at the head and has an X-Wing key now, the receiver holds two times: the device's `pq_at`, from the log, and its **own record** for the device, `r`: the time by the receiver's own wall clock, which no server sets, at which the entry at that device's `pq_seq` first stood in the receiver's verified log. Suite 0x0001 is `downgraded` when, for either such device,

- `sent_at` is a day (86,400,000 ms) or more after the earlier of `pq_at` and `r`, or
- the receiver's wall clock is more than a day after `r`, whatever `sent_at` and `ttl_s` say.

Where the receiver holds no record for that `pq_seq`, only the first applies, from `pq_at`.

The receiver's half of that day is the grace for an honest sender whose log hadn't yet shown it the receiver's X-Wing key. The sender's half covers what a sender sealed just before its own X-Wing key reached the log. It needs the same limit: without it, a server could take a sender's `UPDATE_KEY`, show it to everyone else, keep telling the sender it failed, and have that sender's suite 0x0001 envelopes accepted for ever. A bundle's `not_before` plays no part in this.

**The receiver's own record.** `sent_at` is the sender's trusted time (§8.4), and `pq_at` the `created_at` its author gave the entry: a device dates its own `UPDATE_KEY`, and a recovered phone the entry that adds it, by its highest time (§8.4), and a device that adds another by a link dates that entry by its trusted time. A server moves trusted time, either way, by signing a time at a login. A highest time it moves only forward, and only by signing a time ahead, which stays in that device's highest time for good. Judged by those two times alone, the day would be the server's to stretch. One that signs an old time to a sender it holds back keeps that sender's `sent_at` inside the day for as long as step 8 lets an envelope through, 31 days, and what ends it then is `expired`, which tells nobody. One that got a device's first X-Wing entry dated ahead has put off the end of that device's day by as much. The two tests close both. The first holds `sent_at` to a day that begins no later than the receiver itself saw the entry. The second ends the day a day after that, by the receiver's own clock, whatever `sent_at` says, and adds nothing for the envelope's `ttl_s`. A lifetime runs from when the server stored the upload, which the receiver can't see. Added to the second test, it would give back what that test takes away: a sender held back and signed an old time keeps `sent_at` inside the day, so the receiver would go on opening what it seals for as long as its envelopes say they live, 31 days for one that lives 30, such as the identity key a phone sends its account's other phones (§8.2, `ik`).

What an honest server delivers still arrives within the day. It refuses a suite 0x0001 body from the moment its log holds the entry (§7.5), so it stored every such body before the receiver could see the entry, and it deletes each once its `ttl_s` has run out: one that lives a day or less is gone before the receiver's day ends. One that lives longer, as everything does that wakes a phone (§7.5), reaches the receiver within the day as long as the receiver reads its inbox in that day, which a device does whenever its stream opens, the moment it also fetches its logs (API.md §7). A device that was off altogether sees the entry and its inbox together, so its day has only begun. One that saw the entry and then read none of its inbox for a day, as an iPhone that only pushes wake can, refuses such an envelope as `downgraded` and tells its person, naming a sender that did nothing wrong. That is the cost of a day that no time the server signs can lengthen. It comes seldom, since a device gets its first X-Wing key once, and most have it from when they join; and it takes nothing from the day's purpose, since the envelope is refused and not opened. So an app's words for a `downgraded` envelope SHOULD say that an honest one that waited long can be the reason, too.

A receiving device MUST keep a record for each device in each of its circles whose current bundle has an X-Wing key, its own among them, on the device and outside the log. One without an X-Wing key keeps them too: its own copies have no day to judge, but others' have (below). A record belongs to one `pq_seq`. A device that was removed and added again has a new `pq_seq`, and gets a new record; a later bundle with an X-Wing key leaves `pq_seq` as it was, and the record with it. A device whose processes share its storage, as an iPhone's app and its push extensions do, keeps the record of an earlier `pq_seq` beside the new one, since a process that has read less of the log than another still judges by it: without it, that process would note the entry again, at a later time, and begin its day anew. A device that finds an entry in its verified log with no record for it, as after losing what it stored, notes the time then. One that finds a record later than its wall clock, as after the clock was set back, lowers the record to the clock. The wall clock is the person's to set, not the server's. A device whose clock runs behind when it notes a record, or ahead afterwards, shortens the day, and may refuse honest envelopes as `downgraded`; one whose clock ran ahead when it noted the record gets that much longer by the second test, and no longer by the first. The records are the device's alone; no vector holds them.

A device that was removed and added again with the same device ID counts from its new `pq_seq`, so on a head from before its removal it lacked X-Wing, whatever key it had then. A suite 0x0002 body sealed to it or by it on such a head, honestly, by a sender that knew the earlier key, is `bad_wraps`. That refusal is the log's doing, not the sender's: a receiver doesn't count a `bad_wraps` at step 11 against the sender (below) where the suite is 0x0002, both devices' current bundles have an X-Wing key, and the head is before the `pq_seq` of either. Nothing is weakened by it, since suite 0x0002 is never the weaker one, and the envelope is lost to that device as one that arrived for a removed device would be.

A server can hold the log back from a sender, which then keeps sealing with suite 0x0001 to a device whose X-Wing key it hasn't seen, or without knowing that its own has reached the log. An honest server refuses those envelopes (§7.5). A dishonest one stores them, and the receiver opens them until the day ends: a day after the key reached the log, and, whatever time the server signs the sender, no later than a day after the receiver first saw the key, by its own clock, however long the envelopes say they live. After that the receiver refuses them as `downgraded`. The day bounds only what a receiver opens: the sender keeps sealing such envelopes until its log catches up or someone acts, and a recording of them is only as strong as X25519. To keep the sender from noticing, the server must also drop everything that any device with a newer log sends it, not only the receiver's: one envelope on a later head shows the sender a head it doesn't know, which it takes for a fork (§7.7). So a sender held back for long hears nothing from its family. A `downgraded` envelope is one an honest server would have refused, so a receiver MUST tell its person when it refuses one, naming the sender: that is how a hold-back comes to light. A server that refuses a device's first `UPDATE_KEY` outright leaves no receiver anything to refuse, since that device has no X-Wing key in any log; there the device's own notice is what tells (§4.5).

**The other recipients' suites.** The receiver alone can't bring a hold-back to light: the server that causes it needn't deliver the weak copy to the device it is for. But the list of recipients is among what the sender signed, and every receiver of the envelope gets all of it (§7.1). So a receiver that accepts an envelope MUST also judge the entry of each other recipient that names suite 0x0001, by the same rule, with that recipient in the receiver's place, and by its own log, its own records and its own wall clock. Where one is `downgraded`, it still opens its own copy and acts on it, and it tells its person as it does when it refuses one, naming the sender. A server then hides the hold-back only by delivering nothing at all of what that sender seals, to anyone who knows the key.

Only `downgraded` counts here. A `bad_wraps` for another recipient tells nothing, since suite 0x0002 to a device that was removed and added again can be honest (above). An entry for a device that the receiver's log no longer holds isn't judged, nor is one whose suite §3.1 doesn't define, which is no concern of any other recipient. The false alarm that a day no server can lengthen allows (above) is the same here: a device that saw a key enter the log, and then read none of its inbox for a day, can name a sender that did nothing wrong, for an envelope that lives longer than a day, and its words SHOULD allow for that. An app SHOULD limit both alerts together, to one a day for each sending device in each circle, or a server could tell the person as often as it liked.

**A sender that hasn't heard of a change.** A server that hides a removal from one phone keeps that phone sending to the device that was removed. Nothing in this shows as a fork: the phone names a head that every receiver knows, only an old one. So a receiver judges the head as well. An honest server takes no circle envelope on a head from before the last entry that changed the set of receiving devices (§7.5). A receiver keeps, for each such entry in its log, the time by its own wall clock at which that entry first stood in its verified log, by the rules of the own record above: noted once, lowered to the clock when it lies ahead of it, kept on the device and outside the log, and dropped only with the circle. A circle envelope that it accepts, on a head from before such an entry whose record is more than a day (86,400,000 ms) old by the receiver's wall clock, comes from a **sender that hasn't heard of the change**. The receiver opens it and acts on it as always, since it is a true message from a member. It MUST also tell its person, naming the sender, which devices the envelope still goes to that the log no longer holds, and which it holds that the envelope omits.

Only the receiver's own times are asked. The envelope's `sent_at` follows a clock that the server sets by signing a time, and the server writes `received_at` itself, so by either the server could keep a sender it holds back from ever being named. An envelope that an honest server stored before the change arrives within the day, by the same reasoning as for the suites above and with the same exception: a device that saw the entry and then read none of its inbox for a day can name a sender that did nothing wrong, for an envelope that lives longer than a day, and its words SHOULD allow for that. An app SHOULD limit this alert to one a day for each sending device in each circle, by its own clock. The server can still hide the change from everyone by delivering nothing of what that sender seals to anyone who knows of it. The sender then goes silent to all of them, which its family sees, and which silence watches and guardians' own timers tell of (§8.4, §14.1).

Only after all of these succeed does the receiver act on the payload, and it records `(sender_device_id, seq)` as soon as it has. It MUST remember each recorded pair until its highest time (§8.4) is at least 31 days after the envelope's `sent_at`, and MAY keep it a little longer; with step 8, judged by the same time, that bounds the replay record to about 32 days of envelopes without ever letting an old one back in. That holds for a circle the device has left, too: it may be added to it again, and what it took before then must not count a second time. A second copy of an envelope it has already accepted is dropped silently, not reported. A receiver MUST NOT let an envelope with a lower `seq` replace state set by a higher one from the same sender (for example a newer position); older envelopes can still fill in history. It keeps the highest `seq` it took for such state with the state itself, so that the rule holds after a restart, and between processes that share the device's files.

A device whose private state is frozen (§6.5) can't run the parts of step 15 that need roles. It holds such payloads until it has caught up.

**What can't be finished at once.** A server delivers a copy once: the device's cursor moves on past it (API.md §7). So a receiver MUST keep, in storage, a copy that it can't finish with now, and try it again later:

- one whose sender or `log_head` it doesn't know, when fetching the log fails (steps 5 and 7), until a fetch that began after the copy came has worked;
- one that it holds while its private state is frozen;
- one that passed every step, when acting on it fails, as when the app is stopped halfway or the disk is full.

A copy that fails a step for any other reason is refused as before, and isn't kept. The receiver tries again after its next fetch of the log that works, when a missing epoch secret comes, whenever it fetches its inbox and when it starts, and waits longer after each failure. It doesn't hold its cursor back for a kept copy: the trouble of one circle would then stop the messages of all. Only a copy that it can neither finish with nor store keeps the cursor where it is. A receiver MAY limit what it keeps, the oldest going first, if it also limits the share of each sending device, so that none can push out what the others sent. The apps keep at most 512 copies and 2 MiB for each circle, and of those at most 64 and 512 KiB from one device.

A kept copy goes through every step again, with one difference: once it has passed step 11, the receiver goes on judging the day of an older suite, and that of a change its sender hasn't heard of, by its wall clock at that moment, which it keeps with the copy. The copy's wait on this device says nothing about its sender, and must not turn an honest envelope into a `downgraded` one.

Where several processes of one device share its storage, as an iPhone's app and its push extensions do, they often get the same copy at the same moment. Each MUST read what the others have recorded before it accepts a pair at step 9, and mark a copy as in hand, in storage and as one step with that look, before it acts on it; the others leave a marked copy alone for a minute, after which its process counts as stopped. So a payload is acted on once, except across a crash, where it may be acted on a second time. That is the choice made here: an SOS that shows twice is better than one that never does.

A presence device runs every step, with a log it follows in public mode. At step 15 it takes only what §8.2 lets it take; anything else is `not_allowed`, and it neither stores, records nor acts on it. It MAY drop a copy that it can't finish with at once: the next `presence` takes its place.

An envelope that passes step 6 really came from the sender's device. A `bad_wrap_body` is not the sender's doing: the body reached the receiver changed, or another device's, which only the server or the network can do, since a server refuses an upload whose bodies don't match. A device that refuses a copy for it reports the refusal as for any other reason and goes on to the next record; it doesn't count it against the sender, and it doesn't record the pair, so a later copy of the same envelope with the right body is still accepted. It doesn't ask for the copy again, so unless the server delivers it again that envelope is lost to the device. If it fails with `bad_wrap` or `bad_wraps` at step 11 (the suite named for this device is among what the sender signed), or at any of steps 12 to 15, the sender is faulty or is sending noise on purpose, which the server can't tell from real updates (§14.1). There are two exceptions: the suite 0x0002 body on a head from before a device was added again (above), and a `bad_wrap` for any suite 0x0002 body at a receiver that has lost X-Wing itself (§4.4), which opens none, whoever sent it. A receiver SHOULD count such failures for each sending device in each circle, each `seq` once however often the server delivers it, and tell the person, naming the sender, when a device keeps producing them. The apps tell after 5 of one device within a day, and at most once a day, both by the receiver's own clock.

### 7.7 Detecting a forked log

A malicious server could show different members different logs — for example, hide a removal from some phones so they keep encrypting to the removed person. `log_head` exposes this: if an envelope carries a valid signature from a device the receiver knows (steps 5 and 6) and, after fetching everything the server offers, its `log_head` is still unknown, then the sender and receiver have seen different histories. The receiver MUST then stop sending to the circle and tell the person that the server may be tampering with the circle, naming the device whose history differs, with an option to compare safety codes and log heads in person. Only a fetch that works shows this. While fetching fails, the receiver keeps the envelope (§7.6) and decides once it has the server's answer.

A server may hide more than one change. The receiver keeps each head it was shown and couldn't find, and starts sending again only when every one of them is in its verified log, or was let through by its person after they compared with the device that named it. It MAY keep no more than the newest 8 for each device: a server that shows one of a device's heads has shown those before it. Every process of the device goes by the same list.

The phone that a removal is hidden from can't see any of this by itself, if the server also keeps from it what every other device sends. What it seals itself still reaches the others, or it falls silent to them. It names an old head, which they all know, so it counts as no fork to them; they name it to their people after a day (§7.6).

A presence device, which sends nothing, shows every person as unknown instead and tells its owner.

---

## 8. Payloads

### 8.1 Rules

- A payload is a JSON object (RFC 8259) in UTF-8 with a string field `"t"` naming its type. Senders SHOULD write compact JSON.
- Receivers MUST ignore fields they don't know, and MUST ignore payloads whose type they don't know. Where this document lists a field's values, receivers MUST also ignore a payload whose value they don't know (an `evt` whose `k` is new to them, a `walk` whose `state` is), except that an `sos` with a `cause` they don't know is an ordinary SOS.
- Positions are integers in units of 10⁻⁷ degree (`lat`, `lon`). Distances are metres, speeds centimetres per second, times milliseconds since the epoch. Binary values are base64url (§2).
- A routine location update SHOULD fit the 256-byte bucket.
- **Limits.** A payload outside these limits is `bad_payload`:
  - Objects and arrays nest at most 8 levels deep, counting the payload object itself as level 1.
  - A string, whether a key or a value, is at most 4,096 bytes of UTF-8. The one exception is the top-level field `avatar`, at most 43,700 bytes. A string MUST NOT hold an unpaired surrogate, which a `\u` escape could otherwise carry.
  - An array holds at most 256 items.
  - Every number, read as an IEEE 754 double, is a whole number of magnitude at most 2^53 − 1. Senders write plain integers; a receiver judges the value, so `1.0` and `1e3` pass and `1.5` does not. `true`, `false` and `null` are allowed.
  - No object holds a key twice, at any depth. Senders MUST NOT repeat a key within an object, and a receiver MUST refuse a payload that does, so that no two readers of one payload can disagree about which value counts. Keys are compared as the strings they stand for, so a key written with a `\u` escape repeats the same key written plainly. The same key in two different objects is not a repeat.
- **Images.** An avatar is at most 256 × 256 pixels and 32 KB. Senders re-encode any image before sending it. Receivers read the size from the image header before decoding, decode only when the image is about to be shown in the app, and never decode one in a notification or location extension.
- **Text.** Chat and notes are shown as plain text. Before it shows a name, a note or a message, whether from a payload, an invite (§9.1), a join request (§9.2) or a link request (§10.2), a client leaves out what can't be seen and changes how the text around it reads: control characters, U+2028 and U+2029, and the characters that turn the writing direction (U+061C, U+200E, U+200F, U+202A to U+202E, U+2066 to U+2069). Notes and chat messages keep their line breaks; a name is one line. Clients MUST NOT fetch link previews or any other remote content named in a payload.

### 8.2 Types

| `t` | Kind | Sent by | Fields |
| --- | --- | --- | --- |
| `loc` | circle | phone, tablet | `ts`, `lat`, `lon`, `acc`, `prec` (`"exact"` or `"approx"`); optional `alt`, `spd`, `hdg` (degrees), `bat` (0–100), `chg` (bool), `act` (`"still"`, `"walk"`, `"run"`, `"cycle"`, `"drive"`), `mock` (bool), `prev` (up to 8 earlier fixes, oldest first, each `[ts, lat, lon, acc]`) |
| `hb` | circle | phone, tablet | Heartbeat with no position: `ts`, `flags` (array, §8.4); optional `bat`, `chg`, `pause_id`, `tz` (the phone's UTC offset in minutes), `sh` (state hash, §6.9) |
| `evt` | circle | phone, tablet | Something to alert on: `ts`, `k` (`"arrive"`, `"leave"`, `"drive_start"`, `"drive_end"`, `"speed"`, `"phone_use"`, `"loc_off"`, `"perm_low"`, `"precise_off"`, `"bg_off"`, `"mock"`, `"saver_on"`, `"saver_off"`, `"clock"`, `"tz"`, `"stopped"`, `"resume"`); optional `place` (with `arrive` and `leave`: the place's `id`, which each receiver looks up among the places it holds), `detail`; with `drive_end`, optionally a drive report: `start`, `dist`, `top`, `brakes`, `accels`, `phone`; with `speed`: `spd`, `limit`; with `phone_use`: `dur`; with any of the last three, optional `as` (`"passenger"`) (see *Driving*, below) |
| `sig` | direct | phone, tablet, web | Short control signal: `k` (`"live_req"`, `"live_end"`, `"checkin_req"`); optional `until` |
| `checkin` | circle | phone, tablet | `ts`, `lat`, `lon`, `acc`; optional `place`, `note` |
| `sos` | circle | phone, tablet | `ts`, `state` (`"start"`, `"update"`, `"cancel"`); `lat`, `lon` and `acc`, all three, or none from a phone that doesn't know where it is; optional `note`, `cause` (`"crash"`, on `start` and `update`, when the phone's crash detection started it). Always exact, even while paused |
| `place` | object | phone, tablet | `id` (its identity field, §8.7), `creator` (account ID), `n` (8 random bytes), `name`, `lat`, `lon`, `r` (radius, m). A deletion carries `id`, `creator`, `n` and `del: true`. `id` MUST equal `H("place-id", creator ‖ n)[0:8]` |
| `profile` | circle | phone, tablet | `name`; optional `color` (`"#rrggbb"`), `avatar` (WebP), `devices` (object: device ID in base64url → device name), `homes` (object: the device ID of one of the account's Home Assistant installs, in base64url → the `id` of the place it sits at; see *Home Assistant*, below) |
| `chat` | circle | phone, tablet | `id` (8 random bytes), `text`; optional `reply_to` |
| `walk` | circle | phone, tablet | A safe walk: `id` (8 random bytes), `ts`, `state` (`"start"`, `"end"`); with `start`, `until` (when the walker expects to arrive); optional `place` (the destination place's `id`), `note` (see *Safe walks*, below) |
| `pause_req` | circle | a teen's phone or tablet | `id` (8 random bytes; becomes `pause_id`), `kind` (1 pause, 2 approximate), `start`, `end`; optional `note` |
| `pause_deny` | circle | a guardian's phone or tablet | `id`, `teen` (account ID); optional `note` |
| `watch_grant` | circle | the watched phone or tablet | `grant` (a WatchGrant, §14.1) |
| `welcome` | direct | phone, tablet | To a newly added member's or device's devices: `epochs` (array of base64url epoch secrets for consecutive epochs), `first` (the epoch of the first item; 0 when left out), `head` (base64url entry hash) |
| `refresh_req` | circle | any receiving device | `epochs` (array of the epoch numbers the sender lacks) |
| `refresh` | circle | phone, tablet | Same fields as `welcome`, in answer to a `refresh_req` |
| `ik` | direct | phone, tablet | To the account's own other phones and tablets after a rotation (§6.4): `ik` (the new identity key seed) and `chain` (the identity chain, §4.3), both base64url |
| `presence` | direct, to a presence device | phone, tablet | Whether the sender's person is at the install's place: `state` (`"home"`, `"away"`, `"unknown"`); with `home` and `away`, `ts`; optional `name` (see *Home Assistant*, below) |

**Who may send what.** The Kind and Sent by columns are rules, checked in §7.6 step 15: a payload in the wrong kind of envelope, or from a device that may not send it, is `not_allowed`. A type whose Kind is *object* is a stored object (§8.7) and never travels in an envelope: there it is `not_allowed` from any device. For a stored object, step 10 of §8.7 applies the rules below, with the object's author as the sender. Phones and tablets may send every type, within the rules below. A web device may send only `sig` and `refresh_req`. A Home Assistant install sends nothing: it isn't a receiving device, so step 5 refuses it. A type this document doesn't define is therefore `not_allowed` from a web device; from a phone or tablet it passes this step in either kind of envelope, and the app ignores it (§8.1). On a receiving device, `presence` counts as such a type. A presence device applies only the rule for `presence`, below, and every other payload is `not_allowed` there. Where a rule below needs a field, a payload in which that field is missing, is not a string, or doesn't decode to the right number of bytes is `not_allowed`.

- `pause_req` counts only from a device of a teen, about that teen. `pause_deny` counts only from a guardian of the teen it names. Both go to the whole circle, so that who a teen's guardians are doesn't show in who receives them.
- `welcome` counts only from a device of the account that authored the entry adding the receiver. A `refresh` needs no such rule: it goes to the whole circle, and every secret in it is tested against the log before use (§8.5).
- `watch_grant` counts only from the device the grant names as watched.
- `ik` counts only from a phone or tablet of the receiver's own account, and only if the seed derives the identity key the log now shows for that account.
- `place` counts only if its `id` is the hash of its `creator` and `n`. An adult may create, change or delete any place. A teen may create places, and may change or delete only places whose `creator` is their own account.
- `sig` with `live_req` asks the receiver for frequent updates for a few minutes. The receiver MUST NOT share more precisely than its current setting allows, MUST limit how often each requester can ask, and MUST record each request where its owner can see who asked and when.
- `sig` with `checkin_req` asks the receiver's person to check in. Only a phone or tablet asks, and only someone else. It goes to those of the person's phones and tablets whose bundle has the `checkin_ask` feature (§16.7), and to no other device, with `notify` (§14.3) and a `ttl_s` of at most 900. An account asks one person at most once every 10 minutes and at most six times in 24 hours. A receiver:
  - ignores a `checkin_req` from a web device, from its own account, sent more than 15 minutes before its trusted time, from an account its person has muted, or beyond the limits above from the same account. These are app-level rules, not `not_allowed`, as for driving alerts below;
  - MUST NOT send anything because of one. Only the person answers, with an ordinary `checkin` they make themselves. The request opens the screen where they check in, which says what a check-in sends, exactly where they are whatever the phone shares (§8.3, §8.4). Nothing may send a check-in from the notification alone, or while the phone is locked;
  - MUST say who asked, and MUST record each request it shows where its owner can see who asked and when;
  - MUST let its person mute requests from any member for 24 hours, a guardian's included. Muting is the receiver's alone: no one is told, and it changes nothing else anyone sees.

**Times that lie ahead.** Nothing a payload says happened can have happened after its envelope was sealed, nor after the receiver opened it. Receivers keep a person's newest report, so one time far ahead, from a clock that was wrong or a stolen device, would otherwise stay the newest until real time caught up, and hide everything after it, an SOS included. A receiver therefore counts the times in an envelope it has accepted as follows, where `now` is its trusted time when it opened the envelope and `ahead` is `sent_at − now`, or 0 if that is negative:

- The envelope counts as sent at `sent_at − ahead`, and as received at `received_at` or `now`, whichever is earlier.
- `ts` counts as `min(ts, sent_at) − ahead`.
- Every other time in the payload that says when something happened or will happen goes down by as much as `ts` did, so that a walk stays as long as it was and a drive ends after it began: the time in each item of a `loc`'s `prev`, a walk's `until`, and the `start` of a `drive_end`. Times that are plans by the clock on the wall, as in `pause_req` and `sig`, stay as sent.

An item of `prev` later than the `loc`'s own `ts` is ignored. The envelope isn't refused for any of this: an SOS from a phone whose clock is wrong is still an SOS. What compares a time with the one an earlier payload named, as a later drive report does with `start` (below), compares them as sent. The vectors in `report_times` hold a case for each of these lines.

**Which report is the later one.** Of two reports from the same device in the same circle it is the one with the higher `seq` (§7.6), whatever their `ts`: a phone whose clock was put right goes on from an earlier time. Between two devices of a person, or two circles, it is the one with the later `ts`. A `profile` has no `ts`: one with a lower `seq` than another from the same device changes no name. An `arrive` or `leave` counts by its `ts` in every case, since a phone sends one again, in a new envelope, that didn't reach the server.

**SOS.** A person's `sos` payloads count in the order they were sealed, by their envelopes and not by `ts`, which is when the position they carry was taken, or, without one, when they were made: a phone with no new fix starts an SOS with the last it has, which can be from before the last SOS ended.

- A `start` doesn't wait for a position. A device sends it at once with the newest one it has, however old, or with none if it has none, and looks for a new one meanwhile. After a `start` with an old position or none, the first new one goes as an `update` as soon as it is found; those after it at most every 15 seconds.
- An `sos` without a position is an SOS like any other. The receiver says that the person's phone doesn't know where they are, and learns nothing from it of where they are or were: what it holds of earlier positions stays, and it doesn't count as a position anywhere else, such as in §8.4. One with only some of `lat`, `lon` and `acc`, or with values no position has, counts as one without.
- From the device that sent the newest one a receiver has, only an `sos` with a higher `seq` counts; from another device of the person, only one whose envelope counts as sent later.
- A `start` that counts always starts an SOS, at the time its envelope counts as sent. So does an `update` when the receiver knows of no SOS that is on; but after a `cancel`, only one whose `ts` is later than when that `cancel` counts as sent, so that an update sealed late doesn't start again what ended.
- A device MUST NOT seal a `start` or an `update` once its person has ended that SOS.
- An SOS that nobody ended is over 12 hours after its last `sos`.
- While the family may know of an SOS, its end is owed to them. A device keeps the `cancel` until the server has it, over a restart too, and MUST NOT give it up because an upload failed: whoever got the `start` would believe for 12 hours that the person needs help. It drops the `cancel` once the SOS is over anyway, once its person has started another, and once another device of theirs has sealed an `sos` since this one ended, for which it reads its inbox first. A `start` whose upload failed may have reached the server all the same, unless nothing left the device or the server itself refused it.
- A `start` goes without its wake-up when the server gives this device none for now (API.md §3), rather than not at all. The device then tells its person that a phone that is asleep may not have rung, and asks for the wake-up with a later `update`, once the time the server named is up and not with each.
- A receiver SHOULD show the position with its own time, and MUST say so when an `sos` or a `checkin` reaches it more than an hour after it was sent, with when that was. It judges that by `sent_at`, which the sender signed, against its trusted time or its own clock, whichever is later: a server can hold a message back for days and sign old times meanwhile (§8.4).

**Alerts that come late or twice.** An alert waits where there is no connection, on its sender's phone or on the server, and what it tells of may be long past when it arrives.

- A sender keeps an `arrive`, `leave`, `speed`, `phone_use` or `drive_end` until the server has it, or until it is no longer news, and sends it again in an envelope of its own with the `ts` it had. A receiver takes two `arrive`, `leave`, `speed` or `phone_use` from one account with the same `place` and the same `ts`, as sent, for one.
- That sharing was turned off or on again (`stopped`, `resume`) is owed to the family as the end of an SOS is: the newer of the two takes the older one's place, and stays until the server has it.
- A receiver SHOULD list an `evt` or a `pause_req` that tells of something more than an hour past, or whose time is up, without a sound. It judges that by the payload's own time and not by the envelope's.

**Home Assistant.** A Home Assistant install is a presence device (§16.3). From the family's phones it learns only whether each person who allows it is at one place, the one its owner chose for it.

- **Its place.** The owner's `profile` names it in `homes`: the install's device ID → the place's `id`, both base64url, the `id` 8 bytes. A receiver takes an entry only if it names a presence device of the sender's own account, and merges `homes` as it merges `devices`: for each install, the entry from the `profile` with the latest `sent_at` wins. An entry ends when its install leaves the log. The owner's other phones and tablets adopt the entry and send it in their own `profile`s.
- **Each person decides.** A phone sends nothing to an install until its person allows it, and only the device the person shares their location from sends. A teen decides for themselves. The phone asks once it holds both the `homes` entry and the place, and the prompt names the install's owner and the place and says that the install will see whether the person is there, and their name. The answer covers that install and that place as they stand: the install's device ID and the place's `id`, `lat`, `lon` and `r`. If the owner names another place, or the place is moved, resized or deleted, the consent lapses and the phone asks again; renaming the place changes nothing. A phone SHOULD ask about one install at most once a day. Settings MUST list every install the person lets see them, each with a way to stop.
- **The payload.** `state` is the phone's own fence state for the place, the one its `arrive` and `leave` alerts follow: `home` inside, `away` outside. It is `unknown` while that state is undecided, when the phone has no fix it can use, while paused (§8.4), while sharing approximately without place alerts (§8.3), and with location off; an SOS doesn't change it. With `home` or `away`, `ts` is when that state began or, if later, when the person allowed this install; `unknown` has no `ts`, and a receiver ignores one. `name` is the person's display name, which they may leave out. When the consent lapses for any reason, Stop included, the phone sends one `unknown` at the next moment below, and then nothing more.
- **When it goes.** A phone sends `presence` to an install at two moments, whatever the state and whether or not it changed: with an `arrive` or `leave` for that install's place, and with the first circle envelope it uploads once 900,000 ms (15 minutes) have passed on its monotonic clock since its last `presence` to that install. It uploads the `presence` right after the envelope it goes with; if that upload fails, the `presence` is dropped and never retried on its own. Each `presence` is its own envelope, naming one install, with a `ttl_s` of 86,400 and no wake-up (§7.5, §14.3). A phone SHOULD stop sending to an install whose current bundle ran out more than 30 days ago, and offer its owner to remove it.
- **What the install checks and keeps.** Step 15 on a presence device passes only a `presence` in a direct envelope from a phone or tablet, whose `state` is one of the three, whose `ts`, with `home` or `away`, is a whole number from 0 up, and whose `name`, if present, is a string. For each account, the install keeps the state from the accepted `presence` with the latest `sent_at`, shows it as unknown once 24 hours have passed since that `sent_at`, and forgets a person who leaves the circle.

**Driving.** Drives are detected and measured on the driver's phone; the server learns nothing new from them.

- **Drive reports.** A `drive_end` MAY carry a report of the drive: `start` (when it began), `dist` (metres driven), `top` (the highest speed held for 30 seconds, in fixes accurate to 50 m or better), `brakes` and `accels` (how many times the phone saw hard braking and rapid acceleration) and `phone` (seconds the phone was unlocked while moving faster than 15 km/h). A teen's phone sends a report for every drive. An adult's sends one only if the person chooses to share their drives, and without `phone` unless they choose that too. A phone sends a report only if it shared exactly for the whole drive: none for a drive that overlapped a pause or approximate sharing (§8.3, §8.4). A later `drive_end` from the same account with the same `start`, as sent, replaces the earlier report, as when the driver marks the drive afterwards.
- **Teen alerts.** Only a teen's phone sends `speed` and `phone_use`, and only while the teen's current Rules turn that alert on (§5.5). `speed` goes when the speed held for 30 seconds (as for `top`) exceeds `speed_alert_kmh`, with `spd`, the highest such speed, and `limit`, the rule's value. `phone_use` goes when the phone stays unlocked for 10 seconds or more while moving faster than 15 km/h, with `dur`, how long it stayed unlocked. A phone sends at most one of each every 10 minutes, and none while paused or sharing approximately.
- **Passengers.** The person may mark a drive as one they were a passenger on. A report or alert about such a drive carries `as: "passenger"`; a teen's alerts and reports are still sent. Receivers word reports and alerts as what the phone did ("Maya's phone moved at 124 km/h"), since a phone on a bus or a train looks the same.
- **Who sees a teen's driving.** Like `pause_req`, every `evt` goes to the whole circle, so that who receives it doesn't show who guards whom. A receiver that is neither the teen nor one of the teen's guardians MUST discard a teen's drive reports, `speed` and `phone_use` without storing or showing them. A receiver ignores `speed` and `phone_use` unless the sender is a teen whose current Rules turn that alert on. These are app-level rules, not `not_allowed`, so that phones that know a different version of the rules still agree on step 15.
- **The teen is told.** A teen's phone MUST show each report and alert it sends, when it sends it, saying that the teen's guardians see it and that other members' phones receive it and discard it. Before the first report or alert a teen's phone sends, it MUST tell the teen that drive reports always go to their guardians, and which alerts their Rules turn on.
- **Ranges.** A receiver ignores a report or alert outside these, rather than refusing the envelope: `start` before `ts` and at most 24 hours before it; `dist` at most 5,000,000; `top` and `spd` at most 10,000; `brakes` and `accels` at most 65,535; `phone` at most the drive's length in seconds; `limit` from 1 to 300; `dur` at most 86,400.

**Safe walks.** A person walking or travelling somewhere tells the family with a `walk`: `start` says by when they expect to be there, and `end` that they arrived or stopped. A later `start` with the same `id` replaces `until`, as when the walker needs longer. `until` is after `ts` and at most 12 hours after it; a receiver ignores a `start` outside that.

- During a walk the walker's phone shares exactly, at the rate of a phone on the move. If it is paused or sharing approximately, it asks the person first, and shares exactly for the length of the walk only. Once `until` has passed without an `end`, the walker's phone asks the person whether they are there, and shares a position at most every 15 seconds until the walk ends, as an SOS does. A phone shares no faster than that unless someone asked to look (`live_req`): a walk can run late for hours, and the server refuses a device that uploads too often, an SOS included (API.md §3).
- A `start` that comes after the `end` of its `id`, or more than 12 hours after its `until`, begins nothing. One with the `id` and the `until` that a receiver holds already isn't news.
- The end of a walk is owed to the family as the end of an SOS is, until 12 hours after `until`. So is the state they knew when a `start` fails and may have reached the server all the same: the phone then sends the `end` of the walk it couldn't start, and the `start` of the one still under way again, with that walk's own start as `ts`, or 12 hours before `until` if that is later.
- A receiver that follows walks raises a "not back yet" alert when `until` passes without an `end` for that `id`, after fetching its inbox in case the `end` is waiting there. A walk with no `end` is over 12 hours after its `until`. Both phones count to `until` by their own clocks too (§8.4), so that a server can't put the alert off, nor keep a walker's phone sharing.
- Phones that follow walks say so with the `walk` device feature (§16.7). The walker's phone SHOULD show which members have no device with that feature, since their phones won't alert if the walker is late.

**Crash detection** is the person's own choice, off by default, and works only during a drive. When the phone's detector starts an SOS, its `start` and `update` messages carry `cause: "crash"`, and receivers word it as a possible crash. It is otherwise an SOS like any other.

### 8.3 Approximate positions

A device sharing approximately MUST snap the position to the centre of a fixed grid cell, never add random noise (averaging many noisy positions recovers the real one). With `c = 200000` (0.02°):

```text
lat' = floor(min(lat, 899999999) / c) · c + c/2
lon' = floor(lon* / c) · c + c/2     where lon* = lon − 3600000000 if lon ≥ 1800000000, else lon
```

`floor` is floor division (rounding toward −∞, which matters for negative coordinates). It sets `prec` to `"approx"` and `acc` to at least 2000.

A grid alone leaks: the reported cell changes at the moment a phone crosses a grid line, which pins down a place and a time. So while sharing approximately a device also:

- MUST NOT send `alt`, `spd`, `hdg`, `act` or `prev`;
- MUST NOT send a `loc` more often than once every 15 minutes;
- MUST NOT report a new cell until it has been inside that cell for 5 minutes without a break;
- MUST NOT send `arrive` or `leave` events, unless the person has chosen to keep place alerts while approximate;
- MUST NOT send `drive_start`, `drive_end`, `speed` or `phone_use` events at all, nor a report of a drive any part of which was shared approximately.

### 8.4 Pausing, trusted time and heartbeats

**Trusted time.** A device stores the latest server time it has taken together with its own monotonic clock reading at that moment. Its trusted time is that server time plus the monotonic time elapsed since. Every API response carries a server time, but only a login's is signed (§13.2). A device takes an unsigned server time only when it is later than its trusted time and at most 10 minutes ahead of its signed clock (below), and a signed one whenever it is later, or earlier by more than a minute (less is how long the answer took). So nobody without the server key can set a device's trusted time back, or more than 10 minutes forward, and the server can only by signing a time. A device stores its trusted time for its next start. After a restart, when the monotonic clock has started again, trusted time is the later of the wall clock and the stored time, until a server time is taken. A device never takes a time of 2^63 ms or more, signed or not, and trusted time stops there rather than wrapping. Pauses and schedule windows are judged by trusted time only, so changing a phone's clock neither brings an old pause back to life nor opens a window early.

**Signed clock.** The 10 minutes are counted from the last signed time the device took plus the monotonic time elapsed since, a clock that no unsigned time moves; counted from trusted time, many small steps would add up to a large one. A device stores its signed clock too, apart from its trusted time, once it has taken a signed time since it started. Until it has, its signed clock is the later of the wall clock and the stored signed clock, read once at the start, plus the monotonic time elapsed since. A monotonic clock counts while the device sleeps, so an honest server's time stays within the 10 minutes however long the device slept. A device that isn't registered yet, and so can't log in, takes the first unsigned time it hears for its signed clock, whatever its wall clock says.

A device that hears an unsigned time more than 10 minutes ahead of its signed clock, or more than 10 minutes behind its trusted time, asks for a signed one: it logs in again (§13.2), before it goes on by a trusted time that may be wrong. Until it has taken a signed time since it started, more than a minute behind is enough, since trusted time then goes by the wall clock. It asks at most once in 10 minutes for this reason, so that forged answers can't make it log in without end. That puts right at once a wall clock that is wrong and a stored time that was moved forward.

**Highest time.** A device also keeps, in storage, the highest time it has held on the server's signature: a signed server time plus the monotonic time elapsed since it was taken, never lowered, and kept as the later of what each of its processes has seen. After the server signs an earlier time, the highest time stands where it was until the newest signed time and the time since have passed it; it doesn't run on from the time taken back, so one signed time far ahead doesn't keep it ahead by as much for longer than real time needs to catch up. It judges `expired` (§7.6 step 8) and the replay record by it, so a pair leaves the record only once an envelope as old would be `expired`, whatever any clock says later, and a server that moves its clock can't deliver an old envelope again. An unsigned time never raises it, so an answer forged without the server key can't make a device take every envelope for an old one. A device dates its new key bundles, its retired keys (§4.5) and its `UPDATE_KEY` entries by it too, once it has taken a signed time since it started, whatever its trusted time says: a bundle dated by a trusted time that a server had pushed forward would start in the future, so that the device would never renew it, and its retired keys would be kept for as long as the server chose; an `UPDATE_KEY` dated so would set the device's `pq_at` ahead and stretch the day of §7.6. A recovered phone (§10.4) dates its bundle and the recovery device's entries by it. And a device judges the day for older devices by it (§16.7). A server whose clock ran ahead while it signed times leaves its devices taking envelopes as older by as much, until real time passes that point; an operator MUST keep the server's clock synchronised (API.md §2). Web devices run code their server serves (§12) and MAY judge by trusted time instead, and theirs MAY follow the server's clock both ways, forward and back, without the bounds above: whoever runs the server could write any time into the page itself, and a clock that only went forward would stay ahead after one wrong answer. They take none from an answer 503 (API.md §2). A device reports a `clock` event and flag when its wall clock is more than 10 minutes from trusted time or the person changes it by hand, and a `tz` event when its time zone setting changes.

**Times a device keeps.** What a device stamped while its trusted time was ahead, or took from someone's report meanwhile, lies ahead of now once a signed time has set it back, and would hold back whatever is compared with it. So at each start, and whenever a signed time sets trusted time back by more than a minute, a device goes through every time it keeps:

- The time of a report from someone, or of something the device itself did or took, counts as now if it lies ahead, and what goes with it (a walk's `until`, a drive's `start`) goes down by as much. A report more than a day ahead, both of trusted time and of the device's own clock, is forgotten: it was never a real time. By trusted time alone, a server that signed an old time could make a device forget where everyone was.
- When the device last did something that it does only so often is forgotten if it lies ahead, so that it may do it again.
- If its person's SOS is on and went out dated ahead, the device sends it again at once: as an `update`, or as a `start` if it was dated more than a day ahead, which the family's devices refused (§7.6 step 8).

How often a device tells its person of the same thing again, where a rule in this document limits that, it counts by its own clock and not by trusted time, which a server moves.

**What a device counts by its own clocks.** Pauses, schedule windows and the age of a push go by trusted time, and `expired` and the replay record by the highest time. A server moves the first and can hold both still, so wherever that would let it hide something, a device goes by its own clocks as well, or by them alone:

| What | By | Section |
| --- | --- | --- |
| How far an unsigned time may move trusted time: 10 minutes from the signed clock | The monotonic clock | Above |
| The week a key is used, and the month an old one is kept | The wall clock and the highest time | 4.5 |
| The day after which a device tells its person that its X-Wing key isn't published | The wall clock alone | 4.5 |
| The day after which it tells that the server's log stays behind its own | The wall clock alone | 6.7 |
| The day in which a suite 0x0001 body is still taken after an X-Wing key entered the log | The wall clock, and the log's time | 7.6 |
| The day after which a sender that hasn't heard of a change is named, and the day in which a sender's failures are counted | The wall clock alone | 7.6 |
| How often the person is told the same thing again | The wall clock alone | 7.6, above |
| A teen's phone gone quiet or without positions, a walk that runs late, a check for a time of day | Trusted time, the wall clock and the monotonic clock, the first to say so | Below, 8.2, 14.1 |
| The time repair mode explains an older revision for | The wall clock alone | 8.7 |
| A share link's end | Trusted time, the wall clock and the monotonic clock, the first to say so | 12 |
| The day for older devices | The wall clock and the highest time | 16.7 |

A web device MAY go by trusted time where this table names the wall clock, since its server writes its code (§12), except for the days of §7.6.

**Counting time for the family.** Some things a device tells its person because nothing happened: a teen's phone that has been quiet too long or sends no position (below), a walk with no `end` (§8.2), someone who isn't at a place by a time the person chose. A server that holds its clock still, or signs the same time over and over, would keep all of these from ever being told by trusted time. So a device keeps, beside the trusted time it counts any of them from, the reading of its own wall clock at that moment, and for as long as it runs the reading of its monotonic clock, and it MUST tell its person once as much time has passed by any of the three.

- The wall clock counts 10 minutes less than it shows, since operating systems put it right by some minutes now and then. After a restart, when the monotonic reading means nothing, it and trusted time are all there is; from then on the monotonic clock counts on with what they say has passed. A wall clock that goes back takes nothing off what was counted.
- What is counted starts from when the device heard or did it, never later because a server signed an earlier time since. The one exception: where the time it is counted from now lies ahead, and the wall clock is within 10 minutes of trusted time, both agree on what time it is, and it is counted from now.
- A person who sets their phone's clock ahead by hours can bring one such alert too early. A check for a time of day that only the device's own clocks brought comes again when trusted time gets there, so that the right one isn't lost.

**Heartbeat flags.** `flags` holds exactly one of `sharing`, `paused`, `approx`, and any of:

| Flag | Meaning |
| --- | --- |
| `loc_off` | Location services are off |
| `perm_low` | The app may no longer use location all the time |
| `precise_off` | The operating system gives the app approximate location only |
| `bg_off` | Background activity for the app is restricted |
| `saver` | Battery saver or Low Power Mode is on |
| `clock` | The wall clock disagrees with trusted time |
| `tz_unknown` | The device doesn't know the time zone its rules name |
| `locked_out` | The device is missing an epoch secret (§6.5) |

**What phones report.** A phone or tablet MUST set each of `loc_off`, `perm_low`, `precise_off`, `bg_off`, `saver` and `clock` in its heartbeats while it holds, as far as its operating system lets an app learn it, and MUST send an `evt` (§8.2) as soon as one comes on, with `k` the flag's name (`saver_on` for `saver`). It MUST also send `saver_off` when battery saver goes off, `tz` when its time zone setting changes, `mock` when its positions start coming from a simulated source, `stopped` before its person turns sharing off in the app, and `resume` when they turn it on again. A heartbeat says what holds now; an event says when it changed, and wakes the family's phones (§14.3). A `loc` from a simulated source carries `mock`.

**What receivers show.** A client MUST show each person what their phones last reported, until a later report says otherwise: the flags of the latest heartbeat, `stopped` until `resume`, and a position that came with `mock` as simulated. It alerts on events as below, but not on one whose `ts` is an hour or more before its trusted time, and at most once in 15 minutes, by its own clock, for each person and `k`:

| `k` | On the phone of a teen's guardian | On everyone else's |
| --- | --- | --- |
| `stopped`, `loc_off` | A notification | In the alert list, without a notification |
| `perm_low`, `precise_off`, `bg_off`, `clock`, `mock` | A notification | Nothing beyond the person's status |
| `resume` | In the alert list, without a notification | In the alert list, without a notification |
| `saver_on`, `saver_off`, `tz` | In the alert list, without a notification | Nothing beyond the person's status |

A phone whose stock app was changed can leave all of these out, which is why guardians also time positions (below).

**Positions while sharing.** While a teen's phone or tablet shares, exactly or approximately, and its rules set `silence_alert_min`, it MUST send a `loc` at least once in each `silence_alert_min`, and SHOULD send it at least 10 minutes before the silence time is up, or with every heartbeat where the silence time is too short for that, so that one waiting for a connection still arrives in time. That is the newest fix it took while sharing, if it is newer than the last it sent. Otherwise, as for a phone lying still that the operating system gives no new fix, it sends again the position it last sent, with that position's own `ts`, so that it never presents an old fix as new, and a heartbeat with it, which carries the battery and flags of now. No fix taken before the phone last changed how it shares (a pause or an approximate window began or ended, or the person chose) goes up after the change, whether it went up before or not, nor one taken when its rules or schedule had it paused, or, while it shares exactly, approximate: nothing taken while paused goes later, nothing taken while approximate goes exactly, and nothing from before a pause stands in for a position after it. A change the phone finds only later, after a pause or window ran to its end, dates from that end. A safe walk (§8.2) shares exactly what was taken during it, and nothing from before it. While it has no fix it may send, the phone asks the operating system for one, at most once between two heartbeats, and sends heartbeats until one comes. While approximate, a position goes only as its cell (§8.3).

**Pausing (teens).**

1. The teen's phone sends `pause_req`.
2. A guardian approves with a `GRANT_PAUSE` entry whose `pause_id` is the request's `id`, or declines with `pause_deny`.
3. The teen's phone verifies the entry through the log, pauses from `start` to `end` by trusted time, and meanwhile sends `hb` heartbeats flagged `paused` with the `pause_id`, so silence alerts keep working.
4. Inside a schedule window (`pause_mode` 2), the teen's phone may pause without asking; its heartbeats are flagged `paused` with no `pause_id`.

**Guardians check for themselves.** A guardian's client MUST accept a teen's `paused` or `approx` heartbeat or `loc` as honest only if a stored pause of that kind is in force, or a schedule window of that kind is open, at one of these times: the envelope's `received_at`, or up to 2 minutes before it, for the way through the server; or the teen's `ts`, if that is at most 10 minutes before `received_at`, for a heartbeat that waited for a connection. `received_at` is the server's word, and the 10 minutes the teen's to claim. Against an honest server, a changed app gains at most those minutes. A dishonest server working with a changed app gains more: it can deliver a `paused` heartbeat with a `received_at` inside any earlier pause, and no tamper alert comes. What is left then is the guardian's own silence timer (below), which counts that heartbeat from the `received_at` it came with, and so isn't fed by it. Otherwise it MUST show a tamper alert, at most once an hour for each teen. A guardian's client also records when it last accepted a `loc`, `hb` or `sos` from each of a teen's phones (all of §7.6 passed) and alerts when that is longer ago than the teen's `silence_alert_min` by any of its clocks (*Counting time for the family*, above), whether or not the server's silence watch fires (§14.1). Envelopes that arrive but can't be opened don't count, so a phone can't keep a watch quiet by uploading noise. In recording when it accepted something, here and below, a guardian's client takes a `received_at` later than its trusted time as its trusted time, so that a server can't keep these alerts quiet for good with one time far ahead.

A guardian's phone that was offline mustn't take its own gap for the teen's. So it judges a quiet only once it has been in contact with the server for 2 minutes, by its monotonic clock, and is still. Contact is an open stream, or an inbox read to its end, and a gap shorter than 5 minutes doesn't end it: a server that closed every stream after a minute would otherwise keep the phone from ever judging. After a gap, the phone first reads what waited for it, or has had 2 minutes for that. A server that refuses all contact keeps these alerts quiet too, but every phone tells its person when it can't reach its server. A quiet is told once. What arrives later but was accepted by the server more than `silence_alert_min` ago belongs to the same quiet, and only something more recent ends it.

A heartbeat flagged `sharing` passes all of that while saying nothing of where the phone is. So a guardian's client also records the `received_at` of the newest position it accepted from each of a teen's phones (a `loc`, an `sos` with a position, or a heartbeat flagged `paused`, which stands in for one), and MUST alert when that is more than `silence_alert_min` plus 15 minutes ago while the phone's latest `loc` or `hb` says `sharing` or `approx`, and something from it reached the server more than `silence_alert_min` plus 15 minutes after that position, by any of the guardian's phone's clocks (a phone that went quiet sooner is the silence alert's to tell), once for each position: "Sam's phone sends no position". A heartbeat that holds none of `sharing`, `paused` and `approx` counts here as `sharing`, so a changed app can't keep this check quiet with heartbeats that say nothing. The 15 minutes cover a phone that waits for a connection.

Adults pause on their own: their phones simply send `hb` flagged `paused`.

### 8.5 Welcome and refresh

After appending `ADD_MEMBER` or `ADD_DEVICE`, the author SHOULD send `welcome` to the new receiving devices. A presence device gets none. The receiver MUST check each secret against the log's `epoch_commit` values before using it, discarding any that doesn't match (§6.5), and MUST check that the head is in the log.

**Epochs past 255.** An array holds at most 256 items (§8.1), so a `welcome` or `refresh` carries a run of consecutive epochs: item *i* of `epochs` is the secret of epoch `first + i`. A sender with more secrets than one array holds sends several payloads, each with its own `first`; it sends the run that ends at the current epoch first, because a new device needs that one at once. A device that lacks more than 256 epochs names at most 256 in each `refresh_req` and asks again once those arrive. The receiver treats each item on its own: one that isn't a base64url string of 32 bytes, whose epoch has no `epoch_commit` in the log, or that doesn't match it, is dropped, and the others still count. A `first` that is present but isn't a whole number from 0 up, `epochs` that isn't an array, or a missing `head` gives no secrets at all. A `head` the device hasn't verified yet means fetching and verifying the log up to it before taking anything.

A device that lacks an epoch secret — because a wrap didn't open, a welcome never arrived, or it was added with a recovery kit — sends `refresh_req` naming the epochs it lacks. Any phone or tablet that holds them answers with a `refresh` after a random delay of up to 5 seconds, unless another device's answer has reached it first. A `refresh` is a circle envelope so that the other devices see the answer and stay quiet; every receiving device is entitled to every epoch secret, so nothing is disclosed. A receiver takes from it only the secrets it lacks, each checked against the log as for a `welcome`.

### 8.6 Persistent data

Envelopes expire, so a profile, which should outlive them, is re-sent: each device re-sends its member's latest `profile` whenever a member or device is added, and at least every 7 days. To a phone recovered with a kit, that `profile` also shows that its sender holds the log the phone was given (§10.4).

Re-sending doesn't converge for a device that stays offline longer than the longest time-to-live. That is why places are stored objects (§8.7); profiles will follow.

### 8.7 Stored objects

Data that every member should be able to read at any time, devices that join later included, lives on the server as **stored objects**: one encrypted, signed object per item, of which the server keeps only the latest revision. A payload type whose Kind in §8.2 is *object* travels only this way. Its row names an **identity field**, which says which item a payload is about for the item's whole life: for `place`, `id`.

```text
object_key(e) = KDF(epoch_secret_e, "object-key", 32)
object_id     = H("object-id", t ‖ 0x00 ‖ key)[0:16]   // t: the payload's type in UTF-8; key: its identity field's bytes

struct StoredObject {
  u8    version = 0;
  bytes circle_id[16];
  bytes object_id[16];
  u64   rev;                        // 1 for a new object, then one more for each revision
  bytes author_device_id[16];
  u32   epoch;                      // the circle's current epoch when written
  bytes log_head[32];               // the author's verified log head
  bytes nonce[12];                  // random, new for every revision
  vec32 ct;                         // AEAD-Seal(object_key(epoch), nonce, Pad(payload), aad = the first 93 bytes)
  bytes sig[64];                    // Sign(author DSK, "object", everything before sig)
}
```

The object ID commits to the payload's type and identity, so no revision can turn an object into a different one, and the server, which never sees the type, can't tell what an object is. A deletion is a revision like any other whose payload is the type's own deletion (`del: true` for a place), so the server can't tell it from an edit either. `log_head` shows a forked log as it does in envelopes (§7.7). The largest object is 65,725 bytes.

**Writing.** Only phones and tablets write stored objects. A device writes a revision with `rev` one more than the revision it last accepted (1 for a new object), the circle's current epoch, its own verified head and itself as author, and posts it (API.md §17). It MUST NOT write while a rekey is pending (§6.4), so that nothing new is sealed under an epoch secret a departed member holds. It keeps the bytes it signed until the server has answered, and after a lost reply sends the same bytes again: signing the same fields again can give different bytes (§3.3), and the server takes only the bytes it already holds as a repeat. A server that holds another revision answers `stale_rev` with its `rev`. The device then fetches that revision, checks it, and builds its change again on top of it, as for a log append (§6.7). If that revision fails step 4 or steps 8 to 10, or the server has cleared it (below), the device builds on its own accepted revision instead, with `rev` one more than the server's.

**Receiving.** A device runs these checks in order before it shows an object; the first failure refuses it with the reason shown.

1. It parses (§2), with nothing left over. → `malformed`
2. `version == 0`. → `bad_version`
3. `circle_id` is this circle. → `wrong_circle`
4. The author is an active phone or tablet at this device's current head; if this device doesn't know the author, it fetches new log entries first and looks again. → `sender_not_active`
5. `sig` verifies under the author's DSK (§3.3). → `bad_signature`
6. `log_head` is an entry hash in this device's log; if not, the device fetches new log entries first and looks again, and if the head is still unknown §7.7 applies. → `unknown_log_head`
7. `rev` is higher than that of the revision of this object the device last accepted, or than 0 if it has accepted none. The same bytes as that revision again are not an error. → `stale_rev`
8. `epoch` is no later than this device's current epoch (→ `bad_epoch`). A device that lacks that epoch's secret asks for it (`refresh_req`, §8.5) and holds the object until it arrives. Then the ciphertext opens (→ `bad_ciphertext`), the result's length is a bucket size and it unpads (§7.4, → `bad_padding`), and the payload parses within the limits of §8.1 (→ `bad_payload`).
9. The payload's type is an object type, its identity field is a base64url string of the right length (8 bytes for `place`), and `object_id` is the hash of the two. → `wrong_object`
10. The author's account may write it, under the rules for its type in §8.2. → `not_allowed`

A device whose private state is frozen (§6.5) can't run step 10, which needs roles. It holds the object until it has caught up, as it holds envelopes (§7.6). A device that asked for one object by its ID also checks that `object_id` is that ID. A new object type will come with a feature (§4.7), and authors won't write it until every receiving device advertises that feature, so only a faulty author can send a device a type it doesn't know.

**What a device keeps.** A device keeps the revision it last accepted of every object, deletions included, with the bytes it received, for as long as it is in the circle. It never forgets an object because the server stops listing it, and it never takes a lower `rev` than the one it holds. Outside repair mode (below), a lower one from the server is a rollback attempt, and the device SHOULD tell the person that the server may be tampering with the circle. Repair mode explains one for 72 hours, the longest it lasts (API.md §16), by the device's own clock from when it first saw the server say so. After that the person is told whatever the server says, and a server that says so again gets no new time until 30 days after that first sight. An object that passes step 5 really came from its author. If it then fails at step 8, 9 or 10, the author is faulty or is writing noise on purpose. A device SHOULD count such failures per author and tell the person when a device keeps producing them, as for envelopes (§7.6).

A device lists the objects that changed since its last cursor whenever its stream opens and whenever the server says that objects have changed (API.md §17). Objects send no push. So a device that works out arrivals and departures (`evt`, §8.2) also lists them whenever it contacts the server in the background; otherwise a new place would do nothing until the app was opened.

**Rewriting.** The server keeps only the latest revision and can't run steps 7 to 10. So a revision that every device refuses still replaces a good one on the server, and a device that joins later would never see the object. And once a device is removed, step 4 refuses everything it wrote, good revisions included. Devices that hold a good revision put it back:

- A device that holds an accepted revision of an object, and finds after fetching the whole log that the server's latest revision of it fails step 4 or steps 8 to 10, writes the payload of its accepted revision again as a new revision, with `rev` one more than the server's, if step 10 lets it write that payload itself. It tells the person which device wrote the revision it replaced, unless that device has been removed.
- When a device processes a log entry after which another device is no longer a receiving device, it does the same for every object whose accepted revision that device wrote.
- A device rewrites only a revision it accepted itself, which is always one it accepted before it processed the removal of its author. It never signs bytes it first fetched after the removal: it couldn't tell those from a revision that a removed device wrote with the server's help.
- A device about to remove another fetches the objects first, so that it holds their latest revisions, and rewrites them once the removal is in the log and no rekey is pending. Other devices wait a random delay of up to a minute, and don't rewrite an object whose newer revision has meanwhile passed every check. The server's rule that `rev` grows by exactly one lets one rewrite through; the others get `stale_rev`, fetch that rewrite, and accept it.

**What the server checks and keeps.** Before storing a revision the server runs steps 1 to 6 with its own log, then checks that `epoch` is the circle's current epoch (→ `bad_epoch`), that no rekey is pending (→ `rekey_pending`), and that `rev` is exactly one more than that of the revision it holds, or 1 when it holds none (→ `stale_rev`). The last rule keeps a member from setting `rev` to the top of the u64 range, after which nobody could write the object again. The same bytes as the revision it holds are a success, with no further checks: they are a retry after a lost reply.

The server keeps the latest revision of every object, deletions included, until the circle closes, and limits how many objects each account may own (API.md §3). The one exception is an object whose latest revision was written by a device that stopped being a receiving device at least 30 days ago. No device shows that revision unless it accepted it before then (step 4), and devices that did have had 30 days to rewrite it. So the server clears it: it keeps the object's ID and `rev`, so that a later revision continues from it, and stops serving it. A device that rewrites the object later still can: the server's `stale_rev` answer gives the `rev` to continue from, and there is no revision to fetch and check. This is how junk that a removed member left behind, which no device ever accepted, stops counting against the circle.

**After a server loses objects.** A server restored from a backup holds older revisions than devices do, and lacks the objects written since the backup. While the operator has switched on repair mode (§6.7), the server takes no revision by the normal path. On the repair path it takes, from any phone or tablet of the circle, a revision that passes steps 1 to 6, whoever wrote it, whose `epoch` is any epoch up to the current one, and whose `rev` is higher than that of the revision it holds by at most 2^32. A device that has repaired the log lists every object. For each object whose accepted revision is newer than the server's, or that the server lacks, it posts on the repair path the bytes it accepted, or, where their author is no longer a receiving device, writes the payload again as above. The limit of 2^32 keeps a member from freezing an object during repair mode, and is far more than any object changes between two backups.

**Who learns what.** The server learns how many objects a circle has, their padded sizes, the number, author and time of each revision, and which account wrote each object's first revision. It doesn't learn what they are. A server could guess how many places a family has by counting objects of about the same size; padding limits that, as for envelopes. A removed member, with the server's help, can still read revisions written before their removal, which they could read anyway; step 4 hides anything they write afterwards. A device that joins later sees the latest revision of each object and trusts the server not to hold back a newer one, as it does for envelopes (§15).

---

## 9. Invites and joining

### 9.1 The invite

An admin's phone or tablet creates a 16-byte random `secret` and a 16-byte random `terms_salt`, sets the terms the new member is asked to accept, and shares this structure:

```text
struct Invite {
  u8    version = 0;
  vec16 server_url;                 // https URL, no trailing slash
  bytes server_key[32];             // the server's identity key (§13): no trust on first use
  bytes circle_id[16];
  bytes secret[16];
  bytes inviter_ik_pub[32];
  u64   expires_at;                 // at most 7 days after the invite is made
  vec16 reg_token;                  // opaque server registration token; may be empty
  bytes terms_salt[16];
  MemberTerms terms;                // §5.5
  vec16 circle_name;                // the next three are hints for the join screen; nothing verifies them
  vec16 inviter_name;
  vec16 guardian_names;             // one name per guardian in terms, in order, separated by 0x0A
}

invite_id       = H("invite-id", secret)[0:16]
join_key        = KDF(secret, "join-key", 32)
join_result_key = KDF(secret, "join-result-key", 32)
terms_commit    = H("member-terms", terms_salt ‖ terms)
code            = "KFI0" ‖ b64u(Invite)                    // shown as a QR code
link            = link_base ‖ "/join#" ‖ b64u(Invite)
```

`link_base` is one HTTPS origin built into the app, serving a single static page. Phones hand such links to an app only for origins the app was built with, so a family's own server address can't be used, and a custom URL scheme could be claimed by any other app. The invite stays after `#`, so it never reaches that origin in a request. Until a project link origin exists, invites are QR codes only.

The inviter registers `invite_id` and `expires_at` with the server, which then holds join requests for it, and keeps the invite's secret, salt and terms until it is used or expires.

**The join screen.** Before anything is sent, the invitee's app MUST show the terms: the role and, for a teen, the guardians, the end date and the rules, with the hints marked as supplied by the inviter. The invitee joins only by agreeing to them.

### 9.2 Join request

The invitee verifies the server against `server_key` (§13), registers with `reg_token` if it has no account there, and posts:

```text
struct JoinRequest {
  u8    version = 0;
  bytes invite_id[16];
  bytes nonce[12];                  // random
  vec32 ct;                         // AEAD-Seal(join_key, nonce, plaintext, aad = the first 17 bytes)
}
plaintext   = DeviceCert cert ‖ vec16 chain ‖ KeyBundle bundle ‖ bytes terms_commit[32] ‖ bytes consent_sig[64] ‖ vec16 name
consent_sig = Sign(invitee IK, "join-consent", circle_id ‖ invite_id ‖ cert ‖ bundle ‖ terms_commit)
```

The server sees only the invite ID and ciphertext. The inviter's device decrypts and checks the certificate, chain and bundle as §6.4 will, that `terms_commit` commits to the terms it put in the invite, and the consent signature. It shows the name with the **safety code** between inviter and invitee (§11). Only after the person taps Allow — ideally after comparing codes — does it append `ADD_MEMBER`, with `MemberDetails` holding exactly the invite's salt and terms, then send `welcome` and post a result. When the `welcome` or the result doesn't get through, the device sends both again for the entry that the log holds; it appends no second one. If the person declines after all, it removes the member (§6.4) before it posts outcome 2. A leaked invite therefore can't add a stranger silently. The invite is single-use: the log refuses a second `ADD_MEMBER` with the same `invite_id` (§6.4), and after the add, or at `expires_at`, the server deletes it.

### 9.3 Result

So that the invitee isn't left waiting, the inviter's device posts the outcome to the invite's mailbox:

```text
struct JoinResult {
  u8    version = 0;
  bytes invite_id[16];
  bytes nonce[12];                  // random
  vec32 ct;                         // AEAD-Seal(join_result_key, nonce, u8 outcome ‖ bytes head[32], aad = the first 17 bytes)
}                                   // outcome 1: added, head = the hash of the ADD_MEMBER entry
                                    // outcome 2: declined, head = 32 zero bytes
```

### 9.4 What the new member checks

The new member's client MUST check that the log's genesis hash gives the invite's `circle_id`; that the `ADD_MEMBER` adding it carries its own `invite_id`, `terms_commit` and `consent_sig` and was authored by a device of the account whose identity key is `inviter_ik_pub`; and that the entry's details opened to the terms it accepted. If they didn't (the entry is flagged `bad_details`), it has joined as an adult, and it MUST say so.

**Being a member.** A client counts itself a member of a circle only through the `GENESIS` it wrote, an `ADD_MEMBER` that answers a join request it sent and that it hasn't acted on before, or, for a linked device, an `ADD_DEVICE` or `ADD_RECOVERY` carrying the certificate it received while linking. A client that finds itself in a log any other way MUST NOT send envelopes to that circle and MUST tell the person. Someone who has left a circle is not back in it because a later entry says so.

---

## 10. Linking devices and recovery

A person adds a phone, tablet, web browser or Home Assistant install to their account by showing a code on one device and scanning it with the other.

### 10.1 Link codes

```text
struct Link {
  u8    version = 0;
  u8    direction;                  // 1 shown by an existing phone or tablet, 2 shown by the new device
  vec16 server_url;
  bytes server_key[32];
  bytes secret[16];
  u64   expires_at;
  // direction 1 only:
  bytes account_id[16];
  bytes ik_pub[32];
}

link_id      = H("link-id", secret)[0:16]
link_key     = KDF(secret, "link-key", 32)
link_confirm = KDF(secret, "link-confirm", 16)
code         = "KFL0" ‖ b64u(Link)          // a QR code on the device's own screen, and nothing else
```

| | Direction 1 | Direction 2 |
| --- | --- | --- |
| Who shows the code | An existing phone or tablet | The new device |
| New device kinds | phone, tablet | web, home-assistant |
| Identity key sent | Yes, after the passcode or biometric check | Never |
| Code lifetime | At most 120 seconds | At most 300 seconds |
| Also needs | — | The circle's options allow that kind (§16.7) and the server allows it: web devices or presence devices (API.md) |

The existing device is always a phone or tablet, and it MUST refuse a request whose device kind doesn't fit the direction.

**No links.** Apps MUST accept a link code only from their own scanner, pointed at a screen. They MUST NOT accept one from a URL, a notification, a file, the clipboard or another app, and MUST NOT register a URL handler that starts linking. The attacks seen on other apps' linked devices all worked by getting a person to open or scan a link that someone else had made; in direction 2 the attacker's page would even show the right confirmation code. Before posting an offer, the scanning phone MUST say in plain words what kind of device is asking and what it will see.

In direction 2 the person chooses, before scanning, whether they are adding a browser or Home Assistant, and the phone refuses a request of the other kind. Beside the six digits it names the kind and what it will see: for a browser, everything the circle shares; for Home Assistant, whether each person who allows it is at the place its owner chooses (§8.2).

### 10.2 The exchange

Messages go through a mailbox on the server addressed by `link_id`, with one slot per message (API.md):

```text
struct LinkMessage {
  u8    version = 0;
  bytes link_id[16];
  u8    msg_type;                   // 1 offer, 2 request, 3 commit, 4 nonce
  bytes nonce[12];
  vec32 ct;                         // AEAD-Seal(link_key, nonce, plaintext, aad = the first 18 bytes)
}
offer plaintext   = account_id[16] ‖ ik_pub[32]
request body      = dsk_pub[32] ‖ u8 device_kind ‖ KeyBundle bundle ‖ vec16 device_name
commit plaintext  = H("link-commit", link_id ‖ r_new ‖ request body)      // r_new: 32 random bytes from the new device
nonce plaintext   = r_old                                                   // 32 random bytes from the existing device
request plaintext = r_new ‖ request body
code              = u32(H("link-code", link_id ‖ r_old ‖ r_new ‖ request body)[0:4]) mod 1,000,000, as 6 digits
```

1. *(Direction 2 only.)* The existing phone scans the code, checks that `server_url` and `server_key` are its own server's, and after the person agrees posts an **offer** with its account ID and identity key.
2. The new device creates its DSK and DEK, signs a bundle for the account, and posts a **commit**: a hash over its request and a fresh random value.
3. The existing device answers with a **nonce**: its own fresh random value.
4. The new device posts the **request**, revealing what it committed to.
5. The existing device checks the request against the commit, the device kind against the direction, and that the bundle is valid for the new device in this account and current (§4.4). Both devices now show the 6-digit code. The person confirms on the existing device that the two screens match; in direction 1 it then asks for the passcode or biometrics, because the identity key is about to move.
6. The existing device signs a certificate for the new device and appends `ADD_DEVICE` (with the request's bundle) to every circle the account belongs to — in direction 2, only circles whose options allow that kind. Then it posts a **response**.

**Why commit first.** A six-digit code is only useful if nobody can steer it. Each side's random value is fixed before it learns the other's, so someone who has copied the QR and controls the mailbox still can't make their own request show the code that the real new device shows, except by a one-in-a-million guess.

### 10.3 Response

```text
struct LinkResponse {
  u8        version = 0;
  bytes     link_id[16];
  DeviceCert sender_cert;           // the existing device
  u16       suite;                  // 0x0001 or 0x0002 (§3.5)
  bytes     enc[32 or 1,120];       // as long as the suite's enc
  vec32     ct;                     // Seal(suite, the new device's key from its request's bundle, info, plaintext)
  bytes     sig[64];                // Sign(sender DSK, "link-response", everything before sig)
}
info = H("link-info", link_id ‖ new_device_id ‖ u16(suite))
plaintext = JSON {
  "cert":    b64u(the new device's DeviceCert),
  "ik":      b64u(IK seed),           // direction 1 only
  "chain":   b64u(identity chain),    // direction 1 only; empty if the identity never rotated
  "confirm": b64u(link_confirm),
  "circles": [ { "id": b64u(circle_id), "epochs": [ b64u(secret_0), b64u(secret_1), … ] }, … ]
}                                   // epochs: every epoch from 0 to the circle's current one, in order; none for a presence device
```

A presence device gets each circle's ID and no epoch secret, and no `welcome` follows (§8.5): it follows the log in public mode.

The plaintext is UTF-8 JSON whose top level is an object. As in a payload (§8.1), no object in it holds a key twice: the sender MUST NOT repeat one, and the new device refuses a plaintext that does, or that isn't such JSON, as `malformed`.

The response carries the identity key and every epoch secret, so it is sealed as a wrap is (§4.6): with suite 0x0002 when the bundle in the new device's request has an X-Wing key and the existing device can use suite 0x0002, otherwise with suite 0x0001. A suite other than these two is `malformed`. The request's bundle is covered by the commitment and the code (§10.2), so a server can't strip its X-Wing key, and the response's signature covers the suite. An existing device that has lost support (§4.4) MUST NOT answer a request whose bundle has an X-Wing key: that would send the identity key and every epoch secret under X25519 alone between two devices that both have X-Wing keys. It refuses before it registers or appends anything, and tells its person to add the new device from another of their phones or tablets. It answers a request without an X-Wing key as before.

An existing device whose response doesn't go out takes the new device out of its circles and off the server again. It keeps a note of the new device from before it registers it, so that it can do this too when it was stopped in between and next runs. When it may have posted the response, it first asks whether the mailbox holds one; once the mailbox has ended, a new device that has logged in since has its response, and one that hasn't is given a day.

The new device checks that `sender_cert` is well-formed, is a phone's or tablet's, and carries the expected account ID and identity key (from the code in direction 1, from the offer in direction 2); the signature; `confirm` (proving the sender saw the code); that `cert` is well-formed and is for its own DSK, kind and account under that identity key; and — if `ik` is present — that it derives that identity key and that `chain` proves the account (§4.3). It then fetches each circle's log, finds its `ADD_DEVICE` entry and checks each epoch secret against the log, discarding any that doesn't match (§6.5). If its request's bundle had an X-Wing key and the response came with suite 0x0001, it then looks at the sending device in the verified log: if that device had an X-Wing key when it wrote this device's `ADD_DEVICE` (its `pq_seq` is at or before that entry's `seq`), it had lost support, and the new device tells its person that it was linked without post-quantum protection because the other device had lost it, and that the other device should be removed and added again. The secrets have crossed by then, so refusing the response would protect nothing, and the new device keeps it. A presence device discards any epoch secret it is sent. Messages are told apart by the mailbox slot they are posted to, which is why the response carries no `msg_type`.

### 10.4 Recovery kit

A recovery kit lets a person back into their account when every phone is gone. It matters most for a circle's only admin (§6.4). It is optional, and a phone or tablet makes one only after the passcode or biometric check.

```text
struct RecoveryKit {
  u8    version = 0;
  vec16 server_url;
  bytes server_key[32];
  bytes account_id[16];
  bytes ik_seed[32];
  vec16 chain;                      // the account's identity chain (§4.3); may be empty
  bytes recovery_dsk_seed[32];
  u64   created_at;
}
code = "KFR0" ‖ b64u(RecoveryKit)   // printed or written down; never kept on a phone, a server or a cloud drive
```

- **Making one.** The phone creates the recovery signing key, signs a kind-5 certificate for it, appends `ADD_RECOVERY` to every circle the account is in, registers the recovery device with the server, shows the code once for printing, and then forgets the recovery key. The system's print screen also offers to save the page as a PDF, to a file or to a cloud drive, and an app can't take those choices away. So before it opens, the app MUST say in plain words that the kit goes only to a printer, and why: a saved copy lets whoever gets into that device or account add a device to this one. An account has at most one recovery device; making a new kit removes the old one first, and an app removes a recovery device only after the same check. The phone keeps the recovery device's certificate, so when it joins another circle later it adds the recovery device there too.
- **Looking first.** A new phone scans the kit in its own scanner (§10.1 applies), logs in to the server as the recovery device, and verifies the log of each circle the account is in. It knows nothing to compare those logs with, so before it registers or writes anything, it MUST show its person what the server showed it of each circle, and let them leave one out: how many people are in it and when each joined, who is an admin, their own devices with the day each was added, and the dates of the newest entries by their own devices and by anyone. Names and roles are in sealed details, which a kit can't read. It SHOULD warn when the newest entry by the person's own devices is more than 14 days old, or the newest by anyone more than 8 days, by its own clock: every device in use renews its key each week (§4.5), so an older log comes from a circle that has gone quiet or from a backup.
- **Using one.** Once the person agrees, the phone checks that each log still ends where they saw it end and that no circle has come or gone, and otherwise shows them again. In each circle they chose it appends `ADD_DEVICE` for its own new keys with a certificate signed by the kit's identity key. That is all a recovery device may write (§6.3). The new phone then logs in as itself, and if the person says the old phones are lost, it appends `REMOVE_DEVICE` for each of the account's other phones and tablets that were in the circle, as soon as its own `ADD_DEVICE` is in its verified log and before it sends anything to the circle — creating the new epoch itself when the account is an admin (§6.4), with wraps that follow its own bundle (§4.6). It starts each circle from the log it verified as the recovery device, ending with its own `ADD_DEVICE`, so the server can't then show it a shorter one (§6.7), and it keeps that log and the devices the person chose before it does anything as itself. It keeps the devices the person chose until each is out: one leaves that list only when a verified log that holds the new phone no longer holds it, never because a log couldn't be fetched or a circle isn't held yet. It tries again when an append fails, and tells its person if some stay in, so that lost devices don't stay in the circle unnoticed. Once a lost device is out of every circle, the new phone takes it off the server too, and tries that again as well until it is done. The new phone then asks the circle for the epoch secrets it lacks (`refresh_req`, §8.5). Every member is told that a recovery kit was used (§6.8).
- **Waiting for the circle.** What a recovered phone holds is the log its server chose to show it. That log may end before someone was removed, before the person left the circle or before option bit 3 was set, and nothing on the phone can tell. The circle's other phones can: one that has verified a longer log refuses a shorter or another one (§6.7), and sends nothing on it. So a recovered phone waits until they show that they hold the log it was given.
  - *For whom.* For every other member who has a phone or tablet in the circle, any one of whose phones and tablets will do; and for each of the account's own other phones and tablets that aren't lost. The list is fixed at the phone's own `ADD_DEVICE`. Someone removed later stays on it as not heard from, so nobody ends the wait by removing the ones who would object, and the phone tells its person that they were removed.
  - *What counts.* An envelope from one of those devices that passes every check of §7.6, whose `log_head` is the phone's own `ADD_DEVICE` or a later entry, and whose payload is of any type but `refresh_req` and `sos`. Those two are all that a waiting phone sends, and a phone that waits itself knows no more than this one. An entry in the log counts for nothing, for the same reason.
  - *What goes meanwhile.* `refresh_req`, `sos`, `REMOVE_DEVICE` and `REMOVE_MEMBER` with the new epoch that follows, and leaving the circle. An SOS goes to everyone in the log the phone holds: silence in an emergency is worse than one position in the wrong hands. The phone MUST send no other payload, write no other entry and no stored object, and make no invite, link, share link or kit, and it doesn't replace its identity key.
  - *How it ends.* By itself, with the last of them; or when the person, after a warning that says what they should have checked with their family, lets the phone send without waiting. The phone keeps the wait in storage, so that a restart doesn't end it. It needs no step from the others: a member's phone re-sends its `profile` when a device is added (§8.6), which counts. Two people who recover at the same time don't confirm each other, and each decides for themselves.
- **Cut short.** A phone is a device of the account only once it has stored its keys, its circles and, last of all, its server. One that stopped before that, as when the app was closed, MUST be able to recover again, be linked or be set up. It may have been added to circles by then, and nobody holds the keys it was added with, so it keeps that device's ID when it forgets the keys. The next recovery on the phone takes that device out of the circles and off the server, whatever its person says about their other phones. So does the next link of the phone to the account (§10.1), which can be cut short in the same way.
- **Afterwards** the phone SHOULD offer to rotate the identity key and make a new kit, since the old kit and any lost phone both know the old key. That waits until every lost phone is out (§4.1) and the phone no longer waits for its circle.
- **Keeping it fresh.** A server can show a recovered phone the circle as it was when its kit was made, and no earlier, since the log has to hold the recovery device. So a phone SHOULD offer to replace the account's kit when someone or something was removed from a circle since the kit was made, when option bit 3 was set since, and when the account has left a circle the kit opens. With the new kit, a log that ends before that no longer opens.
- **What it can't do.** A recovery device receives nothing and holds no epoch secrets, so the kit reads nothing by itself. It writes nothing but `ADD_DEVICE` (§6.3): it can't remove a device, the account's phones and itself included, and can't start an epoch. Whoever holds it can add a device, which every member is told about with the kit named (§6.8). That device reads from then on, and as a phone of the account it can remove the account's other devices and, for an admin's account, start the new epoch, as a recovered phone does. So the rule doesn't stop someone who found a kit from doing those things. It makes each of them follow an addition that the whole circle was told came from the kit. And a recovered phone can read earlier log details only once another member's phone answers its refresh request: in a circle of one, recovery means starting a new circle.
- **Where the circle requires post-quantum keys** (option bit 3, §16.7), a recovery device can add only a device with an X-Wing key (`pq_required`, §6.4), and can't clear the bit (`kind_not_allowed`). So an admin who is the circle's only admin, who has lost every phone that can use X-Wing and has only one that can't, can't get back in with the kit. That is deliberate: whoever holds a kit could otherwise weaken the circle. Apps SHOULD warn such an admin where the kit is made and shown, and on the family screen: keep a phone that can use X-Wing, or make another person an admin.

---

## 11. Safety codes

Two people compare a 60-digit code or scan each other's QR to confirm that neither identity key was swapped.

```text
half(ik_pub):
  h = vec16("kinfold/v0/safety") ‖ ik_pub
  repeat 5200 times:  h = SHA-512(h ‖ ik_pub)
  for i in 0, 5, 10, 15, 20, 25:  the 5 bytes h[i:i+5] as a big-endian integer, mod 100000, as 5 digits
  → 30 digits

code(a, b) = half(lower key) ‖ half(higher key)     // current identity keys, compared bytewise; the same for both people
             shown as twelve groups of five digits
QR         = "KFV0" ‖ b64u(u8(0) ‖ lower key ‖ higher key)
```

Each half is the same in every circle, so a person's half changes only when their identity key does: after a rotation (§6.4) or a fresh start. Someone passing off a fake key has to match one person's half, which is 30 digits (about 100 bits) at 5,200 hashes a try. Scanning compares the full keys and is preferred.

---

## 12. Share links

A member shares a live location with someone who doesn't have the app. The key stays in the URL fragment.

```text
secret    = 16 random bytes
link_id   = H("share-id", secret)[0:16]
share_key = KDF(secret, "share-key", 32)
url       = server_url ‖ "/s/" ‖ b64u(link_id) ‖ "#" ‖ b64u(secret)

struct ShareUpdate {
  u8    version = 0;
  bytes link_id[16];
  u64   seq;                        // increasing
  u64   expires_at;
  bytes nonce[12];                  // random
  vec32 ct;                         // AEAD-Seal(share_key, nonce, Pad(payload), aad = the first 33 bytes)
}
```

The payload is a `loc` object (§8.2) plus an optional `name`. A viewer, the app or the server's page, refuses an update whose payload repeats a key within an object, as every receiver of a payload does (§8.1). The viewer page computes `link_id` from the fragment itself, ignores updates whose `seq` isn't higher than the last one shown, and shows "ended" after `expires_at`. Only the creating device, a phone or tablet, may post updates (the server checks its login); deleting the link on the server ends it at once.

**When a link ends.** The device that made a link is what ends it, whatever the server does:

- It MUST post nothing more once as much time has passed as the person chose, by the first of its three clocks to say so: trusted time, its wall clock and its monotonic clock, each read when the link was made and kept as in §8.4 (*Counting time for the family*). By trusted time alone, a server that held its clock would go on getting positions for as long as it liked. The wall clock counts in full here, without the 10 minutes it is allowed there, so one that is set ahead ends a link early, never late. `expires_at` stays what it was, by trusted time, since viewers and the server go by it.
- When the person ends a link, the device MUST first record that it has ended, and from then on posts nothing to it. Only then does it ask the server to delete it. Until the server has, or says that it doesn't know the link or that it has ended, the device tells its person that the last position may still be seen, and asks again: at each start, with its regular upkeep, and before it makes another link. It stops asking once `expires_at` has passed, or a day after the link's time was over. A link whose own clocks ended it before the server's did is asked for in the same way.
- While the device has stopped sending to its circle (§6.7, §7.7), its links get no updates either, and it makes no new ones: the app has told the person that this phone sends nothing, and that has to be true of links too. The links stay open, and get updates again once the device sends again.

A device whose wall clock is more than 10 minutes from trusted time SHOULD say so where it lists its links, since the times shown there may be wrong. §8.4 lists what else a device counts by its own clocks. None of this takes back what the server already has: a dishonest server can go on serving the last update it got.

**What a share link trusts.** The viewer page comes from the server, so a compromised server can replace it and read the key from the fragment; and the page's map requests show the server roughly where the shared person is. A share link is the one place where the server is trusted with a location. Apps MUST say so when a link is made, and SHOULD open a share link themselves when they are installed, without the server's page. Servers give the viewer page a low-zoom map only (API.md).

---

## 13. Server identity and login

### 13.1 Server identity

```text
struct ServerInfo {
  u8    version = 0;
  vec16 server_url;
  bytes server_key[32];
  u64   issued_at;
  u64   expires_at;
  bytes sig[64];                    // Sign(server key, "server-info", everything before sig)
}
```

`GET /.well-known/kinfold` returns it (base64url, inside a JSON document; see API.md). A client MUST check it against the server key it already trusts and that `server_url` is the URL it used. A different key means a different server: the client MUST refuse to continue and say so, unless the server presents a valid move notice (§13.3).

`issued_at` and `expires_at` are for people and tools that read the document, such as a monitoring check that the server still signs with its key; clients don't judge them. The document says only that the server at `server_url` holds the key the client already trusts, which an old copy says as truly as a new one, and a device's time comes from elsewhere (§8.4). A server signs the document again at least once a day, with `expires_at` 7 days after `issued_at`.

A device learns its server's key from an invite, a link code, a recovery kit, or — for the first device on a server — a **setup code** printed by the server's command line:

```text
struct Setup {
  u8    version = 0;
  vec16 server_url;
  bytes server_key[32];
  vec16 reg_token;                  // a registration token for the first account
  u64   expires_at;
}
code = "KFS0" ‖ b64u(Setup)
```

A device set up by typing an address instead has only the server's word for its key. An app that allows this MUST show the key's **fingerprint** and ask the person to compare it with the one the server's command line prints:

```text
fingerprint(server_key):
  h = vec16("kinfold/v0/server-fingerprint") ‖ server_key
  repeat 5200 times:  h = SHA-512(h ‖ server_key)
  for i in 0, 5, 10, 15, 20, 25:  the 5 bytes h[i:i+5] as a big-endian integer, mod 100000, as 5 digits
  → 30 digits, shown as six groups of five
```

It is built as one person's half of a safety code is (§11), under its own label: 30 digits, about 100 bits, at 5,200 hashes a try, so a server passing off another key has to match all of them.

### 13.2 Login

```text
1. client → server   device_id, nonce (16 random bytes)
2. server → client   challenge (32 random bytes), expires_at,
                     challenge_sig = Sign(server key, "auth-challenge", challenge ‖ device_id ‖ u64(expires_at)),
                     server_time,
                     time_sig = Sign(server key, "server-time", nonce ‖ u64(server_time))
3. client            checks challenge_sig against the trusted server key, and time_sig if it sent a nonce
4. client → server   device_sig = Sign(DSK, "auth", server_key ‖ challenge ‖ device_id)
5. server → client   a short-lived session token
```

Including `server_key` stops a malicious server from relaying a device's login signature to a different server. `time_sig` is a **signed server time**: the server's clock when it answered, bound to a nonce the device chose for this request, so it can't be one recorded earlier. A device uses it only as §8.4 says. Phones and tablets MUST send a nonce; a web device runs code its server serves (§12) and MAY leave it out, and the server then leaves `server_time` and `time_sig` out. A challenge lives at most 60 seconds and is used once; the server answers step 1 the same way whether or not it knows the device. The server accepts logins only from devices registered with it; a device removed from a circle loses access to that circle's envelopes and mailboxes at once, and keeps only the right to read the log up to the entry that removed it (API.md), so that it can verify its own removal.

### 13.3 Moving a server or changing its key

```text
struct ServerMove {
  u8    version = 0;
  vec16 old_url;
  bytes old_key[32];
  vec16 new_url;
  bytes new_key[32];                // equal to old_key when only the address changes
  u64   issued_at;
  bytes sig[64];                    // Sign(old server key, "server-move", everything before sig)
}
```

A server that moves to a new address, or replaces its key, serves a `ServerMove` at both addresses for at least 90 days (API.md). A client that trusts `old_key` at `old_url` and receives a valid `ServerMove` switches to `new_url` and `new_key`, checks the new server's `ServerInfo` against `new_key`, and tells the person. If the old key is lost or was stolen there is no hand-over: every device is set up again from a setup code or an invite.

No client follows a move yet; the format is fixed here so that one can. A client that does MUST take, of several valid moves, the one with the newest `issued_at`, and MUST refuse a move whose `issued_at` isn't later than that of the last one it followed, so that nobody can take it back to a server it has left by showing it an old move again.

---

## 14. Silence watches, wake-ups and push

### 14.1 Silence watches

A silence watch asks the server to tell a watcher when a phone goes quiet. The server sees only arrival times.

```text
struct WatchGrant {                 // 131 bytes
  u8    version = 0;
  bytes circle_id[16];
  bytes watched_device_id[16];
  bytes watcher_account_id[16];
  u16   after_min;                  // 15–1440: how long a silence must last before the watcher is told
  u64   issued_at;                  // the watched device's trusted time (§8.4) when it signs
  u64   not_after;                  // at most 35 days after issued_at
  bytes sig[64];                    // Sign(watched device's DSK, "watch-grant", the first 67 bytes)
}
```

- **Consent is a signature.** The server registers a watch only with a grant that is valid, which it checks against the log, and it never alerts sooner than the grant's `after_min`. A grant is **valid** at a time `t` when `version` is 0, `circle_id` is the circle's, `watched_device_id` is an active phone or tablet, `watcher_account_id` is a current member, `after_min` is 15 to 1440, `issued_at ≤ t + 10 minutes` (600,000 ms), `t < not_after`, `issued_at < not_after ≤ issued_at + 35 days` (3,024,000,000 ms), and `sig` verifies under the watched device's DSK. A watch ends when its grant stops being valid. A teen's phones issue grants to each guardian without being asked, with `after_min` set to the `silence_alert_min` of the teen's rules: when they join, when their guardians or that rule change, and every 7 days. (A rule of 0 means no watch.) An adult's phone issues one only when the person agrees, with the interval they agreed to, and the person can end it at any time (API.md). Grants travel as `watch_grant` payloads (§8.2).
- **Per phone.** A watch covers one device. A guardian's app registers a watch for every phone and tablet a teen shares from, and alerts the guardian when one of a teen's phones has issued no valid grant, or one whose interval isn't the rule's, or when the server reports that a watch has ended.
- **What counts.** A watch is reset only when the watched device stores a circle envelope, which §7.5 forces to be addressed to every receiving device. Direct envelopes and log entries don't count.
- **Before alerting**, the server SHOULD try to wake the watched device (§14.3) and wait two minutes, so that a phone that was only asleep answers with a heartbeat.
- **The alert** is a push of type `silence` (§14.2) to the watcher account's phones and tablets. Names are filled in from the watcher's own records.
- **No hidden watches.** Any member can ask the server which watches name their devices and who holds them (API.md).
- **Ending a watch.** The watched person can end a watch on their device at any time (API.md). `issued_at` is what makes that last: the server refuses every grant issued before the watch was ended, so the watcher can't bring it back with a grant it kept, and it takes the next grant the device issues. A grant runs out at most 35 days after it was issued, so the server need only remember an ending for 35 days.

The server decides when a watch fires, so a server run by the watched person, or a compromised one, can stay silent. That is why guardians' clients also keep their own timers, by their own clocks too (§8.4, which lists all that a device counts so). Nor does a `silence` push stand in for the alert of such a timer, unless the guardian's client has itself gone without word from that phone for longer than the teen's `silence_alert_min`: one sent just after the phone was heard from would use up the alert of the quiet that follows.

### 14.2 Push messages

Everything the server sends a device by any route other than the device's own connection — the iOS relay, Apple directly, UnifiedPush — has one format, signed by the server and sealed to the device:

```text
struct Push {
  u8    version = 0;
  u8    type;                       // 1 wake, 2 records, 3 silence
  u64   sent_at;
  vec16 body;                       // at most 2,483 bytes
  bytes sig[64];                    // Sign(server key, "push-sig", recipient_device_id ‖ everything before sig)
}

enc, ct = Seal(0x0001, dek_pub, H("push", device_id ‖ key_id), PadTo(Push, 2560))
sealed  = key_id[8] ‖ enc[32] ‖ ct                     // always 2,616 bytes
```

| Type | Body | The device then |
| --- | --- | --- |
| 1 `wake` | Empty | Connects and fetches its inbox |
| 2 `records` | One or more delivery records (API.md §7), each `u32 length ‖ u64 received_at ‖ copy`, where the length counts `received_at` and the copy, the envelope with this device's wrap body (§7.1) | Handles them as if it had fetched them. The server uses this form whenever the waiting records fit |
| 3 `silence` | `circle_id[16] ‖ watched_device_id[16] ‖ u64 last_seen_at` | Shows the silence alert |

A device MUST check `sig` against its server's key and MUST NOT use a push whose `sent_at` is more than 10 minutes from its trusted time (§8.4). When `sig` is right and only `sent_at` is out, the device's own clock may be what is wrong: a process that a push starts, as an iPhone's extension is, hasn't heard the server yet. The device then logs in for a signed time, at most once in 10 minutes for this reason, and judges the push again. If `sent_at` is still out, the push counts as a `wake`: the device fetches its inbox, whose records are each judged by themselves, and uses nothing of the push's own body. A device drops, without telling anyone and without any of that, a push whose `sig` is wrong. It also drops, without telling anyone, a push that isn't 2,616 bytes, that doesn't open or unpad, whose type it doesn't know, or whose body doesn't fit its type: a `wake` with a body, `records` with none, a `silence` of another length. Every push is the same size, so the relay, Apple or a UnifiedPush distributor can't tell the types apart.

**Pushes stay on suite 0x0001**, also to a device with an X-Wing key. A sealed suite 0x0002 push would be 3,704 bytes, too large for Apple's 4,096-byte payload once in base64url, and what a push carries is mostly protected anyway: a `wake` is empty, and a `records` push holds copies whose bodies were sealed with the suite §4.6 chose. Only a `silence` push, which says which device went quiet and when, could be read later by whoever recorded it on the way.

### 14.3 Wake-ups

A phone with a live connection to its server gets every envelope at once. A sleeping iPhone, or an Android phone that uses UnifiedPush, gets nothing until something wakes it, and the server can't read envelopes to decide which ones matter. So the sender says so when it uploads (API.md, `Kinfold-Wake`):

| Value | Meaning | Used for |
| --- | --- | --- |
| *(none)* | Deliver when the recipient next connects | Positions, heartbeats, profiles, `presence`, and `evt` with `drive_start` or `drive_end` |
| `notify` | Wake offline recipients with a visible notification | Every alert alike: `sos`, every other `evt`, `checkin`, `chat`, `walk`, `pause_req`, `pause_deny`, `welcome`, `sig` with `checkin_req` |
| `locate` | Wake offline recipients' location extension | `sig` with `live_req` |

Senders MUST use `notify` for every alert type without distinction and MUST NOT signal urgency to the server in any other way, so that the server can't tell an SOS from an arrival. `drive_start` and `drive_end` are reports rather than alerts, and go without a wake-up, so that the server isn't handed the moment each drive starts and ends; `speed` and `phone_use` are alerts like any other `evt`. A server gives each device only so many wake-ups an hour (API.md §3), and refuses an upload that asks for one more. A sender then uploads the same envelope without. It counts the wake-ups it asked for in the last hour, and past 40 uploads an alert that can wait without one, so that the rest are left for an `sos`, a `checkin`, a `checkin_req` and a `walk`: then the server can tell that an upload that still asks for one carries one of those, which takes forty alerts from one device within an hour. The receiving phone decides how loudly to alert after it has decrypted the envelope. The server does learn which uploads are alerts, who asks for whose live location, and who asks whom to check in (§1.2).

### 14.4 The iOS relay

Apple delivers pushes only when they are signed with the app publisher's key, so the App Store build is reached through a small relay run by the project. The app registers its notification token, and separately its location-push token, with the relay, naming its server's key. The relay returns an opaque **capability**: the token and that server key, sealed under a key only the relay holds. The app gives the capability to its server. To push, the server sends the relay the capability and a sealed push, with

```text
relay_sig = Sign(server key, "relay-push", capability ‖ sealed ‖ u64(sent_at) ‖ u8(delivery))
                                                   // delivery: 1 alert, 2 background, 3 location
```

The relay opens the capability, checks `relay_sig` against the server key inside it and that `sent_at` is within five minutes, and forwards the sealed push to Apple as a notification of that delivery type. It stores nothing and can't read pushes. It does see which server wakes which token, and when. A capability copied from one server is useless without that server's key.

---

## 15. Security considerations

- **Server compromise.** A malicious server can drop, delay or reorder envelopes and refuse appends, but can't forge entries (signatures), add a device to an account (identity-key signature), add a member (admin's signature plus the invitee's consent), read details or payloads, or replay envelopes (sequence numbers, and a highest time that only its signature raises, §8.4). It can try to fork the log; `log_head` in envelopes exposes forks (§7.7), and safety codes expose swapped keys. It can also keep silence alerts from firing (§14.1) and read what passes through a share link (§12).
- **Metadata.** The server sees and can infer what §1.2 lists. Padding hides payload types and the content of log details; it doesn't hide relationships, rhythm or IP addresses.
- **Malicious members.** A member who knows the epoch secret can read the circle's private settings — by design, every member can see who is a teen and their rules. A non-admin can't change membership. A non-guardian's policy changes are rejected by every honest client. Undecryptable details can't break the log (§6.2). A member can't grow the circle past the limits of §16.6, publish a key that stops others sending (§3.5), write a signature that only some phones accept (§3.3), or act through a web, Home Assistant or recovery device beyond the table in §6.3. An admin can add or remove anyone; that is what admin means.
- **Removed members** stop receiving new envelopes as soon as senders process the removal, can't read details written after it (a removal they authored themselves creates no secret, and nothing encrypted can be written until an admin rekeys), and are cut off by the server. Envelopes they received before removal remain readable to them. A dishonest server can hide the removal from a sender, which then goes on sealing its envelopes to them for as long as that lasts. Every phone that knows of the removal and gets one of those envelopes names the sender to its person once the removal is a day old by its own clock (§7.6), so the server has to cut the sender off from all of them to keep it quiet.
- **An admin handing out wraps nobody can open** would leave everyone's private state frozen from the first entry with details written in that epoch (§6.5). Other admins can rekey, but what was written in the unreadable epoch can't be recovered; the remedy is a new circle. An admin can already remove everyone, so this gives an admin no new power, and non-admins can't do it at all.
- **Forward secrecy** comes from per-wrap ephemeral keys and DEK rotation (§4.5): a stolen phone exposes at most the envelopes still wrapped to keys it holds — about 30 days plus a rotation period. There is no post-compromise security for the log beyond the next epoch; MLS (RFC 9420) would provide it and is a candidate for a later version.
- **Linking and joining.** Link codes are never links (§10.1), the confirmation code can't be steered (§10.2), the identity key moves only in direction 1 behind the passcode, and consent to join covers the terms and can't be reused (§9). A person can still be talked into scanning a code on someone else's screen. The plain-words prompt and the alert every member gets are the defence, and a circle that never turns on web devices isn't exposed at all.
- **Identity keys.** A phone that held the IK still knows it after being removed. Rotation (§6.4) retires the old key in every circle that sees the entry; elsewhere the old key can still be shown, which is why clients remember retired keys (§6.8).
- **Home Assistant installs** hold no epoch secret, and get only `presence` from the people who allow them (§8.2). They still read the log in public mode, as the server does: every member's account ID, device kinds and admin flag, when people and devices join and leave, and who writes `POLICY` entries, from which they can guess who guards whom. That holds for people who never allowed them too. Whoever takes an install, or its backups, learns whether those who allowed it are home, and when they arrive and leave, until anyone in the family removes it. Removing it needs no new epoch, since it never held a secret.
- **Recovery kits** hold an identity key in the clear on paper. Whoever finds one can add a device to that account, with an alert to every member that names the kit, until the kit is replaced. The kit's own device writes nothing else (§6.3), so a removal or a new epoch by the finder comes only from the device they added, after that alert, and never from the kit alone. It is optional for that reason.
- **A recovered phone and an old log.** The kit is all a recovered phone brings, so a dishonest server, or an honest one restored from a backup, can show it a circle's log that ends anywhere after the kit was made: with someone in it who was removed since, with a circle its person has left, or without option bit 3. Whoever was removed and kept their phone can go along with such a server, answer for themselves and write entries that make the log look fresh. What stops this phone from sending them anything is that everyone else's phone holds the true log and refuses this one, so the wait for all of them (§10.4) doesn't end by itself. It protects nothing once the person goes ahead without waiting, and an SOS doesn't wait. Any one phone of a member speaks for them, so a member's own phone that they removed, back on such a log, could confirm it in their place. In a circle where nobody else has a phone there is nobody to ask, and the person's look at the log before joining is all there is.
- **Teen rules** are enforced by the teen's own phone and checked by everyone else's. The code is open, so a teen can build an app that ignores the rules; moving to it means new keys, which every guardian sees as a new device. After that the protocol guarantees notice, not obedience: a silence watch per phone, envelopes that must reach every device, guardians' own timers for anything and for positions, and their checks on `paused` heartbeats (§8.4, §14.1). Nothing detects a phone left at home, or positions a changed app makes up.
- **Clocks.** `created_at` comes from the author's clock. An honest server holds it to ±10 minutes; a malicious one can accept any date, and so can let a teen's `END_TEEN` through early. Clients SHOULD alert guardians when a teen-authored `END_TEEN` is dated ahead of their own clock. Teen phones judge pauses by trusted time (§8.4), not the wall clock.
- **Who runs the server.** The server is trusted to be available, to keep time and to fire silence watches. Its time reaches devices unsigned on every answer and signed at login; only a signed time sets a device's clock back, or more than 10 minutes forward (§8.4), so someone who can answer for the server's address without its key can move a device's clock forward by 10 minutes at most, and never back. A server that holds its clock still can't keep a guardian from hearing that a teen's phone went quiet, nor the family that a walk ran late, since devices count those by their own clocks as well; §8.4 lists everything they count so. The person who runs it SHOULD be a guardian, and never someone under teen rules.
- **Stored objects** (§8.7). The server keeps only the latest revision of each, so it can hold a newer one back from a device that joins later, as it can hold back envelopes; a device that holds a revision refuses a lower one. That `rev` grows by exactly one is the server's rule, which devices can't see: a dishonest server and a member together can still set an object's `rev` so high that nobody can write it again. And a server that holds a removal back from one adult's phone can get that phone to accept a revision the removed device wrote, and later to rewrite it as its own; such a server could already keep that phone sending envelopes to the removed person.
- **Unusual keys and signatures** are settled by §3.3 and §3.5, so they can't be used to make honest devices disagree or to block sending.
- **Post-quantum.** Someone who records Kinfold's traffic today, on the server or the network, could keep it until a quantum computer can break X25519. Suite 0x0002 (§3.1) seals each secret with X-Wing wherever both ends have an X-Wing key (§4.6), with nothing for anyone to choose, so a recording of a circle whose devices all have one can't be opened that way. What it can't do:
  - A circle with one device that has no X-Wing key gets suite 0x0001 wraps to that device, and one such wrap opens the whole envelope or epoch (§4.6). Option bit 3 (§16.7) keeps a circle whose devices all have X-Wing keys that way: an older device can join only after an admin clears it, with an alert to everyone.
  - What was sent with suite 0x0001 stays as weak as X25519; setting bit 3 starts a new epoch (§6.4), but earlier envelopes and details can't be sealed again. A device added after bit 3 is cleared needs every earlier epoch secret to read the log, and gets them as its own wraps and link response allow.
  - While bit 3 is clear, a device can be removed and added back with an earlier bundle of its own that has no X-Wing key. Every bundle it ever published is public in the log, and one is taken if the `ADD_DEVICE` is dated inside that bundle's life (§4.5): `created_at` is the author's word, which no device compares with a clock. An honest server refuses a date more than 10 minutes from its own clock, which leaves the device's last such bundle, for up to 35 days after it was made; a dishonest server, or one in repair mode (§6.7), takes any date, and so any earlier bundle. Only a phone, a tablet or the recovery device of the same account can write the entry (§6.3), so it takes the signing key of one of those. The device is then classical again until it publishes a new bundle, and everyone sees the removal and the addition. With bit 3 set, the addition is refused (`pq_required`, §6.4); an admin's phone of the same account can clear bit 3 first, with one more alert to everyone.
  - A dishonest server that holds the log back from a sender can keep it sealing suite 0x0001 to a device that has published an X-Wing key, for as long as it holds the log back. A receiver opens those envelopes only until the day of §7.6 ends, and then refuses them and tells its person. The server needn't deliver such a copy to the device it is for, but every other receiver of the same envelope sees its suite, which the sender signed, and tells its own person; a server that would keep it from all of them has to drop everything the sender sends to anyone who knows the key, and to them the sender then goes silent. The server can't stretch that day with the sender's clock, which it sets: the receiver also counts from its own record of when it first saw the key, by its own wall clock, and so opens nothing more than a day after that, however long an envelope says it lives. The day bounds what receivers open, not what the sender seals: it goes on sealing suite 0x0001, and the server keeps what it seals, for as long as the log is held back. To keep the sender from noticing, the server must drop everything that any device with a newer log sends it, not only the receiver's envelopes, or the sender sees a fork (§7.7); a sender cut off like that hears from nobody in the circle, which its person can see.
  - Whether a device's first `UPDATE_KEY` with an X-Wing key enters a log is the server's to decide. A server that refuses it keeps that device classical: every wrap to it and from it stays suite 0x0001, correctly by every log, and no receiver has anything to refuse. Only the device itself can notice, which is why it never says that post-quantum encryption is on before its key is in every log it verifies, and tells its person after a day (§4.5). A server that takes the entry and tells the device it failed is the case above: the others' logs hold the key, and they refuse what the device goes on sealing.
  - Signatures are still Ed25519. A quantum computer can't forge yesterday's log; it could forge entries, envelopes and certificates from the day it exists, until signatures move to a post-quantum scheme, which a later version will do. It still couldn't read a circle protected as above.
  - Pushes stay on suite 0x0001 (§14.2), and the link-code and invite secrets are 16 bytes behind AES-256-GCM; neither depends on X25519.
  - X-Wing is not yet an RFC. Its KEM code 0x647A is registered, the bytes haven't changed since the version Apple ships, and the vectors pin them (§17). If a final RFC changes them, that becomes another suite. The self-test of §4.4 keeps a library on another version from advertising a key.

---

## 16. Registries

### 16.1 Log entry types

| Code | Name | Starts an epoch |
| --- | --- | --- |
| 0x01 | `GENESIS` | epoch 0 |
| 0x02 | `ADD_MEMBER` | |
| 0x03 | `REMOVE_MEMBER` | when the author is an admin who stays; otherwise a rekey is pending |
| 0x04 | `ADD_DEVICE` | |
| 0x05 | `REMOVE_DEVICE` | when the author is an admin who stays; otherwise a rekey is pending; never for a recovery device |
| 0x06 | `UPDATE_KEY` | |
| 0x07 | `POLICY` | |
| 0x08 | `REKEY` | yes (admins only) |
| 0x09 | `SET_ADMIN` | |
| 0x0A | `ADD_RECOVERY` | |
| 0x0B | `SET_OPTIONS` | |
| 0x0C | `ROTATE_IDENTITY` | |

### 16.2 Policy subtypes

| Code | Name | Author |
| --- | --- | --- |
| 0x01 | `SET_RULES` | a guardian of the target |
| 0x02 | `SET_GUARDIANS` | a guardian of the target |
| 0x03 | `GRANT_PAUSE` | a guardian of the target |
| 0x04 | `REVOKE_PAUSE` | a guardian of the target |
| 0x05 | `END_TEEN` | a guardian, or the teen once `created_at ≥ teen_until` |
| 0x06 | `SET_CIRCLE_NAME` | an admin |

### 16.3 Device kinds

| Code | Kind | Holds the identity key | Receives envelopes and epoch wraps | May author (§6.3) |
| --- | --- | --- | --- | --- |
| 1 | phone | Yes | Yes | Every entry type |
| 2 | tablet | Yes | Yes | Every entry type |
| 3 | web | No | Yes | Its own key updates and its own removal |
| 4 | *retired* | — | — | Nothing: outside the registry |
| 5 | recovery | Only on the printed kit | No | Adding a device to its own account, and nothing else |
| 6 | home-assistant | No | Only `presence`, and never an epoch wrap | Its own key updates and its own removal |

Kind 4 was a Home Assistant device that would have received everything a phone does. It is retired, so a certificate of that kind isn't well-formed, and a phone or server that doesn't know kind 6 can't link an install.

### 16.4 Labels

All prefixed with `kinfold/v0/`.

| Label | Used in | Section |
| --- | --- | --- |
| `account-id`, `device-id`, `key-id` | H | 4.2 |
| `device-cert`, `identity-rotate`, `key-bundle` | Sign | 4.3, 4.4 |
| `log-entry` | Sign | 5.2 |
| `log-hash`, `circle-id` | H | 5.2 |
| `log-key` | KDF | 5.4 |
| `member-terms` | H | 5.5 |
| `epoch-commit`, `epoch-wrap` | H | 5.6 |
| `state-hash` | H | 6.9 |
| `wrap`, `env-aad` | H | 7.3 |
| `wrap-body` | H | 4.6 |
| `payload-key`, `payload-nonce` | KDF | 7.3 |
| `envelope` | Sign | 7.1 |
| `place-id` | H | 8.2 |
| `object-key` | KDF | 8.7 |
| `object-id` | H | 8.7 |
| `object` | Sign | 8.7 |
| `invite-id` | H | 9.1 |
| `join-key`, `join-result-key` | KDF | 9.1 |
| `join-consent` | Sign | 9.2 |
| `link-id`, `link-commit`, `link-code`, `link-info` | H | 10 |
| `link-key`, `link-confirm` | KDF | 10 |
| `link-response` | Sign | 10.3 |
| `safety` | iterated SHA-512 prefix | 11 |
| `server-fingerprint` | iterated SHA-512 prefix | 13.1 |
| `share-id` | H | 12 |
| `share-key` | KDF | 12 |
| `server-info`, `auth-challenge`, `server-time`, `auth`, `server-move` | Sign | 13 |
| `watch-grant` | Sign | 14.1 |
| `push` | H | 14.2 |
| `push-sig`, `relay-push` | Sign | 14.2, 14.4 |
| `test` | test vectors only | 17 |

### 16.5 Reason codes

| Where | Codes |
| --- | --- |
| Log, fatal | `too_large`, `malformed`, `bad_version`, `unknown_entry_type`, `bad_seq`, `bad_prev_hash`, `bad_circle_id`, `bad_epoch`, `unexpected_genesis`, `bad_author`, `author_not_active`, `bad_signature`, `kind_not_allowed`, `bad_cert`, `bad_bundle`, `not_admin`, `already_member`, `device_active`, `invite_reused`, `bad_consent`, `not_member`, `last_admin`, `bad_wraps`, `wrong_account`, `unknown_device`, `last_device`, `rekey_pending`, `too_many_members`, `too_many_devices`, `bad_options`, `bad_rotation`, `pq_required`, and `bad_time` (server only) |
| Log, rejected | `bad_details`, `unknown_policy`, `not_admin`, `not_member`, `not_teen`, `not_guardian`, `teen_until_not_reached`, `bad_rules`, `bad_guardians`, `bad_pause`, `unknown_pause` |
| Log, accepted but flagged | `bad_details` |
| Log, deferred | no reason code; the result is `deferred` |
| Envelopes | `malformed`, `bad_version`, `bad_kind`, `wrong_circle`, `sender_not_active`, `bad_signature`, `unknown_log_head`, `expired`, `bad_time`, `replay`, `bad_wraps`, `not_a_recipient`, `downgraded`, `bad_wrap_body`, `unknown_key`, `bad_wrap`, `bad_ciphertext`, `bad_padding`, `bad_payload`, `not_allowed` |
| Envelopes, server only | `bad_ttl`, also for an envelope to a presence device whose lifetime isn't 86,400 seconds; `stale_head`; `bad_wraps` for recipients that name a device that isn't a receiving device, that name a presence device anywhere but alone in a direct envelope from a phone or tablet, that in a circle envelope don't name every receiving device, whose suite the server doesn't know, or whose suite isn't the one §4.6 requires; `bad_wrap_body` for a body that doesn't match its hash; `malformed` for an upload whose bodies aren't exactly as its recipients say; and a refusal by size for an envelope over its limit (API.md) |
| Stored objects | `malformed`, `bad_version`, `wrong_circle`, `sender_not_active`, `bad_signature`, `unknown_log_head`, `stale_rev`, `bad_epoch`, `bad_ciphertext`, `bad_padding`, `bad_payload`, `wrong_object`, `not_allowed` |
| Stored objects, server only | `rekey_pending`; `bad_epoch` for an epoch that isn't the current one; `stale_rev` for a revision that isn't the next one the server expects |

Implementations need not use these strings internally, but their test harnesses MUST map their failures onto them so the vectors can be checked.

### 16.6 Limits

Every implementation applies the same limits, so that none accepts what another refuses.

| What | Limit | Reason code when exceeded |
| --- | --- | --- |
| Log entry | 327,680 bytes, room for an epoch wrap of suite 0x0002 to each of 256 devices | `too_large` |
| `details` field | Exactly 540 bytes | `malformed` |
| Identity chain | 8 links | `malformed` |
| Members in a circle | 32 | `too_many_members` |
| Devices in an account, the recovery device included | 8 | `too_many_devices` |
| Recovery devices in an account | 1 | `too_many_devices` |
| Guardians of a teen | 8 | `bad_details` or `bad_guardians` |
| Stored pauses of a teen | 16; the one ending earliest is dropped | — |
| Schedule windows | 32 | `bad_details` or `bad_rules` |
| Recipients of an envelope | 255 | `bad_wraps` |
| Envelope | 80,502 bytes, which follows from the other limits; its upload 378,342 bytes (255 bodies of suite 0x0002) and a copy 81,670 | A larger envelope fails step 10 or step 13 of §7.6, and a larger copy step 11; a server refuses an upload over its limit, or whose envelope is over its own, by size (API.md) |
| Stored object | 65,725 bytes, which follows from the other limits | A larger one fails step 8 of §8.7; a server refuses the upload by size (API.md) |
| A revision's `rev` on the repair path | At most 2^32 above the server's | `stale_rev` |
| Payload | 65,535 bytes; 8 levels; strings of 4,096 bytes (a top-level `avatar`: 43,700); arrays of 256 items; whole numbers up to 2^53 − 1 either side of zero; no key twice in an object | `bad_payload` |
| Push body | 2,483 bytes | — |

### 16.7 Options and features

**Circle options** (`SET_OPTIONS`). Bits 0 to 2 allow something when set, and bit 3 requires something; all other bits MUST be zero.

| Bit | Value | Meaning when set |
| --- | --- | --- |
| 0 | 0x00000001 | Web devices may be added (`ADD_DEVICE` with kind 3) |
| 1 | 0x00000002 | Nothing: retired with device kind 4 |
| 2 | 0x00000004 | Home Assistant installs may be added (`ADD_DEVICE` with kind 6), once every receiving device has the `presence` feature (§4.7) |
| 3 | 0x00000008 | `pq_only`: every device needs an X-Wing key. It can be set only while every active device with a bundle has one; while it is set, `ADD_MEMBER` and `ADD_DEVICE` need one (`pq_required`), and every wrap is suite 0x0002 (§4.6, §6.4). Setting it starts a pending rekey |

**Bit 3 is set by itself.** An admin's phone or tablet that sees every active device with an X-Wing key, and bit 3 clear, SHOULD set it and then rekey, after a random delay of up to a minute (the append conflict of §6.7 lets only one through), unless the day for older devices below is under way; a circle founded on such a phone is locked straight away. Only a device that can use suite 0x0002 itself does so: one that has lost support (§4.4) couldn't write the rekey, which would stay pending. A device that has tried for a day and failed, as when the server refuses the entry, tells its person; an entry the server took but that isn't in the log the device reads next counts as a failed try. When an admin adds a member or device without an X-Wing key to a circle with bit 3 set, the app says so in plain words, says that everything the circle shares from then on is as weak as X25519, since every circle envelope goes to that device too (§4.6), and that settings and places from before can be read with its key, while positions and messages sent before stay protected, and asks whether to allow it. Only if the admin agrees does it clear bit 3 (an alert to everyone, §6.8) and add the device: it first checks that the addition would pass the log's rules with bit 3 clear, on the state the `SET_OPTIONS` itself builds on, and if the addition fails all the same, it sets bit 3 again at once. A device that can't, having lost suite 0x0002 itself, tells its person: what it leaves is a day for older devices (below), which another admin MAY end, and after which another admin's device sets bit 3. Nobody but an admin can clear it, and a recovery device can't (§10.4). Since `SET_OPTIONS` replaces the whole options word, a device that changes another bit takes bit 3 from the log it builds on, never from an older copy.

Apps treat a circle whose bit 3 is clear, but where every active device with a bundle has an X-Wing key, as one with bit 3 set: the same warning before adding a member or device without an X-Wing key, the same refusal to anyone but an admin and to a recovery kit, and for an admin who agrees, the device is added with nothing to clear. Their words say that every device in the circle uses post-quantum encryption, not that the circle requires it. For a presence device, which gets no circle envelope and no epoch secret (§4.7), the warning says that only what is sent to it is as weak as X25519, and that bit 3 can't be set while it stays. That is the circle for the minute before an admin's device sets bit 3, and for as long as a server refuses the `SET_OPTIONS` that sets it, so neither leaves a way in without the warning. The exception is the day for older devices below: while it is under way, apps go by bit 3 alone, so that anyone in the circle, and a recovery kit, can add a device without an X-Wing key, which is what an admin clears bit 3 for. A device judges both by the log that the entry it is about to write builds on, and the day by the two clocks given below, read when it builds that entry and again each time it builds it after a conflict (§6.7). This is a rule for apps; validation looks at bit 3 alone (§6.4).

**A day for older devices.** Someone who isn't an admin, or a recovery kit, can't clear bit 3, so an admin MAY clear it alone, after the same warning, to let them add a device without an X-Wing key. That opens a day, in which an admin's phone or tablet MUST NOT set bit 3 by itself. The day is the one after `created_at`, where `created_at` is that of the `SET_OPTIONS` that last cleared bit 3. A device MUST NOT judge it by its trusted time, which a server moves either way by signing a time (§8.4): the day would be the server's to hold open, for as long as it went on signing a time inside it, and to end with one answer. A device judges it by two clocks instead, and the day is over as soon as either says so:

- **By its highest time** (§8.4), which no signed time lowers and no unsigned time raises: the day is over once that is `created_at + 86,400,000` or later. Clients don't judge `created_at` against a clock, and no honest server takes one more than 10 minutes ahead of its own (§6.7), so a `created_at` more than 600,000 ms ahead of a device's highest time opens no day, either for an admin's device setting bit 3 by itself or for the apps' rule above. A device judges that only once it has taken a signed time since it last started, since until then its highest time stands where an earlier run left it.
- **By its own record.** A device notes, by its own wall clock, when that `SET_OPTIONS` first stood in its verified log. It keeps the note in storage, for that entry alone and beside those of earlier days, which a process of the device that has read less of the log still goes by, and lowers it to the wall clock whenever it finds it ahead. The day is over once the wall clock is 86,400,000 ms or more past the note. A highest time runs only while a process of the device does, from a time signed for that process, so a server that signs each new process a time just after the entry holds it back on a device whose processes are short. No server sets a device's wall clock. A phone being recovered (§10.4) has just read the log and holds no note, and its highest time is the one the server has just signed it. It takes the entry's `created_at` for the note, so that a server which signs it a time inside a day long over doesn't show a recovery kit that day as open.

So no day lasts longer than a day and 10 minutes by a device's highest time, nor longer than a day by its own clock from when it first saw the entry. What a server can still do is end a day early or keep one from opening, on a device it signs a time far enough back or whose trusted time it pushed ahead before the admin's device dated the entry: the family then requires post-quantum encryption again sooner than the admin meant, and the admin opens another day. An admin MAY set bit 3 during the day, which ends it: to close a day opened by mistake, or once an older device added during it is removed again. And a device that cleared bit 3 to add a device, which then failed, sets it again at once, day or not; one that can't leaves the day to run, and tells its person (above). Validation doesn't change: only an admin's entry starts the day, and when it ends, bit 3 is set again only if every active device has an X-Wing key by then.

**Device features** (`KeyBundle.features`). A bit that is set says the device does something; every other bit is reserved, and a receiver ignores bits it doesn't know. `proto_max` is 0.

| Bit | Value | The device |
| --- | --- | --- |
| 0 | 0x00000001 | `walk`: follows safe walks, and alerts when one runs late (§8.2) |
| 1 | 0x00000002 | `checkin_ask`: shows requests to check in, and answers one only with a check-in its person makes (§8.2) |
| 2 | 0x00000004 | `presence`: knows presence devices, so it accepts option bit 2 and device kind 6 in a log (§4.7) |

---

## 17. Test vectors and conformance

[vectors/kinfold-v0.json](vectors/kinfold-v0.json) is generated by `reference/python/gen_vectors.py` and matches this draft. Three implementations check it: the reference in `reference/python`, the WebCrypto implementation in `reference/js`, and the server-side checker in `reference/go`. [vectors/README.md](vectors/README.md) describes every group.

The vectors hold:

- primitives and the RFC 9180 case; Ed25519 edge cases (small-order and non-canonical keys and `R` values, `S ≥ L`, mixed-order keys), each with the verdict §3.3 requires; the invalid X25519 keys of §3.5;
- identities for five people, two of whom have rotated an identity key, with their chains;
- a main log of 21 entries that uses every entry type but `REMOVE_MEMBER`, with the full state and the state hash after each;
- 215 log cases, each a short continuation of the main log or a log of its own: every fatal reason code except the clock-dependent `bad_time`, every rejection, flagged and deferred entries, every entry type from a web, a Home Assistant and a recovery author, the retired device kind and option bit, a Home Assistant install's removal and epoch wraps that wrongly include one, the limits (an oversized entry, a 33rd member, a 9th device, a 17th pause, a 9th chain link), both sides of the limits on rules, pauses, guardians, member terms and names, wrap coverage, epoch secrets that are missing or don't match their commitment, details padding, identity chains, recovery devices, pending rekeys, guardian repair, and times at the top of the u64 range;
- envelopes, each as the upload a server checks and the copies its recipients open: a valid example of every payload type that travels in one, the edges of the time limits (the top of the u64 range among them) and of the payload limits (all but the avatar's, which each checker tests by hand to keep the file small), payloads that repeat a key, at the top, in a nested object and behind a `\u` escape, beside one that holds the same key in different objects, each failure of §7.6, bodies changed, cut short, lengthened or swapped on the way to their device, the sender rules of §8.2, `presence` to a Home Assistant install and what the install refuses, a replay, and the server's own checks (`bad_ttl`, `stale_head`, recipients that name the wrong devices, an envelope to a presence device in the wrong shape, an upload whose bodies don't match their recipients, the same bytes posted twice);
- stored objects: places written by an adult, by a teen and by an adult changing a teen's place, a deletion, and a place written before a rekey; each failure of §8.7 in an object built to fail there and nowhere earlier, a place whose payload repeats a key among them; revisions one device takes in turn; and the server's own rules: exactly one more, the same bytes twice, the repair path, and a pending rekey;
- the secrets a device keeps from a `welcome` or `refresh`: runs that start after epoch 0, items that are dropped while the rest count, `first` values that give nothing, and a head the device hasn't verified;
- padding, approximate positions and safety codes;
- how a receiver counts times that lie ahead (`report_times`): a sender's clock that is ahead, a `ts` after its own `sent_at`, both at once, the largest time a payload can hold, and the times that go down with `ts` and those that don't;
- an invite with its join request and both join results; linking in both directions, for a Home Assistant install and after a rotation, with requests the existing device must refuse, one of the retired kind among them; recovery kits; a setup code; server moves; a share link, with an update that repeats a key; the server's identity document, its key's fingerprint and a login with its signed time;
- watch grants, valid and not; a push of each type and pushes a device drops; a relay signature;
- post-quantum (`post_quantum`): X-Wing keys, valid and invalid under §3.5, with the verdict each must get; a wrap to open for the self-test of §4.4; a log of its own, founded on a phone with an X-Wing key, that sets bit 3, admits an older device, ratchets and rekeys with mixed suites, with cases for each new public rule, for what a member who isn't an admin, a browser and a recovery device may write there, and for entries that break two rules at once; envelopes of both suites and mixed, with the suite checks of §7.5 and §7.6 at heads before and after each device's X-Wing key and on both sides of their day, for the receiver's own copy and for the others', X-Wing bodies whose X25519 half is invalid in each way of §3.5, and a body sealed to the wrong suite; a link response of each suite; and link responses a new device must refuse.

Suite 0x0002 seals can't be made again byte for byte, since no library fixes X-Wing's randomness. The generator keeps each one it made in `reference/python/xwing_seals.json`, and uses it again while what it seals, the key it seals to and `info` are unchanged; the checkers open them. Before it uses one, the generator opens it with the test key to check it.

| Implementation | MUST pass |
| --- | --- |
| Client (phone, tablet, web) | Everything. Byte-exact HPKE "seal" rebuilds are optional (§3.5); a platform whose signatures don't repeat checks that the ones it makes verify, where the vectors compare bytes (§3.3). A device that can't use suite 0x0002 skips opening suite 0x0002 wraps and bodies, and passes everything else in `post_quantum` |
| Server | Primitives, the Ed25519, X25519 and X-Wing key cases, identities, every log entry and case in public mode, in both logs, (`public_result`, `public_reason`, and the state without its private fields), the server's envelope checks (`server_error`, §7.5) and stored object checks (`server_error`, `server_sequences` and `server_rejects`, §8.7), watch grants, building pushes and relay signatures, the server's identity document, moves and login |
| Home Assistant | Primitives, the Ed25519 and X25519 edge cases, identities, every log entry and case in public mode, linking in direction 2, and receiving: every envelope in `valid` and `invalid` it is the receiver of, with the result given there |

Implementations SHOULD also be compared by differential fuzzing: random and mutated logs fed to each, with outcomes and state hashes (§6.9) compared. Fixed vectors show that implementations agree on the cases someone thought of; fuzzing finds the others.

---

## Appendix A. Design decisions

- **Envelopes carry the sender's log head** rather than an epoch number, which also exposes forks (§7.7).
- **HPKE `aad` is always empty;** context goes in `info` (§3.5), so Tink's public API is enough.
- **Only an admin who stays in the circle creates epoch secrets** (§6.4), so someone leaving can't know the key meant to shut them out, and only admins could hand out unopenable keys.
- **Everything with a public effect is decided by public facts:** the admin flag, the circle's options, device kinds and spent invite IDs (§6.4). Everything else about roles stays encrypted. A teen leaving is valid but always visible: an app can't stop a determined teen, so the protocol makes every stop visible instead.
- **"The last guardian can't leave" is an app rule;** the protocol adds guardian repair (§6.6) for when it happens anyway.
- **The identity key moves between a person's phones and tablets** during linking, behind the passcode (§4.1, §10), so a phone upgrade doesn't change safety codes. It never goes to a web or Home Assistant device.
- **What a device may do is set by its kind, in the log** (§6.3), not by what its software chooses to offer. A stolen web session can read a circle until it is removed. It can't change one.
- **Account IDs are permanent and identity keys rotate under them** (§4.3). The alternatives — an ID per circle, or renaming an account when its key changes — would break guardian lists, watch grants and place ownership, which all name accounts.
- **Strict Ed25519 verification, not ZIP-215** (§3.3). ZIP-215 needs the cofactored equation, which CryptoKit, WebCrypto, Tink and Go's standard library don't offer. All of them verify without the cofactor, and a few byte comparisons in front of them make them agree.
- **Consent covers a commitment to the terms** (§5.5, §9), salted so the server can't test guesses. The new member's phone, and every other member's, can check that the terms in the log are the ones the join screen showed.
- **Log details are one fixed size** (§5.4), so the public log doesn't show who is a teen or which rule changed.
- **Link codes are never links, and the confirmation code is committed before it is revealed** (§10). The first rule answers the phishing that hit other apps' linked devices. The second makes six digits enough.
- **Circle envelopes must name every receiving device, and the server checks it** (§7.5). A phone can't leave one person out, and a silence watch can count circle envelopes only.
- **Each device downloads its own wrap** (§7.1). The signed envelope lists every recipient with a hash of its wrap body, and the server hands each body only to its device. A post-quantum wrap is over a kilobyte, so without this every device in a family would download every other device's wrap with each update; the hash keeps a server from swapping or changing a body unseen, and the list, which every device still sees, keeps the checks of §7.2 and §7.5.
- **Post-quantum by default, per wrap** (§4.6). Each wrap's suite follows from two bundles in the log, the sender's and the receiver's, so nobody chooses it, nothing waits for a whole circle to update, an older phone can still send to a newer one, and the server and every receiver can check the choice. The cost is that one older device weakens what it receives, which is why option bit 3 exists and sets itself.
- **X-Wing, not ML-KEM alone** (§3.1). A hybrid stays as strong as X25519 if ML-KEM falls; ML-KEM alone would not. X-Wing is not an RFC yet, but its bytes are registered and pinned (§17), and it is the one post-quantum HPKE suite every target platform offers.
- **Signatures stay Ed25519 for now** (§15). Recordings can be decrypted later, so encryption is the urgent half; a forged signature needs the quantum computer to exist first. An ML-DSA signature is over 3 KB on every envelope and entry, and older phones and most browsers don't have it.
- **The X-Wing key sits beside the X25519 key, under one key ID** (§4.2, §4.4). A device that can't use X-Wing still has to send to one that can, and libraries don't hand out the X25519 half of an X-Wing key.
- **Twice rather than never** (§7.6). A device records an envelope once it has acted on it, not before, so what stops halfway is done again. Recording it first would lose the message for good, and with it perhaps the only word of an SOS.
- **A day of grace, not none** (§7.6). Refusing suite 0x0001 at once would refuse an honest sender whose log is a few minutes behind. The day is counted twice, because the server sets both clocks in an envelope's times: from the time the key entered the log to the envelope's `sent_at`, which every checker can repeat from the vectors, and from the receiver's own record of first seeing the key to its own wall clock, which no server sets. A server that holds a log back for longer is refused by the receivers themselves, a day after they saw the key at the latest, whatever times it signs. The envelope's lifetime isn't added: counted from a record the server can't see it stored, it would be a second day, or a month, that an old time signed for the sender buys.
- **One wake-up value for every alert** (§14.3). The server learns that something needs attention, never what.
- **Home Assistant sees home or away, and only from those who allow it** (§8.2). An install is a presence device: no epoch secret, no circle envelope, and nothing it can send. Kind 4, which would have received everything, is retired rather than changed, so a phone that predates the change can't link an install the old way. A `presence` goes at once only with an arrival or departure at the install's place, which is what home automations wait for, and otherwise rides with uploads a phone makes anyway; the server learns those arrivals and departures, and nothing more about places.
- **Recovery is a device, not a backup** (§10.4). The kit holds keys that can add a phone, and that is the one entry its device may write (§6.3); it holds no locations and no circle secrets, and using it is announced to everyone.
- **Safety codes are 60 digits** (30 per person, about 100 bits each), or a QR scan comparing both full keys (§11). Each person's half has to resist a search on its own, because that is what an impostor would have to match.

## Appendix B. Open questions

1. **More stored objects.** Profiles are still re-sent as envelopes (§8.6). Emergency details, the next type planned, would be about one account, and an identity field that is an account ID would let the server compute their object ID and tell which object they are. Mixing a circle secret into that identity would keep it hidden.
2. **What the server can infer** (§1.2). Watches and `POLICY` authorship show who guards whom; wake-ups show which uploads are alerts. Cover traffic, or grants that don't name the watcher, would hide more at a cost in battery and complexity.
3. **History for new devices.** Today a new device sees only what is sent after it joins. A device-to-device history transfer during linking is possible.
4. **Recovery of a circle of one** (§10.4). A kit could carry the epoch secrets, at the price of a kit that reads the log by itself.
5. **Pending rekeys and pauses.** While a rekey is pending, no `POLICY` entry can be written, so a guardian who isn't an admin can't grant a pause until an admin's device rekeys. Making guardians admins (§6.4) removes most of it. Letting any guardian clear the flag would need guardianship to be public.
6. **Rate of `UPDATE_KEY` entries.** One per device per week per circle adds about 50 entries per device per year; a per-account key directory outside the log is an alternative.
7. **Rotations that stop halfway.** A phone that rotates its identity key and is lost before every circle has the entry leaves circles on different keys. Any other phone of the account can finish, since it holds the chain; a kit made before the rotation can't.
8. **A lost server key.** §13.3 covers a planned move. After a lost or stolen key every device is set up again; an offline root key for the server would avoid that.
9. **Federation** between servers.
10. **MLS.** Revisit when a mature, audited implementation is available on all four platforms.

## Appendix C. Implementation notes

Lessons from the independent WebCrypto implementation (`reference/js`), which also runs in Chrome, from running the Ed25519 edge cases through platform libraries (`reference/platforms`), and from the design review:

- **Importing raw keys.** WebCrypto imports X25519 and Ed25519 private keys through JWK, which needs the public key `x` as well as `d`; Node and Chrome reject an `x` that doesn't match. To derive a public key from raw private bytes (HPKE `DeriveKeyPair`, or an identity seed received while linking), import as PKCS#8 and export as JWK.
- **HKDF.** WebCrypto's HKDF can't run Extract alone and HMAC refuses an empty key, so build HPKE's labeled Extract and Expand on HMAC, using 32 zero bytes for an empty salt (equivalent under HMAC).
- **X25519** throws when the shared secret is all zeros; treat that as `bad_wrap` when opening. The key check of §3.5 keeps it from happening when sealing.
- **Ed25519.** Do the checks of §3.3 on the raw bytes before calling the platform: two integer comparisons and five constants. A raw public-key import doesn't validate the point, and libraries differ on exactly these cases. With the checks in front, OpenSSL (through Python's `cryptography`), Node.js 22's WebCrypto and Go's standard library return the required verdict on every edge case in the vectors; without them, Node.js accepts 17 of the 23 signatures that must be refused. The checks can't rescue a library that multiplies by the cofactor: it accepts mixed-order signatures that pass every byte check (the vectors marked `cofactored`). An implementation whose library still disagrees with a vector has to carry its own verifier.
- **Ed25519 on Apple platforms.** `reference/platforms/cryptokit` runs the 28 edge-case signatures through CryptoKit on a Mac. On macOS 27.0.1, behind the byte checks, CryptoKit returns the required verdict on every one. On its own it accepts 11 of the 23 that must be refused: the eight small-order keys and the three small-order `R` values, all of which the checks catch. It refuses the mixed-order signatures that only a verifier multiplying by the cofactor accepts. CryptoKit comes with the operating system and this is one release of it, so an iOS app runs the same vectors on the iOS versions it supports (§17). The Kotlin core does, in CI: every vector group passes against CryptoKit in the iOS 26.5 simulator, the edge cases behind the byte checks among them. CryptoKit's signatures don't repeat (§3.3), so there the core's tests check that a structure it signs again verifies, instead of comparing it with the vector's bytes.
- **Ed25519 on the JVM and Android.** `reference/platforms/jvm` runs the 28 edge-case signatures on a desktop JVM, in CI. Behind the byte checks, the JDK's own code (SunEC, OpenJDK 21), Tink 1.24.0's own code and Conscrypt 2.9.0 (BoringSSL, the library behind Android's platform provider) return the required verdict on every one; on their own they accept 11, 14 and 17 of the 23 that must be refused. Bouncy Castle 1.87 doesn't, through its JCA provider or its lightweight API: it multiplies by the cofactor, so it accepts `mixed_key_torsion_remains`, `mixed_key_k_reduced_first_reject` and `mixed_key_order_8_remains`, which every other library refuses. Two rules follow:
  - An implementation MUST NOT verify signatures with Bouncy Castle, on any platform.
  - Android code MUST name the code that verifies — a Conscrypt it ships, through `Signature.getInstance("Ed25519", provider)`, or Tink's own code, through `new Ed25519Verify(publicKey)` — and MUST NOT let the platform choose. Which provider answers `Signature.getInstance("Ed25519")` depends on the phone and on the providers an app installs, Bouncy Castle among them. Tink's `Ed25519Verify.create`, which its keysets use, hands verification to whichever Conscrypt provider is installed (`AndroidOpenSSL`, `GmsCore_OpenSSL` or `Conscrypt`), and a phone's platform Conscrypt can be a different version from the one checked here.
- **Payload JSON.** Check the limits of §8.1 on the parsed value: nesting, string and key lengths in UTF-8 bytes, array sizes, and that every number is a whole double within ±(2^53 − 1). A parser that keeps number literals as text converts each to a double first, so that every platform accepts `1.0` and refuses `1.5`. Refuse strings with an unpaired surrogate; JSON parsers pass them through. They pass a repeated key through too, and most keep its last value, so the parsed value doesn't show it: `JSON.parse` gives no way to see one, so scan the text, and have Python's `json.loads` hand over each object's pairs (`object_pairs_hook`).
- **QR codes.** A link code is about 200 characters and an invite for an adult about 350. An invite for a teen with a full schedule, or a recovery kit after several rotations, can pass 1,000: use byte mode, low error correction, and test on small screens. Scan with a library that runs on the device.
- **Trusted time** (§8.4) needs a clock that keeps counting while the phone sleeps and a way to notice a restart. Store the server time and that clock's reading together; a reading lower than the stored one means the phone restarted.
- **Fixed sizes.** `details` (540), sealed pushes (2,616) and delivery records are compared by length before anything is parsed.
- **Times are compared by subtraction.** `sent_at`, `created_at`, `issued_at`, `not_before` and `not_after` are `u64` values their author chooses. In a language with fixed-width integers, a check written as `sent_at + 31 days < now` wraps around for a `sent_at` near the end of the range and gives `expired` where the rule gives `bad_time`. Write each limit as a difference of two values, taken only when the first is the larger. The vectors hold an entry, its key bundle and an envelope at the top of the range (`accepted_bundle_at_end_of_time`, `bad_time_end_of_time`).
- **Safety codes** take about 70 ms in a browser (5,200 SHA-512 calls); WebCrypto requires a secure context.
- **X-Wing keys.** A private key is X-Wing's 32-byte seed; CryptoKit, Go's `crypto/hpke` and Conscrypt import it as it is. CryptoKit works the public key out from the seed, but Tink can't: it loads a private key only together with its public key, and checks by a trial seal that the two belong together. So an Android device keeps the public key beside the seed, for as long as it keeps the seed. Python's `cryptography` builds an X-Wing key from its two halves, so the reference expands the seed as X-Wing says, `SHAKE256(seed, 96)`, into an ML-KEM-768 seed (the first 64 bytes) and an X25519 private key (the last 32), and checks the public key against the vectors. Do the checks of §3.5 on a public key before a library sees it: Python's and Go's refuse an out-of-range ML-KEM value at import, Conscrypt only at seal, with an unchecked `RuntimeException`, and all three refuse a low-order X25519 half only at seal.
- **X-Wing on each platform.** iOS 26 and later: CryptoKit's `XWingMLKEM768X25519_SHA256_AES_GCM_256`. Android 17, and Android 12 to 16 with SDK Extensions 22 or later: the platform's HPKE, through Tink 1.24. The web: Chrome and Edge 155 and later, through WebCrypto's hybrid X-Wing KEM (the draft "Modern Algorithms in the Web Cryptography API"), with HPKE's key schedule on top as for suite 0x0001; Safari and Firefox not yet. X-Wing's combiner needs SHA3-256, which WebCrypto doesn't offer, so a browser that has ML-KEM but not the hybrid KEM is classical. Everywhere else a device is classical and says so (§4.4). An app finds out at run time, by trying, and runs the self-test before it trusts the answer.
- **Keeping an X-Wing key in a browser.** Chromium 158 can't keep a non-extractable X-Wing `CryptoKey`: a structured clone of one is `null`, and so is an IndexedDB record that holds one, the whole record, while X25519, Ed25519 and AES keys are kept. Node 26 keeps all of them, so a test in Node can't show it. The web map therefore keeps the 32-byte seed, as the phones do. It makes the X-Wing key extractable only for `wrapKey` in the `raw-seed` format, which seals the seed with AES-256-GCM inside WebCrypto under a non-extractable AES key that the device record holds, with a fresh 12-byte nonce and, as additional data, a label, the device ID and the key ID. The record keeps the sealed seed, never the `CryptoKey`; each time the page loads, `unwrapKey` opens it into a non-extractable key. Old X-Wing keys, kept after a renewal (§4.5), are kept the same way. Before it publishes a key, the web map writes the whole device record to IndexedDB, reads it back and opens a fresh round trip with the key from what it read (§4.4). This costs something: a script running in the page can unwrap the seed as an extractable key and send it away, where before it could only use the key while the page was open. The page's scripts come from the family's own server, which can already read everything the page shows while it is open. This was tried in Chromium 158, across a restart of the browser on the same profile; CI runs it in Node 26 and in Google Chrome on GitHub's runners.

## Appendix D. Changes since draft 0.2

Draft 0.3 applies the design review of November 2026. Nothing from draft 0.2 can be read by a draft 0.3 implementation, or the other way round: no circle exists yet, so nothing is migrated.

| Area | Change | Section |
| --- | --- | --- |
| Signatures | Strict Ed25519 verification, the same on every platform; invalid keys defined; signatures needn't repeat, as CryptoKit's don't | 3.3, 17 |
| HPKE | Low-order X25519 keys refused in key bundles | 3.5, 4.4 |
| Keys | Identity key sealed behind the passcode or biometrics; server key also signs pushes and moves | 4.1 |
| Identity | Account IDs permanent; identity keys rotate (`IdentityLink`, chains, `ROTATE_IDENTITY`) | 4.2, 4.3, 6.4 |
| Key bundle | 152 bytes: adds `proto_max` and `features`; must be current when it enters the log | 4.4 |
| Upgrades | Devices advertise what they support; authors don't write what some device can't read; "needs a newer app" is not tampering | 4.7, 6.2 |
| Log entries | Size limit; `details` always 540 bytes; `GENESIS` and `ADD_MEMBER` carry a chain; three new entry types | 5.2–5.4 |
| Joining | `MemberTerms` and `terms_commit`: consent covers role, guardians, end date and rules, once; `role_hint` removed; join results | 5.5, 9 |
| Rules | Schedules name a time zone; silence alerts from 15 minutes; at most 16 stored pauses | 5.5, 6.5 |
| Validation | Eleven steps; device kinds limit what a device may author; member and device limits; circle options; spent invite IDs | 6.1–6.4 |
| Private rules | Frozen state keeps the last known rules; guardian repair works from a snapshot | 6.5, 6.6 |
| Appending | Rate limits; repair after a server restore | 6.7 |
| State | State hash for comparing clients | 6.9 |
| Envelopes | Recipients are receiving devices; circle envelopes must name all of them (`stale_head`, `bad_wraps`); idempotent posts; fifteen receive steps with a sender check before the signature and `not_allowed` last | 7.2, 7.5, 7.6 |
| Padding | `PadTo` for fixed sizes | 7.4 |
| Payloads | Size and depth limits; image and text rules; sender rules are normative; heartbeat flags; new events; places name their creator and are stored objects; `watch_grant`, `refresh_req`, `ik`; pause requests and refreshes go to the whole circle; `welcome` and `refresh` name their first epoch, so a circle past epoch 255 can still hand over every secret | 8.1, 8.2, 8.5 |
| Approximate mode | No speed, heading, altitude, activity or trail; rate limit and dwell time; place alerts off unless chosen | 8.3 |
| Driving and walks | Drive reports on `drive_end`; teen `speed` and `phone_use` alerts, seen only by the teen and their guardians; safe walks (`walk`) and the `walk` device feature; `sos` names a crash; unknown values ignored; no drive events while approximate; drive events go without a wake-up | 8.1–8.3, 14.3, 16.7 |
| Time | Trusted time; guardians check pauses and silence themselves | 8.4 |
| Stored data | Profiles re-sent; stored objects: format, checks, rewriting after a removal or a refused revision, repair after a restore; places move to them | 8.6, 8.7 |
| Invites | QR codes and one project link origin; no custom URL schemes; invite carries the terms | 9.1 |
| Linking | Scanner only, never a link; commit before reveal; direction decides kinds and whether the identity key moves; shorter lifetimes | 10.1–10.3 |
| Recovery | Recovery kit and recovery devices (`ADD_RECOVERY`, kind 5) | 10.4 |
| Safety codes | 60 digits | 11 |
| Share links | What they trust is stated; apps open them without the server's page | 12 |
| Server | Setup codes; a fingerprint for the server key; single-use login challenges; `ServerMove` | 13 |
| Watches | Per device, with a signed grant from the watched device; only circle envelopes count; listable; grants carry their time of issue, so an ended watch stays ended | 14.1 |
| Push | One sealed, signed, fixed-size format; wake-up values; relay capability bound to the server's key | 14.2–14.4 |
| Home Assistant | Kind 4 and option bit 1 retired; kind 6, a presence device that gets only `presence` and never an epoch secret; option bit 2 and the `presence` feature; `homes` in `profile` | 1.2, 1.3, 4.7, 6.4, 7.2, 7.5, 8.2, 10.1, 10.3, 16 |
| Registries | Device kind 5; new labels and reason codes; limits; options and features | 16 |

## Appendix E. Changes after draft 0.3

These apply the security review of December 2026. They become draft 0.4 together with the post-quantum suite. They don't work with draft 0.3 in either direction: a phone that follows them refuses a server whose login answer carries no signed time, and a teen's guardians, if their phones follow them, are alerted about a teen's phone that doesn't send a position in each silence time. No family runs draft 0.3, so nothing is migrated.

| Area | Change | Section |
| --- | --- | --- |
| Web map | Moves by itself only to whole zoom-11 blocks, so the tiles it fetches tell the server no more than the block | 1.2 |
| Keys | No setup, join, link or recovery on a phone or tablet without a screen lock | 4.1 |
| Repair | The repair path takes only what was made before repair mode began, and a new circle waits for it to end; a phone whose verified log the server's no longer extends stops sending until it does | 6.7 |
| Time | A login answers a nonce with a signed server time; trusted time steps back, or more than 10 minutes forward, only on one and never wraps; a highest time, raised only on the server's signature, judges `expired` and the replay record, and dates new keys | 7.6, 8.4, 13.2, 15 |
| Times in payloads | A time later than `sent_at` or than the receiver's trusted time is lowered, with those that go with it, and the payload still counts; of one device's reports the higher `seq` is the later; an SOS goes by its envelopes and says so when it came late; times kept that lie ahead are put right at each start and when a signed time sets the clock back | 8.2, 8.4 |
| Phone reports | The heartbeat flags and the events that say what keeps a position back are required, with what receivers show for each; a teen's sharing phone sends a position at least once in each silence time, the last it sent again when it has none newer, and nothing from before it last changed how it shares, and guardians alert when none comes; the times a guardian judges a `paused` heartbeat by are written down | 8.4 |
| Recovery kit | The app warns that the kit goes only to a printer, before the print screen opens | 10.4 |
| Server document | Its `issued_at` and `expires_at` are for people and tools; clients don't judge them | 13.1 |
| Envelopes | Each device gets its own wrap: the signed envelope lists recipients, each with its wrap body's hash and a suite; the bodies travel beside it, and the server delivers to each device the envelope with its own body alone. New reason `bad_wrap_body` | 4.6, 7, 14.2, 16.5, 16.6 |
| Registries | Labels `server-time` and `wrap-body` | 16.4 |
| Post-quantum | Suite 0x0002, X-Wing, sealed to an X-Wing key that a bundle carries beside its X25519 key, with checks on its bytes and a self-test before it is published; the key ID covers both; each wrap's suite follows from the sender's and receiver's bundles, and the server checks it by its log, a receiver by the log at the envelope's head, with a day's grace for a key that entered the log after it, counted from the log's time and from the receiver's own record of first seeing the key, and over a day after that record by the receiver's own clock, whatever the envelope's lifetime; a bundle with an X-Wing key is followed only by bundles with one; option bit 3 requires X-Wing keys of every device; log wraps carry their suite; link responses use X-Wing; new reasons `pq_required` and `downgraded`; larger limits for log entries and uploads; the state hash covers each device's X-Wing status and the entry that first gave it an X-Wing key; a device that has lost support links no device with an X-Wing key, and a device linked with X25519 alone by one that had an X-Wing key tells its person; a phone recovered with a kit removes the lost phones itself, so that the new epoch's wraps follow its bundle; apps warn and refuse as under bit 3 once every device has an X-Wing key | 3, 4, 5.2, 5.6, 6, 7.5, 7.6, 10.3, 10.4, 14.2, 15, 16 |
| Post-quantum | An admin can let devices without an X-Wing key in for a day, during which admins' phones don't set option bit 3 again; a device judges the day by its highest time and by its own record of first seeing the entry that opened it, never by trusted time | 8.4, 16.7 |
| Recovery kit | A recovery device writes `ADD_DEVICE` and nothing else: it removes no device, itself included, so it never starts an epoch, and every author of an epoch wrap has a bundle; the alert for any entry one wrote says a recovery kit was used | 4.6, 6.3, 6.4, 6.8, 10.4, 15, 16.3 |
| Recovery | The identity key isn't rotated while a lost device is still in a circle; a recovery or link that was cut short can start again, and takes out the device it left | 4.1, 6.4, 10.4 |
| Recovery | A new phone shows its person each circle a kit opens before it joins any; once in, it sends nothing but `refresh_req`, `sos` and removals until the circle's other phones show that they hold the log it was given, or its person says otherwise; a kit is replaced after a removal, after option bit 3 is set and after leaving a circle | 8.6, 10.4, 15 |
| Payloads | A payload that holds a key twice in one object, at any depth, is refused, where a receiver was free to keep the last value; the same holds for a link response and a share update | 8.1, 10.3, 12, 16.6 |
| Receiving | A copy that can't be finished with at once is kept and tried again: when its log can't be fetched, while it waits for a secret, and when acting on it fails; the pair is recorded once the payload was acted on, by one process of the device; the replay record outlives leaving the circle; a kept copy's day at step 11 is judged by when it first passed | 7.6 |
| Envelopes | A device's counter for a circle outlives leaving it; the highest `seq` that set a state is kept with the state; an older `profile` changes no name | 7.1, 7.6, 8.2 |
| Post-quantum | An X-Wing key leaves a device only in a run that passed the self-test, by every way a bundle goes out; each process runs the test, with the key the device holds; a device that has lost support starts no epoch, and tells its person that it may send and receive nothing | 4.4, 6.4 |
| Post-quantum | A receiver judges the suite of every other recipient's copy as it does its own, by its own log, records and clock, and tells its person of a `downgraded` one though its own is sound; a device's records of when it first saw an entry stand beside each other, one for each entry | 7.6, 15, 16.7 |
| Keys | The week a key is used and the month an old one is kept are counted by the device's own clock as well as by the highest time | 4.5 |
| Envelopes | A receiver tells its person of a sender whose circle envelopes are on a head from before a change to who receives them, once that change has stood in the receiver's log for more than a day by its own clock, and of one that leaves a receiving device out | 7.2, 7.6, 7.7, 15 |
| Envelopes | A receiver counts what fails by its sender's own doing, by `seq`, and tells its person of a device that keeps producing it; a body its own lost X-Wing can't open doesn't count | 7.6 |
| Repair | A device whose server serves less of the log than it verified, outside repair mode, tells its person after a day by its own clock | 6.7 |
| Time | One list of what a device counts by its own clocks | 8.4 |
| Moving a server | Following a move, once a client can: the newest `issued_at` wins, and none that isn't newer than the last followed is taken | 13.3 |
| Forked log | A fork is found only by a fetch that worked, and every hidden head is kept until it is served or let through | 7.7 |
| Time | What a device tells its person because nothing happened (a teen's phone gone quiet or without positions, a walk that ran late, a check for a time of day) is counted by its own clocks as well as by trusted time; a guardian's phone judges a quiet after 2 minutes of contact with the server, not of one stream; a `silence` push uses up its alert only for a quiet the phone itself counts | 8.2, 8.4, 14.1, 15 |
| Stored objects | Repair mode explains an older revision for 72 hours, by the device's own clock | 8.7 |
| Share links | A link ends by the first of its device's three clocks; one its person ends has ended on the device before the server is asked, and the device asks until it has; a device that has stopped sending to its circle posts to no link | 12 |
| Payloads | A client shows names, notes and messages without control characters and those that turn the writing direction | 8.1 |
| Joining and linking | An inviter goes on from the entry it appended when a later request fails, and removes the member if its person then declines; a device being added that never got its response is taken out again, also after the app was stopped | 9.2, 10.3 |
| Alerts | The end of an SOS or a safe walk, and that sharing was turned off, are owed to the family until the server has them; an SOS goes without a wake-up rather than not at all, and a sender keeps its hour's last wake-ups for what can't wait; an alert that comes twice counts once, and one that comes late makes no sound | 1.2, 8.2, 14.3 |
| Safe walks | A walk that runs late shares a position at most every 15 seconds, where it shared at the live rate; a `start` after its walk's `end` begins nothing | 8.2 |
| SOS | An `sos` goes at once, with the newest position the device has or with none, and a new one follows as soon as it is found; one without a position is an SOS like any other | 8.2, 8.4 |
