# Kinfold HTTP API, version 0

**Status:** draft 0.3, November 2026. Not stable. It carries the objects of [PROTOCOL.md](PROTOCOL.md) draft 0.3 and applies the November 2026 design review. The server in `server/` implements §1 to §13 and the part of §16 that a first device needs.
**License:** [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).

Section numbers written "spec §…" point into PROTOCOL.md. Where the two documents disagree about bytes, the spec wins.

## Contents

1. Conventions
2. Errors
3. Limits
4. Discovery and health
5. Accounts, devices and login
6. Circles and the member log
7. Envelopes, the inbox and the stream
8. Silence watches
9. Invites
10. Linking devices
11. Share links
12. Push
13. Maps and search
14. The iOS relay
15. What the server keeps and enforces
16. Admin API (outline)
17. Stored objects
18. Open items

---

## 1. Conventions

- **Transport.** HTTPS with TLS 1.3. Every path below starts at the server's base URL, the `server_url` of its identity document (spec §13.1).
- **Protocol objects** (log entries, envelopes, grants and so on) travel as raw bytes with `Content-Type: application/octet-stream`. Where a body holds several objects it is a list of **frames**: a `u32` length, then that many bytes, repeated.
- **Everything else is JSON** (`application/json`), at most 16 KB. Inside JSON, binary values are base64url without padding and times are integers in milliseconds, as in spec §2. Unknown fields are ignored.
- **IDs in paths** are base64url: 22 characters for a 16-byte ID.
- **Nothing sensitive in a URL.** Paths and query strings carry only opaque IDs, cursors and numbers. Search text, names and tokens go in bodies or headers, because URLs are what proxies log.
- **Sessions.** `Authorization: Bearer <token>`, from login (§5). The **Who** column of each table says which devices may call an endpoint:

| Who | Meaning |
| --- | --- |
| — | No session |
| any | Any logged-in device |
| P | A phone or tablet |
| R | A receiving device: phone, tablet or web |
| R+H | A receiving device, or a Home Assistant install (a presence device, spec §1.3) |
| R+K | A receiving device, or the account's recovery device |
| P+K | A phone or tablet, or the account's recovery device |

- **Circle access.** A call that names a circle succeeds only for an active device of that circle at the server's current head (with one exception in §6), registered under the account the circle's log gives it (§5). Everyone else gets 404, the same answer as for a circle that doesn't exist.
- **Server time.** Every response of a server whose clock is synchronized carries `Kinfold-Time`, the server's clock in milliseconds as the response goes out: for a call that waits (`wait`), when the wait ended, not when the call came in. While its clock isn't synchronized, a server sends the header with no response (§2). Devices build their trusted time on it, forward only and by at most 10 minutes, and on the signed time a login gives (§5), the only one that sets a device's clock back or further forward. A device that hears a time further off than that logs in again for a signed one, at most once in 10 minutes (spec §8.4).
- **API revision.** Clients send `Kinfold-Api: 1` with every call under `/v1/`. A server that no longer supports a client's revision answers 426; a call without the header, or naming a revision above the discovery document's `api.max`, gets 400 `bad_request`.
- **Posting twice is safe.** Every call that stores a protocol object succeeds again when the same bytes are sent again, with the answer the first call got. Clients retry after a lost reply without changing anything. An envelope is checked again before it counts as a repeat (spec §7.6 steps 1 to 8), so one that has since expired, or whose sender has since left, is refused like any other.
- **No cross-origin access.** The server sends no CORS headers. The browser map talks to `kinfold-web`, which forwards its requests and sets the headers a browser can't, such as `Authorization` on a WebSocket.
- **Logs.** The server MUST NOT log bodies, tokens, IDs, positions or IP addresses. A reverse proxy in front of it MUST be set up the same way; the project ships a Caddy configuration with access logs off.

---

## 2. Errors

Errors are JSON: `{"error": "<code>", "message": "<text for developers>"}` plus the fields shown.

| Status | `error` | When |
| --- | --- | --- |
| 400 | `bad_request` | Unreadable JSON, a missing field, a bad parameter, the wrong content type |
| 401 | `unauthorized` | No session, or one that has expired or been revoked. Log in again. Also every login failure, whatever the cause, but one |
| 401 | `device_idle` | A web device that hadn't logged in for 31 days tried to, and was deregistered instead (§5) |
| 403 | `forbidden` | The session is fine but this kind of device, or this account, may not make the call |
| 403 | `bad_token` | A registration token that is unknown, spent or expired |
| 404 | `not_found` | No such thing, or a circle the caller isn't in |
| 409 | `conflict` | A log append built on an old head. Carries `seq` and `head` |
| 409 | `slot_taken` | A mailbox slot or result that was already written with different bytes |
| 409 | `out_of_order` | A link slot written before the one it answers |
| 409 | `still_member` | Deleting an account that is still in a circle |
| 409 | `already_registered` | Registering an account or device that is already registered |
| 409 | `stale_grant` | A watch grant no newer than the one registered, or than one the watched account deleted (§8) |
| 409 | `stale_update` | A share update whose `seq` isn't above the one the server keeps (§11) |
| 409 | `stale_rev` | A stored object whose `rev` doesn't follow the revision the server holds (§17). Carries `rev`, the one it holds, 0 for none |
| 409 | `too_many_objects` | A stored object that would take the account that owns it past its share of the circle (§3, §17) |
| 410 | `gone` | An invite, link mailbox or share link that has ended |
| 413 | `too_large` | A body over the endpoint's limit (§3) |
| 422 | `bad_grant` | A watch grant that isn't valid (spec §14.1), or whose IDs aren't the path's |
| 422 | a reason code from spec §16.5 | A protocol object was read and refused: `bad_signature`, `stale_head`, `bad_wraps` and so on. For log entries and envelopes the answer carries the circle's current `seq` and `head`, so the sender can see how far behind it is |
| 426 | `update_required` | The client's API revision is too old. Carries `api_min` |
| 429 | `rate_limited` | Too many requests. Carries a `Retry-After` header |
| 503 | `repair_mode` | A normal log append or object write, or a new circle, while the server is in repair mode (§6) |
| 503 | `unavailable` | The server is starting, stopping, or its clock isn't synchronized; or the search add-on isn't answering (§13) |

A server whose clock isn't synchronized MUST NOT answer anything but `/healthz`, which answers 503 too, and MUST NOT tell anyone its time: none of its responses carries `Kinfold-Time`, those 503s included, and it sends no `time` message on a stream (§7). A wrong time would mislead every phone. For servers that haven't been updated, a client MUST NOT take the time from a response with status 503.

---

## 3. Limits

Sizes that every implementation must agree on are in spec §16.6. The API adds these.

| Body | Limit |
| --- | --- |
| Log entry | 327,680 bytes |
| Envelope upload | 378,342 bytes: the envelope and every recipient's wrap body; the envelope within it, 80,502 |
| JSON body | 16 KB |
| Account registration | 4 KB |
| Device registration | 4 KB |
| Join request, join result | 8 KB |
| Link slot | 4 KB; the `response` slot 256 KB |
| Share update | 2 KB |
| Search text | 256 bytes |
| Log page | 1,024 entries or 4 MB, whichever comes first |
| Inbox page | 256 records or 4 MB |
| Stored object | 65,725 bytes |
| Object page | 256 objects or 4 MB |

Default rate limits. The operator can change them (`kinfold limits`, §16); clients MUST handle 429 at any of them. A limit per address counts the address of the connection. On a connection from a reverse proxy the operator has named (`kinfold serve --trusted-proxy`), it counts the client's address instead: the last address in `X-Forwarded-For` that isn't itself a named proxy. The server ignores that header on every other connection, so a client can't choose the address it is counted under. An IPv6 address counts by its /48, the block a site is usually given, so that the /64s of one network don't each get a limit of their own. The server keeps the address in memory for the length of the window and never writes it down. A refused request counts against the device and the address like an accepted one. So does an envelope posted again, which the server checks again (§1); a log entry posted again doesn't. A circle's budgets count only what the circle keeps, so that one device's refused requests can't spend them for everyone in it.

| What | Default | Setting (§16) |
| --- | --- | --- |
| Account registrations | 30 an hour per address, refused attempts included: each costs the server signature checks before it looks at the token | `accounts_per_address` |
| Login challenges | 10 a minute per device ID from each address, 60 a minute per address: someone who knows a device's ID can't keep it from logging in elsewhere | `challenges_per_device`, `challenges_per_address` |
| Log appends | 30 an hour per device; 500 a day per circle, counting the entries the log takes. A full circle still takes a removal or a rekey | `appends_per_device`, `appends_per_circle` |
| Object writes | 600 an hour per device; 10,000 a day per circle, counting the writes stored, the repair path included. A phone that puts back a removed device's objects (spec §8.7) writes one for each of them at once | `objects_per_device`, `objects_per_circle` |
| Envelopes | 20 a minute and 600 an hour per device. The server refuses an SOS past it like anything else, so a phone sends its positions further apart as its hour fills, and leaves the last hundred uploads for alerts. Past the hour's 600 it still takes an upload with `Kinfold-Wake: notify`, while the device has wake-ups left | `envelopes_per_minute`, `envelopes_per_hour` |
| Envelopes to presence devices | 60 an hour per sending device, counted apart from the envelope limit above, so that a phone telling Home Assistant is never slowed in an SOS | `presence_per_hour` |
| Stream connections | 10 a minute per device; the next is closed with 4429 | `streams_per_minute` |
| `Kinfold-Wake: notify` | 60 an hour per device. An upload past it is refused whole and nothing of it is kept, so a device posts the same envelope again without the header (spec §14.3). A join request (§9) counts as one for the device that asks; past the limit it is taken all the same, and wakes nobody | `wake_notify` |
| `Kinfold-Wake: locate` | 6 an hour per sender and recipient | `wake_locate` |
| Location pushes | 12 an hour per recipient device, whoever asks: an iPhone takes about 360 a day. A `locate` upload that would send one past it is refused. The recipient's own account may use at most half of it, rounded down, so that its other devices can't leave a guardian without any; with a limit of 1 it can't use any. A recipient on its stream, or without a location route, costs nothing; the server's own wake-up before a silence alert (§8) counts but is never refused | `wake_locate_device` |
| Pending invites | 16 per circle; 3 waiting requests per invite | `pending_invites`, `waiting_requests` |
| Link mailboxes without a session | 6 an hour per address, refused attempts included; 60 open at once for the whole server. When all 60 are open, a new one takes the place of the oldest that no phone has written an `offer` to, so that addresses that only make mailboxes can't keep a family out; with every one claimed, the next is 429. One account may have written the `offer` of 3 open mailboxes at most; the next `offer` is 429 | `links_per_address`, `links_per_server`; the 3 are fixed |
| Link mailboxes with a session | 20 an hour per device | `links_per_device` |
| Share links | 5 open per device; one update every 5 seconds | `shares_per_device`; the 5 seconds are fixed |
| Search | 30 a minute per device | `search_per_minute` |
| Web Push registrations | 12 an hour per device, since the server looks the address up before it takes it | `push_per_hour` |
| Registration tokens minted with invites (§9) | 10 a day per account, a retry's new token included. Past it, the invite is made without one | `tokens_per_account` |
| Circles | An account can found a circle, or be added to one, only while it is in fewer than 8, or 403 `forbidden`. Repair mode (§6) is not held to it | Fixed |
| Stored objects | 4,096 objects and 4 MB per account in each circle, counting each object's latest revision against the account that owns it (§17) | Fixed |
| Stored envelopes | 512 MB per circle, of which the devices of one account may hold 128 MB, counted in whole uploads, by the account each was sent from, also after its device has gone; the oldest are dropped first, the account's own past its share and then the circle's, by the sweep each minute (§15). Their replay records stay, so a dropped envelope can't be stored again | Fixed |

---

## 4. Discovery and health

| Method and path | Who | Purpose |
| --- | --- | --- |
| `GET /.well-known/kinfold` | — | The server's identity and what it offers |
| `GET /healthz` | — | `200 {"ok": true}` when the server can serve; nothing else |
| `GET /v1/server/status` | P | For accounts the operator has marked as operators: `{"uptime_ms", "clock_synced", "repair", "free_disk", "last_backup_at"}`, with `null` for what the server doesn't know. `free_disk` is the bytes left to the server in its data directory; `last_backup_at` is when `kinfold backup` last ran. 403 `forbidden` for everyone else |

```json
{
  "server_info": "<ServerInfo, base64url>",
  "api": {"min": 1, "max": 1},
  "features": ["tiles", "search", "web_devices", "presence_devices", "webpush", "relay", "member_tokens", "stream_post"],
  "relay": "https://push.example.org",
  "vapid_key": "<P-256 public key, base64url>",
  "apns": {"bundle_id": "org.example.kinfold", "environments": ["sandbox"]},
  "repair": false,
  "move": "<ServerMove, base64url>"
}
```

- `server_info` is the only signed part. A client checks it against the server key it trusts before believing anything else (spec §13.1).
- `features` lists what the operator has switched on. `tiles` means the server offers at least one map region and `search` that the search add-on is installed (§13); `web_devices` means web devices can be linked, in direction 2 (§10), and `presence_devices` that Home Assistant installs can; `member_tokens` means admins can mint registration tokens with invites (§9); `stream_post` means devices may upload envelopes over the stream (§7); `web_tile_ranges` means web devices may read map regions in parts (§13); `apns` means the server holds its own Apple keys (§12).
- `relay` is the iOS relay this server sends through. An app whose built-in relay differs warns the person that pushes won't arrive.
- `apns` is present with the `apns` feature: the bundle ID of the iOS app the server's Apple keys reach, and the environments it holds keys for. An app whose own bundle ID and environment are listed registers `apns`; an App Store app otherwise registers `relay`.
- `vapid_key` is present with `webpush`. The app hands it to its UnifiedPush distributor. It lasts as long as the server's data; an app that sees a different one subscribes again with it and sends the new registration (§12).
- `move` is present while a move is announced (spec §13.3), at the old address and the new one, for at least 90 days.

---

## 5. Accounts, devices and login

| Method and path | Who | Body | Result |
| --- | --- | --- | --- |
| `POST /v1/accounts` | — | Frames: `DeviceCert`, identity chain (may be empty), `KeyBundle`, registration token | `201 {"account_id", "device_id"}` |
| `DELETE /v1/accounts/me` | P | — | 204. 409 `still_member` while the account is in any circle |
| `POST /v1/accounts/me/identity` | P | `IdentityLink` | 204. The account's identity key becomes the link's new key |
| `GET /v1/devices` | R+K | — | The account's registered devices: `[{"device_id", "kind", "created_at", "last_seen_at"}]` |
| `POST /v1/devices` | P+K | Frames: `DeviceCert`, `KeyBundle` (left out for a recovery device) | `201 {"device_id"}` |
| `DELETE /v1/devices/{device_id}` | P, or the device itself | — | 204. Its sessions, stream, push registration and share links end |
| `GET /v1/circles` | any | — | `[{"circle_id", "seq", "head"}]` for every circle the account is in |
| `POST /v1/auth/challenge` | — | `{"device_id", "nonce"}` | `{"challenge", "expires_at", "challenge_sig", "server_time", "time_sig"}` |
| `POST /v1/auth/session` | — | `{"device_id", "challenge", "device_sig"}` | `{"token", "expires_at"}` |
| `DELETE /v1/auth/session` | any | — | 204 |

**Registering.** The server checks the certificate, the chain and the bundle as spec §6.4 does for `ADD_MEMBER` (kind 1 or 2 only), with the bundle current at the server's clock, and spends the token. A refusal is 422 with `malformed`, `bad_cert`, `kind_not_allowed` or `bad_bundle`; a token that is unknown, spent or expired is 403 `bad_token`; an account or device the server already has is 409 `already_registered`, and so is a device that a circle's log gives to another account (see "One account per device"). The server looks the token up before it takes its one writer, and counts every attempt against the address it comes from (§3). Tokens are single-use and come from a setup code (spec §13.1), the operator's command line, or an invite (§9). They are bytes: base64url inside JSON, a raw frame here.

**Devices.** Registration with the server is what lets a device log in; being in a circle's log is what lets it take part there. A phone that links a device, or makes a recovery kit, registers the new device here and then appends `ADD_DEVICE` or `ADD_RECOVERY` to each circle. The certificate MUST carry the account's current identity key (422 `wrong_account` otherwise), and the bundle MUST be current at the server's clock (422 `bad_bundle`). Web devices can be registered only while the operator allows them (`web_devices`), and Home Assistant installs, kind 6, only while the operator allows those (`presence_devices`); 403 otherwise. Kind 4 is retired (spec §16.3), so a certificate of that kind is 422 `bad_cert`. An account has at most 8 registered devices, one of them a recovery device (422 `too_many_devices`).

**One account per device.** A device ID is the hash of the device's signing key (spec §4.4), and whoever holds that key can have it certified under an account of their own. So a device ID belongs to one account, and the server holds to that in two places:

- A circle's endpoints (§6, §7, §8, §17) answer only to a device that is registered under the account the circle's log gives it. Registered under another account, it is no active device of that circle: it gets 404 `not_found`, none of the circle's records, log frames, events or pushes, and not the removal of the log's device (§6). What a circle's budgets count per account (§3) is therefore counted under the log's account.
- While a circle's log names a device, no other account can register its ID: `POST /v1/accounts` and `POST /v1/devices` answer 409 `already_registered`, as for a device the server holds. That stays so after the device is deregistered, which is when it matters: a device that was cut off at the server can't come back under another account while a family still seals to it. Once no log names the device, its ID is free again.

A recovery device is registered and added to a log on its certificate alone, without its key signing anything. So a member can name any device ID as their own recovery device in a circle they are in, where every member sees it, and until they remove it that ID can't be registered under the account it came from. No log can name a device twice, so this never reaches a device that a circle the member is in already names.

**Deregistering a device** ends its sessions, its stream, its push registration and the share links it made (§11), at once. A phone or tablet may deregister any device of its account. Every other device may deregister only itself, a recovery device included: no log records a deregistration and nobody is alerted, so a kit that someone found must not be able to take the account's phones off the server. The circles' logs don't change, and the account's phones still see the device in each log until one of them removes it. Watches on the device stay too (§8). It stops uploading, so each watch alerts its watcher once, and lapses when its grant runs out, 35 days later at most: a watched phone can't get out of a watch by deregistering itself.

**Removed devices.** A device that another device of its account takes out of a circle with `REMOVE_DEVICE` is cut off from that entry on (spec §15), in every circle, those it is still an active device of included. Its key still logs in, and its session is good for three things: reading its removal (§6), logging out, and deregistering itself. Every other call answers 403 `forbidden`, the stream included; the server closes its stream with 4401 once the `removed` event has gone out, and deletes its push registration. So whoever holds a lost phone that its owner took out of the family can't deregister the owner's other devices, register a device of their own, replace the identity key or read the account's devices and circles. Being in another circle doesn't keep the device in: a phone can found a circle of its own with no key but its own, before its owner removes it, and nobody else could ever take it out of that one. The device is a device like any other again when another device of its account adds it to a circle (`ADD_DEVICE`, `ADD_RECOVERY`), whichever circle that is, or deregisters it and registers it again: either way the account takes the device back, through a session that a removed device doesn't get. Nothing the device can bring about by itself brings it back: not a `GENESIS`, which it writes itself, and not an `ADD_MEMBER`, which another account writes with the consent of the identity key that a removed phone may still hold.

On the repair path (§6) anyone in the circle posts an entry, whoever wrote it, and circles come back in whatever order the phones post them. Two things follow for a restored server. A removal there cuts the device off only if the server holds the entry's author for the account and the account hasn't removed that one: the author needs no session there, and the log may still name a phone that was lost and taken off the server, which could otherwise shut its owner's good phone out of the account with the help of anyone in the circle. So a lost phone that its account removed after the backup was made is cut off again when the removal is posted, unless the phone that wrote it was registered after the backup, or has been removed or deregistered itself, which for a removal in another circle can depend on which circle the phones repair first; then the lost one is one of the account's devices at the server until the account or the operator deregisters it. This is the server's best effort, not a guarantee: until the removal is posted the lost phone is the device of the account that the backup holds, with everything that allows, and after a restore the operator's own removals come first (§18). And an add there brings no device back: the server can't tell which of a removal and an add was the later, and holds to the removal. A device that was removed and then added again under the same key stays cut off on the restored server until its account removes it and adds it once more, or deregisters it and registers it again.

Only a device's own account cuts it off. An admin of another account can take the device out of the circle, which ends its access to that circle (§1), and no more: a circle's admin has no say over a member's account, and could otherwise keep a member's phone from deleting that account or founding a family of its own. A device that takes itself out is in its owner's hands, and isn't cut off either. Nor are the devices of an account that leaves a circle, or is removed from it (`REMOVE_MEMBER`): the account may found or join another circle, or delete itself. So a lost phone that an admin removed for a member, or that took itself out first, stays one of its account's phones until another of them deregisters it.

**Rotating the identity key.** The link's old key MUST be the account's current one and its new key a different, valid key, with both signatures verifying for the account (spec §4.3); otherwise, or once the account's chain holds 8 links, the answer is 422 `bad_rotation`. The account keeps its devices.

**Deleting an account** removes its devices, sessions, registrations, watches, invites and share links. The app first leaves every circle. The server holds nothing readable to export; the app exports what the phone itself holds.

**Login** follows spec §13.2. A challenge lives 60 seconds and works once: the first attempt that names it uses it up, whether or not it succeeds. The challenge call answers the same way for a device the server has never seen. `nonce` is 16 bytes, base64url; with it, the answer carries `server_time`, the server's clock in milliseconds as it answered, and `time_sig` over the nonce and that time, which devices use as spec §8.4 says. A web device may leave `nonce` out, and the answer then carries neither. A `nonce` of another length is 400 `bad_request`. A session lasts at most 24 hours, is bound to one device, and ends at once when the device is deregistered. Being removed from a circle doesn't end a session; it ends that circle's access (§6), and for a device that its own account removed, everything but what "Removed devices" leaves it.

**Idle web devices.** A web device that hasn't logged in for 31 days, counted from its last login or its registration, is deregistered at its next successful login instead of getting a session: the answer is 401 `device_idle`, and its sessions and push registration end as for `DELETE /v1/devices`. Watches on it stay, as there. Its keys sit in a browser on a computer that others may use, so the limit doesn't rest on the page, which removes itself after 30 days by the server's clock, or on the computer's clock. The day between them covers a session that began before the page was last used. The account's phones still see the device in each circle's log until one of them removes it.

**After every login** a client puts its push registration (§12) and its watches (§8) again. Both calls replace what is there, so nothing is lost when a server has been restored from a backup.

---

## 6. Circles and the member log

| Method and path | Who | Body | Result |
| --- | --- | --- | --- |
| `POST /v1/circles` | P | A `GENESIS` entry | `201 {"circle_id"}` |
| `GET /v1/circles/{id}/head` | any | — | `{"seq", "head", "epoch", "rekey_pending"}` |
| `GET /v1/circles/{id}/log?after={seq}&limit={n}` | any | — | Frames, one entry each, in order. Headers `Kinfold-Seq` and `Kinfold-Head` give the current head |
| `POST /v1/circles/{id}/log` | any | One entry | `201 {"seq", "head"}` |
| `POST /v1/circles/{id}/log/repair` | any | One entry | `201 {"seq", "head"}`. Only in repair mode |

**Creating.** The founder certificate's device MUST be the session's device, and its account the session's account (403 otherwise). An account already in 8 circles can't found another (403 `forbidden`, §3), except in repair mode. The same `GENESIS` again succeeds, however late: its hash is the circle ID.

**Reading.** Leave `after` out to start at `GENESIS`. Recovery devices may read the log; they need it to add a phone.

**Appending.** The entry's author MUST be the session's device (403 otherwise). The server runs spec §6.3 steps 1 to 9 and then checks `created_at` against its clock (`bad_time`), in that order. An entry whose `seq` or `prev_hash` doesn't follow the current head gets 409 `conflict` with the current `seq` and `head`; any other failure gets 422 with its reason code and the same two fields. An entry that is already in the log, byte for byte, succeeds again with its own `seq` and `head`. Entries are appended one at a time. On success the server applies the public effects at once: it tells every active device (a `log` frame on the stream, §7), ends the circle access of removed devices and members, ends watches that name them, closes a spent invite to new requests, and ends the invites of members who are no longer in the circle (§9). An `ADD_MEMBER` whose account is already in 8 circles is refused with 403 `forbidden` (§3), except on the repair path: otherwise one account could found a circle, add a second, leave, and found the next.

**Being removed.** A device that has been removed, or whose account has, may still read the log up to and including the entry that removed it, for 30 days. That is the one exception to circle access, and it is for a registration under the account the device was removed from (§5). For such a device `Kinfold-Seq` and `Kinfold-Head` give the entry that removed it, not the circle's current head. It lets the phone check who signed its removal instead of taking an error's word for it. The server also sends it a `removed` event (§7). A device that another device of its account removed may do nothing else from then on, in any circle (§5). The log of a circle it is still an active device of answers 404 to it, as that of a circle it isn't in does: its client then takes that circle for one it has left, which is what the account that removed the device meant.

**Closed circles.** When the last member leaves, the circle is closed. Its stored envelopes and objects go at once, since no one is left to read them; the server deletes the rest 30 days later.

**Repair mode.** After restoring from a backup the operator starts the server in repair mode (§16). It then:

- reports `"repair": true` in the discovery document;
- ends every session and login challenge when repair mode begins, as `kinfold restore` does (§16), so every device logs in again: the database is taken to be a backup, in which a session that ended after it was made would be good again. Starting repair mode while it is on ends none;
- refuses normal appends with 503 `repair_mode`, so a phone that slept through the outage can't branch the log;
- accepts, on the repair path, the entry that follows its head from any active device of the circle, whoever authored it. Steps 1 to 9 still apply. `created_at` may be any age, but not more than 10 minutes ahead, nor more than 10 minutes after repair mode began (422 `bad_time`): what the server lost was made before it was restored (spec §6.7). Starting repair mode while it is on makes it last longer and keeps when it began;
- accepts on `POST /v1/circles`, from any phone or tablet, the `GENESIS` of a circle the backup lost entirely, made no more than 10 minutes after repair mode began, as on the repair path. Its other entries then follow on the repair path. A `GENESIS` made later is a new circle and gets 503 `repair_mode`;
- refuses normal object writes with 503 `repair_mode`, and takes on the objects' repair path a revision from any phone or tablet of the circle, whoever wrote it, by the rules of spec §8.7 (§17).

Phones notice on their own: an envelope whose `log_head` the server doesn't know is refused with `unknown_log_head` and the server's `seq`, and a phone that holds more of the log than that re-posts what is missing. Once a circle's log is repaired, the phone lists its objects and re-posts the revisions the server lacks. Repair mode ends when the operator switches it off, or by itself after 72 hours. Outside repair mode the repair path answers 404.

---

## 7. Envelopes, the inbox and the stream

| Method and path | Who | Body | Result |
| --- | --- | --- | --- |
| `POST /v1/circles/{id}/envelopes` | R | One upload: the envelope and every recipient's wrap body (spec §7.1). Optional header `Kinfold-Wake` | `201 {"received_at"}` |
| `GET /v1/inbox?since={cursor}&limit={n}` | R+H | — | Frames, one delivery record each |
| `GET /v1/stream?since={cursor}` | R+H | WebSocket | Live delivery |

**Uploading.** The sender MUST be the session's device (403 otherwise). The server makes the checks of spec §7.5 and answers 422 with the reason, plus the circle's `seq` and `head`. On `stale_head` or `bad_wraps` the sender fetches the log and builds the envelope again with a new `seq`. The same bytes again answer 201 with the `received_at` of the first upload; different bytes under a stored `(sender, seq)` are 422 `replay`. A `Kinfold-Wake` other than `notify` or `locate`, `locate` on a circle envelope, or any `Kinfold-Wake` on an envelope to a presence device, is 400.

**Home Assistant installs** receive and never send. One may read the logs of its circles, append its own key updates and removal (spec §6.3), and use the inbox and the stream, where a `post` is answered 403. Every call that sends an envelope, reads or writes stored objects, registers for push or lists the account's devices is 403 for it. It is never named in an `objects` event.

**`Kinfold-Wake`** asks the server to wake recipients that have no open stream (spec §14.3):

| Value | Allowed on | The server |
| --- | --- | --- |
| *(absent)* | Any envelope | Stores it for the next fetch |
| `notify` | Any envelope | Sends each offline recipient a push (§12) |
| `locate` | Direct envelopes | Sends each offline recipient a location push where it has one registered, otherwise as for `notify` |

A recipient with an open stream gets the record at once whatever the header says. An open stream doesn't show that the device is still there, though: a phone that is suspended or has lost its signal can leave one standing for many minutes. So after an upload with `Kinfold-Wake`, a `join_request` event or a silence alert, the server follows what it sent with a WebSocket ping, which every device MUST answer. If no answer comes within 10 seconds, or the stream ends before it, the server sends the device the push that it would have got without a stream (§12), and closes the stream if it is still open. A device that has no push registration keeps its stream, since that is the only way to it.

**Delivery records.** A record is `u64 received_at ‖ copy`: the server's clock when it stored the upload, then the envelope unchanged with this device's own wrap body after it (spec §7.1). A device downloads its own wrap only, whatever the size of the circle. The inbox is per device and covers all its circles. The response headers are `Kinfold-Cursor`, an opaque token to pass as `since` next time (sent even when no record is, so a device keeps its place), and `Kinfold-More: 1` when more records wait. Records come only from circles in which the device is still an active receiving or presence device. Fetching deletes nothing; a record stays until its envelope's `ttl_s` runs out, counted from `received_at`. Leave `since` out to get everything still stored. A device moves its cursor past a record once it has handled it or keeps it to try again (spec §7.6), so that it needs none twice.

**The stream** is a WebSocket. Phones send `Authorization` and `Kinfold-Api` with the upgrade request; browsers reach it through `kinfold-web`, which a browser can't give headers on a WebSocket: the page opens the stream at `kinfold-web`'s own `/api/v1/stream`, sends the session as its first message, the text `{"token": "…"}`, within 10 seconds, and `kinfold-web` opens the stream to the server with it. A call without a session, from a device that doesn't receive, or with a bad cursor is refused with the usual errors before the upgrade, and a request that isn't a WebSocket upgrade is 400. Every message is binary: one type byte, then the body.

| Type | Direction | Body |
| --- | --- | --- |
| 0x01 `record` | server → device | A delivery record |
| 0x02 `cursor` | server → device | A cursor covering every record sent so far |
| 0x03 `log` | server → device | `circle_id[16] ‖ u64 seq ‖ head[32]`: the circle's log has grown; fetch it |
| 0x04 `push` | server → device | A `Push` (spec §14.2), signed but neither padded nor sealed: the connection is already the device's. Used for silence alerts |
| 0x05 `event` | server → device | JSON, below |
| 0x06 `time` | server → device | `u64` server time. Sent on connecting and at least every 15 minutes, but never while the server's clock isn't synchronized (§2) |
| 0x10 `post` | device → server | `u32 id ‖ u8 wake ‖ upload`, the upload as `POST /v1/circles/{id}/envelopes` takes it, with wake 0 none, 1 notify, 2 locate. Only with the `stream_post` feature |
| 0x11 `result` | server → device | `u32 id ‖ u16 status ‖ JSON`: the answer the upload call would have given |

On connecting, the server sends a `time` message, what the inbox holds after `since`, the silence alerts the device hasn't been told of (§8), and a `cursor`. Then it sends live records as they are stored, each batch followed by a `cursor`, and log frames and events as they happen; a connection that falls behind gets only the latest log frame of each circle. Frames and events aren't kept for a device without a stream, so a device fetches each circle's log (§6) whenever its stream opens, not only when it starts: the log may have grown while it had none. A `cursor` message carries the cursor's text, the same as `Kinfold-Cursor`. A device keeps the last cursor it received and reconnects with it. Devices ping at their own pace with WebSocket pings; the server closes a connection on which nothing has come from the device, not even a ping, for 35 minutes. A device sends nothing else: without `stream_post`, a message from it closes the stream with 1008. One device has one stream: a second connection closes the first.

**Posting on the stream.** With `stream_post`, a device may send `post` messages instead of calling `POST /v1/circles/{id}/envelopes`:
- Each post is checked and stored as that call would do it. The circle is the one the envelope names, and the session is the one that opened the stream.
- Each post is answered with a `result` carrying its `id`, and the status and JSON the call would have answered. A 429 result carries `retry_after` in seconds, since a result has no headers.
- Posts are answered in the order they come.
- Any other message from the device closes the stream with 1008. A message longer than a post with the largest upload (§3) closes it with 1009.

| Close code | Meaning | The device |
| --- | --- | --- |
| 4000 | The server is restarting, or shutting down as the connection arrives | Reconnects with backoff |
| 4401 | The session ended | Logs in again |
| 4408 | Idle too long | Reconnects |
| 4409 | Replaced by a newer connection from the same device | Does nothing |
| 4426 | The app is too old for this server | Tells the person |
| 4429 | Rate limited | Waits, then reconnects |

Reconnecting backs off from 1 second to 5 minutes, with jitter.

**Events.** Each is `{"type": …}` with the fields shown, IDs in base64url. They are hints: every one can be confirmed by a fetch, and a connection that falls far behind may miss some.

| `type` | Fields | Meaning |
| --- | --- | --- |
| `removed` | `circle_id`, `seq` | This device left the circle at that entry. Fetch the log and check it |
| `join_request` | `invite_id` | A join request is waiting (§9) |
| `share_view` | `link_id`, `views` | A share link was opened (§11) |
| `objects` | `circle_id` | A stored object of the circle changed. List from the last cursor (§17) |
| `watch_ended` | `circle_id`, `watched_device_id`, `reason` | A watch this account held has ended: `expired`, `deleted` or `device_removed` (§8) |
| `push_dropped` | — | The push address stopped working; register again (§12) |
| `notice` | `code` | `repair_mode`, `moving` or `restarting` |

---

## 8. Silence watches

| Method and path | Who | Body | Result |
| --- | --- | --- | --- |
| `PUT /v1/circles/{id}/watches/{device_id}` | P | A `WatchGrant` | 204 |
| `GET /v1/circles/{id}/watches` | P | — | The watches this account holds, and the watches on this account's devices |
| `DELETE /v1/circles/{id}/watches/{device_id}?watcher={account_id}&issued_at={ms}` | P | — | 204 |

**Registering.** `{device_id}` is the watched phone or tablet. The server checks the grant (spec §14.1): the signature under that device's signing key in the log, the circle and device IDs against the path, the watcher account against the session, `after_min` between 15 and 1,440, `issued_at` no more than 10 minutes ahead of the server's clock, and `not_after` in the future and at most 35 days after `issued_at`. A grant that fails is 422 `bad_grant`; one that names another watcher than the session's account is 403. There is one watch per watcher account and watched device. A newer grant, one with a later `issued_at`, replaces the one registered and the silence goes on counting; the same grant again succeeds; any other is 409 `stale_grant`.

**Listing** returns `[{"watched_device_id", "watcher_account_id", "after_min", "issued_at", "not_after"}]`, empty when there are none. Nobody can be watched without being able to see it.

**Ending.** The watcher may delete its own watch (`watcher` left out). So may any phone or tablet of the watched account, naming the watcher; anyone else gets 403 for a registered watch and 404 when nothing is registered. When the watched account deletes a watch, the server records an ending, for 35 days, and refuses every grant issued at or before it with 409 `stale_grant`, however late its `not_after`: the watcher can't bring the watch back with a grant it already holds. The watched device SHOULD name, in `issued_at`, the `issued_at` of the newest grant it has issued to that watcher (400 if it isn't a number, names no watcher, or is more than 10 minutes ahead of the server's clock: no grant the server takes is dated later, and an ending dated later would refuse every grant until then, with nobody able to take it back). The ending is then that moment, so a grant the device issues afterwards registers at once, whatever the two clocks say. Without `issued_at` the server can't know of a grant it hasn't seen, which may be dated up to 10 minutes ahead of its clock, so the ending is 10 minutes after the deletion, and a grant the device issues within those 10 minutes is refused as stale too. Either way the ending is never earlier than the `issued_at` of the grant the server holds for the watch, or than an ending it already holds: deleting again moves the ending later, never earlier. The watched account can do this even when nothing is registered, because the watcher took the watch down or has not registered it yet, as long as the watcher's account is a member of the circle: the server records the ending, and the answer is 204. A watcher deleting a watch it doesn't hold, or a watcher outside the circle, gets 404. No grant outlives its `issued_at` by more than 35 days, so none that an ending covers is left when the server forgets it. A watch also ends when its grant expires or the watched device leaves the circle. It doesn't end when the watched device is deregistered (§5). In every case the watcher's phones and tablets in the circle get a `watch_ended` event, which is how a guardian learns that a teen's phone has dropped one. A watch whose watcher's account leaves the circle ends without one.

**Firing.** A watch is reset each time the server stores a circle envelope from the watched device, and by nothing else; a new watch counts from the last one the server stored, or from its registration. The check runs once a minute. When `after_min` passes without one, the server:

1. wakes the watched device (§12: a location push where it has one, otherwise a background wake), or, if it has a stream, asks it to answer and wakes it if it doesn't (§7);
2. waits two minutes;
3. if still nothing has arrived, sends a `Push` of type `silence` to every phone and tablet of the watcher account that is an active device of the watch's circle, over the stream or by push. Another device of the account, one the circle took out or never held, gets none: the alert names the circle, the device and when it was last heard. Its `last_seen_at` is when the server last stored a circle envelope from the device, or 0 if it doesn't know.

It alerts once per silence and is armed again when the device is next heard. One run of the check alerts each watcher account about one silence at most, so that the account's phones have one silence alert each in flight; another silence that falls due for the same account in that run is reported by the next run, a minute later.

No inbox holds a silence alert, so the server keeps track of which phones have been told: those whose push service took the alert, and those that answered on their stream after it. While the device stays silent, it tries each of the others again after 1, 2, 4 minutes and so on, up to an hour apart, and tells one that opens a stream at once, before the first `cursor`. Each phone is told of a silence once.

**When the server was away.** Time in which no device could reach the server is nobody's silence. When a check finds that the one before it ran more than 5 minutes ago (the server was stopped, its machine was paused, or its clock wasn't synchronized), that time doesn't count for any watch that hasn't fired. Every watched device then has at least 10 minutes to be heard, and is woken again, before its silence is reported.

---

## 9. Invites

| Method and path | Who | Body | Result |
| --- | --- | --- | --- |
| `POST /v1/invites` | P | `{"circle_id", "invite_id", "expires_at", "reg_token": true}` | `201 {"reg_token": "…"}` |
| `POST /v1/invites/{invite_id}/requests` | P | A `JoinRequest` | 201 |
| `GET /v1/invites/{invite_id}/requests` | P | — | Frames, one `JoinRequest` each |
| `PUT /v1/invites/{invite_id}/result` | P | A `JoinResult` | 204 |
| `GET /v1/invites/{invite_id}/result?wait={s}` | P | — | 200 with the `JoinResult`, or 204 when there is none yet |
| `DELETE /v1/invites/{invite_id}` | P | — | 204 |

- **Creating.** The caller MUST be an admin of the circle, which the server can see (403 otherwise). `expires_at` is in the future and at most 7 days away (400 otherwise). With `"reg_token": true`, on a server with `member_tokens`, the answer carries a single-use registration token that expires with the invite; the inviter puts it in the invite (spec §9.1). Each account gets `tokens_per_account` a day (§3); past it the invite is made all the same and the answer carries no token, so only someone who already has an account on the server can join with it. Without that feature the invite is made all the same and the answer carries no token: the operator issues tokens. Posting the same invite again succeeds and keeps its requests and the `expires_at` it was first given; with `"reg_token": true` it returns a new token, and the one before stops working, unless the account is past its tokens for the day: then it returns none and the one before still works. An invite ID that another circle or account uses is 409 `slot_taken`.
- **Requests.** Any registered phone or tablet that knows the invite ID may post one. The server can't read it, but checks its clear part: version 0, the invite ID of the path, a nonce and one ciphertext (422 `malformed` otherwise). The same request twice is stored once; a fourth waiting request gets 429. The inviter's phones in the circle get a `join_request` event, or an alert push of type `wake` when they are offline (§12): nothing of the request waits in their inbox, so a phone that is woken and finds nothing new there reads the requests of its open invites. Only phones and tablets of the inviter's account that are active devices of the circle may read requests or write the result (403 otherwise); they or any admin of the circle, from an active device of it, may delete the invite. A phone that the circle has taken out is still a phone of its account, but the invite is to the circle. Deleting an invite of the account's own that has ended already answers 204 from any of its phones.
- **Result.** Written once: the same bytes again succeed, different bytes are 409 `slot_taken`. A device that posted a request may read it (403 for any other), waiting up to 25 seconds per call (`wait`).
- **Ending.** When an `ADD_MEMBER` with that `invite_id` is appended, the server deletes the invite's requests and takes no more (410 `gone`), but keeps the result slot open: the inviter appends the entry first and posts the result after it (spec §9.2). The invite ends at `expires_at` if no result was written, 24 hours after its result was written, on `DELETE`, or when the inviter's account leaves the circle or is removed from it; after that every call about it gets 410 `gone`. A registration token minted with the invite stops working once the invite is used or ends.

---

## 10. Linking devices

| Method and path | Who | Body | Result |
| --- | --- | --- | --- |
| `POST /v1/links` | P for direction 1; — for direction 2 | `{"link_id", "direction", "expires_at"}` | 201 |
| `PUT /v1/links/{link_id}/{slot}` | See below | One `LinkMessage`, or the `LinkResponse` | 204 |
| `GET /v1/links/{link_id}/{slot}?wait={s}` | See below | — | 200 with the slot's bytes, or 204 when it is empty |

The slots are `offer`, `commit`, `nonce`, `request` and `response` (spec §10.2).

| Slot | Written by | Session to write | Session to read |
| --- | --- | --- | --- |
| `offer` (direction 2 only) | The existing phone | P | — |
| `commit` | The new device | — | P |
| `nonce` | The existing phone | P | — |
| `request` | The new device | — | P |
| `response` | The existing phone | P | — |

- **Creating a mailbox.** In direction 1 the existing phone creates it; it lives at most 120 seconds. In direction 2 the new device creates it without a session; it lives at most 300 seconds, exists only on servers with `web_devices` or `presence_devices` (403 otherwise), and is rate-limited per address and for the whole server. An `expires_at` that isn't in the future or is too far away is 400. A `link_id` in use is 409 `slot_taken`; the same mailbox posted again is 201.
- **One account.** A mailbox belongs to the account that created it (direction 1) or that wrote its `offer` (direction 2). Every later call that needs a session must come from that account.
- **Once, and in order.** Each slot is written once: the same bytes again succeed, different bytes are 409 `slot_taken`. `commit` can't be written before `offer` in direction 2, `nonce` before `commit`, `request` before `nonce`, or `response` before `request` (409 `out_of_order`). The order is part of what makes the confirmation code trustworthy (spec §10.2). Direction 1 has no `offer` slot (404).
- **What the server checks.** Of a `LinkMessage`: version 0, the path's `link_id`, the slot's `msg_type`, a nonce and a ciphertext, and nothing after. Of the `LinkResponse`: version 0, the `link_id`, the session's own device certificate, `enc`, a ciphertext and a signature under that device's key. Anything else is 422 `malformed`.
- **Waiting.** `wait` holds a read open for up to 25 seconds.
- **The new device.** Before it writes `response`, the existing phone registers the new device (§5) and appends `ADD_DEVICE` to its circles.
- **Ending.** A mailbox ends at `expires_at`, or 60 seconds after its `response` is first read; calls about it then get 410 `gone`, until the server deletes it within the minute. A direction-2 mailbox that no phone has written an `offer` to yet can also be replaced by a new one when the server is full (§3); calls about it then get 404, and a read waiting on it is answered at once. Mailboxes are kept in memory only, so a restart ends them too and the devices start again.

The server can read none of the messages. Knowing `link_id` is what lets the new device use the mailbox, and `link_id` comes from the code on a screen.

---

## 11. Share links

| Method and path | Who | Body | Result |
| --- | --- | --- | --- |
| `POST /v1/shares` | P | `{"link_id", "expires_at"}` | 201 |
| `POST /v1/shares/{link_id}/updates` | The creating device | A `ShareUpdate` | 204 |
| `GET /v1/shares/{link_id}` | P, same account | — | `{"expires_at", "views", "last_view_at"}` |
| `DELETE /v1/shares/{link_id}` | P, same account | — | 204 |
| `GET /v1/shares/{link_id}/latest?after={seq}&wait={s}` | — | — | 200 with the newest `ShareUpdate`, 204 when none is newer than `after`, 410 once the link has ended |
| `GET /s/{link_id}` | — | — | The viewer page |

- **Making a link.** A link lasts at most 24 hours (400 otherwise). A device has at most 5 open (429). A `link_id` in use is 409 `slot_taken`; the same link posted again is 201.
- **Updates.** Only the device that made the link posts them (403). The server checks what it can see: version 0, the link's ID, a `seq`, the link's own `expires_at`, a nonce and a ciphertext, and nothing after (422 `malformed`). It keeps only the update with the highest `seq`: the same bytes again succeed, a lower or equal `seq` is 409 `stale_update`. One update every 5 seconds (429). An ended link answers 410 to every call about it.
- **The viewer's call**, `latest`, needs no session but sends `Kinfold-Api` like any `/v1/` call; it waits up to 25 seconds (`wait`). An unknown link is 404.
- **Ending.** `DELETE` ends a link at once and drops its update. The device posts nothing more from the moment it asks, and asks again until it gets 204, 404 or 410 (spec §12); `GET /v1/shares/{link_id}` and `DELETE` from another account are 403. A link ends the same way when the device that made it is deregistered, by its account, by the operator or with the account (§5): nobody would be left who may end it.
- **Views.** The server counts page loads per link, at most 60 a minute, and tells the creating device with a `share_view` event, so the person sharing sees that the link was opened. Loads of an ended link don't count. It stores no addresses. `last_view_at` is 0 before the first view.
- **The viewer page** is the same static page for every link, whatever the ID, with its scripts, styles and map files under `/assets/`: MapLibre GL JS, PMTiles, the apps' map style and its glyphs (`/assets/glyphs/{font}/{range}.pbf`). The key never leaves the part of the URL after `#`. The page and its files are served with a content security policy that allows scripts, styles, workers, images and connections from this server only, and `data:` images for the map's controls, and with `Referrer-Policy: no-referrer`, `Cache-Control: no-store`, `X-Content-Type-Options: nosniff` and `frame-ancestors 'none'`.
- **The viewer's map** comes from the coarse archive (§13), read by range, so the server sees roughly where the shared person is (spec §12). The page shows the position as a dot inside a circle as wide as its accuracy, the dot grey for an approximate position, and follows each update until the viewer moves the map. Without a coarse archive it shows the position as text alone. Either way it says how old the position is by the server's time and goes on counting while nothing new comes, and it can copy the position or open it in a map app or on another company's map (Apple's on Apple devices, OpenStreetMap on other computers). That company then learns the position and the viewer's address, so the page says so beside the link and asks nothing of anyone until it is tapped.
- What a share link trusts is in spec §12. The app says so when a link is made.

---

## 12. Push

A device with an open stream needs no push. An Android phone keeps a stream open while it shares its location, and while it doesn't if its person chose that; otherwise it opens one for a short visit about every 15 minutes, when Android lets it, and hears then what waited. Push is for iPhones, and for Android phones that use a UnifiedPush distributor, which the project's own Android app doesn't yet.

| Method and path | Who | Body | Result |
| --- | --- | --- | --- |
| `PUT /v1/push` | R | One registration, below | 204. Replaces the device's registration |
| `DELETE /v1/push` | R | — | 204 |

```json
{"kind": "relay",   "notify": "<capability>", "locate": "<capability>"}
{"kind": "webpush", "endpoint": "https://…", "p256dh": "<key>", "auth": "<secret>"}
{"kind": "apns",    "notify": "<token>", "locate": "<token>", "environment": "sandbox"}
```

- **`relay`** is the App Store build's route. The capabilities come from the relay (§14), as base64url. `locate` is present when the app has Apple's location-push entitlement and the person has allowed location all the time. A server with no relay configured refuses it (403).
- **`webpush`** is UnifiedPush. The server sends the sealed push as a Web Push message (RFC 8030) of one record, encrypted to `p256dh` and `auth` (RFC 8291) and signed with its VAPID key (RFC 8292). The VAPID token's audience is the endpoint's origin, it expires within 12 hours, and its subject is the server's URL, so the push host learns that URL. RFC 8292 makes the subject optional, but Mozilla's push service, which the Sunup distributor uses, refuses a token without one. A server without a VAPID key refuses it (403).
- **`apns`** is for families who build the iOS app themselves: the server holds its own Apple keys and sends to Apple directly. `notify` and `locate` are Apple's tokens, as base64url, at most 256 bytes each; `locate` is present as for `relay`. `environment` is `sandbox` for an app built and run from Xcode and `production` for TestFlight and App Store builds, since Apple's tokens belong to one or the other. A server with no Apple key refuses the registration (403), and so does one without a key for its environment.
- **Who.** Any receiving device (403 for a recovery device or a Home Assistant install, which keeps its stream open). A registration that breaks a rule here, or the rules for push addresses below, is 400.

**What is sent.** Always the sealed, signed, fixed-size push of spec §14.2, and nothing else, sealed to the newest current key bundle the server knows for the device: the one it registered with, or a later one in a circle's log. A device with a stream open gets no push, and neither does one registered for a route the operator has since switched off; the discovery document (§4) shows which routes are on. For an envelope uploaded with `Kinfold-Wake`, the server sends a `records` push when the delivery record fits in one, otherwise a `wake` push, and the device fetches its inbox. An upload whose wake-up is past its limit (§3) is refused whole, with 429, and nothing is stored. Every Web Push request uses the same `TTL` (86,400) and `Urgency` (`high`), so a distributor can't tell an alert from a wake-up.

**Trying again.** A push service can be down or busy when an alert comes. When it can't be reached, or answers 408, 429 or 5xx (or, for the relay, 404: something else is answering at its address), the server tries an alert again after 2 seconds, 10 seconds, 1 minute, 3 minutes and 5 minutes, or later if `Retry-After` asks for that, and gives up when it asks for more than an hour. This goes for the push of an upload with `notify` and for a join request's; a silence alert has its own rule (§8), and a live view and the wake-up before a silence alert are of no use later. Each new try is a `wake`, sealed anew with the time it is made at, since a device doesn't use an older push (spec §14.2). The server makes one only while the device still needs it: it is active in the circle, its account hasn't removed it, it has no stream, and it hasn't fetched its inbox (or, after a join request, read the invite's requests) since. The tries wait in memory, one for each device, with nothing of the message, and a restart forgets them. So a phone may get two pushes for one alert, and MUST NOT alert twice for one envelope.

**Delivery types.** Apple needs to be told how to deliver a push, so the server names one of three:

| Delivery | Used for | On the iPhone |
| --- | --- | --- |
| alert | `notify`; silence alerts | A notification extension opens the push, fetches the inbox if it has to, and shows the alert. If it can't, it shows a fixed text |
| background | Waking a device that has no location-push registration | The app may get a short time to run; Apple limits how often |
| location | `locate`; the wake-up before a silence alert | The location-push extension reads the position and uploads it |

The relay and Apple see the delivery type. Neither sees what kind of alert it is.

**The Apple notification.** The relay (§14) and a server with its own Apple key send Apple the same notification for each delivery type, with the app's bundle ID as the topic:

| Delivery | `apns-push-type` | `apns-topic` | `apns-priority` | `apns-expiration` | Payload |
| --- | --- | --- | --- | --- | --- |
| alert | `alert` | the bundle ID | 10 | `sent_at` + 24 hours | `{"aps":{"alert":{"loc-key":"push_fallback"},"mutable-content":1,"sound":"default"},"kinfold":"…"}` |
| background | `background` | the bundle ID | 5 | `sent_at` + 1 hour | `{"aps":{"content-available":1},"kinfold":"…"}` |
| location | `location` | the bundle ID and `.location-query` | 10 | `sent_at` + 10 minutes | `{"aps":{},"kinfold":"…"}` |

- `kinfold` is the sealed push of spec §14.2, as base64url: 3,488 characters, so every payload is well inside Apple's 4,096 bytes. The keys are in this order and the JSON has no spaces.
- `apns-expiration` is in seconds. Apple keeps trying to deliver an alert for a day, as Web Push hosts do, so that a phone that was off hears that something waits; a background push for an hour; and a location push for 10 minutes, after which nobody waits for the position.
- `push_fallback` names a string in the app: the text a phone shows when its notification extension can't open the push. It is in the phone's language, and it is the same for every alert.
- Apple refuses a background push at priority 10, and takes location pushes only from servers that authenticate with a key's tokens rather than a certificate.

**Apple's answers.** A server with its own Apple key authenticates with an ES256 token made with the key, renewed every 40 minutes, over HTTP/2. When Apple answers `ExpiredProviderToken`, the server makes a new one and asks once more. A 410 from Apple, or a 400 with `BadDeviceToken` or `DeviceTokenNotForTopic`, ends the registration as a 410 from the relay does. Apple says not to retry those; they mean the token has gone or isn't one of this app's. Any other refusal leaves the registration alone and is logged with its status, reason, environment and push type, never the token. A 403 usually means the operator's key, team ID or bundle ID is wrong, and the operator's status shows Apple's last answer for each key (§16).

**Rules for push addresses.** A `webpush` endpoint is a URL chosen by the phone, so without rules any member could aim the server at its own network.

- The scheme is `https`. The URL is at most 1,000 bytes.
- Every address the host resolves to MUST be public: not loopback, private, carrier-grade NAT, link-local, unique-local, multicast or unspecified, in IPv4, IPv6 or IPv4-mapped form, and not in another special-use range: `0.0.0.0/8`, `192.0.0.0/24`, `198.18.0.0/15`, `240.0.0.0/4`, `::/96`, `100::/64`, `2001::/23` (Teredo among them), `fec0::/10` and `64:ff9b:1::/48`. An address under the NAT64 prefix `64:ff9b::/96` or the 6to4 prefix `2002::/16` is judged by the IPv4 address it carries.
- The check is made when the address is registered and again before every send, and the server connects to the address it checked.
- Redirects are not followed. The request times out after 10 seconds. The response body is ignored.
- The operator MAY list push hosts that are allowed without the public-address test, for a distributor on the home network. With such a list, the operator MAY refuse every other host.
- A 404 or 410 from the push host, or 410 from the relay, ends the registration, and the device is sent `push_dropped`: at once if it has a stream open, otherwise when it next opens one. A 410 for a location push ends only `locate`: the rest of the registration stands, and the device gets what one without `locate` gets until it registers again.

---

## 13. Maps and search

| Method and path | Who | Result |
| --- | --- | --- |
| `GET /v1/tiles` | R+K | The regions this server offers |
| `GET /tiles/{region}.pmtiles` | R+K | A whole region, for download |
| `GET /tiles/coarse.pmtiles` | — | A low-zoom archive for the share viewer |
| `POST /v1/search` | P, or a web device | Address search, when the add-on is installed |

```json
{
  "regions": [
    {"id": "bc", "name": "British Columbia", "bbox": [-139.1, 48.2, -114.0, 60.0],
     "minzoom": 0, "maxzoom": 15, "size": 1480000000, "sha256": "…", "updated_at": 1794000000000}
  ],
  "attribution": "© OpenStreetMap contributors"
}
```

- **Regions.** A region's `id` is 1 to 32 lower-case letters, digits and hyphens. `bbox` is west, south, east and north in degrees and, with `minzoom` and `maxzoom`, comes from the file's PMTiles header. `size` is in bytes, and `sha256` is the file's SHA-256 in base64url. The region's file has that value in quotes as its `ETag`. When the operator replaces a region, its URL stays and its `sha256` changes.
- **Download whole regions; never browse them.** A request for part of a map file shows the server what is on someone's screen, and with it where family members are. Apps download a region once, check its hash, and draw from the file on the phone. They MUST NOT read a region over the network tile by tile. To hold apps to that, the server answers only whole-file requests and open-ended ranges (`Range: bytes=N-`, used to resume a download) on region files; any other `Range` is 400 `bad_request`, and an offset at or past the end is 416. `If-Range` and `ETag` are supported: an app resumes with `If-Range` set to the `ETag` it started with, and gets the whole new file if the region was replaced meanwhile.
- **The exception is the browser.** A web device can't hold a region, so the operator MAY allow closed ranges on region files for web devices (`web_tile_ranges` in discovery). The app's settings and the web map both say what that shows the server. Whichever file it reads, the web map moves by itself only to whole blocks of tiles (spec §1.2).
- **The coarse archive** covers the same area to zoom 13 at most and needs no session. It answers any range. The share viewer uses it, and so does the web map unless the operator allows more.
- **Search** takes `{"q": "…", "lang": "en", "limit": 5}` and optionally `"near": [lat, lon]`, and returns `{"results": [{"name", "address", "lat", "lon"}]}`. The server passes the text to the search add-on and logs nothing. Apps SHOULD send the centre of the downloaded region as `near`, never the phone's position. The server does see the text of every search, which is why search is an add-on a family can leave out.
- **Search fields.**
  - `q` is 1 to 256 bytes without control characters; longer is 413.
  - `lang` is a two-letter code. A language the add-on's index lacks gives the names in the index's default language rather than an error.
  - `limit` is 1 to 10, 5 if left out.
  - `near`, `lat` and `lon` are in degrees.
  - `address` is the house number and street, then the place, state and country, as far as the add-on knows them. A result without a name of its own is named by its street address.
  - A server without the add-on answers 404, and one whose add-on doesn't answer, 503 `unavailable`.

---

## 14. The iOS relay

The relay is a separate small service run by the project (spec §14.4). It has two calls and keeps no data.

| Method and path | Called by | Body | Result |
| --- | --- | --- | --- |
| `POST /v1/register` | The app | `{"token", "kind", "server_key", "environment"}` | `{"capability"}` |
| `POST /v1/push` | A family's server | `{"capability", "sealed", "sent_at", "delivery", "sig"}` | 202 |

- **Registering.** `token` is the Apple device token; `kind` is `notify` or `locate`. The capability is the token, its kind and `server_key`, sealed under a key only the relay holds. An app registers again whenever Apple gives it a new token or it moves to another server.
- **Pushing.** `sig` is `relay_sig` of spec §14.4, made with the server key inside the capability; `sent_at` must be within five minutes; `delivery` is `alert`, `background` or `location` and must suit the capability's kind. The relay wraps the sealed push in the Apple notification of §12 for that type and forwards it. Every alert it sends looks the same.
- **Answers.** 202 when Apple accepted the push. 410 when Apple reports the token dead: the server drops the registration. 429 with `Retry-After` when a capability or a server key is sending too much. 502 when Apple can't be reached or takes no pushes now: the server tries an alert again (§12).
- **What it sees.** Which server key wakes which Apple token, when, and with which delivery type. It never sees content, circles, accounts or addresses of families' servers beyond the connection itself, and it logs none of it.

---

## 15. What the server keeps and enforces

The server holds, for each circle, the log and the public state of spec §6.1: members, admin flags, devices with their kinds and current bundles, the epoch and its commitments, the rekey flag, the options and the spent invite IDs. It also holds the latest revision of each stored object, deletions included, with the account that owns it (§17). It never holds an epoch secret.

It enforces:

- every log rule a server can check: spec §6.3 steps 1 to 9, with `created_at` within 10 minutes of its clock;
- the envelope checks of spec §7.5, including that a circle envelope names every receiving device, and the one shape an envelope to a presence device may take;
- the stored object checks of spec §8.7, and each account's share of a circle's objects (§17);
- watch grants (spec §14.1) and login (spec §13.2);
- who may call what: the **Who** columns here, which repeat for the API what spec §6.3 says about device kinds for the log;
- the limits of §3.

What has run out is refused at once and deleted by a sweep every minute:

- envelopes at the end of their time-to-live, and its record of each `(sender, seq)` pair 32 days after the envelope was sent;
- login challenges, sessions and registration tokens when they expire;
- invites once nothing can use them: after `expires_at`, and a day after their result if one was written (§9);
- a removed device's access to the log after 30 days (§6);
- watches the watched account deleted, when their grant would have run out (§8);
- closed circles 30 days after their last member left, with everything that names them;
- link mailboxes within a minute of ending, and share links when they expire, at most 24 hours after they were made (§10, §11);
- in each circle, an account's oldest envelopes, while those it sent hold more than 128 MB, and then the circle's oldest, while its stored envelopes hold more than 512 MB (§3);
- a stored object whose latest revision a device wrote that stopped being a receiving device at least 30 days ago: its bytes go, and its ID and `rev` stay, so that a later revision continues from them (spec §8.7).

A silence check runs once a minute.

Neither runs while the server's clock isn't synchronized (§2). By a clock that runs ahead, messages that nobody has collected yet would have run out, and every watched phone would have gone quiet.

---

## 16. Admin API (outline)

Administration is a separate API on a Unix socket that file permissions protect. It is never reachable over the network. The `kinfold` command line uses it, and so does the optional web console in `kinfold-web`. It handles nothing that is encrypted and can show no location, name or role.

| Area | Operations |
| --- | --- |
| First setup | Print a setup code (spec §13.1) as a QR code in the terminal, with the server key's fingerprint |
| Registration | Create, list and revoke registration tokens; switch `member_tokens` on or off |
| Accounts and devices | List by ID, kind and last-seen day; attach a nickname that only the operator sees; remove a device or an account; mark an account as an operator |
| Circles | List by ID with member and device counts and log length; nothing else is known |
| Settings | Web devices on or off; Home Assistant installs on or off; search on or off; push hosts; rate limits; the relay address |
| Backup and restore | Back up; restore, which starts the server in repair mode; end repair mode; show each circle's head while phones repair it |
| Maps and search | Add, update and remove regions; build the coarse archive; manage the search index |
| Server key | Show the fingerprint; announce a move (spec §13.3); replace the key |
| Health | Clock state, disk, queue sizes, last backup, relay reachability, Apple's last answer |

Removing a device on the server cuts off its sessions and deliveries at once. It doesn't change any circle's log, so phones keep encrypting to it until a member removes it there; while a log names it, only its own account can register it again (§5). It is the emergency step when the only admin's only phone is gone and there is no recovery kit.

The web console adds its own protections, since a console on `localhost` is a known target for DNS rebinding: it checks `Host` on every request and `Origin` on every one that changes something, uses anti-forgery tokens, and opens only through a one-time link from the command line. Its sessions live in the console's memory and end after 30 minutes idle or 4 hours.

**What exists so far.** The socket (`admin.sock` in the server's data directory, mode 0600) speaks JSON over HTTP. A name in a body that the call doesn't know is refused with 400, so a misspelt setting isn't taken for a change, and a failure the server didn't expect is answered 500 with what failed, such as a full disk:

| Method and path | Command line | Does |
| --- | --- | --- |
| `POST /setup` | `kinfold setup [--expires 24h]` | A registration token and the setup code carrying it, with the server's URL, its key and the key's fingerprint (spec §13.1) |
| `POST /tokens`, `GET /tokens`, `DELETE /tokens/{id}` | `kinfold token create\|list\|revoke` | Registration tokens; only their hashes are kept, and `id` is the first 8 bytes of the hash in hex |
| `GET /settings`, `PATCH /settings` | `kinfold settings [--member-tokens on\|off] [--web-devices on\|off] [--presence-devices on\|off] [--web-tile-ranges on\|off]` | `member_tokens`, `web_devices`, `presence_devices` and `web_tile_ranges` |
| `GET /limits`, `PATCH /limits` | `kinfold limits`, `kinfold limits set NAME N\|reset NAME` | The rate limits of §3 by name (`envelopes_per_minute`, `search_per_minute` and so on): those in force and those the operator set. `PATCH` takes `{"name": n}`, 1 to 1,000,000, or 0 for the default; a change holds at once and after a restart |
| `POST /repair`, `DELETE /repair` | `kinfold repair start [--hours 72]\|end` | Repair mode (§6), at most 72 hours. When it begins, every session and login challenge ends |
| `PUT /operators/{account_id}`, `DELETE …` | `kinfold operator add\|remove ACCOUNT_ID` | Who may read `/v1/server/status` |
| `GET /accounts` | `kinfold accounts` | Every account with its devices: IDs, device kinds, the day each was made and was last seen (never a time of day), how many circles the account is in, operators, and nicknames |
| `PATCH /accounts/{id}`, `PATCH /devices/{id}` | `kinfold account\|device nickname ID NAME` | `{"nickname"}`: a label of at most 64 bytes that only the operator sees; `""` clears it |
| `DELETE /devices/{id}` | `kinfold device remove ID` | Cuts a device off: its sessions, push registration, stream and share links end at once. Circles' logs still name it until a member removes it there |
| `DELETE /accounts/{id}` | `kinfold account remove ID` | Deletes an account in no circle, with its devices; 409 while it is in one |
| `GET /circles` | `kinfold circles` | Every circle, closed ones too: its ID, how many members and devices it has, the length of its log, its head and the day it was made. While phones repair after a restore, the head shows how far each circle has come |
| `POST /backup` | `kinfold backup FILE`, `kinfold backup FOLDER [--keep N]` | `{"file", "keep"}`: writes `file`, which must not exist yet, or into it if it is a folder, under a name with the time. There `keep`, if it isn't 0, deletes all but the newest `keep` archives so named. The answer has the `file`, its `size`, the time of the snapshot (`at`) and how many were `deleted`. It is a tar archive of a snapshot of the database, taken while the server runs, and the server's keys (`server.key`, and `vapid.key` if there is one). Map files are left out. The archive is as secret as the server key. Records `last_backup_at` |
| — | `kinfold restore FILE` | With the server stopped: reads the archive, brings its database to this server's schema and starts repair mode (§6) in it, for 72 hours or `--hours`, and only then puts the database and keys in place. It deletes every session and login challenge the backup holds, so each device logs in again, and prints what else a backup brings back: whatever ended after it was made (§18). An archive that isn't a backup, or whose database this server can't read, changes nothing |
| `GET /status` | `kinfold status` | The server key's fingerprint, uptime, whether the clock is synchronized, free disk, open streams, pushes in flight, link mailboxes, whether the relay answers, Apple's last answer for each of the server's Apple keys, repair mode and the last backup |
| `GET /regions`, `PUT /regions/{id}`, `DELETE /regions/{id}` | `kinfold region list\|add ID FILE [--name NAME]\|remove ID` | Map regions (§13). `PUT` takes `{"file", "name"}`: the server copies the file in, checks that it is a PMTiles version 3 archive, and keeps it under its SHA-256, so a file never changes under a download |
| `PUT /coarse`, `DELETE /coarse` | `kinfold coarse set FILE\|remove` | The coarse archive (§13), refused if it goes past zoom 13 |
| `POST /console/links` | `kinfold admin login [--console URL]` | `201 {"code", "expires_at"}`: a one-time code for the web console, 32 random bytes in base64url, good for 5 minutes. The command prints the console's link with it. The server keeps only each code's hash, in memory; 429 while 16 wait |
| `POST /console/redeem` | — | `{"code"}`: the web console spends a code before it opens a session. 204 the first time within its 5 minutes, 404 otherwise |

`kinfold setup` draws the setup code as a QR code when its output is a terminal, and prints it as text too, with the server key's fingerprint.

---

## 17. Stored objects

| Method and path | Who | Body | Result |
| --- | --- | --- | --- |
| `PUT /v1/circles/{id}/objects/{object_id}` | P | One `StoredObject` (spec §8.7) | `200 {"rev"}` |
| `GET /v1/circles/{id}/objects?since={cursor}&limit={n}` | R | — | Frames, one stored object each |
| `GET /v1/circles/{id}/objects/{object_id}` | R | — | One stored object |
| `PUT /v1/circles/{id}/objects/{object_id}/repair` | P | One `StoredObject` | `200 {"rev"}`. Only in repair mode |

**Writing.** On the normal path the object's author MUST be the session's device (403 `forbidden` otherwise). On both paths its `object_id` MUST be the path's (400 `bad_request` otherwise). The server makes the checks of spec §8.7 in their order. Steps 1 to 6, `bad_epoch` and `rekey_pending` get 422 with the reason and the circle's `seq` and `head`, as for envelopes. A `rev` that isn't one more than that of the revision the server holds gets 409 `stale_rev` with `rev`, the one it holds, 0 when it holds none; the phone fetches that revision and builds its change again. If the fetch answers 404, the server has cleared the object (§15), or if the revision fails the phone's checks (spec §8.7), the phone builds on the revision it accepted instead, with `rev` one more than the one in the answer. The same bytes as the revision the server holds answer 200 with their `rev`. On success the server tells every receiving device of the circle but the writer with an `objects` event (§7).

**Owners and shares.** An object belongs to the account that wrote the first revision of it the server stored, for as long as that account is in the circle. An account's objects in a circle may hold at most 4,096 objects and 4 MB, counting each object's latest revision (§3), so one member can't use up the circle's room. Deletions count too, since the server keeps them; a place's deletion takes 445 bytes, so the bytes allow about 9,400 of them. A new object, or a larger revision, that would take its owner past either is refused with 409 `too_many_objects`. When the owner leaves the circle, the object passes to the account of the device that next writes it. That write isn't refused for the share unless it is larger than the revision it replaces: it is how phones put back, with the same payload, what a removed member's devices wrote (spec §8.7). Junk a removed member wrote, which no phone puts back, is cleared after 30 days (§15).

The repair path puts back what the server held before, whose owners may have changed since, so it doesn't apply each account's share. Instead it refuses with 409 `too_many_objects` a revision that would take the circle's objects together past the shares of all its members (4,096 objects and 4 MB for each member). That bounds what a member can store while repair mode lasts; a real repair reaches it only if departed members owned much of the circle's room. An object the server lost belongs to the account that wrote the first revision put back.

**Listing.** Each frame is the latest revision of an object that changed after `since`, oldest change first, and an object appears once however often it changed. Leave `since` out to get every object the server serves. `Kinfold-Cursor` and `Kinfold-More` work as in the inbox (§7), and a device keeps the last cursor of each circle. Events aren't kept for a device without a stream, so a device lists each circle's objects whenever its stream opens, as well as on each `objects` event. A cursor stays good across a restore: whatever the server stores after it is restored comes after every cursor it issued before, so a device misses only the revisions the backup lost, which it posts again on the repair path. Listing never makes a device forget an object (spec §8.7). A cleared object is neither listed nor served: `GET` answers 404, as for an object the server never held.

**Repair mode.** While the server is in repair mode (§6), the normal `PUT` answers 503 `repair_mode`. The repair path takes a revision that passes the repair rules of spec §8.7 from any phone or tablet of the circle, whoever wrote it, and answers as the normal path does. Outside repair mode it answers 404.

---

## 18. Open items

- **Profiles as stored objects** (spec §8.6, §8.7), so that a phone offline for longer than 30 days still gets everyone's profile.
- **Batch upload.** One call for several envelopes after a phone has been offline.
- **Quotas.** What a phone is told, and shows, when a circle's stored envelopes hit the limit.
- **Relay abuse limits** and whether registering with the relay should need Apple's app attestation.
- **Federation** between servers is out of scope for v0.
- **Restoring registrations.** Repair mode (§6) restores logs. Devices and accounts registered after the backup are lost with it; how they register again, without new tokens for everyone, is still to be settled. The other way round, what ended after the backup is in force again: devices and accounts that were removed, registration tokens that were spent or revoked, and invites, share links and watches that were ended, until they run out. A restore ends the sessions; the operator makes the removals again, and a watched account that ended a watch since (§8) ends it again: the operator has no command for that. A device that its own account removed after the backup (§5) is cut off again when the removal is posted on the repair path, if the server holds the phone that wrote it; where it doesn't, the account or the operator deregisters the device again. No entry posted there brings a removed device back.
