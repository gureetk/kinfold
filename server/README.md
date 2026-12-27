# Server

The Go server: accounts, devices, circles, member log, envelope store, live relay, silence watches, invites, share links, push, map regions and the search proxy. Go standard library plus SQLite, with five or fewer direct dependencies.

Its protocol obligations are the public rules: PROTOCOL.md §6.3 steps 1–9 for log appends, §7.5 for envelopes, §13 for its identity and login, and §14 for silence watches and pushes, all checked against `spec/vectors` in public mode. The HTTP API is in `spec/API.md`.

License: AGPL-3.0-or-later.

## Running it

```sh
go build -trimpath -o kinfold ./cmd/kinfold
./kinfold serve --url https://kinfold.example.org --data /var/lib/kinfold    # plain HTTP on 127.0.0.1:8080, behind a TLS proxy
./kinfold setup --data /var/lib/kinfold                                     # the setup code for the first phone, as a QR code, and the key's fingerprint
```

`serve` keeps everything in the data directory, readable only by its user: its key (`server.key`), its Web Push key (`vapid.key`, not made with `--no-webpush`), the SQLite database (`kinfold.db`, with the `-wal` and `-shm` files SQLite keeps next to it), the map files (`tiles/`), the admin socket (`admin.sock`) and a lock (`kinfold.lock`) that it holds while it runs, so that a second server or a restore on the same directory stops at once. Give it `--tls-cert` and `--tls-key` to serve TLS 1.3 itself; it reads the two files again when they change, so a renewed certificate is used within half a minute, without a restart, and `kinfold-web map` does the same. Behind a reverse proxy, name the proxy with `--trusted-proxy`, such as `--trusted-proxy 127.0.0.1,::1` for one on the same machine: on its connections the server takes each client's address from `X-Forwarded-For`, which Caddy sets by default, for the per-address limits of API.md §3, and it ignores that header from anyone else. Without it, every client counts as the proxy, so one client could use up a limit for all of them, and the server says so when it starts. `kinfold limits` shows the rate limits of API.md §3, and `kinfold limits set NAME N` changes one at once and for later starts. `--relay` names the iOS relay (API.md §14); `--push-hosts` lists Web Push hosts allowed on private addresses, `--push-hosts-only` refuses every other, and `--no-webpush` takes no Web Push registrations at all. The `--apple-` flags give the server Apple push keys of its own, for an iOS app the family builds itself (below). While the kernel reports the clock unsynchronized (`--no-clock-check` skips the check) it answers 503 to everything, `/healthz` too, says its time to nobody, and leaves out what it does every minute. At start and then every minute it deletes what has run out (API.md §15), drops a circle's oldest envelopes while they hold more than 512 MB (§3), logs how many of each kind, nothing more, and runs the silence check (§8). What fails without anyone's doing, such as a full disk, goes in the log as well, each at most once a minute: the call it came from and the error, never who asked or what for. Told to stop, it takes no more calls, lets those under way finish and waits for the pushes that are going out, 8 seconds at most.

### Installing it

`deploy/` holds what a machine that runs the server needs, the same files the install steps use:

- `kinfold.service`, the systemd unit: the server as its own user, restarted if it stops, able to write only its data and backup folders;
- `Caddyfile` and `nginx.conf`, for the reverse proxy in front of it on the same machine: TLS 1.3 only, no access log, WebSockets passed through and kept open, map downloads streamed, and the phone's address added to `X-Forwarded-For`. The Caddyfile says how to get the certificate by DNS when the phones reach the server only over a VPN;
- `kinfold-backup.cron`, a backup every night, of which the newest 14 are kept;
- `kinfold-web.service`, for the web console below, if you want it: as the server's user, able to write nothing;
- `kinfold-web-map.service`, for the family web map below, if the families want it: as a user systemd makes for it, touching no file. The Caddyfile and nginx.conf each end with the map's own site, commented out.

Each has the server's address as `kinfold.example.org`; change it to yours. `kinfold.service` starts after `time-sync.target`, which waits for network time only where a service holds it back: `sudo systemctl enable systemd-time-wait-sync` with systemd-timesyncd, or `chrony-wait` with chrony where the distribution has it. Without one the server starts sooner and answers 503 until the clock is set. CI installs the server from these files, packed as below, on a fresh machine (`deploy/check.sh`): the unit under systemd, then Caddy and nginx in front, each checked for health, the discovery document, a WebSocket upgrade that reaches the server, TLS 1.2 refused and no request in its log, then the cron file's backup, then the web console and the web map under their units.

### Built on GitHub

The machine that runs the server doesn't need Go. The `Server build` workflow (Actions › Server build › **Run workflow**) builds `main` and leaves two packages in a draft release, for Intel and AMD machines (`linux-amd64`) and for 64-bit ARM ones (`linux-arm64`), with their SHA-256. Only people who can write to the repository see a draft. Each package unpacks to one folder, `kinfold-server`, with `kinfold`, `kinfold-web` and the files of `deploy/` above:

```sh
tar -xzf kinfold-server-*-linux-amd64.tar.gz
sudo install -m 0755 kinfold-server/kinfold /usr/local/bin/kinfold
```

To update, back up, do the same with a newer package, and restart the service. `deploy/package.sh OUT.tar.gz [ARCH]` makes the same package on your own computer.

### With Docker Compose

`deploy/compose` runs the same server with Docker Compose, with Caddy in front for TLS, from one command:

```sh
cd server/deploy/compose
cp env.example .env          # set KINFOLD_DOMAIN, the name the phones reach the server by
docker compose up -d --build
docker compose exec kinfold kinfold setup
```

`server/Dockerfile` builds the server and `kinfold-web` from this directory onto a distroless base, with no shell, as a user without privileges; both base images, and Caddy's, are pinned by digest. The server keeps its data and backups in volumes (`docker compose down -v` deletes them), runs with a read-only root and no capabilities, and trusts only Caddy and the web map for the address a request came from. Every `kinfold` command works through `docker compose exec kinfold kinfold …`, such as `kinfold backup /var/backups/kinfold`, which writes to the backups volume (`docker compose cp` copies it out); a nightly backup is a line in the host's crontab (`docs/running-a-server.md` has it). A map region goes through `maps/`, beside `compose.yaml`, which the server's container reads: `kinfold region add home /maps/region.pmtiles`, then delete the file there. A restore runs with the server stopped: `docker compose stop kinfold`, `docker compose run --rm --no-deps kinfold restore /var/backups/kinfold/NAME.tar`, `docker compose start kinfold`. The web map is a profile: set `KINFOLD_MAP_DOMAIN` and `COMPOSE_PROFILES=map` in `.env`. Address search needs a Photon you run yourself, named in `KINFOLD_SEARCH`. The containers' network has IPv6, so that phones on IPv6 count by their own addresses; `KINFOLD_IPV6=false` turns it off on a machine whose kernel has none. CI runs the whole install with `deploy/compose/check.sh`, along with the steps of `docs/running-a-server.md`.

### The web console

`kinfold-web` is a separate, optional program (`go build -trimpath -o kinfold-web ./cmd/kinfold-web`), so a server that doesn't want a web interface never runs its code. It serves the operator's console, and with `kinfold-web map` the family web map (below). The console: the server's health, setup codes (drawn as QR codes) and registration tokens, accounts and devices with their nicknames, removing a device or an account, operators, circles, map regions and the coarse map, settings, rate limits, repair mode and backups. It reaches the server only through the admin socket, so it runs on the same machine as the server's user, and shows what the socket shows: IDs, device kinds, counts and days, never a location, a name or a role. Files it asks for, such as a backup or a region, are on the server, and the server reads or writes them itself.

```sh
kinfold-web --data /var/lib/kinfold                   # listens on 127.0.0.1:8090
ssh -L 8090:127.0.0.1:8090 your-server                # from your computer
kinfold admin login                                   # on the server: prints a link that works once, for 5 minutes
```

It has no password. `kinfold admin login` asks the admin socket for a one-time code and prints the console's link with it (`--console` if the browser reaches the console at another address); the console has the socket redeem the code and opens a session, which ends after 30 minutes idle or 4 hours, or at **Sign out**. Since a console on `localhost` is a known target, it answers only requests whose `Host` names its own address (`--listen`, the loopback interface's other names when it listens there, and any `--host`), takes a form only from its own origin and with the session's anti-forgery token, keeps the session cookie `HttpOnly` and `SameSite=Strict`, and serves pages without script, under a Content-Security-Policy that allows none. It won't listen on every interface at once: to reach it over a VPN instead of SSH, give `--listen` the machine's VPN address and `--host` the name the browser uses for it. Forward the same port over SSH, since the port is part of the address it checks. The console speaks plain HTTP, so over a VPN the one-time link and the session cookie are protected only by the VPN; and a browser shares cookies for `localhost` between all its ports, so on `localhost` the cookie also reaches any other page the browser opens there.

### The family web map

`kinfold-web map` serves a page that makes a browser one of a person's devices, of kind web (PROTOCOL.md §6.3, §10): a phone adds it by scanning the code it shows, in a family whose admins allow browsers, and from then on the browser shows that family's map, the people in it with their last positions and seven days of paths, places, drive reports and what happened. Everything is decrypted in the browser, with keys it makes itself as non-extractable WebCrypto keys and keeps in IndexedDB; it never gets the account's identity key, and it can change nothing in a family but its own key and its own removal. Its protocol code is the JavaScript reference (`reference/js/kinfold.mjs`), copied unchanged and kept identical by a test. The server must allow web devices first: `kinfold settings --web-devices on`.

A Home Assistant install is a presence device, of kind 6 (PROTOCOL.md §1.3, §8.2): a phone adds it the same way, in a family whose admins allow Home Assistant, and from then on it may read the family's log, its own inbox and its stream, and remove itself; nothing else. It gets no family key. Phones send it a `presence` only, one envelope at a time, naming it alone, with a lifetime of exactly a day and no wake-up; the server refuses any other envelope to it and counts these against `presence_per_hour`. The server must allow installs first: `kinfold settings --presence-devices on`.

```sh
kinfold-web map --server http://127.0.0.1:8080 --listen 127.0.0.1:8091 --host map.kinfold.example.org
```

`--server` is the server's own plain address when the map runs on the same machine, or its `https://` URL from anywhere else; `--plain-http` allows a plain address that isn't loopback, such as the server's container on a network only the two share, as `deploy/compose` does. Put the map behind the reverse proxy on a host name of its own, with TLS, as the commented sites at the end of the Caddyfile and nginx.conf do: a browser keeps the page's keys under that name, and needs HTTPS for them (`localhost` aside). `--tls-cert` and `--tls-key` serve TLS directly instead.

The program holds no key and decrypts nothing. It serves the page's files, all from its own host, and passes on to the server only the calls a web device makes (an allowlist of the API, each body at most 128 KB), with only the headers those calls need, and the browser's address in `X-Forwarded-For` for the server's per-address limits. Since a browser can't put a session on a WebSocket, the page sends its session as the stream's first message and `kinfold-web` opens the stream to the server with it. It answers only its own host names, takes a call only from its own origin, and serves the page under a Content-Security-Policy that allows scripts, styles and connections from its own origin only. The map's tiles are the server's coarse archive (API.md §13), so the server learns roughly where the map looks, as for the share viewer; without a coarse archive the page lists everyone's positions without a map.

### Apple push keys

An iPhone app installed from the App Store is reached through the iOS relay. A family that builds the app itself, with its own Apple developer account, can have its server send to Apple directly instead (API.md §12):

1. In the developer account, under Certificates, Identifiers & Profiles, then Keys, add a key with Apple Push Notifications service (APNs). Configure it for one environment, Sandbox for apps run from Xcode or Production for TestFlight and the App Store, and restrict it to the app's bundle ID (Topic Specific) rather than every app of the team. Apple's documentation doesn't say whether such a key also covers location pushes, whose topic is the bundle ID with `.location-query` added; if Apple refuses them (`kinfold status` shows the answer), use a key for the whole team (Team Scoped) in that environment instead. Apple lets you download the `.p8` file once.
2. Put the file on the server under the name Apple gave it, `AuthKey_<key ID>.p8`, readable only by the server's user; the server takes the key ID from the name, and warns if others can read the file. It isn't in `kinfold backup`: a lost key is revoked and replaced in the developer account, and phones don't notice.
3. Start the server with the team's 10-character ID, from the membership details of the account, the app's bundle ID, and the key for each environment the family's phones use:

```sh
./kinfold serve --url https://kinfold.example.org --data /var/lib/kinfold \
    --apple-team ABCDE12345 --apple-app org.example.kinfold \
    --apple-sandbox /etc/kinfold/AuthKey_FGHIJ67890.p8
```

The discovery document then lists the `apns` feature with the bundle ID and environments, and an app built with that bundle ID registers with the server rather than the relay. `kinfold status` shows each key and Apple's last answer to a push sent with it: `accepted`, or Apple's refusal, such as `403 InvalidProviderToken` for a key, team ID or bundle ID that don't belong together.

### Backups

`kinfold backup /safe/place/kinfold.tar` writes a tar archive: a snapshot of the database, taken while the server runs, and the server's keys. It leaves out the map files, which come from your own copies. The archive holds the server key, so keep it as safe. Given a folder instead, `kinfold backup /safe/place` names the archive after the time (UTC), and `--keep 14` then deletes all but the newest 14 that it named so there; other files stay. An archive is written under a name that ends in `.part` and gets its own once it is whole. To restore, stop the server, then run `kinfold restore /safe/place/kinfold.tar --data /var/lib/kinfold`. It checks the archive and its database before it replaces anything, and the server then starts in repair mode, so phones can post again what the backup lacks (API.md §6). `kinfold status` shows when the last backup was made, with the server's health.

### Maps

Phones download a whole region and draw it themselves (API.md §13). Cut one from the [Protomaps](https://docs.protomaps.com/basemaps/downloads) build with the `pmtiles` command line, which fetches only the parts it needs, then hand it to the server, which copies it in:

```sh
pmtiles extract https://build.protomaps.com/YYYYMMDD.pmtiles bc.pmtiles --bbox=-139.1,48.2,-114.0,60.0
./kinfold region add bc bc.pmtiles --name "British Columbia" --data /var/lib/kinfold
pmtiles extract https://build.protomaps.com/YYYYMMDD.pmtiles coarse.pmtiles --bbox=-139.1,48.2,-114.0,60.0 --maxzoom=13
./kinfold coarse set coarse.pmtiles --data /var/lib/kinfold                 # for the share viewer
```

`kinfold region list` shows what is on offer. Adding a region under an ID it already has replaces it.

### Search

Address search is an add-on: a [Photon](https://github.com/komoot/photon) instance with a country or region index, run beside the server on the loopback interface with its request log off. Keep that log off: the server sends the search text in the request's URL, so Photon's log would keep what the family searched for. `--search http://127.0.0.1:2322` points the server at it. Without it, the server offers no search, and apps drop pins instead.

## HTTP API

`internal/api` implements `spec/API.md` §1 to §13 and §17: discovery and health, accounts, devices and login, circles and the member log (with the repair path), envelopes, stored objects (with their repair path), the inbox and the WebSocket stream, silence watches, invites, the mailboxes for linking devices, share links with their viewer page, push through the iOS relay, Web Push and Apple directly, map regions and address search. `internal/admin` and `cmd/kinfold` implement the part of §16 a first device needs (setup codes and registration tokens) plus settings, operators, repair mode, the map files, and the operator's view of accounts, devices and circles: IDs, kinds, counts and days, with nicknames only the operator sees, and removing a device or an account.

- Storage sits behind `internal/store`, a transactional interface: every check and the write it guards run in one transaction (see Storage).
- A device may also upload on its stream (`stream_post`): each post goes through the same code as the upload call, checked against the session that opened the stream, and is answered in order with what the call would have said.
- The stream holds no records in memory. A stored envelope wakes its recipients' streams, and each reads its records from the store after its own cursor, so it can't skip one, send one twice or grow a queue behind a slow connection. Log frames keep only the latest per circle, and events are capped. Shutting down closes every stream with 4000 first, since `http.Server.Shutdown` leaves upgraded connections alone.
- Stored objects are checked by `internal/object` (spec §8.7): steps 1 to 6, then the current epoch, no pending rekey and exactly one more `rev`, or on the repair path any epoch up to the current one and a `rev` at most 2^32 higher. Each account's share is counted against the latest revisions it owns; the cursor of the listing is at least the server's clock in ms × 1,000, so changes stored after a restore sort after every cursor issued before it. A removal marks the objects the removed device wrote last, and the sweep clears those still unchanged 30 days on, keeping the ID and `rev`.
- Silence watches are checked once a minute (`CheckSilences`), against the server's clock, and only a circle envelope from the watched device resets one. The store keeps when the check last ran, so that time the server was away isn't counted as a phone's silence, and which of the watcher's devices have been told, so that each is told once, by push or on its stream. A grant replaces another only if it was issued later, and a watch the watched account ended can't come back through a grant issued before the ending (API.md §8).
- Pushes are built, signed and sealed inside the transaction that calls for them, and sent after it commits, in the background, at most 16 at a time, and never to a device with a stream open that answers. One that a push service couldn't take is made anew and tried again for some ten minutes, until the device fetches what it is about (API.md §12); the tries are in memory only, so a restart ends them. An alert that goes out on a stream is followed by a ping, and a device that doesn't answer it gets the push as well. A Web Push endpoint must be https and resolve to public addresses only, unless the operator lists its host (`--push-hosts`).
- Web Push (RFC 8291 and RFC 8292) is built from the standard library's ECDH, HKDF, AES-GCM and ECDSA; RFC 8291's own example checks it byte for byte. Each send resolves the host and checks its addresses again, then connects to an address it checked, over a connection of its own. A failed push is logged without the endpoint or the host's address.
- Pushes straight to Apple go through `internal/apns`, also standard library alone: an ES256 token from the `.p8` key, made again every 40 minutes since Apple refuses one older than an hour or renewed within 20, and requests over HTTP/2 only, on connections kept open for later pushes as Apple asks. `internal/push` wraps the sealed push in the Apple notification of API.md §12, the same one the relay sends. A failed push is logged with Apple's status and reason, never the device token.
- The share-link viewer (`internal/api/viewer`) is one static page and its scripts, served with a content security policy that keeps it to this server. `share.js` derives the link's ID and key from the address's fragment and opens updates on WebCrypto alone; `viewer.js` shows the position as text, and `map.js` on the coarse archive (§13) with MapLibre GL JS. `mapstyle.js` turns the apps' style into one that reads that archive and the server's glyphs. The map's files from elsewhere are kept here by `vendor.py`: MapLibre GL JS 6.20.0 and PMTiles 4.5.0 from npm, each checked against the SHA-512 npm publishes, and the style and Noto Sans glyphs copied from `apps/maps/assets`; CI runs it with `--check`.
- Map files live in `internal/tiles`: each is copied in, its PMTiles header checked against its size, and stored under its SHA-256, with `index.json` naming the regions. A replaced file is deleted at once; a download under way keeps reading it. A region is served whole or from an offset to its end, never in parts, with a write deadline that allows 32 KiB a second.
- A search goes to Photon's `/api` with the text, language, limit and bias, and nothing about who asked. Neither the text nor an error that would quote it is logged. A language the index lacks is dropped and the search tried again.
- Link mailboxes live in memory: they last minutes, and a restart only means linking again. `SweepLinks` forgets those that have ended, every minute.
- `internal/qr` draws the setup code as a QR code (ISO/IEC 18004) for the terminal: byte mode at level M, two rows of modules to a line, black on white whatever the terminal's colours. It is written from the standard, about 400 lines, rather than taken as a dependency.
- The clock is injected (`internal/clock`); tests set it.
- Nothing is logged about requests: no bodies, tokens, IDs, positions or addresses.

## Storage

`internal/store` is the interface and `internal/store/sqlstore` implements it, for the server and for its tests. `internal/store/storetest` holds the tests of what it promises: every record type, circles and their logs, inbox paging, replay records, invites, stored objects and their listing, sweeps, and transactions that fail or panic halfway.

- SQLite runs in WAL mode, so reads see a snapshot and never wait for a write. One connection writes, and `synchronous=FULL` puts every write on disk before the server acknowledges it. The schema is in `schema/`, one script per version, and `PRAGMA user_version` records where a database is: an older one is upgraded a version at a time, each in a transaction, and one from a newer server is refused, not changed.
- A circle's public state isn't stored. It is replayed from the circle's log, the signed record it comes from, and kept in memory once replayed. A log that no longer verifies is an error, never a state. Its own tests reopen the file, read snapshots while writes land, write from many goroutines at once, and tamper with a stored entry.

## Dependencies

| Module | Version | License | Why |
| --- | --- | --- | --- |
| `github.com/ncruces/go-sqlite3` | v0.37.0 | MIT | The SQLite driver, the first direct dependency. Pure Go, so builds need no C compiler and stay reproducible. SQLite runs compiled to WebAssembly and translated to Go: all its memory is one bounds-checked slice, so a memory bug in SQLite's C can't reach the server's own memory. |
| `github.com/ncruces/go-sqlite3-wasm/v6` | v6.5.35401 | MIT-0; SQLite is public domain | SQLite 3.54.1, translated |
| `github.com/ncruces/julianday` | v1.0.0 | MIT | Date conversions in the driver |
| `golang.org/x/sys` | v0.49.0 | BSD-3-Clause | File locks and shared memory for SQLite's WAL |
| `github.com/coder/websocket` | v1.8.15 | ISC | The stream (API.md §7), the second direct dependency. No dependencies of its own; every method but reading is safe from several goroutines; compression is off unless asked for, which suits a stream of encrypted, padded records. |

`go.sum` pins each one by hash, checked against the Go checksum database; `golang.org/x/text` appears there only because the driver's own tests use it, and isn't built into the server. CI runs `go mod verify` and `govulncheck`.

The share viewer's page carries two JavaScript libraries of its own. They run in the viewer's browser, not in the server, which only serves their files from `internal/api/viewer`. `vendor.py` fetches each package from npm by its pinned version and keeps only the files the page loads, after checking the tarball against the SHA-512 npm publishes for it; CI runs it with `--check`, so a changed file fails the build.

| Package | Version | License | Why |
| --- | --- | --- | --- |
| `maplibre-gl` | 6.20.0 | BSD-3-Clause, with MIT and BSD-3-Clause parts it bundles | Draws the shared position on the map in the browser, in the apps' style, as MapLibre Native does in the apps. The ES module build, so the page needs no inline script. |
| `pmtiles` | 4.5.0 | BSD-3-Clause | Reads tiles from the server's coarse archive by range, which is how the archive is served (API.md §13). |

## Protocol packages

These use the standard library alone.

| Package | What it enforces |
| --- | --- |
| `internal/wire` | The encodings of PROTOCOL.md §2: integers, vectors, strict base64url, API frames, padding (§7.4) |
| `internal/kcrypto` | Cipher suite 0x0001 (§3): labelled hashes, the KDF, strict Ed25519 (§3.3), the X25519 key check and HPKE (§3.5), from `crypto/ed25519`, `crypto/hkdf` and `crypto/hpke` |
| `internal/identity` | Device certificates, identity chains and key bundles (§4); the server's identity document, setup codes, move notices and login signatures (§13) |
| `internal/memberlog` | Log appends in public mode: §6.3 steps 1–9 with the public effects, and the clock check of §6.7 (`bad_time`, with repair mode) |
| `internal/envelope` | The checks of §7.5 before an envelope is stored, including circle coverage, `stale_head` and idempotent posts |
| `internal/watch` | Silence-watch grants (§14.1) |
| `internal/push` | Signed, padded and sealed pushes (§14.2) and the relay signature (§14.4) |

None of them reads a clock: every check that depends on time takes the server's time as an argument, so tests can set it.

A circle's public state holds no list of entry hashes. Envelope checks ask the store where a hash sits in the log (`envelope.Heads`), so appending stays cheap however long a log grows.

## Tests

```sh
go test ./...                                                      # every server-side vector group
KINFOLD_PYTHON=../.venv/bin/python go test ./...                    # plus the differential and end-to-end runs
go test -run '^$' -fuzz '^FuzzApply$' -fuzztime 1m ./internal/memberlog
```

- **Vectors.** Each package checks its groups of `spec/vectors/kinfold-v0.json`: primitives, the RFC 9180 case, the Ed25519 and X25519 edge cases, identities, the main log and all 206 cases in public mode with their public state, every envelope's `server_error` and the repost sequence, watch grants, pushes and the relay signature, the setup code, the server key's fingerprint, moves and login.
- **HPKE.** `crypto/hpke` can't take a fixed ephemeral key, so a sealed push can't be rebuilt byte for byte, which `spec/vectors/README.md` makes optional. Instead the tests check that the Push bytes are exact, that the vectors' sealed pushes open with the standard library, and that pushes sealed here open with the device's key.
- **Clock.** `bad_time` can't be in the vectors. Tests check created_at against an injected clock on both sides of each 10-minute boundary, in normal and repair mode, and the time limits of envelopes and grants to the millisecond.
- **Fuzzing.** Every parser has a native fuzz target: base64url, frames, padding, certificates, bundles, chains, the server's own structures, log entries (with `Apply` on three states), envelopes, watch grants, PMTiles headers and Apple's `.p8` keys.
- **API.** `internal/api` replays the vectors' whole main log through HTTP, each entry from a session of its author's device at its own `created_at`, then posts the vectors' envelopes and checks every inbox. It also tests `bad_time` through the API with the clock injected, sessions and login, rate limits, body limits, API revisions, the unsynchronized clock (no time in any answer or on a stream, nothing swept, no silence alert), repair mode, a removed device's read access, invites with their limits, waiting reads and inviters who leave, and refused requests counting against the limits. `internal/admin` is tested on its own: setup codes, tokens, settings, repair mode, which ends every login when it begins, and operators.
- **End to end.** `internal/e2e` drives a server with two clients built on the Python reference: register from a setup code, create a circle, invite and join, then send an envelope each way and fetch and open it.
- **Push.** Against a fake relay: `Kinfold-Wake: notify` and `locate`, each push's relay signature checked and opened with the device's key from the vectors (type, body, server signature), no push to a device on its stream unless it stops answering, a push tried again after each kind of failure and no longer once the device has what it is about, a dead token dropped and `push_dropped` on the next stream, the silence wake-up and alert, the wake limit refusing the upload, and what a registration may hold, address rules included.
- **Apple.** `internal/apns` against a fake Apple host on TLS and HTTP/2: the path, headers and payload, the token's header, claims and signature checked with the key, a token kept for 40 minutes and made again after it or when Apple calls it stale, every refusal read with its reason and the dead ones marked so, a reason that isn't a plain code left out, nothing sent to a host without HTTP/2, and no error that names the token. `.p8` files of the wrong curve, kind or form are refused. Through the API: an alert for `notify`, a location push for `locate` and a background wake-up for a phone without a location token, each the Apple notification of API.md §12 opened with the device's key from the vectors; a dead token dropped with `push_dropped`; a refusal for the server's key keeping the registration; what an `apns` registration may hold; the `apns` feature in discovery; nothing sent for an environment whose key is gone; and Apple's last answer in the operator's status. `cmd/kinfold` loads keys only under Apple's file names and with a team ID and bundle ID.
- **Web Push.** The encryption against RFC 8291's example, both ways. Against a fake push host on TLS: the headers, the VAPID token (claims and signature), the message opened as a subscription opens it and then with the device's key, `locate` looking like `notify`, a connection per push, and a 410 ending the registration. A host that resolves to a private address at send time gets no connection, and what the log says about a failure names no endpoint or address.
- **Maps.** The header checks against hand-broken archives and `FuzzParseHeader`; the library copying, replacing, removing, refusing and reopening, with what it leaves on disk each time. Over a real listener: the list, whole and resumed downloads, `If-Range` and `If-None-Match`, every other kind of range refused for phones and browsers alike, HEAD, the coarse archive in any range without a session, and a download that finishes on the old file while its region is replaced. `internal/admin` adds and removes regions and the coarse archive.
- **Backups.**
  - A snapshot taken while the store stays open.
  - The archive's contents, opened again.
  - The data directory left clean.
  - Refusals: an existing file and a relative path.
  - Four nights into one folder, keeping three, with the operator's own files and half an archive there.
  - `kinfold restore` in `cmd/kinfold`: the database and keys back with repair mode on, the backup's sessions and login challenges ended, what it prints about the rest, and nothing changed by four kinds of bad archive.
  - Two servers in one test: a second one on the same directory, and a restore under the first, both stop at once and leave its socket and database alone. What a killed backup left in the data directory goes at the next start.
  - The operators' status and the operator's health report, before and after a backup, with a relay that answers and one that's gone.
- **Addresses.** What a per-address limit counts: the connection's address, and behind a named proxy the client's from `X-Forwarded-For`, read from the right; what a client writes there itself, a header from anyone but the proxy, entries with ports or in nonsense; IPv4-mapped and zoned addresses, and IPv6 by /48. Through the API, login challenges straight to the server and through the proxy, and registrations counted by address. `cmd/kinfold` parses `--trusted-proxy` and refuses a prefix that would trust everyone.
- **Settings.** Rate limits set by name, in force at once and kept for the next start, then back to their defaults, with unknown names and bad values refused. Closed ranges on a region for web devices once the operator allows them, never for phones, and the `web_tile_ranges` feature.
- **Operator.** Over the vectors' family: the account list (days only), the circle and its counts, nicknames that devices never see. A device removed on the server has its stream closed at once and its session refused, and its account, still in the circle, stays. `internal/admin` removes an account in no circle with its device and session, and the store tests cover nicknames, the lists, and a version 1 database upgraded with an account and a device in it.
- **One account per device.** A deregistered device's key is refused under another account while a log names it, as a phone, as a recovery device and with a new account, and its own account puts it back. A device that the log gives to one account and the server holds under another gets 404 from every circle endpoint, and no record, push or budget of its own. A device that its own account took out of a family reads its removal, logs out and deregisters itself, and nothing else, on its session and on its stream, in a family of its own founding too, until its account adds it to a family again or registers it anew; a removal posted again to a restored server cuts the device off again when the server holds its author and the account hasn't removed that one, and an add posted again brings no device back. One that the family's admin took out, one that took itself out and an account that left are not held to that. An invite answers only to the inviter's phones in its family. A recovery device deregisters only itself, a silence alert stays inside the watch's circle, and a share link ends with its device.
- **Starting, stopping and the commands.** A stop answers a call that waits and is over in a moment; the server's own certificate over TLS 1.3, and a renewed one read once both its files are there; every command run against a server, and words, flags and settings it has no use for refused with nothing changed.
- **The servers' own error log.** What the server didn't expect is logged once a minute for each call and error, without the addresses, names and URLs that `net`'s errors quote. `internal/httplog` on a real TLS listener: a handshake that fails leaves no line, where the standard logger would name the address, a handler that panics is reported by its stack alone, over HTTP/1 and HTTP/2 and whatever the value's length in lines, and a failure to accept connections is kept.
- **QR codes.** Every version from 1 to 40 at every level, filled to capacity with a fixed mask, matches module for module what [segno](https://github.com/heuer/segno) 1.6.6, an independent pure-Python encoder, drew (`internal/qr/testdata`, made by `segno.py`; segno is used for that alone). So do the version and mask chosen for twelve codes, and every mask's four penalty scores. The byte-mode segment is checked against one worked by hand from the standard, and the finder-like rule line by line. segno pads differently below capacity (an extra zero byte where the terminator ends on a byte boundary, which the standard doesn't ask for), so its codes are compared only at capacity.
- **Search.** Against a fake Photon:
  - what the add-on is sent, and how its GeoJSON becomes names, addresses and positions, with broken entries skipped;
  - who may search, and every field it refuses;
  - an unknown language dropped;
  - an add-on that fails, answers nonsense or too much, or is gone;
  - the per-device limit, and a server without the add-on.
- **Share links.** Making, updating, reading and ending a link, who may do each, the checks on an update, the 5-second and 5-link limits, a waiting viewer, the page's headers and the `share_view` event. `TestViewerScript` runs `viewer/share_test.mjs` and `viewer/mapstyle_test.mjs` under Node when it is installed (CI has it): `share.js` against the vectors' `share_link` group and what it must refuse, and the style the map is given, its circles and zooms. The map's files are served with their types and the page's headers, and nothing else under `/assets/` is.
- **Linking.** The vectors' three exchanges go through the mailbox slot by slot, response signatures included; then the order of slots, one writer per slot, other accounts, bytes the server can tell are wrong, a waiting read, the end of a mailbox, and direction 2's switch and limit. `FuzzLinkMessage` fuzzes the check of the clear parts.
- **Watches.** The vectors' grants, then grants signed in the tests: who may register, renew and end a watch, the silence counted from registration and from the last circle envelope (a direct one doesn't count), the wake-up wait and a single alert, signed for its recipient, `watch_ended` for each reason. When the watched account ends a watch, no grant issued before then brings it back, not even one the watcher held back with a later `not_after`; the server keeps the ending for 35 days, through a new grant, a renewal, the watcher's own delete and the new watch running out, and then forgets it.
- **Stream.** Tests on a real listener, against the WebSocket client of the same library: records waiting and live, cursors shared with the inbox, log frames and the `removed` event, `join_request`, notices, and every way a stream ends (replaced, logged out, deregistered, rate limited, idle, session over, restarting), with the intervals shortened.
- **Posting on the stream.**
  - A post stored and delivered to a recipient's stream at once.
  - Posting twice with the first answer.
  - Every refusal of the upload call, as a result: the sender, the wake, malformed, a bad signature with the circle's `seq` and `head`, another circle, and an unsynchronized clock.
  - A post larger than the WebSocket library's default limit.
  - 429 with `retry_after`.
  - The messages that close the stream with 1008 or 1009.
- **Storage.** See Storage above. A test sweeps a closed circle away through the API's retention, and another holds a circle to its size: the oldest envelope dropped, the newer kept, and the dropped one not stored again when posted twice. Each circle is trimmed on its own, and one at its limit is left alone.
- **Differential run.** `internal/difftest` feeds the same inputs to these packages and to the Python reference (`reference/python`) and compares outcomes, reason codes and the whole public state. Most inputs are entries, envelopes and grants built and signed with the vectors' keys, so that they reach the rules behind the signature checks; accepted entries become states for later inputs. `KINFOLD_DIFF_N` and `KINFOLD_DIFF_SEED` set its size and seed.

CI (`.github/workflows/server.yml`) verifies the modules against `go.sum`, builds, checks formatting, vets, runs the tests with the race detector and the Python reference (so the differential and end-to-end runs are included), fuzzes each target briefly, and runs `staticcheck` and `govulncheck`.
