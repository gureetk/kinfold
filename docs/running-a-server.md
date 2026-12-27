# Running a Kinfold server

A Kinfold family needs a server, run by someone the family chooses: one of them, or a friend. This guide is for that person, the server's operator. It covers putting the server up, getting the first phone in, and keeping it running. [Using Kinfold](using-kinfold.md) is the guide for the family. `server/README.md` has every flag and file in detail.

## What the server knows

The phones encrypt everything for each other, so the server stores and passes on envelopes it can't open. It never sees a location, a name, a place, a chat message or a family's name. It does know:

- the accounts and their devices, by ID and kind (phone, tablet, web browser), and which accounts are in a family together;
- when each device sends something, and how big it is;
- which device asks which for a live update;
- the words of an address search, if you run the search add-on;
- roughly where a share link's map or the family web map looks, from the map tiles it serves.

You see the same through the `kinfold` commands and the web console: IDs, kinds, counts and days, never anything the family shares. Nothing about requests is logged.

## What you need

- A small Linux machine that stays on: a cheap VPS, or a computer at home. The server is one Go program with SQLite. A family uses little CPU and memory; plan for a few GB of disk for maps and backups.
- A domain name for it, such as `kinfold.example.org`, pointed at the machine. The phones reach the server by that name, over HTTPS.
- Ports 80 and 443 open to the internet, for the certificate and the phones. If the family reaches the server only over a VPN, Caddy can get the certificate through your DNS provider instead (see the comment in `server/deploy/Caddyfile`).
- The machine's clock kept in sync (systemd-timesyncd or chrony). While the clock isn't synchronized the server answers no phone, tells nobody the time, and neither deletes what has run out nor alerts about quiet phones. If you install it without Docker, have the server wait for network time when the machine starts: `sudo systemctl enable systemd-time-wait-sync` with systemd-timesyncd, or `chrony-wait` with chrony, where your distribution has it.

## Installing it with Docker Compose

This is the shortest way: the server and Caddy, which gets and renews the certificate.

```sh
git clone https://github.com/gureetk/kinfold.git
cd kinfold/server/deploy/compose
cp env.example .env              # set KINFOLD_DOMAIN to your server's name
docker compose up -d --build
docker compose exec kinfold kinfold status
```

Every `kinfold` command in this guide runs the same way: `docker compose exec kinfold kinfold …`. The server's data and backups are Docker volumes. `docker compose down` stops everything and keeps them. `docker compose down -v` deletes them, and with them the family's server.

To install without Docker, with systemd and Caddy or nginx, follow "Installing it" in `server/README.md`. GitHub can build the server for you, so that the machine needs no Go: see "Built on GitHub" there. The commands are the same, run as the server's user, with `--data /var/lib/kinfold`.

## Letting the family in

1. **Let admins invite people.** A phone joins with a registration token that comes with its invite. The server hands those out only once you allow it:

   ```sh
   kinfold settings --member-tokens on
   ```

   Without it, invites are made but nobody new can join with them: the inviting phone says so under the code, and `kinfold setup` reminds you. You can instead give each new phone a token yourself (`kinfold token create`), but the apps don't take one typed in yet.

   With it on, anyone with an account on your server can found a family and invite people onto it, and each person they bring in can do the same. Each account gets at most 10 tokens a day (`kinfold limits set tokens_per_account N` changes that), so the server can't be filled overnight, but it isn't closed either. If the server is only for your own family, turn member tokens off again once everyone has joined.

2. **Set up the first phone.** `kinfold setup` prints a setup code as a QR code, good for 24 hours. On the first phone, choose **Set up a new family** and scan it. That phone founds the family and can invite everyone else. Run `kinfold setup` again if the code runs out.

3. **Make yourself an operator.** In the app, Settings › **Your server** shows your account ID and the command to run:

   ```sh
   kinfold operator add ACCOUNT_ID
   ```

   The app then shows you the server's health: its clock, free disk and last backup.

## Maps

The apps carry a world map. For streets, give the server your region once, and each phone downloads it whole and draws it itself, so the server never learns where anyone looks. Cut a region from the [Protomaps](https://docs.protomaps.com/basemaps/downloads) build with the [`pmtiles`](https://docs.protomaps.com/pmtiles/cli) command line, which downloads only the part you ask for. Replace `YYYYMMDD` with a build's date, and the box with your region's west, south, east and north edges:

```sh
pmtiles extract https://build.protomaps.com/YYYYMMDD.pmtiles region.pmtiles --bbox=-139.1,48.2,-114.0,60.0
```

A province or a small country is a few hundred MB to a few GB. Then hand it to the server, which copies it in:

```sh
kinfold region add home region.pmtiles --name "British Columbia"
```

With Docker Compose, put the file in the `maps` folder beside `compose.yaml`, which the server's container reads, and give its path there:

```sh
mv region.pmtiles maps/
docker compose exec kinfold kinfold region add home /maps/region.pmtiles --name "British Columbia"
rm maps/region.pmtiles
```

`kinfold region list` shows what the phones are offered. In the app, More › **Map of your area** downloads it.

Share links and the family web map draw from a smaller map of the same area, at most zoom 13, which the server serves in pieces:

```sh
pmtiles extract https://build.protomaps.com/YYYYMMDD.pmtiles coarse.pmtiles --bbox=-139.1,48.2,-114.0,60.0 --maxzoom=13
kinfold coarse set coarse.pmtiles
```

With Docker Compose, the same way: `kinfold coarse set /maps/coarse.pmtiles`.

## Backups

```sh
kinfold backup /var/backups/kinfold --keep 14
```

This writes an archive named after the time, such as `kinfold-2026-11-02-0317.tar`, into that folder, and keeps the newest 14 of them. The archive holds the database and the server's keys, so keep it as safe as the server. It leaves out the maps, which you can make again. Give a file name instead of the folder for a backup of your own, which stays until you delete it.

Back up every night. The systemd install has a cron file for it (`server/deploy/kinfold-backup.cron`). With Docker Compose, put this line in the host's crontab, with the path to your copy of the repository:

```
17 3 * * * cd /path/to/kinfold/server/deploy/compose && docker compose exec -T kinfold kinfold backup /var/backups/kinfold --keep 14
```

The backups then land in the backups volume. Copy them off the machine now and then: `docker compose cp kinfold:/var/backups/kinfold .` fetches the folder.

Nothing sends you a message when backups stop. On an operator's phone, Settings › **Your server** shows it in red when there has been none for 36 hours, so look there now and then, or have cron mail you what fails (`MAILTO=` at the top of the crontab).

To restore, stop the server, put the backup in place, and start it again:

```sh
kinfold restore /var/backups/kinfold/kinfold-2026-11-02-0317.tar     # with the server stopped
```

With Docker Compose:

```sh
docker compose stop kinfold
docker compose run --rm --no-deps kinfold restore /var/backups/kinfold/kinfold-2026-11-02-0317.tar
docker compose start kinfold
```

The server then runs in repair mode for up to three days, so the phones can send again what the backup lacked. The family doesn't need to do anything: every device logs in again by itself, since a restore ends the sessions the backup held.

A backup is the server as it was when you made it, so a restore also brings back what ended afterwards: a device or an account you removed, a registration token that was used or revoked, and invites and share links that were ended, until they run out. If you removed a lost phone on Monday and restore Sunday night's backup on Tuesday, that phone is let in again until you remove it again. A lost phone that its owner removed in the app since the backup is let in again too. The server shuts it out by itself once the family's phones have sent what the backup lacked, if the phone that removed it is one the backup knows. Don't wait for that: remove the lost phone yourself. So after a restore, repeat what you removed since the backup (`kinfold device remove`, `kinfold account remove`, `kinfold token revoke`). One thing you can't repeat for someone: if a person turned off **Silence alerts** since the backup, the family is told again when that phone goes quiet, for up to 35 days. No command ends that for them, so ask them to turn Silence alerts on and off again in Settings. `kinfold restore` prints this reminder when it finishes.

## iPhones and notifications

Android phones keep their own connection to the server while they share their location, and while they don't if their person chose to stay connected; otherwise they look for news about every 15 minutes. iPhones need Apple's push service to be woken when iOS has suspended Kinfold. An App Store build of Kinfold will reach Apple through the project's relay, once it runs. Until then, a family that builds the iPhone app itself, with its own Apple developer account, gives the server its own Apple push key: see "Apple push keys" in `server/README.md`. The `.p8` key stays on your server only. Without either, iPhones still share while Kinfold runs in the background, but alerts reach a suspended iPhone only when it next opens Kinfold.

## Optional parts

- **The family web map** lets people see the family in a browser on a computer, added from their phone. It runs as `kinfold-web map`, on a host name of its own. With Docker Compose, set `KINFOLD_MAP_DOMAIN` and `COMPOSE_PROFILES=map` in `.env`, run `docker compose up -d` again, then `kinfold settings --web-devices on`. Each family's admins then choose whether to allow browsers. See "The family web map" in `server/README.md`.
- **Home Assistant** lets a family's Home Assistant hear whether each person who allows it is at one place, such as home, and nothing more. Turn it on with `kinfold settings --presence-devices on`; each family's admins then choose whether to allow it. An install connects from the family's home network, so the server learns that address, and it learns which arrivals and departures are at that place (PROTOCOL.md §1.2). Messages to an install count against `presence_per_hour`, 60 by default.
- **Address search** lets people find a place by its address. It is a [Photon](https://github.com/komoot/photon) instance you run beside the server, with its request log off; name it in `KINFOLD_SEARCH` (Docker Compose) or `--search`. See "Search" in `server/README.md`.
- **The web console** shows the server's health, accounts and devices, operators, maps, settings and backups in a browser, over an SSH tunnel. See "The web console" in `server/README.md`.

## Keeping it running

- **Health.** `kinfold status` shows the clock, free disk, open connections, pushes and the last backup. The operators' phones show the same in Settings › **Your server**, in red when something needs you: less than 1 GB free, no backup in 36 hours, or repair mode.
- **Updating.** Pull the new version and build again: `git pull`, then `docker compose up -d --build`, or replace the binary with a newer build for systemd. Where the update changed `compose.yaml`, run `docker compose down` first (it keeps the data), since an older Docker Compose goes on with the network it made before. The database is upgraded on start; a newer server's database is never opened by an older one. Back up first. An upgrade that rewrites a table runs in one transaction at start: the upgrade to database version 12 rewrites every stored envelope, which takes about 25 seconds for 1 GB of them and needs free disk of about the size of the envelopes held, while the write-ahead log grows; it shrinks again at the next clean restart.
- **Removing someone.** A family's admins remove people in the app. If a phone is lost and nobody can act in the app, `kinfold accounts` and `kinfold circles` list what the server knows, and `kinfold device remove ID` or `kinfold account remove ID` takes it out. Give devices nicknames only you see with `kinfold device nickname ID NAME`.
- **Rate limits.** The server limits how often each device and each address may call it. `kinfold limits` shows them; raise one with `kinfold limits set NAME N` if a family hits it. If `kinfold` runs in Docker, leave IPv6 on for the containers' network, as `compose.yaml` has it: without it every phone on IPv6 counts as one address, and they use up each other's limits.

## When something's wrong

- **The app says the server failed.** The log says what did: `docker compose logs kinfold`, or `journalctl -u kinfold` with systemd. It names the call and the error, such as a full disk, and nothing about who asked.
- **A phone says it can't reach the server.** Check `https://your.server/healthz` from outside: it answers `{"ok":true}`. If it doesn't, check the machine, the DNS name and the certificate (`docker compose logs caddy`).
- **Every answer is a 503 that says the server's clock isn't synchronized, `/healthz` too.** Turn on time sync on the machine. It is normal for a moment after the machine starts, until network time has set the clock.
- **Nobody can join.** Turn on member tokens (see "Letting the family in").
- **An iPhone hears about alerts late.** See "iPhones and notifications".
