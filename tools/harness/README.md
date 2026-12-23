# The harness: a family member with no phone

A member of a test circle that runs on a computer. The apps' emulator and simulator tests use it as the other phone in the family (`../../apps/android/emulator-test.sh`, `../../apps/ios/simulator-test.sh`). It can also run for days beside real phones and measure what reaches it. It is for testing, and none of it is an app feature, but the project's rules hold: no coordinates, keys or addresses in any log; every dependency justified, pinned and verified.

It is built on the core's client layer, like the apps, and talks to the server only by HTTPS. It:

- sets itself up from a setup code (`kinfold setup` on the server) and creates the test circle, or joins a phone's circle with the phone's invite;
- prints invite codes for the phones, and lets in whoever uses them;
- registers the silence watches the phones grant it (PROTOCOL.md §14.1), and logs every silence alert the server sends;
- asks each phone for a live update with `locate` (a `sig` with `live_req`, API.md §7), and sends the circle an alert with `notify`, on a schedule;
- logs what comes back: how old each position is when it arrives, how far the phone moved since the last one, how long each phone took to answer a live-view request, when each phone showed an alert (for one that answers with an `alert_ack`, which the harness's own test does and the apps don't), and whether each phone was moving, once a minute.

Positions stay in the harness's memory. Its logs, JSON lines in `logs/` under its data directory, hold times, delays, distances and device IDs, and never a position. Its keys, in the same directory, can read the test circle: keep the directory private, and delete it when the tests are over.

The harness registers as a phone, since it stands in for a family member's phone.

License: GPL-3.0-or-later with the app-store permission in `LICENSES/LicenseRef-Kinfold-AppStore-Exception.txt`, as for `apps/`.

## Running it

One Gradle build, which builds the shared core from `../../core`, so the harness always runs the core of its own commit. `gradle/verification-metadata.xml` holds the SHA-256 of every artifact the build uses, the core's among them. It needs what the core needs: JDK 21, Gradle 9.9.1 and an Android SDK with platform 37.0.

```sh
gradle installDist                                # here: build/install/kinfold-harness
kinfold-harness setup KFS0…                       # once: the setup code from kinfold setup
kinfold-harness join KFI0…                        # or once: join a phone's circle with its invite
kinfold-harness invite                            # for each phone: an invite code, to make a QR code of
kinfold-harness run                               # for as long as the test runs
kinfold-harness status                            # the circle's devices, its watches and the open invites
kinfold-harness report --since 7d                 # the logs, summed up against the targets
```

The targets are in [`docs/early-experiments.md`](../../docs/early-experiments.md). For the phones, the harness can measure two of them: how old a moving person's position is, and false silence alerts.

`invite` and `status` work beside a running `run`, which alone writes the circle's log; `invite --wait` lets the phone in itself, so use it only while `run` is stopped. `join` waits up to `--timeout` (10 minutes) for the phone to let the harness in. Every command takes `--data DIR` (default `./harness-data`). `run` takes `--locate-every 30m`, `--alert-every 3h`, `--alert evt|sos` and `--ping 60s`; `0` turns a schedule off. The server limits `locate` to 6 an hour for each sender and recipient (API.md §3). Invites carry a registration token only when the server's operator has run `kinfold settings --member-tokens on`.

The natural place for a long run is the server's own machine, which is always on; it needs Java 21 and outbound HTTPS to the server. As a systemd service, with the installed files in `/opt/kinfold-harness` and its data in `/var/lib/kinfold-harness`, owned by a user of its own:

```ini
[Unit]
Description=Kinfold test harness
After=network-online.target
Wants=network-online.target

[Service]
User=kinfold-harness
ExecStart=/opt/kinfold-harness/bin/kinfold-harness run --data /var/lib/kinfold-harness --quiet
Restart=always
RestartSec=10
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ReadWritePaths=/var/lib/kinfold-harness

[Install]
WantedBy=multi-user.target
```

## Testing it

From `core/`, against a server built from `../server` and started on 127.0.0.1:

```sh
KINFOLD_TEST_DIR=../tools/harness KINFOLD_TEST_TASKS=test ./test-with-server.sh
```

`HarnessTest` has a phone join through the harness's invite, grant it a watch, name itself, move, and answer a live-view request and an alert, then checks that the log holds all of it and no position. CI runs it in the `client` workflow.

## Dependencies

| Dependency | Why |
| --- | --- |
| The shared core, from `../../core` | The client layer, OkHttp's transport on Android, and the platform's cryptography (Tink) |
| kotlinx-coroutines-core 1.11.0 | The harness's loops; the version the core uses |
| Kotlin Gradle plugin 2.4.21 (JVM) | Builds the harness |
| kotlin-test, tests only | Runs the tests |
