# Kinfold for Android

The Android app, `ca.gureet.kinfold`: Kotlin, Jetpack Compose with Material 3, on the shared core in `../../core`. It runs on Android 10 and later, without Google Play services. This is the walking skeleton: the real app, kept minimal.

License: GPL-3.0-or-later with the app-store permission in `LICENSES/LicenseRef-Kinfold-AppStore-Exception.txt` (draft).

## What it does

**Getting in.** The first phone sets up from the server's setup code (`kinfold setup` prints it as a QR code and as text beginning `KFS0`): scanned with the app's own camera scanner, or typed. It creates the family's circle, and its person becomes an admin. Every other phone joins with an invite:

1. an admin taps **Invite**, chooses an adult or a teen, and the phone shows the invite as a QR code, good once for 24 hours (PROTOCOL.md §9.1). For a teen, the admin first chooses the guardians (themselves to start with) and the day the teen settings end; the teen starts with the default rules;
2. the new phone scans it and shows the terms on offer before sending anything: the family's name and the inviter's as the invite gives them, and that the person joins as an adult, or as a teen with their guardians, the day the settings end and every rule (§9). Invites whose terms are damaged or ended are refused;
3. both phones show the same 60-digit safety code (§11). The admin compares them and taps **Let them in**, or **Decline**.

Codes come only from the app's scanner or the keyboard, never from a link or another app. Invites are QR codes only until the project has a link origin (§9.1).

**A second phone or tablet** (PROTOCOL.md §10, direction 1). On a phone already in the family, Your family › **Add a phone or tablet** shows a code as a QR code, on that screen only, for under two minutes. The new device chooses **Add this phone to my account** and scans it; then both show the same six digits. The first phone says what kind of device is asking, its name and that it will see the family, and adds it after **They match: add it** and the phone's fingerprint, face or screen lock, which the identity key's vault asks for since the key goes to it. The new device needs no invite and learns its person's name from their other phone.

**Recovery kit** (§10.4). Your family › **Make a recovery kit**, after the same check, makes a kit and shows it once as a QR code, to print through Android's print dialog; making another removes the old one, and removing it in the device list needs the check too. On a new phone, **Use a recovery kit** scans it, asks the person's name and whether their old phones and tablets are lost, and makes the phone theirs, taking the old ones out if so. Everyone in the family is told. Link codes and kits are read only by the camera, never typed or pasted (§10.1), and the screens that show them keep out of screenshots and the recent-apps list.

**A new account key after a loss** (§4.1, `ROTATE_IDENTITY` in §6.4). A lost phone, and a recovery kit, still know the account's identity key, and with it can add a device to the account. Removing a phone or tablet in Your family offers to replace the key at once, and Your family › **Replace your account's key** does it at any time; after a recovery, the new phone offers it before going on. After the same check, the phone makes a new key, appends the link from the old key to every circle, gives the new key to the person's other phones and tablets (`ik`), tells the server (API.md §5) and removes the recovery kit, which holds the old key. The person's safety code changes and the family is told. A rotation cut off half way finishes on the next round, on this phone or another of the person's.

**Sharing** is spike 2's design (`spikes/README.md`), now in the app:

- a foreground service of type `location`, started by the person and again after a reboot or an update, with a notification saying the location is shared;
- Android's own location service: its fused provider on Android 12 and later where the phone has one, GPS and network otherwise. An engine (the core's `Motion`, after plan §9's modes, which the iOS app shares) chooses how often: every 30 seconds while moving; every 10 seconds while driving, uploaded together once a minute (`prev`); nothing while still, with the significant-motion sensor to wake it; every 5 seconds for a live-view request;
- one stream to the server (API.md §7), pinging every 4 minutes, which uploads go over while it is open (HTTPS otherwise). When the phone changes networks, the stream starts again on the new one at once, rather than waiting minutes for a ping to go unanswered on a connection that died quietly;
- a watchdog alarm every 15 minutes that Android delivers in Doze: it sends a heartbeat (`hb`) after 25 minutes without an upload, restarts a stream that has been down for 10 minutes, and starts the service again if it was stopped.

**Live-view requests.** **Refresh** on someone asks their phones for updates every few seconds for two minutes (`sig` with `live_req`, waking an iPhone's location extension where it has no stream). A phone answers at most one request a minute from each person, only while sharing, and lists every request it got under Settings › Who asked for live updates (§8.2).

**Silence watches.** The app asks once whether the family may be told when this phone goes quiet. If the person agrees, it grants each other adult a watch of 60 minutes, for a week at a time and renewed after five days (§14.1); turning it off in Settings ends every watch on the phone at once. A phone that receives a grant registers it, and shows the server's silence alert as a notification.

**Profiles.** The person's name goes to the circle in a `profile`, encrypted like everything else, whenever someone joins and at least every six days (§8.6), with the phone's own name (its maker and model), which the others show for it. A phone takes device names from a profile only for the sender's own phones and tablets. The server never sees a name.

**The map** (`map/`) shows each person's latest position as a dot with their initials, with their name and how long ago beside it, and which phone or tablet it came from when they have several. A teen's devices are never merged (plan §5): each one that has sent a position has a dot of its own, so a phone left somewhere stays on the map and goes grey. The person's row lists each of their devices with its last position, when it was last heard from and its battery. MapLibre Native draws it from files on the phone and nothing else: the world map inside the app (`../maps`), drawn at every zoom so the map is never blank, and the family's region on top of it from zoom 7. The person downloads the region under More › Map of your area: the app lists what the server offers (API.md §13), downloads one region whole, resuming after a break with `Range` and `If-Range`, and keeps it only once its SHA-256 matches the list's. No style, tile or font is fetched while the map is drawn, so no server learns where anyone looks.

**Check-in and SOS** (plan §17, Phase 2). Under the map, **Check in** sends where the phone is now to the whole family, with an optional note, and wakes their phones with a notification (`checkin`, §8.2). **SOS** opens a screen with a button held for three seconds, counting down, that starts nothing if let go. An SOS (`sos`) goes to the whole family at once and keeps the location engine live until the person ends it: an exact update every 15 seconds at most, whatever the precision, sharing or not, kept going by the watchdog and after a reboot. The screen says whether the server has the start, and offers ways that don't need it: the phone's dialer with 911 filled in (112 outside Canada and the United States; phones treat both as emergency numbers anywhere) and a text message to choose recipients for, with the last position. Kinfold never calls or texts by itself.

**Alerts.** An SOS from someone sounds as an alarm on its own notification channel, so it is heard on a phone set to vibrate, and Do Not Disturb lets it through where it lets alarms through (the default); its end replaces it. Check-ins and a phone falling to 15 % battery without charging notify on a quieter channel. **Alerts** at the top lists them all, with pauses and changes in how people share, which don't notify; a badge counts the unseen ones. Every notification carries a version with no name, place or note in it, which the lock screen shows when the phone hides sensitive content there; Settings › **Hide names and places in notifications** makes every notification say only that, on a watch or a car's display too, and keeps the family's name out of the sharing notification (plan §10). The list keeps everything. Each person's row shows their battery, an SOS, and whether they share approximately or paused.

**Share by link** (More › Share by link, spec §12). A link for someone without Kinfold, such as a friend picking the person up, lasting an hour to a day: the phone's share sheet sends its address, whose key is in the part after `#`, so the server never gets it from an honest page. Before a link is made, the screen says what a link trusts: the viewer page comes from the server, which could change it to read the key, and its map shows the server roughly where the person is. The link gets each fix the family gets, as precisely: exact, the 2 km cell while approximate, and nothing new while paused. The screen lists the open links (five at most) with how often each was opened, from the server's count and its `share_view` event; the first view raises an alert. **End** ends a link at once. A card on the home screen says while any link is open.

**History.** Tapping someone's row opens their history, a day at a time back as far as the phone keeps it: the day's trail and its stays on the map, and below it the stays (5 minutes or more in one place, or in one approximate cell) and the moves between them, with their times and distances, newest first. Tapping one moves the map to it. The history is what this phone received and its own fixes, kept on the phone only, for 7 days by default; Settings › History offers 1, 3, 7, 14 or 30. Settings › Units chooses metric (the default) or imperial for every distance and speed the app shows: accuracies, place radii, distances moved, the approximate area's size and a teen's speed alert (plan §11). A teen's guardians decide the teen's phone's days, and every phone keeps a teen's positions for at most that many (§5.5 `history_days`). The server keeps none, so the days when this phone was off, or before it joined, are missing.

**Teens and guardians** (§5.5, §8.4). A teen's home screen says how they share now and until when, and offers **Pause** or **Approximate** only while their rules allow it: a pause a guardian granted, or a window of their schedule. **Share exactly** is always there. **Ask your guardians** asks for a pause or approximate location, from now or later, for 15 minutes to a day, with a note; each guardian's phone notifies them and shows the ask on its home screen with **Allow** and **Decline** (with a note). Once allowed, the teen's phone pauses by itself from the start. A teen's row says so, and a guardian's has **Rules**: the pausing and approximate modes, the days of history, after how long a quiet phone alerts the guardians, the schedule (times on chosen days, read in the zone the rules name, whatever the teen's phone says), the pauses granted, each with **End it**, the guardians, and ending the teen settings. A teen sees their rules from **Your rules**, and can end the settings themselves once their date has come. A guardian's phone alerts when a teen's phone says it pauses or shares approximately with nothing allowing it, or when it has sent nothing for longer than the rules allow.

**Chat** (plan Phase 3). **Chat** at the top, with a count of unread messages, is the family's chat: plain text to everyone in the family, end-to-end encrypted, with a notification on its own channel ("Messages from your family") that opens it. A long press answers a message and quotes it. A message that didn't reach the server says so, with **Try again** and **Delete**. While the chat is open, new messages count as read and don't notify. The phone keeps the last 90 days; links in messages are plain text, never opened or previewed (PROTOCOL.md §8.1).

**Address search** (plan Phase 3). Where the family's server has the search add-on (API.md §13), **Places** offers **Find an address**: the words go to the server, which looks them up, and the dialog says so; the phone's position never goes with them, only the centre of the map region on the phone, so that a street name finds the one nearby. Picking a result makes a place there, named after it. Without the add-on the button isn't shown.

**Safe walk** (plan Phase 3). **More → Safe walk**, or the walk's card on the home screen: the person picks how long (10 to 90 minutes), one of the family's places if they're going to one, and a note, and the family is told with a notification. Until they tap **I'm there**, the phone shares exactly, whatever they chose otherwise, and the location engine never stops, so fixes go up at a moving phone's rate. Past the walk's end, it asks them (on the SOS channel) and shares live until they answer; **10 more minutes** or **30 more minutes** tells the family. Every other phone in the family keeps the walk, and an alarm at its end wakes the phone, which fetches its inbox in case the end is waiting there and then alerts its person, on the SOS channel, that the walker isn't there yet. Android may hold that alarm back by a few minutes in Doze. The screen names anyone whose phone runs a Kinfold too old to follow walks.

**Not there by** (plan Phase 3). Under **Places**, **Add a check**: someone else in the family, one of the family's places, the days and a time on the quarter hour, read in the phone's own zone. An alarm at that time wakes the phone, which fetches its inbox and alerts its person unless the newest word of the last day puts them there: their phone's own arrival at the place, or a position of theirs good enough to tell. If nothing says where they are, as while they're paused, the alert says it can't tell, and why. The check stays on this phone; nobody else is told about it, and it sends nothing. A check set after its time first falls due the next day, and one more than two hours overdue, as after the phone was off, passes without a word.

**Emergency contacts** (plan Phase 3). On the SOS screen, under the button: up to five people outside the family, picked from the phone's contacts (the contacts app hands over the one number picked, so Kinfold needs no contacts permission) or typed in. During an SOS, and on the SOS screen at any time, **Text your emergency contacts where you are** opens the messaging app addressed to all of them with where the phone was last, and **Call …** opens the dialer for each; the person sends or calls. Kinfold never sends them anything itself, and the list stays on the phone, sealed, out of the log.

**Drives** (plan Phase 3). The phone notices a drive from its own fixes: one starts when the location engine goes into its driving mode, after two fixes in a row at 25 km/h or more, and ends five minutes after the last fix that fast; one shorter than 500 m or 2 minutes is dropped. Each fix goes to the core whether it goes up or not. While a drive is under way, and only then, the phone listens to its linear acceleration and gravity sensors, 20 readings a second, for hard braking and quick starts, and ticks each minute so that a drive ends once the fixes stop; it hears the screen being unlocked and locked all the time sharing runs (with no lock screen set, the screen coming on counts), for how long the phone was used while moving. **More → Drives** lists the person's own drives, kept on the phone as long as their history, and those the family shared with them, each person's last 7 days summed up. Tapping one of their own marks it as one they rode in as a passenger, which goes to the family again if its report did, or deletes it from the phone. An adult chooses whether their reports go to the family, and phone use with them; a teen's always go to their guardians, the screen says so, and the teen's phone tells them each time it sends a report, a speeding alert or a phone-use alert, as their rules ask. Those notifications, and a guardian's, open the drives. Untested on a phone in a car.

**How precisely you share** (Settings): exact; approximate, on PROTOCOL.md §8.3's 2 km grid, at most every 15 minutes and a new cell only after 5 minutes in it, with no speed, heading or earlier fixes; or paused, with heartbeats that say so (§8.4). The family sees the change at once. The sharing notification says which, and **Refresh** is offered only on people who share exactly, since their phones don't answer otherwise. **Your schedule**, under it for adults, adds times when the phone pauses or shares approximately by itself: chosen days, from a half hour to a half hour, overnight if the end comes before the start (plan §5). The times are read in the zone they were set in, with **Use** to move them to where the phone is now. A time applies from its start by itself; choosing while it is on overrides it until it next comes round, and the choice above says until when the schedule decides. The family sees only how the phone shares, as with any choice. A teen's rules decide theirs.

**Your server** (Settings › Your server). Its address, whether the phone is connected, and for the server's operators its health (API.md §4): how long it has run, its clock, its free disk and its last backup, with what needs looking at in red (less than 1 GB free, no backup in 36 hours, repair mode). Anyone else sees that only operators see it, and the `kinfold operator add` command, with this phone's account ID, that makes them one. When the phone has failed to reach its server for 5 minutes, a card at the top of the home screen says so and why, from what the server answered: no answer at all (check the phone's connection and the VPN), an answer without service (as while its clock isn't synchronized), a refusal (as after the operator removed the phone), or an app too old for the server, which it says at once. The rule is the core's `Reach`, the same on both apps.

**Sharing health** (plan §17) lists every permission and setting sharing depends on, green or red, with a tap to fix each red one: location on, precise location, location all the time, notifications, no battery optimization for the app, background activity allowed (with a note on Samsung's sleeping apps), sharing on, the connection, battery saver, and whether an SOS can sound in Do Not Disturb.

## What the phone keeps

In the app's private files, which no backup or transfer to a new phone takes (`res/xml/no_backup.xml`):

- the core's storage: the device's keys, the server it trusts, each circle's verified log and epoch secrets, its replay record, its place in the inbox and its sequence number, the secrets of its open share links until they end, and the certificate of the recovery kit if this phone made one (never the kit itself);
- `app-family`: names from profiles, each person's latest position, battery, SOS and how they share, the watches, the live-view requests, the alerts list, this phone's precision and schedule, its own SOS and its number of days of history;
- `app-hist-…`: each person's positions, one file a day, for the days of history; `app-hist` lists them;
- `maps/region.pmtiles`: the downloaded region. It isn't sealed: anyone with a session on the server can download the same file.

The keys, the epoch secrets, the share links' keys (`shares`), `app-family` and the history are sealed with AES-256-GCM under a key in Android's Keystore (StrongBox where the phone has one), bound to each file's name (`store/`). The key can't leave the phone, so a copy of the files is unreadable elsewhere. The rest is what the server holds already.

Inside the device's keys, the account's identity key is sealed once more (PROTOCOL.md §4.1, `store/IdentityKeystore.kt`): RSA-OAEP to a key pair in the Keystore, StrongBox where the phone has one, whose private half works only once the person passes the fingerprint, face or screen lock, for that one operation on Android 11 and later (the system prompt is bound to the cipher), and within 15 seconds on Android 10, whose prompt can't offer the screen lock for one operation. Sealing uses the public half, so a key that arrives from another phone is sealed without asking. The prompt appears when adding a device, making a kit, replacing the key, and joining a family on a phone set up before; nothing else uses the key, so sharing and everything else work with the phone locked. A phone without a screen lock keeps the key like its other keys until it has one, and is refused those steps. Removing the screen lock destroys the Keystore key and with it this phone's copy of the identity key: the phone goes on seeing the family, and another of the person's phones can give it a new key by replacing it.

## The log

JSON lines, a file per UTC day, kept for 30 days, in the format of the harness's log, and exported as one file through the share sheet (Settings › Export the log). Each line has `t`, the phone's trusted time, and `e`. Never a coordinate, a key, a name or an address.

| `e` | What |
| --- | --- |
| `process`, `app`, `exit` | The process starting, the app opened and why, and why Android last ended the process (Android 11 and later) |
| `setup`, `circle`, `join`, `joined`, `invite`, `join_request`, `admitted`, `declined` | Getting in |
| `service`, `sharing`, `restart` | The sharing service and why it started or stopped |
| `connection`, `stream`, `net`, `start_failed` | The connection: the stream's state, its drops and reconnects, and the network |
| `engine`, `motion`, `fix`, `provider` | The location engine's mode, and each fix's age, accuracy, speed and distance moved |
| `upload` | What went up, by stream or HTTPS, and how long it took |
| `position` | A family member's position arriving: its age, how long it was in transit, its accuracy |
| `live_req`, `profile`, `watch`, `silence`, `log` | Live-view requests both ways, profiles, watches, silence alerts, and the circle's log growing |
| `checkin`, `sos`, `alert`, `precision`, `schedule`, `here` | Check-ins and SOS both ways (whether a note came, never the note), alerts listed, the precision chosen or set by a schedule or rules, how many windows the person's schedule has (never their times), and the fix found for a check-in, an SOS or a new share link (its age and accuracy) |
| `search` | An address search: how it went and how many results it found. Never the words |
| `walk`, `deadline` | A safe walk started, given more time, ended, late, or heard from someone (whether it had a place or a note, never which or what); an alarm for a deadline and how late Android delivered it |
| `contacts` | An emergency contact added or removed, and how many there are. Never a name or a number |
| `arrival_check` | A "not there by" check added or removed (its days, never who or where), and each time one falls due, whether the person was there, away or unknown |
| `drive` | A drive started, ended (its distance, minutes, whether it was shared exactly throughout and reported) or dropped; an alert or report sent, heard or discarded; a drive marked or deleted; the motion sensor on or off. Never a position, a place or a speed |
| `chat` | A message sent, received or not sent: its length in characters and whether it answers another. Never its words or who it was to |
| `pause`, `policy`, `tamper`, `quiet` | A teen's asks and their answers (the kind and how long, never the note), rule and guardian changes, tamper alerts and a guardian's own silence alerts |
| `link` | A share link made (how long it lasts, how many are open), opened for the first time, ended here or found ended on the server. Never its address or ID |
| `history` | The days of history chosen, and how many day files were deleted as their days passed. Never a position |
| `add_device`, `recovery` | Adding a phone or tablet to the account, on both phones (the kind of device asking, never its name), and recovery kits made, removed and used (how many circles it opened) |
| `identity` | The account's identity key replaced here, caught up from another of the person's phones (how many circles took it, how many didn't yet, and whether the server still lacks it), or sealed once the phone has a screen lock |
| `keepalive`, `state`, `doze`, `saver`, `screen`, `export` | The phone's state: battery, Doze, power saving, the battery exemption, the standby bucket, background restrictions, the network, and how late the watchdog was |
| `region`, `map` | The region's download (its size and how far it got) and the map: when it is ready to draw, its style loading, and how many features it drew from the world map and from the region at which zoom level |
| `refused`, `failed`, `push_dropped`, `notice` | What went wrong. Error messages lose any URL, host name or IP address in them (`log/EventLog.kt`) |

## Building

JDK 21, Gradle 9.9.1, and an Android SDK with platforms 37.0 (for OkHttp, in the core) and 37.1 (for Compose) and build tools 36.0.0:

```sh
gradle assembleRelease    # build/outputs/apk/release/kinfold-android-release.apk
gradle testDebugUnitTest lintRelease
```

The APK carries MapLibre's native library for arm64 only, which every family phone runs; `-Pkinfold.abis=x86_64` builds one for an emulator instead (a comma-separated list for several). The map files come from `../maps/assets`, stored uncompressed so that MapLibre reads the world map in place.

`gradle/verification-metadata.xml` holds the SHA-256 of every artifact the build uses, the core's included, and Gradle refuses any that doesn't match. It holds the Linux build of aapt2, Android's resource compiler, which CI uses; building on macOS or Windows needs that system's build of it added the same way.

The release build isn't debuggable, so battery and timing are the app's own, and is signed with the build machine's debug key until the project has a key of its own. Android won't update an app signed with another key, so moving to a build from another machine means exporting the log, uninstalling and joining again.

## Installing

Install the APK (allow installing from the app that opens it) and open **Kinfold**. Then set up or join, and on the sharing health screen tap each red line: allow location, then **Allow all the time** in Android's settings, notifications, and no battery optimization. On Samsung phones, also keep Kinfold out of Settings › Battery › Background usage limits.

## Testing

`gradle testDebugUnitTest` runs the storage's tests, sealing included. The rules both apps share, for what comes in from the family and for when and what the phone sends, live in the core (`core/`, package `app`) and are tested there. CI's `apps` workflow runs those and Android Lint, builds the release APK, and runs `emulator-test.sh` in Android 10 and 16 emulators against a server built from `../../server`, with the spikes' harness as the other member. On Android 10 the phone joins the harness's family; on Android 16 it sets up from the setup code, founds the family and lets the harness in. Either way it downloads the map region the server offers (the world map stands in for one) and draws the map from it, names itself, grants a watch and shares while the emulator walks north, checks in, keeps an SOS on for a while, shares approximately and exactly again, shows its own walk in its history, makes a share link that the script opens as a viewer would and then ends, answers live-view requests awake and in deep Doze, and keeps a log without a coordinate or a link in it. Locally, with an emulator running:

```sh
adb reverse tcp:8443 tcp:8443
KINFOLD_TEST_DIR=. KINFOLD_TEST_CMD=./emulator-test.sh KINFOLD_TEST_ROLE=creator ../../core/test-with-server.sh
```

The script builds a test build, `-Pkinfold.cacert=FILE`, which trusts only the test server's certificate and takes its first steps from adb (`ui/TestDriver.kt`); its settings screen says TEST BUILD. A build without that property trusts the system's certificates, and the person does everything on the screen.

## Dependencies

| Dependency | Why |
| --- | --- |
| The shared core, from `../../core` | The protocol, the client layer, OkHttp's transport and Tink's cryptography |
| kotlinx-coroutines-core 1.11.0 | The app's own work; the version the core uses |
| Kotlin Gradle plugin 2.4.21, and its Compose compiler plugin | Compiles the app's Kotlin and its Compose code |
| Android Gradle plugin 9.5.1 (`com.android.application`), with aapt2 and Android Lint | Builds and checks the app. From Google's Maven repository, which the build asks only for Android's own groups |
| Compose BOM 2026.11.01: Compose 1.13.0 and Material 3 1.5.0, with what they bring from AndroidX | The UI |
| activity-compose 1.13.0 | Compose in an Activity, and the launchers that ask for permissions |
| MapLibre Native for Android 13.8.0, its OpenGL ES build (`android-sdk-opengl`, BSD-2-Clause) | Draws the map, on the phone, from PMTiles files. The OpenGL ES build rather than the default, Vulkan, because OpenGL ES runs on every phone Android 10 does and in the emulators CI tests in. It brings MapLibre's GeoJSON and Turf 6.0.1 (Apache-2.0) with Gson 2.10.1, its gestures 0.0.4 (BSD-2-Clause), Timber 5.0.1, and AndroidX fragment 1.8.9 with what it needs. It asks for OkHttp 4.12, and gets the core's 5.x; it would only use it to fetch from the network, which the app's style never asks of it |
| ZXing core 3.5.4 (Apache-2.0, no dependencies of its own) | Draws the invite's QR code and reads codes from the camera's frames, on the phone. The camera itself is Android's own API |
| kotlin-test with JUnit 4, tests only | Runs the tests |
