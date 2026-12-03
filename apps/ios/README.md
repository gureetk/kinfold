# Kinfold for iOS

The iOS app, `ca.gureet.kinfold`, and its two extensions: the walking skeleton, kept minimal, as the Android app is. SwiftUI, on iOS 17 and later, with the shared core as `KinfoldCore.xcframework` and MapLibre Native for the map. License: GPL-3.0-or-later with the app-store permission.

The core holds every rule (`core/`, package `app`): what the phone does with what comes in from the family, the location engine's decisions and what goes up, the stream to the server, and the ways in. This app gives it what only iOS has: storage, the location, the map, notifications and the screens.

## What it does

**Getting in.** The first phone sets up from the server's setup code (`kinfold setup` prints it as a QR code and as text beginning `KFS0`), scanned with the camera or pasted, and founds the family's circle. Every other phone joins with an invite: the inviter chooses an adult or a teen, and their phone shows it as a QR code. For a teen, the inviter first chooses the guardians (themselves to start with) and the day the teen settings end; the teen starts with the default rules. The new phone shows the terms on offer before sending anything (the family's name, the inviter's, and that the person joins as an adult, or as a teen with their guardians, the day the settings end and every rule; invites whose terms are damaged or ended are refused, as on Android), then the safety code, which both phones show. The inviter compares the codes, then taps **Allow** (PROTOCOL.md §9, §11).

**A second phone or tablet, and recovery kits** (§10, §10.4), as on Android. Your family › **Add a phone or tablet** shows a code as a QR code on that screen only, for under two minutes; the new device chooses **Add this phone to my account** and scans it, and both show the same six digits. The first phone says what kind of device is asking, its name and that it will see the family, and adds it after **They match: add it** and the phone's passcode, Face ID or Touch ID (`LAContext`, `.deviceOwnerAuthentication`). **Make a recovery kit**, after the same check, shows the kit once as a QR code with **Print**, which hands the print dialog a page drawn in memory; removing the kit from the device list needs the check too. On a new phone, **Use a recovery kit** scans it, asks the person's name and whether their old phones and tablets are lost, and makes the phone theirs. Link codes and kits are read only by the camera, never typed or pasted (§10.1), and the screens that show them are covered while the app isn't in front, so the app switcher's picture doesn't hold them. iOS has no way to keep a screen out of screenshots.

**A new account key after a loss** (§4.1, `ROTATE_IDENTITY` in §6.4), as on Android. Removing a phone or tablet in Your family offers to replace the account's identity key, which the lost phone still knows; Your family › **Replace your account's key** does it at any time, and after a recovery the new phone offers it before going on. It needs the same check, gives the new key to the person's other phones and tablets, and removes the recovery kit, which holds the old key.

**Sharing.** Core Location's live updates (`CLLocationUpdate.liveUpdates`), kept coming in the background by a `CLBackgroundActivitySession`, with significant-change monitoring as the safety net that starts the app again if iOS ended it. Core Location also watches the family's places (`CLMonitor`, at most 20, the nearest when there are more), each out to the distance at which the core counts a departure, so that crossing one starts the app on time and asks for a fix; the core still decides from the fixes whether the person arrived or left. The core's engine decides what goes up, as on Android, and sends it: a `loc` with the fixes held back as its `prev`, or a heartbeat after 25 minutes without one. One stream to the server stays open while the app runs, and starts again when the phone changes network.

**Live-view requests.** **Refresh** on someone asks their phones for updates for two minutes. A phone answers at most one request a minute from each person, only while sharing, with a fix every 5 seconds, and lists every request under Settings (§8.2).

**Silence watches.** The app asks once whether the family may be told when this phone goes quiet; yes grants each other adult a 60-minute watch, renewed weekly (§14.1). A silence alert from the server is shown as a notification.

**Check-in and SOS** (plan §17, Phase 2), as on Android. **Check In** on the map sends where the phone is now, with an optional note, and wakes the family's phones with a notification (`checkin`, §8.2). **SOS** opens a screen with a button held for three seconds, counting down, that starts nothing if let go. An SOS (`sos`) goes to the whole family at once and keeps location live until the person ends it, an exact update every 15 seconds at most, whatever the precision, sharing or not, and again after a relaunch. The screen says whether the server has the start, and offers the Phone app with 911 filled in (112 outside Canada and the United States; phones treat both as emergency numbers anywhere) and Messages with the last position, to recipients the person picks. Kinfold never calls or texts by itself.

**Alerts.** An SOS or a silence alert is a time-sensitive notification, so a Focus that allows those lets it through; Critical Alerts, which sound through silent mode, wait for Apple's answer on the entitlement. One person's SOS and its end share a notification. Check-ins and a phone falling to 15 % battery without charging notify too, also while the app is in front. The bell lists them all, with pauses and changes in how people share, which don't notify; tapping a notification opens the list. Each person's row shows their battery, an SOS, and whether they share approximately or paused. Settings › **Hide names and places in notifications** makes every notification, the extension's too, say only what happened ("SOS from your family"), for the lock screen, a watch or CarPlay (plan §10); the list keeps everything. iOS hides previews on a locked phone by itself unless the person changed that.

**Share by link** (More › Share by link, spec §12), as on Android. A link for someone without Kinfold, lasting an hour to a day, sent with the share sheet; its key is in the part after `#`. Before a link is made, the screen says what a link trusts: the viewer page comes from the server, which could change it to read the key, and its map shows the server roughly where the person is. The link gets each fix the family gets, as precisely: exact, the 2 km cell while approximate, and nothing new while paused. The screen lists the open links (five at most) with how often each was opened; the first view raises an alert. **End** ends a link at once, and a line on the home screen says while any is open.

**History,** as on Android. Tapping someone's row opens their history a day at a time, back as far as the phone keeps it: the trail and its stays on the map, and the stays (5 minutes or more in one place, or in one approximate cell) and the moves between them, newest first, with their times and distances. It is what this phone received and its own fixes, kept on the phone only, 7 days by default; Settings › History offers 1, 3, 7, 14 or 30. A teen's guardians decide the teen's phone's days, and every phone keeps a teen's positions for at most that many (§5.5 `history_days`). The extensions add to it too: a day file is merged with what is on disk before it is written.

**Teens and guardians** (§5.5, §8.4), as on Android. A teen's home screen says how they share now and until when, and offers **Pause** or **Approximate** only while their rules allow it: a pause a guardian granted, or a window of their schedule. **Share exactly** is always there, and Settings greys out what the rules don't allow now. **Ask your guardians** asks for a pause or approximate location, from now or later, for 15 minutes to a day, with a note; each guardian's phone notifies them and shows the ask on its home screen with **Allow** and **Decline** (with a note). Once allowed, the teen's phone pauses by itself from the start. A teen's row says so, and a guardian's has **Rules**: the pausing and approximate modes, the days of history, after how long a quiet phone alerts the guardians, the schedule (times on chosen days, read in the zone the rules name, whatever the teen's phone says), the pauses granted, each with **End it**, the guardians, and ending the teen settings. A teen sees their rules from **Your rules**, and can end the settings themselves once their date has come. A guardian's phone alerts, time-sensitive, when a teen's phone says it pauses or shares approximately with nothing allowing it, or when it has sent nothing for longer than the rules allow. A teen's phone doesn't ask about silence watches: their guardians' are kept without asking (§14.1).

**Your server** (Settings › Your server), as on Android: its address, whether the phone is connected, and its health for the server's operators, with the `kinfold operator add` command for anyone else. A line at the top of the home screen says when the phone has failed to reach its server for 5 minutes, and why.

**How precisely you share** (Settings): exact; approximate, on PROTOCOL.md §8.3's 2 km grid, at most every 15 minutes and a new cell only after 5 minutes in it; or paused, with heartbeats that say so (§8.4). The family sees the change at once. **Refresh** is offered only on people who share exactly.

**Pushes,** for when iOS has suspended the app or ended it, and its stream with it (API.md §12). Once the phone is set up, the app gets Apple's tokens, one for alerts and, once location is allowed all the time, one for location pushes, and registers them with the server as an `apns` registration. The server's push is sealed to the phone and the same size whatever it holds, so Apple sees only that there was one. Two extensions open it, each in a process of its own, on the app's files, with the core (`IosExtension`):

- the notification extension (`Notifications/`, `ca.gureet.kinfold.notifications`) words the alert: a silence alert names the person from the family's records, as do an SOS, a check-in and a low battery; anything else shows the app's fixed text (`push_fallback`). An SOS or a silence alert is made time-sensitive;
- the location-push extension (`LocationPush/`, `ca.gureet.kinfold.location`) handles what the push holds, a live-view request or the server's wake-up before a silence alert, and answers with one fix if the person shares, or a heartbeat if Core Location gives none in 20 seconds.

Each logs how long it ran and the memory it used (`"e":"extension"`). The envelope sequence number is taken under a lock that the app and both extensions share (`FileStorage.next`, in the core), and the app reads the files again when an extension has changed them. A phone without a location-push token gets a background push instead, which the app handles itself.

**The map** shows each person's latest position, naming the iPhone, iPad or other phone it came from when they have several; a teen's devices each have a dot of their own (plan §5), and the person's row lists each device with its last position, when it was last heard from and its battery. It is drawn by MapLibre from files on the phone only: the world map inside the app and the family's region, downloaded under More › Map of your area, resumed with `Range` and `If-Range` after a break, and kept only once its SHA-256 matches the server's list (API.md §13). The style, glyphs and world map come from `../maps`, copied into the app as `assets/`.

**The log** is the Android app's, written by the core line by line (one JSON object a line, a file per UTC day, 30 days): times, delays, distances, accuracies, states and IDs, never a coordinate, a key, a name or an address. Settings › Export the log hands the files to the share sheet.

## What the phone keeps

In the container of the app group `group.ca.gureet.kinfold`, which only the app and its extensions open, readable after the phone is first unlocked since it started, so that sharing works while it is locked:

- `Library/Application Support/kinfold/`, left out of backups: the core's files (`FileStorage`, in the core). The device's keys (`device`), the epoch secrets (`secrets-…`) and the app's records (`app-family`: names, the family's latest positions, batteries and SOS, the alerts list, this phone's precision and its own SOS), the history (`app-hist-…`, a file per person and day, listed in `app-hist`) and the secrets of open share links (`shares`) are sealed with AES-256-GCM from CryptoKit, under a key in the Keychain that stays on this phone (`kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`), in the app group's access group so that the extensions can use it, bound to each file's name (`Shared/Sealer.swift`). The rest is what the server holds already.
- `Library/Application Support/logs/`: the log, which the app and the extensions write to.

The person's choices (sharing on or off, the answer on watches) are in the app group's settings, which the extensions read. In the app's own container:

- `Library/Application Support/maps/`: the region. It isn't sealed: anyone with a session on the server can download the same file.

## Building

On a Mac with Apple silicon, Xcode 26, JDK 21 and Gradle 9.9.1 on the `PATH`:

```sh
apps/ios/build-core.sh          # KinfoldCore.xcframework, after checking Kotlin/Native's own downloads
cp apps/ios/Config/Local.xcconfig.example apps/ios/Config/Local.xcconfig   # then put your team ID in it
open apps/ios/Kinfold.xcodeproj
```

Choose the iPhone and run the **Kinfold** scheme. The team ID stays out of the repository: git ignores `Local.xcconfig`. Run `build-core.sh` again after the core changes.

With automatic signing, Xcode registers what the entitlements files ask for under your team: the three bundle IDs (`ca.gureet.kinfold`, `.notifications` and `.location`), the app group `group.ca.gureet.kinfold` for all three, Push Notifications, Location Push and Time Sensitive Notifications for the app. If Signing & Capabilities shows the app group unticked for a target, tick it. A build run from Xcode gets Apple's sandbox tokens (`KINFOLD_PUSH_ENVIRONMENT` in `Config/Kinfold.xcconfig`), so the server needs a sandbox key: `kinfold serve … --apple-team TEAM_ID --apple-app ca.gureet.kinfold --apple-sandbox AuthKey_KEYID.p8`. The key stays on the server.

The iOS spike app (`spikes/ios`) is now `ca.gureet.kinfold.spikes`, so both can be on the iPhone.

## Testing

`simulator-test.sh` runs the app in the simulator against a server built from `../../server`, with the spikes' harness as the other member, as `../android/emulator-test.sh` does in an emulator: as the joiner, or as the creator that sets up and lets the harness in. Either way the phone downloads the region the server offers (the world map stands in for one) and draws the map from it, names itself, grants a watch, shares while the simulator walks north, and answers live-view requests in front and then in the background, with another app in front. Then it runs the extensions' core inside the app, on the app's files: the simulator starts an extension only for a push from Apple, which CI can't send. A push that isn't one must be dropped, a fix must go up without taking a sequence number the app took, and the app must read its files again and open its stream once more. Then it checks in, keeps an SOS on for a while, shares approximately and exactly again, reads its own walk back from its history, and makes a share link that the script opens as a viewer would and then ends. Its log must hold no coordinate and no link. The simulator trusts the test server's certificate through its own keychain, so the app under test is the family's own Debug build, which reads its first steps from launch arguments (`Kinfold/TestDriver.swift`, in Debug builds only). CI's `apps` workflow runs it on GitHub's macOS runners, after building the app for iPhones and the simulator.

## Dependencies

| What | Why |
| --- | --- |
| The core, as `KinfoldCore.xcframework` | Every rule of the protocol and the app, shared with Android |
| MapLibre Native for iOS 7.1.0 (BSD-2-Clause), through Swift Package Manager from `maplibre-gl-native-distribution` | Draws the map from PMTiles files on the phone. `Package.resolved` pins the package's commit, whose `Package.swift` pins the binary's SHA-256, which Swift Package Manager checks |

Everything else is Apple's: SwiftUI, Core Location, CryptoKit, the Security framework, AVFoundation and Core Image (QR codes), Network and UserNotifications. The extensions link the app's copy of the core; only the app embeds it.
