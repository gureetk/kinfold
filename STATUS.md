# Status

Kinfold is in development and not released. This page says what is built, what has been tried and where, and what is left, including the parts that only the maintainer can do. The [README](README.md) has the short version; the guides say how each part works.

## Built

- **Protocol and API.** `spec/PROTOCOL.md` and `spec/API.md` (draft 0.3), with test vectors that the Python reference, the JavaScript reference and the Go checker all pass, in CI.
- **Server.** The Go server and `kinfold-web` (the operator's console and the family web map), installed with systemd or Docker Compose.
- **Apps.** Android and iOS, on the shared Kotlin core:
  - getting in: setting up, invites, adding phones, tablets, web browsers and Home Assistant, recovery kits;
  - sharing, with exact, approximate and paused, and an adult's own schedule;
  - the map drawn on the phone from downloaded regions, history and timelines;
  - places and arrivals, "not there by" checks;
  - check-in and asking someone to check in, SOS, emergency contacts, safe walks, drives, crash detection;
  - teens and guardians, with rules, pauses and asks;
  - chat, share links, the home-screen widget;
  - deleting an account and saving its data;
  - TalkBack and VoiceOver;
  - Home Assistant presence, on the phones' side.

## Tried, and where

- The core's tests run on the JVM against a real server, and on Android emulators and the iOS simulator, in CI.
- The apps have been run in emulators and the simulator only. Nothing has been tried on a real phone, and drives and crash detection haven't been tried in a car.
- Nothing has been audited.

## Left to do

### Needs the maintainer

- **Store releases.** Google Play and the App Store: listings, screenshots, privacy forms, review.
- **Apple.** The Critical Alerts entitlement, which waits for Apple's answer, and for an App Store build the Location Push entitlement, which Apple grants on request. An App Store build reaches Apple's push service through the project's relay, which has to be run with the project's own APNs key. That key never goes in the repository, CI or the docs.
- **Signing.** The Android release key, in the repository's secrets (`apps/android/README.md`), and the Apple developer account's certificates and profiles, which Xcode makes. TestFlight's steps are in `apps/ios/README.md`.
- **Testing on real phones.** Above all: sharing in the background over a day, arrivals, drives and crash detection in a car, notifications when the app has been closed, an SOS on a phone that doesn't share, both staying connected and not, the widget and what it shows on a locked phone, that a teen's guardian is told within a minute when the teen's phone has Location turned off in the system settings or sharing turned off in the app, and that a phone without a screen lock is asked to set one before it can set up or join. Also, with a test server, a family where the server hides an entry from one phone, or is restored from a backup and takes a new entry in place of one it lost: that phone should stop sending and show the red card. Post-quantum keys need an iPhone on iOS 26 and one on iOS 17 or 18, an Android 17 phone and an older one, and the web map in Chrome and in Safari: that Settings shows each phone's state, that a family requires post-quantum encryption once every device has it, and that letting in an older phone shows the warning first, as does letting older devices in, after which a member who isn't an admin can add one for at least a day, and that an admin's **Require it again now** ends that day.
- **Legal review** of the app-store permission in `LICENSES/LicenseRef-Kinfold-AppStore-Exception.txt`, which is a draft.

### Not built yet

- **Push on Android, and the relay.** The server can already send Web Push to a UnifiedPush distributor and pushes through a relay (`spec/API.md` §12 and §14). The Android app doesn't use a distributor yet: it keeps its own connection while it shares or its person chose to stay connected, and otherwise looks for news about every 15 minutes. The relay for App Store iPhones isn't written yet.
- **The Home Assistant integration.** The protocol, the server and both apps are ready for it. The integration itself has to link in direction 2, follow the log in public mode, open its own envelopes, check senders and renew its key. Whether it runs the Kotlin core's JVM build beside Home Assistant or a small Python client is still open.
- **Translations.** The apps are in English only for now. Punjabi and a few other languages come once the English has been tested on real phones.
- **The outside audit** waits for the maintainer. What the project could do before it is done. The fixes from the internal security review of the core, the server and the apps are in, and so are the protocol fixes from that review: a signed server time, guardians' check for positions, a screen lock to set up, the recovery kit's print warning, the web map's blocks of tiles, and repair mode taking only lost entries. Post-quantum keys (X-Wing) are on by default in the protocol, the server, the core, both apps and the web map: a phone, or a browser with X-Wing (Chrome and Edge 155 and later), uses them once it passes the self-test, and a family requires them once every device has them. A member who isn't an admin, or a recovery kit, can add a device without X-Wing to a family that requires it once an admin lets older devices in, after a warning; admins' phones don't require it again within the day that follows, or while such a device stays, and an admin can end that day sooner.
