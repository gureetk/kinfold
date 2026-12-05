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
- **Signing.** Release keys for Android and the Apple developer account's certificates and profiles.
- **Testing on real phones.** Above all: sharing in the background over a day, arrivals, drives and crash detection in a car, notifications when the app has been closed, the widget and what it shows on a locked phone, and that a teen's guardian is told within a minute when the teen's phone has Location turned off in the system settings or sharing turned off in the app.
- **Legal review** of the app-store permission in `LICENSES/LicenseRef-Kinfold-AppStore-Exception.txt`, which is a draft.

### Not built yet

- **The Home Assistant integration.** The protocol, the server and both apps are ready for it. The integration itself has to link in direction 2, follow the log in public mode, open its own envelopes, check senders and renew its key. Whether it runs the Kotlin core's JVM build beside Home Assistant or a small Python client is still open.
- **Translations.** The apps are in English only for now. Punjabi and a few other languages come once the English has been tested on real phones.
- **Phase 6** is under way. The fixes from the internal security review of the core, the server and the apps are in. Post-quantum keys (X-Wing), on by default, and the protocol fixes from that review come next. The outside audit waits for the maintainer.
