# What was tried before the apps were built

In November 2026, before any feature was built, five risks were tried out in small programs, because each could have changed the design. The programs are gone: what was worth keeping moved into the apps, the core and the tests, and the rest is in the repository's history (last in the commit before the one that added this page). This page keeps the answers, and says what is still open. They were checked in emulators, in simulators and on development machines. **None of it has been measured on a real phone**; [STATUS.md](../STATUS.md) lists what still has to be.

The targets were, and still are:

| Measure | Target |
| --- | --- |
| Battery cost of sharing | Under 5% on a typical day |
| Age of a moving person's position | Under 2 minutes, 95% of the time |
| Place alert delay | Under 60 seconds, 95% of the time |
| SOS delivery with both phones online | Under 10 seconds |
| False silence alerts | Fewer than one per phone per week |

The harness, a family member with no phone (`tools/harness`), can measure the second and the last over days, with `kinfold-harness report`.

## 1. iPhone: can it keep the family's map current from the background?

Tried in the app itself instead of a program of its own. In the simulator the app shares while another app is in front and answers live-view requests there, and CI checks that with every change (`apps/ios/simulator-test.sh`). The design holds as far as a simulator shows: Core Location's live updates in a background activity session, with significant-change monitoring as the safety net, and Apple's pushes for an app that iOS has suspended.

*Still open:* everything that needs a real iPhone, above all how soon iOS suspends the app, how often Apple delivers location pushes, and the battery.

## 2. Android without Google's push, in Doze: does one connection keep a phone reachable?

In an emulator, yes. A foreground service of type location with one WebSocket to the server answered live-view requests and showed alerts awake and in deep Doze, and an alarm every 15 minutes, which Android delivers in Doze too, restarted what had stopped. The service, its location engine, the watchdog and the log became the app's (`apps/android`), whose emulator test still checks deep Doze with every change.

The trial changed one thing: Android 8 and 9 have no TLS 1.3 of their own, and carrying a library for those two versions cost about 3 MB on every phone. **Android 10 is the oldest version supported.**

*Still open:* what manufacturers' own battery managers do to the service, and the battery.

## 3. The core inside the iPhone's extensions: does it fit?

It runs there: the notification service and location push extensions use the same core as the app, in processes of their own, on the app's files. Two things came out of it. The number of a phone's next message is taken under a lock that all three share, and the app reads its files again when an extension has changed them. Each extension logs how long it ran and how much memory it used, so that the log of a real phone answers the question.

*Still open:* the memory on a real iPhone, where iOS ends an extension that uses too much. A simulator starts an extension only for a push from Apple, so CI runs the extensions' code inside the app.

## 4. Map regions from files on the phone: can MapLibre draw one offline?

Yes, on both platforms. The apps carry a world map, download a region whole, check its hash and draw it from the file, and the emulator and simulator tests check that with every change.

## 5. The test vectors on the last crypto stacks: do CryptoKit and browsers agree with the spec?

They do, behind the byte checks of `spec/PROTOCOL.md` §3.3, and only behind them:

| Where | Result | Signatures of the 23 to refuse that it accepts on its own |
| --- | --- | --- |
| CryptoKit, in the iOS simulator | Every vector group passes | 11 (on a Mac, PROTOCOL.md Appendix C) |
| WebKit's WebCrypto, in the iOS simulator | All 5,071 checks pass | 11 |
| Chrome 153's WebCrypto | All 4,989 checks pass | 17 |

Apple's Ed25519 signatures differ each time, in CryptoKit and in WebKit, which the protocol allows. The checks that expected the same bytes twice were changed to verify the new signature instead (`reference/js/README.md`), and CI takes that path as well as the other.

The numbers are those of November 2026, before post-quantum keys were added. Today CI runs the vectors on CryptoKit in the simulator (`core/`), on Android, on the JVM, and in Node for the browsers' side.

*Still open:* Firefox, and Safari on a real iPhone or Mac. The web map in Safari is on the list in STATUS.md.
