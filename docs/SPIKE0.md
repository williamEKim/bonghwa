# Spike 0: Cross-platform BLE feasibility

**Purpose:** Check whether BLE mesh chat actually works between an iPhone and a Galaxy phone, before designing around it. This was a manual test with an existing app (bitchat), not with Bonghwa code. Results are an upper-bound reference: platform limits, especially iOS background behavior, apply regardless of the app.

**Date:** 2026-12-09

## Environment

| Item | iPhone | Android |
|---|---|---|
| Device | iPhone 15 Pro | Galaxy S24 |
| OS | iOS 27.2.1 | Android 17 |
| App | bitchat 2.1.3 | bitchat (Play Store version) |
| Start battery | 80% | not recorded |

- Both phones in airplane mode with Bluetooth on, so only BLE was exercised (no internet path).
- Messages were short strings (for example "10m", "20m", "behind the wall"), sent in both directions.
- iPhone permissions during the test: Bluetooth allowed, Location "While Using", Notifications allowed (banner, sound), Background App Refresh ON. Bluetooth and Location were turned off after the test.
- Only two devices were used. No multi-hop testing.

## Results

| ID | Scenario | Result | Latency | Notes |
|---|---|---|---|---|
| A1 | Peer discovery, both foreground, 1 m | OK | ~0 s | |
| A2 | iPhone to Galaxy message | OK | ~0 s | |
| A3 | Galaxy to iPhone message | OK | ~0 s | |
| B1 | 10 m, line of sight | OK | ~0 s | |
| B2 | 20 m, line of sight | OK | ~0 s | |
| B3 | 30 m, line of sight | Unstable | ~0 s | Borderline between about 25 and 30 m |
| B4 | One wall (about 5 m) | OK | ~0 s | |
| C1 | iPhone screen off, app in background, Galaxy sends | OK | 0.5 to 1 s | |
| C2 | Galaxy screen off, app in background, iPhone sends | OK | < 0.5 s | |
| C3 | C1 state, 5 minutes idle, Galaxy sends | OK | < 0.5 s | |
| C4 | iPhone app swiped away (force quit), 5 to 10 s later Galaxy sends | OK | < 0.5 s | See note below |
| D1 | Out of range and back, auto-reconnect | Not tested | | |
| D2 | Battery drain over 30 min | Not tested | | Battery stayed at 80% over about 10 to 15 minutes of use |

**Practical range with these two phones:** about 20 m reliably, 25 to 30 m borderline.

### C4 note (unresolved)

With the app force-quit and the iPhone on the home screen, a notification banner appeared when the Galaxy sent a message, without opening the app. Airplane mode rules out push.

This contradicts Apple's TN3115, which says a user force-quit app is not relaunched by Bluetooth State Restoration (since iOS 26, the only exception is an app using AccessorySetupKit). Possible explanations, none confirmed: the app was not fully terminated, iOS 27 changed the rule, or bitchat uses another mechanism. A repeat test was not done.

## Decisions

- **Guaranteed scope:** foreground, background, and system-terminated states. App-terminated (user force-quit) delivery is **not** guaranteed and must not be relied on. If it is confirmed later it is documented as a bonus only.
- **Assumed range:** about 20 m for simulator topology defaults and relay planning.
- **iOS:** requires the `bluetooth-central` and `bluetooth-peripheral` background modes. Avoid requesting Location permission on iOS by default.
- **Android:** plan for a foreground service.

## Not measured (to do on our own implementation)

- Re-connection after leaving range (D1).
- Battery cost over time (D2).
- Multi-hop relay with 3 or more devices (use the simulator first).
- Long background duration (more than 5 minutes).
- Whether the iPhone mesh works without Location permission.
- App-terminated behavior on iOS 27.2.1 (C4).

## Observations on bitchat's UI (reference only)

- QR-based key verification and a "mark as verified" action already exist.
- The app notifies the peer when a screenshot is taken in a direct message.
- Recently heard public messages are shown for about the last 6 hours.
- A push-to-talk voice feature exists. Bonghwa will not follow this; the emergency profile stays small.
