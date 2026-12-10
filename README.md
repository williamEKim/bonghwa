# Bonghwa

> Offline BLE mesh for emergency signals. Named after 봉화 (bonghwa), the signal-fire relay of Joseon-era Korea: each tower passes the message to the next.

**한국어 요약:** 인터넷과 통신망이 끊겼을 때 블루투스(BLE)로 근처 기기를 탐지하고, SOS와 짧은 긴급 메시지를 멀티홉으로 중계하는 오픈소스 프레임워크입니다. 안전디딤돌 같은 재난 앱에 임베딩할 수 있는 라이브러리를 목표로 하고, 안 되면 독립 앱으로 배포할 수 있도록 계획 중입니다.

## Status

**Experimental. Pre-alpha. Nothing here is ready for real emergencies.**

- Bonghwa does **not** replace 119, 112, or any official emergency service.
- It has **not** had an external security review. Do not rely on it for safety until it has.
- Messages and presence may be observable by nearby radios. See `docs/THREAT_MODEL.md`.

## Limitations

- **Late SOS delivery is best effort.** An SOS older than 20 minutes is never relayed. A device that holds it hands it, for up to 60 minutes, only to devices that connect to it directly; it reaches someone who arrives later only if they come within range of one of those carrier devices. In the simulator, a rescuer arriving 40 minutes after the SOS got it by 60 minutes in 14 of 20 runs when people were spread out, and never before meeting a carrier (`docs/SIMULATOR.md`, S23).
- Delivery while the app is force-quit on iOS is not guaranteed (`docs/SPIKE0.md`).
- Anyone can send a validly signed fake SOS. A received SOS is a report from a nearby device, not a verified emergency (`docs/THREAT_MODEL.md`).
- Several attacker devices sending spam can delay or block delivery near them; the limits measured so far are in `docs/THREAT_MODEL.md` and `docs/SIMULATOR.md`. In the simulator:
  - If spam reaches a device over the same neighbor as a genuine SOS, that device shows the SOS but may not keep it for later: a device that connects to it after the victim stops sending never gets it (0 of 20 runs with 1, 4, or 5 spam devices). If the spam fills that neighbor's share of the store first, the SOS is refused; with the earlier rule that let new incidents push out old ones, it was pushed out by later spam instead. Either way, nothing on one connection tells a genuine SOS from spam. An SOS stored before the spam started is kept.
  - With 5 spam devices in a 20-device mesh, about 9 % of the devices in reach did not get the SOS within 5 minutes; of those that did, half waited about 9 seconds or more and the slowest 5 % about 3 minutes (the first copies are often lost; a later repeat, sent every 30 s to 2 min, gets through).
  - Sharing is per connection: an attacker with k connections to a device gets k shares of its relay capacity and stored-SOS forwarding, so each extra attacker device delays a genuine SOS further.
- All delivery and latency numbers come from a simulator, not from field tests.

## What it is

A small, embeddable framework (not just an app) that lets nearby phones discover each other and relay short emergency messages over Bluetooth Low Energy, with no internet or cellular network.

Goals:

- Detect nearby devices offline.
- Send SOS beacons and short structured messages.
- Relay through multiple hops with duplicate suppression, TTL, and rate limits.
- Keep the core small, testable without hardware, and fuzzable.

Non-goals (for now):

- General-purpose chat features (reactions, voice, media).
- Replacing any official alert or reporting channel.
- Anonymity guarantees against a global or well-resourced adversary.

## Design at a glance

- **Core in Rust**, sans-I/O: BLE I/O and the clock are injected, so the same logic runs in a deterministic in-memory mesh simulator and on devices.
- **Platform glue in Swift (iOS) and Kotlin (Android)**, bridged with UniFFI.
- **Crypto is not hand-rolled.** The plan is Noise XX via `snow` plus a vetted signature library.
- **Wire format reserves security fields from day one** (version, flags, type, TTL, message ID, sender key ID, timestamp, signature length), so adding crypto later does not break compatibility.

## Repository layout

```
core/       Rust crate: frame codec, relay, simulator
bindings/   UniFFI bindings
android/    Kotlin BLE transport and sample app
ios/        Swift BLE transport and sample app
spec/       Protocol specification and test vectors
docs/       Threat model, spike results, design notes
```

Directories are created as the work reaches them.

## Roadmap

| Phase | Scope | State |
|---|---|---|
| 0 | Manual BLE feasibility spike (iPhone 15 Pro and Galaxy S24, using an existing app) | Done, see `docs/SPIKE0.md` |
| 1 | Core crate: frame codec, relay, deterministic mesh simulator, fuzz target | Implemented and simulated on branch `phase1-fair` (core crate, frame codec, relay, deterministic simulator, fuzz targets); CI workflow written but not yet confirmed on GitHub |
| 2 | Noise XX, signatures, key fingerprint verification | Planned (next, after CI is confirmed) |
| 3 | UniFFI bindings, minimal UI, on-device BLE measurements (including app-terminated behavior) | Planned |

Next steps: confirm CI on GitHub, then start Phase 2. Noise XX and signatures are not implemented yet.

## License

Apache-2.0. See `LICENSE` and `NOTICE`. Code from GPL-licensed projects must not be copied into this repository; protocol ideas may be referenced. See `CONTRIBUTING.md`.
