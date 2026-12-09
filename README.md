# Bonghwa

> Offline BLE mesh for emergency signals. Named after 봉화 (bonghwa), the signal-fire relay of Joseon-era Korea: each tower passes the message to the next.

**한국어 요약:** 인터넷과 통신망이 끊겼을 때 블루투스(BLE)로 근처 기기를 탐지하고, SOS와 짧은 긴급 메시지를 멀티홉으로 중계하는 오픈소스 프레임워크입니다. 안전디딤돌 같은 재난 앱에 임베딩할 수 있는 라이브러리를 목표로 하고, 안 되면 독립 앱으로 만듭니다.

## Status

**Experimental. Pre-alpha. Nothing here is ready for real emergencies.**

- Bonghwa does **not** replace 119, 112, or any official emergency service.
- It has **not** had an external security review. Do not rely on it for safety until it has.
- Messages and presence may be observable by nearby radios. See `docs/THREAT_MODEL.md` once it exists.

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
| 1 | Core crate: frame codec, relay, deterministic mesh simulator, fuzz target | Next |
| 2 | Noise XX, signatures, key fingerprint verification | Planned |
| 3 | UniFFI bindings, minimal UI, on-device BLE measurements (including app-terminated behavior) | Planned |

## License

Apache-2.0. See `LICENSE` and `NOTICE`. Code from GPL-licensed projects must not be copied into this repository; protocol ideas may be referenced. See `CONTRIBUTING.md`.
