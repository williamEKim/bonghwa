# CLAUDE.md

Guidance for Claude Code working in this repository.

## Project

Bonghwa: an open-source framework for offline BLE mesh emergency signaling. It lets nearby phones discover each other and relay SOS beacons and short structured messages over multiple hops, with no internet. It is meant to be embeddable in an existing disaster-safety app (for example Korea's 안전디딤돌); if that is not adopted, it is used to build a standalone open-source app.

It is implemented from scratch. Do not copy code from bitchat or any GPL project.

## Maintainer and language

- The maintainer is Will (Dongyeon Kim). Talk to him in Korean.
- Repository content (code, comments, docs, commit messages) is in English.
- When proposing code changes, provide **complete replacement files, not diffs**.
- Do not compliment ideas. Give direct technical assessment, including disagreement and risks.

## Test devices

iPhone 15 Pro (iOS 27.2.1) and Galaxy S24 (Android 17). Two real devices only, so multi-hop behavior is verified in the simulator.

## Hard rules

1. License is Apache-2.0. Record any third-party code in `THIRD_PARTY.md`. No GPL code copied.
2. `core/` is sans-I/O. It never touches BLE, files, network, or clocks. The platform pushes inputs (`handle_pdu`, link events, `handle_timeout(now)`) and pulls outputs (`poll_transmit(link, buf)`, `poll_timeout()`, events). Time is passed in as a `now` argument (monotonic plus wall clock). Randomness, signature verification, and signing are injected through traits.
3. Ship a deterministic in-memory mesh simulator inside core: N nodes; line, grid, and random topologies; packet loss rate; fixed seed. Test multi-hop relay, duplicate suppression, TTL, and flood scenarios. Default communication range assumption: about 20 m.
4. The wire format reserves these fields from the start: `version`, `flags`, `type`, `ttl`, `message_id`, `sender_key_id`, `timestamp`, `signature_len`, `payload_len`. Crypto may be unimplemented, but the fields exist.
5. A build without authentication uses the cargo feature `unauthenticated`. When it is on, a runtime warning is shown. Default is off.
6. The packet parser treats all input as hostile: validate every length field and enforce upper bounds. Include a `cargo-fuzz` target from the first commit.
7. Never hand-roll cryptography. Later phases use `snow` (`Noise_XX_25519_ChaChaPoly_SHA256`) and a vetted signature library.
8. Relay rules: only verified packets are cached and re-sent. The dedup cache has bounded size and TTL. Apply per-peer rate limits and hop limits. SOS type has priority.
9. CI: rustfmt, `clippy -D warnings`, cargo-deny, cargo test, fuzz build. Commits use Conventional Commits.
10. README must state: not a replacement for 119, and do not rely on it for life safety before an external security audit.

## Platform assumptions (from `docs/SPIKE0.md`)

- Practical BLE range with the test phones: about 20 m (25 to 30 m borderline).
- iOS: needs `bluetooth-central` and `bluetooth-peripheral` background modes. Default design does not request Location permission on iOS.
- Android: consider a foreground service.
- Delivery while the app is force-quit by the user on iOS is **not guaranteed**. Do not depend on it. It was observed once with another app, contradicts Apple TN3115, and is verified in Phase 3 with our own app.

## Layout

```
core/       Rust crate: frame codec, relay, simulator
bindings/   UniFFI bindings
android/    Kotlin BLE transport and sample app
ios/        Swift BLE transport and sample app
spec/       Protocol specification and test vectors
docs/       Threat model, spike results, design notes
```

## Phases

- Phase 0: manual BLE feasibility spike. Done (`docs/SPIKE0.md`).
- Phase 1: core crate (frame codec, relay, simulator) plus tests and a fuzz target.
- Phase 2: Noise XX, signatures, key fingerprint verification.
- Phase 3: UniFFI bindings, minimal UI, on-device BLE measurements.

## How to work

For each phase, first present the design (module layout, key traits, wire-format table) and wait for the maintainer's confirmation before implementing. Write `docs/THREAT_MODEL.md` (one page) during Phase 1: attacker model, what is and is not defended, forged SOS, tracking via identifiers, spam, replay.

## Model stack

Main session runs on Opus (planning, judgment, synthesis). Delegate the rest.

### Delegation rules

- Searching, locating symbols, reading unfamiliar code, summarizing how something works: delegate to the `Explore` subagent (Haiku). Do not read many files in the main session.
- Implementing a change that has an approved plan: delegate to the `implementer` subagent (Sonnet). Pass it the plan, the exact files, and acceptance criteria.
- Planning, architecture decisions, debugging unclear failures, reviewing the implementer's result: do these in the main session.

### Workflow

1. Use `Explore` to gather facts about the relevant code.
2. Write the plan in the main session (use plan mode for non-trivial changes) and wait for approval.
3. Hand the approved plan to `implementer`.
4. Review its report and the diff. Run tests yourself before declaring done.

### Notes

- Subagents start with no context: include everything they need in the prompt.
- Do not delegate a decision. Delegate work whose result can be checked.
- Check which model a running subagent uses with `/tasks`.
- Only the main session commits and pushes. Subagents never do.