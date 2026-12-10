# Phase 1 Design: core crate, relay, simulator

**Status:** Confirmed by the maintainer with the decisions in section 0. Implementation proceeds in three steps (section 11).
**Inputs:** `CLAUDE.md` (hard rules), `docs/SPIKE0.md` (platform assumptions).
**Related:** `spec/WIRE_FORMAT.md` (wire format v1), `docs/THREAT_MODEL.md`, `docs/INTEGRATION.md`.

Values marked *(tunable)* are starting points to be adjusted from simulator results, not commitments.

---

## 0. Decision log

| ID | Decision | Section |
|---|---|---|
| Q1 | Poll-based transport. Time is passed as a `now` argument instead of a `Clock` trait (proposed in 2, maintainer to confirm). CLAUDE.md rule 2 reworded. | 2 |
| Q2 | No `Verifier` in the default build. Test verifier is `InsecureTestVerifier`, compiled only under `cfg(any(test, feature = "sim"))`. CI checks it is absent from release builds. | 2, 7 |
| Q3 | Public key carried in the frame. Required for `SOS`, `SOS_CANCEL`, `ACK/RESPONDER`. Optional for `STATUS`, `HELLO`, `ACK/HEARD`. | 3 |
| Q4 | Keys rotate periodically. The key that signed an active SOS is kept until the SOS ends; rotation happens after. `SOS_CANCEL` and `ACK` reference the SOS by `(sender_key_id, incident_id)`. | 4.3 |
| Q5 | Timestamp hard window is strictly smaller than the dedup TTL. Expiry uses the local monotonic clock. An extended replay filter is proposed but not adopted (Q16). | 5.3 |
| Q6 | `message_id` 8 bytes (as recommended). | 3 |
| Q7 | Counter-based suppression with jitter. | 5.1 |
| Q8 | In the `unauthenticated` build, `SOS_CANCEL` is shown but does not stop relaying or storing the SOS. | 5.5 |
| Q9 | STATUS free text up to 120 bytes. UTF-8. Rejected at decode (and by `Text::new`): `Cc` control characters, U+2028, U+2029, and every `Cf` format character (Unicode 16.0, plus the whole tag block), bidi controls included; U+200D ZERO WIDTH JOINER is the only `Cf` character allowed. UI must not auto-link URLs. | 3, `docs/INTEGRATION.md` |
| Q10 | Drop unknown types; flags split into critical and ignorable. | 3 |
| Q11 | Fuzz build on every push; 60 s smoke run per target on `main`. | 7 |
| Q12 | `std` core. | 1 |
| Q13 | Automatic link-local `ACK/HEARD`. | 4 |
| Q14 | SOS TTL 8 / 12, revisit after sim. | 4 |
| Q15 | Own SplitMix64 PRNG for the simulator. | 6 |

---

## 1. Module layout

Cargo workspace at the repository root. Phase 1 has one member, `core` (crate name `bonghwa-core`). `bindings/` joins in Phase 3.

```
Cargo.toml                  workspace
deny.toml                   cargo-deny: licenses (no GPL), advisories, bans, sources
.github/workflows/ci.yml    fmt, clippy -D warnings, deny, test, fuzz build, release check
scripts/                    CI helper scripts
core/
  Cargo.toml                features: default = [], unauthenticated, sim
  src/
    lib.rs                  #![forbid(unsafe_code)], re-exports, build_info()
    limits.rs               protocol constants from the spec (not configurable)
    error.rs                DecodeError, EncodeError, FragError, ReassemblyError
    ids.rs                  MessageId, KeyId, PublicKey
    time.rs                 Instant (monotonic ms), UnixSeconds, Now
    wire/
      reader.rs             bounds-checked cursor (no indexing, checked arithmetic)
      link.rs               link PDU header codec
      header.rs             frame header, flags, message types
      payload.rs            Hello, Sos, SosCancel, Status, Ack, Location codecs
      frame.rs              Frame codec, canonical encode, signed_region()
    frag/
      fragmenter.rs         frame -> link PDUs for a given max_write_len
      reassembler.rs        per-link, in-order, bounded, timed
    --- step 2 ---
    config.rs               Config with defaults
    rng.rs                  RandomSource trait; SplitMix64 (non-cryptographic, sim and tests)
    auth.rs                 Verifier, Signer traits; AcceptAll, NullSigner (unauthenticated);
                            InsecureTestVerifier, InsecureTestSigner (cfg(any(test, feature = "sim")))
    events.rs               EventQueue: bounded pending AppEvents, drop order, DroppedEvents
    dedup.rs                partitioned, bounded, expiring duplicate cache
    ratelimit.rs            TokenBucket, KeyedLimiter (bounded LRU map of buckets)
    peers.rs                PeerTable: link state, buckets, reassembler, counters; LinkRole;
                            MAX_LINKS_PER_KEY
    queue.rs                per-link outbound queue: 4 priority classes, flows, DRR,
                            shared frame storage (5.6)
    sos.rs                  SosStore: latest SOS per incident, supersede, store-and-forward
    relay.rs                relay policy helpers: max TTL, priority, dedup partition,
                            signed-region digest, freshness check
    node.rs                 Node: the public sans-I/O API, receive pipeline, relay
                            scheduler, transmit pacing, own messages, timers
    --- step 3 ---
    sim/                    (feature sim) simulator, see section 6
      mod.rs                Sim, link model, scripted events, trace hash
      topology.rs           in-range graphs: line, ring, grid, complete, random_degree
      adversary.rs          Adversary trait and endpoints (Spammer, Relayer, Forger, Garbage)
  tests/                    integration tests (sim scenarios require feature sim)
  fuzz/                     cargo-fuzz crate, see section 7
spec/test-vectors/          JSON vectors, checked by core/tests/vectors.rs
```

Dependencies (Phase 1):

| Crate | Where | License | Why |
|---|---|---|---|
| `sha2` | core | MIT/Apache-2.0 | `sender_key_id` = truncated SHA-256 of the public key (checked at decode); dedup digest |
| `proptest` | dev | MIT/Apache-2.0 | Round-trip and no-panic properties |
| `serde_json` | dev | MIT/Apache-2.0 | Reading and regenerating test vectors |
| `libfuzzer-sys`, `arbitrary` | fuzz | MIT/Apache-2.0 / MIT/Apache-2.0 | cargo-fuzz |

**MSRV: Rust 1.88** (`rust-version` in the workspace `Cargo.toml`, checked by the CI `msrv` job). Dependencies use caret requirements, not exact pins; `Cargo.lock` records the resolved versions, and the MSRV-aware resolver picks the newest versions that support 1.88.

No async runtime, no logging framework, no I/O crates in `core`. The simulator PRNG is our own SplitMix64 (non-cryptographic, documented as such) so traces stay stable across dependency upgrades. It is not used for anything security-relevant.

Parser modules (`wire`, `frag`) deny `clippy::indexing_slicing`, `clippy::unwrap_used`, `clippy::expect_used`, `clippy::panic`, `clippy::arithmetic_side_effects`. They use `get()`, checked arithmetic, and the `Reader` cursor only.

---

## 2. Core/platform boundary

### What each side owns

| Platform (Swift/Kotlin, Phase 3) | Core (Rust) |
|---|---|
| Scanning, advertising, GATT server/client | All bytes: link PDUs, frames, payloads |
| Connection policy: whom to connect, how many | Accept/reject a link (`link_up` may refuse) |
| MTU negotiation, reports `max_write_len` | Fragmentation and reassembly |
| Assigns `LinkId`, never reuses one while up | Peer table keyed by `LinkId` |
| Reads the clocks and passes `now` into every call | All protocol timing decisions |
| Schedules a wakeup at `poll_timeout()` and calls `handle_timeout(now)` | Timer bookkeeping |
| CSPRNG (via `RandomSource`), key storage, signing (Phase 2, via `Signer`) | Dedup, rate limits, relay, SOS store, rotation policy |
| Background modes, foreground service, permissions | Nothing OS-specific |
| UI, including the insecure-build warning | Emits the warning as an event |

### Time: `now` argument instead of a `Clock` trait (Q1)

Maintainer asked for an assessment. **Recommendation: pass time as an argument.**

```rust
#[derive(Clone, Copy)]
pub struct Now {
    /// Monotonic milliseconds since an arbitrary origin. Used for every timer and expiry.
    pub mono: Instant,
    /// Unix seconds from the device wall clock. May be wrong offline.
    /// Used only to fill and check the frame `timestamp` field.
    pub unix: UnixSeconds,
}
```

For:
- No hidden reads. Each call's result depends only on its arguments and state, so a recorded input sequence replays exactly (simulator, fuzzing, bug reports).
- The simulator needs no shared `Rc<Cell<_>>` clock, and fuzz targets drive time directly as an input.
- One fewer generic parameter on `Node`, which simplifies the UniFFI surface in Phase 3.
- Matches established sans-I/O designs (QUIC stacks such as `quinn-proto` take `now` as an argument).

Against, and how they are handled:
- Every entry point carries `now`. Acceptable; it is one `Copy` value.
- The platform can pass non-monotonic values. Core keeps the highest `mono` seen and uses `max(last, now.mono)`, counting regressions in stats. It never panics or rewinds timers.
- A backward jump of the receiver's wall clock weakens the replay bound in 5.3. Core does not try to correct wall time; this is listed as a risk (R14).

`RandomSource`, `Verifier`, and `Signer` stay as traits because they are capabilities, not values.

### API sketch

```rust
pub trait RandomSource { fn fill(&mut self, dest: &mut [u8]); }

pub enum Verdict { Valid, Invalid }
pub trait Verifier {
    fn verify(&self, frame: &Frame, signed_region: &[u8]) -> Verdict;
    fn authenticates(&self) -> bool { true } // false: InsecureBuild event, SOS_CANCEL not honored (Q8)
}

pub trait Signer {
    fn public_key(&self) -> PublicKey;          // KeyId derived by core
    fn signature_len(&self) -> usize;           // 0 or 64
    fn sign(&self, signed_region: &[u8], out: &mut [u8]) -> Result<(), SignError>;
    fn rotate(&mut self, rng: &mut dyn RandomSource) -> Result<(), SignError>; // core decides when
}

impl<R: RandomSource, V: Verifier, S: Signer> Node<R, V, S> {
    pub fn new(config: Config, now: Now, rng: R, verifier: V, signer: S) -> Result<Self, NodeError>;
        // NodeError::Config if Config::validate fails, NodeError::Sign if the initial rotation fails

    pub fn link_up(&mut self, now: Now, link: LinkId, max_write_len: u16, role: LinkRole) -> Result<(), LinkRejected>;
    pub fn link_down(&mut self, now: Now, link: LinkId);
    pub fn handle_pdu(&mut self, now: Now, link: LinkId, pdu: &[u8]);
    pub fn handle_timeout(&mut self, now: Now);

    pub fn poll_transmit(&mut self, now: Now, link: LinkId, buf: &mut [u8]) -> Option<usize>;
    pub fn poll_action(&mut self) -> Option<Action>;   // LinkReady(link), Disconnect(link)
    pub fn poll_event(&mut self) -> Option<AppEvent>;
    pub fn poll_timeout(&self) -> Option<Instant>;     // monotonic deadline

    pub fn send_sos(&mut self, now: Now, sos: SosRequest) -> Result<IncidentId, SendError>;
    pub fn update_sos(&mut self, sos: SosRequest) -> Result<(), SendError>; // contents of later beacons
    pub fn cancel_sos(&mut self, now: Now, reason: CancelReason) -> Result<(), SendError>;
    pub fn send_status(&mut self, now: Now, status: StatusRequest) -> Result<MessageId, SendError>;
    pub fn send_responder_ack(&mut self, now: Now, to: SosRef) -> Result<MessageId, SendError>;

    // Read-only accessors (stats, sizes, occupancy, stored SOS, peer key and stats) are omitted here;
    // see `core/src/node.rs`.
}
```

Pulling per link gives backpressure: iOS (`canSendWriteWithoutResponse`, `peripheralManagerIsReady`) and Android (write and notification callbacks) both signal readiness per connection. `Node` is single-threaded and `!Sync`; the platform calls it from one serial queue.

### Feature flags and the test verifier (Q2)

| Feature / cfg | Effect |
|---|---|
| default | No `Verifier` implementation is shipped. A `Node` cannot be built without supplying one. |
| `unauthenticated` | Exposes `AcceptAll` verifier and `NullSigner`. `build_info().authenticated == false`. `Node::new` queues `AppEvent::InsecureBuild` as the first event; the platform must show it (rule 5). |
| `cfg(any(test, feature = "sim"))` | `InsecureTestVerifier` and `InsecureTestSigner` (fake 64-byte tags derived from a fixed secret, section 6). Also the `sim` module when `feature = "sim"`. |

CI release check (`scripts/check-release-artifacts.sh`):
1. Build `bonghwa-core` in release mode with default features and with `unauthenticated`.
2. Fail if the `.rlib` defines a symbol (`nm --defined-only`) whose path contains `InsecureTestVerifier` or `InsecureTestSigner`, or if it contains the fixed test secret string. A plain name search on the `.rlib` is not used: rustc records the names of cfg-stripped items in rlib metadata (for "item is gated behind feature" diagnostics), so names appear even in builds without the code. The script also checks that `nm` sees the crate's own symbols.
3. Fail if any shipping crate (`SHIP_CRATES` in the script; currently `bonghwa-core`) resolves `bonghwa-core` with feature `sim` over normal and build edges (`cargo tree -e normal,build,features`; dev edges are excluded because tests legitimately enable `sim`).
4. Positive control (`--self-test`, separate CI step): run the same check with `--features sim` added, which deliberately compiles the test verifier in. The step succeeds only if the check fails and each of the three signals (symbols, secret, features) fired on its own.
5. **Phase 3 TODO:** add the UniFFI bindings crate to `SHIP_CRATES`, and run signals 1 and 2 on the produced `cdylib`/`staticlib` as well as the rlib. After LTO and stripping, symbol names may be gone, so signal 2 (the secret string) may be the only one left; the self-test must then be run on a stripped artifact too.

Integration tests in `core/tests/` are not `cfg(test)` for the library, so tests that need the test verifier declare `required-features = ["sim"]`.

---

## 3. Wire format

Full tables in `spec/WIRE_FORMAT.md`. Summary:

**Link PDU:** `link_kind u8 | frag_id u8 | frag_index u8 | frag_count u8 | data`. 4 bytes overhead.

**Frame header (27 bytes):** `version u8 | flags u8 | type u8 | ttl u8 | message_id [8] | sender_key_id [8] | timestamp u32 | signature_len u8 | payload_len u16`. Then optional 32-byte public key, payload (<= 192), signature (0 or 64). `MAX_FRAME_LEN = 315`.

Changes from the draft, by decision:
- **Q3:** `KEY_INCLUDED` is mandatory for `SOS`, `SOS_CANCEL`, and `ACK` with kind `RESPONDER`; optional otherwise. When the key is present, the decoder checks `sender_key_id == SHA-256(public_key)[0..8]`. This is a structural check, not signature verification.
- **Q4:** `SOS` payload gains `incident_id` (8 bytes): the `message_id` of the first beacon of the incident. `SOS_CANCEL` references `incident_id` instead of `sos_seq`. `ACK.ref_message_id` holds the `incident_id` when acknowledging an SOS.
- **Q9:** STATUS text rejects all `Cc` characters (C0, DEL, C1), U+2028, U+2029, and every format character (general category `Cf` as of Unicode 16.0, plus the whole tag block U+E0000 to U+E007F), except U+200D ZERO WIDTH JOINER, which emoji sequences need. The ranges are hard-coded (`FORMAT_CHAR_RANGES`, `is_forbidden_char` in `core/src/wire/payload.rs`) so the result does not depend on a library's Unicode version. This includes the bidi controls U+061C, U+200E, U+200F, U+202A to U+202E, and U+2066 to U+2069.
- Lenient enum fields keep their raw byte so that decoding and re-encoding are byte-identical (relays must not change signed bytes).
- The decoder does not clamp `ttl`. Clamping is a relay decision (5.1); the codec stays canonical.

---

## 4. Message types and policies

| Type | Purpose | Priority | TTL default / max | Key | Origination limit (per key) | Dedup partition |
|---|---|---|---|---|---|---|
| `SOS` | Distress beacon | 0 | 8 / 12 | required | 1 per 20 s, burst 3 | critical |
| `SOS_CANCEL` | Sender withdraws SOS | 0 | 8 / 12 | required | 1 per 20 s | critical |
| `ACK` `RESPONDER` | A person acknowledges an SOS | 1 | 8 / 12 | required | 6 per min | critical |
| `ACK` `HEARD` | Automatic "your SOS reached me" | link | 0 / 0 | optional | 1 per incident per link | none |
| `STATUS` | Code, optional location, optional text <= 120 B | 2 | 4 / 6 | optional | 6 per min, burst 3 | normal |
| `HELLO` | Link setup | link | 0 / 0 | optional | 1 per 10 s per link for the same key; a key change: `hello_rekey`, 1 per 30 s burst 2 per link | none |

`HELLO` limits are per link, not per key. A HELLO with the link's current key closer than `hello_min_interval_ms` (10 s) to the previous one is dropped. A HELLO announcing a key different from the link's current key (after rotation) is exempt from that spacing and is limited instead by the per-link `hello_rekey` bucket (1 per 30 s, burst 2; over it: dropped, counted in `hello_rekey_limited`). Every HELLO is also charged to the link's normal frame budget (5.1 step 4). Code: `Node::handle_link_local`, `core/src/config.rs`.

Per-key origination limits do nothing against an attacker who uses a new key per frame. The real limits against that attacker are the per-link budgets and global budgets in section 5.

### 4.1 SOS lifecycle

- `send_sos` creates an incident: `incident_id` = `message_id` of the first beacon. Beacons are re-originated at t = 0, 30 s, 60 s, then every 120 s *(tunable)*, each with a new `message_id`, the same `incident_id`, and `sos_seq + 1`.
- The incident ends when the user cancels, or when the app stops beaconing (for example, it is killed). There is no automatic end while the app is running.
- `cancel_sos` sends `SOS_CANCEL` at t = 0, 30 s, 90 s *(tunable)*, then the incident is closed.

### 4.2 Lifetimes (local monotonic clock)

| Item | Lifetime *(tunable)* |
|---|---|
| Dedup entry | 30 min (`DEDUP_TTL`) |
| SOS store entry (latest beacon of an incident, including location) | 60 min after it was stored (30 min before the Q16 decision; `MAX_SOS_RETENTION_MS`) |
| Stored `SOS_CANCEL` | 60 min (store lifetime) |
| Reassembly buffer | 2 s |
| Peer without traffic or HELLO | 3 min, then `Action::Disconnect` |

### 4.3 Key rotation and lifetime (Q4)

Defaults:

| Parameter | Default | Reason |
|---|---|---|
| Rotation interval while idle (no active incident) | 15 min | Matches the typical BLE resolvable private address rotation on iOS and Android (about 15 min). A longer key lifetime would link several BLE address periods together and defeat the OS's address privacy. Shorter gives little extra, because the BLE address is still stable within its own period. |
| Rotation at start | yes, new key at every `Node::new` | No linkage across app restarts. |
| Key pinned during an incident | from first SOS beacon until the incident is closed (after the last `SOS_CANCEL` repeat) | Receivers group beacons, cancel, and ACKs by `(sender_key_id, incident_id)`. Changing keys mid-incident would look like a new victim and would make the cancel unverifiable. While an SOS is active the user is broadcasting location anyway, so the pinned key adds little extra tracking exposure. |
| Rotation after incident closes | immediately after the last cancel repeat | Separates the incident from later activity. |
| Old private key retention | erased at rotation | Nothing needs to sign with it afterwards. |
| STATUS and HEARD during an incident | signed with the pinned incident key | Avoids linking a fresh key to the incident key by timing. |

Core owns the policy (in `node.rs`; a separate `identity.rs` was not needed in step 2) and calls `Signer::rotate`. The platform owns key generation and storage (Phase 2). In Phase 1, `NullSigner` and `InsecureTestSigner` generate 32 random bytes as a stand-in public key.

Pairing rules:
- `SOS_CANCEL` is accepted for an incident only if `sender_key_id` equals the incident's key and `incident_id` matches. In the authenticated build the signature binds it to that key.
- `ACK` references the SOS by `ref_sender_key_id` + `ref_message_id` (= `incident_id`) + `ref_sos_seq`.

---

## 5. Relay rules

### 5.1 Receive pipeline (order matters)

1. **Peer lookup.** Unknown `LinkId`: drop.
2. **Per-link byte budget** on every PDU: 4 KB/s, burst 8 KB *(tunable)*.
3. **Reassembly** (`frag/`). Failure: drop, `peer.malformed += 1`. More than 8 malformed in 60 s: `Action::Disconnect(link)`. Fragments skipped after a byte-budget drop are not malformed (`spec/WIRE_FORMAT.md`, "Per-link receive budget").
4. **Per-link frame budget, then structural decode.** The frame budget is charged on the reassembled bytes, before decoding: the class comes from the raw `type` byte (`TYPE_OFFSET` 2; `tx_class` in `core/src/queue.rs`). Critical (`SOS`, `SOS_CANCEL`, `ACK`): 4 frames/s burst 16; normal (`STATUS`, `HELLO`, and unknown or missing types): 8 frames/s burst 16. These are the v1 minimums; `Config::validate` rejects lower receive budgets. Over budget: drop, counted in `frames_limited` and `rate_limited`, not malformed. A frame that then fails to decode (`wire/`) has already used its token and counts as malformed (step 3 rule). Link-local frames (`HELLO`, `ACK` `HEARD`) leave the pipeline after decoding and are handled separately (verify, freshness, HELLO spacing; 5.7).
5. **TTL policy.** Clamp `ttl` to `max_ttl(type)` on the local copy (the received bytes are not trusted for this).
6. **Dedup lookup (read-only).** Key = `(sender_key_id, message_id)`. If present:
   - Same signed-region digest: record the source link in the entry's link bitmask. `dup_count` (`Entry::dup_sources` in `core/src/dedup.rs`) grows by one only for a new source: a link not yet in the bitmask that also does not announce the same HELLO key as a link already in it (`Node::is_new_source`). So each link counts once, the two links of one peer connected in both GATT roles count once together, and the link of the first copy never counts. The HELLO key is unauthenticated before Phase 2; a link that lies about it can only make its own copies count less. If the copy's TTL is higher than the best TTL seen: while the first relay is still pending, that relay is rebuilt with the higher TTL; otherwise **one** re-relay with the higher TTL is scheduled if the entry has not been upgraded and has fewer than 2 relays, and the entry is marked upgraded.
   - Different digest: drop and count (`id_conflicts`). The entry is unchanged.
   - Stop.
7. **Verify** with the injected `Verifier`. `Invalid`: drop, `peer.invalid_sig += 1`. Nothing is cached.
8. **Freshness** (5.3). Inside the hard window: continue. An `SOS` or `SOS_CANCEL` older than `W_past` but within the display window (`sos_display_window_s`, 60 min by default, never below `W_past`) continues as a **late** frame (Q16, 5.3): steps 9-11 apply, then it leaves the pipeline before step 12. Anything else outside the window (too old, too new, or a late frame of another type): drop, counted in `stale`. Nothing is cached.
9. **ACK of an ACK** (the referenced entry in dedup is an `ACK`): drop. **Origination rate limit** per `sender_key_id` and class (bounded LRU, 256 keys). Over limit: drop.
10. **Admission quota per source link** (5.4), applied inside the dedup insert of step 11. It never refuses a frame: a source link at its share of the partition gives up its own oldest entry, then a full partition evicts its oldest entry overall.
11. **Insert into dedup** (only here; late frames too, so a repeat within `DEDUP_TTL` is a duplicate). A late frame then goes to the late path (5.3, Q16: a late `SOS` is shown with `late: true` unless the store already holds the same or a newer beacon or a cancel; a late `SOS_CANCEL` is applied and reported) and stops: never stored, relayed, or answered with HEARD. Otherwise deliver `AppEvent` and update `SosStore`.
12. **Relay decision.** If relayable and `ttl > 0`: build the copy with `ttl - 1`, wait jitter (SOS 10-100 ms, others 50-500 ms *(tunable)*). Cancel if `dup_count >= k(type)` by then (`suppress_status` 3, `suppress_ack` 4, `suppress_sos` 3 for SOS, SOS_CANCEL, and link-control frames *(tunable)*; `core/src/config.rs`). History: `suppress_sos` was 6 until the S20 sweep showed k = 2-4 behaving almost the same and 6 unreachable for most nodes; the maintainer set it to 3 (`docs/PARAMETERS.md`, commit 6037df5). Otherwise enqueue to every link not in the entry's bitmask.

**Relay count bound:** per frame, a node relays at most twice: the first relay and one TTL upgrade. A third copy with an even higher TTL is counted as a duplicate only. Store-and-forward sends to a *new* link are not counted toward this bound. They are bounded separately: only on the first HELLO of a link, at most `sos_forward_per_link` (16) stored beacons per new link (5.5), at most the flow share (16) waiting in the relay scheduler's `Other` flow, and each one takes a token from the global relay budget, shared with relays (5.6).

Only verified, fresh, admitted frames enter the dedup cache, so an attacker cannot pre-insert an id to suppress a real frame. Duplicates count toward suppression only if the signed region is byte-identical, so junk copies cannot cancel a relay.

### 5.2 Dedup cache

- Partitions: critical (SOS, SOS_CANCEL, ACK/RESPONDER) 512 entries; normal (STATUS) 1536 entries *(tunable)*.
- Entry: key (16 B), digest (16 B, truncated SHA-256 of the signed region), inserted_at, relayed TTL, upgraded flag, dup_count, link bitmask (u16 over peer slots), source slot. About 56 bytes; about 115 KB total.
- Expiry: `DEDUP_TTL` = 30 min after insertion. When a partition is full, the oldest entry is evicted and `dedup.evicted_early` is incremented. Early eviction weakens the replay bound (5.3), so the counter is a simulator metric.

### 5.3 Freshness and replay (Q5)

Definitions: `W_past` = how old a timestamp may be, `W_future` = how far ahead it may be, relative to the receiver's wall clock `unix_now`.

Hard rule: accept only if `unix_now - W_past <= timestamp <= unix_now + W_future`.

**Constraint: `W_past + W_future < DEDUP_TTL`.** Argument: suppose a frame with timestamp `ts` is accepted at local time `t1`, so `ts <= wall(t1) + W_future`. Its dedup entry lives until `t1 + DEDUP_TTL`. A replay at `t2 >= t1 + DEDUP_TTL` is no longer caught by dedup, but `wall(t2) - W_past >= wall(t1) + DEDUP_TTL - W_past > wall(t1) + W_future >= ts`, so the freshness check rejects it. This holds if the receiver's wall clock advances with its monotonic clock and the entry was not evicted early.

The argument shows that a replay is not accepted *for relay*. It does not cover the late path (Q16 below): a replay that is too old for relay can still be inside the display window (`SOS` and `SOS_CANCEL` up to 60 min old). It is then accepted as late: inserted into dedup again, never relayed or stored, so it reaches one hop. Consequences, from reading `Node::handle_frame` and `Node::deliver_late` (no test exercises a replay after dedup expiry of a late-shown frame):
- A fresh `SOS` stored at `t1` normally is still in the SOS store when its replay arrives (store lifetime 60 min from storage), so `SosStore::peek` reports it as already held and the replay is not shown. If the beacon was never stored (store quota, 5.4), was evicted, or was dated ahead of the receiver's clock so that its store entry expires before the display window closes, the replay is shown once more as late.
- An `SOS` first seen late is never stored. Shown at age `a`, its replay after the dedup entry expired arrives at age `>= a + DEDUP_TTL` and is shown again as late if that is still within the display window: with the defaults, when it was first shown at 20-30 min of age. Each display re-inserts the dedup entry for 30 min and the late range spans 40 min (20 to 60 min of age), so one node shows one late frame at most twice, provided the dedup entry is not evicted early (5.2); with early eviction a replay can be shown again sooner and more often, at one hop each time.
- A replayed late `SOS_CANCEL` is applied and reported again; this restarts the lifetime of the stored cancel.

Defaults: `DEDUP_TTL = 30 min`, `W_past = 20 min`, `W_future = 5 min` (sum 25 min, 5 min margin). The constraint is checked at run time, not at compile time: `Config::validate` returns `ConfigError::FreshnessWindowNotBelowDedupTtl` when `(freshness_past_s + freshness_future_s) * 1000 >= dedup_ttl_ms` (`core/src/config.rs`), and `Node::new` calls `validate` and fails with `NodeError::Config` (`core/src/node.rs`). `Node` has no setter for its configuration, so a running node keeps a configuration that passed the check. Nothing stops other code from building a `Config` that breaks the constraint; it only cannot start a `Node` with it. The check covers this inequality only; it does not make the argument above hold when its own conditions (wall clock advancing with the monotonic clock, no early eviction) fail.

Why this split: `W_past` must cover multi-hop delay plus store-and-forward delay plus clock skew; `W_future` covers only skew. A sender whose clock is more than 5 min fast relative to a receiver will be dropped by that receiver; this is accepted as R14.

Consequence for store-and-forward: a stored beacon is relayed (normal, decremented TTL) only while its timestamp is within `W_past` by the local wall clock. From `W_past` up to the display window (60 min) it is handed only to a directly connected new neighbor, with TTL 0 (5.5), and it is never relayed. The store keeps it for `min(sos_store_ttl_ms, display window)`, 60 min by default. The sender re-originates every 120 s (`beacon_interval_ms`), so this only matters when the sender has gone silent (for example, the battery died) for more than 20 minutes.

**Q16 (decided: option C, display only).** A verified SOS older than `W_past` and within the display window (`sos_display_window_s`, 60 min by default; the app may lower it, at most `MAX_SOS_RETENTION_MS`) is shown with `late: true` and is never stored, relayed, or answered with HEARD. A late `SOS_CANCEL` is applied and reported, not relayed. See `docs/SIMULATOR.md` section 6 and S22/S23. History: this was earlier listed as not adopted, proposing an extended replay filter (option A: per-incident highest-seq table, 6 h); it was not chosen because a recording could spread in another place (S22).

### 5.4 Admission quotas per source link

An attacker who signs every frame with a new key bypasses per-key limits and is constrained by:
- per-link frame budgets (step 4),
- each source link may own at most 25% of each dedup partition and at most 25% of SOS store slots *(tunable, `link_quota_percent`, `docs/PARAMETERS.md`)*. In the dedup cache a link at its share evicts its own oldest entry and its new frame is still accepted; a full partition evicts its oldest entry overall. In the SOS store a link at its share has new incidents refused; when the store is full, the oldest entry of the largest group is evicted if the new entry's group is smaller (so a heavier link's entry can be evicted). Eviction inside the share was tried and reverted (`docs/SIMULATOR.md`, finding 2b),
- the global relay budget (5.6).

With several attacker devices, each on its own link, the quota multiplies. The simulator measures this (S17).

### 5.5 SOS store (store-and-forward)

- Holds the latest verified beacon per `(sender_key_id, incident_id)`, up to 64 incidents *(tunable)*, with per-link quota (5.4). Higher `sos_seq` supersedes; equal `sos_seq` with a different digest is ignored.
- On a new link (after HELLO), the node sends stored beacons, at most 16 per new link (`sos_forward_per_link`). Beacons less than `W_past` old are sent with their normal (decremented) TTL; beacons from `W_past` up to the display window (60 min) are sent only to the directly connected new neighbor with TTL 0, which shows them as late and neither stores nor relays them. Order: arrival links take turns; within a link, incidents delivered over 2 or more links go first, then the newest.
- A verified `SOS_CANCEL` removes the incident and is stored for the store lifetime (60 min), so older beacons arriving later are rejected, late ones included.
- **`unauthenticated` build (Q8):** `SOS_CANCEL` produces an `AppEvent::SosCancelClaimed` but the beacon stays in the store and is still relayed.
- Location data in the store is kept in memory only, at most 60 min since the Q16 decision (option C, `docs/SIMULATOR.md` section 6). Core never persists it.

### 5.6 Outbound queues and global budget

Code: `core/src/queue.rs` (`LinkQueue`), `core/src/node.rs` (`enqueue`, `push_ready`, `drain_relays`, `send_ready`, `poll_transmit`).

- **Classes.** One queue per link with 4 strict priority classes, sent in this order: `Control` (`HELLO`, `ACK` `HEARD`), `Critical` (`SOS`, `SOS_CANCEL`), `Ack` (`ACK` `RESPONDER`), `Normal` (`STATUS`). Frames are stored once (`Arc<[u8]>`) and shared by every link queue they are on.
- **Flows.** Inside a class, frames are grouped by flow: `Own` (this node's frames), `Other` (store-and-forward copies, and relays whose ingress link went down), and one flow per ingress peer slot.
- **DRR.** Inside a class, `Own` frames go first; the other flows are served by deficit round robin with a quantum of 160 bytes (about one SOS frame; a frame up to `MAX_FRAME_LEN` takes at most two visits). DRR is work-conserving: an idle flow takes nothing, a single busy flow gets the whole link, and several busy flows get equal shares of the bytes, so one spamming neighbor cannot take a link away from frames that arrived elsewhere (`docs/SIMULATOR.md`, finding 1b).
- **Flow share.** One flow other than `Own` may hold at most `link_quota_percent` (25 %) of `link_queue_capacity` frames in one link queue: 16 of 64. At its share, the flow's oldest frame of its least important class present is dropped if that class is not more important than the new frame; otherwise the new frame is dropped.
- **Caps.** Per-link cap 64 frames, global cap 512 over all links *(tunable)*. At a cap, the victim is the oldest frame of the longest flow in the least important class present (per link; for the global cap, over all links, the least important class first, then the longest flow, ties to the lower `LinkId`). It is dropped only if its class is not more important than the new frame; otherwise the new frame is dropped. A frame is never dropped to make room for a less important one. All of these drops count in `queue_dropped`.
- **Relay scheduler.** A relay whose jitter timer fired (5.1 step 12) is not enqueued directly. It waits in the relay scheduler, one queue per flow, each limited to the same flow share (16). A full share drops that flow's oldest relay of its least important class present, or the new relay if it is less important (`relay_share_dropped`). While the relay budget has a token, the scheduler releases relays: the most important class waiting first, and inside it round robin over flows, one relay per turn. On release, suppression and the 2-relay bound are checked again, one budget token is taken, and the frame is enqueued on every link not in the entry's link bitmask.
- **Global relay budget: at most 20 relayed frames/s per node, burst 20** *(tunable, `relay_budget`)*. One token per relayed frame, however many links it is enqueued on, and one token per store-and-forward copy (5.5, flow `Other`). This node's own frames (all types, including its own beacon sent to a new link) do not use the relay budget. This, not signatures, is the main defense against flooding.
- **Transmit pacing.** `poll_transmit` sends a peer no faster than its v1 receive budget: `link_tx_critical_frames` 4 frames/s burst 12 for `SOS`, `SOS_CANCEL`, `ACK`, and `link_tx_normal_frames` 8 frames/s burst 12 for the rest, by the frame's `type` byte. The burst is below the receiver's 16 to absorb delivery jitter; `Config::validate` rejects pacing faster than the configured receive budget. A class whose next frame has no pacing token is passed over until a token is available; in `Control` every frame is tried. When frames wait only for pacing, `poll_transmit` returns `None` and the node later emits `Action::LinkReady`. A relayed frame whose peer already sent it to this node (its slot is in the entry's link bitmask) is dropped unsent (`tx_skipped`).

### 5.7 Peer table

- Capacity 16 links *(tunable)*. `link_up` beyond capacity returns `LinkRejected`.
- Per link: `LinkId`, slot index, `max_write_len`, state, claimed `sender_key_id`, buckets, one reassembler, counters, last_rx.
- Duplicate links to the same peer (both GATT roles connected) are recognized by the HELLO key, and both are kept. Automatic closing of duplicates is off until Phase 2: the key comes from a HELLO that is not bound to the link, so a replayed HELLO could make this node close a genuine link (`docs/THREAT_MODEL.md`, HELLO replay). At most `MAX_LINKS_PER_KEY` (2) links that are not being closed may announce one key. A HELLO that would make a third link announce that key is refused: the node counts `duplicate_key_rejected` and requests a disconnect of that third link. Existing links are never closed for this. Code: `Node::key_links_full`, `core/src/peers.rs`.
- "Per peer" means per link until there is stable identity; reconnecting resets per-link buckets (R13).

---

## 6. Simulator

Lives in `core/src/sim/` behind feature `sim`. **The implemented model, its assumptions, how it differs from real BLE, and results are in `docs/SIMULATOR.md`, which supersedes the model notes below where they differ** (link timing is modeled as 30-100 ms connection intervals with 4 PDUs per event instead of 15 ms per PDU; topologies are explicit in-range graphs instead of positions; adversaries are endpoints without a `Node`).

### Model

- Discrete-event, single-threaded. Event queue ordered by `(time_ms, seq)`. No `HashMap` iteration in anything that affects output.
- One `u64` seed; per-node and per-link streams derived with SplitMix64 from `(seed, stream name, index)`.
- Each node is a real `Node<SimRng, InsecureTestVerifier, InsecureTestSigner>` with a position, `max_links` (default 7), and a behavior.
- Radio: unit disk with `range` 20 m; optional gray zone 20-30 m with loss rising to 100 % (Spike B3). Discovery delay 0.5-3 s *(tunable)*.
- Link: `max_write_len` from `{20, 182, 244, 512}` or fixed; 15 ms per PDU + jitter; 50 PDUs/s per direction; per-PDU loss `p`; scripted up/down.
- Connection policy: nearest neighbors up to `max_links`.
- Wall clock per node: simulation time + configurable offset (for skew tests).
- `InsecureTestVerifier`: a 64-byte tag derived from `(fixed secret, signed region)` via SHA-256. Honest sim nodes can produce it; adversary behaviors are not given the secret except where a scenario says so (the "attacker with own valid key" case uses honest signing on purpose).

**TODO (docs sync):** the Model bullets, Metrics, and the Scenarios table below are the original plan and have not been checked line by line against `core/src/sim/` and `core/tests/sim.rs`. Use `docs/SIMULATOR.md` for the implemented model and scenario list.

### Topologies

As implemented (`core/src/sim/topology.rs`): explicit in-range edge lists, no positions. `line(n)`, `ring(n)`, `grid(w, h)` (4-neighborhood), `complete(n)`, `random_degree(n, degree, rng)` (connected, average degree about `degree`); `shift` offsets node indices so graphs can be combined (for example two clusters joined later by `Script::InRange`).

### Adversaries

As implemented (`core/src/sim/adversary.rs`): endpoints with links but no `Node`, unpaced and without budgets of their own.
- `Spammer`: validly signed `SOS` or `STATUS` frames, a new key per frame (`churn`, the planned KeyChurnSpammer) or one fixed key (flooder).
- `Relayer` with `TtlMode`: `Keep` (replayer, immediate or at scheduled times), `Set(n)` (TTL inflater or lowerer), `Raise` (TTL-raising replayer).
- `Forger`: `SOS` frames with invalid signatures, and id squatting (a different frame reusing a seen `(sender_key_id, message_id)`).
- `Garbage`: random bytes as PDUs.
- The planned Reconnector is a scenario script (S16: links dropped and re-established), not an adversary type.

### Metrics

Delivery ratio, latency, hops, transmissions per node, relays per node per frame, duplicate receptions, queue drops by class, dedup occupancy by partition and by source link, `evicted_early`, peak structure sizes, trace hash.

### Scenarios

| ID | Scenario | Assertion |
|---|---|---|
| S1 | Line 10, SOS ttl = k for k in 0..=9 | Reaches exactly nodes 1..=k+1 |
| S2 | Grid 10 x 10, no loss | Every node within TTL receives it exactly once |
| S3 | Random 200, loss 0 / 10 / 30 % | Delivery ratio above thresholds set from first runs |
| S4 | Ring 12 | Each node relays each frame at most twice |
| S5 | Flooder next to SOS sender | SOS delivered; caps never exceeded |
| S6 | Forger | Forged frames never delivered, cached, or relayed |
| S7 | IdSquatter | Real frame still delivered everywhere |
| S8 | TtlInflater | Effective TTL never exceeds type max |
| S9 | TtlLowerer | Upgrade re-relay restores reach |
| S10 | STATUS flood | SOS dedup entries survive |
| S11 | Two clusters, bridge after 5 min | Active SOS crosses; cancelled SOS does not |
| S12 | Mixed MTU incl. 20-byte link | Delivered; no stuck buffers after 2 s |
| S13 | Clock skew -30 min .. +10 min | Matches freshness policy |
| S14 | 100 nodes in 15 m x 15 m, `max_links = 7` | Delivery to all; bounded transmissions |
| S15 | Same seed twice | Identical trace hash |
| S16 | Garbage, Reconnector | No panic; global budget holds |
| **S17** | **KeyChurnSpammer**: 1, 3, 5 attacker devices sending SOS-typed and STATUS frames with a new valid key each | **Measure** real SOS delivery ratio and latency, dedup occupancy per partition and per source link, SOS store occupancy, `evicted_early`. Assert per-link quota holds; report numbers |
| **S18** | **TtlRaisingReplayer**: re-sends each seen frame with TTL +1, +2, ... up to 255 | Every honest node relays each frame **at most 2 times**; effective TTL never above type max |
| S19 | Silent victim: SOS sender stops after 3 beacons; bridge appears 10, 19, 25 min later | Documents what store-and-forward delivers under the 20 min window (input for Q16) |

The simulator verifies logic, not radio performance (R10).

---

## 7. Test plan and fuzz targets

### Unit and property tests

- Codec: round-trip for every type; every bound at `max` and `max + 1`; each validation rule has a failing case; canonical re-encode; at least one frame hand-assembled byte by byte against the spec offsets (independent of the encoder).
- Fragmenter/reassembler: MTU 20..=512 × frame length 1..=315 round-trip; gap, duplicate, reorder, wrong count, wrong id, timeout, oversize, restart mid-buffer, PDU longer than link MTU.
- Step 2: dedup, rate limit, queue, SOS store, rotation policy, freshness (including the boundary values of 5.3), relay pipeline steps.
- `proptest`: decode never panics; `encode(decode(x)) == x` when decode succeeds.
- Test vectors (`spec/test-vectors/*.json`) are golden files: `core/tests/vectors.rs` builds the vector set, checks it equals the committed JSON, and checks every vector decodes as recorded. `BONGHWA_REGEN_VECTORS=1 cargo test --test vectors` rewrites them.
- CI feature matrix: default, `unauthenticated`, `sim`, all.

### Fuzz targets (`core/fuzz/fuzz_targets/`)

| Target | Step | Input | Checks |
|---|---|---|---|
| `frame_decode` | 1 | raw bytes | no panic; canonical round-trip |
| `payload_decode` | 1 | type byte + bytes | no panic; round-trip |
| `link_pdu_decode` | 1 | raw bytes | no panic; header round-trip |
| `reassembly` | 1 | MTU + sequence of `(time delta, pdu)` | no panic; buffer `<= 315`; complete frames equal the sent bytes when input is a valid fragmentation |
| `node_inputs` | 2 | sequence of link events, PDUs, time steps, app commands | no panic; all caps hold |
| `reassembly_budget` | `phase1-fair` | MTU, sequence of `(frame, frag_id, time advance)`, per-PDU drop flags | fragments the frames and passes each PDU to `push` or `drop_for_budget`; `push` never fails on well-formed fragments; a frame with no dropped PDU reassembles to exactly its bytes; a frame with a dropped PDU never completes; buffer `<= MAX_FRAME_LEN`; `budget_skipped` equals the number of `Push::Skipped` results |
| `sos_store` | `phase1-fair` | store size and share, sequence of offers, cancels, duplicate notes, link-downs, time steps, store-and-forward selections | no panic; share and capacity hold; held incidents and their state match a shadow model; `forwardable` returns exactly the model's order (arrival links take turns; within a link, delivered over two or more links first, then newest) |

CI: `cargo +nightly fuzz build` on every push; 60 s run per target on `main`.

---

## 8. Threat model

Written as `docs/THREAT_MODEL.md`. It states explicitly that signatures prove integrity, not identity; that the global budget is the defense line against flooding; how SOS location is stored on strangers' devices; and the limits R5 and R10.

## 9. Integration guide

`docs/INTEGRATION.md`: UI rules for integrators (no URL auto-linking, wording for HEARD/RESPONDER, insecure-build warning, location handling).

---

## 10. Risks and assumptions that need confirmation

| ID | Risk or assumption | Impact | How to confirm |
|---|---|---|---|
| R1 | iOS cannot put custom data in advertisements; SOS travels over GATT connections. | Connection limits cap mesh degree. | Phase 3; sim S14. |
| R2 | iPhone-to-iPhone discovery with both in background is untested and reported unreliable. | Mesh of mostly iPhones may not form. Largest project risk. | Needs a second iPhone, before Phase 3 UI. |
| R3 | MTU min 23, common 185 on iOS. | Up to 20 PDUs per frame at min MTU. | Log negotiated MTU in Phase 3. |
| R4 | 20 m is line-of-sight with two phones. | Sim defaults may be optimistic. | Sweep 10-30 m in sim; indoor measurement. |
| R5 | "Verified" means integrity and key consistency only. Anyone can make a key (Sybil). | Rule 8 protects caches, not truth. | Threat model, UI wording. |
| R6 | Identifiers enable tracking; the GATT service UUID itself marks a Bonghwa user. | Privacy harm in normal times. | 15 min rotation (4.3); consider emergency-only mode. |
| R7 | Battery cost unmeasured. | Adoption. | Phase 3. |
| R8 | Android foreground service type and Play policy. | Store rejection or background kill. | Check before Phase 3. |
| R9 | iOS force-quit delivery unresolved. | Excluded from guarantees. | Phase 3. |
| R10 | Simulator: unit disk, no collisions, no OS throttling. | Logic correctness only. | Label results. |
| R11 | 안전디딤돌 integration constraints unknown. | May change integration shape. | Contact before Phase 3. |
| R12 | Version partition on v2. | Mesh split during transition. | Compatibility policy before v2. |
| R13 | Per-link limits reset by reconnecting. | Global budget is the real bound. | S16, S17. |
| R14 | Clock skew: senders more than 5 min fast or receivers' wall clocks jumping backward. | Dropped SOS, or weakened replay bound. | No field data; S13. |
| R15 | Early dedup eviction under flood re-opens replay inside the freshness window. | Replayed frames delivered twice. | `evicted_early` metric in S10, S17. |

---

## 11. Implementation steps

Each step is a separate commit. Work stops after step 1 for review of the wire format and test vectors.

1. `wire` and `frag` modules, `limits`, `ids`, `time`, `error`; test vectors; fuzz targets `frame_decode`, `payload_decode`, `link_pdu_decode`, `reassembly`; CI workflow, `deny.toml`, release check script.
2. `auth`, `dedup`, `ratelimit`, `queue`, `sos`, `peers`, `relay`, `node`; fuzz target `node_inputs`.
3. `sim` and scenarios S1-S19.

---

## 12. Carried into Phase 2

Items that Phase 1 leaves deliberately incomplete and Phase 2 must close.

| Item | Where | What Phase 2 must do |
|---|---|---|
| Placeholder signatures in test vectors | `spec/test-vectors/*.json`, vectors marked `"signature_is_placeholder": true` | Replace the `0x5a` filler with real signatures from the chosen signature library over `signed_region`, with real key pairs, and drop the flag. Add vectors with a valid signature over a tampered frame (must fail verification). `core/tests/vectors.rs` fails today if a signed vector lacks the flag; Phase 2 inverts that check. |
| Real `Verifier` and `Signer` | `core/src/auth.rs` | Implement with a vetted library (rule 7); the default build then gets a verifier. |
| Q16 replay window for silent victims | section 5.3 | Decide from the S19 results (step 3). |
