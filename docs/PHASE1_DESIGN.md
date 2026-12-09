# Phase 1 Design: core crate, relay, simulator

**Status:** Proposal, waiting for maintainer confirmation. Nothing here is implemented yet.
**Inputs:** `CLAUDE.md` (hard rules), `docs/SPIKE0.md` (platform assumptions).
**Wire format:** `spec/WIRE_FORMAT.md` (draft v1).

Values marked *(tunable)* are starting points to be adjusted from simulator results, not commitments.

---

## 1. Module layout

Cargo workspace at the repository root. Phase 1 has one member, `core` (crate name `bonghwa-core`). `bindings/` joins in Phase 3.

```
Cargo.toml                  workspace
deny.toml                   cargo-deny: licenses (no GPL), advisories, bans, sources
.github/workflows/ci.yml    fmt, clippy -D warnings, deny, test, fuzz build
core/
  Cargo.toml                features: default = [], unauthenticated, sim
  src/
    lib.rs                  #![forbid(unsafe_code)], re-exports, build_info()
    config.rs               Config with defaults (all limits below live here or in limits.rs)
    limits.rs               protocol constants (spec values; not configurable)
    error.rs                DecodeError, SendError, LinkRejected
    ids.rs                  MessageId, KeyId, LinkId, PeerSlot
    time.rs                 Clock trait, Instant (monotonic ms), UnixSeconds
    rng.rs                  RandomSource trait
    auth.rs                 Verifier, Signer traits, Verdict; AcceptAll (feature unauthenticated)
    wire/
      link.rs               link PDU header codec
      header.rs             frame header codec
      frame.rs              FrameRef<'a> (borrowed, validated view), Frame (owned), signed_region()
      payload.rs            Hello, Sos, SosCancel, Status, Ack, Location codecs
    frag/
      fragmenter.rs         frame -> link PDUs for a given max_write_len
      reassembler.rs        per-link, in-order, bounded, timed
    dedup.rs                partitioned, bounded, expiring duplicate cache
    ratelimit.rs            TokenBucket, KeyedLimiter (bounded LRU map of buckets)
    peers.rs                PeerTable: link state, buckets, reassembly, counters
    queue.rs                per-link priority outbound queues, shared frame storage
    sos.rs                  SosStore: latest SOS per sender, supersede, store-and-forward
    relay.rs                receive pipeline and relay decision (pure over node state)
    node.rs                 Node: the public sans-I/O API, timer wheel
    sim/                    (feature sim) simulator, see section 6
      mod.rs network.rs topology.rs link_model.rs prng.rs insecure_verifier.rs
      adversary.rs metrics.rs scenario.rs
  tests/                    integration tests (sim scenarios require feature sim)
  fuzz/                     cargo-fuzz crate, see section 7
spec/test-vectors/          generated JSON vectors
```

Dependencies (Phase 1):

| Crate | Where | License | Why |
|---|---|---|---|
| `sha2` | core | MIT/Apache-2.0 | Dedup digest of signed region (section 5). Phase 2 needs it for key ids anyway |
| `proptest` | dev | MIT/Apache-2.0 | Round-trip and no-panic properties |
| `libfuzzer-sys`, `arbitrary` | fuzz | MIT/Apache-2.0 | cargo-fuzz |

No async runtime, no logging framework, no I/O crates in `core`. The simulator PRNG is our own SplitMix64 (about 10 lines, non-cryptographic, documented as such) so traces stay stable across dependency upgrades. This is not cryptography and does not fall under rule 7.

Lints for parser modules (`wire`, `frag`): `clippy::indexing_slicing`, `clippy::unwrap_used`, `clippy::expect_used`, `clippy::arithmetic_side_effects` set to deny. Parsers use `get()` and checked arithmetic only.

---

## 2. Core/platform boundary and traits

### What each side owns

| Platform (Swift/Kotlin, Phase 3) | Core (Rust) |
|---|---|
| Scanning, advertising, GATT server/client | All bytes: link PDUs, frames, payloads |
| Connection policy: whom to connect, how many | Accept/reject a link (`link_up` may refuse) |
| MTU negotiation, reports `max_write_len` | Fragmentation and reassembly |
| Assigns `LinkId`, never reuses one while up | Peer table keyed by `LinkId` |
| Timers: calls `handle_timeout` at `poll_timeout` | All protocol timing decisions |
| CSPRNG, monotonic and wall clock (via traits) | Dedup, rate limits, relay, SOS store |
| Background modes, foreground service, permissions | Nothing OS-specific |
| UI, including the insecure-build warning | Emits the warning as an event |

### Injected traits

```rust
/// Monotonic time for every timer and expiry. Wall time only for the frame timestamp.
pub trait Clock {
    /// Milliseconds since an arbitrary origin. Must never go backwards.
    fn now(&self) -> Instant;
    /// Unix seconds. May be wrong (no network time offline). Never used for expiry.
    fn unix_time(&self) -> UnixSeconds;
}

/// Platform CSPRNG in production; seeded SplitMix64 in the simulator.
pub trait RandomSource {
    fn fill(&mut self, dest: &mut [u8]);
}

pub enum Verdict { Valid, Invalid, UnknownKey }

/// Decides whether a structurally valid frame may be cached and relayed.
pub trait Verifier {
    fn verify(&self, frame: &FrameRef<'_>) -> Verdict;
}

/// Produces the trailing signature for frames this node originates.
pub trait Signer {
    fn key_id(&self) -> KeyId;
    fn public_key(&self) -> Option<[u8; 32]>;
    fn signature_len(&self) -> usize; // 0 or 64
    fn sign(&self, signed_region: &[u8], out: &mut [u8]) -> Result<(), SignError>;
}
```

### Transport: poll-based (recommended, see open question Q1)

BLE I/O does not go through a trait that the core calls. The platform pushes inputs and pulls outputs:

```rust
impl<C: Clock, R: RandomSource, V: Verifier, S: Signer> Node<C, R, V, S> {
    pub fn new(config: Config, clock: C, rng: R, verifier: V, signer: S) -> Self;

    // Link lifecycle
    pub fn link_up(&mut self, link: LinkId, max_write_len: u16) -> Result<(), LinkRejected>;
    pub fn link_down(&mut self, link: LinkId);

    // Input
    pub fn handle_pdu(&mut self, link: LinkId, pdu: &[u8]);
    pub fn handle_timeout(&mut self);

    // Output (pull)
    /// Next PDU for this link, written into buf. Call when the link can accept a write.
    pub fn poll_transmit(&mut self, link: LinkId, buf: &mut [u8]) -> Option<usize>;
    /// LinkReady(link) when data became pending; Disconnect(link) for misbehaving peers.
    pub fn poll_action(&mut self) -> Option<Action>;
    pub fn poll_event(&mut self) -> Option<AppEvent>;
    pub fn poll_timeout(&self) -> Option<Instant>;

    // Application commands
    pub fn send_sos(&mut self, sos: SosRequest) -> Result<MessageId, SendError>;
    pub fn cancel_sos(&mut self, reason: CancelReason) -> Result<MessageId, SendError>;
    pub fn send_status(&mut self, status: StatusRequest) -> Result<MessageId, SendError>;
    pub fn send_responder_ack(&mut self, to: SosRef) -> Result<MessageId, SendError>;
}
```

Why pull per link: iOS (`canSendWriteWithoutResponse`, `peripheralManagerIsReady`) and Android (`onCharacteristicWrite`, notification callbacks) both signal readiness per connection. Pulling per link gives natural backpressure, keeps unsent frames in core where priority can still be applied, and keeps `Node` free of callbacks into foreign code (simpler for UniFFI).

`Node` is single-threaded and `!Sync`. The platform calls it from one serial queue/thread. Bindings wrap it in a mutex.

`AppEvent` (sketch): `InsecureBuild`, `SosReceived { sender, seq, sos, first_link, clock_suspect }`, `SosSuperseded`, `SosCancelled`, `StatusReceived`, `AckReceived { for_message, kind }`, `PeersChanged { count }`.

### Feature flags

| Feature | Effect |
|---|---|
| (none, default) | No `Verifier` implementation is shipped. A relaying `Node` cannot be built without supplying one. Phase 2 adds the real one. |
| `unauthenticated` | Exposes `AcceptAll` verifier and `NullSigner`. `build_info().authenticated == false`. `Node::new` queues `AppEvent::InsecureBuild` as the first event, and the platform must show it. |
| `sim` | Simulator and `InsecureSimVerifier` (fake signatures, section 6). For tests only. CI checks that no non-test crate enables it. |

---

## 3. Wire format

See `spec/WIRE_FORMAT.md` for the full tables. Summary:

**Link PDU (one GATT write/notification):** `link_kind u8 | frag_id u8 | frag_index u8 | frag_count u8 | data`. 4 bytes overhead.

**Frame header (27 bytes):**

| Offset | Field | Size | Type | Validation (short) |
|---|---|---|---|---|
| 0 | `version` | 1 | u8 | `== 1` |
| 1 | `flags` | 1 | u8 | unknown critical bit (low nibble) set: drop |
| 2 | `type` | 1 | u8 | known type only |
| 3 | `ttl` | 1 | u8 | clamp to type max; 0 required for link-local types |
| 4 | `message_id` | 8 | bytes | not all-zero |
| 12 | `sender_key_id` | 8 | bytes | not all-zero |
| 20 | `timestamp` | 4 | u32 | freshness policy (section 5) |
| 24 | `signature_len` | 1 | u8 | in {0, 64} |
| 25 | `payload_len` | 2 | u16 | `<= 192` and `<= max_payload(type)` |

Followed by optional 32-byte public key (`KEY_INCLUDED`), payload, signature. Exact-length check with checked arithmetic. `MAX_FRAME_LEN = 315`.

**Fragmentation summary:** per-link `max_write_len` from the platform (min 20, clamp 512). One reassembly per link, strictly in order, 2 s timeout, total `<= 315`. Worst case 20 PDUs at the 23-byte default MTU; 2 PDUs at ATT MTU 185. Relays reassemble, verify, and re-fragment per outgoing link.

---

## 4. Message types and policies

| Type | Purpose | Priority | Default / max TTL | Origination limit (per sender key) | Dedup partition | Notes |
|---|---|---|---|---|---|---|
| `SOS` | Distress beacon | 0 | 8 / 12 | 1 per 20 s, burst 3 | critical | Re-originated by the sender: t = 0, 30 s, 60 s, then every 120 s *(tunable)* with a new `message_id` and `sos_seq + 1`. Store-and-forward. |
| `SOS_CANCEL` | Sender withdraws SOS | 0 | 8 / 12 | 1 per 20 s | critical | Supersedes SOS with `sos_seq <=`. Behavior in unauthenticated build: see Q8 |
| `ACK` `RESPONDER` | A person acknowledges an SOS | 1 | 8 / 12 | 6 per min | critical | Relayed back toward the area. UI wording must be "seen by someone", never "help is coming" |
| `ACK` `HEARD` | Automatic "your SOS reached me" | link | 0 / 0 | 1 per referenced SOS per link | none | Not relayed. Only first-hop neighbors send it, which avoids ACK implosion |
| `STATUS` | Structured short message (code, optional location, optional text <= 120 B) | 2 | 4 / 6 | 6 per min, burst 3 | normal | |
| `HELLO` | Link setup: versions, capabilities, key id | link | 0 / 0 | 1 per 10 s per link | none | Sent on `link_up` and every 60 s *(tunable)*. Used to detect duplicate links to the same peer (both roles connected) |

TTL semantics: `ttl` = number of further relays allowed. An origin with `ttl = 8` reaches at most 9 hops. At about 20 m per hop that is up to roughly 180 m in a line, far less in practice.

Lifetimes (local receive time, monotonic):

| Item | Lifetime *(tunable)* |
|---|---|
| Dedup entry | 30 min |
| SOS store entry | 30 min after last beacon received, or until cancelled |
| Reassembly buffer | 2 s |
| Peer without traffic or HELLO | 3 min, then `Action::Disconnect` |

---

## 5. Relay rules

### Receive pipeline (order matters)

1. **Peer lookup.** Unknown `LinkId`: drop.
2. **Per-link byte budget** on every PDU, before any parsing: 4 KB/s, burst 8 KB *(tunable)*.
3. **Reassembly, then structural decode** of header, lengths, flags, type, payload (`wire/`, `frag/`). Failure: drop, `peer.malformed += 1`. More than 8 malformed in 60 s: `Action::Disconnect(link)`. Then the **per-link frame budget** by class: `critical` (SOS, SOS_CANCEL, ACK) 4 frames/s, burst 16; `normal` (STATUS, HELLO) 8 frames/s, burst 16 *(tunable)*. Separate buckets so STATUS spam cannot starve SOS from the same link.
4. **TTL policy.** Clamp `ttl` to `max_ttl(type)`. Link-local types with `ttl != 0`: drop.
5. **Dedup lookup (read-only).** Key = `(sender_key_id, message_id)`. If present:
   - If the copy's signed-region digest equals the stored digest, it is the same frame: record the source link in the entry's link bitmask and increment `dup_count` (used by suppression). If its `ttl` is higher than the highest TTL we relayed with and the entry has not been upgraded yet, schedule **one** re-relay with the higher TTL (defends against an attacker who lowers TTL on a copy to cut propagation).
   - If the digest differs, it is a different frame reusing the id: drop and count it. It does not touch the entry.
   - In both cases stop here.
6. **Verify** with the injected `Verifier`. `Invalid` or `UnknownKey`: drop, `peer.invalid_sig += 1`. **Nothing is cached.**
7. **Freshness** (timestamp policy, Q5). Recommended: drop if `timestamp > wall_now + 1 h` or `timestamp < wall_now - (lifetime(type) + 1 h)`; otherwise accept and set `clock_suspect` if outside ±10 min.
8. **Origination rate limit** per `sender_key_id` (bounded LRU of buckets, 256 keys). Over limit: drop without caching.
9. **Insert into dedup** (only here, after verification). Then deliver `AppEvent`, update `SosStore`.
10. **Relay decision.** If type is relayable and `ttl > 0`: build the relay copy with `ttl - 1`, wait a random jitter (SOS 10-100 ms, others 50-500 ms *(tunable)*), then:
    - **Counter-based suppression:** if `dup_count >= k(type)` by then, cancel (k = 3 for STATUS, 4 for ACK, 6 for SOS *(tunable)*; Q7).
    - Otherwise enqueue to every link **except** links in the entry's bitmask (they already have it).

Dedup lookup happens before verification, but only verified frames are ever inserted (step 9), so an attacker cannot pre-insert an id to suppress a real frame. Duplicates are counted toward suppression only if byte-identical in the signed region (step 5), so junk copies cannot cancel a relay.

### Dedup cache

- Two partitions: `critical` (SOS, SOS_CANCEL, ACK) 512 entries, `normal` (STATUS) 1536 entries *(tunable)*. STATUS spam cannot evict SOS entries.
- Entry: key (16 B), digest (16 B, truncated SHA-256 of signed region), inserted_at, max relayed TTL, upgraded flag, dup_count, link bitmask (u16 over peer slots). About 56 bytes. Total about 115 KB.
- Expiry 30 min from insertion. When a partition is full, the oldest entry is evicted. Eviction under flood is the main way loops could reappear; the TTL still bounds them, and the flood scenario in the simulator measures it.

### SOS store (store-and-forward)

- Holds the latest verified SOS frame per `sender_key_id`, up to 64 senders *(tunable)*. Higher `sos_seq` supersedes; equal `sos_seq` with a different digest is ignored (first wins).
- On a new link (after HELLO), the node sends its stored SOS frames that still have `ttl > 0`, highest priority first, at most 16 per new link.
- `SOS_CANCEL` removes the entry and is itself stored for its lifetime so late arrivals of older beacons are rejected.
- Rationale: in a disaster the mesh is sparse and people move. Flooding only at origination time misses anyone not connected at that moment. This is the main reason SOS can reach beyond the connected component at send time.

### Outbound queues

- One priority queue per link, 3 classes (critical, ack, normal). Frames are stored once (`Rc<[u8]>`) and referenced by each link queue.
- Per-link cap 64 frames, global cap 512 *(tunable)*. When full, drop the oldest lowest-priority frame. A critical frame is never dropped to make room for a normal one.
- Global relay budget: at most 20 relayed frames/s per node *(tunable)*, own SOS exempt. Limits battery drain under flood.

### Peer table

- Capacity 16 links *(tunable; real BLE limits are lower, about 7 on many Android devices)*. `link_up` beyond capacity returns `LinkRejected`.
- Per link: `LinkId`, slot index (for bitmasks), `max_write_len`, state (`Connected`, `HelloDone`), claimed `sender_key_id`, rate buckets, one reassembler, counters (malformed, invalid_sig, dropped_rate), last_rx.
- Duplicate links (both phones connected as central and as peripheral): after both HELLOs, the side with the lower `sender_key_id` keeps the link where it is central; core emits `Action::Disconnect` for the other.

### Limits of "per-peer"

Until Phase 2 there is no stable peer identity, so "per-peer" means per link. An attacker who reconnects or rotates its BLE address gets fresh buckets. The global relay budget and dedup partitions bound the damage, not the per-link limit. Stated in the threat model.

---

## 6. Simulator

Lives in `core/src/sim/` behind feature `sim`.

### Model

- **Discrete-event, single-threaded.** Event queue ordered by `(time_ms, seq)` with a monotonically increasing `seq`, so ties are deterministic. No wall clock, no threads, no `HashMap` iteration order in anything that affects output (`BTreeMap` or `Vec` only).
- **Seed.** One `u64` seed. Each node's `RandomSource` and each link's loss stream are derived as `SplitMix64(seed ^ hash(stream_name, index))`, so adding a node does not change other nodes' streams.
- **Node.** A real `Node<SimClock, SimRng, InsecureSimVerifier, SimSigner>`, position `(x, y)` in meters, `max_links` (default 7), behavior (honest or one of the adversaries).
- **Radio.** Unit disk: nodes within `range` (default 20 m) can link. Optional gray zone 20-30 m with loss increasing linearly to 100 % (matches Spike B3). Discovery delay per pair: uniform 0.5-3 s *(tunable)*.
- **Link.** `max_write_len` per link drawn from a profile: `{20, 182, 244, 512}` or fixed. Latency per PDU: 15 ms + jitter. Throughput cap: 50 PDUs/s per direction *(tunable)*. Per-PDU loss probability `p`. Link up/down can be scripted.
- **Connection policy.** Each node connects to the nearest neighbors up to `max_links`, which is what a real BLE stack forces. This means the logical graph is a subgraph of the unit disk graph, which matters for dense crowds.
- **InsecureSimVerifier.** A "signature" is a 64-byte value derived from `(sim secret, signed region)` that honest sim nodes can produce and adversary nodes cannot. Lets the simulator test "invalid frames are not cached or relayed" before real crypto exists. Not usable outside `sim`.

### Topologies

| Name | Parameters | Default |
|---|---|---|
| `line(n, spacing)` | 15 m spacing: only adjacent nodes in range | n = 10 |
| `grid(w, h, spacing)` | 15 m spacing: 4-neighborhood (diagonal 21.2 m > 20 m) | 10 x 10 |
| `random(n, width, height)` | uniform positions from the seed | 200 nodes in 200 m x 200 m |
| `ring(n)` | loop for duplicate tests | 12 |
| `clusters` | dense groups joined by thin bridges | for store-and-forward |

### Adversaries

`Flooder` (max-rate STATUS or SOS), `Forger` (invalid signatures), `Replayer` (re-sends captured valid frames later), `TtlInflater` (relays with ttl 255), `TtlLowerer` (relays with ttl 0 first), `IdSquatter` (new frame reusing a seen `message_id`), `Garbage` (random PDUs), `Reconnector` (drops and re-creates links to reset buckets).

### Metrics

Delivery ratio per destination, latency, hops, transmissions per node, duplicate receptions, queue drops by class, peak dedup/peer/queue sizes, trace hash (for determinism).

### Scenarios (each a test with fixed seed and asserted thresholds)

| ID | Scenario | Assertion |
|---|---|---|
| S1 | Line 10, SOS from node 0, ttl = k for k in 0..=9 | Reaches exactly nodes 1..=k+1 |
| S2 | Grid 10 x 10, SOS from a corner, no loss | Every node within TTL receives it exactly once (app-level) |
| S3 | Random 200 nodes, loss 0 / 10 / 30 % | Delivery ratio above thresholds set from first runs; transmissions per node bounded |
| S4 | Ring 12 | Each node relays each frame at most once (+1 TTL upgrade) |
| S5 | Flooder next to SOS sender | SOS delivered to all reachable nodes within N s; memory caps never exceeded; flooder's frames do not pass the first hop at full rate |
| S6 | Forger | Forged frames delivered to nobody's app, never in any dedup cache, never relayed |
| S7 | IdSquatter sends a fake frame with a real frame's id first | Real frame still delivered everywhere |
| S8 | TtlInflater | Received TTL never exceeds type max; reach is bounded by max TTL |
| S9 | TtlLowerer on a path | Re-relay with higher TTL restores reach |
| S10 | Dedup eviction under STATUS flood | SOS dedup entries survive; no SOS re-delivered to app |
| S11 | Two clusters, bridge node appears after 5 min | Active SOS crosses via store-and-forward; cancelled SOS does not |
| S12 | Mixed MTU path including a 20-byte link | Frame delivered; fragment loss never leaves stuck buffers after 2 s |
| S13 | Clock skew: nodes with wall time off by -3 h .. +2 h | Behavior matches freshness policy; `clock_suspect` set correctly |
| S14 | Dense crowd: 100 nodes in 15 m x 15 m, `max_links = 7` | Delivery still reaches all; transmissions per node bounded (storm test) |
| S15 | Same seed run twice | Identical trace hash. Different seed: different hash |
| S16 | Garbage and Reconnector | No panic; global relay budget holds |

The simulator verifies logic, not radio performance. Collisions, connection-interval scheduling, and OS background throttling are not modeled.

---

## 7. Test plan and fuzz targets

### Unit and property tests

- Codec: round-trip for every type; every bound at `max` and `max + 1`; each validation rule has a failing case; canonical re-encode equality.
- Fragmenter/reassembler: every MTU from 20 to 512 round-trips 1..=315 byte frames; gap, duplicate, reorder, wrong count, timeout, oversize, new index 0 mid-buffer.
- Dedup, rate limit, queue, SOS store: capacity, expiry, eviction order, partition isolation, supersede rules, using a manual test clock.
- Relay pipeline: one test per step in section 5, including "invalid frame is never inserted" and "duplicate with different digest does not count".
- `proptest`: decode of arbitrary bytes never panics; encode(decode(x)) == x when decode succeeds.
- Test vectors in `spec/test-vectors/` checked by `tests/vectors.rs`.
- Feature matrix in CI: default, `unauthenticated`, `sim`, all.

### Fuzz targets (`core/fuzz/fuzz_targets/`)

| Target | Input | Checks |
|---|---|---|
| `frame_decode` | raw bytes | no panic; canonical round-trip |
| `payload_decode` | type byte + bytes | no panic; round-trip |
| `link_pdu_decode` | raw bytes | no panic |
| `reassembly` | sequence of `(link, time delta, pdu)` | no panic; per-link buffer `<= 315`; buffers gone after timeout |
| `node_inputs` | `arbitrary` sequence of link_up/down, PDUs, timeouts, app commands | no panic; all bounded structures stay within caps |

CI runs `cargo +nightly fuzz build` on every push, and a 60-second smoke run per target on `main` *(optional, Q11)*.

---

## 8. `docs/THREAT_MODEL.md` outline (one page, written during Phase 1)

1. **Scope and assets:** SOS delivery, sender location and identity, device battery and availability, user trust in what the UI shows.
2. **Attacker model:**
   - A1 passive radio observer nearby (one or several sniffers).
   - A2 active attacker with commodity phones or BLE dev boards in radio range.
   - A3 malicious user of a genuine app build.
   - Out of scope: compromised OS, physical access, global or state-level adversary, RF jamming.
3. **Security properties by phase** (table: integrity, sender consistency, confidentiality, availability; Phase 1 none vs Phase 2 planned).
4. **Threats and mitigations:**
   - Forged SOS (false alarms, luring people to a place). Signatures prove only that the sender holds a key, not that the emergency is real. Mitigation is UI and process, not crypto.
   - Forged or false-reassurance ACKs.
   - SOS_CANCEL forgery suppressing a real SOS.
   - Tracking via identifiers: `sender_key_id`, BLE address, GATT layout, HELLO, timing, location in SOS.
   - Spam and flooding: radio, CPU, battery, dedup eviction, Sybil keys, reconnect to reset limits.
   - Replay in time and place.
   - Cache poisoning and suppression: id squatting, TTL lowering, TTL inflation.
   - Parser attacks (memory exhaustion, panics).
5. **Explicitly not defended** (list).
6. **Residual risk and required user-facing wording** (not a replacement for 119; "seen by a device" vs "help is coming").

---

## 9. Open questions for the maintainer

| ID | Question | Options | Recommendation | Reason |
|---|---|---|---|---|
| Q1 | Transport boundary | A: poll-based (`handle_pdu` / `poll_transmit`), with Clock, Rng, Verifier, Signer as traits. B: `Transport` trait that `Node` calls (`try_send`, `disconnect`) | **A** | Stricter sans-I/O, per-link backpressure, no callbacks into foreign code. It deviates from the literal wording "BLE I/O injected through traits" in CLAUDE.md, so it needs your decision. If you want B, the trait becomes a thin adapter over A. |
| Q2 | What verifies frames in Phase 1 default build | A: no verifier shipped (default build cannot relay until Phase 2). B: ship a "structural only" verifier in default | **A** | Rule 8 says only verified packets are relayed. A structural verifier would be "unauthenticated" under another name. Tests use `InsecureSimVerifier` under `sim`. |
| Q3 | How a relay gets the sender's public key | A: optional 32 B key in frame (`KEY_INCLUDED`). B: key id only, keys learned via HELLO | **A** | Multi-hop receivers never saw the sender's HELLO. B means SOS from strangers is unverifiable. Cost: 32 B per frame, still 2 PDUs at MTU 185. |
| Q4 | Identity lifetime (tracking vs. consistency) | A: stable key per install. B: rotating key (per app start or per 24 h); stable key only for contacts (Phase 2). C: new key per SOS incident | **B** | A stable id in every frame is a tracking beacon for anyone with a sniffer. C breaks "this is the same person updating their SOS". B keeps consistency within an incident. Decide now because the `sender_key_id` semantics depend on it. |
| Q5 | Timestamp policy | A: hard window. B: soft only. C: hard wide window + `clock_suspect` flag | **C** (+1 h future, lifetime + 1 h past) | Offline phones with wrong clocks must not lose SOS. Replay defense in Phase 2 still needs some bound. Expiry always uses local monotonic time. |
| Q6 | `message_id` size | 8 or 16 bytes | **8** | Dedup key is `(sender_key_id, message_id)`, so collisions are per sender. 8 B random is ample. |
| Q7 | Flood control | A: pure flooding. B: counter-based suppression with jitter. C: probabilistic gossip | **B** | Pure flooding storms in crowds (S14). Gossip loses messages randomly at sparse edges, bad for SOS. B is deterministic given the seed and easy to reason about. Thresholds tuned by sim. |
| Q8 | SOS_CANCEL in the `unauthenticated` build | A: honor it. B: show it in UI but keep relaying and storing the SOS. C: ignore | **B** | Without signatures anyone can cancel anyone's SOS. A false "cancelled" is worse than a stale SOS. |
| Q9 | Free text in STATUS | A: codes only. B: codes + text <= 120 B | **B** | Codes cannot cover real needs. 120 B is about 40 Korean characters. Risk: abuse text and longer frames; bidi/control chars rejected. |
| Q10 | Unknown types and flags | A: drop. B: relay opaquely | **Drop types; split flags into critical/ignorable** | Relaying unknown types lets spam bypass type limits. Cost: old and new versions partition when types are added, so type additions require a version plan. |
| Q11 | CI fuzzing depth | A: build only (rule 9). B: build + 60 s smoke run per target | **B on `main` only** | Cheap way to catch regressions; PRs stay fast. |
| Q12 | `no_std` core | A: `std`. B: `no_std + alloc` | **A** | No embedded target is planned. Switching later is possible since core does no I/O. |
| Q13 | HEARD ack | A: automatic link-local ACK. B: none | **A** | Tells the victim "N devices nearby received your SOS", which matters for behavior (stay put, save battery). Bounded by ttl = 0. Risk: an attacker can fake HEARD to give false reassurance; UI must word it carefully. |
| Q14 | Default/max TTL for SOS | 8/12 as proposed, or smaller | **8/12, revisit after S3 and S14** | Not grounded in data yet. |
| Q15 | Simulator PRNG | Own SplitMix64 or `rand_chacha` | **Own SplitMix64** | Trace stability across dependency versions; it is not used for security. |

---

## 10. Risks and assumptions that need confirmation

| ID | Risk or assumption | Impact | How to confirm |
|---|---|---|---|
| R1 | iOS cannot put custom data in advertisements (only local name and service UUIDs, and in background only the overflow area). So SOS must travel over GATT connections, not advertisement broadcast. | The design is connection-based. Connection limits per phone (often about 7 on Android, unclear on iOS) cap the mesh degree. | Phase 3 measurement. Sim scenario S14 with `max_links`. |
| R2 | iPhone-to-iPhone discovery when **both** are in background is not covered by Spike 0 (only iPhone with Galaxy). Background overflow-area scanning between two iPhones is reported to be unreliable, especially with the screen off. | A mesh made mostly of iPhones in pockets may not form. This could be the single largest risk to the project. | Needs a second iPhone. Should be tested before Phase 3 UI work. |
| R3 | MTU values: assumed min 23, common 185 on iOS. | Frame needs up to 20 PDUs at minimum MTU; slow but works. | Log negotiated MTU in Phase 3. |
| R4 | 20 m range is line-of-sight with two phones. Bodies, pockets, rubble reduce it. | Sim defaults may be optimistic. | Sweep range 10-30 m in sim; measure indoors in Phase 3. |
| R5 | "Verified" means integrity and sender consistency only. Anyone can create a key and send a valid forged SOS (Sybil). | Rule 8 protects caches, not truth. Users and integrators may misread "verified". | Threat model and UI wording. |
| R6 | Stable identifiers enable tracking (sender key id, BLE address, GATT service UUID itself reveals "Bonghwa user"). | Privacy harm in normal times when the app runs in background. | Q4 decision; consider running the mesh only in an "emergency mode". |
| R7 | Battery cost of continuous scanning, advertising, HELLO, and store-and-forward is unmeasured (Spike D2 not done). | Unacceptable drain kills adoption. | Phase 3 measurement. |
| R8 | Android 17 foreground service type (`connectedDevice`) and Play policy; `BLUETOOTH_SCAN` with `neverForLocation`. | Possible store rejection or background kill. | Check current policy before Phase 3. |
| R9 | iOS user force-quit delivery (Spike C4) unresolved. | Already excluded from guarantees. | Phase 3 test with our own app. |
| R10 | Simulator is unit-disk, no collisions, no OS throttling. | Results show logic correctness, not field performance. Easy to over-trust. | Label results accordingly. |
| R11 | Embedding in 안전디딤돌: their background mode, permission, and binary size constraints are unknown. | May force a different integration shape (e.g., no foreground service). | Contact before Phase 3. |
| R12 | Version partition: `version != 1` and unknown types are dropped. | Any v2 rollout splits the mesh during transition. | Define a compatibility policy before v2. |
| R13 | Per-link rate limits are reset by reconnecting. | Spam bounded only by global budgets. | Sim S16; Phase 2 identity does not fully fix it (Sybil). |
| R14 | Clock skew of offline phones assumed under 1 h. | Wider skew drops SOS under Q5 policy. | Field data unavailable; keep window conservative. |
