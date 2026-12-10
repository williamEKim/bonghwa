# Parameters

Every tunable value and every behavior-relevant constant of `bonghwa-core`, with its default, unit, rationale, where it is defined, and which simulator scenarios exercise it.

`core/tests/parameters.rs` parses the two tables below and fails if a row is missing, a row names something that does not exist, or a default differs from the code. Change the code and this file together.

Rationale wording:
- **No basis; estimate.** Nobody measured or derived it. It is a placeholder for the simulator or field data to replace.
- **Derived.** Follows from another value or an invariant stated in the row.
- **Measured.** Backed by `docs/SPIKE0.md` or simulator results (cited).

Default formats: integers as plain digits; rates as `tokens / period ms, burst N`; ranges as `lo..=hi`; lists as `[a, b]`.

Scenario IDs: S1-S19 are in `docs/PHASE1_DESIGN.md` section 6. S20 (density and suppression sweep), S20j (relay jitter sweep), S21 and S21m (store-filling key-churn spammer, late link), S22 (Q16 comparison), S23 (scattering carriers), and AMP (re-processing of evicted dedup entries) are defined in `docs/SIMULATOR.md`.

## Config (`core/src/config.rs`, `Config::default`)

| Name | Default | Unit | Rationale | Defined in | Scenarios |
|---|---|---|---|---|---|
| `max_links` | `16` | links | Upper bound of the 16-bit link mask in dedup entries (`MAX_SLOTS`), not a platform figure. Real platforms allow fewer concurrent connections; the design assumes 7 for the simulator. No measurement on the test phones. | `core/src/config.rs` | S14, S20 |
| `link_bytes` | `4096 / 1000 ms, burst 8192` | bytes | v1 spec constant (`spec/WIRE_FORMAT.md`). No basis; estimate. About 3x the byte rate of the critical frame budget at the largest frame (4 x 315 B/s), so frame budgets bind first. | `core/src/config.rs` | S5, S16 |
| `link_critical_frames` | `4 / 1000 ms, burst 16` | frames | v1 spec constant (`spec/WIRE_FORMAT.md`). No basis; estimate. One relayed beacon per incident per 30 s needs far less; burst covers store-and-forward of up to 16 stored beacons on a new link. | `core/src/config.rs` | S5, S17, S21 |
| `link_normal_frames` | `8 / 1000 ms, burst 16` | frames | v1 spec constant (`spec/WIRE_FORMAT.md`). No basis; estimate. | `core/src/config.rs` | S10, S16 |
| `link_tx_critical_frames` | `4 / 1000 ms, burst 12` | frames | Derived from the v1 spec constant receive budget (`spec/WIRE_FORMAT.md`): the receiver's `link_critical_frames` rate, with a smaller burst to absorb delivery jitter. A neighbor that sends faster than the receiver accepts loses frames at random at the receiver; pacing keeps them in the sender's queue, where flows are scheduled fairly (FAIR sweep). Assumes the peer runs the spec budgets (see "Pacing assumes the peer's receive budget" below). | `core/src/config.rs` | FAIR, S17, S21 |
| `link_tx_normal_frames` | `8 / 1000 ms, burst 12` | frames | Derived from the v1 spec constant receive budget (`spec/WIRE_FORMAT.md`): the receiver's `link_normal_frames` rate, smaller burst, as above. | `core/src/config.rs` | FAIR, S10 |
| `hello_rekey` | `1 / 30000 ms, burst 2` | HELLOs | Maintainer decision (step 2 review). Legitimate key changes happen every 15 min or after an incident; burst 2 covers a rotation right after link setup. | `core/src/config.rs` | S16 |
| `malformed_limit` | `8` | inputs | No basis; estimate. Tolerates occasional corruption; a stream of garbage gets disconnected within a minute. | `core/src/config.rs` | S16 |
| `malformed_window_ms` | `60000` | ms | No basis; estimate. | `core/src/config.rs` | S16 |
| `hello_min_interval_ms` | `10000` | ms | No basis; estimate. Six times faster than `hello_interval_ms`, so honest peers never hit it. | `core/src/config.rs` | S16 |
| `hello_interval_ms` | `60000` | ms | Derived: must be well below `peer_idle_timeout_ms` (a third). | `core/src/config.rs` | S11 |
| `peer_idle_timeout_ms` | `180000` | ms | No basis; estimate. Three missed HELLOs. | `core/src/config.rs` | S11, S16 |
| `origin_sos` | `1 / 20000 ms, burst 3` | frames per key | Derived from the beacon schedule: 3 beacons in the first 60 s (burst 3), then one per 120 s. | `core/src/config.rs` | S5, S17 |
| `origin_cancel` | `1 / 20000 ms, burst 3` | frames per key | Derived from the cancel schedule: 3 repeats within 90 s. | `core/src/config.rs` | S11 |
| `origin_ack` | `6 / 60000 ms, burst 3` | frames per key | No basis; estimate. | `core/src/config.rs` | S17 |
| `origin_status` | `6 / 60000 ms, burst 3` | frames per key | No basis; estimate. | `core/src/config.rs` | S10 |
| `origin_table_capacity` | `256` | keys | No basis; estimate. Per-key limits only stop naive senders (`docs/THREAT_MODEL.md`); a key-churning sender always gets a fresh bucket. | `core/src/config.rs` | S17, S21 |
| `dedup_critical_capacity` | `512` | entries | No basis; estimate. About 56 B per entry (28 KB). | `core/src/config.rs` | S17, S20, S22 |
| `dedup_normal_capacity` | `1536` | entries | No basis; estimate. STATUS is in its own partition so it cannot evict SOS. | `core/src/config.rs` | S10, S17 |
| `dedup_ttl_ms` | `1800000` | ms | Derived: must exceed `freshness_past_s + freshness_future_s` (25 min) with margin; 30 min. | `core/src/config.rs` | S13, S18, S22 |
| `freshness_past_s` | `1200` | s | No basis; estimate. Must cover multi-hop and store-and-forward delay plus clock skew; 20 min chosen in the design (5.3). Relay window: older SOS are only shown (`sos_display_window_s`). | `core/src/config.rs` | S13, S19, S22 |
| `freshness_future_s` | `300` | s | No basis; estimate. Covers clock skew only. | `core/src/config.rs` | S13 |
| `clock_suspect_future_s` | `60` | s | No basis; estimate. | `core/src/config.rs` | S13 |
| `link_quota_percent` | `25` | % | No basis; estimate. With 25 %, at least four links must collude to fill a structure. In the dedup cache a link at its share evicts its own oldest entry for a new one (never refused for quota). In the SOS store a new incident from a link at its share is refused (an incident already stored is still updated; eviction inside the share was tried and reverted, `docs/SIMULATOR.md` finding 2b); how many links delivered an entry is not used: it is not evidence. In link queues and the relay scheduler it caps one ingress link's waiting frames. | `core/src/config.rs` | S17, S21 |
| `sos_store_capacity` | `64` | incidents | No basis; estimate. | `core/src/config.rs` | S11, S19, S21, S22 |
| `sos_store_ttl_ms` | `3600000` | ms | Maintainer decision (Q16 option C): 60 min location retention, capped by `MAX_SOS_RETENTION_MS`. The node uses `min(sos_store_ttl_ms, 1000 x max(sos_display_window_s, freshness_past_s))`, so lowering the display window shortens retention. | `core/src/config.rs` | S19, S22, S23 |
| `sos_display_window_s` | `3600` | s | Maintainer decision (Q16 option C): an SOS 20-60 min old is shown as late, never relayed or stored; stored beacons up to this age go to new links with TTL 0. The app may lower it (at most `MAX_SOS_RETENTION_MS`). Window length not swept. | `core/src/config.rs` | S22, S23 |
| `sos_forward_per_link` | `16` | beacons | Derived: matches the `link_critical_frames` burst; outbound pacing sends the first 12 at once and the rest at 4 per second. | `core/src/config.rs` | S11, S21 |
| `jitter_critical_ms` | `10..=100` | ms | No basis; estimate. Swept in S20j (`docs/SIMULATOR.md`); not changed. | `core/src/config.rs` | S20, S20j |
| `jitter_other_ms` | `50..=500` | ms | No basis; estimate. | `core/src/config.rs` | S20 |
| `suppress_sos` | `3` | duplicates | Maintainer decision (phase 1 hardening, item 5) from S20: k = 2-4 behaved almost the same, 6 was unreachable for most nodes. | `core/src/config.rs` | S20, S20j |
| `suppress_ack` | `4` | duplicates | No basis; estimate. | `core/src/config.rs` | S20 |
| `suppress_status` | `3` | duplicates | No basis; estimate. | `core/src/config.rs` | S20 |
| `link_queue_capacity` | `64` | frames | No basis; estimate. | `core/src/config.rs` | S5, S14 |
| `global_queue_capacity` | `512` | frames | No basis; estimate. | `core/src/config.rs` | S5, S14 |
| `relay_budget` | `20 / 1000 ms, burst 20` | frames | No basis; estimate. The flood defense line (`docs/THREAT_MODEL.md`). | `core/src/config.rs` | S5, S14, S17, S20 |
| `key_rotation_ms` | `900000` | ms | Matches typical BLE resolvable private address rotation (about 15 min) on iOS and Android (design 4.3). Not measured on the test phones. | `core/src/config.rs` | (none) |
| `beacon_offsets_ms` | `[0, 30000, 60000]` | ms | No basis; estimate. Fast repeats early, when a lost first beacon matters most. | `core/src/config.rs` | S19, S20 |
| `beacon_interval_ms` | `120000` | ms | No basis; estimate. Battery against latency for late neighbors. | `core/src/config.rs` | S19, S22 |
| `cancel_offsets_ms` | `[0, 30000, 90000]` | ms | No basis; estimate. | `core/src/config.rs` | S11 |
| `sos_ttl` | `8` | hops | No basis; estimate (design Q14: 8 or 12, revisit after simulation). At the 20 m range assumption from `docs/SPIKE0.md`, 8 hops is at most about 160 m. | `core/src/config.rs` | S1, S2, S20 |
| `status_ttl` | `4` | hops | No basis; estimate. | `core/src/config.rs` | S10 |
| `ack_ttl` | `8` | hops | Derived: same reach as the SOS it answers. | `core/src/config.rs` | (none) |
| `heard_memory_per_link` | `64` | incidents | Derived: matches `sos_store_capacity`. | `core/src/config.rs` | (none) |
| `max_pending_events` | `1024` | events | No basis; estimate. Must be polled promptly (`docs/INTEGRATION.md`). | `core/src/config.rs` | S21 |

## Pacing assumes the peer's receive budget

`link_tx_critical_frames` and `link_tx_normal_frames` pace what a node sends on a link so that it never exceeds what the **peer** accepts on that link (`link_critical_frames`, `link_normal_frames` at the peer). The peer's values are not on the wire and are not negotiated.

- **The receive budgets are v1 spec constants:** `link_critical_frames` (4/s, burst 16), `link_normal_frames` (8/s, burst 16) and `link_bytes` (4096 bytes/s, burst 8192) are fixed in `spec/WIRE_FORMAT.md`, section "Per-link receive budget (normative, v1)". A v1 receiver must accept at least these; a v1 sender must not send faster. The values themselves remain estimates; the spec fixes them so that both ends agree.
- **The Config fields remain** for the simulator and tests, and an app may raise them. `Config::validate` rejects receive budgets below the v1 spec minimums (`V1_MIN_LINK_CRITICAL_FRAMES`, `V1_MIN_LINK_NORMAL_FRAMES`, `V1_MIN_LINK_BYTES` in `core/src/config.rs`; rate and burst are each compared), and the defaults are these constants. It also checks that a node's send pacing is at most its **own** receive budget (rate and burst).
- **Announcing the receive budget in HELLO is a Phase 2 candidate**, not decided (wire change, belongs with the Phase 2 HELLO).
- **A mismatch with a peer of another version or config cannot be detected.** If the peer accepts less than this node sends, the excess is dropped at random by the peer's budget, as it was before pacing, and fair scheduling in this node's queue no longer protects a genuine frame on that link (S21 4 devices before pacing: shown at X 12/20). If the peer accepts more, the link is under-used: frames wait longer in this node's queue, nothing is lost. `NodeStats::rate_limited` at the receiver is the only sign. See `docs/THREAT_MODEL.md`, section 6.

## Constants (not configurable)

| Name | Default | Unit | Rationale | Defined in | Scenarios |
|---|---|---|---|---|---|
| `MAX_PAYLOAD_LEN` | `192` | bytes | Maintainer decision (step 1 review). Largest v1 payload is 134 bytes; the rest is headroom for v2. | `core/src/limits.rs` | S12 |
| `MAX_FRAME_LEN` | `315` | bytes | Derived: header 27 + key 32 + payload 192 + signature 64. | `core/src/limits.rs` | S12 |
| `MIN_LINK_WRITE_LEN` | `20` | bytes | Derived: ATT default MTU 23 minus 3. | `core/src/limits.rs` | S12 |
| `MAX_LINK_WRITE_LEN` | `512` | bytes | Derived: largest ATT attribute value. | `core/src/limits.rs` | S12 |
| `MAX_FRAGMENTS` | `32` | PDUs | Derived: 315 bytes at 16 bytes per PDU need 20; 32 leaves room. | `core/src/limits.rs` | S12 |
| `REASSEMBLY_TIMEOUT_MS` | `2000` | ms | No basis; estimate. A full frame at the smallest MTU is 20 PDUs; at 50 PDUs/s that is 0.4 s. | `core/src/limits.rs` | S12 |
| `MAX_TEXT_LEN` | `120` | bytes | Maintainer decision (Q9). | `core/src/limits.rs` | S10 |
| `MAX_SLOTS` | `16` | links | Derived: width of the `u16` link mask in dedup entries. | `core/src/dedup.rs` | S14 |
| `MAX_LINKS_PER_KEY` | `2` | links | Maintainer decision (phase 1 hardening, item 1). Two links per peer key cover both GATT roles; a third is refused. Automatic duplicate-link closing is off until Phase 2 binds HELLO to the link. | `core/src/peers.rs` | S16 |
| `MAX_SOS_RETENTION_MS` | `3600000` | ms | Maintainer decision (Q16 option C): the 60 min retention promise in `docs/THREAT_MODEL.md` section 5. Upper bound for `sos_store_ttl_ms` and `sos_display_window_s`. | `core/src/config.rs` | S22 |
| `MAX_TTL_CRITICAL` | `12` | hops | Design 4 (Q14 upper option). Clamp for SOS, SOS_CANCEL, ACK/RESPONDER. | `core/src/relay.rs` | S8, S18 |
| `MAX_TTL_STATUS` | `6` | hops | No basis; estimate. | `core/src/relay.rs` | S8 |
| `MAX_RELAYS_PER_FRAME` | `2` | relays | Maintainer decision (Phase 1 design decisions, TTL-raising replay): first relay plus one TTL upgrade. | `core/src/relay.rs` | S4, S9, S18 |
