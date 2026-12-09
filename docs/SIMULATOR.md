# Simulator

Deterministic discrete-event simulator in `core/src/sim/` (feature `sim`). Scenario tests S1-S19 are in `core/tests/sim.rs`; the sweeps S20-S22 are in `core/examples/sim_report.rs`:

```
cargo test --release --features sim --test sim -- --nocapture
cargo run --release --features sim --example sim_report        # all sweeps
cargo run --release --features sim --example sim_report s22    # one
```

**The simulator checks relay logic and compares options under stated assumptions. Its numbers are not predictions of field delivery or latency** (`docs/THREAT_MODEL.md`, R10).

## 1. Model

- Every honest node is a real `Node` with the insecure test signer and verifier, driven only through its public sans-I/O API.
- Events are ordered by `(time_ms, sequence)`. All randomness comes from SplitMix64 streams derived from one seed. All maps are ordered. S15 checks that the same seed gives the same trace hash.
- **In range** is an explicit graph (line, ring, grid, complete, random with a given average degree). Two nodes in range try to link after a setup delay of 0.5-3 s (scan, connect, service discovery, MTU exchange). The lower index is central.
- **`max_links`:** 7 by default in the simulator (platform connection cap assumption), not the `Config` default of 16. If either side's table is full, the pair retries every 30 s. Dropped links (idle, malformed input, duplicate link) also retry after 30 s.
- **Link timing:** each link draws a connection interval from 30-100 ms at setup. A side that has frames waits for the next connection event (uniform within one interval), sends up to 4 PDUs per event, then waits one interval for the next batch. Delivery is 1-5 ms after the event.
- **Loss:** each PDU is lost independently with the configured probability (0, 5, 20 % in the scenarios; 10 and 30 % in S3). A lost fragment loses its frame (reassembly times out after 2 s).
- **Write length:** 244 bytes (ATT MTU 247) by default; S12 draws `{20, 182, 244, 512}` per link.
- **Background throttling (approximation):** per node, from a start time, the node is suspended for `suspend_ms` out of every `period_ms`. While suspended it runs no timers and sends nothing; PDUs addressed to it are held and handed over when it resumes. While awake, an extra send delay can be added.
- **Wall clocks:** simulation time plus a per-node offset (S13).
- **Adversaries** are endpoints with links but no `Node`: they write PDUs directly, not paced by connection events and not limited by budgets of their own. Spammers sign with their *own* keys (valid signatures, the A3 attacker). Forgers and squatters cannot sign other senders' frames. Replayers re-send captured bytes.
- **Q16 options** are simulator-only switches on `Node` (`Node::set_late_sos`, `cfg(feature = "sim")`) or plain `Config` values. None of them is part of the shipped configuration.

## 2. Where this differs from real BLE

| Simulated | Real BLE (expected) | Effect on results |
|---|---|---|
| No radio collisions, no interference, independent per-PDU loss | Bursty loss, collisions in dense groups, 2.4 GHz Wi-Fi interference | Dense results (S14, S20 complete) are optimistic. |
| Fixed connection interval per link, 4 PDUs per event | OS chooses intervals (iOS often 15-30 ms foreground, much longer in background); PDUs per event depend on the stack and data length extension | Latencies are indicative only. |
| Links form 0.5-3 s after coming into range, retry every 30 s | Discovery depends on advertising and scan duty cycles; background scanning on iOS is much slower (`docs/SPIKE0.md`) | Store-and-forward timing in S11, S19, S22 depends on this. |
| Unit-disk in-range graph, explicit edges | Range varies with body, pocket, walls; 20 m typical, 25-30 m gray zone (SPIKE0) | Topologies are abstractions, not geometry. |
| Throttling as periodic full suspension | iOS: unpredictable background execution; force-quit stops delivery (SPIKE0) | Throttle model is a stress test, not a model of iOS. |
| `max_links` = 7 for every node | Platform limits differ (Android often 7-10, iOS undocumented) and the app may reserve slots | Slot exhaustion by attacker devices (S21) depends on this. |
| Adversaries send without pacing | Attackers are limited by the same radio | Attack rates are upper bounds. |
| Signing and verification are free | Ed25519 verification costs CPU on every hop | No CPU or battery model. |

## 3. Scenarios

S1-S19 are defined in `docs/PHASE1_DESIGN.md` section 6. Notes on how they are run:

| ID | Implementation and assertion | Status |
|---|---|---|
| S1 | Line 12, origin TTL k = 0..9: received by exactly nodes 1..=k+1 | pass |
| S2 | Grid 10 x 10: within TTL + 1 hops exactly once, nobody beyond | pass |
| S3 | Random 200, average degree 5, loss 0/10/30 %: delivery within 5 min at least 0.99/0.95/0.80 (thresholds from first runs, which gave 1.000 for all three) | pass, numbers below |
| S4 | Ring 12, two SOS: no honest node sends any frame more than twice on any link | pass |
| S5 | Non-churning SOS and STATUS flooders (200 frames/s) next to the origin: SOS reaches all; peaks within every cap | pass |
| S6 | Forger with random signatures: no forged incident delivered anywhere | pass |
| S7 | Id squatter re-sends every frame it hears with other content and a bad signature: genuine SOS reaches all | pass |
| S8 | TTL inflater (sets 255) next to node 1: farthest receiver is node 13 (clamp 12); no honest frame on air above TTL 11 | pass |
| S9 | TTL lowerer (sets 0) races node 1's relay to node 2: reach restored to node 9 by the upgrade re-relay | pass |
| S10 | Key-churning STATUS flood next to three nodes for 10 min: SOS delivered, no duplicate deliveries, critical partition far from full | pass |
| S11 | Two 5-cliques, bridge at 5 min: the active SOS crosses (store-and-forward), the cancelled one does not | pass |
| S12 | Mixed write lengths including 20: delivered to at least 28 of 29; no reassembly bytes held after the run | pass |
| S13 | Receiver clock offsets -30 .. +61 min: shown iff -5 min <= offset <= +60 min (late, not relayed, above +20 min) | pass |
| S14 | 100 nodes all in range, `max_links` 7: first-beacon delivery at least 0.99; SOS frames on air at most 2 per link direction | pass, numbers below |
| S15 | Same seed twice: identical trace hash; another seed: different | pass |
| S16 | Garbage source that reconnects every 5 s: SOS delivered; relays within the global budget | pass |
| S17 | 1/3/5 attacker devices, each with a key-churning SOS and STATUS spammer next to three nodes of a 20-node graph: per-link dedup quotas hold; delivery measured | pass (quota), numbers below |
| S18 | TTL-raising replayer next to four nodes of a 4 x 4 grid: no honest node sends a frame more than twice on any link; no honest frame above TTL 11 | pass |
| S19 | Victim sends 3 beacons and dies; a second group bridges 10, 19, 25 min later: delivered iff the last beacon is under 20 min old | pass, numbers below |
| S20 | Density and suppression sweep (new) | numbers below |
| S21 | Store-filling key-churn spammer, then a genuine SOS; late link (new) | numbers below |
| S22 | Q16 options compared (new) | numbers below |

## 4. Results

Measured locally on 2026-12-10 with the code at the commit that adds this file. Seeds are fixed, so the numbers reproduce.

#### S3, S14, S17, S19

| Scenario | Result |
|---|---|
| S3 loss 0 % | first beacon 1.000, within 5 min 1.000, p50 183 ms, p95 314 ms |
| S3 loss 10 % | first beacon 0.985, within 5 min 1.000, p50 238 ms, p95 363 ms |
| S3 loss 30 % | first beacon 0.960, within 5 min 1.000, p50 297 ms, p95 476 ms |
| S14 | 349 links, first-beacon delivery 1.000, p50 151 ms, p95 220 ms, 473 SOS frames on air for one beacon |
| S17, 1 device | delivery 0.947, p50 167 ms, p95 315 ms, peak dedup critical 208 / normal 497, store 64, evicted_early 0 |
| S17, 3 devices | delivery 0.947, p50 204 ms, p95 283 ms, peak dedup critical 470 / normal 1156, store 64, evicted_early 0 |
| S17, 5 devices | delivery 0.632, p50 222 ms, p95 385 ms, peak dedup critical 512 / normal 1536, store 64, evicted_early 3179 |
| S19 | bridge at 10 min: 5/5; 19 min: 5/5; 25 min: 0/5 |

#### S20: density and suppression sweep

One SOS beacon, loss 5 %, max_links 7, TTL 8, 5 seeds per cell. Delivery: share of nodes within TTL + 1 in-range hops that received the beacon within 25 s. Tx/beacon: SOS frames sent on air (all links) for that one beacon.

| Nodes | Density | k | Links (mean) | Delivery | p50 ms | p95 ms | Tx/beacon | Tx/node | Suppressed/node |
|---|---|---|---|---|---|---|---|---|---|
| 6 | complete | 2 | 15.0 | 1.000 | 33 | 201 | 16.8 | 2.80 | 0.37 |
| 6 | complete | 3 | 15.0 | 1.000 | 33 | 201 | 19.8 | 3.30 | 0.10 |
| 6 | complete | 4 | 15.0 | 1.000 | 33 | 201 | 20.4 | 3.40 | 0.00 |
| 6 | complete | 6 | 15.0 | 1.000 | 33 | 201 | 20.4 | 3.40 | 0.00 |
| 6 | avg deg 3 | 2 | 9.0 | 0.960 | 43 | 206 | 11.8 | 1.97 | 0.03 |
| 6 | avg deg 3 | 3 | 9.0 | 0.960 | 43 | 198 | 12.0 | 2.00 | 0.00 |
| 6 | avg deg 3 | 4 | 9.0 | 0.960 | 43 | 198 | 12.0 | 2.00 | 0.00 |
| 6 | avg deg 3 | 6 | 9.0 | 0.960 | 43 | 198 | 12.0 | 2.00 | 0.00 |
| 6 | avg deg 5 | 2 | 15.0 | 1.000 | 33 | 201 | 16.8 | 2.80 | 0.37 |
| 6 | avg deg 5 | 3 | 15.0 | 1.000 | 33 | 201 | 19.8 | 3.30 | 0.10 |
| 6 | avg deg 5 | 4 | 15.0 | 1.000 | 33 | 201 | 20.4 | 3.40 | 0.00 |
| 6 | avg deg 5 | 6 | 15.0 | 1.000 | 33 | 201 | 20.4 | 3.40 | 0.00 |
| 12 | complete | 2 | 40.6 | 1.000 | 46 | 94 | 54.8 | 4.57 | 0.27 |
| 12 | complete | 3 | 40.6 | 1.000 | 46 | 94 | 58.4 | 4.87 | 0.20 |
| 12 | complete | 4 | 40.6 | 1.000 | 46 | 94 | 60.6 | 5.05 | 0.13 |
| 12 | complete | 6 | 40.6 | 1.000 | 46 | 94 | 64.0 | 5.33 | 0.00 |
| 12 | avg deg 3 | 2 | 18.0 | 0.982 | 128 | 299 | 24.2 | 2.02 | 0.05 |
| 12 | avg deg 3 | 3 | 18.0 | 0.982 | 128 | 299 | 24.2 | 2.02 | 0.03 |
| 12 | avg deg 3 | 4 | 18.0 | 0.982 | 128 | 299 | 24.4 | 2.03 | 0.00 |
| 12 | avg deg 3 | 6 | 18.0 | 0.982 | 128 | 299 | 24.4 | 2.03 | 0.00 |
| 12 | avg deg 5 | 2 | 29.2 | 1.000 | 63 | 132 | 41.0 | 3.42 | 0.15 |
| 12 | avg deg 5 | 3 | 29.2 | 1.000 | 63 | 132 | 42.8 | 3.57 | 0.07 |
| 12 | avg deg 5 | 4 | 29.2 | 1.000 | 63 | 132 | 43.2 | 3.60 | 0.03 |
| 12 | avg deg 5 | 6 | 29.2 | 1.000 | 63 | 132 | 43.6 | 3.63 | 0.00 |
| 30 | complete | 2 | 103.8 | 1.000 | 99 | 167 | 132.0 | 4.40 | 0.29 |
| 30 | complete | 3 | 103.8 | 1.000 | 99 | 164 | 147.0 | 4.90 | 0.15 |
| 30 | complete | 4 | 103.8 | 1.000 | 99 | 164 | 150.8 | 5.03 | 0.10 |
| 30 | complete | 6 | 103.8 | 1.000 | 99 | 164 | 155.2 | 5.17 | 0.00 |
| 30 | avg deg 3 | 2 | 43.4 | 0.966 | 143 | 386 | 55.6 | 1.85 | 0.02 |
| 30 | avg deg 3 | 3 | 43.4 | 0.966 | 143 | 358 | 56.4 | 1.88 | 0.00 |
| 30 | avg deg 3 | 4 | 43.4 | 0.966 | 143 | 358 | 56.4 | 1.88 | 0.00 |
| 30 | avg deg 3 | 6 | 43.4 | 0.966 | 143 | 358 | 56.4 | 1.88 | 0.00 |
| 30 | avg deg 5 | 2 | 68.0 | 1.000 | 114 | 227 | 88.6 | 2.95 | 0.17 |
| 30 | avg deg 5 | 3 | 68.0 | 0.993 | 114 | 203 | 94.2 | 3.14 | 0.05 |
| 30 | avg deg 5 | 4 | 68.0 | 1.000 | 114 | 207 | 95.2 | 3.17 | 0.02 |
| 30 | avg deg 5 | 6 | 68.0 | 1.000 | 114 | 207 | 95.0 | 3.17 | 0.00 |
| 60 | complete | 2 | 209.2 | 1.000 | 127 | 208 | 257.6 | 4.29 | 0.33 |
| 60 | complete | 3 | 209.2 | 1.000 | 127 | 205 | 282.0 | 4.70 | 0.21 |
| 60 | complete | 4 | 209.2 | 1.000 | 127 | 204 | 296.6 | 4.94 | 0.12 |
| 60 | complete | 6 | 209.2 | 1.000 | 127 | 204 | 303.2 | 5.05 | 0.03 |
| 60 | avg deg 3 | 2 | 87.2 | 0.990 | 195 | 397 | 110.0 | 1.83 | 0.04 |
| 60 | avg deg 3 | 3 | 87.2 | 0.990 | 195 | 398 | 111.0 | 1.85 | 0.00 |
| 60 | avg deg 3 | 4 | 87.2 | 0.990 | 195 | 398 | 111.0 | 1.85 | 0.00 |
| 60 | avg deg 3 | 6 | 87.2 | 0.990 | 195 | 398 | 111.0 | 1.85 | 0.00 |
| 60 | avg deg 5 | 2 | 136.6 | 0.993 | 147 | 263 | 178.4 | 2.97 | 0.16 |
| 60 | avg deg 5 | 3 | 136.6 | 1.000 | 147 | 266 | 186.4 | 3.11 | 0.05 |
| 60 | avg deg 5 | 4 | 136.6 | 1.000 | 147 | 266 | 189.6 | 3.16 | 0.01 |
| 60 | avg deg 5 | 6 | 136.6 | 1.000 | 147 | 266 | 190.0 | 3.17 | 0.00 |

#### S21: store-filling key-churn spammer, then a genuine SOS

Line V(0) - M(1) - X(2). Spam devices send SOS with a new key per frame (2/s each) from t = 0. The genuine victim V sends at 10 min and dies after 70 s. A late node L joins X at 12 min. "via M": spam devices are next to M, so X receives spam and the genuine SOS on the same link (same quota slot). "own link": spam devices are next to X directly. 10-seed rates.

| Spam path | Devices | X displayed genuine | X stored genuine (13 min) | L received (late link) | X dedup quota rejects | X store rejects | M relay budget drops |
|---|---|---|---|---|---|---|---|
| via M | 1 | 0.00 | 0.00 | 0.00 | 3 | 112 | 0 |
| via M | 2 | 0.00 | 0.00 | 0.00 | 131 | 112 | 0 |
| via M | 4 | 0.00 | 0.00 | 0.00 | 652 | 112 | 0 |
| via M | 8 | 0.00 | 0.00 | 0.00 | 2389 | 90 | 0 |
| own link | 1 | 1.00 | 1.00 | 1.00 | 1422 | 112 | 0 |
| own link | 2 | 1.00 | 1.00 | 1.00 | 2844 | 224 | 0 |
| own link | 4 | 1.00 | 1.00 | 0.00 | 4696 | 945 | 0 |
| own link | 8 | 0.80 | 0.80 | 0.00 | 0 | 3407 | 0 |

#### S22: Q16 options for late rescuers

Victim sends SOS (3 beacons) and dies at 70 s. Cluster of 4 plus a 3-hop relay line; a rescuer connects to the end of the line 40 min after the SOS. Window for A, B, C: 60 min. Spam: 2 key-churn SOS devices (2/s each) from 2 min. Replay: 2 devices capture the victim's 3 beacons and replay them at 45, 60, 75, 90 min. Memory: peak over nodes of dedup + store + table, approximate bytes. Re-displays: SosReceived events for the victim's incident after 44 min (all nodes). Replay (other place): one device records next to the cluster, leaves at 5 min, and from 44 min plays the recording to a separate 4-node line that never heard the victim; "Far group shown" counts nodes there that displayed it. Replay tx: frames of the victim's incident sent by honest nodes after 44 min (relays caused by replays; the attackers' own 24 sends are not counted). 5 seeds.

| Option | Attack | Rescuer received | Age at rescuer (s) | Peak memory (KB) | Peak table | evicted_early | Re-displays | Replay tx | Far group shown |
|---|---|---|---|---|---|---|---|---|---|
| v1 (20 min window) | none | 0/5 | - | 1 | 0 | 0 | 0.0 | 0.0 | 0.0/4 |
| v1 (20 min window) | spam | 0/5 | - | 30 | 0 | 0 | 0.0 | 0.0 | 0.0/4 |
| v1 (20 min window) | replay (same place) | 0/5 | - | 1 | 0 | 0 | 0.0 | 0.0 | 0.0/4 |
| v1 (20 min window) | spam + replay (same place) | 0/5 | - | 28 | 0 | 0 | 0.0 | 0.0 | 0.0/4 |
| v1 (20 min window) | replay (other place) | 0/5 | - | 1 | 0 | 0 | 0.0 | 0.0 | 0.0/4 |
| (A) extended replay filter | none | 5/5 | 2401 | 1 | 0 | 0 | 0.0 | 0.0 | 0.0/4 |
| (A) extended replay filter | spam | 5/5 | 2402 | 30 | 0 | 0 | 0.0 | 0.0 | 0.0/4 |
| (A) extended replay filter | replay (same place) | 5/5 | 2402 | 1 | 0 | 0 | 0.0 | 0.0 | 0.0/4 |
| (A) extended replay filter | spam + replay (same place) | 5/5 | 2402 | 28 | 0 | 0 | 0.0 | 0.0 | 0.0/4 |
| (A) extended replay filter | replay (other place) | 5/5 | 2401 | 1 | 0 | 0 | 7.2 | 5.8 | 4.0/4 |
| (B) seq table | none | 5/5 | 2401 | 1 | 1 | 0 | 0.0 | 0.0 | 0.0/4 |
| (B) seq table | spam | 5/5 | 2401 | 42 | 256 | 0 | 0.0 | 0.0 | 0.0/4 |
| (B) seq table | replay (same place) | 5/5 | 2402 | 1 | 1 | 0 | 0.0 | 0.0 | 0.0/4 |
| (B) seq table | spam + replay (same place) | 5/5 | 2401 | 39 | 256 | 0 | 0.0 | 0.0 | 0.0/4 |
| (B) seq table | replay (other place) | 5/5 | 2401 | 1 | 1 | 0 | 7.2 | 5.8 | 4.0/4 |
| (C) display only | none | 5/5 | 2401 | 1 | 0 | 0 | 0.0 | 0.0 | 0.0/4 |
| (C) display only | spam | 5/5 | 2401 | 32 | 0 | 0 | 0.0 | 0.0 | 0.0/4 |
| (C) display only | replay (same place) | 5/5 | 2402 | 1 | 0 | 0 | 6.0 | 0.0 | 0.0/4 |
| (C) display only | spam + replay (same place) | 5/5 | 2401 | 29 | 0 | 0 | 5.0 | 0.0 | 0.0/4 |
| (C) display only | replay (other place) | 5/5 | 2401 | 1 | 0 | 0 | 3.0 | 0.0 | 1.0/4 |

## 5. Findings

1. **Relayed spam blackholes a link (S21 "via M", S17).** Spam SOS frames from a key-churning device are validly signed, so honest neighbors relay them. At the next node they are all charged to the *relaying neighbor's* dedup quota slot (25 % of 512 = 128 entries). After about a minute that slot is full for the 30 min dedup lifetime, and every new frame from that neighbor is refused (`quota_rejected`), including a genuine SOS. One spam device was enough in every run. The per-link quota protects the cache, but turns into a delivery denial one hop downstream.
2. **Store-and-forward is crowded out (S21 "own link", 4 devices).** The genuine SOS was stored, but a new link gets only the 16 newest stored beacons, and spam is newer.
3. **Link slots can be exhausted (S21, 8 devices).** Attacker devices that occupy a node's `max_links` slots keep honest late links from connecting at all.
4. **Counter suppression barely works (S20).** From k = 6 to k = 2, transmissions per beacon drop by about 15 % in complete graphs and 0-8 % in sparse ones, with no measurable delivery change. Relay jitter (10-100 ms) is shorter than one connection interval (30-100 ms), so duplicates usually arrive after the node's own relay has fired. k = 6 is unreachable for most nodes; any k from 2 to 4 behaves almost the same. The threshold is not the lever; the jitter window relative to the connection interval is (not swept yet).
5. **Q16 (S22).** With the v1 20-minute window, a rescuer who arrives 40 min after a victim went silent gets nothing (0/5). Options A, B, and C all deliver to such a rescuer (5/5) in this topology. They differ under replay *in another place*: with A and B, a recording of the victim's beacons played back to a group that never heard it is accepted, shown on all 4 nodes, and relayed (about 6 honest transmissions per run); with C it is shown on the one adjacent node and never relayed. Same-place replays were stopped in all options by the SOS store and dedup cache.

## 6. Q16 comparison (input for a decision; no decision taken)

| | (A) extended replay filter | (B) per-incident seq table | (C) display only, one-hop handoff |
|---|---|---|---|
| Mechanism here | `freshness_past_s` = 60 min, `dedup_ttl` = 75 min, store 60 min | SOS up to 60 min old accepted if `sos_seq` is newer than the table entry; 256 entries | SOS up to 60 min old shown, never relayed or stored; stored beacons older than 20 min handed to new links with TTL 0 |
| Rescuer at 40 min (S22) | 5/5 | 5/5 | 5/5, only if the rescuer links to a node that holds the beacon |
| Extra memory at defaults | none in S22 peaks (capacity-bound), but see next row | table 256 x about 40 B = 10 KB; S22 peak 42 KB vs 30 KB under spam | none beyond the longer store lifetime |
| Replay bound | Holds only while the dedup cache does not evict early. With 512 critical entries the cache sustains about 512 / 4500 s = 0.11 new critical frames/s before early eviction, against 0.28/s today; keeping today's margin needs about 1280 entries (72 KB). Key-churn spam exceeds either. | Holds per incident while its entry survives. Spam filled the table to capacity in every spam run; evicted incidents can be replayed again inside the window. | Replays are possible for 60 min but reach one hop and are never relayed. |
| Replay in another place (S22) | accepted, relayed, 4/4 nodes | accepted, relayed, 4/4 nodes | 1/4 nodes, no relay |
| Location retention | 60 min (breaks the 30 min promise in `docs/THREAT_MODEL.md`) | 60 min | 60 min |
| Code and spec impact | config only; changes the documented replay argument | new table, new rule in the relay pipeline | display path and handoff rule; `age_s` already in the event |

**Recommendation: (C)**, with conditions:
- It is the only option that delivers to a late rescuer *without* letting a recording spread over the whole TTL area or adding a structure that key-churn spam can flush.
- Its weakness is reach: a late rescuer gets the SOS only from a direct neighbor that still holds it. In S22 that neighbor existed. With churn and movement it may not.
- It does not help if finding 1 or 2 already kept the genuine beacon out of the store. Fixing the per-link quota behavior comes first; otherwise none of A, B, C matters under spam.
- All three options keep received locations for 60 min instead of 30. The threat model and integration guide must change if any is adopted.
- Window length (60 min here) was not swept.
