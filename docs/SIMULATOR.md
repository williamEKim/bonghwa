# Simulator

Deterministic discrete-event simulator in `core/src/sim/` (feature `sim`). Scenario tests S1-S19 are in `core/tests/sim.rs`; the sweeps (FAIR, S17m, S20, S20j, S21, S21m, S22, S23, AMP) are in `core/examples/sim_report.rs`:

```
cargo test --release --features sim --test sim -- --nocapture
cargo run --release --features sim --example sim_report        # all sweeps
cargo run --release --features sim --example sim_report s22    # one: amp fair s17m s20 s20j s21 s21m s22 s23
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
- **Q16:** option (C) is now the shipped behavior (`sos_display_window_s`, default 60 min). S22 and S23 compare it with v1 (display window equal to the 20 min relay window) and option (A) (plain `Config` values). Option (B) was removed with the simulator-only switch.
- **Mobility (S23 only):** there is no mobility model inside the simulator. S23 drives it from outside: nodes have 2D positions in a square, every minute each node except the dead victim takes a random step (uniform direction, length uniform in 0-60 m, reflected at the border), and pairs within 20 m (unit disk) are put in range or out of range. The simulator then links them after its setup delay (0.5-3 s) and drops links that leave range. Assumptions: positions change in one-minute jumps, not continuously, so a contact shorter than a minute or between epochs is not modeled; walking speed is at most 1 m/s on average with no pauses, groups, or roads; range is a hard 20 m disk; the rescuer appears at a uniform random position. These are a rough stand-in for people scattering after an incident, not a validated mobility model.

## 2. Where this differs from real BLE

| Simulated | Real BLE (expected) | Effect on results |
|---|---|---|
| No radio collisions, no interference, independent per-PDU loss | Bursty loss, collisions in dense groups, 2.4 GHz Wi-Fi interference | Dense results (S14, S20 complete) are optimistic. |
| Fixed connection interval per link, 4 PDUs per event | OS chooses intervals (iOS often 15-30 ms foreground, much longer in background); PDUs per event depend on the stack and data length extension | Latencies are indicative only. |
| Links form 0.5-3 s after coming into range, retry every 30 s | Discovery depends on advertising and scan duty cycles; background scanning on iOS is much slower (`docs/SPIKE0.md`) | Store-and-forward timing in S11, S19, S22 depends on this. |
| Unit-disk in-range graph, explicit edges | Range varies with body, pocket, walls; 20 m typical, 25-30 m gray zone (SPIKE0) | Topologies are abstractions, not geometry. |
| Throttling as periodic full suspension | iOS: unpredictable background execution; force-quit stops delivery (SPIKE0) | Throttle model is a stress test, not a model of iOS. |
| `max_links` = 7 for every node | Platform limits differ (Android often 7-10, iOS undocumented) and the app may reserve slots | Slot exhaustion by attacker devices (S21) depends on this. |
| Random-walk positions updated once a minute, hard 20 m disk (S23) | People move in groups, stop, follow corridors; range varies with bodies and walls; contacts can be seconds long | S23 time-to-rescuer numbers depend on this model; they compare options, they do not predict field times. |
| Per-link frame budgets are exact token buckets and the attacker is not paced | A real link carries at most a few frames per connection event; the attacker shares the same radio | The spam results (S17m, S21m, AMP) are upper bounds on attacker throughput, and the frame-budget saturation in finding 1b may come earlier or later on real links. |
| Adversaries send without pacing | Attackers are limited by the same radio | Attack rates are upper bounds. |
| Signing and verification are free | Ed25519 verification costs CPU on every hop | No CPU or battery model. |
| Sender pacing and receiver budgets are exact token buckets with the same parameters, and a frame arrives 2-5 ms after its connection event | Stacks buffer writes and may deliver several in one burst; a suspended app delivers its backlog at once; clocks drift; another app version may use other budgets | Pacing (burst 12 against the receiver's 16) never overflows the receiver's budget in the simulator. On real links it may, and the overflow is dropped at random again, as before pacing. |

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
| S19 | Victim sends 3 beacons and dies; a second group bridges 10, 19, 25 min later: the whole group receives it iff the last beacon is under 20 min old (at 25 min the bridge node shows it as late; it goes no further) | pass, numbers below |
| S17m | S17 over 20 seeds (topology varies), 1 and 5 devices | numbers below |
| S20 | Density and suppression sweep | numbers below (measured before `suppress_sos` became 3) |
| S20j | Relay jitter sweep at `suppress_sos` 3: 5 jitter ranges x loss 0/5/20 % x complete / average degree 3 / 5 x 12 and 30 nodes, 20 seeds | numbers below |
| S21 | Store-filling key-churn spammer, then a genuine SOS; late link | superseded by S21m |
| S21m | S21 over 20 seeds, 1/4/5 devices, three spam paths | numbers below |
| S22 | Q16 options compared, 20 seeds | numbers below |
| S23 | Scattering carriers, rescuer arrives after the relay window (mobility model in section 1) | numbers below |
| AMP | Cost of replaying frames whose dedup entries were evicted | numbers below |
| FAIR | S21 "own link + M" (1, 4 devices) and S17 (1, 5 devices) on the S21m and S17m seeds: shown, delivery, latency, verifications per spam frame | numbers below |

## 4. Results

### Phase 1 fairness (branch `phase1-fair`)

Measured locally on 2026-12-10. Steps, each a commit: **before** = start of the branch (end of `phase1-harden`); **+suppression** = duplicates count once per link and per HELLO key toward relay suppression; **+fair** = outbound pacing to the peer's frame budget, deficit round robin per ingress link in link queues, round robin per ingress link for the relay budget, frame budget charged before decoding, queued frames not sent to a peer that already sent them; **+store** (d8b1d0a) = a link at its SOS store share evicts one of its own entries (then: fewest confirming links, then oldest) instead of refusing the new incident; **+order** (afc12cf) = store-and-forward alternates between arrival links first and uses the link count only within a link; store eviction inside a share takes the least recently stored or refreshed entry and ignores the link count; **−store** ("refusal restored", a4f4d79) = reverts the eviction: a link at its share has new incidents refused again, while a newer beacon of an incident already stored still updates its entry (also when it arrives on another link, without moving it into that link's share); cancel handling, one entry per incident, the 25 % share, heavy-group eviction when the whole store is full, and the +order selection are unchanged. "After" is the end of the branch (−store, a4f4d79); the S21m, S22, S17m, AMP and S23 numbers below were re-measured on that tree with the same seeds and no parameter change, and the +order numbers were reproduced exactly by re-running afc12cf. Seeds are fixed, so the numbers reproduce. **"X shown" (the node displayed the genuine SOS) and "L reached" (a node that linked later received it by store-and-forward) are separate results and are kept in separate columns.**

#### FAIR

S21: line V(0) - M(1) - X(2), every key-churn SOS spam device (2/s) in range of M and X from 5 s; V sends at 10 min and dies 70 s later; L links to X at 12 min; read at 13 min. S17: 20 nodes, average degree 4, each device a key-churn SOS and a STATUS spammer (50/s each) next to three nodes; genuine SOS from node 19 at 60 s; run 5 min; delivery over honest nodes within 9 hops (same runs as S17m). Latency: from the SOS to the first display (S21: at X; S17: over all (node, seed) displays). Verify/spam: signature verifications summed over honest nodes divided by spam frames generated. Relay drops: relays dropped for the budget or a full scheduler share, per node. Frame budget drops: frames dropped by per-link inbound frame budgets, per node. 20 seeds.

S21 own link + M:

| Devices | Step | X shown | L reached | X latency p50 | X latency p95 | Verify/spam | Relay drops/node | Frame budget drops/node |
|---|---|---|---|---|---|---|---|---|
| 1 | before | 20/20 [0.84, 1.00] | 16/20 [0.58, 0.92] | 136 ms | 192 ms | 2.113 | 0 | 0 |
| 1 | +suppression | 20/20 [0.84, 1.00] | 16/20 [0.58, 0.92] | 136 ms | 192 ms | 2.113 | 0 | 0 |
| 1 | +fair | 20/20 [0.84, 1.00] | 20/20 [0.84, 1.00] | 135 ms | 191 ms | 2.114 | 0 | 0 |
| 1 | +store | 20/20 [0.84, 1.00] | **5/20 [0.11, 0.47]** | 135 ms | 191 ms | 2.114 | 0 | 0 |
| 1 | +order | 20/20 [0.84, 1.00] | 20/20 [0.84, 1.00] | 135 ms | 191 ms | 2.113 | 0 | 0 |
| 1 | −store | 20/20 [0.84, 1.00] | 20/20 [0.84, 1.00] | 135 ms | 191 ms | 2.114 | 0 | 0 |
| 4 | before | 12/20 [0.39, 0.78] | 0/20 [0.00, 0.16] | 108 ms | 60.2 s | 2.046 | 0 | 1513 |
| 4 | +suppression | 12/20 [0.39, 0.78] | 0/20 [0.00, 0.16] | 108 ms | 60.2 s | 2.046 | 0 | 1513 |
| 4 | +fair | 20/20 [0.84, 1.00] | 0/20 [0.00, 0.16] | 602 ms | 1322 ms | 2.045 | 0 | 0 |
| 4 | +store | 20/20 [0.84, 1.00] | 0/20 [0.00, 0.16] | 602 ms | 1322 ms | 2.045 | 0 | 0 |
| 4 | +order | 20/20 [0.84, 1.00] | 20/20 [0.84, 1.00] | 602 ms | 1322 ms | 2.045 | 0 | 0 |
| 4 | −store | 20/20 [0.84, 1.00] | 20/20 [0.84, 1.00] | 602 ms | 1322 ms | 2.045 | 0 | 0 |

S17 (Full: seeds in which every honest node within 9 hops displayed the genuine SOS; Delivery: share of those nodes):

| Devices | Step | Full | Delivery | Latency p50 | Latency p95 | Verify/spam | Relay drops/node | Frame budget drops/node |
|---|---|---|---|---|---|---|---|---|
| 1 | before | 14/20 [0.48, 0.85] | 0.982 ± 0.014 | 181 ms | 30.2 s | 3.247 | 12 | 5855 |
| 1 | +suppression | 18/20 [0.70, 0.97] | 0.992 ± 0.011 | 201 ms | 30.2 s | 3.248 | 11 | 5861 |
| 1 | +fair | 18/20 [0.70, 0.97] | 0.995 ± 0.007 | 329 ms | 6487 ms | 3.192 | 20 | 4129 |
| 1 | +store | 19/20 [0.76, 0.99] | 0.997 ± 0.005 | 290 ms | 7964 ms | 3.188 | 19 | 4129 |
| 1 | +order | 19/20 [0.76, 0.99] | 0.997 ± 0.005 | 264 ms | 6174 ms | 3.193 | 27 | 4129 |
| 1 | −store | 18/20 [0.70, 0.97] | 0.995 ± 0.007 | 274 ms | 5963 ms | 3.192 | 22 | 4129 |
| 5 | before | 0/20 [0.00, 0.16] | 0.808 ± 0.074 | 30.0 s | 180.3 s | 1.480 | 6161 | 26664 |
| 5 | +suppression | 2/20 [0.03, 0.30] | 0.747 ± 0.115 | 413 ms | 180.1 s | 1.480 | 6159 | 26661 |
| 5 | +fair | 5/20 [0.11, 0.47] | 0.905 ± 0.034 | 12.0 s | 184.9 s | 1.007 | 2311 | 22520 |
| 5 | +store | 10/20 [0.30, 0.70] | 0.939 ± 0.039 | 9808 ms | 185.5 s | 1.007 | 2309 | 22520 |
| 5 | +order | 4/20 [0.08, 0.42] | 0.879 ± 0.068 | 10.5 s | 185.6 s | 1.006 | 2307 | 22520 |
| 5 | −store | 10/20 [0.30, 0.70] | 0.908 ± 0.056 | 9174 ms | 192.7 s | 1.007 | 2315 | 22520 |

Reading:
- **+fair, S21 4 devices:** before, M relayed 8 spam frames/s to X and X's budget for that link took 4/s, dropping frames at random, the genuine SOS among them; M's queue was never full, so the drop happened at the receiver, where no scheduling applies. Pacing moves the backlog into M's queue, where the genuine flow gets its turn: X shown 20/20, p95 60 s to 1.3 s, frame budget drops at X 0. The price is queueing delay (p50 108 ms to 602 ms).
- **+fair, S17 5 devices:** delivery 0.81 to 0.91, verifications per spam frame 1.48 to 1.01 (fewer spam frames cross honest links). p50 fell from 30 s to 12 s but p95 is unchanged at about 180 s: in about a quarter of the runs a node gets the SOS only from a later beacon.
- **+store, S21 1 device:** L reached fell 20/20 to 5/20: history: d8b1d0a's original eviction rule (fewest confirming links, then oldest) kept the Sybil-confirmed spam, and the selection sent confirmed incidents first. **+order** restores 20/20 and also fixes 4 devices (0/20 to 20/20).
- **S17 5 devices across +fair, +store, +order, −store** (0.905, 0.939, 0.879, 0.908; full 5, 10, 4, 10 of 20): the confidence intervals overlap; the cause of the movement was not investigated. The single-seed S17 scenario test moved the same way (below).
- Verify/spam in S21 is about 2 (each spam frame is verified at M and at X) in every step: X and M verify everything that arrives directly from a spam device, within its link budget.

#### S21m: all spam paths

Rows from the S21m sweep; "before this branch" from the `phase1-harden` table below. X stored: X still held the genuine incident at 13 min.

| Spam path | Devices | before this branch: X shown / L reached | +fair: X shown / X stored / L reached | +store: X shown / X stored / L reached | +order: X shown / X stored / L reached |
|---|---|---|---|---|---|
| via M | 1 | 20/20 / 0/20 | 20/20 / 0/20 / 0/20 | 20/20 / 0/20 / 0/20 | 20/20 / 0/20 / 0/20 |
| via M | 4 | 8/20 / 0/20 | 20/20 / 0/20 / 0/20 | 20/20 / 0/20 / 0/20 | 20/20 / 0/20 / 0/20 |
| via M | 5 | 9/20 / 0/20 | 20/20 / 0/20 / 0/20 | 20/20 / 0/20 / 0/20 | 20/20 / 0/20 / 0/20 |
| own link | 1 | 20/20 / 20/20 | 20/20 / 20/20 / 20/20 | 20/20 / 20/20 / 20/20 | 20/20 / 20/20 / 20/20 |
| own link | 4 | 20/20 / 20/20 | 20/20 / 20/20 / 20/20 | 20/20 / 20/20 / 20/20 | 20/20 / 20/20 / 20/20 |
| own link | 5 | 20/20 / 20/20 | 20/20 / 20/20 / 20/20 | 20/20 / 20/20 / 20/20 | 20/20 / 20/20 / 20/20 |
| own link + M | 1 | 20/20 / 16/20 | 20/20 / 20/20 / 20/20 | 20/20 / 20/20 / 5/20 | 20/20 / 20/20 / 20/20 |
| own link + M | 4 | 12/20 / 0/20 | 20/20 / 20/20 / 0/20 | 20/20 / 20/20 / 0/20 | 20/20 / 20/20 / 20/20 |
| own link + M | 5 | 7/20 / 0/20 | 20/20 / 20/20 / 6/20 | 20/20 / 20/20 / 6/20 | 20/20 / 20/20 / 20/20 |

On the final tree (−store, a4f4d79) all nine cells are identical to +order (X shown, X stored, L reached, and the relayed counts). Only the "worst sends" column changed, from 2 to 1 in rows via M 1/4/5, own link 1 and own link + M 1 (the other rows stay 2).

Wilson 95 % intervals: 20/20 is [0.84, 1.00], 0/20 is [0.00, 0.16]. History: eviction inside a share was measured both ways with +order's selection: fewest confirming links then oldest, and oldest only; all nine cells were identical, so the choice was made on the argument in `docs/THREAT_MODEL.md` (store-and-forward crowding), not on the numbers.

**Via M, why the genuine incident is lost (with eviction inside the share, d8b1d0a to a4f4d79; seed 21000, 1 device, X's store, `+order`). History: this is not the current rule.** Times in ms; the share of M's link at X is 16 entries; spam adds a new incident every 500 ms.

| t (ms) | Event at X |
|---|---|
| 600 199 | Beacon seq 0 arrives via M and is stored as a new entry; the share is full (16/16), so the oldest spam entry is evicted for it. |
| 600 553 | Next spam incident: 15 entries in the share are older than the genuine one. |
| 605 136 | 6 entries older. |
| 608 059 | The genuine entry is now the oldest in the share; the next spam incident evicts it (8 s after it was stored). No entry in the share was delivered over a second link. |
| 630 158 | Beacon seq 1 arrives; stored again as a new entry. |
| 637 659 | Evicted by spam (7.5 s later). |
| 660 144 | Beacon seq 2 arrives; stored again. |
| 667 557 | Evicted by spam (7.4 s later). |
| 670 000 | Victim dies; no more beacons. |
| 720 000 | L links to X; X holds no genuine incident to give. |
| 780 000 | X shown: yes (at 600 199). X stored: no. L reached: no. X store: 1 537 evictions inside the share. |

The genuine incident survives about share / spam rate = 16 / 2 per s = 8 s after each beacon. The same holds at 4 and 5 devices (shorter). With the share refusing new incidents (before +store, and again since a4f4d79), the genuine incident was never stored, because the share was already full of spam when it arrived.

**With refusal restored (final tree),** via M is still 0/20 for a different reason: the share is already full of spam when the genuine beacon arrives, so X shows it but never stores it. If spam starts after the genuine incident is stored, the incident is kept (S22). Either way, nothing inside one link tells them apart.

**Can X tell them apart within one link?** Not with the current design. The genuine beacons and the spam arrive on the same link, are validly signed under keys X has never seen (the victim is two hops away, so its HELLO never reaches X), have the same type, TTL, and size, and are within the freshness window. The only differences are behavioral: the genuine incident repeats with increasing `sos_seq` every 30 s, while key-churn spam uses each key once. An attacker can copy that at no extra cost per incident (a few keys, each sending a beacon every 30 s, fills a 16-entry share), so preferring repeated incidents would only change which spam pattern wins. Phase 2 key trust (known contacts, fingerprint verification) can rank known keys, but not an unknown victim's key.

#### S22 (after)

| Option | Attack | Rescuer received | Age at rescuer (s) | Peak memory (KB) | evicted_early | Re-displays | Replay tx | Far group shown |
|---|---|---|---|---|---|---|---|---|
| v1 (no late display) | none | 0/20 [0.00, 0.16] | - | 1 | 0 | 0.0 | 0.0 | 0.0/4 |
| v1 (no late display) | spam | 0/20 [0.00, 0.16] | - | 36 | 0 | 0.0 | 0.0 | 0.0/4 |
| v1 (no late display) | replay (same place) | 0/20 [0.00, 0.16] | - | 1 | 0 | 0.0 | 0.0 | 0.0/4 |
| v1 (no late display) | spam + replay (same place) | 0/20 [0.00, 0.16] | - | 37 | 0 | 0.0 | 0.0 | 0.0/4 |
| v1 (no late display) | replay (other place) | 0/20 [0.00, 0.16] | - | 1 | 0 | 0.0 | 0.0 | 0.0/4 |
| (A) extended replay filter | none | 20/20 [0.84, 1.00] | 2401 | 1 | 0 | 0.0 | 0.0 | 0.0/4 |
| (A) extended replay filter | spam | 20/20 [0.84, 1.00] | 2402 | 37 | 0 | 0.0 | 0.0 | 0.0/4 |
| (A) extended replay filter | replay (same place) | 20/20 [0.84, 1.00] | 2401 | 1 | 0 | 0.0 | 0.0 | 0.0/4 |
| (A) extended replay filter | spam + replay (same place) | 20/20 [0.84, 1.00] | 2402 | 38 | 0 | 0.0 | 0.0 | 0.0/4 |
| (A) extended replay filter | replay (other place) | 20/20 [0.84, 1.00] | 2401 | 1 | 0 | 7.5 | 6.1 | 4.0/4 |
| (C) display only (default) | none | 20/20 [0.84, 1.00] | 2401 | 1 | 0 | 0.0 | 0.0 | 0.0/4 |
| (C) display only (default) | spam | 20/20 [0.84, 1.00] | 2402 | 36 | 0 | 0.0 | 0.0 | 0.0/4 |
| (C) display only (default) | replay (same place) | 20/20 [0.84, 1.00] | 2401 | 1 | 0 | 0.0 | 0.0 | 0.0/4 |
| (C) display only (default) | spam + replay (same place) | 20/20 [0.84, 1.00] | 2402 | 37 | 0 | 0.0 | 0.0 | 0.0/4 |
| (C) display only (default) | replay (other place) | 20/20 [0.84, 1.00] | 2401 | 1 | 0 | 3.0 | 0.0 | 1.0/4 |

Spam rows, rescuer received, by step: before this branch (A) 19/20, (C) 19/20; +fair 20/20 and 20/20; **+store 0/20 and 0/20**; +order 0/20 and 0/20; **−store (final) 20/20 and 20/20**. Spam + replay (same place): 20/20 before, after +fair 20/20; 0/20 at +store and +order; 20/20 on the final tree. At +order (afc12cf) the spam + replay rows were 0/20 with re-displays 6.2 and replay tx 8.2 for (A) and re-displays 2.2 and replay tx 0.0 for (C); on the final tree both are 0.0 and 0.0. Rows none, replay (same place), replay (other place) and all v1 rows are unchanged. **Cause of the regression: +store.** Spam enters the relay line at node 4 and reaches nodes 5 and 6 over the same link as the victim's beacons. With eviction inside the share, spam that arrives after the SOS pushed it out within seconds, as in S21m via M, and the replays were then relayed again. **The revert (a4f4d79) restores it:** the victim's incident, stored at t0, keeps its entry and later spam is refused.

**Now committed (a4f4d79): +order with the share refusing new incidents.** This was first an experiment; the final-tree measurement reproduces it. S22: all spam rows 20/20 for (A) and (C), replay tx 0. S21m: identical to +order in all nine cells. S17m: 1 device 0.995 ± 0.007, full 18/20; 5 devices 0.908 ± 0.056, full 10/20, p95 192.7 s. AMP SOS 1st replay: 0.789 relays per verified frame (as before +store).

#### S17m (after)

| Devices | Delivery | Full | Verify/node | Relayed/node | Re-displays | Sends >2 | Worst sends | Sends/frame |
|---|---|---|---|---|---|---|---|---|
| 1 | 0.995 ± 0.007 | 18/20 [0.70, 0.97] | 5748 | 5902 | 65 | 10 | 3 | 36.23 |
| 5 | 0.908 ± 0.056 | 10/20 [0.30, 0.70] | 9062 | 6657 | 691 | 7 | 3 | 9.08 |

Before this branch (end of `phase1-harden`): 1 device 0.982 ± 0.014, full 14/20; 5 devices 0.808 ± 0.074, full 0/20. At +store: 0.997 ± 0.005, 19/20; 0.939 ± 0.039, 10/20. At +order (afc12cf): 1 device 0.997 ± 0.005, full 19/20, 5749, 5897, 65, 9, 3, 36.17; 5 devices 0.879 ± 0.068, full 4/20, 9056, 6655, 700, 6, 3, 9.05. The intervals of all steps overlap; the final tree is not a measured improvement over +order.

#### AMP (after)

| Spam | Window | Verified at node 0 | Verifications per verified frame | Relays per verified frame |
|---|---|---|---|---|
| SOS | fresh spam (5 s - 5 min) | 1.015 ± 0.000 | 16.065 ± 0.000 | 15.871 ± 0.003 |
| SOS | 1st replay (6 min) | 0.095 ± 0.000 | 4.158 ± 0.000 | 0.789 ± 0.000 |
| SOS | 2nd replay (7 min) | 0.010 ± 0.000 | 24.000 ± 0.000 | 0.000 ± 0.000 |
| STATUS | fresh spam (5 s - 5 min) | 1.015 ± 0.000 | 16.065 ± 0.000 | 14.847 ± 0.002 |
| STATUS | 1st replay (6 min) | 0.095 ± 0.000 | 15.342 ± 0.130 | 11.113 ± 0.119 |
| STATUS | 2nd replay (7 min) | 0.010 ± 0.000 | 24.000 ± 0.000 | 0.000 ± 0.000 |

Compared with the end of `phase1-harden`: fresh spam is unchanged (16.065 verifications per verified frame; the spammer sends 4 frames/s, within the per-link budget, so pacing does not act). **SOS replays are again stopped by the SOS store:** 0.789 relays per re-verified SOS replay on the final tree (same as b604206). History: at +store and +order (d8b1d0a to afc12cf) the figure rose to 14.2 (d8b1d0a: 14.174; +order: 16.689 ± 0.045 verifications and 14.203 ± 0.057 relays per verified frame), because the replayed incidents had been evicted from node 0's store by later spam; the revert (a4f4d79) removed that. STATUS replays are unchanged (11.1).

#### S20 (after): does `suppress_sos` 3 still hold?

Same sweep as below (5 seeds per cell, as the sweep is defined), before = end of `phase1-harden`.

| Nodes | Density | k | Delivery | Tx/beacon (before → after) | Suppressed/node (before → after) | p95 ms (before → after) |
|---|---|---|---|---|---|---|
| 6 | complete | 2 | 1.000 | 16.8 → 16.4 | 0.37 → 0.37 | 201 → 201 |
| 6 | complete | 3 | 1.000 | 19.8 → 18.8 | 0.10 → 0.10 | 201 → 201 |
| 6 | complete | 4 | 1.000 | 20.4 → 19.0 | 0.00 → 0.00 | 201 → 201 |
| 6 | complete | 6 | 1.000 | 20.4 → 19.0 | 0.00 → 0.00 | 201 → 201 |
| 6 | avg deg 3 | 2 | 0.960 | 11.8 → 10.4 | 0.03 → 0.03 | 206 → 206 |
| 6 | avg deg 3 | 3 | 0.960 | 12.0 → 10.6 | 0.00 → 0.00 | 198 → 198 |
| 6 | avg deg 3 | 4 | 0.960 | 12.0 → 10.6 | 0.00 → 0.00 | 198 → 198 |
| 6 | avg deg 3 | 6 | 0.960 | 12.0 → 10.6 | 0.00 → 0.00 | 198 → 198 |
| 6 | avg deg 5 | 2 | 1.000 | 16.8 → 16.4 | 0.37 → 0.37 | 201 → 201 |
| 6 | avg deg 5 | 3 | 1.000 | 19.8 → 18.8 | 0.10 → 0.10 | 201 → 201 |
| 6 | avg deg 5 | 4 | 1.000 | 20.4 → 19.0 | 0.00 → 0.00 | 201 → 201 |
| 6 | avg deg 5 | 6 | 1.000 | 20.4 → 19.0 | 0.00 → 0.00 | 201 → 201 |
| 12 | complete | 2 | 1.000 | 54.8 → 45.6 | 0.27 → 0.28 | 94 → 94 |
| 12 | complete | 3 | 1.000 | 58.4 → 48.0 | 0.20 → 0.20 | 94 → 94 |
| 12 | complete | 4 | 1.000 | 60.6 → 48.8 | 0.13 → 0.12 | 94 → 94 |
| 12 | complete | 6 | 1.000 | 64.0 → 49.4 | 0.00 → 0.02 | 94 → 94 |
| 12 | avg deg 3 | 2 | 0.982 → 0.964 | 24.2 → 22.0 | 0.05 → 0.07 | 299 → 299 |
| 12 | avg deg 3 | 3 | 0.982 | 24.2 → 22.8 | 0.03 → 0.03 | 299 → 299 |
| 12 | avg deg 3 | 4 | 0.982 | 24.4 → 22.8 | 0.00 → 0.00 | 299 → 299 |
| 12 | avg deg 3 | 6 | 0.982 | 24.4 → 22.8 | 0.00 → 0.00 | 299 → 299 |
| 12 | avg deg 5 | 2 | 1.000 | 41.0 → 34.2 | 0.15 → 0.17 | 132 → 131 |
| 12 | avg deg 5 | 3 | 1.000 | 42.8 → 35.0 | 0.07 → 0.07 | 132 → 131 |
| 12 | avg deg 5 | 4 | 1.000 | 43.2 → 35.0 | 0.03 → 0.03 | 132 → 131 |
| 12 | avg deg 5 | 6 | 1.000 | 43.6 → 35.2 | 0.00 → 0.00 | 132 → 131 |
| 30 | complete | 2 | 1.000 | 132.0 → 113.4 | 0.29 → 0.29 | 167 → 171 |
| 30 | complete | 3 | 1.000 | 147.0 → 121.4 | 0.15 → 0.17 | 164 → 170 |
| 30 | complete | 4 | 1.000 | 150.8 → 122.8 | 0.10 → 0.07 | 164 → 170 |
| 30 | complete | 6 | 1.000 | 155.2 → 125.2 | 0.00 → 0.01 | 164 → 170 |
| 30 | avg deg 3 | 2 | 0.966 → 0.959 | 55.6 → 51.2 | 0.02 → 0.03 | 386 → 387 |
| 30 | avg deg 3 | 3 | 0.966 → 0.959 | 56.4 → 51.4 | 0.00 → 0.00 | 358 → 362 |
| 30 | avg deg 3 | 4 | 0.966 → 0.959 | 56.4 → 51.4 | 0.00 → 0.00 | 358 → 362 |
| 30 | avg deg 3 | 6 | 0.966 → 0.959 | 56.4 → 51.4 | 0.00 → 0.00 | 358 → 362 |
| 30 | avg deg 5 | 2 | 1.000 | 88.6 → 77.8 | 0.17 → 0.17 | 227 → 227 |
| 30 | avg deg 5 | 3 | 0.993 → 1.000 | 94.2 → 81.2 | 0.05 → 0.05 | 203 → 206 |
| 30 | avg deg 5 | 4 | 1.000 | 95.2 → 81.2 | 0.02 → 0.02 | 207 → 206 |
| 30 | avg deg 5 | 6 | 1.000 | 95.0 → 80.6 | 0.00 → 0.00 | 207 → 206 |
| 60 | complete | 2 | 1.000 | 257.6 → 225.2 | 0.33 → 0.33 | 208 → 206 |
| 60 | complete | 3 | 1.000 | 282.0 → 240.4 | 0.21 → 0.21 | 205 → 206 |
| 60 | complete | 4 | 1.000 | 296.6 → 249.8 | 0.12 → 0.11 | 204 → 206 |
| 60 | complete | 6 | 1.000 | 303.2 → 253.4 | 0.03 → 0.02 | 204 → 204 |
| 60 | avg deg 3 | 2 | 0.990 | 110.0 → 103.2 | 0.04 → 0.04 | 397 → 399 |
| 60 | avg deg 3 | 3 | 0.990 → 0.986 | 111.0 → 103.8 | 0.00 → 0.00 | 398 → 397 |
| 60 | avg deg 3 | 4 | 0.990 → 0.986 | 111.0 → 103.8 | 0.00 → 0.00 | 398 → 397 |
| 60 | avg deg 3 | 6 | 0.990 → 0.986 | 111.0 → 103.8 | 0.00 → 0.00 | 398 → 397 |
| 60 | avg deg 5 | 2 | 0.993 | 178.4 → 159.6 | 0.16 → 0.15 | 263 → 265 |
| 60 | avg deg 5 | 3 | 1.000 | 186.4 → 163.8 | 0.05 → 0.04 | 266 → 263 |
| 60 | avg deg 5 | 4 | 1.000 | 189.6 → 164.4 | 0.01 → 0.02 | 266 → 266 |
| 60 | avg deg 5 | 6 | 1.000 | 190.0 → 164.6 | 0.00 → 0.00 | 266 → 266 |

Reading: the suppression counting change (+suppression) does not move suppressed relays per node here (no link in S20 repeats a frame or doubles a peer). Transmissions per beacon fell 2-23 %, mostly from not sending a queued frame back to a peer that already sent it (+fair). Delivery changed in four groups of cells (12 nodes avg deg 3 k 2: 0.982 to 0.964; 30 nodes avg deg 3: 0.966 to 0.959; 30 nodes avg deg 5 k 3: 0.993 to 1.000; 60 nodes avg deg 3 k 3-6: 0.990 to 0.986), with 5 seeds per cell. The ranking of k is unchanged: k 2 sends 5-13 % fewer frames than k 3 in complete graphs and 0-4 % fewer in sparse ones, and is the only k with a delivery loss (12 nodes avg deg 3). No reason found to change `suppress_sos` 3.

#### S20j (after): does jitter 10-100 ms still hold?

Same sweep as below (20 seeds per cell), before = end of `phase1-harden`.

| Nodes | Density | Loss | Jitter ms | Delivery (before → after) | Tx/SOS (before → after) | p50 ms | p95 ms (before → after) |
|---|---|---|---|---|---|---|---|
| 12 | complete | 0 % | 10-100 | 1.000 ± 0.000 | 50.0 ± 1.7 → 40.8 ± 0.8 | 47 | 102 → 102 |
| 12 | complete | 0 % | 30-150 | 1.000 ± 0.000 | 47.4 ± 1.5 → 40.5 ± 0.7 | 49 | 133 → 133 |
| 12 | complete | 0 % | 100-300 | 1.000 ± 0.000 | 41.4 ± 0.9 → 38.0 ± 0.5 | 50 | 254 → 254 |
| 12 | complete | 0 % | 100-600 | 1.000 ± 0.000 | 38.9 ± 1.2 → 37.5 ± 0.8 | 50 | 368 → 368 |
| 12 | complete | 0 % | 300-1000 | 1.000 ± 0.000 | 38.0 ± 0.9 → 37.1 ± 0.6 | 50 | 564 → 564 |
| 12 | complete | 5 % | 10-100 | 1.000 ± 0.000 | 55.4 ± 1.6 → 45.9 ± 1.2 | 53 | 110 → 109 |
| 12 | complete | 5 % | 30-150 | 1.000 ± 0.000 | 51.6 ± 2.3 → 44.9 ± 0.9 | 57 | 168 → 168 |
| 12 | complete | 5 % | 100-300 | 1.000 ± 0.000 | 44.7 ± 1.6 → 42.2 ± 1.1 | 60 | 257 → 257 |
| 12 | complete | 5 % | 100-600 | 1.000 ± 0.000 | 43.3 ± 1.3 → 42.1 ± 1.3 | 60 | 413 → 413 |
| 12 | complete | 5 % | 300-1000 | 1.000 ± 0.000 | 42.3 ± 1.1 → 41.9 ± 1.2 | 60 | 605 → 605 |
| 12 | complete | 20 % | 10-100 | 1.000 ± 0.000 | 66.5 ± 2.2 → 61.6 ± 2.4 | 57 | 130 → 128 |
| 12 | complete | 20 % | 30-150 | 1.000 ± 0.000 | 65.5 ± 2.0 → 59.4 ± 1.9 | 75 | 186 → 186 |
| 12 | complete | 20 % | 100-300 | 1.000 ± 0.000 | 61.0 ± 2.1 → 59.1 ± 2.1 | 145 | 308 → 303 |
| 12 | complete | 20 % | 100-600 | 1.000 ± 0.000 | 59.0 ± 2.3 → 58.6 ± 2.3 | 148 | 529 → 529 |
| 12 | complete | 20 % | 300-1000 | 1.000 ± 0.000 | 59.0 ± 2.5 → 58.5 ± 2.2 | 363 | 808 → 839 |
| 12 | avg deg 3 | 0 % | 10-100 | 0.995 ± 0.009 | 21.0 ± 0.5 → 18.2 ± 0.2 | 74 | 193 → 193 |
| 12 | avg deg 3 | 0 % | 30-150 | 0.995 ± 0.009 | 20.1 ± 0.6 → 18.1 ± 0.3 | 102 | 272 → 272 |
| 12 | avg deg 3 | 0 % | 100-300 | 0.995 ± 0.009 | 19.4 ± 0.5 → 18.1 ± 0.2 | 193 | 484 → 484 |
| 12 | avg deg 3 | 0 % | 100-600 | 0.991 ± 0.012 | 18.4 ± 0.4 → 17.9 ± 0.2 | 200 | 788 → 788 |
| 12 | avg deg 3 | 0 % | 300-1000 | 0.991 ± 0.012 | 18.2 ± 0.4 → 17.9 ± 0.2 | 467 | 1311 → 1311 |
| 12 | avg deg 3 | 5 % | 10-100 | 0.991 ± 0.012 → 0.995 ± 0.009 | 22.6 ± 0.7 → 20.2 ± 0.7 | 85 → 86 | 224 → 224 |
| 12 | avg deg 3 | 5 % | 30-150 | 0.991 ± 0.012 → 0.986 ± 0.015 | 21.9 ± 0.7 → 20.1 ± 0.6 | 114 | 304 → 304 |
| 12 | avg deg 3 | 5 % | 100-300 | 0.986 ± 0.015 | 21.1 ± 0.8 → 20.1 ± 0.6 | 206 | 532 → 532 |
| 12 | avg deg 3 | 5 % | 100-600 | 0.986 ± 0.015 → 0.982 ± 0.016 | 20.6 ± 0.6 → 19.9 ± 0.6 | 234 | 863 → 863 |
| 12 | avg deg 3 | 5 % | 300-1000 | 0.973 ± 0.029 | 20.1 ± 0.8 → 19.6 ± 0.6 | 508 | 1533 → 1535 |
| 12 | avg deg 3 | 20 % | 10-100 | 0.959 ± 0.024 | 28.9 ± 1.3 → 27.2 ± 1.4 | 95 → 96 | 286 → 295 |
| 12 | avg deg 3 | 20 % | 30-150 | 0.950 ± 0.035 | 27.4 ± 1.4 → 26.5 ± 1.6 | 124 | 425 → 406 |
| 12 | avg deg 3 | 20 % | 100-300 | 0.955 ± 0.024 → 0.941 ± 0.030 | 27.8 ± 1.4 → 26.8 ± 1.4 | 226 | 751 → 716 |
| 12 | avg deg 3 | 20 % | 100-600 | 0.977 ± 0.018 | 27.1 ± 1.1 → 26.8 ± 1.1 | 314 | 991 → 991 |
| 12 | avg deg 3 | 20 % | 300-1000 | 0.955 ± 0.033 | 26.9 ± 1.3 → 26.6 ± 1.3 | 597 | 1911 → 1911 |
| 12 | avg deg 5 | 0 % | 10-100 | 1.000 ± 0.000 | 37.3 ± 1.1 → 30.4 ± 0.8 | 52 | 134 → 134 |
| 12 | avg deg 5 | 0 % | 30-150 | 1.000 ± 0.000 | 34.2 ± 1.0 → 29.4 ± 0.4 | 62 | 172 → 172 |
| 12 | avg deg 5 | 0 % | 100-300 | 0.995 ± 0.009 | 32.2 ± 0.9 → 29.2 ± 0.5 | 64 | 307 → 307 |
| 12 | avg deg 5 | 0 % | 100-600 | 0.995 ± 0.009 | 30.2 ± 0.7 → 28.9 ± 0.4 | 64 | 490 → 490 |
| 12 | avg deg 5 | 0 % | 300-1000 | 0.995 ± 0.009 | 30.2 ± 0.6 → 29.4 ± 0.4 | 64 | 906 → 906 |
| 12 | avg deg 5 | 5 % | 10-100 | 1.000 ± 0.000 | 40.0 ± 1.3 → 33.2 ± 0.9 | 53 | 135 → 135 |
| 12 | avg deg 5 | 5 % | 30-150 | 1.000 ± 0.000 | 37.6 ± 1.6 → 32.9 ± 0.8 | 64 | 176 → 177 |
| 12 | avg deg 5 | 5 % | 100-300 | 0.995 ± 0.009 | 35.1 ± 1.0 → 32.3 ± 0.8 | 66 | 353 → 331 |
| 12 | avg deg 5 | 5 % | 100-600 | 0.995 ± 0.009 | 33.8 ± 1.1 → 32.2 ± 1.0 | 66 | 543 → 587 |
| 12 | avg deg 5 | 5 % | 300-1000 | 0.995 ± 0.009 | 33.7 ± 1.0 → 32.5 ± 0.7 | 66 | 917 → 921 |
| 12 | avg deg 5 | 20 % | 10-100 | 0.995 ± 0.009 → 1.000 ± 0.000 | 49.5 ± 1.6 → 45.1 ± 1.4 | 73 | 196 → 200 |
| 12 | avg deg 5 | 20 % | 30-150 | 1.000 ± 0.000 | 47.2 ± 1.8 → 44.5 ± 1.4 | 87 | 226 → 226 |
| 12 | avg deg 5 | 20 % | 100-300 | 1.000 ± 0.000 | 46.0 ± 1.5 → 44.0 ± 1.7 | 178 | 378 → 378 |
| 12 | avg deg 5 | 20 % | 100-600 | 0.995 ± 0.009 → 1.000 ± 0.000 | 43.9 ± 1.2 → 44.0 ± 1.5 | 172 | 711 → 654 |
| 12 | avg deg 5 | 20 % | 300-1000 | 0.995 ± 0.009 | 44.2 ± 1.2 → 44.0 ± 1.3 | 440 | 1327 → 1298 |
| 30 | complete | 0 % | 10-100 | 1.000 ± 0.000 | 128.7 ± 3.1 → 105.4 ± 2.1 | 93 | 156 → 156 |
| 30 | complete | 0 % | 30-150 | 1.000 ± 0.000 | 117.7 ± 2.7 → 101.8 ± 1.1 | 122 | 207 → 207 |
| 30 | complete | 0 % | 100-300 | 1.000 ± 0.000 | 104.8 ± 1.3 → 97.7 ± 0.9 | 219 | 386 → 386 |
| 30 | complete | 0 % | 100-600 | 1.000 ± 0.000 | 100.9 ± 1.9 → 97.2 ± 1.3 | 307 | 597 → 597 |
| 30 | complete | 0 % | 300-1000 | 1.000 ± 0.000 | 98.2 ± 1.4 → 95.6 ± 0.9 | 510 | 1060 → 1060 |
| 30 | complete | 5 % | 10-100 | 1.000 ± 0.000 | 139.0 ± 3.4 → 118.1 ± 2.6 | 95 | 161 → 161 |
| 30 | complete | 5 % | 30-150 | 1.000 ± 0.000 | 131.1 ± 3.2 → 114.8 ± 1.9 | 130 | 221 → 221 |
| 30 | complete | 5 % | 100-300 | 1.000 ± 0.000 | 118.5 ± 2.0 → 111.2 ± 1.6 | 227 | 415 → 408 |
| 30 | complete | 5 % | 100-600 | 1.000 ± 0.000 | 115.2 ± 2.6 → 110.4 ± 2.1 | 335 → 332 | 619 → 619 |
| 30 | complete | 5 % | 300-1000 | 1.000 ± 0.000 | 110.4 ± 2.2 → 108.5 ± 2.2 | 560 | 1107 → 1107 |
| 30 | complete | 20 % | 10-100 | 1.000 ± 0.000 | 179.9 ± 4.7 → 159.5 ± 3.6 | 115 → 114 | 194 → 193 |
| 30 | complete | 20 % | 30-150 | 1.000 ± 0.000 | 167.2 ± 4.1 → 154.3 ± 4.1 | 148 | 260 → 259 |
| 30 | complete | 20 % | 100-300 | 1.000 ± 0.000 | 156.9 ± 3.4 → 150.8 ± 3.5 | 255 | 478 → 484 |
| 30 | complete | 20 % | 100-600 | 1.000 ± 0.000 | 155.2 ± 3.9 → 152.8 ± 4.5 | 376 → 374 | 783 → 763 |
| 30 | complete | 20 % | 300-1000 | 1.000 ± 0.000 | 151.3 ± 3.5 → 150.4 ± 2.5 | 708 → 705 | 1409 → 1413 |
| 30 | avg deg 3 | 0 % | 10-100 | 0.995 ± 0.007 | 51.1 ± 1.4 → 45.3 ± 0.9 | 150 | 339 → 334 |
| 30 | avg deg 3 | 0 % | 30-150 | 0.997 ± 0.005 | 49.2 ± 1.1 → 44.9 ± 0.6 | 194 | 428 → 428 |
| 30 | avg deg 3 | 0 % | 100-300 | 0.993 ± 0.011 | 46.8 ± 0.9 → 44.5 ± 0.5 | 338 | 786 → 786 |
| 30 | avg deg 3 | 0 % | 100-600 | 0.993 ± 0.006 | 45.6 ± 0.8 → 44.4 ± 0.4 | 508 | 1312 → 1312 |
| 30 | avg deg 3 | 0 % | 300-1000 | 0.993 ± 0.011 | 45.5 ± 0.7 → 44.5 ± 0.5 | 955 | 2122 → 2122 |
| 30 | avg deg 3 | 5 % | 10-100 | 0.988 ± 0.009 → 0.986 ± 0.010 | 56.0 ± 1.7 → 50.8 ± 1.4 | 155 → 154 | 372 → 357 |
| 30 | avg deg 3 | 5 % | 30-150 | 0.976 ± 0.014 → 0.979 ± 0.012 | 53.8 ± 1.8 → 50.0 ± 1.4 | 199 | 439 → 451 |
| 30 | avg deg 3 | 5 % | 100-300 | 0.990 ± 0.007 → 0.981 ± 0.012 | 52.1 ± 1.3 → 49.6 ± 1.2 | 347 → 341 | 853 → 842 |
| 30 | avg deg 3 | 5 % | 100-600 | 0.983 ± 0.010 | 50.2 ± 1.2 → 49.8 ± 1.2 | 527 → 525 | 1389 → 1408 |
| 30 | avg deg 3 | 5 % | 300-1000 | 0.984 ± 0.013 → 0.988 ± 0.011 | 50.5 ± 1.3 → 49.5 ± 1.2 | 1006 | 2284 → 2284 |
| 30 | avg deg 3 | 20 % | 10-100 | 0.962 ± 0.019 → 0.940 ± 0.020 | 67.8 ± 2.2 → 65.3 ± 2.6 | 190 → 187 | 486 → 499 |
| 30 | avg deg 3 | 20 % | 30-150 | 0.940 ± 0.020 → 0.931 ± 0.023 | 68.8 ± 2.3 → 65.1 ± 2.1 | 244 | 598 → 612 |
| 30 | avg deg 3 | 20 % | 100-300 | 0.933 ± 0.025 → 0.933 ± 0.023 | 65.7 ± 2.1 → 65.0 ± 2.0 | 438 → 432 | 1593 → 1242 |
| 30 | avg deg 3 | 20 % | 100-600 | 0.960 ± 0.016 → 0.950 ± 0.019 | 67.7 ± 2.5 → 66.5 ± 2.6 | 676 → 677 | 2089 → 1832 |
| 30 | avg deg 3 | 20 % | 300-1000 | 0.934 ± 0.013 → 0.936 ± 0.015 | 65.1 ± 2.2 → 65.2 ± 2.1 | 1198 → 1203 | 3414 → 3565 |
| 30 | avg deg 5 | 0 % | 10-100 | 1.000 ± 0.000 → 0.998 ± 0.003 | 86.3 ± 2.7 → 72.0 ± 1.7 | 114 | 210 → 210 |
| 30 | avg deg 5 | 0 % | 30-150 | 0.995 ± 0.006 | 80.2 ± 1.9 → 70.5 ± 1.2 | 155 | 279 → 279 |
| 30 | avg deg 5 | 0 % | 100-300 | 0.998 ± 0.003 | 75.1 ± 1.7 → 70.0 ± 1.2 | 252 | 493 → 493 |
| 30 | avg deg 5 | 0 % | 100-600 | 0.988 ± 0.009 | 72.0 ± 1.6 → 69.0 ± 1.3 | 381 | 764 → 764 |
| 30 | avg deg 5 | 0 % | 300-1000 | 0.995 ± 0.006 | 70.2 ± 1.2 → 69.0 ± 1.2 | 679 | 1398 → 1398 |
| 30 | avg deg 5 | 5 % | 10-100 | 0.998 ± 0.003 → 0.993 ± 0.008 | 92.8 ± 2.7 → 80.5 ± 1.5 | 121 → 120 | 215 → 216 |
| 30 | avg deg 5 | 5 % | 30-150 | 0.991 ± 0.007 → 0.990 ± 0.010 | 88.2 ± 2.3 → 78.7 ± 1.7 | 160 → 158 | 299 → 298 |
| 30 | avg deg 5 | 5 % | 100-300 | 0.997 ± 0.005 → 0.993 ± 0.006 | 83.1 ± 1.9 → 78.3 ± 1.7 | 266 → 264 | 526 → 518 |
| 30 | avg deg 5 | 5 % | 100-600 | 0.991 ± 0.008 → 0.990 ± 0.010 | 80.7 ± 2.3 → 78.2 ± 1.9 | 393 → 390 | 816 → 809 |
| 30 | avg deg 5 | 5 % | 300-1000 | 0.990 ± 0.010 | 79.0 ± 1.8 → 77.5 ± 1.7 | 727 | 1421 → 1417 |
| 30 | avg deg 5 | 20 % | 10-100 | 0.988 ± 0.007 → 0.990 ± 0.009 | 117.7 ± 3.9 → 108.2 ± 3.4 | 140 | 320 → 310 |
| 30 | avg deg 5 | 20 % | 30-150 | 0.991 ± 0.007 → 0.993 ± 0.006 | 110.5 ± 3.1 → 105.5 ± 3.5 | 194 | 392 → 393 |
| 30 | avg deg 5 | 20 % | 100-300 | 0.983 ± 0.013 → 0.990 ± 0.007 | 108.3 ± 3.4 → 105.4 ± 2.9 | 314 | 670 → 701 |
| 30 | avg deg 5 | 20 % | 100-600 | 0.993 ± 0.006 → 0.990 ± 0.007 | 107.7 ± 3.6 → 105.2 ± 4.1 | 459 → 457 | 1111 → 1111 |
| 30 | avg deg 5 | 20 % | 300-1000 | 0.990 ± 0.009 → 0.991 ± 0.007 | 105.8 ± 3.3 → 104.6 ± 3.7 | 872 → 868 | 1933 → 1931 |

Reading: delivery and p50 are unchanged within the confidence intervals. Transmissions fell most at short jitter, because frames are no longer sent back to the peer they came from, so **longer jitter now saves less**: 30 nodes complete, 0 % loss, 10-100 ms to 300-1000 ms saves 9 % (105.4 to 95.6; 24 % before), 12 nodes complete 9 % (40.8 to 37.1; 24 % before), sparse graphs 1-3 % (5-11 % before), and p95 still grows 3-7x. The case for longer jitter is weaker than before; no reason found to change 10-100 ms.

#### S23 (after)

Identical to the table below in every cell (no spam; +order and the eviction change do not act). Re-measured on the final tree (a4f4d79): output byte-identical. 400 m square, rescuer by 60 min: (C) 17/20 (arrival 25 min) and 14/20 (arrival 40 min); (A) 18/20 and 19/20; by 50 min (C) 15/20 and 11/20, (A) 17/20 and 17/20.

#### Scenario tests (after)

| Scenario | Result (end of `phase1-harden` in parentheses) |
|---|---|
| S3 loss 0 % | first beacon 0.995, within 5 min 1.000, p50 183 ms, p95 305 ms (same) |
| S3 loss 10 % | first beacon 1.000, within 5 min 1.000, p50 240 ms, p95 353 ms (0.980, 238 / 361 ms) |
| S3 loss 30 % | first beacon 0.920, within 5 min 1.000, p50 305 ms, p95 483 ms (0.955, 296 / 484 ms; one seed) |
| S14 | 349 links, first-beacon delivery 1.000, p50 151 ms, p95 212 ms, 366 SOS frames on air for one beacon (439) |
| S17, 1 device | delivery 1.000, p50 320 ms, p95 4.6 s (0.947, 308 / 464 ms); at +store 1.000, 272 ms / 1.3 s |
| S17, 3 devices | delivery 1.000, p50 10.8 s, p95 88.2 s (1.000, 30.2 / 180 s) |
| S17, 5 devices | delivery 0.842, p50 13.1 s, p95 190 s (0.789, 60.2 / 180 s); at +store 0.947, 16.3 / 80.4 s |
| S19 | bridge at 10 min: 5/5; 19 min: 5/5; 25 min: 1/5 (same) |

The S17 scenario test is one seed; the 20-seed S17m numbers above are the ones to compare.

### Phase 1 hardening (branch `phase1-harden`)

Phase 1 hardening (branch `phase1-harden`), measured locally on 2026-12-10. "Before" is the code at the start of the branch (dedup refuses at quota, newest-first store-and-forward, `suppress_sos` 6, no late display); "after" is the end of the branch. Seeds are fixed, so the numbers reproduce. S20 below was measured before this branch and is kept for reference.

#### S3, S14, S17, S19 (after)

| Scenario | Result |
|---|---|
| S3 loss 0 % | first beacon 0.995, within 5 min 1.000, p50 183 ms, p95 305 ms |
| S3 loss 10 % | first beacon 0.980, within 5 min 1.000, p50 238 ms, p95 361 ms |
| S3 loss 30 % | first beacon 0.955, within 5 min 1.000, p50 296 ms, p95 484 ms |
| S14 | 349 links, first-beacon delivery 1.000, p50 151 ms, p95 212 ms, 439 SOS frames on air for one beacon (473 before; `suppress_sos` 3) |
| S17, 1 device | delivery 0.947, p50 308 ms, p95 464 ms (before: 0.947, 167 / 315 ms) |
| S17, 3 devices | delivery 1.000, **p50 30.2 s, p95 180 s** (before: 0.947, 204 / 283 ms) |
| S17, 5 devices | delivery 0.789, **p50 60.2 s, p95 180 s** (before: 0.632, 222 / 385 ms) |
| S19 | bridge at 10 min: 5/5; 19 min: 5/5; 25 min: 1/5 (the bridge node, as late) |

S17 latency under spam got much worse: with spam no longer cut off at the first hop, the first beacon is often lost to full per-link frame budgets and queues, and the SOS arrives with a later beacon (30 s, 60 s, then every 120 s).

#### S17m: key-churn spam devices, 20 seeds

As S17 (20 nodes, random graph of average degree 4; each device runs a key-churning SOS spammer and a STATUS spammer, 5 frames per 100 ms each, next to three honest nodes; genuine SOS from node 19 at 60 s; run 5 min). The topology and all randomness change with the seed. Delivery: share of honest nodes within 9 hops that displayed the genuine SOS; mean ± 95 % CI over 20 seeds. Full: seeds where every such node got it (Wilson 95 %). Verify/node: signature verifications per honest node. Re-displays: extra `SosReceived` events for an incident already shown at that node (spam included), per run. Sends >2: (node, link, frame) triples sent more than twice, per run.

Before:

| Devices | Delivery | Full | Verify/node | Relayed/node | Re-displays | Sends >2 | Worst sends | Sends/frame |
|---|---|---|---|---|---|---|---|---|
| 1 | 0.966 ± 0.017 | 9/20 [0.26, 0.66] | 1202 | 641 | 55 | 1 | 3 | 26.77 |
| 5 | 0.737 ± 0.078 | 0/20 [0.00, 0.16] | 4611 | 1084 | 33 | 0 | 3 | 22.18 |

After:

| Devices | Delivery | Full | Verify/node | Relayed/node | Re-displays | Sends >2 | Worst sends | Sends/frame |
|---|---|---|---|---|---|---|---|---|
| 1 | 0.982 ± 0.014 | 14/20 [0.48, 0.85] | 5846 | 5624 | 50 | 1 | 3 | 43.43 |
| 5 | 0.808 ± 0.074 | 0/20 [0.00, 0.16] | 13323 | 7067 | 13 | 0 | 3 | 23.26 |

#### S21m: store-filling spammer, 20 seeds

As S21 (line V(0) - M(1) - X(2); key-churn SOS spam devices at 2/s each from 5 s; V sends at 10 min and dies 70 s later; late node L links to X at 12 min; read at 13 min). "own link + M": every spam device is in range of both M and X. 20 seeds; rates with Wilson 95 % intervals. Verify X: signature verifications at X. Re-displays: extra `SosReceived` events per run over all nodes.

Before (the "own link + M" path was added with the store-and-forward change and run on the "before" code separately):

| Spam path | Devices | X displayed genuine | X stored genuine | L received | Verify X | X relayed | Re-displays | Sends >2 | Worst sends |
|---|---|---|---|---|---|---|---|---|---|
| via M | 1 | 0/20 [0.00, 0.16] | 0/20 [0.00, 0.16] | 0/20 [0.00, 0.16] | 145 | 128 | 2 | 0 | 1 |
| via M | 4 | 0/20 [0.00, 0.16] | 0/20 [0.00, 0.16] | 0/20 [0.00, 0.16] | 795 | 128 | 2 | 0 | 1 |
| via M | 5 | 0/20 [0.00, 0.16] | 0/20 [0.00, 0.16] | 0/20 [0.00, 0.16] | 3128 | 128 | 2 | 0 | 1 |
| own link | 1 | 20/20 [0.84, 1.00] | 20/20 [0.84, 1.00] | 20/20 [0.84, 1.00] | 1567 | 131 | 4 | 0 | 1 |
| own link | 4 | 20/20 [0.84, 1.00] | 20/20 [0.84, 1.00] | 0/20 [0.00, 0.16] | 6217 | 1507 | 4 | 0 | 2 |
| own link | 5 | 20/20 [0.84, 1.00] | 20/20 [0.84, 1.00] | 0/20 [0.00, 0.16] | 7767 | 7753 | 4 | 0 | 2 |
| own link + M | 1 | 20/20 [0.84, 1.00] | 20/20 [0.84, 1.00] | 20/20 [0.84, 1.00] | 1567 | 131 | 4 | 0 | 1 |
| own link + M | 4 | 20/20 [0.84, 1.00] | 20/20 [0.84, 1.00] | 0/20 [0.00, 0.16] | 6219 | 1901 | 2 | 0 | 2 |
| own link + M | 5 | 7/20 [0.18, 0.57] | 7/20 [0.18, 0.57] | 0/20 [0.00, 0.16] | 7764 | 7750 | 2 | 0 | 2 |

After:

| Spam path | Devices | X displayed genuine | X stored genuine | L received | Verify X | X relayed | Re-displays | Sends >2 | Worst sends |
|---|---|---|---|---|---|---|---|---|---|
| via M | 1 | 20/20 [0.84, 1.00] | 0/20 [0.00, 0.16] | 0/20 [0.00, 0.16] | 1567 | 1553 | 4 | 0 | 1 |
| via M | 4 | 8/20 [0.22, 0.61] | 0/20 [0.00, 0.16] | 0/20 [0.00, 0.16] | 3128 | 3114 | 2 | 0 | 1 |
| via M | 5 | 9/20 [0.26, 0.66] | 0/20 [0.00, 0.16] | 0/20 [0.00, 0.16] | 3128 | 3114 | 2 | 0 | 1 |
| own link | 1 | 20/20 [0.84, 1.00] | 20/20 [0.84, 1.00] | 20/20 [0.84, 1.00] | 1567 | 1553 | 4 | 0 | 1 |
| own link | 4 | 20/20 [0.84, 1.00] | 20/20 [0.84, 1.00] | 20/20 [0.84, 1.00] | 6217 | 6203 | 4 | 0 | 2 |
| own link | 5 | 20/20 [0.84, 1.00] | 20/20 [0.84, 1.00] | 20/20 [0.84, 1.00] | 7767 | 7753 | 4 | 0 | 2 |
| own link + M | 1 | 20/20 [0.84, 1.00] | 20/20 [0.84, 1.00] | 16/20 [0.58, 0.92] | 1567 | 1553 | 4 | 0 | 1 |
| own link + M | 4 | 12/20 [0.39, 0.78] | 12/20 [0.39, 0.78] | 0/20 [0.00, 0.16] | 6215 | 6201 | 2 | 0 | 1 |
| own link + M | 5 | 7/20 [0.18, 0.57] | 7/20 [0.18, 0.57] | 0/20 [0.00, 0.16] | 7764 | 7750 | 2 | 0 | 2 |

#### AMP: re-processing of evicted dedup entries

Grid 4 x 4. A key-churning SOS or STATUS spammer next to node 0 sends 4 frames/s (the per-link critical budget for SOS; half the normal budget for STATUS) from 5 s to 5 min, so node 0's dedup slot for that link turns over every 32 s. A genuine SOS starts at node 15 at 60 s. A replayer next to node 0 captures the first 200 relayable frames it hears from node 0 (spam relayed by node 0, and genuine beacons) and replays all of them at 6 min and again at 7 min (inside the 20 min freshness window). Spam stops before the first replay, so the work in the minute after each replay is caused by it. Verified at node 0: node 0 signature verifications per frame sent to it; frames dropped by the per-link frame budget and frames still in the dedup cache (duplicates) are not verified. Per verified frame: verifications and relay transmissions summed over all 16 nodes (HELLO verifications included, about 3 per node per minute), divided by node 0's verifications; when node 0 verified only a few frames this ratio is dominated by HELLOs. 20 seeds, mean ± 95 % CI.

| Spam | Window | Before: verified at node 0 | Before: verifications per verified frame | Before: relays per verified frame | After: verified at node 0 | After: verifications per verified frame | After: relays per verified frame |
|---|---|---|---|---|---|---|---|
| SOS | fresh spam (5 s - 5 min) | 1.015 ± 0.000 | 2.843 ± 0.000 | 1.761 ± 0.001 | 1.015 ± 0.000 | 16.065 ± 0.000 | 15.876 ± 0.006 |
| SOS | 1st replay (6 min) | 0.015 ± 0.000 | 21.017 ± 0.033 | 5.017 ± 0.033 | 0.095 ± 0.000 | 4.158 ± 0.000 | 0.789 ± 0.000 |
| SOS | 2nd replay (7 min) | 0.010 ± 0.000 | 24.000 ± 0.000 | 0.000 ± 0.000 | 0.010 ± 0.000 | 24.000 ± 0.000 | 0.000 ± 0.000 |
| STATUS | fresh spam (5 s - 5 min) | 1.015 ± 0.000 | 6.048 ± 0.000 | 4.849 ± 0.002 | 1.015 ± 0.000 | 16.065 ± 0.000 | 14.850 ± 0.003 |
| STATUS | 1st replay (6 min) | 0.015 ± 0.000 | 21.000 ± 0.000 | 5.000 ± 0.000 | 0.095 ± 0.000 | 15.276 ± 0.138 | 11.066 ± 0.133 |
| STATUS | 2nd replay (7 min) | 0.010 ± 0.000 | 24.000 ± 0.000 | 0.000 ± 0.000 | 0.010 ± 0.000 | 24.000 ± 0.000 | 0.000 ± 0.000 |

Genuine SOS re-displays: 0 per run before and after. Reading: before, a full dedup slot refused the spam link, so fresh spam cost about 3-6 verifications network-wide per frame; after, it flows, at about 16. Before, replayed entries had never been evicted, so only 3 of 200 replayed frames were verified at all (the per-frame ratios in those rows are HELLOs divided by 3). After, 19 of 200 were verified again (the rest were rate-limited or duplicates); each re-processed STATUS cost about as much as a fresh one (15 verifications, 11 relays), and each re-processed SOS stopped at node 0, whose SOS store still held that incident. The replay at 7 min is absorbed as duplicates of the entries re-inserted at 6 min.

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

#### S20j: relay jitter sweep (`suppress_sos` 3)

One SOS beacon, max_links 7, TTL 8, `suppress_sos` 3, connection interval 30-100 ms per link. Delivery: share of nodes within TTL + 1 in-range hops that displayed the beacon within 25 s, mean ± 95 % CI over 20 seeds (topology changes with the seed). Tx/SOS: SOS frames sent on air (all links) for that one beacon, mean ± 95 % CI. p50/p95: latency over all receptions of all seeds.

| Nodes | Density | Loss | Jitter ms | Delivery | Tx/SOS | p50 ms | p95 ms |
|---|---|---|---|---|---|---|---|
| 12 | complete | 0 % | 10-100 | 1.000 ± 0.000 | 50.0 ± 1.7 | 47 | 102 |
| 12 | complete | 0 % | 30-150 | 1.000 ± 0.000 | 47.4 ± 1.5 | 49 | 133 |
| 12 | complete | 0 % | 100-300 | 1.000 ± 0.000 | 41.4 ± 0.9 | 50 | 254 |
| 12 | complete | 0 % | 100-600 | 1.000 ± 0.000 | 38.9 ± 1.2 | 50 | 368 |
| 12 | complete | 0 % | 300-1000 | 1.000 ± 0.000 | 38.0 ± 0.9 | 50 | 564 |
| 12 | complete | 5 % | 10-100 | 1.000 ± 0.000 | 55.4 ± 1.6 | 53 | 110 |
| 12 | complete | 5 % | 30-150 | 1.000 ± 0.000 | 51.6 ± 2.3 | 57 | 168 |
| 12 | complete | 5 % | 100-300 | 1.000 ± 0.000 | 44.7 ± 1.6 | 60 | 257 |
| 12 | complete | 5 % | 100-600 | 1.000 ± 0.000 | 43.3 ± 1.3 | 60 | 413 |
| 12 | complete | 5 % | 300-1000 | 1.000 ± 0.000 | 42.3 ± 1.1 | 60 | 605 |
| 12 | complete | 20 % | 10-100 | 1.000 ± 0.000 | 66.5 ± 2.2 | 57 | 130 |
| 12 | complete | 20 % | 30-150 | 1.000 ± 0.000 | 65.5 ± 2.0 | 75 | 186 |
| 12 | complete | 20 % | 100-300 | 1.000 ± 0.000 | 61.0 ± 2.1 | 145 | 308 |
| 12 | complete | 20 % | 100-600 | 1.000 ± 0.000 | 59.0 ± 2.3 | 148 | 529 |
| 12 | complete | 20 % | 300-1000 | 1.000 ± 0.000 | 59.0 ± 2.5 | 363 | 808 |
| 12 | avg deg 3 | 0 % | 10-100 | 0.995 ± 0.009 | 21.0 ± 0.5 | 74 | 193 |
| 12 | avg deg 3 | 0 % | 30-150 | 0.995 ± 0.009 | 20.1 ± 0.6 | 102 | 272 |
| 12 | avg deg 3 | 0 % | 100-300 | 0.995 ± 0.009 | 19.4 ± 0.5 | 193 | 484 |
| 12 | avg deg 3 | 0 % | 100-600 | 0.991 ± 0.012 | 18.4 ± 0.4 | 200 | 788 |
| 12 | avg deg 3 | 0 % | 300-1000 | 0.991 ± 0.012 | 18.2 ± 0.4 | 467 | 1311 |
| 12 | avg deg 3 | 5 % | 10-100 | 0.991 ± 0.012 | 22.6 ± 0.7 | 85 | 224 |
| 12 | avg deg 3 | 5 % | 30-150 | 0.991 ± 0.012 | 21.9 ± 0.7 | 114 | 304 |
| 12 | avg deg 3 | 5 % | 100-300 | 0.986 ± 0.015 | 21.1 ± 0.8 | 206 | 532 |
| 12 | avg deg 3 | 5 % | 100-600 | 0.986 ± 0.015 | 20.6 ± 0.6 | 234 | 863 |
| 12 | avg deg 3 | 5 % | 300-1000 | 0.973 ± 0.029 | 20.1 ± 0.8 | 508 | 1533 |
| 12 | avg deg 3 | 20 % | 10-100 | 0.959 ± 0.024 | 28.9 ± 1.3 | 95 | 286 |
| 12 | avg deg 3 | 20 % | 30-150 | 0.950 ± 0.035 | 27.4 ± 1.4 | 124 | 425 |
| 12 | avg deg 3 | 20 % | 100-300 | 0.955 ± 0.024 | 27.8 ± 1.4 | 226 | 751 |
| 12 | avg deg 3 | 20 % | 100-600 | 0.977 ± 0.018 | 27.1 ± 1.1 | 314 | 991 |
| 12 | avg deg 3 | 20 % | 300-1000 | 0.955 ± 0.033 | 26.9 ± 1.3 | 597 | 1911 |
| 12 | avg deg 5 | 0 % | 10-100 | 1.000 ± 0.000 | 37.3 ± 1.1 | 52 | 134 |
| 12 | avg deg 5 | 0 % | 30-150 | 1.000 ± 0.000 | 34.2 ± 1.0 | 62 | 172 |
| 12 | avg deg 5 | 0 % | 100-300 | 0.995 ± 0.009 | 32.2 ± 0.9 | 64 | 307 |
| 12 | avg deg 5 | 0 % | 100-600 | 0.995 ± 0.009 | 30.2 ± 0.7 | 64 | 490 |
| 12 | avg deg 5 | 0 % | 300-1000 | 0.995 ± 0.009 | 30.2 ± 0.6 | 64 | 906 |
| 12 | avg deg 5 | 5 % | 10-100 | 1.000 ± 0.000 | 40.0 ± 1.3 | 53 | 135 |
| 12 | avg deg 5 | 5 % | 30-150 | 1.000 ± 0.000 | 37.6 ± 1.6 | 64 | 176 |
| 12 | avg deg 5 | 5 % | 100-300 | 0.995 ± 0.009 | 35.1 ± 1.0 | 66 | 353 |
| 12 | avg deg 5 | 5 % | 100-600 | 0.995 ± 0.009 | 33.8 ± 1.1 | 66 | 543 |
| 12 | avg deg 5 | 5 % | 300-1000 | 0.995 ± 0.009 | 33.7 ± 1.0 | 66 | 917 |
| 12 | avg deg 5 | 20 % | 10-100 | 0.995 ± 0.009 | 49.5 ± 1.6 | 73 | 196 |
| 12 | avg deg 5 | 20 % | 30-150 | 1.000 ± 0.000 | 47.2 ± 1.8 | 87 | 226 |
| 12 | avg deg 5 | 20 % | 100-300 | 1.000 ± 0.000 | 46.0 ± 1.5 | 178 | 378 |
| 12 | avg deg 5 | 20 % | 100-600 | 0.995 ± 0.009 | 43.9 ± 1.2 | 172 | 711 |
| 12 | avg deg 5 | 20 % | 300-1000 | 0.995 ± 0.009 | 44.2 ± 1.2 | 440 | 1327 |
| 30 | complete | 0 % | 10-100 | 1.000 ± 0.000 | 128.7 ± 3.1 | 93 | 156 |
| 30 | complete | 0 % | 30-150 | 1.000 ± 0.000 | 117.7 ± 2.7 | 122 | 207 |
| 30 | complete | 0 % | 100-300 | 1.000 ± 0.000 | 104.8 ± 1.3 | 219 | 386 |
| 30 | complete | 0 % | 100-600 | 1.000 ± 0.000 | 100.9 ± 1.9 | 307 | 597 |
| 30 | complete | 0 % | 300-1000 | 1.000 ± 0.000 | 98.2 ± 1.4 | 510 | 1060 |
| 30 | complete | 5 % | 10-100 | 1.000 ± 0.000 | 139.0 ± 3.4 | 95 | 161 |
| 30 | complete | 5 % | 30-150 | 1.000 ± 0.000 | 131.1 ± 3.2 | 130 | 221 |
| 30 | complete | 5 % | 100-300 | 1.000 ± 0.000 | 118.5 ± 2.0 | 227 | 415 |
| 30 | complete | 5 % | 100-600 | 1.000 ± 0.000 | 115.2 ± 2.6 | 335 | 619 |
| 30 | complete | 5 % | 300-1000 | 1.000 ± 0.000 | 110.4 ± 2.2 | 560 | 1107 |
| 30 | complete | 20 % | 10-100 | 1.000 ± 0.000 | 179.9 ± 4.7 | 115 | 194 |
| 30 | complete | 20 % | 30-150 | 1.000 ± 0.000 | 167.2 ± 4.1 | 148 | 260 |
| 30 | complete | 20 % | 100-300 | 1.000 ± 0.000 | 156.9 ± 3.4 | 255 | 478 |
| 30 | complete | 20 % | 100-600 | 1.000 ± 0.000 | 155.2 ± 3.9 | 376 | 783 |
| 30 | complete | 20 % | 300-1000 | 1.000 ± 0.000 | 151.3 ± 3.5 | 708 | 1409 |
| 30 | avg deg 3 | 0 % | 10-100 | 0.995 ± 0.007 | 51.1 ± 1.4 | 150 | 339 |
| 30 | avg deg 3 | 0 % | 30-150 | 0.997 ± 0.005 | 49.2 ± 1.1 | 194 | 428 |
| 30 | avg deg 3 | 0 % | 100-300 | 0.993 ± 0.011 | 46.8 ± 0.9 | 338 | 786 |
| 30 | avg deg 3 | 0 % | 100-600 | 0.993 ± 0.006 | 45.6 ± 0.8 | 508 | 1312 |
| 30 | avg deg 3 | 0 % | 300-1000 | 0.993 ± 0.011 | 45.5 ± 0.7 | 955 | 2122 |
| 30 | avg deg 3 | 5 % | 10-100 | 0.988 ± 0.009 | 56.0 ± 1.7 | 155 | 372 |
| 30 | avg deg 3 | 5 % | 30-150 | 0.976 ± 0.014 | 53.8 ± 1.8 | 199 | 439 |
| 30 | avg deg 3 | 5 % | 100-300 | 0.990 ± 0.007 | 52.1 ± 1.3 | 347 | 853 |
| 30 | avg deg 3 | 5 % | 100-600 | 0.983 ± 0.010 | 50.2 ± 1.2 | 527 | 1389 |
| 30 | avg deg 3 | 5 % | 300-1000 | 0.984 ± 0.013 | 50.5 ± 1.3 | 1006 | 2284 |
| 30 | avg deg 3 | 20 % | 10-100 | 0.962 ± 0.019 | 67.8 ± 2.2 | 190 | 486 |
| 30 | avg deg 3 | 20 % | 30-150 | 0.940 ± 0.020 | 68.8 ± 2.3 | 244 | 598 |
| 30 | avg deg 3 | 20 % | 100-300 | 0.933 ± 0.025 | 65.7 ± 2.1 | 438 | 1593 |
| 30 | avg deg 3 | 20 % | 100-600 | 0.960 ± 0.016 | 67.7 ± 2.5 | 676 | 2089 |
| 30 | avg deg 3 | 20 % | 300-1000 | 0.934 ± 0.013 | 65.1 ± 2.2 | 1198 | 3414 |
| 30 | avg deg 5 | 0 % | 10-100 | 1.000 ± 0.000 | 86.3 ± 2.7 | 114 | 210 |
| 30 | avg deg 5 | 0 % | 30-150 | 0.995 ± 0.006 | 80.2 ± 1.9 | 155 | 279 |
| 30 | avg deg 5 | 0 % | 100-300 | 0.998 ± 0.003 | 75.1 ± 1.7 | 252 | 493 |
| 30 | avg deg 5 | 0 % | 100-600 | 0.988 ± 0.009 | 72.0 ± 1.6 | 381 | 764 |
| 30 | avg deg 5 | 0 % | 300-1000 | 0.995 ± 0.006 | 70.2 ± 1.2 | 679 | 1398 |
| 30 | avg deg 5 | 5 % | 10-100 | 0.998 ± 0.003 | 92.8 ± 2.7 | 121 | 215 |
| 30 | avg deg 5 | 5 % | 30-150 | 0.991 ± 0.007 | 88.2 ± 2.3 | 160 | 299 |
| 30 | avg deg 5 | 5 % | 100-300 | 0.997 ± 0.005 | 83.1 ± 1.9 | 266 | 526 |
| 30 | avg deg 5 | 5 % | 100-600 | 0.991 ± 0.008 | 80.7 ± 2.3 | 393 | 816 |
| 30 | avg deg 5 | 5 % | 300-1000 | 0.990 ± 0.010 | 79.0 ± 1.8 | 727 | 1421 |
| 30 | avg deg 5 | 20 % | 10-100 | 0.988 ± 0.007 | 117.7 ± 3.9 | 140 | 320 |
| 30 | avg deg 5 | 20 % | 30-150 | 0.991 ± 0.007 | 110.5 ± 3.1 | 194 | 392 |
| 30 | avg deg 5 | 20 % | 100-300 | 0.983 ± 0.013 | 108.3 ± 3.4 | 314 | 670 |
| 30 | avg deg 5 | 20 % | 100-600 | 0.993 ± 0.006 | 107.7 ± 3.6 | 459 | 1111 |
| 30 | avg deg 5 | 20 % | 300-1000 | 0.990 ± 0.009 | 105.8 ± 3.3 | 872 | 1933 |

#### S22: Q16 options for late rescuers (after; option C is the default)

Victim sends SOS (3 beacons) and dies at 70 s. Cluster of 4 plus a 3-hop relay line; a rescuer connects to the end of the line 40 min after the SOS. Window for A and C: 60 min. Spam: 2 key-churn SOS devices (2/s each) from 2 min. Replay: 2 devices capture the victim's 3 beacons and replay them at 45, 60, 75, 90 min. Memory: peak over nodes of dedup + store + table, approximate bytes. Re-displays: SosReceived events for the victim's incident after 44 min (all nodes). Replay (other place): one device records next to the cluster, leaves at 5 min, and from 44 min plays the recording to a separate 4-node line that never heard the victim; "Far group shown" counts nodes there that displayed it. Replay tx: frames of the victim's incident sent by honest nodes after 44 min (relays caused by replays; the attackers' own 24 sends are not counted). 20 seeds; rescuer rate with Wilson 95 % interval.

| Option | Attack | Rescuer received | Age at rescuer (s) | Peak memory (KB) | evicted_early | Re-displays | Replay tx | Far group shown |
|---|---|---|---|---|---|---|---|---|
| v1 (no late display) | none | 0/20 [0.00, 0.16] | - | 1 | 0 | 0.0 | 0.0 | 0.0/4 |
| v1 (no late display) | spam | 0/20 [0.00, 0.16] | - | 36 | 0 | 0.0 | 0.0 | 0.0/4 |
| v1 (no late display) | replay (same place) | 0/20 [0.00, 0.16] | - | 1 | 0 | 0.0 | 0.0 | 0.0/4 |
| v1 (no late display) | spam + replay (same place) | 0/20 [0.00, 0.16] | - | 37 | 0 | 0.0 | 0.0 | 0.0/4 |
| v1 (no late display) | replay (other place) | 0/20 [0.00, 0.16] | - | 1 | 0 | 0.0 | 0.0 | 0.0/4 |
| (A) extended replay filter | none | 20/20 [0.84, 1.00] | 2401 | 1 | 0 | 0.0 | 0.0 | 0.0/4 |
| (A) extended replay filter | spam | 19/20 [0.76, 0.99] | 2401 | 37 | 0 | 0.0 | 0.0 | 0.0/4 |
| (A) extended replay filter | replay (same place) | 20/20 [0.84, 1.00] | 2401 | 1 | 0 | 0.0 | 0.0 | 0.0/4 |
| (A) extended replay filter | spam + replay (same place) | 20/20 [0.84, 1.00] | 2402 | 38 | 0 | 0.0 | 0.0 | 0.0/4 |
| (A) extended replay filter | replay (other place) | 20/20 [0.84, 1.00] | 2401 | 1 | 0 | 7.5 | 6.1 | 4.0/4 |
| (C) display only (default) | none | 20/20 [0.84, 1.00] | 2401 | 1 | 0 | 0.0 | 0.0 | 0.0/4 |
| (C) display only (default) | spam | 19/20 [0.76, 0.99] | 2401 | 36 | 0 | 0.0 | 0.0 | 0.0/4 |
| (C) display only (default) | replay (same place) | 20/20 [0.84, 1.00] | 2401 | 1 | 0 | 0.0 | 0.0 | 0.0/4 |
| (C) display only (default) | spam + replay (same place) | 20/20 [0.84, 1.00] | 2402 | 37 | 0 | 0.0 | 0.0 | 0.0/4 |
| (C) display only (default) | replay (other place) | 20/20 [0.84, 1.00] | 2401 | 1 | 0 | 3.0 | 0.0 | 1.0/4 |

#### S23: scattering carriers, rescuer not nearby

30 nodes in a square; range 20 m (unit disk). Victim 0 and three carriers within 5 m of it; the victim sends SOS at t0 (beacons at 0, 30, 60 s) and dies at 70 s. From t0 + 3 min every node except the victim takes a random step of up to 60 m per minute (about walking pace), reflected at the border; in-range pairs are recomputed each minute and linked or unlinked by the simulator. The rescuer appears at a random position at t0 + 25 min or t0 + 40 min (after the 20 min relay window) and walks too. Rescuer columns: share of runs in which the rescuer displayed the SOS by that time after t0 (Wilson 95 %). Coverage 20 min: mean share of the other 28 nodes that displayed it within the relay window (everything they can carry onward). 20 seeds per cell. The mobility model is described in `docs/SIMULATOR.md`.

| Option | Side (m) | Mean neighbors | Rescuer arrives | Rescuer 30 min | Rescuer 40 min | Rescuer 50 min | Rescuer 60 min | Coverage 20 min |
|---|---|---|---|---|---|---|---|---|
| v1 (no late display) | 200 | 0.9 | 25 min | 0/20 [0.00, 0.16] | 0/20 [0.00, 0.16] | 0/20 [0.00, 0.16] | 0/20 [0.00, 0.16] | 0.996 ± 0.005 |
| (A) extended replay filter | 200 | 0.9 | 25 min | 20/20 [0.84, 1.00] | 20/20 [0.84, 1.00] | 20/20 [0.84, 1.00] | 20/20 [0.84, 1.00] | 0.996 ± 0.005 |
| (C) display only (default) | 200 | 0.9 | 25 min | 20/20 [0.84, 1.00] | 20/20 [0.84, 1.00] | 20/20 [0.84, 1.00] | 20/20 [0.84, 1.00] | 0.996 ± 0.005 |
| v1 (no late display) | 200 | 0.9 | 40 min | 0/20 [0.00, 0.16] | 0/20 [0.00, 0.16] | 0/20 [0.00, 0.16] | 0/20 [0.00, 0.16] | 0.996 ± 0.005 |
| (A) extended replay filter | 200 | 0.9 | 40 min | 0/20 [0.00, 0.16] | 0/20 [0.00, 0.16] | 20/20 [0.84, 1.00] | 20/20 [0.84, 1.00] | 0.996 ± 0.005 |
| (C) display only (default) | 200 | 0.9 | 40 min | 0/20 [0.00, 0.16] | 0/20 [0.00, 0.16] | 20/20 [0.84, 1.00] | 20/20 [0.84, 1.00] | 0.996 ± 0.005 |
| v1 (no late display) | 400 | 0.2 | 25 min | 0/20 [0.00, 0.16] | 0/20 [0.00, 0.16] | 0/20 [0.00, 0.16] | 0/20 [0.00, 0.16] | 0.409 ± 0.051 |
| (A) extended replay filter | 400 | 0.2 | 25 min | 7/20 [0.18, 0.57] | 15/20 [0.53, 0.89] | 17/20 [0.64, 0.95] | 18/20 [0.70, 0.97] | 0.409 ± 0.051 |
| (C) display only (default) | 400 | 0.2 | 25 min | 6/20 [0.15, 0.52] | 13/20 [0.43, 0.82] | 15/20 [0.53, 0.89] | 17/20 [0.64, 0.95] | 0.409 ± 0.051 |
| v1 (no late display) | 400 | 0.2 | 40 min | 0/20 [0.00, 0.16] | 0/20 [0.00, 0.16] | 0/20 [0.00, 0.16] | 0/20 [0.00, 0.16] | 0.409 ± 0.051 |
| (A) extended replay filter | 400 | 0.2 | 40 min | 0/20 [0.00, 0.16] | 0/20 [0.00, 0.16] | 17/20 [0.64, 0.95] | 19/20 [0.76, 0.99] | 0.409 ± 0.051 |
| (C) display only (default) | 400 | 0.2 | 40 min | 0/20 [0.00, 0.16] | 0/20 [0.00, 0.16] | 11/20 [0.34, 0.74] | 14/20 [0.48, 0.85] | 0.409 ± 0.051 |

## 5. Findings

Status after the phase 1 fairness branch and the revert of eviction inside a share (a4f4d79).

Re-measured after f179a60 (fragments after a byte-budget drop are no longer counted as malformed): S21m, AMP, S17m and FAIR outputs are byte-identical to a4f4d79's. Simulator links use write length 244 and senders pace to the receive budget, so the byte budget never drops a fragment there; the change is covered by node tests (`budget_dropped_fragments_are_not_malformed`, `paced_relay_over_small_mtu_stays_within_byte_budget`) and the `reassembly_budget` fuzz target.

1. **Relayed spam blackholed a link (S21 "via M", S17). Fixed in `phase1-harden`, with a cost.** A link at its dedup share evicts its own oldest entry instead of refusing. S21m via M with 1 device: genuine SOS shown at X in 20/20 seeds (0/20 before).
   - **1b. The per-link frame budget became the bottleneck. Addressed by fair relay (`phase1-fair`, `+fair`).** The receiver dropped a spam-carrying neighbor's excess frames at random. Each node now paces its sends to the peer's frame budget and schedules queued frames and the relay budget per ingress link. S21 own link + M, 4 devices: shown 12/20 to 20/20, p95 60 s to 1.3 s; via M, 4-5 devices: 8-9/20 to 20/20; S17m with 5 devices: delivery 0.81 to 0.91 (0.88 at +order, 0.91 after the store revert; overlapping intervals). Residual: queueing adds latency (S21 p50 108 to 602 ms); S17 p95 with 5 devices stays about 180 s; each attacker link is one more flow, so k attacker links delay a genuine frame by about k frames per hop; pacing assumes peers run the same budgets.
   - **1c. Replay window under sustained spam.** A link's dedup share turns over in 32 s (critical) or 48 s (normal) at the per-link frame budgets, far below the 25 min replay window. Replays of evicted entries cost at most as much as fresh spam (AMP). SOS replays are stopped by the SOS store; from `+store` to `+order` replays of evicted SOS were relayed again, resolved by reverting (a4f4d79), AMP 0.789 (finding 2b). See `docs/THREAT_MODEL.md`, Replay and Known limits.
   - **1d. Suppression counted repeats (`phase1-fair`, fixed).** Every byte-identical copy counted toward the suppression threshold, so one link repeating a frame three times cancelled the relay, and a peer on two links counted twice. Copies now count once per link and per HELLO key. S17 with 1 device: full delivery 14/20 to 18/20.
2. **Store-and-forward crowded out.** Fixed for spammers on their own links, including two links per device (Sybil), by `+order`: arrival links take turns, and the number of links that delivered an incident only orders a link's own turn (S21m own link and own link + M, 1/4/5 devices: L reached 20/20; before this branch own link + M was 16/20, 0/20, 0/20). **Not fixed when spam arrives over the genuine beacon's link (via M): 0/20 in every step.** With refusal, X shows the SOS but never stores it when the share is already full of spam; with eviction (reverted) it kept it about 8 s (timeline above); nothing in the design tells genuine and spam apart inside one link.
   - **2b. Regression from `+store` (eviction inside a link's share). Resolved by reverting item 4 (a4f4d79).** It gained nothing measurable (S21m identical with the share refusing new incidents, given `+order`; S17m within the confidence intervals) and cost two things: a genuine SOS stored before spam starts on the same link was pushed out (S22 spam: rescuer 19-20/20 to 0/20, for A and C), and SOS replays were no longer absorbed by the store (AMP: 0.79 to 14.2 relays per re-verified replay). The trade-off between the two rules: refusal protects incidents stored before the spam; eviction lets a new incident in briefly, which only helps if a new link appears within seconds. Final tree (a4f4d79, same seeds): S22 spam 20/20 for A and C, spam + replay 20/20 with 0 replay tx; AMP 0.789; S21m unchanged in all nine cells; S17m within the intervals (1 device 0.995 ± 0.007, 5 devices 0.908 ± 0.056).
3. **Link slots can be exhausted (S21, 8 devices).** Not addressed; Phase 3 item in `docs/THREAT_MODEL.md` (R-slots).
4. **Counter suppression barely works (S20); jitter (S20j).** `suppress_sos` is 3. Re-measured after `phase1-fair`: the suppression counting fix does not change S20; not sending frames back to the peer that sent them cut transmissions by 2-23 %. Longer jitter now saves 9 % in complete graphs (30 nodes, 0 % loss: 105.4 to 95.6 from 10-100 ms to 300-1000 ms; 24 % before) and 2-4 % in sparse ones, while p95 latency grows 3-7x. No change proposed for either.
5. **Q16 (S22, S23).** Option (C) is the default. A rescuer arriving after the relay window gets the SOS from a holder it meets directly: S23, 200 m square, 20/20 by 50 min for both arrival times; 400 m square (0.2 expected neighbors), 17/20 (arrival 25 min) and 14/20 (arrival 40 min) by 60 min. Option (A) reaches more in the sparse case (18/20 and 19/20) because late copies keep spreading, which is exactly what lets a recording spread in another place (S22: 4/4 nodes, 6 relays, vs 1/4 and 0 for C). Same-place replays are no longer shown again under C (0 re-displays; 6.0 with the old simulator-only switch), because a late SOS is shown only if the store does not already hold that incident.

## 6. Q16 decision

The maintainer chose **(C)**. Implemented as: a verified SOS older than `freshness_past_s` and within `sos_display_window_s` (60 min, the app may lower it) is shown with `late: true`, never stored, relayed, or answered with HEARD; stored beacons up to the window go to directly connected new links with TTL 0; a late SOS_CANCEL is applied and reported, not relayed; location retention is 60 min (`MAX_SOS_RETENTION_MS`). Open points: the 60 min window was not swept; under C a recording replayed in another place is still shown at one node, once per 30 min dedup lifetime.
