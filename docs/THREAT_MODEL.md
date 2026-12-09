# Threat Model

**Scope:** Bonghwa protocol v1 and the `core` crate. Phase 1 (no cryptography) and the planned Phase 2 (signatures, Noise XX). Platform BLE glue is covered only where it affects identifiers.

**Bottom line:** Bonghwa is not a replacement for 119. It has had no external security review. Do not rely on it for life safety.

## 1. Assets

- Delivery of genuine SOS beacons to people nearby.
- The location and identity of people who send SOS or STATUS messages.
- Battery and availability of the devices that relay.
- The trust users place in what the UI shows ("someone heard you").

## 2. Attackers

| ID | Attacker | Capability |
|---|---|---|
| A1 | Passive observer | One or more BLE sniffers or phones within radio range. Records everything. |
| A2 | Active nearby attacker | Commodity phones or BLE boards. Sends arbitrary PDUs, connects and reconnects, relays selectively, replays. |
| A3 | Malicious user | Runs a genuine app build. Has valid keys like everyone else. |

Out of scope: compromised phone OS, physical access to an unlocked device, a global or state-level adversary, RF jamming. Jamming cannot be defended by protocol design.

## 3. What signatures do and do not prove

**A signature proves integrity, not identity.** In Phase 2 every SOS carries a public key and a signature. A valid signature means only that the frame was not changed after it was signed by the holder of that key. Keys are generated freely on each device and rotate every 15 minutes, so **an attacker can create valid signatures with their own keys at any rate.** A verified SOS can be a fake SOS.

What signatures do give:
- Relays cannot alter a frame (location, kind, text) without detection.
- `SOS_CANCEL` and the beacons of one incident are bound to the same key, so a third party cannot cancel someone else's SOS (Phase 2 only; in the `unauthenticated` build a cancel is shown but ignored for relaying).
- Only verified frames enter the dedup cache, so an attacker cannot pre-insert a `message_id` to suppress a genuine frame.

In Phase 1 there is no signature at all. Builds with the `unauthenticated` feature accept everything structurally valid and show a warning.

## 4. Threats and mitigations

| Threat | Mitigation | Residual |
|---|---|---|
| **Forged SOS** (false alarm, luring people to a place) | None by cryptography (see 3). Rate limits bound the volume. UI shows SOS as "reported by a nearby device", with age and accuracy. | Fully possible. Responders must treat every SOS as unverified. |
| **False reassurance** (fake `ACK/HEARD` or `RESPONDER`) | UI wording: "received by N devices", "seen by someone", never "help is coming". | Possible. A victim may stop calling 119 if they trust it; the UI must say to keep trying official channels. |
| **Flooding and spam** (radio, CPU, battery, cache eviction), including a new key per frame (Sybil) | **The defense line is the global budget**: at most 20 relayed frames/s per node, bounded queues, per-link byte and frame budgets, per-link shares in the dedup cache and SOS store, dedup partitions so STATUS cannot evict SOS. When a link's dedup share is full, its own oldest entry is evicted; a new frame from that link is never refused for quota, so relayed spam no longer blackholes the relaying neighbor (S21m: genuine SOS via a spam-carrying neighbor shown at 20/20 seeds with one spam device, 0/20 before). Per-key limits help only against naive attackers. | Several attacker devices multiply per-link shares. Per-link limits reset on reconnect. **Validly signed spam is now relayed onward instead of being cut off one hop downstream**: network work per spam frame rose from about 3 to 16 verifications in a 16-node grid (AMP), bounded by the relay budget. A spam-carrying link still has one frame budget (4 critical frames/s), and the genuine SOS competes with relayed spam inside it and inside the neighbor's queue: with 4-5 spam devices behind one neighbor it was shown at only 8-9 of 20 seeds (S21m), and in one topology the change made delivery worse (spam devices next to both X and its neighbor, 4 devices: 12/20, was 20/20). Under spam, S17 first-delivery latency rose from about 0.2 s to 30-60 s (a later beacon gets through). Candidate fix, not implemented: a fair share of the relay budget and of each outgoing queue per ingress link. Store-and-forward crowding: see the next row. Attacker devices can occupy all of a node's link slots (section 6, R-slots). |
| **Store-and-forward crowding** (spam fills the 16 beacons a new link receives) | Selection order for a new link: incidents that arrived over two or more distinct links first; within that, alternate between the links incidents first arrived on, so one link cannot fill the list; then newest first; cancelled incidents never. S21m, 4 spam devices on their own links: the genuine SOS reached a late link in 20/20 seeds (0/20 with newest-first). | **Sybil bypass, open:** an attacker with several links (several devices, or one device in range of two honest nodes) gets a group per link and makes its spam "confirmed by two links". S21m with 4-5 devices each linked to both X and its neighbor: late link 0/20. In a mesh with cycles, honest relaying also makes spam arrive over several links. Spam that shares the genuine beacon's arrival link still competes with it for that link's store share (S21m "via M": stored 0/20). |
| **Replay** in time or place | Dedup cache (30 min) plus timestamp window (20 min past, 5 min future), whose sum is below the dedup lifetime so a replay after dedup expiry is always stale. A replayed SOS beacon that the SOS store still holds (same or older `sos_seq`) is neither shown again nor relayed. An SOS 20-60 min old (late) is shown only, never stored or relayed, so a recording played back elsewhere reaches one hop (S22: 1 of 4 nodes, no relay transmissions). | **Does not hold under sustained traffic.** A link may send 4 critical frames/s and 8 normal frames/s, so its dedup share (128 critical, 384 normal entries) turns over in 32 s and 48 s; the 25 min window needs at most 0.07 and 0.21 new entries/s per link. An entry evicted early can be replayed inside the window: it is verified, accepted, shown, and relayed again. Measured (AMP): a replayed STATUS whose entry was evicted cost the network about as much as a fresh spam frame (15 verifications, 11 relays vs 16 and 15); a replayed SOS was stopped by the SOS store after one verification. The replay rate is bounded by the same per-link frame budget as fresh spam, so replay gives an attacker no more traffic than spam with their own keys; the visible effect is STATUS and ACK shown again. Senders whose clock is more than 5 min fast are dropped. A recording of a genuine SOS played back 20-60 min later where it was never heard is shown on the node next to the attacker as a late signal ("N minutes ago"); its dedup entry lasts 30 min, so the same recording can be shown again there after that. |
| **Suppression** (id squatting, TTL lowering, junk duplicates to trigger relay suppression) | Cache only after verification; duplicates count only if byte-identical; one TTL-upgrade re-relay per frame. | A relay can still drop frames silently; multiple paths are the only mitigation. |
| **TTL inflation** | TTL clamped to the per-type maximum on receipt; at most 2 relays per frame per node. | None beyond bounded extra traffic. |
| **Tracking via identifiers** | `sender_key_id` rotates every 15 min while idle (aligned with BLE address rotation) and at every app start. No identifiers in HELLO beyond the current key id. | The GATT service UUID marks a device as a Bonghwa user. During an active SOS the key is pinned for the whole incident and the sender is trackable, by design. Timing and RSSI correlation are not addressed. |
| **HELLO replay** (A2 copies a neighbor's HELLO, still within the 20 min freshness window, and sends it on its own link to a victim node) | HELLO is accepted only inside the freshness window. **Automatic closing of duplicate links is off until Phase 2**, so a replayed HELLO can no longer make a node close a genuine link. At most `MAX_LINKS_PER_KEY` (2) links may announce the same key; a further link with that key is refused (disconnect requested for the new link only), and existing links are never closed. Key-change HELLOs are limited per link (`hello_rekey`, 1 per 30 s, burst 2) and charged to the link frame budget. **Full mitigation is Phase 2:** the Noise XX handshake binds the peer's key to the link, so a HELLO key that does not match the link's handshake key is rejected; duplicate-link closing can be turned back on then. | Until Phase 2 the key announced in HELLO is a claim, not a fact. Effects: (1) the victim node believes the attacker's link leads to the neighbor; SOS frames from that neighbor arriving on the attacker's link are flagged `first_hop` and answered with HEARD on the attacker's link (the real neighbor gets no false HEARD); (2) an attacker who opens two links with a neighbor's replayed key *before* the neighbor connects makes the neighbor's own link the third one, which is refused until one attacker link drops; the neighbor's traffic still reaches the victim over other paths, and the platform retries; (3) stored SOS of the impersonated key are not forwarded on the attacker's link. Cost of the change: an honest peer connected in both GATT roles keeps two links, so it uses two of the node's link slots and every frame crosses twice (the second copy counts as a duplicate toward relay suppression). |
| **Parser attacks** (memory exhaustion, panics) | Bounded lengths everywhere, canonical decoding, one reassembly buffer per link, fuzz targets, no `unsafe`. | Platform BLE stacks are out of scope. |

## 5. SOS location on strangers' devices

- An SOS may include a location: latitude and longitude as degrees × 10^7 (encoding resolution about 1 cm; real accuracy is whatever the phone reports, sent in `accuracy_m`), plus an optional floor.
- Including location is the sender's choice per SOS. Core never adds it. Default precision is what the phone provides, because rescuers need it; the platform may coarsen it before sending.
- **Every device that relays the SOS holds the latest beacon, including its location, in memory for at most 60 minutes** after storing it (SOS store, `MAX_SOS_RETENTION_MS`; less if the app lowers `sos_display_window_s`). It forwards the beacon to new neighbors with its normal TTL while the beacon is less than 20 minutes old, and from 20 to 60 minutes only to directly connected new neighbors with TTL 0, which show it as a late signal and neither store nor relay it. A cancel removes it.
- Core keeps stored SOS in memory only. `core/` has no file, network, or OS access (sans-I/O; a search of `core/src` outside the simulator finds no use of `std::fs`, `std::io`, `std::net`, `std::env`, or `std::process`). Expired beacons are dropped and their memory freed, **not overwritten**: freed heap may hold the bytes until reused, and an OS that swaps or compresses memory (Android zram) or a crash dump can copy them. Integrators must not persist received locations longer than 60 minutes and must delete them on cancel (`docs/INTEGRATION.md`).
- Anyone running a modified app can keep received locations indefinitely. A sender should assume any location they broadcast is public.
- STATUS locations are not kept by core after delivery (the dedup cache stores only digests).

## 6. Known limits

- **R5:** "Verified" means integrity and key consistency only (section 3). Rule 8 protects caches, not truth. Integrators and users must not read "verified" as "real emergency".
- **R10:** The simulator models connection intervals, per-PDU loss, link limits, and background suspension only approximately, and has no collisions or interference (`docs/SIMULATOR.md`, section 2). Its results show that the relay logic is correct and bounded and compare options; they do not predict delivery rates or latency in the field.
- Delivery when the iOS app has been force-quit by the user is not guaranteed (`docs/SPIKE0.md`).
- iPhone-to-iPhone discovery with both apps in the background is unverified.
- **R-slots (link slot exhaustion), Phase 3, not implemented:** a node accepts at most `max_links` links (the platform allows about 7). Attacker devices that connect first and stay connected (sending HELLO, or nothing until the 180 s idle timeout, then reconnecting) hold those slots, and honest devices that arrive later cannot link at all; no relay rule helps a node that has no honest link. Observed in S21 with 8 attacker devices next to one node. Candidate mitigations, to be evaluated with on-device connection limits in Phase 3: (1) keep one or two slots reserved for new connections, and when a reserved slot is used, free one by closing an older link; (2) rotate out the link that contributed least (for example, fewest frames that were accepted and not later seen as spam, or none of the node's stored incidents) when the table is full and a new device is in range. Both need a contribution measure that attackers cannot cheaply inflate, and both cost honest links some churn.
- HELLO is not bound to the link before Phase 2 (section 4, HELLO replay). No security decision may depend on `peer_key` or `first_hop` until then; `docs/INTEGRATION.md` must say so.

## 7. Not defended

Jamming; a compromised OS; an attacker who controls every path to a victim; correlation by a well-resourced observer with many sensors; social engineering through STATUS text; misuse by people who believe a fake SOS.
