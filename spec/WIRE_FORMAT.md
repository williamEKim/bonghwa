# Bonghwa Wire Format, version 1 (DRAFT)

**Status:** Draft for Phase 1 review. Not frozen. Field sizes and constants may change until the maintainer confirms the Phase 1 design (`docs/PHASE1_DESIGN.md`).

## Conventions

- All multi-byte integers are big-endian (network order).
- "Drop" means: discard the input, do not cache it, do not relay it, increment a per-link error counter.
- Decoding is **canonical**: a valid input has exactly one encoding. Trailing bytes, non-zero reserved bits, and out-of-range enum values that are marked "reject" make the whole input invalid. Re-encoding a decoded frame must reproduce the input byte for byte (this is checked by a fuzz target).
- Every length field is validated against both the remaining input and a fixed upper bound before any allocation or slicing.

There are two layers:

1. **Link PDU:** one GATT write or notification between two directly connected devices. Carries one fragment of a frame.
2. **Frame:** the mesh message. Reassembled from link PDUs, verified, possibly relayed. Relays re-fragment for each outgoing link.

## Constants

| Name | Value | Notes |
|---|---|---|
| `PROTOCOL_VERSION` | 1 | |
| `HEADER_LEN` | 27 | Fixed frame header |
| `PUBKEY_LEN` | 32 | Present only if `KEY_INCLUDED` flag is set |
| `MAX_PAYLOAD_LEN` | 192 | Global cap; per-type caps are lower |
| `ALLOWED_SIGNATURE_LENS` | {0, 64} | 64 = Ed25519-sized; algorithm chosen in Phase 2 |
| `MAX_FRAME_LEN` | 315 | 27 + 32 + 192 + 64 |
| `LINK_HEADER_LEN` | 4 | |
| `MIN_LINK_WRITE_LEN` | 20 | ATT default MTU 23 minus 3 |
| `MAX_LINK_WRITE_LEN` | 512 | Larger values reported by the platform are clamped |
| `MAX_FRAGMENTS` | 32 | 315 bytes / 16 data bytes per PDU = 20, with margin |
| `REASSEMBLY_TIMEOUT` | 2 s | Monotonic, from first fragment |

## Layer 1: Link PDU

| Offset | Field | Size | Type | Meaning | Validation |
|---|---|---|---|---|---|
| 0 | `link_kind` | 1 | u8 | `0x01` mesh fragment. `0x02` reserved for link control (Phase 2 handshake). Others reserved. | Unknown value: drop PDU |
| 1 | `frag_id` | 1 | u8 | Per-link, per-direction counter identifying the frame being sent. Wraps. | None |
| 2 | `frag_index` | 1 | u8 | 0-based index | `frag_index < frag_count` |
| 3 | `frag_count` | 1 | u8 | Total fragments of this frame | `1 <= frag_count <= MAX_FRAGMENTS` |
| 4 | `data` | n | bytes | Frame bytes | `n >= 1`; `4 + n <= link max_write_len`; running total `<= MAX_FRAME_LEN` |

PDUs shorter than 5 bytes are dropped.

### Fragmentation (sender)

- The platform reports `max_write_len` per link (negotiated ATT MTU minus 3). Links with `max_write_len < MIN_LINK_WRITE_LEN` are rejected at `link_up`. Values above `MAX_LINK_WRITE_LEN` are clamped.
- Data per PDU = `max_write_len - 4`. A 315-byte frame needs 20 PDUs at the minimum MTU and 2 PDUs at the common iOS value (ATT MTU 185, 182 usable).
- All fragments of one frame are sent contiguously on a link. Two frames are never interleaved on the same link.
- `frag_id` increments per frame per link.

### Reassembly (receiver)

- At most **one** reassembly in progress per link. Memory per link is bounded by `MAX_FRAME_LEN`.
- `frag_index == 0` starts a new buffer. If a buffer was already in progress, it is discarded and counted as an error.
- Every following PDU must have the same `frag_id` and `frag_count`, and `frag_index` exactly one greater than the previous one. Anything else discards the buffer.
- A buffer that is not complete within `REASSEMBLY_TIMEOUT` of its first fragment is discarded.
- A buffer whose total length would exceed `MAX_FRAME_LEN` is discarded.
- On the last fragment the buffer is handed to the frame decoder, which must consume it exactly.

Rationale for in-order only: ATT writes and notifications on a single connection are delivered in order or not at all, so out-of-order support would only add attack surface. If L2CAP connection-oriented channels are adopted in Phase 3, the same frames are carried with a 2-byte length prefix instead of link PDUs; the frame layer does not change.

## Layer 2: Frame

```
+--------+-------------------+----------+-----------+
| header | sender_pubkey     | payload  | signature |
| 27 B   | 0 or 32 B (flag)  | 0..192 B | 0 or 64 B |
+--------+-------------------+----------+-----------+
```

### Header

| Offset | Field | Size | Type | Meaning | Validation |
|---|---|---|---|---|---|
| 0 | `version` | 1 | u8 | Protocol version | `== 1`, else drop (not relayed) |
| 1 | `flags` | 1 | u8 | See flags table | Unknown critical bits set: drop |
| 2 | `type` | 1 | u8 | Message type | Unknown type: drop (not relayed) |
| 3 | `ttl` | 1 | u8 | Remaining relay hops. Decremented by each relay. **Not covered by the signature.** | `ttl > max_ttl(type)`: clamp to `max_ttl(type)`. `HELLO` and `ACK/HEARD` require `ttl == 0`, else drop |
| 4 | `message_id` | 8 | bytes | Random per origination | All-zero: drop |
| 12 | `sender_key_id` | 8 | bytes | Phase 2: first 8 bytes of SHA-256 of the sender's signing public key. Phase 1: random per node session. | All-zero: drop. If `KEY_INCLUDED`, must match the derived id (Phase 2) |
| 20 | `timestamp` | 4 | u32 | Unix seconds at origination, sender's clock | See freshness policy in the design doc. Never trusted for ordering on its own |
| 24 | `signature_len` | 1 | u8 | Length of trailing signature | In `ALLOWED_SIGNATURE_LENS`. `0` is accepted only by the `unauthenticated` verifier |
| 25 | `payload_len` | 2 | u16 | Payload length | `<= MAX_PAYLOAD_LEN` and `<= max_payload(type)` |

Total length check: `HEADER_LEN + (KEY_INCLUDED ? 32 : 0) + payload_len + signature_len == input length`. Computed with checked arithmetic.

### Flags

The low nibble is **critical** (a receiver that does not understand a set bit must drop the frame). The high nibble is **ignorable** (unknown bits are ignored and preserved when relaying).

| Bit | Name | Class | Meaning |
|---|---|---|---|
| 0 | `KEY_INCLUDED` | critical | A 32-byte sender public key follows the header |
| 1-3 | reserved | critical | Must be 0 in v1 |
| 4 | `ACK_REQUESTED` | ignorable | Originator asks for responder ACKs (UI hint) |
| 5-7 | reserved | ignorable | Ignored, preserved on relay |

### Signed region (Phase 2; layout fixed now)

`"bonghwa/v1/frame" || header with ttl byte set to 0x00 || sender_pubkey (if present) || payload`

The signature algorithm and library are chosen in Phase 2 (rule: no hand-rolled crypto). Excluding `ttl` lets relays decrement it; the consequences (TTL inflation and TTL lowering) are handled by relay rules, not by the format.

## Message types

| Value | Name | Relayed | Priority | Default TTL | Max TTL | Max payload |
|---|---|---|---|---|---|---|
| `0x00` | invalid | | | | | |
| `0x01` | `HELLO` | never | link | 0 | 0 | 8 |
| `0x02` | `SOS` | yes, plus store-and-forward | 0 (highest) | 8 | 12 | 17 |
| `0x03` | `SOS_CANCEL` | yes | 0 | 8 | 12 | 3 |
| `0x04` | `STATUS` | yes | 2 | 4 | 6 | 134 |
| `0x05` | `ACK` | `RESPONDER` kind only | 1 | 8 (`RESPONDER`), 0 (`HEARD`) | 12 | 19 |
| `0x06`-`0x7F` | reserved | | | | | |
| `0x80`-`0xFF` | experimental | never | | | | |

## Payloads

Enum fields marked "lenient" accept unknown values and map them to `other`, so that new categories do not partition the network. Everything else is strict.

### Location block (11 bytes, shared)

| Offset | Field | Size | Type | Validation |
|---|---|---|---|---|
| 0 | `lat_e7` | 4 | i32 | `-900_000_000..=900_000_000` |
| 4 | `lon_e7` | 4 | i32 | `-1_800_000_000..=1_800_000_000` |
| 8 | `accuracy_m` | 2 | u16 | `0xFFFF` = unknown |
| 10 | `floor` | 1 | i8 | `-128` (`0x80`) = unknown |

### HELLO (8 bytes, fixed)

| Offset | Field | Size | Type | Meaning | Validation |
|---|---|---|---|---|---|
| 0 | `proto_min` | 1 | u8 | Lowest supported version | `<= proto_max` |
| 1 | `proto_max` | 1 | u8 | Highest supported version | `>= 1` |
| 2 | `capabilities` | 2 | u16 | Bit flags, all reserved in v1 | Unknown bits ignored |
| 4 | `max_frame_len` | 2 | u16 | Largest frame accepted | `>= 315` in v1 |
| 6 | `active_sos` | 1 | u8 | Number of SOS entries held for store-and-forward | Informational |
| 7 | `reserved` | 1 | u8 | | `== 0` |

### SOS (6 or 17 bytes)

| Offset | Field | Size | Type | Meaning | Validation |
|---|---|---|---|---|---|
| 0 | `sos_seq` | 2 | u16 | Beacon counter for this sender's current SOS; higher supersedes lower | None |
| 2 | `kind` | 1 | u8 | 0 unspecified, 1 medical, 2 trapped, 3 fire, 4 flood, 5 violence, 6 other | Lenient |
| 3 | `people` | 1 | u8 | 0 unknown, 1-254 count, 255 "many" | None |
| 4 | `battery` | 1 | u8 | Percent | `0..=100` or `255` (unknown) |
| 5 | `opt` | 1 | u8 | bit 0: location block follows | Other bits must be 0 |
| 6 | location | 11 | block | Present iff `opt` bit 0 | See block |

`payload_len` must equal 6 or 17 consistently with `opt`.

### SOS_CANCEL (3 bytes)

| Offset | Field | Size | Type | Meaning | Validation |
|---|---|---|---|---|---|
| 0 | `sos_seq` | 2 | u16 | Cancels this sender's SOS beacons with `sos_seq <=` this value | None |
| 2 | `reason` | 1 | u8 | 0 unspecified, 1 resolved, 2 sent by mistake | Lenient |

A cancel only affects SOS entries with the same `sender_key_id`. Without authentication this is spoofable; see the design doc for how the unauthenticated build treats it.

### STATUS (2 to 134 bytes)

| Offset | Field | Size | Type | Meaning | Validation |
|---|---|---|---|---|---|
| 0 | `code` | 1 | u8 | 0 info, 1 safe, 2 need water/food, 3 need medical, 4 need shelter, 5 hazard here, 6 other | Lenient |
| 1 | `opt` | 1 | u8 | bit 0: location block follows; bit 1: text follows | Other bits must be 0 |
| 2 | location | 11 | block | Present iff `opt` bit 0 | See block |
| .. | `text_len` | 1 | u8 | Present iff `opt` bit 1 | `1..=120` |
| .. | `text` | `text_len` | UTF-8 | Short free text | Valid UTF-8; no C0 or C1 control characters; no bidi override or isolate characters (U+202A-U+202E, U+2066-U+2069) |

### ACK (19 bytes, fixed)

| Offset | Field | Size | Type | Meaning | Validation |
|---|---|---|---|---|---|
| 0 | `ack_kind` | 1 | u8 | 1 `HEARD` (automatic, link-local, `ttl == 0`), 2 `RESPONDER` (a person pressed "I see you", relayed) | Strict |
| 1 | `ref_sender_key_id` | 8 | bytes | Sender of the acknowledged frame | Not all-zero |
| 9 | `ref_message_id` | 8 | bytes | Acknowledged frame | Not all-zero |
| 17 | `ref_sos_seq` | 2 | u16 | `sos_seq` if the referenced frame is an SOS, else 0 | None |

An ACK never references another ACK; receivers drop ACKs whose reference resolves to a known ACK.

## Test vectors

Generated during Phase 1 implementation into `spec/test-vectors/` as JSON (hex-encoded input, expected decode result or expected error). Both valid and invalid vectors, including every boundary value above (`max`, `max + 1`).
