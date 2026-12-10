# Bonghwa Wire Format, version 1

**Status:** Draft v1, design decisions confirmed (see `docs/PHASE1_DESIGN.md` section 0). Frozen only after the maintainer reviews the step 1 implementation and test vectors.

## Conventions

- All multi-byte integers are big-endian (network order).
- "Drop" means: discard the input, do not cache it, do not relay it, increment a per-link error counter.
- Decoding is **canonical**: a valid input has exactly one encoding. Trailing bytes, non-zero reserved bits, and out-of-range values marked "strict" make the whole input invalid. Re-encoding a decoded frame reproduces the input byte for byte.
- Every length field is validated against both the remaining input and a fixed upper bound before any slicing. Lengths are computed with checked arithmetic.
- The codec does not apply relay policy. For example, it does not clamp `ttl` and does not check timestamp freshness. Those are relay rules (`docs/PHASE1_DESIGN.md` section 5).

There are two layers:

1. **Link PDU:** one GATT write or notification between two directly connected devices. Carries one fragment of a frame.
2. **Frame:** the mesh message. Reassembled from link PDUs, verified, possibly relayed. Relays forward the received frame bytes (with only `ttl` changed) and re-fragment them for each outgoing link.

## Constants

| Name | Value | Notes |
|---|---|---|
| `PROTOCOL_VERSION` | 1 | |
| `HEADER_LEN` | 27 | Fixed frame header |
| `PUBLIC_KEY_LEN` | 32 | Present only if `KEY_INCLUDED` |
| `KEY_ID_LEN` | 8 | First 8 bytes of SHA-256(public key) |
| `MAX_PAYLOAD_LEN` | 192 | Global cap; per-type caps are lower |
| `ALLOWED_SIGNATURE_LENS` | {0, 64} | 64 = Ed25519-sized; algorithm chosen in Phase 2 |
| `MAX_FRAME_LEN` | 315 | 27 + 32 + 192 + 64 |
| `LINK_HEADER_LEN` | 4 | |
| `MIN_LINK_WRITE_LEN` | 20 | ATT default MTU 23 minus 3 |
| `MAX_LINK_WRITE_LEN` | 512 | Larger values reported by the platform are clamped |
| `MAX_FRAGMENTS` | 32 | 315 bytes / 16 data bytes per PDU = 20, with margin |
| `REASSEMBLY_TIMEOUT` | 2 s | Monotonic, from the first fragment |
| `MAX_TEXT_LEN` | 120 | STATUS text, bytes |

## Layer 1: Link PDU

| Offset | Field | Size | Type | Meaning | Validation |
|---|---|---|---|---|---|
| 0 | `link_kind` | 1 | u8 | `0x01` mesh fragment. `0x02` reserved for link control (Phase 2 handshake). Others reserved. | Anything but `0x01`: drop PDU (v1) |
| 1 | `frag_id` | 1 | u8 | Per-link, per-direction counter identifying the frame being sent. Wraps. | None |
| 2 | `frag_index` | 1 | u8 | 0-based index | `frag_index < frag_count` |
| 3 | `frag_count` | 1 | u8 | Total fragments of this frame | `1 <= frag_count <= MAX_FRAGMENTS` |
| 4 | `data` | n | bytes | Frame bytes | `n >= 1`; whole PDU `<= link max_write_len`; running total `<= MAX_FRAME_LEN` |

PDUs shorter than 5 bytes are dropped.

### Fragmentation (sender)

- The platform reports `max_write_len` per link (negotiated ATT MTU minus 3). Links with `max_write_len < 20` are rejected. Values above 512 are clamped to 512.
- Data per PDU = `max_write_len - 4`. All PDUs except the last carry exactly that much data. A 315-byte frame needs 20 PDUs at the minimum and 2 at ATT MTU 185 (182 usable).
- All fragments of one frame are sent contiguously on a link, in index order. Two frames are never interleaved on the same link.
- `frag_id` increments by one (wrapping) per frame per link.

### Reassembly (receiver)

- At most **one** reassembly in progress per link.
- `frag_index == 0` starts a new buffer. If one was in progress, it is discarded and counted.
- Every following PDU must have the same `frag_id` and `frag_count` and `frag_index` exactly one greater than the previous one. Anything else discards the buffer.
- A buffer not completed within `REASSEMBLY_TIMEOUT` of its first fragment is discarded.
- A buffer whose total length would exceed `MAX_FRAME_LEN` is discarded.
- A PDU longer than the link's `max_write_len` is dropped and discards the buffer.
- On the last fragment the buffer is handed to the frame decoder, which must consume it exactly.
- Fragments that follow a PDU dropped for the byte budget are skipped, not errors; see "Per-link receive budget".

Receivers do not require non-final PDUs to be full. Senders always send them full.

## Layer 2: Frame

```
+--------+------------------+----------+-----------+
| header | public_key       | payload  | signature |
| 27 B   | 0 or 32 B (flag) | 0..192 B | 0 or 64 B |
+--------+------------------+----------+-----------+
```

### Header

| Offset | Field | Size | Type | Meaning | Validation |
|---|---|---|---|---|---|
| 0 | `version` | 1 | u8 | Protocol version | `== 1` |
| 1 | `flags` | 1 | u8 | See flags table | Unknown critical bit set: drop |
| 2 | `type` | 1 | u8 | Message type | Known type only |
| 3 | `ttl` | 1 | u8 | Remaining relay hops. Decremented by each relay. **Not covered by the signature.** | Link-local frames (`HELLO`, `ACK/HEARD`) require `0`. Otherwise any value; relays clamp to the type maximum |
| 4 | `message_id` | 8 | bytes | Random per origination | Not all-zero |
| 12 | `sender_key_id` | 8 | bytes | First 8 bytes of SHA-256 of the sender's public key | Not all-zero. If `KEY_INCLUDED`: must equal `SHA-256(public_key)[0..8]` |
| 20 | `timestamp` | 4 | u32 | Unix seconds at origination, sender's wall clock | Codec: none. Relay: freshness window |
| 24 | `signature_len` | 1 | u8 | Length of trailing signature | `0` or `64` |
| 25 | `payload_len` | 2 | u16 | Payload length | `<= 192` and `<= max_payload(type)` |

Length check: `27 + (KEY_INCLUDED ? 32 : 0) + payload_len + signature_len == input length`.

### Flags

The low nibble is **critical** (a set bit the receiver does not understand means drop). The high nibble is **ignorable** (unknown bits are ignored and preserved when relaying).

| Bit | Mask | Name | Class | Meaning |
|---|---|---|---|---|
| 0 | `0x01` | `KEY_INCLUDED` | critical | A 32-byte public key follows the header |
| 1-3 | `0x0E` | reserved | critical | Must be 0 in v1 |
| 4 | `0x10` | `ACK_REQUESTED` | ignorable | Originator asks for responder ACKs (UI hint) |
| 5-7 | `0xE0` | reserved | ignorable | Ignored, preserved |

### Public key requirement

| Type | `KEY_INCLUDED` |
|---|---|
| `SOS`, `SOS_CANCEL`, `ACK` with `ack_kind = RESPONDER` | required |
| `STATUS`, `HELLO`, `ACK` with `ack_kind = HEARD` | optional |

### Signed region (Phase 2; layout fixed now)

```
"bonghwa/v1/frame"            16 ASCII bytes, no terminator
header with ttl set to 0x00   27 bytes
public_key                    0 or 32 bytes
payload                       payload_len bytes
```

Excluding `ttl` lets relays decrement it. TTL inflation and lowering are handled by relay rules.

## Message types

| Value | Name | Relayed | Priority | TTL default / max | Payload length |
|---|---|---|---|---|---|
| `0x00` | invalid | | | | |
| `0x01` | `HELLO` | never | link | 0 / 0 | 8 |
| `0x02` | `SOS` | yes, plus store-and-forward | 0 | 8 / 12 | 14 or 25 |
| `0x03` | `SOS_CANCEL` | yes | 0 | 8 / 12 | 9 |
| `0x04` | `STATUS` | yes | 2 | 4 / 6 | 2 to 134 |
| `0x05` | `ACK` | `RESPONDER` only | 1 | 8 / 12 (`RESPONDER`), 0 / 0 (`HEARD`) | 19 |
| `0x06`-`0x7F` | reserved | | | | |
| `0x80`-`0xFF` | experimental | never | | | |

Unknown and reserved types are dropped in v1.

## Payloads

"Lenient" enum fields accept any byte value. Unknown values are shown as "other" by the application, but the raw byte is kept, so encoding is unchanged. "Strict" fields reject values not listed.

### Location block (11 bytes)

| Offset | Field | Size | Type | Validation |
|---|---|---|---|---|
| 0 | `lat_e7` | 4 | i32 | Degrees × 10^7, `-900_000_000..=900_000_000` |
| 4 | `lon_e7` | 4 | i32 | Degrees × 10^7, `-1_800_000_000..=1_800_000_000` |
| 8 | `accuracy_m` | 2 | u16 | Meters; `0xFFFF` = unknown |
| 10 | `floor` | 1 | i8 | `-128` = unknown |

### HELLO (8 bytes)

| Offset | Field | Size | Type | Meaning | Validation |
|---|---|---|---|---|---|
| 0 | `proto_min` | 1 | u8 | Lowest supported version | `1 <= proto_min <= proto_max` |
| 1 | `proto_max` | 1 | u8 | Highest supported version | |
| 2 | `capabilities` | 2 | u16 | Bit flags, all reserved in v1 | Any (ignored) |
| 4 | `max_frame_len` | 2 | u16 | Largest frame the sender accepts | `>= 315` |
| 6 | `active_sos` | 1 | u8 | SOS incidents held for store-and-forward | Any |
| 7 | `reserved` | 1 | u8 | | `== 0` |

### SOS (14 or 25 bytes)

| Offset | Field | Size | Type | Meaning | Validation |
|---|---|---|---|---|---|
| 0 | `incident_id` | 8 | bytes | `message_id` of the first beacon of this incident | Not all-zero |
| 8 | `sos_seq` | 2 | u16 | Beacon counter within the incident; higher supersedes lower | None |
| 10 | `kind` | 1 | u8 | 0 unspecified, 1 medical, 2 trapped, 3 fire, 4 flood, 5 violence, 6 other | Lenient |
| 11 | `people` | 1 | u8 | 0 unknown, 1-254 count, 255 "many" | None |
| 12 | `battery` | 1 | u8 | Percent | `0..=100` or `255` (unknown) |
| 13 | `opt` | 1 | u8 | bit 0: location block follows | Other bits must be 0 |
| 14 | location | 11 | block | Present iff `opt` bit 0 | |

`payload_len` must be 14 if `opt` bit 0 is clear and 25 if it is set.

### SOS_CANCEL (9 bytes)

| Offset | Field | Size | Type | Meaning | Validation |
|---|---|---|---|---|---|
| 0 | `incident_id` | 8 | bytes | Incident being cancelled | Not all-zero |
| 8 | `reason` | 1 | u8 | 0 unspecified, 1 resolved, 2 sent by mistake | Lenient |

A cancel applies to the incident `(sender_key_id, incident_id)` only.

### STATUS (2 to 134 bytes)

| Offset | Field | Size | Type | Meaning | Validation |
|---|---|---|---|---|---|
| 0 | `code` | 1 | u8 | 0 info, 1 safe, 2 need water/food, 3 need medical, 4 need shelter, 5 hazard here, 6 other | Lenient |
| 1 | `opt` | 1 | u8 | bit 0: location block follows; bit 1: text follows | Other bits must be 0 |
| 2 | location | 11 | block | Present iff `opt` bit 0 | |
| next | `text_len` | 1 | u8 | Present iff `opt` bit 1 | `1..=120` |
| next | `text` | `text_len` | UTF-8 | Short free text | See text rules |

`payload_len` must equal exactly the sum of the present parts.

Text rules (checked at decode and at encode):
- Valid UTF-8 (overlong encodings and surrogates are invalid).
- No character of general category `Cc` (U+0000 to U+001F, U+007F to U+009F). This includes newline and tab.
- No U+2028 LINE SEPARATOR or U+2029 PARAGRAPH SEPARATOR.
- No character of general category `Cf` (format characters) **except U+200D ZERO WIDTH JOINER**, which emoji sequences need. The rejected set is a fixed table (Unicode 16.0 `Cf`, plus the whole tag block), so the decision does not depend on the Unicode version of any library:

| Range | Examples |
|---|---|
| U+00AD | SOFT HYPHEN |
| U+0600 to U+0605, U+06DD, U+070F, U+0890 to U+0891, U+08E2 | Arabic and Syriac number and abbreviation marks |
| U+061C | ARABIC LETTER MARK (bidi) |
| U+180E | MONGOLIAN VOWEL SEPARATOR |
| U+200B to U+200C, U+200E to U+200F | ZERO WIDTH SPACE, ZERO WIDTH NON-JOINER, LRM, RLM |
| U+202A to U+202E | bidi embeddings and overrides |
| U+2060 to U+2064 | WORD JOINER, invisible math operators |
| U+2066 to U+206F | bidi isolates, deprecated format characters |
| U+FEFF | ZERO WIDTH NO-BREAK SPACE (BOM) |
| U+FFF9 to U+FFFB | interlinear annotation |
| U+110BD, U+110CD | Kaithi number signs |
| U+13430 to U+1343F | Egyptian hieroglyph format controls |
| U+1BCA0 to U+1BCA3 | shorthand format controls |
| U+1D173 to U+1D17A | musical symbol format controls |
| U+E0000 to U+E007F | tag block (whole block, including unassigned code points) |

Format characters that Unicode assigns after 16.0 are not rejected until this table is updated. Rejecting U+200C (ZWNJ) means some Persian and Indic spellings cannot be written exactly; Korean and English are unaffected. Variation selectors (category `Mn`, for example U+FE0F) are allowed.

### ACK (19 bytes)

| Offset | Field | Size | Type | Meaning | Validation |
|---|---|---|---|---|---|
| 0 | `ack_kind` | 1 | u8 | 1 `HEARD` (automatic, link-local), 2 `RESPONDER` (a person acknowledged) | Strict |
| 1 | `ref_sender_key_id` | 8 | bytes | `sender_key_id` of the acknowledged frame | Not all-zero |
| 9 | `ref_message_id` | 8 | bytes | For an SOS: its `incident_id`. Otherwise: the frame's `message_id` | Not all-zero |
| 17 | `ref_sos_seq` | 2 | u16 | Highest `sos_seq` seen for an SOS, else 0 | None |

Relay rule (not codec): an ACK that references a known ACK is dropped.

## Validation order

A malformed input may break several rules. Decoders check in the fixed order below and report the **first** failure, so that every implementation returns the same error code for the same input. The test vectors whose names start with `order_` each break two rules and check this order.

### Frame

Steps 2 to 4 are checked as soon as their byte has been read, before the rest of the header is read. For example, the 1-byte input `02` fails with `unsupported_version`, not `truncated`.

| Step | Check | Error code |
|---|---|---|
| 1 | Input length `<= MAX_FRAME_LEN` (315) | `length_mismatch` |
| 2 | `version == 1` | `unsupported_version` (`truncated` if empty) |
| 3 | No unknown critical flag bit. **Checked before `type`**, so a future critical extension is reported as such even together with a new type | `unknown_critical_flags` |
| 4 | `type` is known | `unknown_type` |
| 5 | The remaining 24 header bytes are present | `truncated` |
| 6 | `ttl == 0` if `type` is `HELLO` | `ttl_not_zero` |
| 7 | `message_id` not all-zero | `zero_id` (`message_id`) |
| 8 | `sender_key_id` not all-zero | `zero_id` (`sender_key_id`) |
| 9 | `signature_len` in {0, 64} | `invalid_signature_len` |
| 10 | `payload_len <= 192` and `<= max_payload(type)` | `payload_too_long` |
| 11 | Public key bytes present (if `KEY_INCLUDED`), then payload bytes, then signature bytes | `truncated` |
| 12 | No bytes after the signature | `length_mismatch` |
| 13 | Payload decodes (see below) | payload error |
| 14 | Public key present if the type or ACK kind requires it | `missing_public_key` |
| 15 | `sender_key_id == SHA-256(public_key)[0..8]` if a key is present | `key_id_mismatch` |
| 16 | `ttl == 0` for `ACK` with kind `HEARD` | `ttl_not_zero` |

### Payload

Fields are checked in wire order as they are read: each field's range or reserved-bit check happens right after the field is read, before the next field is read. A missing field is `truncated`. After the last field, leftover bytes are `length_mismatch`. Exception: in HELLO, the `reserved` byte is read before `proto_min`/`proto_max` and `max_frame_len` are checked, so the order of HELLO errors is `truncated`, `proto_version`, `max_frame_len`, `hello_reserved`.

### Link PDU

| Step | Check | Error code |
|---|---|---|
| 1 | Length `>= 5` | `pdu_too_short` |
| 2 | `link_kind == 0x01` | `unknown_link_kind` |
| 3 | `1 <= frag_count <= 32` | `invalid_frag_count` |
| 4 | `frag_index < frag_count` | `invalid_frag_index` |

The reassembler checks the PDU length against the link's `max_write_len` before decoding the PDU (`pdu_too_long`).

## Per-link receive budget (normative, v1)

Every link has three token buckets on the receiving side. A bucket holds at most `burst` tokens, gains `rate` tokens per second, and starts full. Each charge takes tokens; if the bucket does not hold enough, the charge fails.

| Budget | Rate | Burst | What is charged |
|---|---|---|---|
| Critical frames | 4 frames/s | 16 | One token per reassembled frame whose `type` is `SOS`, `SOS_CANCEL`, or `ACK` |
| Normal frames | 8 frames/s | 16 | One token per reassembled frame of any other `type` (`STATUS`, `HELLO`, and unknown or missing types) |
| Bytes | 4096 bytes/s | 8192 | One token per byte of every received link PDU, including the 4-byte link header, charged before reassembly |

The frame budgets are charged from the raw `type` byte, before the frame is decoded or verified. A frame that later fails to decode has already used its token.

When a charge fails, the receiver drops the PDU (bytes budget) or the whole frame (frame budgets), does not cache or relay it, and counts it in `NodeStats::rate_limited` (and in the per-link counters `bytes_limited` and `frames_limited`). Nothing is sent back to the sender.

Skipping after a byte-budget drop:

- A PDU dropped for the byte budget starts a skip when it belongs to a fragmented frame (`frag_count > 1`) and either has `frag_index == 0` or is the next expected fragment of the frame in progress. The frame in progress, if any, is discarded. The skip remembers the frame's `frag_id`, `frag_count`, and next `frag_index`; it holds no buffer.
- While a skip is active, a received PDU that is the next in-sequence fragment of the skipped frame (`frag_index > 0`, same `frag_id` and `frag_count`, the expected `frag_index`, not longer than `max_write_len`) is discarded silently. It is not malformed input (the reference implementation counts it in `budget_dropped_fragments`).
- The skip ends at the first of these:
  - the last fragment of the frame is skipped, or dropped for the byte budget;
  - a received PDU with `frag_index == 0`;
  - any other received PDU that does not match the skip; it is handled by the normal reassembly rules, which may reject it as malformed;
  - `REASSEMBLY_TIMEOUT`, counted from the frame's first fragment.
- A PDU dropped for the byte budget that does not match the skipped frame (other `frag_id`, `frag_count`, or `frag_index`; an unfragmented PDU; or a PDU whose link header does not decode) leaves the skip unchanged. If it has `frag_index == 0` and `frag_count > 1`, it instead replaces the skip with a skip of its own frame, counted from that PDU. Either way every skip ends within `REASSEMBLY_TIMEOUT` (2 s) of its frame's first fragment.
- A PDU dropped for the byte budget that neither starts nor continues a skip changes nothing; in particular a frame in progress that it does not continue is kept.

Rules:

- A v1 receiver MUST accept at least these rates and bursts on every link. It MAY accept more. It MUST NOT advertise or rely on less.
- A v1 sender MUST NOT send on a link faster than the frame budgets above allow, with the same token bucket semantics (rate and burst). The reference implementation paces with the same rates but a smaller burst of 12 for both frame classes, to absorb delivery jitter. The byte budget is not paced separately: at the largest frame size the frame budgets bind first.
- These values are protocol constants of version 1. An implementation that uses other values is not v1-conformant on this point. Changing them requires a new protocol version.
- The values are estimates (`docs/PARAMETERS.md`, "No basis; estimate."), not measurements. Fixing them here is about both ends of a link agreeing on one number, not about the numbers being measured or optimal.
- There is no way to detect that a peer uses other budgets (for example another protocol version). Phase 2 candidate, not decided: announce the receive budget in HELLO.

## Test vectors

`spec/test-vectors/` holds JSON files generated by `core/tests/vectors.rs` (`BONGHWA_REGEN_VECTORS=1 cargo test --test vectors`). Each vector has a name, a description, the input as hex, and either the decoded fields or the expected error code. Public keys in the vectors are arbitrary 32-byte values: Phase 1 has no signature scheme, only the `sender_key_id` derivation.

Vectors that contain signature bytes carry `"signature_is_placeholder": true`. Those 64 bytes are `0x5a` filler, not signatures. They must be replaced with real signatures in Phase 2 (`docs/PHASE1_DESIGN.md`, section 12).
