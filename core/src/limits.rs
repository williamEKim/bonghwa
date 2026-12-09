//! Protocol constants from `spec/WIRE_FORMAT.md`. These are part of the wire
//! format and are not configurable.

/// Wire protocol version.
pub const PROTOCOL_VERSION: u8 = 1;

/// Fixed frame header length.
pub const HEADER_LEN: usize = 27;
/// Public key length when `KEY_INCLUDED` is set.
pub const PUBLIC_KEY_LEN: usize = 32;
/// Length of `message_id`, `incident_id`, and `sender_key_id`.
pub const ID_LEN: usize = 8;
/// Signature length when a signature is present.
pub const SIGNATURE_LEN: usize = 64;
/// Global payload cap. Per-type caps are lower.
pub const MAX_PAYLOAD_LEN: usize = 192;
/// Largest possible frame.
pub const MAX_FRAME_LEN: usize = HEADER_LEN + PUBLIC_KEY_LEN + MAX_PAYLOAD_LEN + SIGNATURE_LEN;

/// Link PDU header length.
pub const LINK_HEADER_LEN: usize = 4;
/// Smallest usable link write length (ATT default MTU 23 minus 3).
pub const MIN_LINK_WRITE_LEN: usize = 20;
/// Larger link write lengths reported by the platform are clamped to this.
pub const MAX_LINK_WRITE_LEN: usize = 512;
/// Upper bound on `frag_count`.
pub const MAX_FRAGMENTS: usize = 32;
/// A reassembly buffer is discarded this long after its first fragment.
pub const REASSEMBLY_TIMEOUT_MS: u64 = 2_000;

/// Maximum STATUS text length in bytes.
pub const MAX_TEXT_LEN: usize = 120;
/// Location block length.
pub const LOCATION_LEN: usize = 11;

/// Domain separator prepended to the signed region.
pub const SIGNED_REGION_DOMAIN: &[u8; 16] = b"bonghwa/v1/frame";

const _: () = assert!(MAX_FRAME_LEN == 315);
const _: () = assert!(MAX_FRAME_LEN <= u16::MAX as usize);
// Every frame fits in MAX_FRAGMENTS PDUs at the minimum link write length.
const _: () =
    assert!(MAX_FRAME_LEN.div_ceil(MIN_LINK_WRITE_LEN - LINK_HEADER_LEN) <= MAX_FRAGMENTS);
const _: () = assert!(MAX_FRAGMENTS <= u8::MAX as usize);
