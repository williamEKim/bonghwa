//! Wire codecs: link PDUs and frames (`spec/WIRE_FORMAT.md`).
//!
//! All input is treated as hostile. Decoders validate every length against
//! the remaining input and a fixed upper bound, use no indexing and no
//! unchecked arithmetic, and are canonical: if `decode(x)` succeeds then
//! encoding the result reproduces `x` exactly.

#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

pub mod frame;
pub mod header;
pub mod link;
pub mod payload;
mod reader;

pub use frame::{Frame, TTL_OFFSET, TYPE_OFFSET, signed_region};
pub use header::{FLAG_ACK_REQUESTED, FLAG_KEY_INCLUDED, Header, MessageType};
pub use link::{LINK_KIND_MESH_FRAGMENT, LinkHeader, LinkPdu};
pub use payload::{
    Ack, AckKind, CancelReason, Hello, Location, Payload, Sos, SosCancel, SosKind, Status,
    StatusCode, Text, is_forbidden_char,
};
