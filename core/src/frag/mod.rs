//! Fragmentation of frames into link PDUs, and per-link reassembly.
//!
//! See `spec/WIRE_FORMAT.md`, "Layer 1: Link PDU".

#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

mod fragmenter;
mod reassembler;

pub use fragmenter::{Fragmenter, effective_write_len, fragment};
pub use reassembler::{Push, Reassembler, ReassemblyStats};
