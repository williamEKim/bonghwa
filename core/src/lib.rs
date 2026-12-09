//! Sans-I/O core of Bonghwa, an offline BLE mesh for emergency signals.
//!
//! This crate never touches BLE, files, the network, or clocks. The platform
//! pushes inputs (received link PDUs, link events, the current time as an
//! argument) and pulls outputs. Randomness, signature verification, and
//! signing are injected through traits ([`auth`], [`rng`]).
//!
//! Contents:
//! - [`wire`]: link PDU and frame codecs, canonical and bounds-checked.
//! - [`frag`]: fragmentation into link PDUs and per-link reassembly.
//! - [`node`]: the receive pipeline, relay decisions, own messages, timers.
//! - [`dedup`], [`ratelimit`], [`queue`], [`sos`], [`relay`], [`peers`],
//!   [`events`]:
//!   the bounded state and policy the node is built from.
//!
//! Bonghwa does not replace 119 or any official emergency service, and it has
//! not had an external security review. See `docs/THREAT_MODEL.md`.

#![forbid(unsafe_code)]

pub mod auth;
pub mod config;
pub mod dedup;
pub mod error;
pub mod events;
pub mod frag;
pub mod ids;
pub mod limits;
pub mod node;
pub mod peers;
pub mod queue;
pub mod ratelimit;
pub mod relay;
pub mod rng;
#[cfg(feature = "sim")]
pub mod sim;
pub mod sos;
pub mod time;
pub mod wire;

pub use auth::{SignError, Signer, Verdict, Verifier};
pub use config::{Config, ConfigError, Rate};
pub use error::{DecodeError, EncodeError, FragError, ReassemblyError};
pub use events::DroppedEvents;
pub use ids::{IncidentId, KeyId, MessageId, PublicKey};
#[cfg(feature = "sim")]
pub use node::LateSos;
pub use node::{
    Action, AppEvent, Node, NodeError, NodeStats, SendError, Sizes, SosRef, SosRequest,
    StatusRequest, StoredSos,
};
pub use peers::{LinkId, LinkRejected, LinkRole};
pub use rng::RandomSource;
pub use time::{Instant, Now, UnixSeconds};

/// Facts about how this crate was built, for the application to display.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BuildInfo {
    /// Wire protocol version spoken by this build.
    pub protocol_version: u8,
    /// `false` when the `unauthenticated` feature is enabled. The application
    /// must then show a persistent warning that messages are not authenticated.
    pub authenticated: bool,
}

/// Returns build facts. See [`BuildInfo`].
pub const fn build_info() -> BuildInfo {
    BuildInfo {
        protocol_version: limits::PROTOCOL_VERSION,
        authenticated: !cfg!(feature = "unauthenticated"),
    }
}
