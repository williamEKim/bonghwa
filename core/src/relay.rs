//! Relay policy: per-type TTL limits, priorities, partitions, freshness.

use sha2::{Digest as _, Sha256};

use crate::dedup::{Digest, Partition};
use crate::queue::Priority;
use crate::wire::{AckKind, Payload};

/// TTL clamp for SOS, SOS_CANCEL, and ACK/RESPONDER.
pub const MAX_TTL_CRITICAL: u8 = 12;
/// TTL clamp for STATUS.
pub const MAX_TTL_STATUS: u8 = 6;
/// A node relays one frame at most this many times: the first relay and
/// one TTL-upgrade re-relay (`docs/PHASE1_DESIGN.md` section 5.1).
pub const MAX_RELAYS_PER_FRAME: u8 = 2;

/// Maximum TTL a relay accepts for this payload; larger values are clamped.
/// Link-local payloads have 0.
pub fn max_ttl(payload: &Payload) -> u8 {
    match payload {
        Payload::Sos(_) | Payload::SosCancel(_) => MAX_TTL_CRITICAL,
        Payload::Ack(a) if a.kind == AckKind::Responder => MAX_TTL_CRITICAL,
        Payload::Status(_) => MAX_TTL_STATUS,
        Payload::Hello(_) | Payload::Ack(_) => 0,
    }
}

/// Send priority of a payload.
pub fn priority(payload: &Payload) -> Priority {
    match payload {
        Payload::Hello(_) => Priority::Control,
        Payload::Ack(a) if a.kind == AckKind::Heard => Priority::Control,
        Payload::Sos(_) | Payload::SosCancel(_) => Priority::Critical,
        Payload::Ack(_) => Priority::Ack,
        Payload::Status(_) => Priority::Normal,
    }
}

/// Dedup partition, or `None` for link-local payloads (never cached).
pub fn partition(payload: &Payload) -> Option<Partition> {
    if payload.is_link_local() {
        return None;
    }
    Some(match payload {
        Payload::Status(_) => Partition::Normal,
        _ => Partition::Critical,
    })
}

/// True for SOS, SOS_CANCEL, ACK (the critical inbound frame budget).
pub fn is_critical_class(payload: &Payload) -> bool {
    matches!(
        payload,
        Payload::Sos(_) | Payload::SosCancel(_) | Payload::Ack(_)
    )
}

/// Origination rate-limit class of a relayable payload.
pub fn origin_class(payload: &Payload) -> u8 {
    match payload {
        Payload::Sos(_) => 0,
        Payload::SosCancel(_) => 1,
        Payload::Ack(_) => 2,
        Payload::Status(_) | Payload::Hello(_) => 3,
    }
}

/// Truncated SHA-256 of a signed region.
pub fn digest(signed_region: &[u8]) -> Digest {
    let full = Sha256::digest(signed_region);
    let mut d = [0u8; 16];
    for (dst, src) in d.iter_mut().zip(full.iter()) {
        *dst = *src;
    }
    d
}

/// Result of the timestamp check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Freshness {
    /// Inside the window.
    Fresh {
        /// The timestamp is ahead of the local clock by more than the
        /// suspicion threshold.
        clock_suspect: bool,
    },
    /// Older than `now - past`.
    TooOld,
    /// Newer than `now + future`.
    TooNew,
}

/// Checks `ts` against the local wall clock. Accept iff
/// `now - past <= ts <= now + future` (`docs/PHASE1_DESIGN.md` section 5.3).
pub fn freshness(ts: u32, now: u32, past: u32, future: u32, suspect_future: u32) -> Freshness {
    let (ts, now) = (u64::from(ts), u64::from(now));
    if ts > now + u64::from(future) {
        Freshness::TooNew
    } else if ts + u64::from(past) < now {
        Freshness::TooOld
    } else {
        Freshness::Fresh {
            clock_suspect: ts > now + u64::from(suspect_future),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn freshness_boundaries() {
        let now = 1_000_000;
        assert_eq!(
            freshness(now - 1200, now, 1200, 300, 60),
            Freshness::Fresh {
                clock_suspect: false
            }
        );
        assert_eq!(freshness(now - 1201, now, 1200, 300, 60), Freshness::TooOld);
        assert_eq!(
            freshness(now + 300, now, 1200, 300, 60),
            Freshness::Fresh {
                clock_suspect: true
            }
        );
        assert_eq!(freshness(now + 301, now, 1200, 300, 60), Freshness::TooNew);
        assert_eq!(
            freshness(now + 60, now, 1200, 300, 60),
            Freshness::Fresh {
                clock_suspect: false
            }
        );
        assert_eq!(
            freshness(now + 61, now, 1200, 300, 60),
            Freshness::Fresh {
                clock_suspect: true
            }
        );
        // No overflow at the edges of u32.
        assert_eq!(freshness(u32::MAX, 0, 1200, 300, 60), Freshness::TooNew);
        assert_eq!(freshness(0, u32::MAX, 1200, 300, 60), Freshness::TooOld);
    }
}
