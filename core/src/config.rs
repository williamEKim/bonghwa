//! Tunable relay parameters. Defaults follow `docs/PHASE1_DESIGN.md`; values
//! marked tunable there are expected to change after simulation.

use core::fmt;

use crate::dedup::MAX_SLOTS;

/// A token-bucket rate: `tokens` per `per_ms` milliseconds, at most `burst`
/// stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rate {
    /// Tokens added per period.
    pub tokens: u32,
    /// Period length in milliseconds.
    pub per_ms: u64,
    /// Bucket capacity.
    pub burst: u32,
}

impl Rate {
    /// `tokens` per second with the given burst.
    pub const fn per_second(tokens: u32, burst: u32) -> Self {
        Self {
            tokens,
            per_ms: 1_000,
            burst,
        }
    }
}

/// Node configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    /// Maximum simultaneous links (at most 16).
    pub max_links: usize,
    /// Per-link inbound byte budget (charged per PDU).
    pub link_bytes: Rate,
    /// Per-link inbound frame budget for SOS, SOS_CANCEL, ACK.
    pub link_critical_frames: Rate,
    /// Per-link inbound frame budget for STATUS, HELLO.
    pub link_normal_frames: Rate,
    /// More than this many malformed inputs within `malformed_window_ms`
    /// triggers a disconnect request.
    pub malformed_limit: usize,
    /// Window for `malformed_limit`.
    pub malformed_window_ms: u64,
    /// HELLOs from a link closer together than this are dropped.
    pub hello_min_interval_ms: u64,
    /// Per-link limit on HELLOs that announce a key different from the
    /// link's current key (rotation). These may arrive inside
    /// `hello_min_interval_ms`; this bucket bounds them. Every HELLO is also
    /// charged to `link_normal_frames`.
    pub hello_rekey: Rate,
    /// Interval at which this node sends HELLO on each link.
    pub hello_interval_ms: u64,
    /// Minimum time between two duplicate-link disconnects (two links that
    /// announce the same key). Bounds how often a replayed HELLO can make
    /// this node drop a link (`docs/THREAT_MODEL.md`, HELLO replay).
    pub duplicate_link_cooldown_ms: u64,
    /// A link with no inbound traffic for this long is disconnected.
    pub peer_idle_timeout_ms: u64,
    /// Origination limit per sender key for SOS.
    pub origin_sos: Rate,
    /// Origination limit per sender key for SOS_CANCEL.
    pub origin_cancel: Rate,
    /// Origination limit per sender key for ACK/RESPONDER.
    pub origin_ack: Rate,
    /// Origination limit per sender key for STATUS.
    pub origin_status: Rate,
    /// Number of sender keys tracked for origination limits (LRU).
    pub origin_table_capacity: usize,
    /// Dedup entries for SOS, SOS_CANCEL, ACK/RESPONDER.
    pub dedup_critical_capacity: usize,
    /// Dedup entries for STATUS.
    pub dedup_normal_capacity: usize,
    /// Dedup entry lifetime.
    pub dedup_ttl_ms: u64,
    /// Oldest accepted timestamp, seconds before the local wall clock.
    pub freshness_past_s: u32,
    /// Newest accepted timestamp, seconds after the local wall clock.
    pub freshness_future_s: u32,
    /// Timestamps more than this far in the future are flagged `clock_suspect`.
    pub clock_suspect_future_s: u32,
    /// Share of a dedup partition or the SOS store one source link may hold.
    pub link_quota_percent: usize,
    /// SOS store capacity (incidents).
    pub sos_store_capacity: usize,
    /// SOS store entry lifetime.
    pub sos_store_ttl_ms: u64,
    /// Stored SOS beacons sent to a new link.
    pub sos_forward_per_link: usize,
    /// Relay jitter for SOS and SOS_CANCEL, inclusive range in ms.
    pub jitter_critical_ms: (u64, u64),
    /// Relay jitter for other types, inclusive range in ms.
    pub jitter_other_ms: (u64, u64),
    /// Cancel an SOS/SOS_CANCEL relay after this many duplicates.
    pub suppress_sos: u16,
    /// Cancel an ACK relay after this many duplicates.
    pub suppress_ack: u16,
    /// Cancel a STATUS relay after this many duplicates.
    pub suppress_status: u16,
    /// Queued frames per link.
    pub link_queue_capacity: usize,
    /// Queued frames over all links.
    pub global_queue_capacity: usize,
    /// Relayed frames per node (own originations exempt).
    pub relay_budget: Rate,
    /// Key rotation interval while no incident is active.
    pub key_rotation_ms: u64,
    /// Offsets of the first SOS beacons from incident start.
    pub beacon_offsets_ms: Vec<u64>,
    /// Interval between beacons after the offsets are used up.
    pub beacon_interval_ms: u64,
    /// Offsets of SOS_CANCEL repeats from the cancel request.
    pub cancel_offsets_ms: Vec<u64>,
    /// Initial TTL of own SOS and SOS_CANCEL.
    pub sos_ttl: u8,
    /// Initial TTL of own STATUS.
    pub status_ttl: u8,
    /// Initial TTL of own ACK/RESPONDER.
    pub ack_ttl: u8,
    /// Incidents remembered per link for which HEARD was already sent.
    pub heard_memory_per_link: usize,
    /// Pending application events kept before the oldest is dropped.
    pub max_pending_events: usize,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            max_links: 16,
            link_bytes: Rate::per_second(4_096, 8_192),
            link_critical_frames: Rate::per_second(4, 16),
            link_normal_frames: Rate::per_second(8, 16),
            malformed_limit: 8,
            malformed_window_ms: 60_000,
            hello_min_interval_ms: 10_000,
            hello_rekey: Rate {
                tokens: 1,
                per_ms: 30_000,
                burst: 2,
            },
            hello_interval_ms: 60_000,
            duplicate_link_cooldown_ms: 60_000,
            peer_idle_timeout_ms: 180_000,
            origin_sos: Rate {
                tokens: 1,
                per_ms: 20_000,
                burst: 3,
            },
            origin_cancel: Rate {
                tokens: 1,
                per_ms: 20_000,
                burst: 3,
            },
            origin_ack: Rate {
                tokens: 6,
                per_ms: 60_000,
                burst: 3,
            },
            origin_status: Rate {
                tokens: 6,
                per_ms: 60_000,
                burst: 3,
            },
            origin_table_capacity: 256,
            dedup_critical_capacity: 512,
            dedup_normal_capacity: 1_536,
            dedup_ttl_ms: 30 * 60_000,
            freshness_past_s: 20 * 60,
            freshness_future_s: 5 * 60,
            clock_suspect_future_s: 60,
            link_quota_percent: 25,
            sos_store_capacity: 64,
            sos_store_ttl_ms: 30 * 60_000,
            sos_forward_per_link: 16,
            jitter_critical_ms: (10, 100),
            jitter_other_ms: (50, 500),
            suppress_sos: 6,
            suppress_ack: 4,
            suppress_status: 3,
            link_queue_capacity: 64,
            global_queue_capacity: 512,
            relay_budget: Rate::per_second(20, 20),
            key_rotation_ms: 15 * 60_000,
            beacon_offsets_ms: vec![0, 30_000, 60_000],
            beacon_interval_ms: 120_000,
            cancel_offsets_ms: vec![0, 30_000, 90_000],
            sos_ttl: 8,
            status_ttl: 4,
            ack_ttl: 8,
            heard_memory_per_link: 64,
            max_pending_events: 1_024,
        }
    }
}

/// A configuration value that breaks an invariant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ConfigError {
    /// `freshness_past_s + freshness_future_s` must be strictly less than
    /// `dedup_ttl_ms`, otherwise a replay after dedup expiry can be accepted
    /// (`docs/PHASE1_DESIGN.md` section 5.3).
    FreshnessWindowNotBelowDedupTtl,
    /// The SOS store must not keep data longer than the dedup cache (the
    /// threat model promises at most 30 minutes).
    SosStoreOutlivesDedup,
    /// A field is outside its allowed range.
    OutOfRange(&'static str),
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ConfigError::FreshnessWindowNotBelowDedupTtl => {
                f.write_str("freshness window must be shorter than the dedup TTL")
            }
            ConfigError::SosStoreOutlivesDedup => {
                f.write_str("SOS store lifetime must not exceed the dedup TTL")
            }
            ConfigError::OutOfRange(field) => write!(f, "{field} out of range"),
        }
    }
}

impl std::error::Error for ConfigError {}

fn check(ok: bool, field: &'static str) -> Result<(), ConfigError> {
    if ok {
        Ok(())
    } else {
        Err(ConfigError::OutOfRange(field))
    }
}

fn rate_ok(r: &Rate) -> bool {
    r.tokens > 0 && r.per_ms > 0 && r.burst > 0
}

impl Config {
    /// Checks invariants.
    pub fn validate(&self) -> Result<(), ConfigError> {
        let window_ms = (u64::from(self.freshness_past_s) + u64::from(self.freshness_future_s))
            .saturating_mul(1_000);
        if window_ms >= self.dedup_ttl_ms {
            return Err(ConfigError::FreshnessWindowNotBelowDedupTtl);
        }
        if self.sos_store_ttl_ms > self.dedup_ttl_ms {
            return Err(ConfigError::SosStoreOutlivesDedup);
        }
        check(
            (1..=MAX_SLOTS).contains(&self.max_links),
            "max_links (1..=16)",
        )?;
        for (r, name) in [
            (&self.link_bytes, "link_bytes"),
            (&self.link_critical_frames, "link_critical_frames"),
            (&self.link_normal_frames, "link_normal_frames"),
            (&self.hello_rekey, "hello_rekey"),
            (&self.origin_sos, "origin_sos"),
            (&self.origin_cancel, "origin_cancel"),
            (&self.origin_ack, "origin_ack"),
            (&self.origin_status, "origin_status"),
            (&self.relay_budget, "relay_budget"),
        ] {
            check(rate_ok(r), name)?;
        }
        check(self.origin_table_capacity > 0, "origin_table_capacity")?;
        check(self.dedup_critical_capacity > 0, "dedup_critical_capacity")?;
        check(self.dedup_normal_capacity > 0, "dedup_normal_capacity")?;
        check(
            (1..=100).contains(&self.link_quota_percent),
            "link_quota_percent",
        )?;
        check(self.sos_store_capacity > 0, "sos_store_capacity")?;
        check(
            self.jitter_critical_ms.0 <= self.jitter_critical_ms.1,
            "jitter_critical_ms",
        )?;
        check(
            self.jitter_other_ms.0 <= self.jitter_other_ms.1,
            "jitter_other_ms",
        )?;
        check(self.link_queue_capacity > 0, "link_queue_capacity")?;
        check(
            self.global_queue_capacity >= self.link_queue_capacity,
            "global_queue_capacity",
        )?;
        check(self.key_rotation_ms > 0, "key_rotation_ms")?;
        check(self.beacon_interval_ms > 0, "beacon_interval_ms")?;
        check(
            self.beacon_offsets_ms.first() == Some(&0)
                && self.beacon_offsets_ms.windows(2).all(|w| w[0] < w[1]),
            "beacon_offsets_ms",
        )?;
        check(
            self.cancel_offsets_ms.first() == Some(&0)
                && self.cancel_offsets_ms.windows(2).all(|w| w[0] < w[1]),
            "cancel_offsets_ms",
        )?;
        check(self.hello_interval_ms > 0, "hello_interval_ms")?;
        check(self.peer_idle_timeout_ms > 0, "peer_idle_timeout_ms")?;
        check(self.max_pending_events > 0, "max_pending_events")?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_is_valid() {
        Config::default().validate().unwrap();
    }

    #[test]
    fn freshness_window_must_be_below_dedup_ttl() {
        // 25 min + 5 min == dedup TTL (30 min)
        let c = Config {
            freshness_past_s: 25 * 60,
            freshness_future_s: 5 * 60,
            ..Config::default()
        };
        assert_eq!(
            c.validate(),
            Err(ConfigError::FreshnessWindowNotBelowDedupTtl)
        );
    }

    #[test]
    fn sos_store_must_not_outlive_dedup() {
        let mut c = Config::default();
        c.sos_store_ttl_ms = c.dedup_ttl_ms + 1;
        assert_eq!(c.validate(), Err(ConfigError::SosStoreOutlivesDedup));
    }

    #[test]
    fn too_many_links_rejected() {
        let c = Config {
            max_links: 17,
            ..Config::default()
        };
        assert!(c.validate().is_err());
    }
}
