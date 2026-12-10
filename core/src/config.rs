//! Tunable relay parameters. Defaults follow `docs/PHASE1_DESIGN.md`; values
//! marked tunable there are expected to change after simulation.

use core::fmt;

use crate::dedup::MAX_SLOTS;

/// Minimum per-link receive budget for critical frames that a v1 receiver
/// must accept (`spec/WIRE_FORMAT.md`, "Per-link receive budget").
pub const V1_MIN_LINK_CRITICAL_FRAMES: Rate = Rate::per_second(4, 16);
/// Minimum per-link receive budget for normal frames (`spec/WIRE_FORMAT.md`).
pub const V1_MIN_LINK_NORMAL_FRAMES: Rate = Rate::per_second(8, 16);
/// Minimum per-link receive budget in bytes (`spec/WIRE_FORMAT.md`).
pub const V1_MIN_LINK_BYTES: Rate = Rate::per_second(4_096, 8_192);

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
    /// Per-link outbound pacing for SOS, SOS_CANCEL, ACK: this node sends
    /// no faster than the peer's `link_critical_frames` accepts, so frames
    /// wait in this node's queue, where they are scheduled fairly, instead
    /// of being dropped at random by the peer's budget. Must not exceed
    /// `link_critical_frames` (rate and burst); assumes the peer runs the
    /// same budgets.
    pub link_tx_critical_frames: Rate,
    /// Per-link outbound pacing for STATUS, HELLO. Must not exceed
    /// `link_normal_frames`.
    pub link_tx_normal_frames: Rate,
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
    /// Share of a dedup partition, the SOS store, a link queue, or the relay
    /// scheduler that one source (ingress) link may hold.
    pub link_quota_percent: usize,
    /// SOS store capacity (incidents).
    pub sos_store_capacity: usize,
    /// SOS store entry lifetime (location retention). At most
    /// `MAX_SOS_RETENTION_MS`; also cut to the display window, see
    /// [`Config::effective_sos_store_ttl_ms`].
    pub sos_store_ttl_ms: u64,
    /// An SOS older than `freshness_past_s` but younger than this is shown
    /// as late (never relayed or stored), and stored beacons up to this age
    /// are handed to new links with TTL 0. The app may lower it, not raise
    /// it above `MAX_SOS_RETENTION_MS`. Values below `freshness_past_s`
    /// turn late display off.
    pub sos_display_window_s: u32,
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
    /// Pending application events kept before events are dropped (STATUS
    /// and ACK first, SOS last; `AppEvent::EventsDropped` reports drops).
    pub max_pending_events: usize,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            max_links: 16,
            link_bytes: V1_MIN_LINK_BYTES,
            link_critical_frames: V1_MIN_LINK_CRITICAL_FRAMES,
            link_normal_frames: V1_MIN_LINK_NORMAL_FRAMES,
            // Burst below the receiver's 16 leaves room for delivery jitter
            // (frames sent in one burst may arrive closer together).
            link_tx_critical_frames: Rate::per_second(4, 12),
            link_tx_normal_frames: Rate::per_second(8, 12),
            malformed_limit: 8,
            malformed_window_ms: 60_000,
            hello_min_interval_ms: 10_000,
            hello_rekey: Rate {
                tokens: 1,
                per_ms: 30_000,
                burst: 2,
            },
            hello_interval_ms: 60_000,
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
            sos_store_ttl_ms: 60 * 60_000,
            sos_display_window_s: 60 * 60,
            sos_forward_per_link: 16,
            jitter_critical_ms: (10, 100),
            jitter_other_ms: (50, 500),
            suppress_sos: 3,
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

/// Longest time a received SOS (and its location) is kept or shown: the
/// promise in `docs/THREAT_MODEL.md` section 5.
pub const MAX_SOS_RETENTION_MS: u64 = 60 * 60_000;

/// A configuration value that breaks an invariant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ConfigError {
    /// `freshness_past_s + freshness_future_s` must be strictly less than
    /// `dedup_ttl_ms`, otherwise a replay after dedup expiry can be accepted
    /// (`docs/PHASE1_DESIGN.md` section 5.3).
    FreshnessWindowNotBelowDedupTtl,
    /// The SOS store or display window exceeds `MAX_SOS_RETENTION_MS`
    /// (the threat model promises at most 60 minutes).
    RetentionTooLong,
    /// A field is outside its allowed range.
    OutOfRange(&'static str),
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ConfigError::FreshnessWindowNotBelowDedupTtl => {
                f.write_str("freshness window must be shorter than the dedup TTL")
            }
            ConfigError::RetentionTooLong => {
                f.write_str("SOS store lifetime and display window must not exceed 60 minutes")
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

/// `a` is no faster than `b` (tokens per ms) and its burst is no larger.
fn rate_le(a: &Rate, b: &Rate) -> bool {
    u128::from(a.tokens) * u128::from(b.per_ms) <= u128::from(b.tokens) * u128::from(a.per_ms)
        && a.burst <= b.burst
}

/// `a` is at least as fast as `min` (tokens per ms) and its burst is no smaller.
fn rate_ge(a: &Rate, min: &Rate) -> bool {
    u128::from(a.tokens) * u128::from(min.per_ms) >= u128::from(min.tokens) * u128::from(a.per_ms)
        && a.burst >= min.burst
}

impl Config {
    /// SOS store lifetime actually used: `sos_store_ttl_ms`, cut to the
    /// display window (but not below the relay window), so an app that
    /// lowers `sos_display_window_s` also shortens location retention.
    pub fn effective_sos_store_ttl_ms(&self) -> u64 {
        let window_s = self.sos_display_window_s.max(self.freshness_past_s);
        self.sos_store_ttl_ms
            .min(u64::from(window_s).saturating_mul(1_000))
    }

    /// Checks invariants.
    pub fn validate(&self) -> Result<(), ConfigError> {
        let window_ms = (u64::from(self.freshness_past_s) + u64::from(self.freshness_future_s))
            .saturating_mul(1_000);
        if window_ms >= self.dedup_ttl_ms {
            return Err(ConfigError::FreshnessWindowNotBelowDedupTtl);
        }
        if self.sos_store_ttl_ms > MAX_SOS_RETENTION_MS
            || u64::from(self.sos_display_window_s).saturating_mul(1_000) > MAX_SOS_RETENTION_MS
        {
            return Err(ConfigError::RetentionTooLong);
        }
        check(
            (1..=MAX_SLOTS).contains(&self.max_links),
            "max_links (1..=16)",
        )?;
        for (r, name) in [
            (&self.link_bytes, "link_bytes"),
            (&self.link_critical_frames, "link_critical_frames"),
            (&self.link_normal_frames, "link_normal_frames"),
            (&self.link_tx_critical_frames, "link_tx_critical_frames"),
            (&self.link_tx_normal_frames, "link_tx_normal_frames"),
            (&self.hello_rekey, "hello_rekey"),
            (&self.origin_sos, "origin_sos"),
            (&self.origin_cancel, "origin_cancel"),
            (&self.origin_ack, "origin_ack"),
            (&self.origin_status, "origin_status"),
            (&self.relay_budget, "relay_budget"),
        ] {
            check(rate_ok(r), name)?;
        }
        check(
            rate_ge(&self.link_critical_frames, &V1_MIN_LINK_CRITICAL_FRAMES),
            "link_critical_frames (at least the v1 spec minimum, 4/s burst 16)",
        )?;
        check(
            rate_ge(&self.link_normal_frames, &V1_MIN_LINK_NORMAL_FRAMES),
            "link_normal_frames (at least the v1 spec minimum, 8/s burst 16)",
        )?;
        check(
            rate_ge(&self.link_bytes, &V1_MIN_LINK_BYTES),
            "link_bytes (at least the v1 spec minimum, 4096 B/s burst 8192)",
        )?;
        check(
            rate_le(&self.link_tx_critical_frames, &self.link_critical_frames),
            "link_tx_critical_frames (at most link_critical_frames)",
        )?;
        check(
            rate_le(&self.link_tx_normal_frames, &self.link_normal_frames),
            "link_tx_normal_frames (at most link_normal_frames)",
        )?;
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
    fn retention_is_capped_at_60_minutes() {
        let c = Config {
            sos_store_ttl_ms: MAX_SOS_RETENTION_MS + 1,
            ..Config::default()
        };
        assert_eq!(c.validate(), Err(ConfigError::RetentionTooLong));
        let c = Config {
            sos_display_window_s: 60 * 60 + 1,
            ..Config::default()
        };
        assert_eq!(c.validate(), Err(ConfigError::RetentionTooLong));
    }

    #[test]
    fn lower_display_window_shortens_store_lifetime() {
        assert_eq!(Config::default().effective_sos_store_ttl_ms(), 60 * 60_000);
        let c = Config {
            sos_display_window_s: 30 * 60,
            ..Config::default()
        };
        assert_eq!(c.effective_sos_store_ttl_ms(), 30 * 60_000);
        // Never below the relay window.
        let c = Config {
            sos_display_window_s: 0,
            ..Config::default()
        };
        assert_eq!(c.effective_sos_store_ttl_ms(), 20 * 60_000);
        c.validate().unwrap();
    }

    #[test]
    fn pacing_must_not_exceed_the_receive_budget() {
        let c = Config {
            link_tx_critical_frames: Rate::per_second(5, 12),
            ..Config::default()
        };
        assert!(c.validate().is_err());
        let c = Config {
            link_tx_normal_frames: Rate::per_second(8, 17),
            ..Config::default()
        };
        assert!(c.validate().is_err());
    }

    #[test]
    fn receive_budget_below_the_v1_floor_is_rejected() {
        let slow = [
            Config {
                link_critical_frames: Rate::per_second(3, 16),
                ..Config::default()
            },
            Config {
                link_normal_frames: Rate::per_second(7, 16),
                ..Config::default()
            },
            Config {
                link_bytes: Rate::per_second(4_095, 8_192),
                ..Config::default()
            },
        ];
        for c in slow {
            assert!(matches!(c.validate(), Err(ConfigError::OutOfRange(_))));
        }
    }

    #[test]
    fn receive_burst_below_the_v1_floor_is_rejected() {
        let small = [
            Config {
                link_critical_frames: Rate::per_second(4, 15),
                ..Config::default()
            },
            Config {
                link_normal_frames: Rate::per_second(8, 15),
                ..Config::default()
            },
            Config {
                link_bytes: Rate::per_second(4_096, 8_191),
                ..Config::default()
            },
        ];
        for c in small {
            assert!(matches!(c.validate(), Err(ConfigError::OutOfRange(_))));
        }
    }

    #[test]
    fn slower_interval_below_the_v1_floor_is_rejected() {
        let c = Config {
            link_critical_frames: Rate {
                tokens: 4,
                per_ms: 1_001,
                burst: 16,
            },
            ..Config::default()
        };
        assert!(matches!(c.validate(), Err(ConfigError::OutOfRange(_))));
        let c = Config {
            link_bytes: Rate {
                tokens: 4_096,
                per_ms: 1_001,
                burst: 8_192,
            },
            ..Config::default()
        };
        assert!(matches!(c.validate(), Err(ConfigError::OutOfRange(_))));
    }

    #[test]
    fn receive_budget_above_the_v1_floor_is_accepted() {
        let c = Config {
            link_critical_frames: Rate::per_second(8, 32),
            link_normal_frames: Rate::per_second(16, 32),
            link_bytes: Rate::per_second(8_192, 16_384),
            ..Config::default()
        };
        c.validate().unwrap();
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
