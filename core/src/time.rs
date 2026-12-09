//! Time values passed into the core by the platform.
//!
//! The core never reads a clock. Every entry point that depends on time takes
//! a [`Now`] (or an [`Instant`]) argument.

/// Monotonic time in milliseconds since an arbitrary origin.
///
/// Used for every timer and expiry. The origin is chosen by the platform and
/// has no meaning on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Instant(u64);

impl Instant {
    /// Creates an instant from milliseconds since the platform's origin.
    pub const fn from_millis(ms: u64) -> Self {
        Self(ms)
    }

    /// Milliseconds since the platform's origin.
    pub const fn as_millis(self) -> u64 {
        self.0
    }

    /// `self + ms`, saturating at the maximum.
    pub const fn saturating_add_millis(self, ms: u64) -> Self {
        Self(self.0.saturating_add(ms))
    }

    /// Milliseconds from `earlier` to `self`, or 0 if `earlier` is later.
    pub const fn saturating_millis_since(self, earlier: Instant) -> u64 {
        self.0.saturating_sub(earlier.0)
    }
}

/// Wall-clock time in Unix seconds, as reported by the device.
///
/// May be wrong when the device has had no network time. Used only to fill
/// and check the frame `timestamp` field, never for expiry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct UnixSeconds(pub u32);

/// The current time as seen by the platform, passed into every time-dependent
/// call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Now {
    /// Monotonic time for timers and expiry.
    pub mono: Instant,
    /// Wall-clock time for the frame timestamp.
    pub unix: UnixSeconds,
}
