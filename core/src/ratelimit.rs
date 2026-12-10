//! Token buckets with integer arithmetic.

use std::collections::BTreeMap;

use crate::config::Rate;
use crate::time::Instant;

/// One token is `UNIT` sub-units, so slow rates such as 1 per 20 s refill
/// without rounding loss.
const UNIT: u128 = 1_000_000;

/// A token bucket. Starts full.
#[derive(Debug, Clone)]
pub struct TokenBucket {
    rate: Rate,
    level: u128,
    last: Instant,
}

impl TokenBucket {
    /// A full bucket.
    pub fn new(rate: Rate, now: Instant) -> Self {
        Self {
            rate,
            level: u128::from(rate.burst) * UNIT,
            last: now,
        }
    }

    fn capacity(&self) -> u128 {
        u128::from(self.rate.burst) * UNIT
    }

    fn refill(&mut self, now: Instant) {
        let elapsed = now.saturating_millis_since(self.last);
        if elapsed == 0 {
            return;
        }
        let per_ms = u128::from(self.rate.per_ms.max(1));
        let add = u128::from(elapsed) * u128::from(self.rate.tokens) * UNIT / per_ms;
        self.level = self.level.saturating_add(add).min(self.capacity());
        self.last = now;
    }

    /// Takes `cost` tokens if available.
    pub fn try_take(&mut self, now: Instant, cost: u32) -> bool {
        self.refill(now);
        let need = u128::from(cost) * UNIT;
        if self.level >= need {
            self.level -= need;
            true
        } else {
            false
        }
    }

    /// Milliseconds until `cost` tokens are available (0 if they are now).
    /// Does not change the bucket. `cost` must not exceed the burst.
    pub fn millis_until(&self, now: Instant, cost: u32) -> u64 {
        let elapsed = now.saturating_millis_since(self.last);
        let per_ms = u128::from(self.rate.per_ms.max(1));
        let per_period = u128::from(self.rate.tokens.max(1)) * UNIT;
        let level = self
            .level
            .saturating_add(u128::from(elapsed) * per_period / per_ms)
            .min(self.capacity());
        let need = u128::from(cost) * UNIT;
        if level >= need {
            return 0;
        }
        let ms = (need - level).saturating_mul(per_ms).div_ceil(per_period);
        u64::try_from(ms).unwrap_or(u64::MAX).max(1)
    }

    /// Whole tokens currently available.
    pub fn available(&mut self, now: Instant) -> u64 {
        self.refill(now);
        u64::try_from(self.level / UNIT).unwrap_or(u64::MAX)
    }
}

/// Token buckets keyed by `K`, at most `capacity` keys. When full, the least
/// recently used key is forgotten (its next use starts with a full bucket).
#[derive(Debug, Clone)]
pub struct KeyedLimiter<K> {
    capacity: usize,
    buckets: BTreeMap<K, (TokenBucket, Instant)>,
}

impl<K: Ord + Copy> KeyedLimiter<K> {
    /// Creates an empty limiter.
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            buckets: BTreeMap::new(),
        }
    }

    /// Number of tracked keys.
    pub fn len(&self) -> usize {
        self.buckets.len()
    }

    /// True if no key is tracked.
    pub fn is_empty(&self) -> bool {
        self.buckets.is_empty()
    }

    /// Takes `cost` tokens from `key`'s bucket, creating it with `rate` if new.
    pub fn try_take(&mut self, now: Instant, key: K, rate: Rate, cost: u32) -> bool {
        if !self.buckets.contains_key(&key) && self.buckets.len() >= self.capacity {
            let lru = self
                .buckets
                .iter()
                .min_by_key(|(k, (_, used))| (*used, **k))
                .map(|(k, _)| *k);
            if let Some(k) = lru {
                self.buckets.remove(&k);
            }
        }
        let (bucket, used) = self
            .buckets
            .entry(key)
            .or_insert_with(|| (TokenBucket::new(rate, now), now));
        *used = now;
        bucket.try_take(now, cost)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t(ms: u64) -> Instant {
        Instant::from_millis(ms)
    }

    #[test]
    fn burst_then_refill() {
        let mut b = TokenBucket::new(Rate::per_second(4, 16), t(0));
        for _ in 0..16 {
            assert!(b.try_take(t(0), 1));
        }
        assert!(!b.try_take(t(0), 1));
        assert!(!b.try_take(t(249), 1));
        assert!(b.try_take(t(250), 1));
        assert!(!b.try_take(t(250), 1));
    }

    #[test]
    fn slow_rate_accumulates_across_small_steps() {
        // 1 token per 20 s, refilled in 10 ms steps.
        let rate = Rate {
            tokens: 1,
            per_ms: 20_000,
            burst: 1,
        };
        let mut b = TokenBucket::new(rate, t(0));
        assert!(b.try_take(t(0), 1));
        let mut now = 0;
        while now < 19_990 {
            now += 10;
            assert!(!b.try_take(t(now), 1), "at {now}");
        }
        assert!(b.try_take(t(20_000), 1));
    }

    #[test]
    fn millis_until_matches_refill() {
        let mut b = TokenBucket::new(Rate::per_second(4, 2), t(0));
        assert_eq!(b.millis_until(t(0), 1), 0);
        assert!(b.try_take(t(0), 2));
        assert_eq!(b.millis_until(t(0), 1), 250);
        assert_eq!(b.millis_until(t(100), 1), 150);
        assert!(!b.try_take(t(249), 1));
        assert!(b.try_take(t(250), 1));
    }

    #[test]
    fn capacity_caps_refill() {
        let mut b = TokenBucket::new(Rate::per_second(10, 5), t(0));
        assert_eq!(b.available(t(1_000_000)), 5);
    }

    #[test]
    fn keyed_limiter_evicts_lru() {
        let rate = Rate::per_second(1, 1);
        let mut l = KeyedLimiter::new(2);
        assert!(l.try_take(t(0), 1u8, rate, 1));
        assert!(l.try_take(t(1), 2u8, rate, 1));
        assert!(!l.try_take(t(2), 1u8, rate, 1)); // key 1 used at t=2
        assert!(l.try_take(t(3), 3u8, rate, 1)); // evicts key 2 (LRU)
        assert_eq!(l.len(), 2);
        assert!(l.try_take(t(4), 2u8, rate, 1)); // fresh bucket again
    }
}
