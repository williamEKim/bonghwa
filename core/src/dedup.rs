//! Duplicate cache: partitioned, bounded, expiring, with per-link quotas.
//!
//! Only frames that passed verification, freshness, and rate limits are
//! inserted (`docs/PHASE1_DESIGN.md` section 5.1). Lookups happen earlier and
//! never insert.

use std::collections::{BTreeMap, VecDeque};

use crate::ids::{KeyId, MessageId};
use crate::time::Instant;
use crate::wire::MessageType;

/// Maximum number of peer slots (bits in a `u16` link mask).
pub const MAX_SLOTS: usize = 16;

/// Truncated SHA-256 of a frame's signed region.
pub type Digest = [u8; 16];

/// Dedup key: `(sender_key_id, message_id)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DedupKey {
    /// Sender key id.
    pub sender: KeyId,
    /// Message id.
    pub message_id: MessageId,
}

/// Which partition a frame lives in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Partition {
    /// SOS, SOS_CANCEL, ACK/RESPONDER.
    Critical,
    /// STATUS.
    Normal,
}

/// State kept per seen frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// Digest of the signed region; duplicates must match it.
    pub digest: Digest,
    /// Message type of the frame.
    pub msg_type: MessageType,
    /// When it was inserted.
    pub inserted: Instant,
    /// Highest effective TTL received.
    pub best_ttl: u8,
    /// Relays performed (at most 2).
    pub relays: u8,
    /// A TTL-upgrade relay was scheduled.
    pub upgraded: bool,
    /// Duplicates received after insertion.
    pub dup_count: u16,
    /// Peer slots that sent us this frame.
    pub seen_links: u16,
    /// Slot the first copy came from; `None` for own frames.
    pub source_slot: Option<u8>,
}

/// Why an insert was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InsertError {
    /// The key is already present.
    Duplicate,
    /// The source link already holds its share of the partition.
    Quota,
}

/// Counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DedupStats {
    /// Entries inserted.
    pub inserted: u64,
    /// Entries removed at the end of their lifetime.
    pub expired: u64,
    /// Entries removed before the end of their lifetime because the
    /// partition was full. Each one re-opens a replay window (R15).
    pub evicted_early: u64,
    /// Inserts refused by the per-link quota.
    pub quota_rejected: u64,
}

/// Bit for a slot in a link mask.
pub fn slot_bit(slot: u8) -> u16 {
    1u16.checked_shl(u32::from(slot)).unwrap_or(0)
}

#[derive(Debug, Clone)]
struct Part {
    capacity: usize,
    map: BTreeMap<DedupKey, Entry>,
    order: VecDeque<DedupKey>,
    per_slot: [usize; MAX_SLOTS],
}

impl Part {
    fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            map: BTreeMap::new(),
            order: VecDeque::new(),
            per_slot: [0; MAX_SLOTS],
        }
    }

    fn quota(&self, percent: usize) -> usize {
        (self.capacity.saturating_mul(percent) / 100).max(1)
    }

    fn release_slot(&mut self, slot: Option<u8>) {
        if let Some(c) = slot.and_then(|s| self.per_slot.get_mut(usize::from(s))) {
            *c = c.saturating_sub(1);
        }
    }

    fn pop_front(&mut self) -> bool {
        let Some(key) = self.order.pop_front() else {
            return false;
        };
        if let Some(e) = self.map.remove(&key) {
            self.release_slot(e.source_slot);
        }
        true
    }

    fn expire(&mut self, now: Instant, ttl_ms: u64) -> u64 {
        let mut n = 0;
        while let Some(&key) = self.order.front() {
            let expired = self
                .map
                .get(&key)
                .is_none_or(|e| now.saturating_millis_since(e.inserted) >= ttl_ms);
            if !expired {
                break;
            }
            self.pop_front();
            n += 1;
        }
        n
    }
}

/// The duplicate cache.
#[derive(Debug, Clone)]
pub struct DedupCache {
    ttl_ms: u64,
    quota_percent: usize,
    critical: Part,
    normal: Part,
    stats: DedupStats,
}

impl DedupCache {
    /// Creates an empty cache.
    pub fn new(
        critical_capacity: usize,
        normal_capacity: usize,
        ttl_ms: u64,
        quota_percent: usize,
    ) -> Self {
        Self {
            ttl_ms,
            quota_percent,
            critical: Part::new(critical_capacity),
            normal: Part::new(normal_capacity),
            stats: DedupStats::default(),
        }
    }

    fn part(&self, p: Partition) -> &Part {
        match p {
            Partition::Critical => &self.critical,
            Partition::Normal => &self.normal,
        }
    }

    fn part_mut(&mut self, p: Partition) -> &mut Part {
        match p {
            Partition::Critical => &mut self.critical,
            Partition::Normal => &mut self.normal,
        }
    }

    /// Removes entries at the end of their lifetime.
    pub fn expire(&mut self, now: Instant) {
        let n = self.critical.expire(now, self.ttl_ms) + self.normal.expire(now, self.ttl_ms);
        self.stats.expired += n;
    }

    /// When the next entry expires.
    pub fn next_expiry(&self) -> Option<Instant> {
        [&self.critical, &self.normal]
            .iter()
            .filter_map(|p| p.order.front().and_then(|k| p.map.get(k)))
            .map(|e| e.inserted.saturating_add_millis(self.ttl_ms))
            .min()
    }

    /// Looks up a key (does not insert).
    pub fn get(&self, key: &DedupKey) -> Option<&Entry> {
        self.critical
            .map
            .get(key)
            .or_else(|| self.normal.map.get(key))
    }

    /// Looks up a key mutably (does not insert).
    pub fn get_mut(&mut self, key: &DedupKey) -> Option<&mut Entry> {
        if self.critical.map.contains_key(key) {
            self.critical.map.get_mut(key)
        } else {
            self.normal.map.get_mut(key)
        }
    }

    /// True if `slot` may insert another entry into `partition`.
    pub fn admits(&self, partition: Partition, slot: Option<u8>) -> bool {
        let part = self.part(partition);
        match slot {
            None => true,
            Some(s) => part
                .per_slot
                .get(usize::from(s))
                .is_some_and(|&c| c < part.quota(self.quota_percent)),
        }
    }

    /// Inserts an entry. A full partition evicts its oldest entry.
    pub fn insert(
        &mut self,
        now: Instant,
        key: DedupKey,
        partition: Partition,
        entry: Entry,
    ) -> Result<(), InsertError> {
        self.expire(now);
        if self.get(&key).is_some() {
            return Err(InsertError::Duplicate);
        }
        if !self.admits(partition, entry.source_slot) {
            self.stats.quota_rejected += 1;
            return Err(InsertError::Quota);
        }
        let mut evicted = 0;
        let part = self.part_mut(partition);
        while part.map.len() >= part.capacity && part.pop_front() {
            evicted += 1;
        }
        if let Some(c) = entry
            .source_slot
            .and_then(|s| part.per_slot.get_mut(usize::from(s)))
        {
            *c += 1;
        }
        part.order.push_back(key);
        part.map.insert(key, entry);
        self.stats.evicted_early += evicted;
        self.stats.inserted += 1;
        Ok(())
    }

    /// Forgets a peer slot when its link goes down: clears its bit in every
    /// link mask and releases its quota. A reconnecting attacker therefore
    /// gets a fresh quota (R13); the partition capacity still bounds memory.
    pub fn forget_slot(&mut self, slot: u8) {
        let bit = slot_bit(slot);
        for part in [&mut self.critical, &mut self.normal] {
            for e in part.map.values_mut() {
                e.seen_links &= !bit;
                if e.source_slot == Some(slot) {
                    e.source_slot = None;
                }
            }
            if let Some(c) = part.per_slot.get_mut(usize::from(slot)) {
                *c = 0;
            }
        }
    }

    /// Entries in a partition.
    pub fn len(&self, partition: Partition) -> usize {
        self.part(partition).map.len()
    }

    /// True if both partitions are empty.
    pub fn is_empty(&self) -> bool {
        self.critical.map.is_empty() && self.normal.map.is_empty()
    }

    /// Entries in a partition attributed to each slot.
    pub fn occupancy_by_slot(&self, partition: Partition) -> [usize; MAX_SLOTS] {
        self.part(partition).per_slot
    }

    /// Counters.
    pub fn stats(&self) -> DedupStats {
        self.stats
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(n: u8) -> DedupKey {
        DedupKey {
            sender: KeyId([n; 8]),
            message_id: MessageId([n; 8]),
        }
    }

    fn entry(now: u64, slot: Option<u8>) -> Entry {
        Entry {
            digest: [0; 16],
            msg_type: MessageType::Status,
            inserted: Instant::from_millis(now),
            best_ttl: 3,
            relays: 0,
            upgraded: false,
            dup_count: 0,
            seen_links: 0,
            source_slot: slot,
        }
    }

    fn t(ms: u64) -> Instant {
        Instant::from_millis(ms)
    }

    #[test]
    fn insert_lookup_expire() {
        let mut d = DedupCache::new(4, 4, 1_000, 100);
        d.insert(t(0), key(1), Partition::Normal, entry(0, Some(0)))
            .unwrap();
        assert!(d.get(&key(1)).is_some());
        assert_eq!(
            d.insert(t(1), key(1), Partition::Normal, entry(1, Some(0))),
            Err(InsertError::Duplicate)
        );
        assert_eq!(d.next_expiry(), Some(t(1_000)));
        d.expire(t(999));
        assert!(d.get(&key(1)).is_some());
        d.expire(t(1_000));
        assert!(d.get(&key(1)).is_none());
        assert_eq!(d.stats().expired, 1);
    }

    #[test]
    fn partitions_are_isolated() {
        let mut d = DedupCache::new(2, 2, 10_000, 100);
        d.insert(t(0), key(1), Partition::Critical, entry(0, None))
            .unwrap();
        for n in 10..20 {
            d.insert(t(1), key(n), Partition::Normal, entry(1, None))
                .unwrap();
        }
        assert!(d.get(&key(1)).is_some());
        assert_eq!(d.len(Partition::Normal), 2);
        assert_eq!(d.stats().evicted_early, 8);
    }

    #[test]
    fn quota_limits_one_slot() {
        let mut d = DedupCache::new(8, 8, 10_000, 25); // quota 2
        d.insert(t(0), key(1), Partition::Critical, entry(0, Some(3)))
            .unwrap();
        d.insert(t(0), key(2), Partition::Critical, entry(0, Some(3)))
            .unwrap();
        assert_eq!(
            d.insert(t(0), key(3), Partition::Critical, entry(0, Some(3))),
            Err(InsertError::Quota)
        );
        d.insert(t(0), key(4), Partition::Critical, entry(0, Some(4)))
            .unwrap();
        d.insert(t(0), key(5), Partition::Critical, entry(0, None))
            .unwrap();
        assert_eq!(d.occupancy_by_slot(Partition::Critical)[3], 2);
        d.forget_slot(3);
        assert_eq!(d.occupancy_by_slot(Partition::Critical)[3], 0);
        d.insert(t(0), key(3), Partition::Critical, entry(0, Some(3)))
            .unwrap();
    }

    #[test]
    fn forget_slot_clears_link_bits() {
        let mut d = DedupCache::new(4, 4, 10_000, 100);
        let mut e = entry(0, Some(1));
        e.seen_links = slot_bit(1) | slot_bit(2);
        d.insert(t(0), key(1), Partition::Normal, e).unwrap();
        d.forget_slot(1);
        let e = d.get(&key(1)).unwrap();
        assert_eq!(e.seen_links, slot_bit(2));
        assert_eq!(e.source_slot, None);
    }
}
