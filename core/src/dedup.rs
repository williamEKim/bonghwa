//! Duplicate cache: partitioned, bounded, expiring, with per-link quotas.
//!
//! Only frames that passed verification, freshness, and rate limits are
//! inserted (`docs/PHASE1_DESIGN.md` section 5.1). Lookups happen earlier and
//! never insert.

use std::collections::BTreeMap;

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
    /// Distinct sources that sent a byte-identical copy after insertion,
    /// for counter-based relay suppression. A source is a link; links that
    /// announce the same HELLO key (one peer connected in both GATT roles)
    /// count once, and the source of the first copy never counts. Repeats
    /// on one link do not count.
    pub dup_sources: u16,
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
    /// Entries removed before the end of their lifetime because their
    /// source link reached its quota and sent a new frame. Each one also
    /// re-opens a replay window for that frame (`docs/THREAT_MODEL.md`).
    pub quota_evicted: u64,
}

/// Bit for a slot in a link mask.
pub fn slot_bit(slot: u8) -> u16 {
    1u16.checked_shl(u32::from(slot)).unwrap_or(0)
}

#[derive(Debug, Clone)]
struct Stored {
    entry: Entry,
    seq: u64,
}

/// One partition. `order` holds every entry by insertion sequence;
/// `by_slot` holds the entries attributed to each source slot, also by
/// sequence, so the oldest entry of a slot is found without a scan.
#[derive(Debug, Clone)]
struct Part {
    capacity: usize,
    next_seq: u64,
    map: BTreeMap<DedupKey, Stored>,
    order: BTreeMap<u64, DedupKey>,
    by_slot: [BTreeMap<u64, DedupKey>; MAX_SLOTS],
    /// Keys removed since the last `take_removed`.
    removed: Vec<DedupKey>,
}

impl Part {
    fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            next_seq: 0,
            map: BTreeMap::new(),
            order: BTreeMap::new(),
            by_slot: core::array::from_fn(|_| BTreeMap::new()),
            removed: Vec::new(),
        }
    }

    fn quota(&self, percent: usize) -> usize {
        (self.capacity.saturating_mul(percent) / 100).max(1)
    }

    fn slot_len(&self, slot: u8) -> usize {
        self.by_slot.get(usize::from(slot)).map_or(0, BTreeMap::len)
    }

    fn remove(&mut self, key: &DedupKey) -> bool {
        let Some(s) = self.map.remove(key) else {
            return false;
        };
        self.removed.push(*key);
        self.order.remove(&s.seq);
        if let Some(m) = s
            .entry
            .source_slot
            .and_then(|x| self.by_slot.get_mut(usize::from(x)))
        {
            m.remove(&s.seq);
        }
        true
    }

    fn pop_front(&mut self) -> bool {
        match self.order.first_key_value().map(|(_, k)| *k) {
            Some(key) => self.remove(&key),
            None => false,
        }
    }

    fn pop_slot_front(&mut self, slot: u8) -> bool {
        let key = self
            .by_slot
            .get(usize::from(slot))
            .and_then(|m| m.first_key_value())
            .map(|(_, k)| *k);
        match key {
            Some(key) => self.remove(&key),
            None => false,
        }
    }

    fn expire(&mut self, now: Instant, ttl_ms: u64) -> u64 {
        let mut n = 0;
        while let Some(key) = self.order.first_key_value().map(|(_, k)| *k) {
            let expired = self
                .map
                .get(&key)
                .is_none_or(|s| now.saturating_millis_since(s.entry.inserted) >= ttl_ms);
            if !expired {
                break;
            }
            self.remove(&key);
            n += 1;
        }
        n
    }

    fn first_entry(&self) -> Option<&Entry> {
        self.order
            .first_key_value()
            .and_then(|(_, k)| self.map.get(k))
            .map(|s| &s.entry)
    }

    fn push(&mut self, key: DedupKey, entry: Entry) {
        let seq = self.next_seq;
        self.next_seq += 1;
        if let Some(m) = entry
            .source_slot
            .and_then(|x| self.by_slot.get_mut(usize::from(x)))
        {
            m.insert(seq, key);
        }
        self.order.insert(seq, key);
        self.map.insert(key, Stored { entry, seq });
    }

    fn forget_slot(&mut self, slot: u8) {
        let bit = slot_bit(slot);
        let attributed = self
            .by_slot
            .get_mut(usize::from(slot))
            .map(core::mem::take)
            .unwrap_or_default();
        for key in attributed.values() {
            if let Some(s) = self.map.get_mut(key) {
                s.entry.source_slot = None;
            }
        }
        for s in self.map.values_mut() {
            s.entry.seen_links &= !bit;
        }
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
            .filter_map(|p| p.first_entry())
            .map(|e| e.inserted.saturating_add_millis(self.ttl_ms))
            .min()
    }

    /// Looks up a key (does not insert).
    pub fn get(&self, key: &DedupKey) -> Option<&Entry> {
        self.critical
            .map
            .get(key)
            .or_else(|| self.normal.map.get(key))
            .map(|s| &s.entry)
    }

    /// Looks up a key mutably (does not insert).
    pub fn get_mut(&mut self, key: &DedupKey) -> Option<&mut Entry> {
        if self.critical.map.contains_key(key) {
            self.critical.map.get_mut(key).map(|s| &mut s.entry)
        } else {
            self.normal.map.get_mut(key).map(|s| &mut s.entry)
        }
    }

    /// Inserts an entry.
    ///
    /// A source link that already holds its quota of the partition gives up
    /// its own oldest entry; a new frame is never refused for quota, so a
    /// link that carried spam keeps carrying new frames (`docs/SIMULATOR.md`,
    /// finding 1). A full partition then evicts its oldest entry overall.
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
        let quota = self.part(partition).quota(self.quota_percent);
        let mut quota_evicted = 0;
        let mut evicted = 0;
        let part = self.part_mut(partition);
        if let Some(slot) = entry.source_slot {
            while part.slot_len(slot) >= quota && part.pop_slot_front(slot) {
                quota_evicted += 1;
            }
        }
        while part.map.len() >= part.capacity && part.pop_front() {
            evicted += 1;
        }
        part.push(key, entry);
        self.stats.quota_evicted += quota_evicted;
        self.stats.evicted_early += evicted;
        self.stats.inserted += 1;
        Ok(())
    }

    /// Forgets a peer slot when its link goes down: clears its bit in every
    /// link mask and releases its quota. A reconnecting attacker therefore
    /// gets a fresh quota (R13); the partition capacity still bounds memory.
    pub fn forget_slot(&mut self, slot: u8) {
        self.critical.forget_slot(slot);
        self.normal.forget_slot(slot);
    }

    /// Keys removed (expired or evicted) since the last call. The node uses
    /// it to drop pending relays of removed entries, so pending relays never
    /// outnumber cached entries.
    pub fn take_removed(&mut self) -> Vec<DedupKey> {
        let mut v = core::mem::take(&mut self.critical.removed);
        v.append(&mut self.normal.removed);
        v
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
        let part = self.part(partition);
        core::array::from_fn(|i| part.by_slot.get(i).map_or(0, BTreeMap::len))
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
            dup_sources: 0,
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
    fn full_quota_evicts_the_slots_own_oldest() {
        let mut d = DedupCache::new(8, 8, 10_000, 25); // quota 2
        d.insert(t(0), key(1), Partition::Critical, entry(0, Some(3)))
            .unwrap();
        d.insert(t(0), key(4), Partition::Critical, entry(0, Some(4)))
            .unwrap();
        d.insert(t(1), key(2), Partition::Critical, entry(1, Some(3)))
            .unwrap();
        // Slot 3 is at its quota: the new frame is accepted and slot 3's
        // oldest entry (key 1) goes, not slot 4's older entry.
        d.insert(t(2), key(3), Partition::Critical, entry(2, Some(3)))
            .unwrap();
        assert!(d.get(&key(1)).is_none());
        assert!(d.get(&key(2)).is_some());
        assert!(d.get(&key(3)).is_some());
        assert!(d.get(&key(4)).is_some());
        assert_eq!(d.stats().quota_evicted, 1);
        assert_eq!(d.stats().evicted_early, 0);
        d.insert(t(0), key(5), Partition::Critical, entry(0, None))
            .unwrap();
        assert_eq!(d.occupancy_by_slot(Partition::Critical)[3], 2);
        d.forget_slot(3);
        assert_eq!(d.occupancy_by_slot(Partition::Critical)[3], 0);
        // Detached entries stay until they expire or the partition fills.
        assert!(d.get(&key(2)).is_some());
        d.insert(t(3), key(6), Partition::Critical, entry(3, Some(3)))
            .unwrap();
        d.insert(t(3), key(7), Partition::Critical, entry(3, Some(3)))
            .unwrap();
        assert!(
            d.get(&key(2)).is_some(),
            "detached entries are not slot 3's"
        );
        assert_eq!(d.stats().quota_evicted, 1);
    }

    #[test]
    fn expiry_after_slot_eviction_keeps_order() {
        let mut d = DedupCache::new(8, 8, 1_000, 25); // quota 2
        for (n, at) in [(1u8, 0u64), (2, 10), (3, 20)] {
            d.insert(t(at), key(n), Partition::Normal, entry(at, Some(0)))
                .unwrap();
        }
        assert!(d.get(&key(1)).is_none());
        assert_eq!(d.next_expiry(), Some(t(1_010)));
        d.expire(t(1_010));
        assert!(d.get(&key(2)).is_none());
        assert!(d.get(&key(3)).is_some());
        assert_eq!(d.occupancy_by_slot(Partition::Normal)[0], 1);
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
