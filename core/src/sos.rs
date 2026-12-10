//! SOS store: the latest verified beacon per incident, for store-and-forward
//! to links that appear later (`docs/PHASE1_DESIGN.md` section 5.5).
//!
//! Location data in stored beacons lives only in memory and only for the
//! configured lifetime (60 minutes by default, `MAX_SOS_RETENTION_MS` at
//! most). Core never writes it anywhere; expired entries are dropped (the
//! memory is freed, not overwritten).

use std::collections::BTreeMap;
use std::sync::Arc;

use crate::dedup::{Digest, MAX_SLOTS, slot_bit};
use crate::ids::{IncidentId, KeyId};
use crate::time::Instant;

/// Identifies an incident: `(sender_key_id, incident_id)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SosKey {
    /// Sender key id (pinned for the whole incident).
    pub sender: KeyId,
    /// Incident id.
    pub incident: IncidentId,
}

/// A stored beacon.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredBeacon {
    /// Frame bytes; byte `TTL_OFFSET` holds the effective TTL it arrived with.
    pub frame: Arc<[u8]>,
    /// `sos_seq`.
    pub seq: u16,
    /// Digest of the signed region.
    pub digest: Digest,
    /// Frame timestamp (sender clock).
    pub timestamp: u32,
    /// Effective (clamped) TTL it arrived with.
    pub ttl: u8,
}

#[derive(Debug, Clone)]
enum State {
    Active(StoredBeacon),
    Cancelled,
}

#[derive(Debug, Clone)]
struct Slot {
    state: State,
    stored_at: Instant,
    source_slot: Option<u8>,
    /// Links that are up and delivered a beacon of this incident.
    links: u16,
    /// Distinct links that ever delivered a beacon of this incident
    /// (saturating; not reduced when a link goes down).
    link_count: u8,
}

impl Slot {
    fn new(state: State, now: Instant, slot: Option<u8>) -> Self {
        let mut s = Self {
            state,
            stored_at: now,
            source_slot: slot,
            links: 0,
            link_count: 0,
        };
        s.note(slot);
        s
    }

    fn note(&mut self, slot: Option<u8>) {
        let Some(bit) = slot.map(slot_bit) else {
            return;
        };
        if bit != 0 && self.links & bit == 0 {
            self.links |= bit;
            self.link_count = self.link_count.saturating_add(1);
        }
    }
}

/// What [`SosStore::peek`] says about a new beacon.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Peek {
    /// New incident or a higher `sos_seq`.
    Accept,
    /// Same or older `sos_seq` than the stored beacon.
    Superseded,
    /// The incident was cancelled.
    Cancelled,
}

/// Result of [`SosStore::offer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Offer {
    /// First beacon of this incident.
    New,
    /// Replaced an older beacon.
    Updated,
    /// Not stored: same or older `sos_seq`.
    Superseded,
    /// Not stored: the incident was cancelled.
    Cancelled,
    /// Not stored: the source link is at its share, or the store is full and
    /// the source link already holds at least as many entries as the
    /// heaviest link.
    Rejected,
}

/// Counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SosStoreStats {
    /// Entries removed at the end of their lifetime.
    pub expired: u64,
    /// Entries of the heaviest link evicted because the store was full.
    pub evicted: u64,
    /// Offers refused because their source link was at its share (a subset
    /// of `rejected`).
    pub quota_rejected: u64,
    /// Offers refused because the source link was at its share or the store
    /// was full.
    pub rejected: u64,
}

/// The SOS store.
#[derive(Debug, Clone)]
pub struct SosStore {
    capacity: usize,
    ttl_ms: u64,
    quota_percent: usize,
    map: BTreeMap<SosKey, Slot>,
    stats: SosStoreStats,
}

/// Group used for capacity decisions: a slot index, or `MAX_SLOTS` for
/// entries without a source.
fn group(slot: Option<u8>) -> usize {
    slot.map_or(MAX_SLOTS, usize::from)
}

impl SosStore {
    /// Creates an empty store.
    pub fn new(capacity: usize, ttl_ms: u64, quota_percent: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            ttl_ms,
            quota_percent,
            map: BTreeMap::new(),
            stats: SosStoreStats::default(),
        }
    }

    fn quota(&self) -> usize {
        (self.capacity.saturating_mul(self.quota_percent) / 100).max(1)
    }

    fn group_counts(&self) -> [usize; MAX_SLOTS + 1] {
        let mut counts = [0usize; MAX_SLOTS + 1];
        for s in self.map.values() {
            if let Some(c) = counts.get_mut(group(s.source_slot)) {
                *c += 1;
            }
        }
        counts
    }

    /// Makes room for a new entry from `slot`. Returns false if the entry
    /// must be rejected.
    ///
    /// Policy: a link may hold at most its quota. A link at its share has
    /// new incidents refused; incidents it already delivered are still
    /// updated by newer beacons (that path does not come through here). The
    /// number of links that delivered an entry is not used: it is not
    /// evidence that an incident is real. When the store is full, the oldest
    /// entry of the largest group is evicted, but only if the new entry's
    /// group is smaller than that group. A flooding link therefore only
    /// displaces its own entries or those of other heavy contributors.
    ///
    /// Eviction inside a share was tried (d8b1d0a) and reverted: spam
    /// arriving after a genuine incident on the same link pushed it out
    /// within seconds (docs/SIMULATOR.md).
    fn make_room(&mut self, slot: Option<u8>) -> bool {
        let counts = self.group_counts();
        let mine = counts.get(group(slot)).copied().unwrap_or(0);
        if slot.is_some() && mine >= self.quota() {
            self.stats.quota_rejected += 1;
            return false;
        }
        if self.map.len() < self.capacity {
            return true;
        }
        let Some((heavy, &heavy_count)) = counts
            .iter()
            .enumerate()
            .max_by_key(|(g, c)| (**c, core::cmp::Reverse(*g)))
        else {
            return false;
        };
        if mine >= heavy_count {
            return false;
        }
        let victim = self
            .map
            .iter()
            .filter(|(_, s)| group(s.source_slot) == heavy)
            .min_by_key(|(k, s)| (s.stored_at, **k))
            .map(|(k, _)| *k);
        match victim {
            Some(k) => {
                self.map.remove(&k);
                self.stats.evicted += 1;
                true
            }
            None => false,
        }
    }

    /// Classifies a beacon without changing the store.
    ///
    /// A beacon is accepted only with a strictly higher `sos_seq`; an equal
    /// `sos_seq` with different content is ignored (first wins).
    pub fn peek(&self, key: &SosKey, seq: u16) -> Peek {
        match self.map.get(key).map(|s| &s.state) {
            None => Peek::Accept,
            Some(State::Cancelled) => Peek::Cancelled,
            Some(State::Active(b)) if seq > b.seq => Peek::Accept,
            Some(State::Active(_)) => Peek::Superseded,
        }
    }

    /// Stores a beacon if it is newer than what is held.
    pub fn offer(
        &mut self,
        now: Instant,
        key: SosKey,
        beacon: StoredBeacon,
        slot: Option<u8>,
    ) -> Offer {
        self.expire(now);
        let peek = self.peek(&key, beacon.seq);
        if let Some(existing) = self.map.get_mut(&key) {
            existing.note(slot);
        }
        match peek {
            Peek::Cancelled => return Offer::Cancelled,
            Peek::Superseded => return Offer::Superseded,
            Peek::Accept => {}
        }
        if let Some(existing) = self.map.get_mut(&key) {
            existing.state = State::Active(beacon);
            existing.stored_at = now;
            return Offer::Updated;
        }
        if !self.make_room(slot) {
            self.stats.rejected += 1;
            return Offer::Rejected;
        }
        self.map
            .insert(key, Slot::new(State::Active(beacon), now, slot));
        Offer::New
    }

    /// Marks an incident cancelled, dropping its beacon. The marker blocks
    /// later beacons of the incident for the store lifetime. Returns true if
    /// an active beacon was removed.
    pub fn cancel(&mut self, now: Instant, key: SosKey, slot: Option<u8>) -> bool {
        self.expire(now);
        if let Some(existing) = self.map.get_mut(&key) {
            let was_active = matches!(existing.state, State::Active(_));
            existing.state = State::Cancelled;
            existing.stored_at = now;
            return was_active;
        }
        if self.make_room(slot) {
            self.map.insert(key, Slot::new(State::Cancelled, now, slot));
        } else {
            self.stats.rejected += 1;
        }
        false
    }

    /// Records that a byte-identical copy of a stored beacon arrived on
    /// `slot` (a duplicate the dedup cache absorbed).
    pub fn note_link(&mut self, key: &SosKey, slot: u8) {
        if let Some(s) = self.map.get_mut(key) {
            s.note(Some(slot));
        }
    }

    /// True if an active beacon of the incident is stored.
    pub fn has_active(&self, key: &SosKey) -> bool {
        matches!(self.map.get(key).map(|s| &s.state), Some(State::Active(_)))
    }

    /// True if the incident is marked cancelled.
    pub fn is_cancelled(&self, key: &SosKey) -> bool {
        matches!(self.map.get(key).map(|s| &s.state), Some(State::Cancelled))
    }

    /// Removes entries at the end of their lifetime.
    pub fn expire(&mut self, now: Instant) {
        let ttl = self.ttl_ms;
        let before = self.map.len();
        self.map
            .retain(|_, s| now.saturating_millis_since(s.stored_at) < ttl);
        self.stats.expired += u64::try_from(before - self.map.len()).unwrap_or(0);
    }

    /// When the next entry expires.
    pub fn next_expiry(&self) -> Option<Instant> {
        self.map
            .values()
            .map(|s| s.stored_at.saturating_add_millis(self.ttl_ms))
            .min()
    }

    /// Active beacons to send to a new link: timestamp within `past_s` of
    /// `now_unix`, effective TTL above 0, not sent by `exclude` (the new
    /// peer's own key), never cancelled incidents. At most `limit`.
    ///
    /// Order (`docs/THREAT_MODEL.md`, store-and-forward crowding):
    /// 1. alternate between the links the incidents first arrived on
    ///    (detached incidents form one more group), one incident per link
    ///    per turn, so one link cannot fill the list;
    /// 2. within a link, incidents that arrived over at least two distinct
    ///    links first, then newest timestamp first.
    ///
    /// The number of links that delivered an incident is not evidence that
    /// it is real (an attacker with two links confirms its own spam), so it
    /// never lets one link's incidents go ahead of another link's turn.
    pub fn forwardable(
        &self,
        now_unix: u32,
        past_s: u32,
        exclude: Option<KeyId>,
        limit: usize,
    ) -> Vec<StoredBeacon> {
        // group -> (confirmed, beacon); sorted per group below
        let mut groups: BTreeMap<usize, Vec<(&SosKey, &StoredBeacon, bool)>> = BTreeMap::new();
        for (k, s) in &self.map {
            let State::Active(b) = &s.state else {
                continue;
            };
            if Some(k.sender) == exclude
                || b.ttl == 0
                || b.timestamp.saturating_add(past_s) < now_unix
            {
                continue;
            }
            groups
                .entry(group(s.source_slot))
                .or_default()
                .push((k, b, s.link_count >= 2));
        }
        let mut iters: Vec<std::vec::IntoIter<(&SosKey, &StoredBeacon, bool)>> = groups
            .into_values()
            .map(|mut v| {
                v.sort_by(|a, b| {
                    b.2.cmp(&a.2)
                        .then(b.1.timestamp.cmp(&a.1.timestamp))
                        .then(a.0.cmp(b.0))
                });
                v.into_iter()
            })
            .collect();
        let mut out = Vec::new();
        loop {
            let mut progressed = false;
            for g in &mut iters {
                if out.len() >= limit {
                    return out;
                }
                if let Some((_, b, _)) = g.next() {
                    out.push(b.clone());
                    progressed = true;
                }
            }
            if !progressed {
                return out;
            }
        }
    }

    /// Active (not cancelled) beacons with a timestamp within `past_s` of
    /// `now_unix`, in key order.
    pub fn active(&self, now_unix: u32, past_s: u32) -> Vec<(SosKey, StoredBeacon)> {
        self.map
            .iter()
            .filter_map(|(k, s)| match &s.state {
                State::Active(b) if b.timestamp.saturating_add(past_s) >= now_unix => {
                    Some((*k, b.clone()))
                }
                _ => None,
            })
            .collect()
    }

    /// Detaches entries from a slot whose link went down.
    pub fn forget_slot(&mut self, slot: u8) {
        let bit = slot_bit(slot);
        for s in self.map.values_mut() {
            if s.source_slot == Some(slot) {
                s.source_slot = None;
            }
            s.links &= !bit;
        }
    }

    /// Entries (active and cancelled).
    pub fn len(&self) -> usize {
        self.map.len()
    }

    /// True if empty.
    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    /// Active (not cancelled) incidents.
    pub fn active_count(&self) -> usize {
        self.map
            .values()
            .filter(|s| matches!(s.state, State::Active(_)))
            .count()
    }

    /// Counters.
    pub fn stats(&self) -> SosStoreStats {
        self.stats
    }

    /// Entries (active and cancelled) attributed to each source slot.
    pub fn occupancy_by_slot(&self) -> [usize; MAX_SLOTS] {
        let counts = self.group_counts();
        core::array::from_fn(|i| counts.get(i).copied().unwrap_or(0))
    }

    /// Entries one source slot may hold.
    pub fn link_quota(&self) -> usize {
        self.quota()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ids::MessageId;

    fn t(ms: u64) -> Instant {
        Instant::from_millis(ms)
    }

    fn key(n: u8) -> SosKey {
        SosKey {
            sender: KeyId([n; 8]),
            incident: MessageId([n; 8]),
        }
    }

    fn beacon(seq: u16, ts: u32, d: u8) -> StoredBeacon {
        StoredBeacon {
            frame: Arc::from(vec![d; 4]),
            seq,
            digest: [d; 16],
            timestamp: ts,
            ttl: 5,
        }
    }

    #[test]
    fn supersede_rules() {
        let mut s = SosStore::new(8, 1_000_000, 100);
        assert_eq!(
            s.offer(t(0), key(1), beacon(1, 100, 1), Some(0)),
            Offer::New
        );
        assert_eq!(
            s.offer(t(1), key(1), beacon(0, 90, 2), Some(0)),
            Offer::Superseded
        );
        assert_eq!(
            s.offer(t(1), key(1), beacon(1, 100, 3), Some(0)),
            Offer::Superseded
        );
        assert_eq!(
            s.offer(t(2), key(1), beacon(2, 130, 4), Some(0)),
            Offer::Updated
        );
        assert_eq!(s.len(), 1);
    }

    #[test]
    fn cancel_blocks_later_beacons() {
        let mut s = SosStore::new(8, 1_000_000, 100);
        s.offer(t(0), key(1), beacon(1, 100, 1), Some(0));
        assert!(s.cancel(t(1), key(1), Some(0)));
        assert!(s.is_cancelled(&key(1)));
        assert_eq!(
            s.offer(t(2), key(1), beacon(9, 200, 2), Some(0)),
            Offer::Cancelled
        );
        assert_eq!(s.active_count(), 0);
        // Cancel before any beacon also blocks.
        assert!(!s.cancel(t(3), key(2), Some(1)));
        assert_eq!(
            s.offer(t(4), key(2), beacon(0, 200, 2), Some(1)),
            Offer::Cancelled
        );
    }

    #[test]
    fn expiry_after_ttl() {
        let mut s = SosStore::new(8, 1_000, 100);
        s.offer(t(0), key(1), beacon(1, 100, 1), None);
        assert_eq!(s.next_expiry(), Some(t(1_000)));
        s.expire(t(999));
        assert_eq!(s.len(), 1);
        s.expire(t(1_000));
        assert_eq!(s.len(), 0);
    }

    #[test]
    fn quota_and_heavy_group_eviction() {
        // capacity 4, quota 50 % = 2 per link
        let mut s = SosStore::new(4, 1_000_000, 50);
        assert_eq!(s.offer(t(0), key(1), beacon(0, 1, 1), Some(0)), Offer::New);
        assert_eq!(s.offer(t(1), key(2), beacon(0, 1, 1), Some(0)), Offer::New);
        // Slot 0 at its share: a new incident is refused, nothing is evicted.
        assert_eq!(
            s.offer(t(2), key(3), beacon(0, 1, 1), Some(0)),
            Offer::Rejected
        );
        assert!(s.has_active(&key(1)) && s.has_active(&key(2)));
        assert_eq!(s.stats().quota_rejected, 1);
        assert_eq!(s.stats().rejected, 1);
        assert_eq!(s.offer(t(3), key(4), beacon(0, 1, 1), Some(1)), Offer::New);
        assert_eq!(s.offer(t(4), key(5), beacon(0, 1, 1), Some(1)), Offer::New);
        // Full. Slot 2 has 0 entries; heaviest groups have 2: evict oldest
        // of slot 0 (key 1).
        assert_eq!(s.offer(t(5), key(6), beacon(0, 1, 1), Some(2)), Offer::New);
        assert_eq!(s.peek(&key(1), 0), Peek::Accept);
        assert_eq!(s.stats().evicted, 1);
        // Detached entries fill the store; a link no lighter than the
        // heaviest group is refused.
        let mut s = SosStore::new(2, 1_000_000, 50);
        assert_eq!(s.offer(t(0), key(1), beacon(0, 1, 1), None), Offer::New);
        assert_eq!(s.offer(t(0), key(2), beacon(0, 1, 1), None), Offer::New);
        assert_eq!(s.offer(t(1), key(3), beacon(0, 1, 1), Some(0)), Offer::New);
        s.forget_slot(0);
        assert_eq!(
            s.offer(t(2), key(4), beacon(0, 1, 1), None),
            Offer::Rejected
        );
        assert_eq!(s.stats().rejected, 1);
        assert_eq!(s.stats().quota_rejected, 0);
    }

    #[test]
    fn full_share_refuses_new_incidents_and_keeps_existing() {
        // capacity 64, quota 25 % = 16 per link
        let mut s = SosStore::new(64, 1_000_000, 25);
        for n in 0..16u8 {
            assert_eq!(
                s.offer(t(u64::from(n)), key(n), beacon(0, 1, n), Some(0)),
                Offer::New
            );
        }
        assert_eq!(
            s.offer(t(20), key(100), beacon(0, 1, 1), Some(0)),
            Offer::Rejected
        );
        for n in 0..16u8 {
            assert!(s.has_active(&key(n)));
        }
        assert!(!s.has_active(&key(100)));
        // Another link still has its own share.
        assert_eq!(
            s.offer(t(21), key(101), beacon(0, 1, 1), Some(1)),
            Offer::New
        );
        assert_eq!(s.stats().rejected, 1);
        assert_eq!(s.stats().quota_rejected, 1);
        // Confirmation over another link does not change the refusal.
        s.note_link(&key(0), 5);
        assert_eq!(
            s.offer(t(22), key(102), beacon(0, 1, 1), Some(0)),
            Offer::Rejected
        );
        assert_eq!(s.stats().rejected, 2);
        assert_eq!(s.stats().quota_rejected, 2);
        assert_eq!(s.occupancy_by_slot()[0], 16);
    }

    #[test]
    fn full_share_still_updates_a_stored_incident() {
        let mut s = SosStore::new(64, 1_000_000, 25);
        for n in 0..16u8 {
            s.offer(t(u64::from(n)), key(n), beacon(0, 1, n), Some(0));
        }
        assert_eq!(s.occupancy_by_slot()[0], 16);
        assert_eq!(
            s.offer(t(30), key(3), beacon(1, 2, 3), Some(0)),
            Offer::Updated
        );
        assert_eq!(s.peek(&key(3), 1), Peek::Superseded);
        assert_eq!(s.occupancy_by_slot()[0], 16);
        // The same incident arriving on another link updates it too and
        // does not move it into that link's share.
        assert_eq!(
            s.offer(t(31), key(4), beacon(1, 2, 4), Some(3)),
            Offer::Updated
        );
        assert_eq!(s.peek(&key(4), 1), Peek::Superseded);
        assert_eq!(s.occupancy_by_slot()[3], 0);
        assert_eq!(s.occupancy_by_slot()[0], 16);
        assert_eq!(s.stats().rejected, 0);
    }

    #[test]
    fn forwardable_alternates_links_and_orders_within_a_link() {
        let mut s = SosStore::new(64, 1_000_000, 100);
        // Link 0 floods ten newer incidents; link 1 has one older incident.
        for n in 0..10u8 {
            s.offer(
                t(0),
                key(10 + n),
                beacon(0, 2_000 + u32::from(n), n),
                Some(0),
            );
        }
        s.offer(t(0), key(1), beacon(0, 1_000, 1), Some(1));
        let f = s.forwardable(2_100, 1_200, None, 2);
        let ts: Vec<u32> = f.iter().map(|b| b.timestamp).collect();
        assert_eq!(ts, vec![2_009, 1_000], "one per link before newest-first");
        // Within link 0, an incident also heard on a second link goes first,
        // but it does not take link 1's turn.
        s.note_link(&key(12), 3);
        let f = s.forwardable(2_100, 1_200, None, 3);
        let ts: Vec<u32> = f.iter().map(|b| b.timestamp).collect();
        assert_eq!(ts, vec![2_002, 1_000, 2_009]);
        // Cancelled incidents are never offered, even if confirmed.
        s.cancel(t(2), key(12), Some(0));
        s.cancel(t(2), key(1), Some(1));
        let f = s.forwardable(2_100, 1_200, None, 64);
        assert_eq!(f.len(), 9);
        assert!(
            f.iter()
                .all(|b| b.timestamp != 2_002 && b.timestamp != 1_000)
        );
        // Link-down detaches the incidents; they stay offered.
        s.forget_slot(0);
        assert_eq!(s.forwardable(2_100, 1_200, None, 64).len(), 9);
    }

    #[test]
    fn spam_confirmed_over_two_links_does_not_go_before_a_genuine_sos() {
        // Sybil: the attacker's spam arrives on its own links 2 and 3 (each
        // incident on both, so "confirmed by two links"); the genuine SOS
        // arrived once, on link 5 (after the attacker's links in group
        // order), and is older than all of the spam.
        let mut s = SosStore::new(64, 1_000_000, 25);
        s.offer(t(0), key(1), beacon(0, 1_000, 1), Some(5));
        for n in 0..16u8 {
            let k = key(100 + n);
            s.offer(t(1), k, beacon(0, 1_500 + u32::from(n), n), Some(2));
            s.note_link(&k, 3);
        }
        for n in 0..16u8 {
            let k = key(200 + n);
            s.offer(t(1), k, beacon(0, 1_500 + u32::from(n), n), Some(3));
            s.note_link(&k, 2);
        }
        // The genuine SOS goes out in the first turn (one entry per link),
        // after at most one entry from each attacker link.
        let f = s.forwardable(2_000, 1_200, None, 16);
        assert_eq!(f.len(), 16);
        assert_eq!(f.iter().position(|b| b.timestamp == 1_000), Some(2));
        let f = s.forwardable(2_000, 1_200, None, 3);
        assert!(f.iter().any(|b| b.timestamp == 1_000));
    }

    #[test]
    fn forwardable_filters_and_orders() {
        let mut s = SosStore::new(8, 1_000_000, 100);
        s.offer(t(0), key(1), beacon(0, 1_000, 1), None);
        s.offer(t(0), key(2), beacon(0, 2_000, 2), None);
        let mut b = beacon(0, 2_100, 3);
        b.ttl = 0;
        s.offer(t(0), key(3), b, None);
        s.offer(t(0), key(4), beacon(0, 100, 4), None); // too old
        let f = s.forwardable(2_200, 1_200, Some(KeyId([2; 8])), 10);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].timestamp, 1_000);
        let f = s.forwardable(2_200, 1_200, None, 1);
        assert_eq!(f[0].timestamp, 2_000);
    }
}
