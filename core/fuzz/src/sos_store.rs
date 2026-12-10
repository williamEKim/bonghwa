//! Driver for the `sos_store` fuzz target: arbitrary offers, cancels,
//! duplicate notes, link-downs, and time steps against one [`SosStore`],
//! with a shadow model of what the store holds. The model predicts admission
//! and eviction: a new incident from a link at its share is refused; when the
//! store is full the oldest entry of the heaviest group is evicted, or the
//! offer is refused if its group is not lighter. Expiry is modeled too, so
//! after every step the key set and the active/cancelled state of store and
//! model must be equal, and the `rejected`, `quota_rejected`, `evicted`, and
//! `expired` counters must match. It also checks the bounds (per-link share,
//! capacity) and that `forwardable` returns exactly the order the model
//! gives: alternate between source links in ascending order, one incident
//! per link per turn; within a link, incidents delivered over two or more
//! links first, then newest timestamp, then key; never cancelled, TTL 0,
//! excluded, or stale ones.

use std::cmp::Reverse;
use std::collections::BTreeMap;
use std::sync::Arc;

use arbitrary::Arbitrary;
use bonghwa_core::dedup::{MAX_SLOTS, slot_bit};
use bonghwa_core::sos::{Offer, SosKey, SosStore, StoredBeacon};
use bonghwa_core::{Instant, KeyId, MessageId};

/// Ops executed per input.
pub const MAX_STORE_OPS: usize = 256;

/// Store dimensions and the op sequence.
#[derive(Debug, Arbitrary)]
pub struct StoreInput {
    capacity: u8,
    quota_percent: u8,
    ops: Vec<StoreOp>,
}

/// One step.
#[derive(Debug, Arbitrary)]
pub enum StoreOp {
    /// A beacon of incident `key` (small key space, so incidents repeat).
    Offer {
        key: u8,
        seq: u8,
        ts: u8,
        ttl: u8,
        slot: Option<u8>,
    },
    /// A cancel of incident `key`.
    Cancel { key: u8, slot: Option<u8> },
    /// A byte-identical copy of a stored beacon arrived on `slot`.
    Note { key: u8, slot: u8 },
    /// A link went down.
    Forget { slot: u8 },
    /// Time passes (seconds).
    Advance { s: u16 },
    /// Selection for a new link.
    Forward {
        now: u8,
        past: u8,
        exclude: Option<u8>,
        limit: u8,
    },
}

#[derive(Debug, Clone)]
struct Shadow {
    source: Option<u8>,
    stored_at: u64,
    links: u16,
    link_count: u8,
    active: Option<(u16, u32, u8)>, // seq, timestamp, ttl
}

impl Shadow {
    fn new(slot: Option<u8>, now: u64, active: Option<(u16, u32, u8)>) -> Self {
        let mut m = Self {
            source: slot,
            stored_at: now,
            links: 0,
            link_count: 0,
            active,
        };
        m.note(slot);
        m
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

/// Expected outcome of admitting a new entry.
enum Admit {
    Insert,
    Evict(SosKey),
    Refuse { quota: bool },
}

fn group(slot: Option<u8>) -> usize {
    slot.map_or(MAX_SLOTS, usize::from)
}

fn admit(
    model: &BTreeMap<SosKey, Shadow>,
    slot: Option<u8>,
    capacity: usize,
    quota: usize,
) -> Admit {
    let mut counts = [0usize; MAX_SLOTS + 1];
    for m in model.values() {
        counts[group(m.source)] += 1;
    }
    let mine = counts[group(slot)];
    if slot.is_some() && mine >= quota {
        return Admit::Refuse { quota: true };
    }
    if model.len() < capacity {
        return Admit::Insert;
    }
    let (heavy, heavy_count) = counts
        .iter()
        .copied()
        .enumerate()
        .max_by_key(|&(g, c)| (c, Reverse(g)))
        .expect("counts is not empty");
    if mine >= heavy_count {
        return Admit::Refuse { quota: false };
    }
    let victim = model
        .iter()
        .filter(|(_, m)| group(m.source) == heavy)
        .min_by_key(|(k, m)| (m.stored_at, **k))
        .map(|(k, _)| *k)
        .expect("heavy group is not empty");
    Admit::Evict(victim)
}

fn sos_key(k: u8) -> SosKey {
    // 32 incidents over 8 senders.
    let k = k % 32;
    SosKey {
        sender: KeyId([k % 8; 8]),
        incident: MessageId([k; 8]),
    }
}

fn slot_of(s: u8) -> u8 {
    // Mostly valid slots, sometimes one past the last (no bit).
    s % (MAX_SLOTS as u8 + 1)
}

fn beacon(key: &SosKey, seq: u16, ts: u32, ttl: u8) -> StoredBeacon {
    let mut frame = key.sender.0.to_vec();
    frame.extend_from_slice(&key.incident.0);
    StoredBeacon {
        frame: Arc::from(frame),
        seq,
        digest: [0; 16],
        timestamp: ts,
        ttl,
    }
}

fn key_of(b: &StoredBeacon) -> SosKey {
    let mut s = [0u8; 8];
    let mut i = [0u8; 8];
    s.copy_from_slice(&b.frame[..8]);
    i.copy_from_slice(&b.frame[8..16]);
    SosKey {
        sender: KeyId(s),
        incident: MessageId(i),
    }
}

/// Counters the model keeps.
#[derive(Debug, Default)]
struct Counts {
    rejected: u64,
    quota_rejected: u64,
    evicted: u64,
    expired: u64,
}

fn expire(model: &mut BTreeMap<SosKey, Shadow>, counts: &mut Counts, now: u64, ttl_ms: u64) {
    let before = model.len();
    model.retain(|_, m| now.saturating_sub(m.stored_at) < ttl_ms);
    counts.expired += (before - model.len()) as u64;
}

/// Applies the predicted admission to the model. Returns false on refusal.
fn apply_admit(
    model: &mut BTreeMap<SosKey, Shadow>,
    counts: &mut Counts,
    what: Admit,
    k: SosKey,
    entry: Shadow,
) -> bool {
    match what {
        Admit::Insert => {}
        Admit::Evict(v) => {
            model.remove(&v);
            counts.evicted += 1;
        }
        Admit::Refuse { quota } => {
            counts.rejected += 1;
            counts.quota_rejected += u64::from(quota);
            return false;
        }
    }
    model.insert(k, entry);
    true
}

/// Runs one input; panics on a violated invariant.
pub fn run_store(input: &StoreInput) {
    let capacity = usize::from(input.capacity % 64) + 1;
    let quota_percent = usize::from(input.quota_percent % 101);
    // Lifetime long enough that expiry happens only through Advance.
    let ttl_ms = 3_600_000;
    let mut store = SosStore::new(capacity, ttl_ms, quota_percent);
    let quota = store.link_quota();
    let mut model: BTreeMap<SosKey, Shadow> = BTreeMap::new();
    let mut counts = Counts::default();
    let mut now = 0u64;
    for op in input.ops.iter().take(MAX_STORE_OPS) {
        let t = Instant::from_millis(now);
        match *op {
            StoreOp::Offer {
                key,
                seq,
                ts,
                ttl,
                slot,
            } => {
                let k = sos_key(key);
                let slot = slot.map(slot_of);
                let (seq, ts, ttl) = (u16::from(seq), 1_000 + u32::from(ts), ttl % 4);
                expire(&mut model, &mut counts, now, ttl_ms);
                let r = store.offer(t, k, beacon(&k, seq, ts, ttl), slot);
                if let Some(m) = model.get_mut(&k) {
                    m.note(slot);
                    let want = match m.active {
                        None => Offer::Cancelled,
                        Some(old) if seq > old.0 => {
                            m.active = Some((seq, ts, ttl));
                            m.stored_at = now;
                            Offer::Updated
                        }
                        Some(_) => Offer::Superseded,
                    };
                    assert_eq!(r, want, "offer of a stored incident");
                } else {
                    let what = admit(&model, slot, capacity, quota);
                    let want = if matches!(what, Admit::Refuse { .. }) {
                        Offer::Rejected
                    } else {
                        Offer::New
                    };
                    let entry = Shadow::new(slot, now, Some((seq, ts, ttl)));
                    apply_admit(&mut model, &mut counts, what, k, entry);
                    assert_eq!(r, want, "offer of a new incident");
                }
            }
            StoreOp::Cancel { key, slot } => {
                let k = sos_key(key);
                let slot = slot.map(slot_of);
                expire(&mut model, &mut counts, now, ttl_ms);
                let was_active = store.cancel(t, k, slot);
                if let Some(m) = model.get_mut(&k) {
                    assert_eq!(was_active, m.active.is_some(), "cancel return value");
                    m.active = None;
                    m.stored_at = now;
                } else {
                    assert!(!was_active, "cancel of an unknown incident");
                    let what = admit(&model, slot, capacity, quota);
                    let entry = Shadow::new(slot, now, None);
                    apply_admit(&mut model, &mut counts, what, k, entry);
                }
            }
            StoreOp::Note { key, slot } => {
                let k = sos_key(key);
                let slot = slot_of(slot);
                store.note_link(&k, slot);
                if let Some(m) = model.get_mut(&k) {
                    m.note(Some(slot));
                }
            }
            StoreOp::Forget { slot } => {
                let slot = slot_of(slot);
                store.forget_slot(slot);
                let bit = slot_bit(slot);
                for m in model.values_mut() {
                    if m.source == Some(slot) {
                        m.source = None;
                    }
                    m.links &= !bit;
                }
            }
            StoreOp::Advance { s } => {
                now += u64::from(s) * 1_000;
                store.expire(Instant::from_millis(now));
                expire(&mut model, &mut counts, now, ttl_ms);
            }
            StoreOp::Forward {
                now: now_off,
                past,
                exclude,
                limit,
            } => {
                let now_unix = 1_000 + u32::from(now_off);
                let past = u32::from(past);
                let exclude = exclude.map(|e| KeyId([e % 8; 8]));
                let limit = usize::from(limit % 40);
                let got: Vec<SosKey> = store
                    .forwardable(now_unix, past, exclude, limit)
                    .iter()
                    .map(key_of)
                    .collect();
                let want = expected_order(&model, now_unix, past, exclude, limit);
                assert_eq!(got, want, "forwardable order");
            }
        }
        // Key set and state must match exactly.
        assert_eq!(store.len(), model.len(), "entry count differs from model");
        for (k, m) in &model {
            assert_eq!(store.has_active(k), m.active.is_some(), "state of {k:?}");
            assert_eq!(store.is_cancelled(k), m.active.is_none(), "state of {k:?}");
        }
        let active: Vec<SosKey> = store
            .active(0, u32::MAX)
            .into_iter()
            .map(|(k, _)| k)
            .collect();
        let want: Vec<SosKey> = model
            .iter()
            .filter(|(_, m)| m.active.is_some())
            .map(|(k, _)| *k)
            .collect();
        assert_eq!(active, want, "active key set");
        let st = store.stats();
        assert_eq!(st.rejected, counts.rejected, "rejected counter");
        assert_eq!(st.quota_rejected, counts.quota_rejected, "quota_rejected");
        assert_eq!(st.evicted, counts.evicted, "evicted counter");
        assert_eq!(st.expired, counts.expired, "expired counter");
        assert!(store.len() <= capacity, "over capacity");
        assert_eq!(store.link_quota(), quota);
        for (slot, n) in store.occupancy_by_slot().iter().enumerate() {
            assert!(*n <= quota, "slot {slot} holds {n} > share {quota}");
        }
    }
}

fn expected_order(
    model: &BTreeMap<SosKey, Shadow>,
    now_unix: u32,
    past: u32,
    exclude: Option<KeyId>,
    limit: usize,
) -> Vec<SosKey> {
    let mut groups: BTreeMap<usize, Vec<(bool, u32, SosKey)>> = BTreeMap::new();
    for (k, m) in model {
        let Some((_, ts, ttl)) = m.active else {
            continue;
        };
        if Some(k.sender) == exclude || ttl == 0 || ts.saturating_add(past) < now_unix {
            continue;
        }
        let g = m.source.map_or(MAX_SLOTS, usize::from);
        groups
            .entry(g)
            .or_default()
            .push((m.link_count >= 2, ts, *k));
    }
    let mut lists: Vec<Vec<SosKey>> = groups
        .into_values()
        .map(|mut v| {
            v.sort_by(|a, b| b.0.cmp(&a.0).then(b.1.cmp(&a.1)).then(a.2.cmp(&b.2)));
            v.into_iter().map(|e| e.2).collect()
        })
        .collect();
    let mut out = Vec::new();
    let mut turn = 0;
    loop {
        let mut any = false;
        for l in &mut lists {
            if let Some(k) = l.get(turn) {
                if out.len() == limit {
                    return out;
                }
                out.push(*k);
                any = true;
            }
        }
        if !any {
            return out;
        }
        turn += 1;
    }
}
