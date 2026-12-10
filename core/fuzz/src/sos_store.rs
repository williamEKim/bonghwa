//! Driver for the `sos_store` fuzz target: arbitrary offers, cancels,
//! duplicate notes, link-downs, and time steps against one [`SosStore`],
//! with a shadow model of what the store holds. After every step it checks
//! the bounds (per-link share, capacity) and that `forwardable` returns
//! exactly the order the model gives: alternate between source links in
//! ascending order, one incident per link per turn; within a link,
//! incidents delivered over two or more links first, then newest
//! timestamp, then key; never cancelled, TTL 0, excluded, or stale ones.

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
    links: u16,
    link_count: u8,
    active: Option<(u16, u32, u8)>, // seq, timestamp, ttl
}

impl Shadow {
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

/// Runs one input; panics on a violated invariant.
pub fn run_store(input: &StoreInput) {
    let capacity = usize::from(input.capacity % 64) + 1;
    let quota_percent = usize::from(input.quota_percent % 101);
    // Lifetime long enough that expiry happens only through Advance.
    let ttl_ms = 3_600_000;
    let mut store = SosStore::new(capacity, ttl_ms, quota_percent);
    let mut model: BTreeMap<SosKey, Shadow> = BTreeMap::new();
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
                let r = store.offer(t, k, beacon(&k, seq, ts, ttl), slot);
                if let Some(m) = model.get_mut(&k) {
                    m.note(slot);
                }
                match r {
                    Offer::New => {
                        assert!(!model.contains_key(&k), "New for a stored incident");
                        let mut m = Shadow {
                            source: slot,
                            links: 0,
                            link_count: 0,
                            active: Some((seq, ts, ttl)),
                        };
                        m.note(slot);
                        model.insert(k, m);
                    }
                    Offer::Updated => {
                        let m = model.get_mut(&k).expect("Updated for an unknown incident");
                        let old = m.active.expect("Updated a cancelled incident");
                        assert!(seq > old.0, "Updated without a higher sos_seq");
                        m.active = Some((seq, ts, ttl));
                    }
                    Offer::Superseded => {
                        let m = model.get(&k).expect("Superseded for an unknown incident");
                        assert!(m.active.is_some_and(|a| a.0 >= seq));
                    }
                    Offer::Cancelled => {
                        assert!(model.get(&k).is_some_and(|m| m.active.is_none()));
                    }
                    Offer::Rejected => {
                        assert!(!model.contains_key(&k), "Rejected a stored incident");
                    }
                }
            }
            StoreOp::Cancel { key, slot } => {
                let k = sos_key(key);
                let slot = slot.map(slot_of);
                store.cancel(t, k, slot);
                if let Some(m) = model.get_mut(&k) {
                    m.active = None;
                } else if store.is_cancelled(&k) {
                    let mut m = Shadow {
                        source: slot,
                        links: 0,
                        link_count: 0,
                        active: None,
                    };
                    m.note(slot);
                    model.insert(k, m);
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
        // Entries removed by eviction or expiry leave the model.
        model.retain(|k, _| store.has_active(k) || store.is_cancelled(k));
        for (k, m) in &model {
            assert_eq!(store.has_active(k), m.active.is_some(), "state of {k:?}");
        }
        assert_eq!(
            store.len(),
            model.len(),
            "store holds an entry the model lacks"
        );
        assert!(store.len() <= capacity, "over capacity");
        let quota = store.link_quota();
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
