//! Bounded application event queue with drop priorities.
//!
//! When the application does not poll and the queue is full, the least
//! important events go first: STATUS and ACK, then link-count changes, and
//! SOS and SOS_CANCEL last. Every drop is counted and reported in band by
//! one `AppEvent::EventsDropped` marker, which is kept outside the capacity
//! and coalesced until the application polls it.

use std::collections::VecDeque;

use crate::node::AppEvent;

/// Drop class of an event; lower classes are dropped first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum DropClass {
    /// `StatusReceived`, `AckReceived`.
    Low = 0,
    /// `PeersChanged`.
    Links = 1,
    /// `SosReceived`, `SosCancelled`, `SosCancelClaimed`.
    Sos = 2,
}

const CLASSES: usize = 3;

/// Events dropped so far, per class.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DroppedEvents {
    /// STATUS and ACK events.
    pub low: u64,
    /// Link-count events.
    pub links: u64,
    /// SOS and SOS_CANCEL events.
    pub sos: u64,
}

impl DroppedEvents {
    /// All classes.
    pub fn total(&self) -> u64 {
        self.low.saturating_add(self.links).saturating_add(self.sos)
    }
}

fn class(e: &AppEvent) -> Option<DropClass> {
    match e {
        AppEvent::StatusReceived { .. } | AppEvent::AckReceived { .. } => Some(DropClass::Low),
        AppEvent::PeersChanged { .. } => Some(DropClass::Links),
        AppEvent::SosReceived { .. }
        | AppEvent::SosCancelled { .. }
        | AppEvent::SosCancelClaimed { .. } => Some(DropClass::Sos),
        // Never dropped; at most one of each is pending.
        AppEvent::InsecureBuild | AppEvent::EventsDropped { .. } => None,
    }
}

/// The queue.
#[derive(Debug, Clone)]
pub struct EventQueue {
    capacity: usize,
    seq: u64,
    /// Droppable events per class, each with its arrival sequence.
    classes: [VecDeque<(u64, AppEvent)>; CLASSES],
    /// Events that are never dropped (`InsecureBuild`).
    pinned: VecDeque<(u64, AppEvent)>,
    /// Pending marker: arrival sequence and count.
    marker: Option<(u64, u64)>,
    dropped: DroppedEvents,
}

impl EventQueue {
    /// An empty queue holding at most `capacity` droppable events.
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            seq: 0,
            classes: core::array::from_fn(|_| VecDeque::new()),
            pinned: VecDeque::new(),
            marker: None,
            dropped: DroppedEvents::default(),
        }
    }

    fn next_seq(&mut self) -> u64 {
        let s = self.seq;
        self.seq += 1;
        s
    }

    fn droppable_len(&self) -> usize {
        self.classes.iter().map(VecDeque::len).sum()
    }

    fn count_drop(&mut self, c: DropClass) {
        let d = &mut self.dropped;
        let n = match c {
            DropClass::Low => &mut d.low,
            DropClass::Links => &mut d.links,
            DropClass::Sos => &mut d.sos,
        };
        *n = n.saturating_add(1);
        match &mut self.marker {
            Some((_, count)) => *count = count.saturating_add(1),
            None => {
                let s = self.next_seq();
                self.marker = Some((s, 1));
            }
        }
    }

    /// Adds an event, dropping the oldest event of the lowest class present
    /// (or the new event, if its class is lower than everything queued)
    /// when full. A queued `PeersChanged` is replaced by a newer one.
    pub fn push(&mut self, e: AppEvent) {
        let Some(c) = class(&e) else {
            let s = self.next_seq();
            self.pinned.push_back((s, e));
            return;
        };
        if c == DropClass::Links
            && let Some(q) = self.classes.get_mut(c as usize)
        {
            q.clear();
        }
        if self.droppable_len() >= self.capacity {
            let lowest = self.classes.iter().position(|q| !q.is_empty());
            match lowest {
                Some(l) if l <= c as usize => {
                    if let Some(q) = self.classes.get_mut(l) {
                        q.pop_front();
                    }
                    let victim = [DropClass::Low, DropClass::Links, DropClass::Sos]
                        .get(l)
                        .copied()
                        .unwrap_or(DropClass::Sos);
                    self.count_drop(victim);
                }
                _ => {
                    self.count_drop(c);
                    return;
                }
            }
        }
        let s = self.next_seq();
        if let Some(q) = self.classes.get_mut(c as usize) {
            q.push_back((s, e));
        }
    }

    /// The oldest pending event.
    pub fn pop(&mut self) -> Option<AppEvent> {
        let mut best: Option<(u64, usize)> = None;
        let fronts = self
            .classes
            .iter()
            .chain(core::iter::once(&self.pinned))
            .enumerate()
            .filter_map(|(i, q)| q.front().map(|(s, _)| (*s, i)));
        for (s, i) in fronts {
            if best.is_none_or(|(b, _)| s < b) {
                best = Some((s, i));
            }
        }
        if let Some((ms, count)) = self.marker
            && best.is_none_or(|(b, _)| ms < b)
        {
            self.marker = None;
            return Some(AppEvent::EventsDropped { count });
        }
        let (_, i) = best?;
        let q = if i < CLASSES {
            self.classes.get_mut(i)?
        } else {
            &mut self.pinned
        };
        q.pop_front().map(|(_, e)| e)
    }

    /// Pending events, the marker included.
    pub fn len(&self) -> usize {
        self.droppable_len() + self.pinned.len() + usize::from(self.marker.is_some())
    }

    /// True if nothing is pending.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Events dropped since the node started.
    pub fn dropped(&self) -> DroppedEvents {
        self.dropped
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ids::{KeyId, MessageId};
    use crate::peers::LinkId;
    use crate::wire::{AckKind, Sos, SosKind, Status, StatusCode};

    fn sos(n: u8) -> AppEvent {
        AppEvent::SosReceived {
            sender: KeyId([n; 8]),
            incident_id: MessageId([n; 8]),
            sos: Sos {
                incident_id: MessageId([n; 8]),
                sos_seq: 0,
                kind: SosKind::TRAPPED,
                people: 1,
                battery: 1,
                location: None,
            },
            timestamp: 0,
            age_s: 0,
            clock_suspect: false,
            link: LinkId(0),
            first_hop: false,
            late: false,
        }
    }

    fn status(n: u8) -> AppEvent {
        AppEvent::StatusReceived {
            sender: KeyId([n; 8]),
            status: Status {
                code: StatusCode::HAZARD,
                location: None,
                text: None,
            },
            timestamp: 0,
            age_s: 0,
            clock_suspect: false,
            link: LinkId(0),
        }
    }

    fn ack(n: u8) -> AppEvent {
        AppEvent::AckReceived {
            kind: AckKind::Heard,
            from: KeyId([n; 8]),
            incident_id: MessageId([n; 8]),
            sos_seq: 0,
            link: LinkId(0),
        }
    }

    fn drain(q: &mut EventQueue) -> Vec<AppEvent> {
        core::iter::from_fn(|| q.pop()).collect()
    }

    #[test]
    fn status_and_ack_go_before_sos() {
        let mut q = EventQueue::new(3);
        q.push(sos(1));
        q.push(status(2));
        q.push(ack(3));
        q.push(sos(4)); // drops status 2
        q.push(sos(5)); // drops ack 3
        q.push(status(6)); // only SOS queued: the STATUS itself is dropped
        q.push(sos(7)); // drops SOS 1, the oldest of the lowest class
        let d = q.dropped();
        assert_eq!((d.low, d.links, d.sos), (3, 0, 1));
        let got = drain(&mut q);
        assert_eq!(got.len(), 4);
        // The marker sits where the first drop happened, and carries all.
        assert_eq!(got[0], AppEvent::EventsDropped { count: 4 });
        assert_eq!(&got[1..], &[sos(4), sos(5), sos(7)]);
    }

    #[test]
    fn marker_restarts_after_poll_and_order_is_kept() {
        let mut q = EventQueue::new(2);
        q.push(AppEvent::InsecureBuild);
        q.push(status(1));
        q.push(sos(2));
        assert_eq!(q.pop(), Some(AppEvent::InsecureBuild));
        assert_eq!(q.pop(), Some(status(1)));
        q.push(status(3));
        q.push(status(4)); // drops 3
        assert_eq!(q.pop(), Some(sos(2)));
        assert_eq!(q.pop(), Some(AppEvent::EventsDropped { count: 1 }));
        q.push(status(5));
        q.push(status(6)); // drops 4
        assert_eq!(
            drain(&mut q),
            vec![status(5), AppEvent::EventsDropped { count: 1 }, status(6)]
        );
        assert_eq!(q.dropped().total(), 2);
        assert!(q.is_empty());
    }

    #[test]
    fn peers_changed_is_coalesced() {
        let mut q = EventQueue::new(4);
        for count in 1..=3 {
            q.push(AppEvent::PeersChanged { count });
        }
        assert_eq!(drain(&mut q), vec![AppEvent::PeersChanged { count: 3 }]);
        assert_eq!(q.dropped().total(), 0);
    }

    #[test]
    fn bounded_under_flood() {
        let mut q = EventQueue::new(16);
        q.push(AppEvent::InsecureBuild);
        for n in 0..10_000u32 {
            q.push(if n % 3 == 0 {
                sos(n as u8)
            } else {
                status(n as u8)
            });
        }
        assert!(q.len() <= 16 + 2);
        let got = drain(&mut q);
        assert!(got.contains(&AppEvent::InsecureBuild));
        assert_eq!(
            got.iter()
                .filter(|e| matches!(e, AppEvent::SosReceived { .. }))
                .count(),
            16
        );
    }
}
