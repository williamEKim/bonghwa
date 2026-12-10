//! Per-link outbound queue: strict priority classes, and inside a class
//! this node's own frames first, then deficit round robin (DRR) over flows.
//!
//! A flow is the ingress link a relayed frame arrived on, or `Other`
//! (store-and-forward, and frames whose ingress link went down). DRR is
//! work-conserving: an idle flow takes nothing, and a single busy flow gets
//! the whole link. With several busy flows each gets an equal share of the
//! bytes, so one spamming neighbor cannot take a link away from frames
//! that arrived elsewhere (`docs/SIMULATOR.md`, finding 1b).
//!
//! Frames are stored once (`Arc<[u8]>`) and shared by every link queue they
//! are sent on. The node decides per frame whether to send it now, skip it
//! (the peer already has it), or wait (no pacing token); see
//! [`LinkQueue::write_next`]. Capacity is enforced by the node.

use std::collections::VecDeque;
use std::sync::Arc;

use crate::dedup::{DedupKey, MAX_SLOTS};
use crate::frag::Fragmenter;
use crate::limits::MAX_FRAME_LEN;
use crate::wire::{MessageType, TYPE_OFFSET};

/// Send priority. Lower value is sent first and dropped last.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Priority {
    /// Link-local control: HELLO, ACK/HEARD.
    Control = 0,
    /// SOS, SOS_CANCEL.
    Critical = 1,
    /// ACK/RESPONDER.
    Ack = 2,
    /// STATUS.
    Normal = 3,
}

const CLASSES: [Priority; 4] = [
    Priority::Control,
    Priority::Critical,
    Priority::Ack,
    Priority::Normal,
];

/// True if a frame of priority `incoming` may displace the oldest frame of
/// class `lowest` (the least important class present) in a full queue.
/// A frame is never dropped to make room for a less important one.
pub fn may_displace(lowest: Priority, incoming: Priority) -> bool {
    lowest >= incoming
}

/// Where a queued frame came from, for fair scheduling.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Flow {
    /// Originated by this node (always sent before relayed frames of the
    /// same priority).
    Own,
    /// Store-and-forward, or relayed from a link that has gone down.
    Other,
    /// Relayed; arrived on the link in this peer slot.
    Ingress(u8),
}

/// Number of flows: `Own`, `Other`, and one per peer slot.
pub const NUM_FLOWS: usize = 2 + MAX_SLOTS;

impl Flow {
    /// Index in `0..NUM_FLOWS`.
    pub fn index(self) -> usize {
        match self {
            Flow::Own => 0,
            Flow::Other => 1,
            Flow::Ingress(s) => 2 + usize::from(s).min(MAX_SLOTS - 1),
        }
    }

    /// Flow with index `i` (inverse of [`Flow::index`]).
    pub fn from_index(i: usize) -> Self {
        match i {
            0 => Flow::Own,
            1 => Flow::Other,
            n => Flow::Ingress(u8::try_from(n - 2).unwrap_or(0)),
        }
    }
}

/// The receiver's per-link frame budget a frame is charged to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TxClass {
    /// SOS, SOS_CANCEL, ACK.
    Critical,
    /// STATUS, HELLO, and anything else.
    Normal,
}

/// Budget class of an encoded frame, from its type byte.
pub fn tx_class(frame: &[u8]) -> TxClass {
    match frame
        .get(TYPE_OFFSET)
        .copied()
        .and_then(MessageType::from_u8)
    {
        Some(MessageType::Sos | MessageType::SosCancel | MessageType::Ack) => TxClass::Critical,
        _ => TxClass::Normal,
    }
}

/// A queued frame.
#[derive(Debug, Clone)]
pub struct Queued {
    /// Encoded frame.
    pub frame: Arc<[u8]>,
    /// Dedup key of a relayable frame (`None` for link-local frames and
    /// store-and-forward copies).
    pub key: Option<DedupKey>,
}

/// What the node says about the next candidate frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    /// Send it (the node has charged the pacing budget).
    Send,
    /// Drop it unsent (the peer already has it).
    Skip,
    /// Not now: its pacing budget is empty.
    Wait,
}

/// DRR quantum in bytes. About one SOS frame (148 bytes with the key and
/// signature) per visit, so a frame from a quiet flow waits about one frame
/// per busy flow. Larger frames (up to `MAX_FRAME_LEN`) take two visits.
const QUANTUM: usize = 160;
const _: () = assert!(2 * QUANTUM >= MAX_FRAME_LEN);

#[derive(Debug, Clone)]
struct Class {
    flows: [VecDeque<Queued>; NUM_FLOWS],
    deficit: [usize; NUM_FLOWS],
    /// Flow being served by DRR (never `Own`, which goes first).
    current: usize,
}

impl Default for Class {
    fn default() -> Self {
        Self {
            flows: core::array::from_fn(|_| VecDeque::new()),
            deficit: [0; NUM_FLOWS],
            current: 1,
        }
    }
}

impl Class {
    fn len(&self) -> usize {
        self.flows.iter().map(VecDeque::len).sum()
    }

    /// Flow DRR serves next, without changing state. `Own` first.
    fn peek_flow(&self) -> Option<usize> {
        if self.flows.first().is_some_and(|q| !q.is_empty()) {
            return Some(0);
        }
        let mut current = self.current;
        let mut deficit = self.deficit;
        drr_step(&self.flows, &mut current, &mut deficit)
    }

    /// Removes the head of flow `f` (as returned by `peek_flow`) and charges
    /// it to DRR.
    fn take(&mut self, f: usize) -> Option<Queued> {
        if f != 0 {
            let chosen = drr_step(&self.flows, &mut self.current, &mut self.deficit);
            debug_assert_eq!(chosen, Some(f));
        }
        let q = self.flows.get_mut(f)?.pop_front()?;
        if f != 0
            && let Some(d) = self.deficit.get_mut(f)
        {
            *d = d.saturating_sub(q.frame.len());
            if self.flows.get(f).is_some_and(VecDeque::is_empty) {
                *d = 0;
            }
        }
        Some(q)
    }

    /// Drops the head of flow `f` without charging DRR.
    fn skip(&mut self, f: usize) {
        if let Some(q) = self.flows.get_mut(f) {
            q.pop_front();
            if q.is_empty()
                && let Some(d) = self.deficit.get_mut(f)
            {
                *d = 0;
            }
        }
    }
}

/// One deficit-round-robin decision over flows `1..NUM_FLOWS`: serve
/// `current` while its deficit covers its head frame, otherwise move to the
/// next non-empty flow and add a quantum. Returns the flow to serve, or
/// `None` if all are empty. Terminates: every full cycle adds a quantum to
/// each non-empty flow, and `2 * QUANTUM >= MAX_FRAME_LEN`.
fn drr_step(
    flows: &[VecDeque<Queued>; NUM_FLOWS],
    current: &mut usize,
    deficit: &mut [usize; NUM_FLOWS],
) -> Option<usize> {
    let others = NUM_FLOWS - 1;
    if flows.iter().skip(1).all(VecDeque::is_empty) {
        return None;
    }
    for _ in 0..4 * NUM_FLOWS {
        let c = (*current).clamp(1, others);
        match flows.get(c).and_then(VecDeque::front) {
            Some(head) if deficit.get(c).is_some_and(|d| *d >= head.frame.len()) => {
                *current = c;
                return Some(c);
            }
            Some(_) => {}
            None => {
                if let Some(d) = deficit.get_mut(c) {
                    *d = 0;
                }
            }
        }
        let next = (1..=others)
            .map(|k| 1 + (c - 1 + k) % others)
            .find(|f| flows.get(*f).is_some_and(|q| !q.is_empty()))?;
        *current = next;
        if let Some(d) = deficit.get_mut(next) {
            *d = d.saturating_add(QUANTUM);
        }
    }
    None
}

/// Outbound queue of one link.
#[derive(Debug, Clone)]
pub struct LinkQueue {
    classes: [Class; 4],
    current: Option<Fragmenter<Arc<[u8]>>>,
    next_frag_id: u8,
    max_write_len: usize,
}

impl LinkQueue {
    /// Creates an empty queue for a link with the given write length.
    pub fn new(max_write_len: usize) -> Self {
        Self {
            classes: Default::default(),
            current: None,
            next_frag_id: 0,
            max_write_len,
        }
    }

    fn class(&self, p: Priority) -> &Class {
        &self.classes[p as usize]
    }

    fn class_mut(&mut self, p: Priority) -> &mut Class {
        &mut self.classes[p as usize]
    }

    /// Frames waiting (not counting the one being fragmented).
    pub fn len(&self) -> usize {
        self.classes.iter().map(Class::len).sum()
    }

    /// True if nothing is waiting.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// True if nothing is waiting and no frame is half sent.
    pub fn is_idle(&self) -> bool {
        self.is_empty() && self.current.as_ref().is_none_or(Fragmenter::is_done)
    }

    /// Frames waiting from one flow (all classes).
    pub fn flow_len(&self, flow: Flow) -> usize {
        let f = flow.index();
        self.classes
            .iter()
            .map(|c| c.flows.get(f).map_or(0, VecDeque::len))
            .sum()
    }

    /// The least important class that has a waiting frame.
    pub fn lowest_priority(&self) -> Option<Priority> {
        CLASSES
            .iter()
            .rev()
            .copied()
            .find(|p| self.class(*p).len() > 0)
    }

    /// The drop victim of a full queue: the least important class present
    /// and, in it, the longest flow (ties: the later flow, so `Own` last).
    /// Returns `(class, flow, flow length)`.
    pub fn victim(&self) -> Option<(Priority, Flow, usize)> {
        let p = self.lowest_priority()?;
        let c = self.class(p);
        let (f, n) = c
            .flows
            .iter()
            .map(VecDeque::len)
            .enumerate()
            .max_by_key(|(f, n)| (*n, *f))?;
        Some((p, Flow::from_index(f), n))
    }

    /// Drops the oldest frame of `flow` in `class`.
    pub fn drop_oldest(&mut self, class: Priority, flow: Flow) -> bool {
        let f = flow.index();
        let c = self.class_mut(class);
        let had = c.flows.get(f).is_some_and(|q| !q.is_empty());
        if had {
            c.skip(f);
        }
        had
    }

    /// The least important class in which `flow` has a waiting frame.
    pub fn flow_lowest_priority(&self, flow: Flow) -> Option<Priority> {
        let f = flow.index();
        CLASSES
            .iter()
            .rev()
            .copied()
            .find(|p| self.class(*p).flows.get(f).is_some_and(|q| !q.is_empty()))
    }

    /// Appends a frame.
    pub fn push(&mut self, q: Queued, p: Priority, flow: Flow) {
        if let Some(v) = self.class_mut(p).flows.get_mut(flow.index()) {
            v.push_back(q);
        }
    }

    /// Moves every frame of `from` to the end of `to` (the ingress link of
    /// `from` went down; its slot may be reused by a new link).
    pub fn retag(&mut self, from: Flow, to: Flow) {
        let (a, b) = (from.index(), to.index());
        if a == b {
            return;
        }
        for c in &mut self.classes {
            let moved = c.flows.get_mut(a).map(core::mem::take).unwrap_or_default();
            if let Some(d) = c.deficit.get_mut(a) {
                *d = 0;
            }
            if let Some(v) = c.flows.get_mut(b) {
                v.extend(moved);
            }
        }
    }

    /// Budget classes of the frames the queue would try next in each
    /// priority class (for computing when to wake up).
    pub fn waiting_tx_classes(&self) -> (bool, bool) {
        let mut crit = false;
        let mut normal = false;
        for c in &self.classes {
            for q in c.flows.iter().filter_map(VecDeque::front) {
                match tx_class(&q.frame) {
                    TxClass::Critical => crit = true,
                    TxClass::Normal => normal = true,
                }
            }
        }
        (crit, normal)
    }

    /// Picks the next frame to start: classes in priority order; in a
    /// class, `Own` then DRR. Frames the node skips are dropped; a class
    /// whose candidate must wait is passed over (frames of one class share
    /// a budget, except `Control`, where every frame is tried).
    fn next_frame(&mut self, decide: &mut dyn FnMut(&Queued) -> Decision) -> Option<Arc<[u8]>> {
        for p in CLASSES {
            if p == Priority::Control {
                // Own link-local frames only: try each, oldest first.
                let c = self.class_mut(p);
                let mut i = 0;
                while let Some(q) = c.flows.first().and_then(|v| v.get(i)) {
                    match decide(q) {
                        Decision::Send => {
                            return c
                                .flows
                                .first_mut()
                                .and_then(|v| v.remove(i))
                                .map(|q| q.frame);
                        }
                        Decision::Skip => {
                            c.flows.first_mut().and_then(|v| v.remove(i));
                        }
                        Decision::Wait => i += 1,
                    }
                }
                // Control frames of other flows are not expected; send them
                // through the DRR path below.
            }
            loop {
                let c = self.class_mut(p);
                let Some(f) = c.peek_flow() else {
                    break;
                };
                let Some(q) = c.flows.get(f).and_then(VecDeque::front) else {
                    break;
                };
                match decide(q) {
                    Decision::Send => return c.take(f).map(|q| q.frame),
                    Decision::Skip => c.skip(f),
                    Decision::Wait => break,
                }
            }
        }
        None
    }

    /// Writes the next PDU into `buf`. Returns `None` if nothing can be sent
    /// now (empty, every candidate waits for its budget, or `buf` is smaller
    /// than the next PDU; nothing is consumed then).
    pub fn write_next(
        &mut self,
        buf: &mut [u8],
        decide: &mut dyn FnMut(&Queued) -> Decision,
    ) -> Option<usize> {
        loop {
            if let Some(f) = self.current.as_mut() {
                match f.write_next(buf) {
                    Ok(Some(n)) => return Some(n),
                    Ok(None) => self.current = None,
                    Err(_) => {
                        if f.next_pdu_len().is_some_and(|n| n > buf.len()) {
                            return None;
                        }
                        self.current = None;
                    }
                }
            }
            let frame = self.next_frame(decide)?;
            if let Ok(f) = Fragmenter::new(frame, self.next_frag_id, self.max_write_len) {
                self.next_frag_id = self.next_frag_id.wrapping_add(1);
                self.current = Some(f);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frag::{Push, Reassembler};
    use crate::time::Instant;

    fn q(tag: u8, len: usize) -> Queued {
        Queued {
            frame: Arc::from(vec![tag; len]),
            key: None,
        }
    }

    /// A frame of the given type whose first byte is `tag`.
    fn typed(tag: u8, t: MessageType, len: usize) -> Queued {
        let mut v = vec![tag; len];
        v[TYPE_OFFSET] = t as u8;
        Queued {
            frame: Arc::from(v),
            key: None,
        }
    }

    fn send_all(_: &Queued) -> Decision {
        Decision::Send
    }

    fn drain_with(q: &mut LinkQueue, decide: &mut dyn FnMut(&Queued) -> Decision) -> Vec<u8> {
        let mut r = Reassembler::new(20).unwrap();
        let mut buf = [0u8; 512];
        let mut out = Vec::new();
        while let Some(n) = q.write_next(&mut buf, decide) {
            if let Push::Complete(f) = r.push(Instant::from_millis(0), &buf[..n]).unwrap() {
                out.push(f[0]);
            }
        }
        out
    }

    fn drain(q: &mut LinkQueue) -> Vec<u8> {
        drain_with(q, &mut send_all)
    }

    #[test]
    fn priority_order_and_fifo_within_class() {
        let mut lq = LinkQueue::new(20);
        lq.push(q(4, 10), Priority::Normal, Flow::Own);
        lq.push(q(2, 10), Priority::Critical, Flow::Own);
        lq.push(q(3, 10), Priority::Ack, Flow::Own);
        lq.push(q(1, 10), Priority::Control, Flow::Own);
        lq.push(q(5, 10), Priority::Critical, Flow::Own);
        assert_eq!(drain(&mut lq), [1, 2, 5, 3, 4]);
        assert!(lq.is_idle());
    }

    #[test]
    fn own_frames_go_before_relayed_ones_of_the_same_class() {
        let mut lq = LinkQueue::new(20);
        lq.push(q(7, 10), Priority::Critical, Flow::Ingress(0));
        lq.push(q(8, 10), Priority::Critical, Flow::Ingress(0));
        lq.push(q(1, 10), Priority::Critical, Flow::Own);
        assert_eq!(drain(&mut lq), [1, 7, 8]);
    }

    #[test]
    fn busy_ingress_flow_shares_the_link_round_robin() {
        // Flow 0 queued ten frames before flow 1's single frame: flow 1 is
        // served after at most one frame of flow 0.
        let mut lq = LinkQueue::new(20);
        for _ in 0..10 {
            lq.push(q(10, 100), Priority::Critical, Flow::Ingress(0));
        }
        lq.push(q(20, 100), Priority::Critical, Flow::Ingress(1));
        lq.push(q(30, 100), Priority::Critical, Flow::Other);
        let order = drain(&mut lq);
        let pos20 = order.iter().position(|t| *t == 20).unwrap();
        let pos30 = order.iter().position(|t| *t == 30).unwrap();
        assert!(pos20 <= 2 && pos30 <= 2, "{order:?}");
        assert_eq!(order.len(), 12);
    }

    #[test]
    fn drr_shares_bytes_not_frames() {
        // Flow 0 sends 300-byte frames, flow 1 sends 30-byte frames: per
        // round each gets about one quantum (315 bytes).
        let mut lq = LinkQueue::new(20);
        for _ in 0..6 {
            lq.push(q(1, 300), Priority::Normal, Flow::Ingress(0));
        }
        for _ in 0..60 {
            lq.push(q(2, 30), Priority::Normal, Flow::Ingress(1));
        }
        let order = drain(&mut lq);
        let first_big: Vec<usize> = order
            .iter()
            .enumerate()
            .filter(|(_, t)| **t == 1)
            .map(|(i, _)| i)
            .take(3)
            .collect();
        // Between two big frames come about ten small ones.
        assert!(first_big[1] - first_big[0] >= 9, "{order:?}");
        assert!(first_big[2] - first_big[1] >= 9, "{order:?}");
    }

    #[test]
    fn waiting_class_is_passed_over_and_skips_are_dropped() {
        let mut lq = LinkQueue::new(20);
        lq.push(
            typed(1, MessageType::Sos, 30),
            Priority::Critical,
            Flow::Ingress(0),
        );
        lq.push(
            typed(2, MessageType::Status, 30),
            Priority::Normal,
            Flow::Ingress(0),
        );
        lq.push(
            typed(3, MessageType::Status, 30),
            Priority::Normal,
            Flow::Ingress(1),
        );
        // Critical budget empty; the first STATUS is already known to the peer.
        let mut decide = |x: &Queued| match (tx_class(&x.frame), x.frame[0]) {
            (TxClass::Critical, _) => Decision::Wait,
            (_, 2) => Decision::Skip,
            _ => Decision::Send,
        };
        assert_eq!(drain_with(&mut lq, &mut decide), [3]);
        assert_eq!(lq.len(), 1);
        assert_eq!(lq.waiting_tx_classes(), (true, false));
        assert_eq!(drain(&mut lq), [1]);
    }

    #[test]
    fn control_frames_wait_individually() {
        let mut lq = LinkQueue::new(20);
        lq.push(typed(1, MessageType::Ack, 30), Priority::Control, Flow::Own);
        lq.push(
            typed(2, MessageType::Hello, 30),
            Priority::Control,
            Flow::Own,
        );
        let mut decide = |x: &Queued| match tx_class(&x.frame) {
            TxClass::Critical => Decision::Wait,
            TxClass::Normal => Decision::Send,
        };
        assert_eq!(drain_with(&mut lq, &mut decide), [2]);
        assert_eq!(drain(&mut lq), [1]);
    }

    #[test]
    fn victim_is_the_longest_flow_of_the_lowest_class() {
        let mut lq = LinkQueue::new(20);
        lq.push(q(1, 10), Priority::Critical, Flow::Ingress(3));
        lq.push(q(2, 10), Priority::Normal, Flow::Ingress(1));
        lq.push(q(3, 10), Priority::Normal, Flow::Ingress(2));
        lq.push(q(4, 10), Priority::Normal, Flow::Ingress(2));
        lq.push(q(5, 10), Priority::Normal, Flow::Own);
        assert_eq!(lq.victim(), Some((Priority::Normal, Flow::Ingress(2), 2)));
        assert!(lq.drop_oldest(Priority::Normal, Flow::Ingress(2)));
        assert_eq!(lq.flow_len(Flow::Ingress(2)), 1);
        assert_eq!(
            lq.flow_lowest_priority(Flow::Ingress(3)),
            Some(Priority::Critical)
        );
        lq.retag(Flow::Ingress(2), Flow::Other);
        assert_eq!(lq.flow_len(Flow::Other), 1);
        assert_eq!(lq.flow_len(Flow::Ingress(2)), 0);
    }

    #[test]
    fn half_sent_frame_finishes_before_higher_priority() {
        let mut lq = LinkQueue::new(20);
        lq.push(q(9, 40), Priority::Normal, Flow::Own); // 3 PDUs
        let mut buf = [0u8; 64];
        assert!(lq.write_next(&mut buf, &mut send_all).is_some());
        lq.push(q(1, 10), Priority::Control, Flow::Own);
        let mut headers = Vec::new();
        while let Some(n) = lq.write_next(&mut buf, &mut send_all) {
            headers.push((buf[2], buf[4], n));
        }
        assert_eq!(headers[0].0, 1); // index 1 of frame 9
        assert_eq!(headers[1].0, 2); // index 2 of frame 9
        assert_eq!(headers[2].1, 1); // then the control frame
    }

    #[test]
    fn small_buffer_consumes_nothing() {
        let mut lq = LinkQueue::new(20);
        lq.push(q(7, 10), Priority::Normal, Flow::Own);
        let mut small = [0u8; 5];
        assert_eq!(lq.write_next(&mut small, &mut send_all), None);
        let mut buf = [0u8; 64];
        assert_eq!(lq.write_next(&mut buf, &mut send_all), Some(14));
    }

    #[test]
    fn displacement_rule() {
        assert!(may_displace(Priority::Normal, Priority::Critical));
        assert!(may_displace(Priority::Critical, Priority::Critical));
        assert!(!may_displace(Priority::Critical, Priority::Normal));
    }
}
