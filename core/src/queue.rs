//! Per-link outbound queue with priority classes.
//!
//! Frames are stored once (`Arc<[u8]>`) and shared by every link queue they
//! are sent on. The platform pulls PDUs with `Node::poll_transmit`.

use std::collections::VecDeque;
use std::sync::Arc;

use crate::frag::Fragmenter;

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

/// Outbound queue of one link.
#[derive(Debug, Clone)]
pub struct LinkQueue {
    classes: [VecDeque<Arc<[u8]>>; 4],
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

    fn class(&self, p: Priority) -> &VecDeque<Arc<[u8]>> {
        &self.classes[p as usize]
    }

    fn class_mut(&mut self, p: Priority) -> &mut VecDeque<Arc<[u8]>> {
        &mut self.classes[p as usize]
    }

    /// Frames waiting (not counting the one being fragmented).
    pub fn len(&self) -> usize {
        self.classes.iter().map(VecDeque::len).sum()
    }

    /// True if nothing is waiting.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// True if nothing is waiting and no frame is half sent.
    pub fn is_idle(&self) -> bool {
        self.is_empty() && self.current.as_ref().is_none_or(Fragmenter::is_done)
    }

    /// The least important class that has a waiting frame.
    pub fn lowest_priority(&self) -> Option<Priority> {
        CLASSES
            .iter()
            .rev()
            .copied()
            .find(|p| !self.class(*p).is_empty())
    }

    /// Drops the oldest waiting frame of class `p`.
    pub fn drop_oldest(&mut self, p: Priority) -> bool {
        self.class_mut(p).pop_front().is_some()
    }

    /// Appends a frame. Capacity is enforced by the node.
    pub fn push(&mut self, frame: Arc<[u8]>, p: Priority) {
        self.class_mut(p).push_back(frame);
    }

    /// Writes the next PDU into `buf`. Returns `None` if nothing is waiting
    /// or `buf` is smaller than the next PDU (nothing is consumed then).
    pub fn write_next(&mut self, buf: &mut [u8]) -> Option<usize> {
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
            let frame = CLASSES
                .iter()
                .find_map(|p| self.classes[*p as usize].pop_front())?;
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

    fn frame(tag: u8, len: usize) -> Arc<[u8]> {
        Arc::from(vec![tag; len])
    }

    fn drain(q: &mut LinkQueue) -> Vec<Vec<u8>> {
        let mut r = Reassembler::new(20).unwrap();
        let mut buf = [0u8; 512];
        let mut out = Vec::new();
        while let Some(n) = q.write_next(&mut buf) {
            if let Push::Complete(f) = r.push(Instant::from_millis(0), &buf[..n]).unwrap() {
                out.push(f);
            }
        }
        out
    }

    #[test]
    fn priority_order_and_fifo_within_class() {
        let mut q = LinkQueue::new(20);
        q.push(frame(4, 10), Priority::Normal);
        q.push(frame(2, 10), Priority::Critical);
        q.push(frame(3, 10), Priority::Ack);
        q.push(frame(1, 10), Priority::Control);
        q.push(frame(5, 10), Priority::Critical);
        let tags: Vec<u8> = drain(&mut q).iter().map(|f| f[0]).collect();
        assert_eq!(tags, [1, 2, 5, 3, 4]);
        assert!(q.is_idle());
    }

    #[test]
    fn half_sent_frame_finishes_before_higher_priority() {
        let mut q = LinkQueue::new(20);
        q.push(frame(9, 40), Priority::Normal); // 3 PDUs
        let mut buf = [0u8; 64];
        assert!(q.write_next(&mut buf).is_some());
        q.push(frame(1, 10), Priority::Control);
        let tags: Vec<u8> = drain_from_middle(&mut q);
        assert_eq!(tags, [1]);
    }

    fn drain_from_middle(q: &mut LinkQueue) -> Vec<u8> {
        // The first fragment of frame 9 was already taken; finish it, then
        // the control frame must follow.
        let mut buf = [0u8; 64];
        let mut headers = Vec::new();
        while let Some(n) = q.write_next(&mut buf) {
            headers.push((buf[2], buf[3], buf[4], n));
        }
        assert_eq!(headers[0].0, 1); // index 1 of frame 9
        assert_eq!(headers[1].0, 2); // index 2 of frame 9
        vec![headers[2].2]
    }

    #[test]
    fn small_buffer_consumes_nothing() {
        let mut q = LinkQueue::new(20);
        q.push(frame(7, 10), Priority::Normal);
        let mut small = [0u8; 5];
        assert_eq!(q.write_next(&mut small), None);
        let mut buf = [0u8; 64];
        assert_eq!(q.write_next(&mut buf), Some(14));
    }

    #[test]
    fn displacement_rule() {
        assert!(may_displace(Priority::Normal, Priority::Critical));
        assert!(may_displace(Priority::Critical, Priority::Critical));
        assert!(!may_displace(Priority::Critical, Priority::Normal));
        let mut q = LinkQueue::new(20);
        q.push(frame(1, 4), Priority::Critical);
        q.push(frame(2, 4), Priority::Normal);
        assert_eq!(q.lowest_priority(), Some(Priority::Normal));
        assert!(q.drop_oldest(Priority::Normal));
        assert_eq!(q.lowest_priority(), Some(Priority::Critical));
    }
}
