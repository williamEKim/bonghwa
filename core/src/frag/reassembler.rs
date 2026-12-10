//! Per-link reassembly: one buffer, strictly in order, bounded, timed.

use crate::error::{FragError, ReassemblyError};
use crate::frag::fragmenter::effective_write_len;
use crate::limits::{MAX_FRAME_LEN, REASSEMBLY_TIMEOUT_MS};
use crate::time::Instant;
use crate::wire::link::LinkPdu;

/// Result of pushing one PDU.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Push {
    /// More fragments are needed.
    Incomplete,
    /// A complete frame (not yet decoded or validated).
    Complete(Vec<u8>),
    /// Discarded: an in-sequence fragment of a frame an earlier fragment of
    /// which was dropped by the receiver's budget.
    Skipped,
}

/// Counters for diagnostics and peer scoring.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ReassemblyStats {
    /// Frames completed.
    pub frames_completed: u64,
    /// PDUs rejected with an error.
    pub pdus_rejected: u64,
    /// In-progress buffers discarded because of an error or a restart.
    pub buffers_discarded: u64,
    /// In-progress buffers discarded because of the timeout.
    pub buffers_timed_out: u64,
    /// In-sequence fragments discarded because an earlier fragment of the
    /// same frame was dropped by the receiver's budget.
    pub budget_skipped: u64,
}

/// A frame whose earlier fragment the receiver dropped for its budget. It
/// holds no buffer: only the identity of the frame and the next expected
/// fragment index.
#[derive(Debug, Clone, Copy)]
struct Skip {
    frag_id: u8,
    frag_count: u8,
    next_index: u8,
    started: Instant,
}

#[derive(Debug, Clone)]
struct InProgress {
    frag_id: u8,
    frag_count: u8,
    next_index: u8,
    started: Instant,
    buf: Vec<u8>,
}

/// Reassembles frames received on one link.
///
/// Memory is bounded by `MAX_FRAME_LEN` per instance. Any error discards the
/// reassembly in progress.
///
/// When the receiver drops a PDU of a fragmented frame for its byte budget
/// ([`Reassembler::drop_for_budget`]), the frame in progress is discarded and
/// a skip state (a few bytes, no buffer) remembers the frame: its later
/// in-sequence fragments are discarded silently ([`Push::Skipped`]) instead
/// of being reported as out-of-sequence input. The skip ends after the last
/// fragment, on any other PDU, or after `REASSEMBLY_TIMEOUT_MS`.
#[derive(Debug, Clone)]
pub struct Reassembler {
    max_write_len: usize,
    current: Option<InProgress>,
    skip: Option<Skip>,
    stats: ReassemblyStats,
}

fn bump(counter: &mut u64) {
    *counter = counter.saturating_add(1);
}

impl Reassembler {
    /// Creates a reassembler for a link with the given `max_write_len`
    /// (rejected below 20, clamped above 512).
    pub fn new(max_write_len: usize) -> Result<Self, FragError> {
        Ok(Self {
            max_write_len: effective_write_len(max_write_len)?,
            current: None,
            skip: None,
            stats: ReassemblyStats::default(),
        })
    }

    /// The effective link write length.
    pub fn max_write_len(&self) -> usize {
        self.max_write_len
    }

    /// Counters.
    pub fn stats(&self) -> ReassemblyStats {
        self.stats
    }

    /// Bytes currently buffered (always `<= MAX_FRAME_LEN`).
    pub fn buffered_len(&self) -> usize {
        self.current.as_ref().map_or(0, |c| c.buf.len())
    }

    /// When the reassembly in progress times out, if any. The skip state is
    /// not included: it holds no memory and is cleared lazily by `expire`.
    pub fn deadline(&self) -> Option<Instant> {
        self.current
            .as_ref()
            .map(|c| c.started.saturating_add_millis(REASSEMBLY_TIMEOUT_MS))
    }

    /// Discards the reassembly in progress (and the skip state) if it has
    /// timed out. Returns true if a buffer was discarded.
    pub fn expire(&mut self, now: Instant) -> bool {
        if self
            .skip
            .is_some_and(|s| now.saturating_millis_since(s.started) >= REASSEMBLY_TIMEOUT_MS)
        {
            self.skip = None;
        }
        let timed_out = self
            .current
            .as_ref()
            .is_some_and(|c| now.saturating_millis_since(c.started) >= REASSEMBLY_TIMEOUT_MS);
        if timed_out {
            self.current = None;
            bump(&mut self.stats.buffers_timed_out);
        }
        timed_out
    }

    /// Records that the receiver dropped `pdu` for its budget instead of
    /// pushing it. The frame in progress is discarded and, if `pdu` belongs
    /// to a fragmented frame, its later in-sequence fragments are skipped.
    /// A PDU that does not decode, or that does not continue the frame in
    /// progress or being skipped, changes nothing.
    pub fn drop_for_budget(&mut self, now: Instant, pdu: &[u8]) {
        self.expire(now);
        let Ok(LinkPdu { header, .. }) = LinkPdu::decode(pdu) else {
            return;
        };
        if header.frag_count <= 1 {
            return;
        }
        if header.frag_index == 0 {
            if self.current.take().is_some() {
                bump(&mut self.stats.buffers_discarded);
            }
            self.skip = Some(Skip {
                frag_id: header.frag_id,
                frag_count: header.frag_count,
                // Advanced past this PDU (index 0) below.
                next_index: 0,
                started: now,
            });
        } else if let Some(cur) = self.current.as_ref().filter(|c| {
            c.frag_id == header.frag_id
                && c.frag_count == header.frag_count
                && c.next_index == header.frag_index
        }) {
            let started = cur.started;
            self.current = None;
            bump(&mut self.stats.buffers_discarded);
            self.skip = Some(Skip {
                frag_id: header.frag_id,
                frag_count: header.frag_count,
                // Advanced past this PDU below.
                next_index: header.frag_index,
                started,
            });
        } else if self.skip.is_none_or(|s| {
            s.frag_id != header.frag_id
                || s.frag_count != header.frag_count
                || s.next_index != header.frag_index
        }) {
            return;
        }
        self.advance_skip();
    }

    /// Moves the skip state past one fragment; clears it after the last.
    fn advance_skip(&mut self) {
        if let Some(s) = self.skip.as_mut() {
            s.next_index = s.next_index.saturating_add(1);
            if s.next_index >= s.frag_count {
                self.skip = None;
            }
        }
    }

    /// Processes one received PDU.
    pub fn push(&mut self, now: Instant, pdu: &[u8]) -> Result<Push, ReassemblyError> {
        self.expire(now);
        if let Some(s) = self.skip.take() {
            let matches = pdu.len() <= self.max_write_len
                && LinkPdu::decode(pdu).is_ok_and(|p| {
                    p.header.frag_index > 0
                        && p.header.frag_id == s.frag_id
                        && p.header.frag_count == s.frag_count
                        && p.header.frag_index == s.next_index
                });
            if matches {
                self.skip = Some(s);
                self.advance_skip();
                bump(&mut self.stats.budget_skipped);
                return Ok(Push::Skipped);
            }
        }
        let result = self.push_inner(now, pdu);
        if result.is_err() {
            bump(&mut self.stats.pdus_rejected);
            if self.current.take().is_some() {
                bump(&mut self.stats.buffers_discarded);
            }
        }
        result
    }

    fn push_inner(&mut self, now: Instant, pdu: &[u8]) -> Result<Push, ReassemblyError> {
        if pdu.len() > self.max_write_len {
            return Err(ReassemblyError::PduTooLong);
        }
        let LinkPdu { header, data } = LinkPdu::decode(pdu)?;

        if header.frag_index == 0 {
            if self.current.take().is_some() {
                bump(&mut self.stats.buffers_discarded);
            }
            if data.len() > MAX_FRAME_LEN {
                return Err(ReassemblyError::FrameTooLong);
            }
            if header.frag_count == 1 {
                bump(&mut self.stats.frames_completed);
                return Ok(Push::Complete(data.to_vec()));
            }
            let mut buf = Vec::with_capacity(MAX_FRAME_LEN);
            buf.extend_from_slice(data);
            self.current = Some(InProgress {
                frag_id: header.frag_id,
                frag_count: header.frag_count,
                next_index: 1,
                started: now,
                buf,
            });
            return Ok(Push::Incomplete);
        }

        let cur = self
            .current
            .as_mut()
            .ok_or(ReassemblyError::UnexpectedFragment)?;
        if cur.frag_id != header.frag_id
            || cur.frag_count != header.frag_count
            || cur.next_index != header.frag_index
        {
            return Err(ReassemblyError::UnexpectedFragment);
        }
        let new_len = cur
            .buf
            .len()
            .checked_add(data.len())
            .ok_or(ReassemblyError::FrameTooLong)?;
        if new_len > MAX_FRAME_LEN {
            return Err(ReassemblyError::FrameTooLong);
        }
        cur.buf.extend_from_slice(data);
        cur.next_index = cur
            .next_index
            .checked_add(1)
            .ok_or(ReassemblyError::UnexpectedFragment)?;
        if cur.next_index < cur.frag_count {
            return Ok(Push::Incomplete);
        }
        let done = self
            .current
            .take()
            .ok_or(ReassemblyError::UnexpectedFragment)?;
        bump(&mut self.stats.frames_completed);
        Ok(Push::Complete(done.buf))
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]
mod tests {
    use super::*;
    use crate::frag::fragment;

    const T0: Instant = Instant::from_millis(1_000);

    fn frame(len: usize, seed: u8) -> Vec<u8> {
        (0..len)
            .map(|i| u8::try_from(i % 251).unwrap().wrapping_add(seed))
            .collect()
    }

    fn pdus(len: usize, id: u8) -> Vec<Vec<u8>> {
        let p = fragment(&frame(len, id), id, 20).unwrap();
        assert!(p.len() >= 4);
        p
    }

    #[test]
    fn middle_fragment_dropped_skips_rest_then_next_frame_reassembles() {
        let a = pdus(100, 1);
        let mut r = Reassembler::new(20).unwrap();
        assert_eq!(r.push(T0, &a[0]), Ok(Push::Incomplete));
        r.drop_for_budget(T0, &a[1]);
        assert_eq!(r.buffered_len(), 0);
        for p in &a[2..] {
            assert_eq!(r.push(T0, p), Ok(Push::Skipped));
        }
        assert_eq!(
            r.stats().budget_skipped,
            u64::try_from(a.len() - 2).unwrap()
        );
        let b = pdus(100, 2);
        let mut out = None;
        for p in &b {
            if let Push::Complete(f) = r.push(T0, p).unwrap() {
                out = Some(f);
            }
        }
        assert_eq!(out, Some(frame(100, 2)));
    }

    #[test]
    fn first_fragment_dropped_skips_rest() {
        let a = pdus(100, 3);
        let mut r = Reassembler::new(20).unwrap();
        r.drop_for_budget(T0, &a[0]);
        for p in &a[1..] {
            assert_eq!(r.push(T0, p), Ok(Push::Skipped));
        }
        assert_eq!(r.push(T0, &a[1]), Err(ReassemblyError::UnexpectedFragment));
    }

    #[test]
    fn out_of_sequence_after_skip_still_errors() {
        let a = pdus(100, 4);
        let mut r = Reassembler::new(20).unwrap();
        r.drop_for_budget(T0, &a[0]);
        // Wrong index.
        assert_eq!(r.push(T0, &a[2]), Err(ReassemblyError::UnexpectedFragment));
        // The failed push cleared the skip, so even the right one now errors.
        assert_eq!(r.push(T0, &a[1]), Err(ReassemblyError::UnexpectedFragment));
        // Different frag_id.
        let b = pdus(100, 5);
        r.drop_for_budget(T0, &a[0]);
        assert_eq!(r.push(T0, &b[1]), Err(ReassemblyError::UnexpectedFragment));
    }

    #[test]
    fn skip_expires_after_timeout() {
        let a = pdus(100, 6);
        let mut r = Reassembler::new(20).unwrap();
        r.drop_for_budget(T0, &a[0]);
        let late = T0.saturating_add_millis(REASSEMBLY_TIMEOUT_MS);
        assert_eq!(
            r.push(late, &a[1]),
            Err(ReassemblyError::UnexpectedFragment)
        );
        r.drop_for_budget(T0, &a[0]);
        let just = T0.saturating_add_millis(REASSEMBLY_TIMEOUT_MS - 1);
        assert_eq!(r.push(just, &a[1]), Ok(Push::Skipped));
    }

    #[test]
    fn dropping_last_fragment_discards_buffer_and_leaves_no_skip() {
        let a = pdus(100, 7);
        let mut r = Reassembler::new(20).unwrap();
        for p in &a[..a.len() - 1] {
            assert_eq!(r.push(T0, p), Ok(Push::Incomplete));
        }
        r.drop_for_budget(T0, &a[a.len() - 1]);
        assert_eq!(r.buffered_len(), 0);
        assert!(r.skip.is_none());
        assert_eq!(r.stats().buffers_discarded, 1);
        assert_eq!(r.push(T0, &a[1]), Err(ReassemblyError::UnexpectedFragment));
    }

    #[test]
    fn drop_of_unrelated_or_garbage_pdu_changes_nothing() {
        let a = pdus(100, 8);
        let mut r = Reassembler::new(20).unwrap();
        assert_eq!(r.push(T0, &a[0]), Ok(Push::Incomplete));
        r.drop_for_budget(T0, &a[2]);
        r.drop_for_budget(T0, &[0xff]);
        assert!(r.skip.is_none());
        assert_eq!(r.push(T0, &a[1]), Ok(Push::Incomplete));
    }
}
