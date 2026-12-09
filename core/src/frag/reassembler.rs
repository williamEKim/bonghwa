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
#[derive(Debug, Clone)]
pub struct Reassembler {
    max_write_len: usize,
    current: Option<InProgress>,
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

    /// When the reassembly in progress times out, if any.
    pub fn deadline(&self) -> Option<Instant> {
        self.current
            .as_ref()
            .map(|c| c.started.saturating_add_millis(REASSEMBLY_TIMEOUT_MS))
    }

    /// Discards the reassembly in progress if it has timed out. Returns true
    /// if something was discarded.
    pub fn expire(&mut self, now: Instant) -> bool {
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

    /// Processes one received PDU.
    pub fn push(&mut self, now: Instant, pdu: &[u8]) -> Result<Push, ReassemblyError> {
        self.expire(now);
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
