//! Splits one frame into link PDUs for a given link write length.

use crate::error::FragError;
use crate::limits::{
    LINK_HEADER_LEN, MAX_FRAGMENTS, MAX_FRAME_LEN, MAX_LINK_WRITE_LEN, MIN_LINK_WRITE_LEN,
};
use crate::wire::link::LinkHeader;

/// Applies the link write length rules: below `MIN_LINK_WRITE_LEN` is an
/// error, above `MAX_LINK_WRITE_LEN` is clamped.
pub fn effective_write_len(max_write_len: usize) -> Result<usize, FragError> {
    if max_write_len < MIN_LINK_WRITE_LEN {
        return Err(FragError::LinkWriteLenTooSmall);
    }
    Ok(max_write_len.min(MAX_LINK_WRITE_LEN))
}

/// Produces the PDUs of one frame, one at a time, into caller buffers.
///
/// Generic over the frame storage so that a frame shared between several
/// link queues (for example `Rc<[u8]>`) is not copied.
#[derive(Debug, Clone)]
pub struct Fragmenter<B> {
    frame: B,
    frag_id: u8,
    chunk_len: usize,
    frag_count: u8,
    next_index: u8,
}

impl<B: AsRef<[u8]>> Fragmenter<B> {
    /// Prepares fragmentation of `frame` with the given `frag_id` for a link
    /// with the given `max_write_len`.
    pub fn new(frame: B, frag_id: u8, max_write_len: usize) -> Result<Self, FragError> {
        let write_len = effective_write_len(max_write_len)?;
        let len = frame.as_ref().len();
        if len == 0 {
            return Err(FragError::EmptyFrame);
        }
        if len > MAX_FRAME_LEN {
            return Err(FragError::FrameTooLong);
        }
        let chunk_len = write_len
            .checked_sub(LINK_HEADER_LEN)
            .ok_or(FragError::LinkWriteLenTooSmall)?;
        let full = len
            .checked_div(chunk_len)
            .ok_or(FragError::LinkWriteLenTooSmall)?;
        let partial = len
            .checked_rem(chunk_len)
            .ok_or(FragError::LinkWriteLenTooSmall)?;
        let count = full
            .checked_add(usize::from(partial != 0))
            .ok_or(FragError::FrameTooLong)?;
        if count > MAX_FRAGMENTS {
            return Err(FragError::FrameTooLong);
        }
        let frag_count = u8::try_from(count).map_err(|_| FragError::FrameTooLong)?;
        Ok(Self {
            frame,
            frag_id,
            chunk_len,
            frag_count,
            next_index: 0,
        })
    }

    /// Number of PDUs this frame needs.
    pub fn frag_count(&self) -> u8 {
        self.frag_count
    }

    /// True once every PDU has been written.
    pub fn is_done(&self) -> bool {
        self.next_index >= self.frag_count
    }

    /// Length of the next PDU, or `None` if done.
    pub fn next_pdu_len(&self) -> Option<usize> {
        self.next_range()
            .map(|(start, end)| LINK_HEADER_LEN.saturating_add(end.saturating_sub(start)))
    }

    /// Writes the next PDU into `buf` and returns its length, or `Ok(None)`
    /// if all PDUs were written. `buf` must hold at least `next_pdu_len()`
    /// bytes; otherwise nothing is consumed.
    pub fn write_next(&mut self, buf: &mut [u8]) -> Result<Option<usize>, FragError> {
        let Some((start, end)) = self.next_range() else {
            return Ok(None);
        };
        let data = self
            .frame
            .as_ref()
            .get(start..end)
            .ok_or(FragError::FrameTooLong)?;
        let pdu_len = LINK_HEADER_LEN
            .checked_add(data.len())
            .ok_or(FragError::FrameTooLong)?;
        let out = buf.get_mut(..pdu_len).ok_or(FragError::BufferTooSmall)?;
        let (head, body) = out.split_at_mut(LINK_HEADER_LEN);
        let header = LinkHeader {
            frag_id: self.frag_id,
            frag_index: self.next_index,
            frag_count: self.frag_count,
        };
        head.copy_from_slice(&header.encode());
        body.copy_from_slice(data);
        self.next_index = self.next_index.saturating_add(1);
        Ok(Some(pdu_len))
    }

    fn next_range(&self) -> Option<(usize, usize)> {
        if self.is_done() {
            return None;
        }
        let len = self.frame.as_ref().len();
        let start = usize::from(self.next_index).checked_mul(self.chunk_len)?;
        let end = start.checked_add(self.chunk_len)?.min(len);
        (start < end).then_some((start, end))
    }
}

/// Convenience: all PDUs of `frame` as separate vectors.
pub fn fragment(
    frame: &[u8],
    frag_id: u8,
    max_write_len: usize,
) -> Result<Vec<Vec<u8>>, FragError> {
    let mut f = Fragmenter::new(frame, frag_id, max_write_len)?;
    let mut pdus = Vec::with_capacity(usize::from(f.frag_count()));
    let mut buf = [0u8; MAX_LINK_WRITE_LEN];
    while let Some(n) = f.write_next(&mut buf)? {
        let pdu = buf.get(..n).ok_or(FragError::BufferTooSmall)?;
        pdus.push(pdu.to_vec());
    }
    Ok(pdus)
}
