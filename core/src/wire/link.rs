//! Link PDU: one GATT write or notification carrying one frame fragment.
//!
//! ```text
//! link_kind u8 | frag_id u8 | frag_index u8 | frag_count u8 | data (>= 1 byte)
//! ```

use crate::error::DecodeError;
use crate::limits::{LINK_HEADER_LEN, MAX_FRAGMENTS};
use crate::wire::reader::Reader;

/// `link_kind` value for a mesh frame fragment. The only kind accepted in v1.
pub const LINK_KIND_MESH_FRAGMENT: u8 = 0x01;

/// Link PDU header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinkHeader {
    /// Per-link, per-direction frame counter. Wraps.
    pub frag_id: u8,
    /// 0-based fragment index.
    pub frag_index: u8,
    /// Total number of fragments of the frame.
    pub frag_count: u8,
}

/// A decoded link PDU, borrowing its data from the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinkPdu<'a> {
    /// Header fields.
    pub header: LinkHeader,
    /// Fragment data, at least one byte.
    pub data: &'a [u8],
}

impl LinkHeader {
    /// Validates the header fields.
    pub fn validate(&self) -> Result<(), DecodeError> {
        let count = usize::from(self.frag_count);
        if count == 0 || count > MAX_FRAGMENTS {
            return Err(DecodeError::InvalidFragCount(self.frag_count));
        }
        if self.frag_index >= self.frag_count {
            return Err(DecodeError::InvalidFragIndex);
        }
        Ok(())
    }

    /// Encodes the 4 header bytes.
    pub fn encode(&self) -> [u8; LINK_HEADER_LEN] {
        [
            LINK_KIND_MESH_FRAGMENT,
            self.frag_id,
            self.frag_index,
            self.frag_count,
        ]
    }
}

impl<'a> LinkPdu<'a> {
    /// Decodes and validates a link PDU. Does not check the link's
    /// `max_write_len`; the reassembler does that.
    pub fn decode(input: &'a [u8]) -> Result<Self, DecodeError> {
        if input.len() <= LINK_HEADER_LEN {
            return Err(DecodeError::PduTooShort);
        }
        let mut r = Reader::new(input);
        let kind = r.u8()?;
        if kind != LINK_KIND_MESH_FRAGMENT {
            return Err(DecodeError::UnknownLinkKind(kind));
        }
        let header = LinkHeader {
            frag_id: r.u8()?,
            frag_index: r.u8()?,
            frag_count: r.u8()?,
        };
        header.validate()?;
        let data = r.take(r.remaining())?;
        Ok(Self { header, data })
    }
}
