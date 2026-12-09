//! Frame header (27 bytes).
//!
//! ```text
//! off size field
//!  0   1   version        == 1
//!  1   1   flags          low nibble critical, high nibble ignorable
//!  2   1   type
//!  3   1   ttl            not covered by the signature
//!  4   8   message_id     not all-zero
//! 12   8   sender_key_id  not all-zero
//! 20   4   timestamp      u32 Unix seconds
//! 24   1   signature_len  0 or 64
//! 25   2   payload_len    <= 192 and <= per-type maximum
//! ```

use crate::error::{DecodeError, Field};
use crate::ids::{KeyId, MessageId};
use crate::limits::{MAX_PAYLOAD_LEN, PROTOCOL_VERSION, SIGNATURE_LEN};
use crate::wire::reader::Reader;

/// Flag: a 32-byte public key follows the header. Critical.
pub const FLAG_KEY_INCLUDED: u8 = 0x01;
/// Flag: originator asks for responder ACKs. Ignorable.
pub const FLAG_ACK_REQUESTED: u8 = 0x10;
/// Critical flag bits: a receiver that does not understand a set bit drops the frame.
pub const CRITICAL_FLAGS_MASK: u8 = 0x0F;
/// Ignorable flag bits: unknown ones are ignored and preserved.
pub const IGNORABLE_FLAGS_MASK: u8 = 0xF0;
/// Critical flags understood by v1.
pub const KNOWN_CRITICAL_FLAGS: u8 = FLAG_KEY_INCLUDED;

/// Message types of protocol v1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum MessageType {
    /// Link setup. Link-local.
    Hello = 0x01,
    /// Distress beacon.
    Sos = 0x02,
    /// Sender withdraws an SOS incident.
    SosCancel = 0x03,
    /// Structured short message.
    Status = 0x04,
    /// Acknowledgment (HEARD is link-local, RESPONDER is relayed).
    Ack = 0x05,
}

impl MessageType {
    /// Parses a type byte. Unknown, reserved, and experimental values are `None`.
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0x01 => Some(Self::Hello),
            0x02 => Some(Self::Sos),
            0x03 => Some(Self::SosCancel),
            0x04 => Some(Self::Status),
            0x05 => Some(Self::Ack),
            _ => None,
        }
    }

    /// Largest valid payload of this type.
    pub const fn max_payload_len(self) -> usize {
        match self {
            Self::Hello => 8,
            Self::Sos => 25,
            Self::SosCancel => 9,
            Self::Status => 134,
            Self::Ack => 19,
        }
    }

    /// Stable lowercase name used in test vectors.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Hello => "hello",
            Self::Sos => "sos",
            Self::SosCancel => "sos_cancel",
            Self::Status => "status",
            Self::Ack => "ack",
        }
    }
}

/// A decoded, validated frame header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    /// Raw flags byte. Unknown critical bits are rejected at decode.
    pub flags: u8,
    /// Message type.
    pub msg_type: MessageType,
    /// Remaining relay hops.
    pub ttl: u8,
    /// Random per origination.
    pub message_id: MessageId,
    /// Sender key id.
    pub sender_key_id: KeyId,
    /// Unix seconds at origination, sender's clock.
    pub timestamp: u32,
    /// 0 or 64.
    pub signature_len: u8,
    /// Payload length.
    pub payload_len: u16,
}

impl Header {
    /// True if `KEY_INCLUDED` is set.
    pub const fn key_included(&self) -> bool {
        self.flags & FLAG_KEY_INCLUDED != 0
    }

    /// Validates fields that do not depend on the payload. Fields are checked
    /// in wire order, so the first invalid field determines the error.
    pub fn validate(&self) -> Result<(), DecodeError> {
        let unknown_critical = self.flags & CRITICAL_FLAGS_MASK & !KNOWN_CRITICAL_FLAGS;
        if unknown_critical != 0 {
            return Err(DecodeError::UnknownCriticalFlags(self.flags));
        }
        if self.msg_type == MessageType::Hello && self.ttl != 0 {
            return Err(DecodeError::TtlNotZero);
        }
        if self.message_id.is_zero() {
            return Err(DecodeError::ZeroId(Field::MessageId));
        }
        if self.sender_key_id.is_zero() {
            return Err(DecodeError::ZeroId(Field::SenderKeyId));
        }
        let sig = usize::from(self.signature_len);
        if sig != 0 && sig != SIGNATURE_LEN {
            return Err(DecodeError::InvalidSignatureLen(self.signature_len));
        }
        let payload = usize::from(self.payload_len);
        if payload > MAX_PAYLOAD_LEN || payload > self.msg_type.max_payload_len() {
            return Err(DecodeError::PayloadTooLong);
        }
        Ok(())
    }

    pub(crate) fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let version = r.u8()?;
        if version != PROTOCOL_VERSION {
            return Err(DecodeError::UnsupportedVersion(version));
        }
        let flags = r.u8()?;
        // Check critical flags before the type so that a future critical
        // extension is reported as such even with an unknown type.
        let unknown_critical = flags & CRITICAL_FLAGS_MASK & !KNOWN_CRITICAL_FLAGS;
        if unknown_critical != 0 {
            return Err(DecodeError::UnknownCriticalFlags(flags));
        }
        let type_byte = r.u8()?;
        let msg_type =
            MessageType::from_u8(type_byte).ok_or(DecodeError::UnknownType(type_byte))?;
        let header = Header {
            flags,
            msg_type,
            ttl: r.u8()?,
            message_id: MessageId(r.array()?),
            sender_key_id: KeyId(r.array()?),
            timestamp: r.u32()?,
            signature_len: r.u8()?,
            payload_len: r.u16()?,
        };
        header.validate()?;
        Ok(header)
    }

    pub(crate) fn encode_into(&self, out: &mut Vec<u8>) {
        out.push(PROTOCOL_VERSION);
        out.push(self.flags);
        out.push(self.msg_type as u8);
        out.push(self.ttl);
        out.extend_from_slice(&self.message_id.0);
        out.extend_from_slice(&self.sender_key_id.0);
        out.extend_from_slice(&self.timestamp.to_be_bytes());
        out.push(self.signature_len);
        out.extend_from_slice(&self.payload_len.to_be_bytes());
    }
}
