//! Frame codec.
//!
//! ```text
//! header (27) | public_key (0 or 32) | payload (payload_len) | signature (0 or 64)
//! ```

use crate::error::{DecodeError, EncodeError};
use crate::ids::{KeyId, MessageId, PublicKey};
use crate::limits::{MAX_FRAME_LEN, SIGNED_REGION_DOMAIN};
use crate::wire::header::{
    CRITICAL_FLAGS_MASK, FLAG_ACK_REQUESTED, FLAG_KEY_INCLUDED, Header, MessageType,
};
use crate::wire::payload::Payload;
use crate::wire::reader::Reader;

/// Byte offset of `type` in an encoded frame. The node reads it before
/// decoding to charge the right per-link frame budget.
pub const TYPE_OFFSET: usize = 2;

/// Byte offset of `ttl` in an encoded frame. Relays rewrite only this byte.
pub const TTL_OFFSET: usize = 3;

/// A decoded, validated frame.
///
/// Derived header fields (`KEY_INCLUDED`, `type`, `signature_len`,
/// `payload_len`) are not stored; they follow from the other fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    /// Ignorable flag bits (high nibble). Preserved when relaying.
    pub ignorable_flags: u8,
    /// Remaining relay hops.
    pub ttl: u8,
    /// Random per origination. Not all-zero.
    pub message_id: MessageId,
    /// Sender key id. Not all-zero; equals the derived id when a key is present.
    pub sender_key_id: KeyId,
    /// Unix seconds at origination, sender's clock.
    pub timestamp: u32,
    /// Sender public key, if included.
    pub public_key: Option<PublicKey>,
    /// Payload.
    pub payload: Payload,
    /// Signature bytes: empty or 64 bytes. Not interpreted by the codec.
    pub signature: Vec<u8>,
}

impl Frame {
    /// The message type.
    pub const fn msg_type(&self) -> MessageType {
        self.payload.msg_type()
    }

    /// The flags byte as encoded.
    pub fn flags(&self) -> u8 {
        let key = if self.public_key.is_some() {
            FLAG_KEY_INCLUDED
        } else {
            0
        };
        self.ignorable_flags | key
    }

    /// True if the originator set `ACK_REQUESTED`.
    pub fn ack_requested(&self) -> bool {
        self.ignorable_flags & FLAG_ACK_REQUESTED != 0
    }

    /// Decodes and validates a complete frame. `input` must be exactly one
    /// frame.
    pub fn decode(input: &[u8]) -> Result<Self, DecodeError> {
        if input.len() > MAX_FRAME_LEN {
            return Err(DecodeError::LengthMismatch);
        }
        let mut r = Reader::new(input);
        let header = Header::decode(&mut r)?;
        let public_key = if header.key_included() {
            Some(PublicKey(r.array()?))
        } else {
            None
        };
        let payload_bytes = r.take(usize::from(header.payload_len))?;
        let signature = r.take(usize::from(header.signature_len))?.to_vec();
        r.finish()?;

        let payload = Payload::decode(header.msg_type, payload_bytes)?;
        if payload.requires_public_key() && public_key.is_none() {
            return Err(DecodeError::MissingPublicKey);
        }
        if let Some(key) = &public_key
            && KeyId::from_public_key(key) != header.sender_key_id
        {
            return Err(DecodeError::KeyIdMismatch);
        }
        if payload.is_link_local() && header.ttl != 0 {
            return Err(DecodeError::TtlNotZero);
        }

        Ok(Frame {
            ignorable_flags: header.flags & !CRITICAL_FLAGS_MASK,
            ttl: header.ttl,
            message_id: header.message_id,
            sender_key_id: header.sender_key_id,
            timestamp: header.timestamp,
            public_key,
            payload,
            signature,
        })
    }

    /// Encodes the frame. Fails if the result would not decode, so the
    /// encoder can never emit a frame that receivers reject.
    pub fn encode(&self) -> Result<Vec<u8>, EncodeError> {
        if self.ignorable_flags & CRITICAL_FLAGS_MASK != 0 {
            return Err(DecodeError::UnknownCriticalFlags(self.ignorable_flags).into());
        }
        let payload = self.payload.encode()?;
        let payload_len = u16::try_from(payload.len()).map_err(|_| DecodeError::PayloadTooLong)?;
        let signature_len = u8::try_from(self.signature.len())
            .map_err(|_| DecodeError::InvalidSignatureLen(u8::MAX))?;
        let header = Header {
            flags: self.flags(),
            msg_type: self.msg_type(),
            ttl: self.ttl,
            message_id: self.message_id,
            sender_key_id: self.sender_key_id,
            timestamp: self.timestamp,
            signature_len,
            payload_len,
        };
        header.validate()?;

        let mut out = Vec::with_capacity(MAX_FRAME_LEN);
        header.encode_into(&mut out);
        if let Some(key) = &self.public_key {
            out.extend_from_slice(&key.0);
        }
        out.extend_from_slice(&payload);
        out.extend_from_slice(&self.signature);

        Frame::decode(&out)?;
        Ok(out)
    }
}

/// Computes the signed region of an encoded frame:
///
/// ```text
/// "bonghwa/v1/frame" || header with ttl = 0 || public_key || payload
/// ```
///
/// The frame is fully validated first.
pub fn signed_region(frame: &[u8]) -> Result<Vec<u8>, DecodeError> {
    let decoded = Frame::decode(frame)?;
    let body_len = frame
        .len()
        .checked_sub(decoded.signature.len())
        .ok_or(DecodeError::LengthMismatch)?;
    let body = frame.get(..body_len).ok_or(DecodeError::LengthMismatch)?;

    let mut out = Vec::with_capacity(SIGNED_REGION_DOMAIN.len().saturating_add(body_len));
    out.extend_from_slice(SIGNED_REGION_DOMAIN);
    out.extend_from_slice(body);
    let ttl_pos = SIGNED_REGION_DOMAIN
        .len()
        .checked_add(TTL_OFFSET)
        .ok_or(DecodeError::LengthMismatch)?;
    let ttl = out.get_mut(ttl_pos).ok_or(DecodeError::Truncated)?;
    *ttl = 0;
    Ok(out)
}
