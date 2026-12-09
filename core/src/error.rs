//! Error types. Every rejection has a stable machine-readable code used by the
//! test vectors in `spec/test-vectors/`.

use core::fmt;

/// The field a validation error refers to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Field {
    /// Header `message_id`.
    MessageId,
    /// Header `sender_key_id`.
    SenderKeyId,
    /// SOS or SOS_CANCEL `incident_id`.
    IncidentId,
    /// ACK `ref_sender_key_id`.
    RefSenderKeyId,
    /// ACK `ref_message_id`.
    RefMessageId,
    /// SOS or STATUS `opt` byte.
    Opt,
    /// SOS `battery`.
    Battery,
    /// Location `lat_e7`.
    Latitude,
    /// Location `lon_e7`.
    Longitude,
    /// ACK `ack_kind`.
    AckKind,
    /// HELLO `proto_min` / `proto_max`.
    ProtoVersion,
    /// HELLO `max_frame_len`.
    MaxFrameLen,
    /// HELLO `reserved`.
    HelloReserved,
    /// STATUS `text_len`.
    TextLen,
}

impl Field {
    /// Stable name used in test vectors.
    pub const fn name(self) -> &'static str {
        match self {
            Field::MessageId => "message_id",
            Field::SenderKeyId => "sender_key_id",
            Field::IncidentId => "incident_id",
            Field::RefSenderKeyId => "ref_sender_key_id",
            Field::RefMessageId => "ref_message_id",
            Field::Opt => "opt",
            Field::Battery => "battery",
            Field::Latitude => "lat_e7",
            Field::Longitude => "lon_e7",
            Field::AckKind => "ack_kind",
            Field::ProtoVersion => "proto_version",
            Field::MaxFrameLen => "max_frame_len",
            Field::HelloReserved => "hello_reserved",
            Field::TextLen => "text_len",
        }
    }
}

/// Why an input was rejected by a decoder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum DecodeError {
    /// The input ended before a required field.
    Truncated,
    /// Bytes remained after the last field, or a declared length does not
    /// match the actual layout.
    LengthMismatch,
    /// `version` is not 1.
    UnsupportedVersion(u8),
    /// A critical flag bit that this version does not understand is set.
    UnknownCriticalFlags(u8),
    /// Unknown or reserved message type.
    UnknownType(u8),
    /// A link-local frame (HELLO, ACK/HEARD) has a non-zero TTL.
    TtlNotZero,
    /// An identifier that must not be all-zero is all-zero.
    ZeroId(Field),
    /// `signature_len` is not 0 or 64.
    InvalidSignatureLen(u8),
    /// `payload_len` exceeds the global or per-type maximum.
    PayloadTooLong,
    /// The message type requires a public key and `KEY_INCLUDED` is not set.
    MissingPublicKey,
    /// `sender_key_id` does not match the included public key.
    KeyIdMismatch,
    /// A reserved bit or byte is non-zero.
    ReservedBitsSet(Field),
    /// A numeric field is outside its allowed range, or a strict enum has an
    /// unknown value.
    OutOfRange(Field),
    /// STATUS text is not valid UTF-8 or contains a forbidden character.
    InvalidText,
    /// A link PDU is shorter than header plus one data byte.
    PduTooShort,
    /// Unknown `link_kind`.
    UnknownLinkKind(u8),
    /// `frag_count` is 0 or above `MAX_FRAGMENTS`.
    InvalidFragCount(u8),
    /// `frag_index >= frag_count`.
    InvalidFragIndex,
}

impl DecodeError {
    /// Stable error code used in test vectors.
    pub const fn code(&self) -> &'static str {
        match self {
            DecodeError::Truncated => "truncated",
            DecodeError::LengthMismatch => "length_mismatch",
            DecodeError::UnsupportedVersion(_) => "unsupported_version",
            DecodeError::UnknownCriticalFlags(_) => "unknown_critical_flags",
            DecodeError::UnknownType(_) => "unknown_type",
            DecodeError::TtlNotZero => "ttl_not_zero",
            DecodeError::ZeroId(_) => "zero_id",
            DecodeError::InvalidSignatureLen(_) => "invalid_signature_len",
            DecodeError::PayloadTooLong => "payload_too_long",
            DecodeError::MissingPublicKey => "missing_public_key",
            DecodeError::KeyIdMismatch => "key_id_mismatch",
            DecodeError::ReservedBitsSet(_) => "reserved_bits_set",
            DecodeError::OutOfRange(_) => "out_of_range",
            DecodeError::InvalidText => "invalid_text",
            DecodeError::PduTooShort => "pdu_too_short",
            DecodeError::UnknownLinkKind(_) => "unknown_link_kind",
            DecodeError::InvalidFragCount(_) => "invalid_frag_count",
            DecodeError::InvalidFragIndex => "invalid_frag_index",
        }
    }

    /// The field the error refers to, if any.
    pub const fn field(&self) -> Option<Field> {
        match self {
            DecodeError::ZeroId(f)
            | DecodeError::ReservedBitsSet(f)
            | DecodeError::OutOfRange(f) => Some(*f),
            _ => None,
        }
    }
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())?;
        if let Some(field) = self.field() {
            write!(f, " ({})", field.name())?;
        }
        Ok(())
    }
}

impl std::error::Error for DecodeError {}

/// Why a value could not be encoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum EncodeError {
    /// The value would encode to bytes that the decoder rejects.
    Invalid(DecodeError),
}

impl fmt::Display for EncodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            EncodeError::Invalid(e) => write!(f, "invalid value: {e}"),
        }
    }
}

impl std::error::Error for EncodeError {}

impl From<DecodeError> for EncodeError {
    fn from(e: DecodeError) -> Self {
        EncodeError::Invalid(e)
    }
}

/// Why a frame could not be fragmented.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum FragError {
    /// The link's `max_write_len` is below `MIN_LINK_WRITE_LEN`.
    LinkWriteLenTooSmall,
    /// The frame is empty.
    EmptyFrame,
    /// The frame is longer than `MAX_FRAME_LEN`.
    FrameTooLong,
    /// The output buffer cannot hold the next PDU.
    BufferTooSmall,
}

impl fmt::Display for FragError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            FragError::LinkWriteLenTooSmall => "link write length too small",
            FragError::EmptyFrame => "empty frame",
            FragError::FrameTooLong => "frame too long",
            FragError::BufferTooSmall => "output buffer too small",
        })
    }
}

impl std::error::Error for FragError {}

/// Why a link PDU was rejected by the reassembler. Every error discards the
/// reassembly in progress on that link.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ReassemblyError {
    /// The PDU header is invalid.
    Decode(DecodeError),
    /// The PDU is longer than the link's `max_write_len`.
    PduTooLong,
    /// A non-first fragment arrived with no matching reassembly in progress,
    /// or with the wrong `frag_id`, `frag_count`, or `frag_index`.
    UnexpectedFragment,
    /// The reassembled frame would exceed `MAX_FRAME_LEN`.
    FrameTooLong,
}

impl ReassemblyError {
    /// Stable error code used in tests.
    pub const fn code(&self) -> &'static str {
        match self {
            ReassemblyError::Decode(e) => e.code(),
            ReassemblyError::PduTooLong => "pdu_too_long",
            ReassemblyError::UnexpectedFragment => "unexpected_fragment",
            ReassemblyError::FrameTooLong => "frame_too_long",
        }
    }
}

impl fmt::Display for ReassemblyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ReassemblyError::Decode(e) => write!(f, "invalid PDU: {e}"),
            other => f.write_str(other.code()),
        }
    }
}

impl std::error::Error for ReassemblyError {}

impl From<DecodeError> for ReassemblyError {
    fn from(e: DecodeError) -> Self {
        ReassemblyError::Decode(e)
    }
}
