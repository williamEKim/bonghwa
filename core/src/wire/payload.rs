//! Payload codecs for each message type.
//!
//! Lenient enum fields ([`SosKind`], [`CancelReason`], [`StatusCode`]) keep
//! the raw byte so that unknown values survive a decode and re-encode
//! unchanged. Strict fields reject unknown values.

use crate::error::{DecodeError, EncodeError, Field};
use crate::ids::{IncidentId, KeyId, MessageId};
use crate::limits::{LOCATION_LEN, MAX_FRAME_LEN, MAX_TEXT_LEN};
use crate::wire::header::MessageType;
use crate::wire::reader::Reader;

/// Optional location block (11 bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Location {
    /// Latitude in degrees × 10^7, `-900_000_000..=900_000_000`.
    pub lat_e7: i32,
    /// Longitude in degrees × 10^7, `-1_800_000_000..=1_800_000_000`.
    pub lon_e7: i32,
    /// Accuracy in meters; [`Location::ACCURACY_UNKNOWN`] if unknown.
    pub accuracy_m: u16,
    /// Floor; [`Location::FLOOR_UNKNOWN`] if unknown.
    pub floor: i8,
}

impl Location {
    /// `accuracy_m` value for "unknown".
    pub const ACCURACY_UNKNOWN: u16 = 0xFFFF;
    /// `floor` value for "unknown".
    pub const FLOOR_UNKNOWN: i8 = i8::MIN;
    /// Largest valid `|lat_e7|`.
    pub const MAX_LAT_E7: i32 = 900_000_000;
    /// Largest valid `|lon_e7|`.
    pub const MAX_LON_E7: i32 = 1_800_000_000;

    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let loc = Location {
            lat_e7: r.i32()?,
            lon_e7: r.i32()?,
            accuracy_m: r.u16()?,
            floor: r.i8()?,
        };
        if !(-Self::MAX_LAT_E7..=Self::MAX_LAT_E7).contains(&loc.lat_e7) {
            return Err(DecodeError::OutOfRange(Field::Latitude));
        }
        if !(-Self::MAX_LON_E7..=Self::MAX_LON_E7).contains(&loc.lon_e7) {
            return Err(DecodeError::OutOfRange(Field::Longitude));
        }
        Ok(loc)
    }

    fn encode_into(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.lat_e7.to_be_bytes());
        out.extend_from_slice(&self.lon_e7.to_be_bytes());
        out.extend_from_slice(&self.accuracy_m.to_be_bytes());
        out.extend_from_slice(&self.floor.to_be_bytes());
    }
}

const _: () = assert!(LOCATION_LEN == 4 + 4 + 2 + 1);

/// HELLO payload (8 bytes). Link-local.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Hello {
    /// Lowest supported protocol version, `>= 1`.
    pub proto_min: u8,
    /// Highest supported protocol version, `>= proto_min`.
    pub proto_max: u8,
    /// Capability bits. All reserved in v1; ignored by receivers.
    pub capabilities: u16,
    /// Largest frame the sender accepts, `>= 315`.
    pub max_frame_len: u16,
    /// Number of SOS incidents the sender holds for store-and-forward.
    pub active_sos: u8,
}

impl Hello {
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let hello = Hello {
            proto_min: r.u8()?,
            proto_max: r.u8()?,
            capabilities: r.u16()?,
            max_frame_len: r.u16()?,
            active_sos: r.u8()?,
        };
        let reserved = r.u8()?;
        if hello.proto_min == 0 || hello.proto_min > hello.proto_max {
            return Err(DecodeError::OutOfRange(Field::ProtoVersion));
        }
        if usize::from(hello.max_frame_len) < MAX_FRAME_LEN {
            return Err(DecodeError::OutOfRange(Field::MaxFrameLen));
        }
        if reserved != 0 {
            return Err(DecodeError::ReservedBitsSet(Field::HelloReserved));
        }
        Ok(hello)
    }

    fn encode_into(&self, out: &mut Vec<u8>) {
        out.push(self.proto_min);
        out.push(self.proto_max);
        out.extend_from_slice(&self.capabilities.to_be_bytes());
        out.extend_from_slice(&self.max_frame_len.to_be_bytes());
        out.push(self.active_sos);
        out.push(0);
    }
}

/// SOS kind. Lenient: unknown values are kept and shown as "other".
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SosKind(pub u8);

impl SosKind {
    /// Unspecified.
    pub const UNSPECIFIED: Self = Self(0);
    /// Medical emergency.
    pub const MEDICAL: Self = Self(1);
    /// Trapped.
    pub const TRAPPED: Self = Self(2);
    /// Fire.
    pub const FIRE: Self = Self(3);
    /// Flood.
    pub const FLOOD: Self = Self(4);
    /// Violence.
    pub const VIOLENCE: Self = Self(5);
    /// Other.
    pub const OTHER: Self = Self(6);
}

/// SOS payload (14 or 25 bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sos {
    /// `message_id` of the first beacon of this incident. Not all-zero.
    pub incident_id: IncidentId,
    /// Beacon counter within the incident.
    pub sos_seq: u16,
    /// Kind of emergency.
    pub kind: SosKind,
    /// 0 unknown, 1..=254 count, 255 "many".
    pub people: u8,
    /// Battery percent `0..=100`, or [`Sos::BATTERY_UNKNOWN`].
    pub battery: u8,
    /// Optional location.
    pub location: Option<Location>,
}

impl Sos {
    /// `battery` value for "unknown".
    pub const BATTERY_UNKNOWN: u8 = 255;
    /// `people` value for "unknown".
    pub const PEOPLE_UNKNOWN: u8 = 0;
    /// `people` value for "many".
    pub const PEOPLE_MANY: u8 = 255;

    const OPT_LOCATION: u8 = 0x01;

    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let incident_id = MessageId(r.array()?);
        if incident_id.is_zero() {
            return Err(DecodeError::ZeroId(Field::IncidentId));
        }
        let sos_seq = r.u16()?;
        let kind = SosKind(r.u8()?);
        let people = r.u8()?;
        let battery = r.u8()?;
        if battery > 100 && battery != Self::BATTERY_UNKNOWN {
            return Err(DecodeError::OutOfRange(Field::Battery));
        }
        let opt = r.u8()?;
        if opt & !Self::OPT_LOCATION != 0 {
            return Err(DecodeError::ReservedBitsSet(Field::Opt));
        }
        let location = if opt & Self::OPT_LOCATION != 0 {
            Some(Location::decode(r)?)
        } else {
            None
        };
        Ok(Sos {
            incident_id,
            sos_seq,
            kind,
            people,
            battery,
            location,
        })
    }

    fn encode_into(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.incident_id.0);
        out.extend_from_slice(&self.sos_seq.to_be_bytes());
        out.push(self.kind.0);
        out.push(self.people);
        out.push(self.battery);
        match &self.location {
            Some(loc) => {
                out.push(Self::OPT_LOCATION);
                loc.encode_into(out);
            }
            None => out.push(0),
        }
    }
}

/// Reason for an SOS cancel. Lenient.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CancelReason(pub u8);

impl CancelReason {
    /// Unspecified.
    pub const UNSPECIFIED: Self = Self(0);
    /// The emergency was resolved.
    pub const RESOLVED: Self = Self(1);
    /// The SOS was sent by mistake.
    pub const MISTAKE: Self = Self(2);
}

/// SOS_CANCEL payload (9 bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SosCancel {
    /// Incident being cancelled. Not all-zero.
    pub incident_id: IncidentId,
    /// Why.
    pub reason: CancelReason,
}

impl SosCancel {
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let incident_id = MessageId(r.array()?);
        if incident_id.is_zero() {
            return Err(DecodeError::ZeroId(Field::IncidentId));
        }
        Ok(SosCancel {
            incident_id,
            reason: CancelReason(r.u8()?),
        })
    }

    fn encode_into(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.incident_id.0);
        out.push(self.reason.0);
    }
}

/// STATUS code. Lenient.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct StatusCode(pub u8);

impl StatusCode {
    /// Information.
    pub const INFO: Self = Self(0);
    /// I am safe.
    pub const SAFE: Self = Self(1);
    /// Need water or food.
    pub const NEED_SUPPLIES: Self = Self(2);
    /// Need medical help.
    pub const NEED_MEDICAL: Self = Self(3);
    /// Need shelter.
    pub const NEED_SHELTER: Self = Self(4);
    /// Hazard at this location.
    pub const HAZARD: Self = Self(5);
    /// Other.
    pub const OTHER: Self = Self(6);
}

/// Validated STATUS text: 1 to 120 bytes of UTF-8 without control,
/// line/paragraph separator, or format characters (except U+200D).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Text(String);

impl Text {
    /// Validates and wraps a string.
    pub fn new(s: &str) -> Result<Self, DecodeError> {
        if s.is_empty() || s.len() > MAX_TEXT_LEN {
            return Err(DecodeError::OutOfRange(Field::TextLen));
        }
        if s.chars().any(is_forbidden_char) {
            return Err(DecodeError::InvalidText);
        }
        Ok(Self(s.to_owned()))
    }

    fn from_bytes(bytes: &[u8]) -> Result<Self, DecodeError> {
        let s = core::str::from_utf8(bytes).map_err(|_| DecodeError::InvalidText)?;
        Self::new(s)
    }

    /// The text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Format characters (general category `Cf`, Unicode 16.0) plus the whole
/// tag block, as inclusive code point ranges. Hard-coded so the decision does
/// not depend on the Unicode version of any library. U+200D (ZERO WIDTH
/// JOINER) is inside a range but is allowed by [`is_forbidden_char`].
pub const FORMAT_CHAR_RANGES: &[(u32, u32)] = &[
    (0x00AD, 0x00AD),
    (0x0600, 0x0605),
    (0x061C, 0x061C),
    (0x06DD, 0x06DD),
    (0x070F, 0x070F),
    (0x0890, 0x0891),
    (0x08E2, 0x08E2),
    (0x180E, 0x180E),
    (0x200B, 0x200F),
    (0x202A, 0x202E),
    (0x2060, 0x2064),
    (0x2066, 0x206F),
    (0xFEFF, 0xFEFF),
    (0xFFF9, 0xFFFB),
    (0x110BD, 0x110BD),
    (0x110CD, 0x110CD),
    (0x13430, 0x1343F),
    (0x1BCA0, 0x1BCA3),
    (0x1D173, 0x1D17A),
    (0xE0000, 0xE007F),
];

/// The one format character allowed in STATUS text (emoji sequences need it).
pub const ZERO_WIDTH_JOINER: char = '\u{200D}';

/// Characters rejected in STATUS text: general category Cc (C0, DEL, C1),
/// U+2028, U+2029, and every format character in [`FORMAT_CHAR_RANGES`]
/// except U+200D.
pub fn is_forbidden_char(c: char) -> bool {
    if c == ZERO_WIDTH_JOINER {
        return false;
    }
    let cp = u32::from(c);
    c.is_control()
        || c == '\u{2028}'
        || c == '\u{2029}'
        || FORMAT_CHAR_RANGES
            .iter()
            .any(|&(lo, hi)| (lo..=hi).contains(&cp))
}

/// STATUS payload (2 to 134 bytes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Status {
    /// What the message is about.
    pub code: StatusCode,
    /// Optional location.
    pub location: Option<Location>,
    /// Optional free text.
    pub text: Option<Text>,
}

impl Status {
    const OPT_LOCATION: u8 = 0x01;
    const OPT_TEXT: u8 = 0x02;

    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let code = StatusCode(r.u8()?);
        let opt = r.u8()?;
        if opt & !(Self::OPT_LOCATION | Self::OPT_TEXT) != 0 {
            return Err(DecodeError::ReservedBitsSet(Field::Opt));
        }
        let location = if opt & Self::OPT_LOCATION != 0 {
            Some(Location::decode(r)?)
        } else {
            None
        };
        let text = if opt & Self::OPT_TEXT != 0 {
            let len = usize::from(r.u8()?);
            if len == 0 || len > MAX_TEXT_LEN {
                return Err(DecodeError::OutOfRange(Field::TextLen));
            }
            Some(Text::from_bytes(r.take(len)?)?)
        } else {
            None
        };
        Ok(Status {
            code,
            location,
            text,
        })
    }

    fn encode_into(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        let mut opt = 0;
        if self.location.is_some() {
            opt |= Self::OPT_LOCATION;
        }
        if self.text.is_some() {
            opt |= Self::OPT_TEXT;
        }
        out.push(self.code.0);
        out.push(opt);
        if let Some(loc) = &self.location {
            loc.encode_into(out);
        }
        if let Some(text) = &self.text {
            let bytes = text.as_str().as_bytes();
            let len = u8::try_from(bytes.len())
                .map_err(|_| EncodeError::Invalid(DecodeError::OutOfRange(Field::TextLen)))?;
            out.push(len);
            out.extend_from_slice(bytes);
        }
        Ok(())
    }
}

/// ACK kind. Strict.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum AckKind {
    /// Automatic "your frame reached me". Link-local (`ttl == 0`).
    Heard = 1,
    /// A person acknowledged the SOS. Relayed.
    Responder = 2,
}

impl AckKind {
    /// Stable lowercase name used in test vectors.
    pub const fn name(self) -> &'static str {
        match self {
            AckKind::Heard => "heard",
            AckKind::Responder => "responder",
        }
    }
}

/// ACK payload (19 bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ack {
    /// HEARD or RESPONDER.
    pub kind: AckKind,
    /// `sender_key_id` of the acknowledged frame.
    pub ref_sender_key_id: KeyId,
    /// For an SOS: its `incident_id`. Otherwise the frame's `message_id`.
    pub ref_message_id: MessageId,
    /// Highest `sos_seq` seen for an SOS, else 0.
    pub ref_sos_seq: u16,
}

impl Ack {
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let kind = match r.u8()? {
            1 => AckKind::Heard,
            2 => AckKind::Responder,
            _ => return Err(DecodeError::OutOfRange(Field::AckKind)),
        };
        let ref_sender_key_id = KeyId(r.array()?);
        if ref_sender_key_id.is_zero() {
            return Err(DecodeError::ZeroId(Field::RefSenderKeyId));
        }
        let ref_message_id = MessageId(r.array()?);
        if ref_message_id.is_zero() {
            return Err(DecodeError::ZeroId(Field::RefMessageId));
        }
        Ok(Ack {
            kind,
            ref_sender_key_id,
            ref_message_id,
            ref_sos_seq: r.u16()?,
        })
    }

    fn encode_into(&self, out: &mut Vec<u8>) {
        out.push(self.kind as u8);
        out.extend_from_slice(&self.ref_sender_key_id.0);
        out.extend_from_slice(&self.ref_message_id.0);
        out.extend_from_slice(&self.ref_sos_seq.to_be_bytes());
    }
}

/// A decoded payload of any type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Payload {
    /// HELLO.
    Hello(Hello),
    /// SOS.
    Sos(Sos),
    /// SOS_CANCEL.
    SosCancel(SosCancel),
    /// STATUS.
    Status(Status),
    /// ACK.
    Ack(Ack),
}

impl Payload {
    /// The message type this payload belongs to.
    pub const fn msg_type(&self) -> MessageType {
        match self {
            Payload::Hello(_) => MessageType::Hello,
            Payload::Sos(_) => MessageType::Sos,
            Payload::SosCancel(_) => MessageType::SosCancel,
            Payload::Status(_) => MessageType::Status,
            Payload::Ack(_) => MessageType::Ack,
        }
    }

    /// True if frames carrying this payload must include the sender's public key.
    pub const fn requires_public_key(&self) -> bool {
        match self {
            Payload::Sos(_) | Payload::SosCancel(_) => true,
            Payload::Ack(ack) => matches!(ack.kind, AckKind::Responder),
            Payload::Hello(_) | Payload::Status(_) => false,
        }
    }

    /// True if frames carrying this payload are never relayed and must have
    /// `ttl == 0`.
    pub const fn is_link_local(&self) -> bool {
        match self {
            Payload::Hello(_) => true,
            Payload::Ack(ack) => matches!(ack.kind, AckKind::Heard),
            Payload::Sos(_) | Payload::SosCancel(_) | Payload::Status(_) => false,
        }
    }

    /// Decodes a payload of the given type. `input` must be exactly the
    /// payload; trailing bytes are an error.
    pub fn decode(msg_type: MessageType, input: &[u8]) -> Result<Self, DecodeError> {
        if input.len() > msg_type.max_payload_len() {
            return Err(DecodeError::PayloadTooLong);
        }
        let mut r = Reader::new(input);
        let payload = match msg_type {
            MessageType::Hello => Payload::Hello(Hello::decode(&mut r)?),
            MessageType::Sos => Payload::Sos(Sos::decode(&mut r)?),
            MessageType::SosCancel => Payload::SosCancel(SosCancel::decode(&mut r)?),
            MessageType::Status => Payload::Status(Status::decode(&mut r)?),
            MessageType::Ack => Payload::Ack(Ack::decode(&mut r)?),
        };
        r.finish()?;
        Ok(payload)
    }

    /// Encodes the payload. Fails if the result would not decode.
    pub fn encode(&self) -> Result<Vec<u8>, EncodeError> {
        let mut out = Vec::with_capacity(self.msg_type().max_payload_len());
        match self {
            Payload::Hello(p) => p.encode_into(&mut out),
            Payload::Sos(p) => p.encode_into(&mut out),
            Payload::SosCancel(p) => p.encode_into(&mut out),
            Payload::Status(p) => p.encode_into(&mut out)?,
            Payload::Ack(p) => p.encode_into(&mut out),
        }
        Payload::decode(self.msg_type(), &out)?;
        Ok(out)
    }
}
