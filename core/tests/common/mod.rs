//! Shared helpers for integration tests: hex, a raw frame builder that does
//! not use the crate's encoder, and sample frames.

#![allow(dead_code)]

use bonghwa_core::wire::{
    Ack, AckKind, CancelReason, Frame, Hello, Location, Payload, Sos, SosCancel, SosKind, Status,
    StatusCode, Text,
};
use bonghwa_core::{KeyId, MessageId, PublicKey};

/// 2026-12-09T00:00:00Z
pub const TS: u32 = 1_796_774_400;

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd hex length");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

pub const PK_A: PublicKey = PublicKey([0x11; 32]);
pub const PK_B: PublicKey = PublicKey([0x22; 32]);

pub fn kid(pk: &PublicKey) -> KeyId {
    KeyId::from_public_key(pk)
}

pub const MID_1: MessageId = MessageId([0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08]);
pub const MID_2: MessageId = MessageId([0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18]);
pub const MID_3: MessageId = MessageId([0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28]);
pub const MID_4: MessageId = MessageId([0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38]);
/// Arbitrary non-zero key id for frames without a public key.
pub const KID_ANON: KeyId = KeyId([0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a]);

/// Seoul City Hall.
pub const SEOUL: Location = Location {
    lat_e7: 375_665_000,
    lon_e7: 1_269_780_000,
    accuracy_m: 12,
    floor: 1,
};

/// Placeholder signature bytes. Phase 1 has no signature scheme.
pub fn placeholder_sig() -> Vec<u8> {
    vec![0x5a; 64]
}

// ---------------------------------------------------------------------------
// Sample frames (built as values, encoded with the crate's encoder).
// ---------------------------------------------------------------------------

pub fn hello() -> Frame {
    Frame {
        ignorable_flags: 0,
        ttl: 0,
        message_id: MID_1,
        sender_key_id: KID_ANON,
        timestamp: TS,
        public_key: None,
        payload: Payload::Hello(Hello {
            proto_min: 1,
            proto_max: 1,
            capabilities: 0,
            max_frame_len: 315,
            active_sos: 0,
        }),
        signature: vec![],
    }
}

/// First beacon of incident MID_1 from key A.
pub fn sos_first() -> Frame {
    Frame {
        ignorable_flags: 0,
        ttl: 8,
        message_id: MID_1,
        sender_key_id: kid(&PK_A),
        timestamp: TS,
        public_key: Some(PK_A),
        payload: Payload::Sos(Sos {
            incident_id: MID_1,
            sos_seq: 0,
            kind: SosKind::TRAPPED,
            people: 2,
            battery: 64,
            location: None,
        }),
        signature: vec![],
    }
}

/// Second beacon of incident MID_1, with location and placeholder signature.
pub fn sos_second() -> Frame {
    Frame {
        ignorable_flags: bonghwa_core::wire::FLAG_ACK_REQUESTED,
        ttl: 8,
        message_id: MID_2,
        sender_key_id: kid(&PK_A),
        timestamp: TS + 30,
        public_key: Some(PK_A),
        payload: Payload::Sos(Sos {
            incident_id: MID_1,
            sos_seq: 1,
            kind: SosKind::TRAPPED,
            people: 2,
            battery: 63,
            location: Some(SEOUL),
        }),
        signature: placeholder_sig(),
    }
}

pub fn sos_cancel() -> Frame {
    Frame {
        ignorable_flags: 0,
        ttl: 8,
        message_id: MID_3,
        sender_key_id: kid(&PK_A),
        timestamp: TS + 600,
        public_key: Some(PK_A),
        payload: Payload::SosCancel(SosCancel {
            incident_id: MID_1,
            reason: CancelReason::RESOLVED,
        }),
        signature: vec![],
    }
}

pub fn status_code_only() -> Frame {
    Frame {
        ignorable_flags: 0,
        ttl: 4,
        message_id: MID_4,
        sender_key_id: KID_ANON,
        timestamp: TS,
        public_key: None,
        payload: Payload::Status(Status {
            code: StatusCode::SAFE,
            location: None,
            text: None,
        }),
        signature: vec![],
    }
}

pub fn status_korean() -> Frame {
    Frame {
        ignorable_flags: 0,
        ttl: 4,
        message_id: MID_2,
        sender_key_id: kid(&PK_B),
        timestamp: TS + 5,
        public_key: Some(PK_B),
        payload: Payload::Status(Status {
            code: StatusCode::NEED_SUPPLIES,
            location: Some(SEOUL),
            text: Some(Text::new("물 필요, 3명").unwrap()),
        }),
        signature: vec![],
    }
}

/// Largest frame any v1 type can produce: 27 + 32 + 134 + 64 = 257 bytes.
pub fn status_max() -> Frame {
    Frame {
        ignorable_flags: 0,
        ttl: 6,
        message_id: MID_3,
        sender_key_id: kid(&PK_B),
        timestamp: TS,
        public_key: Some(PK_B),
        payload: Payload::Status(Status {
            code: StatusCode::INFO,
            location: Some(SEOUL),
            text: Some(Text::new(&"a".repeat(120)).unwrap()),
        }),
        signature: placeholder_sig(),
    }
}

pub fn ack_heard() -> Frame {
    Frame {
        ignorable_flags: 0,
        ttl: 0,
        message_id: MID_4,
        sender_key_id: KID_ANON,
        timestamp: TS + 1,
        public_key: None,
        payload: Payload::Ack(Ack {
            kind: AckKind::Heard,
            ref_sender_key_id: kid(&PK_A),
            ref_message_id: MID_1,
            ref_sos_seq: 0,
        }),
        signature: vec![],
    }
}

pub fn ack_responder() -> Frame {
    Frame {
        ignorable_flags: 0,
        ttl: 8,
        message_id: MID_4,
        sender_key_id: kid(&PK_B),
        timestamp: TS + 45,
        public_key: Some(PK_B),
        payload: Payload::Ack(Ack {
            kind: AckKind::Responder,
            ref_sender_key_id: kid(&PK_A),
            ref_message_id: MID_1,
            ref_sos_seq: 1,
        }),
        signature: vec![],
    }
}

pub fn all_samples() -> Vec<Frame> {
    vec![
        hello(),
        sos_first(),
        sos_second(),
        sos_cancel(),
        status_code_only(),
        status_korean(),
        status_max(),
        ack_heard(),
        ack_responder(),
    ]
}

// ---------------------------------------------------------------------------
// Raw frame builder: writes bytes by hand from the spec layout, without the
// crate's encoder, so invalid frames can be produced.
// ---------------------------------------------------------------------------

#[derive(Clone)]
pub struct Raw {
    pub version: u8,
    pub flags: u8,
    pub msg_type: u8,
    pub ttl: u8,
    pub message_id: [u8; 8],
    pub sender_key_id: [u8; 8],
    pub timestamp: u32,
    pub public_key: Vec<u8>,
    pub payload: Vec<u8>,
    pub signature: Vec<u8>,
    pub signature_len: Option<u8>,
    pub payload_len: Option<u16>,
}

impl Raw {
    /// Header with version 1, given type and payload, no key, no signature.
    pub fn new(msg_type: u8, ttl: u8, payload: Vec<u8>) -> Self {
        Raw {
            version: 1,
            flags: 0,
            msg_type,
            ttl,
            message_id: MID_1.0,
            sender_key_id: KID_ANON.0,
            timestamp: TS,
            public_key: vec![],
            payload,
            signature: vec![],
            signature_len: None,
            payload_len: None,
        }
    }

    /// Sets `KEY_INCLUDED`, the key bytes, and the matching key id.
    pub fn with_key(mut self, pk: &PublicKey) -> Self {
        self.flags |= 0x01;
        self.public_key = pk.0.to_vec();
        self.sender_key_id = kid(pk).0;
        self
    }

    pub fn bytes(&self) -> Vec<u8> {
        let mut out = vec![self.version, self.flags, self.msg_type, self.ttl];
        out.extend_from_slice(&self.message_id);
        out.extend_from_slice(&self.sender_key_id);
        out.extend_from_slice(&self.timestamp.to_be_bytes());
        out.push(
            self.signature_len
                .unwrap_or(u8::try_from(self.signature.len()).unwrap()),
        );
        out.extend_from_slice(
            &self
                .payload_len
                .unwrap_or(u16::try_from(self.payload.len()).unwrap())
                .to_be_bytes(),
        );
        out.extend_from_slice(&self.public_key);
        out.extend_from_slice(&self.payload);
        out.extend_from_slice(&self.signature);
        out
    }
}

/// Raw payload builders.
pub fn location_bytes(lat_e7: i32, lon_e7: i32, accuracy_m: u16, floor: i8) -> Vec<u8> {
    let mut v = lat_e7.to_be_bytes().to_vec();
    v.extend_from_slice(&lon_e7.to_be_bytes());
    v.extend_from_slice(&accuracy_m.to_be_bytes());
    v.extend_from_slice(&floor.to_be_bytes());
    v
}

pub fn sos_payload(incident: [u8; 8], battery: u8, opt: u8, loc: &[u8]) -> Vec<u8> {
    let mut v = incident.to_vec();
    v.extend_from_slice(&0u16.to_be_bytes());
    v.extend_from_slice(&[2, 1, battery, opt]);
    v.extend_from_slice(loc);
    v
}

pub fn hello_payload(proto_min: u8, proto_max: u8, max_frame_len: u16, reserved: u8) -> Vec<u8> {
    let mut v = vec![proto_min, proto_max, 0, 0];
    v.extend_from_slice(&max_frame_len.to_be_bytes());
    v.extend_from_slice(&[0, reserved]);
    v
}

pub fn ack_payload(kind: u8, ref_key: [u8; 8], ref_msg: [u8; 8]) -> Vec<u8> {
    let mut v = vec![kind];
    v.extend_from_slice(&ref_key);
    v.extend_from_slice(&ref_msg);
    v.extend_from_slice(&0u16.to_be_bytes());
    v
}

pub fn status_text_payload(text_len: u8, text: &[u8]) -> Vec<u8> {
    let mut v = vec![StatusCode::INFO.0, 0x02, text_len];
    v.extend_from_slice(text);
    v
}
