//! Frame codec tests that are not covered by the vector files.

mod common;

use bonghwa_core::limits::{HEADER_LEN, MAX_FRAME_LEN, SIGNED_REGION_DOMAIN};
use bonghwa_core::wire::{Frame, Location, Payload, TTL_OFFSET, Text, signed_region};
use bonghwa_core::{DecodeError, EncodeError, KeyId, MessageId, build_info};
use common::*;

/// One SOS frame assembled byte by byte from the spec tables, without the
/// crate's encoder. Guards against the encoder and decoder agreeing on a
/// wrong layout.
#[test]
#[allow(clippy::vec_init_then_push)] // one annotated push per field reads like the spec table
fn hand_assembled_sos_matches_spec_offsets() {
    let key_id = KeyId::from_public_key(&PK_A).0;
    let mut b = Vec::new();
    // header
    b.push(0x01); // 0 version
    b.push(0x11); // 1 flags: KEY_INCLUDED | ACK_REQUESTED
    b.push(0x02); // 2 type SOS
    b.push(0x07); // 3 ttl
    b.extend_from_slice(&[0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8]); // 4 message_id
    b.extend_from_slice(&key_id); // 12 sender_key_id
    b.extend_from_slice(&[0x6b, 0x18, 0x5e, 0x80]); // 20 timestamp 0x6b185e80
    b.push(0x00); // 24 signature_len
    b.extend_from_slice(&[0x00, 0x19]); // 25 payload_len 25
    assert_eq!(b.len(), HEADER_LEN);
    b.extend_from_slice(&PK_A.0); // 27 public key
    // payload
    b.extend_from_slice(&[0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8]); // incident_id
    b.extend_from_slice(&[0x01, 0x02]); // sos_seq 258
    b.push(0x01); // kind medical
    b.push(0x03); // people 3
    b.push(0x64); // battery 100
    b.push(0x01); // opt: location
    b.extend_from_slice(&[0xe9, 0x9b, 0xb8, 0x40]); // lat_e7 -375670720
    b.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]); // lon_e7 0
    b.extend_from_slice(&[0x00, 0x05]); // accuracy 5 m
    b.push(0xfe); // floor -2

    let f = Frame::decode(&b).unwrap();
    assert_eq!(f.ttl, 7);
    assert!(f.ack_requested());
    assert_eq!(
        f.message_id,
        MessageId([0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8])
    );
    assert_eq!(f.timestamp, 0x6b18_5e80);
    assert_eq!(f.public_key, Some(PK_A));
    let Payload::Sos(s) = &f.payload else {
        panic!("not SOS")
    };
    assert_eq!(s.incident_id, f.message_id);
    assert_eq!(s.sos_seq, 258);
    assert_eq!(s.kind.0, 1);
    assert_eq!(s.people, 3);
    assert_eq!(s.battery, 100);
    assert_eq!(
        s.location,
        Some(Location {
            lat_e7: i32::from_be_bytes([0xe9, 0x9b, 0xb8, 0x40]),
            lon_e7: 0,
            accuracy_m: 5,
            floor: -2,
        })
    );
    assert_eq!(s.location.unwrap().lat_e7, -375_670_720);
    assert_eq!(f.encode().unwrap(), b);
}

#[test]
fn all_samples_round_trip() {
    for f in all_samples() {
        let bytes = f.encode().unwrap();
        assert!(bytes.len() <= MAX_FRAME_LEN);
        assert_eq!(Frame::decode(&bytes).unwrap(), f);
    }
}

#[test]
fn largest_v1_frame_is_257_bytes() {
    assert_eq!(status_max().encode().unwrap().len(), 257);
}

#[test]
fn signed_region_zeroes_ttl_and_excludes_signature() {
    let f = sos_second();
    let bytes = f.encode().unwrap();
    let region = signed_region(&bytes).unwrap();
    let body_len = bytes.len() - 64;
    assert_eq!(region.len(), SIGNED_REGION_DOMAIN.len() + body_len);
    assert_eq!(&region[..16], SIGNED_REGION_DOMAIN);
    assert_eq!(region[16 + TTL_OFFSET], 0);
    let mut expected = bytes[..body_len].to_vec();
    expected[TTL_OFFSET] = 0;
    assert_eq!(&region[16..], &expected[..]);

    // Changing ttl does not change the signed region.
    let mut other = f.clone();
    other.ttl = 3;
    let other_bytes = other.encode().unwrap();
    assert_eq!(signed_region(&other_bytes).unwrap(), region);
}

#[test]
fn signed_region_rejects_invalid_frame() {
    assert_eq!(signed_region(&[]), Err(DecodeError::Truncated));
}

#[test]
fn encoder_refuses_invalid_values() {
    let mut f = sos_first();
    f.public_key = None;
    assert_eq!(
        f.encode(),
        Err(EncodeError::Invalid(DecodeError::MissingPublicKey))
    );

    let mut f = sos_first();
    f.sender_key_id = kid(&PK_B);
    assert_eq!(
        f.encode(),
        Err(EncodeError::Invalid(DecodeError::KeyIdMismatch))
    );

    let mut f = ack_heard();
    f.ttl = 1;
    assert_eq!(
        f.encode(),
        Err(EncodeError::Invalid(DecodeError::TtlNotZero))
    );

    let mut f = status_code_only();
    f.ignorable_flags = 0x02;
    assert!(matches!(
        f.encode(),
        Err(EncodeError::Invalid(DecodeError::UnknownCriticalFlags(_)))
    ));

    let mut f = sos_first();
    f.signature = vec![0; 10];
    assert!(matches!(
        f.encode(),
        Err(EncodeError::Invalid(DecodeError::InvalidSignatureLen(10)))
    ));

    let mut f = sos_first();
    if let Payload::Sos(s) = &mut f.payload {
        s.location = Some(Location {
            lat_e7: 900_000_001,
            lon_e7: 0,
            accuracy_m: 0,
            floor: 0,
        });
    }
    assert!(f.encode().is_err());
}

#[test]
fn text_validation() {
    assert!(Text::new("도와주세요").is_ok());
    assert!(Text::new(&"가".repeat(40)).is_ok()); // 120 bytes
    assert!(Text::new(&"가".repeat(41)).is_err()); // 123 bytes
    assert!(Text::new("").is_err());
    for bad in [
        "a\nb", "a\u{7f}", "\u{9f}", "\u{202a}", "\u{202d}", "\u{2069}", "\u{200e}",
    ] {
        assert_eq!(Text::new(bad), Err(DecodeError::InvalidText), "{bad:?}");
    }
    // Zero-width joiner and emoji are allowed.
    assert!(Text::new("👨\u{200d}👩").is_ok());
}

#[test]
fn every_truncation_of_valid_frames_is_rejected() {
    for f in all_samples() {
        let bytes = f.encode().unwrap();
        for n in 0..bytes.len() {
            assert!(Frame::decode(&bytes[..n]).is_err(), "prefix {n}");
        }
    }
}

#[test]
fn build_info_reflects_features() {
    let info = build_info();
    assert_eq!(info.protocol_version, 1);
    assert_eq!(info.authenticated, !cfg!(feature = "unauthenticated"));
}

#[test]
fn format_char_table_is_sorted_and_disjoint() {
    use bonghwa_core::wire::payload::FORMAT_CHAR_RANGES;
    for w in FORMAT_CHAR_RANGES.windows(2) {
        assert!(w[0].0 <= w[0].1 && w[0].1 < w[1].0, "{w:x?}");
    }
}

#[test]
fn format_chars_rejected_except_zwj() {
    use bonghwa_core::wire::is_forbidden_char;
    for c in [
        '\u{200b}',
        '\u{200c}',
        '\u{200e}',
        '\u{200f}',
        '\u{2060}',
        '\u{2064}',
        '\u{feff}',
        '\u{180e}',
        '\u{e0000}',
        '\u{e0020}',
        '\u{e007f}',
    ] {
        assert!(is_forbidden_char(c), "{c:?}");
    }
    for c in [
        '\u{200d}',
        '\u{fe0f}',
        '가',
        'a',
        ' ',
        '\u{2065}',
        '\u{e0080}',
    ] {
        assert!(!is_forbidden_char(c), "{c:?}");
    }
}
