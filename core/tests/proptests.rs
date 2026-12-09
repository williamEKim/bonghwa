//! Property tests: decoders never panic, decoding is canonical, and
//! fragmentation round-trips.

mod common;

use bonghwa_core::frag::{Push, Reassembler, fragment};
use bonghwa_core::time::Instant;
use bonghwa_core::wire::{
    Ack, AckKind, CancelReason, Frame, Hello, LinkPdu, Location, MessageType, Payload, Sos,
    SosCancel, SosKind, Status, StatusCode, Text,
};
use bonghwa_core::{KeyId, MessageId, PublicKey};
use common::*;
use proptest::prelude::*;

fn nonzero_id() -> impl Strategy<Value = [u8; 8]> {
    any::<[u8; 8]>().prop_filter("non-zero", |b| *b != [0; 8])
}

fn location() -> impl Strategy<Value = Location> {
    (
        -900_000_000i32..=900_000_000,
        -1_800_000_000i32..=1_800_000_000,
        any::<u16>(),
        any::<i8>(),
    )
        .prop_map(|(lat_e7, lon_e7, accuracy_m, floor)| Location {
            lat_e7,
            lon_e7,
            accuracy_m,
            floor,
        })
}

fn text() -> impl Strategy<Value = Text> {
    "[a-zA-Z0-9 가-힣.,!?]{1,40}".prop_filter_map("fits", |s| Text::new(&s).ok())
}

fn payload() -> impl Strategy<Value = Payload> {
    prop_oneof![
        (1u8..=255, any::<u16>(), any::<u8>()).prop_flat_map(|(min, caps, active)| {
            (min..=255u8, 315u16..=u16::MAX).prop_map(move |(max, mfl)| {
                Payload::Hello(Hello {
                    proto_min: min,
                    proto_max: max,
                    capabilities: caps,
                    max_frame_len: mfl,
                    active_sos: active,
                })
            })
        }),
        (
            nonzero_id(),
            any::<u16>(),
            any::<u8>(),
            any::<u8>(),
            prop_oneof![0u8..=100, Just(255u8)],
            proptest::option::of(location())
        )
            .prop_map(|(id, seq, kind, people, battery, location)| {
                Payload::Sos(Sos {
                    incident_id: MessageId(id),
                    sos_seq: seq,
                    kind: SosKind(kind),
                    people,
                    battery,
                    location,
                })
            }),
        (nonzero_id(), any::<u8>()).prop_map(|(id, r)| Payload::SosCancel(SosCancel {
            incident_id: MessageId(id),
            reason: CancelReason(r),
        })),
        (
            any::<u8>(),
            proptest::option::of(location()),
            proptest::option::of(text())
        )
            .prop_map(|(code, location, text)| Payload::Status(Status {
                code: StatusCode(code),
                location,
                text,
            })),
        (prop::bool::ANY, nonzero_id(), nonzero_id(), any::<u16>()).prop_map(
            |(responder, k, m, seq)| Payload::Ack(Ack {
                kind: if responder {
                    AckKind::Responder
                } else {
                    AckKind::Heard
                },
                ref_sender_key_id: KeyId(k),
                ref_message_id: MessageId(m),
                ref_sos_seq: seq,
            })
        ),
    ]
}

fn valid_frame() -> impl Strategy<Value = Frame> {
    (
        payload(),
        prop::bool::ANY,
        any::<[u8; 32]>(),
        nonzero_id(),
        nonzero_id(),
        any::<u8>(),
        any::<u32>(),
        0u8..16,
        prop::bool::ANY,
    )
        .prop_map(
            |(payload, with_key, pk, mid, anon_kid, ttl, ts, ignorable, signed)| {
                let key = (with_key || payload.requires_public_key()).then_some(PublicKey(pk));
                let sender_key_id = match &key {
                    Some(k) => KeyId::from_public_key(k),
                    None => KeyId(anon_kid),
                };
                let ttl = if payload.is_link_local() { 0 } else { ttl };
                Frame {
                    ignorable_flags: ignorable << 4,
                    ttl,
                    message_id: MessageId(mid),
                    sender_key_id,
                    timestamp: ts,
                    public_key: key,
                    payload,
                    signature: if signed { vec![0x5a; 64] } else { vec![] },
                }
            },
        )
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(2000))]

    #[test]
    fn valid_frames_round_trip(f in valid_frame()) {
        let bytes = f.encode().unwrap();
        prop_assert!(bytes.len() <= 257);
        prop_assert_eq!(Frame::decode(&bytes).unwrap(), f);
    }

    #[test]
    fn arbitrary_bytes_never_panic_and_are_canonical(bytes in proptest::collection::vec(any::<u8>(), 0..400)) {
        if let Ok(f) = Frame::decode(&bytes) {
            prop_assert_eq!(f.encode().unwrap(), bytes);
        }
    }

    #[test]
    fn mutated_valid_frames_never_panic(
        f in valid_frame(),
        flips in proptest::collection::vec((any::<prop::sample::Index>(), any::<u8>()), 1..4),
        cut in any::<prop::sample::Index>(),
        do_cut in prop::bool::ANY,
    ) {
        let mut bytes = f.encode().unwrap();
        for (idx, val) in flips {
            let i = idx.index(bytes.len());
            bytes[i] = val;
        }
        if do_cut {
            bytes.truncate(cut.index(bytes.len() + 1));
        }
        if let Ok(g) = Frame::decode(&bytes) {
            prop_assert_eq!(g.encode().unwrap(), bytes);
        }
    }

    #[test]
    fn arbitrary_payloads_never_panic(t in 1u8..=5, bytes in proptest::collection::vec(any::<u8>(), 0..200)) {
        let ty = MessageType::from_u8(t).unwrap();
        if let Ok(p) = Payload::decode(ty, &bytes) {
            prop_assert_eq!(p.encode().unwrap(), bytes);
        }
    }

    #[test]
    fn arbitrary_link_pdus_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..600)) {
        if let Ok(pdu) = LinkPdu::decode(&bytes) {
            let mut re = pdu.header.encode().to_vec();
            re.extend_from_slice(pdu.data);
            prop_assert_eq!(re, bytes);
        }
    }

    #[test]
    fn fragmentation_round_trips(
        frame in proptest::collection::vec(any::<u8>(), 1..=315),
        mtu in 20usize..700,
        frag_id in any::<u8>(),
    ) {
        let pdus = fragment(&frame, frag_id, mtu).unwrap();
        let mut r = Reassembler::new(mtu).unwrap();
        let mut out = None;
        for pdu in &pdus {
            if let Push::Complete(f) = r.push(Instant::from_millis(0), pdu).unwrap() {
                out = Some(f);
            }
        }
        prop_assert_eq!(out, Some(frame));
    }

    #[test]
    fn reassembler_stays_bounded_on_arbitrary_pdus(
        mtu in 20usize..600,
        pdus in proptest::collection::vec((0u64..3000, proptest::collection::vec(any::<u8>(), 0..600)), 0..64),
    ) {
        let mut r = Reassembler::new(mtu).unwrap();
        let mut now = 0u64;
        for (dt, pdu) in pdus {
            now += dt;
            if let Ok(Push::Complete(f)) = r.push(Instant::from_millis(now), &pdu) {
                prop_assert!(f.len() <= 315);
            }
            prop_assert!(r.buffered_len() <= 315);
        }
    }
}

#[test]
fn sample_frames_survive_all_single_byte_mutations() {
    for f in all_samples() {
        let bytes = f.encode().unwrap();
        for i in 0..bytes.len() {
            for v in [0x00, 0x01, 0x7f, 0x80, 0xff] {
                let mut b = bytes.clone();
                b[i] = v;
                if let Ok(g) = Frame::decode(&b) {
                    assert_eq!(g.encode().unwrap(), b);
                }
            }
        }
    }
}
