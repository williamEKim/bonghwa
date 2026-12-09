//! Test vectors in `spec/test-vectors/`.
//!
//! The vector files are golden files. This test rebuilds them and requires
//! the committed files to match exactly. To regenerate after an intended
//! change:
//!
//! ```text
//! BONGHWA_REGEN_VECTORS=1 cargo test -p bonghwa-core --test vectors
//! ```
//!
//! A second set of tests reads the committed files and checks every vector
//! against the decoder, so a hand edit to a file is also verified.

mod common;

use std::path::PathBuf;

use bonghwa_core::DecodeError;
use bonghwa_core::frag::{Push, Reassembler, fragment};
use bonghwa_core::time::Instant;
use bonghwa_core::wire::{Frame, LinkPdu, Location, Payload, signed_region};
use common::*;
use serde_json::{Value, json};

// ---------------------------------------------------------------------------
// JSON views
// ---------------------------------------------------------------------------

fn location_json(loc: &Option<Location>) -> Value {
    match loc {
        None => Value::Null,
        Some(l) => json!({
            "lat_e7": l.lat_e7,
            "lon_e7": l.lon_e7,
            "accuracy_m": l.accuracy_m,
            "floor": l.floor,
        }),
    }
}

fn payload_json(p: &Payload) -> Value {
    match p {
        Payload::Hello(h) => json!({
            "proto_min": h.proto_min,
            "proto_max": h.proto_max,
            "capabilities": h.capabilities,
            "max_frame_len": h.max_frame_len,
            "active_sos": h.active_sos,
        }),
        Payload::Sos(s) => json!({
            "incident_id": hex(&s.incident_id.0),
            "sos_seq": s.sos_seq,
            "kind": s.kind.0,
            "people": s.people,
            "battery": s.battery,
            "location": location_json(&s.location),
        }),
        Payload::SosCancel(c) => json!({
            "incident_id": hex(&c.incident_id.0),
            "reason": c.reason.0,
        }),
        Payload::Status(s) => json!({
            "code": s.code.0,
            "location": location_json(&s.location),
            "text": s.text.as_ref().map(|t| t.as_str()),
        }),
        Payload::Ack(a) => json!({
            "ack_kind": a.kind.name(),
            "ref_sender_key_id": hex(&a.ref_sender_key_id.0),
            "ref_message_id": hex(&a.ref_message_id.0),
            "ref_sos_seq": a.ref_sos_seq,
        }),
    }
}

fn frame_json(f: &Frame, encoded: &[u8]) -> Value {
    json!({
        "type": f.msg_type().name(),
        "flags": format!("0x{:02x}", f.flags()),
        "ttl": f.ttl,
        "message_id": hex(&f.message_id.0),
        "sender_key_id": hex(&f.sender_key_id.0),
        "timestamp": f.timestamp,
        "public_key": f.public_key.map(|k| hex(&k.0)),
        "signature_len": f.signature.len(),
        "frame_len": encoded.len(),
        "payload": payload_json(&f.payload),
        "signed_region": hex(&signed_region(encoded).unwrap()),
    })
}

fn error_json(e: &DecodeError) -> Value {
    json!({ "code": e.code(), "field": e.field().map(|f| f.name()) })
}

// ---------------------------------------------------------------------------
// Vector sets
// ---------------------------------------------------------------------------

fn valid(name: &str, description: &str, frame: Frame) -> Value {
    let bytes = frame.encode().unwrap();
    json!({
        "name": name,
        "description": description,
        "hex": hex(&bytes),
        "expect": { "ok": frame_json(&frame, &bytes) },
    })
}

fn invalid(name: &str, description: &str, bytes: Vec<u8>) -> Value {
    let err = Frame::decode(&bytes).expect_err(name);
    json!({
        "name": name,
        "description": description,
        "hex": hex(&bytes),
        "expect": { "error": error_json(&err) },
    })
}

#[allow(clippy::vec_init_then_push)] // vectors are built step by step with intermediate mutations
fn build_frame_vectors() -> Value {
    let mut v = Vec::new();

    // --- valid -----------------------------------------------------------
    v.push(valid("hello_basic", "HELLO, no key, ttl 0.", hello()));
    v.push(valid(
        "sos_first_beacon",
        "First SOS beacon: incident_id == message_id, no location, key included, unsigned.",
        sos_first(),
    ));
    v.push(valid(
        "sos_second_beacon_location",
        "Second beacon of the same incident: new message_id, sos_seq 1, location, ACK_REQUESTED, 64-byte placeholder signature (not a real signature).",
        sos_second(),
    ));
    v.push(valid(
        "sos_cancel",
        "Cancel of incident 0102030405060708 by the same key, reason resolved.",
        sos_cancel(),
    ));
    v.push(valid(
        "status_code_only",
        "STATUS 'safe', no key, no location, no text.",
        status_code_only(),
    ));
    v.push(valid(
        "status_korean_text",
        "STATUS with location and Korean UTF-8 text (3-byte characters).",
        status_korean(),
    ));
    v.push(valid(
        "status_max_frame",
        "Largest v1 frame: STATUS with location, 120-byte text, key, signature. 257 bytes.",
        status_max(),
    ));
    v.push(valid(
        "ack_heard",
        "Link-local HEARD ack, ttl 0, no key.",
        ack_heard(),
    ));
    v.push(valid(
        "ack_responder",
        "RESPONDER ack referencing incident 0102030405060708 of key A, sos_seq 1.",
        ack_responder(),
    ));
    let mut f = status_code_only();
    f.ignorable_flags = 0xf0;
    v.push(valid(
        "ignorable_flags_preserved",
        "All ignorable flag bits set; accepted and preserved.",
        f,
    ));
    let mut f = sos_first();
    f.ttl = 255;
    v.push(valid(
        "sos_ttl_255",
        "TTL above the SOS maximum is accepted by the codec; relays clamp it.",
        f,
    ));
    let mut f = sos_first();
    if let Payload::Sos(s) = &mut f.payload {
        s.kind.0 = 0xc8;
        s.people = 255;
        s.battery = 255;
        s.location = Some(Location {
            lat_e7: 900_000_000,
            lon_e7: -1_800_000_000,
            accuracy_m: Location::ACCURACY_UNKNOWN,
            floor: Location::FLOOR_UNKNOWN,
        });
    }
    v.push(valid(
        "sos_lenient_and_boundaries",
        "Unknown SOS kind 0xc8 (lenient), people 'many', battery unknown, lat +90, lon -180, accuracy and floor unknown.",
        f,
    ));
    let mut f = status_code_only();
    if let Payload::Status(s) = &mut f.payload {
        s.location = Some(Location {
            lat_e7: -900_000_000,
            lon_e7: 1_800_000_000,
            accuracy_m: 0,
            floor: 127,
        });
    }
    v.push(valid(
        "status_location_boundaries",
        "Location at lat -90, lon +180.",
        f,
    ));
    let mut f = hello();
    if let Payload::Hello(h) = &mut f.payload {
        h.proto_max = 255;
        h.capabilities = 0xffff;
        h.max_frame_len = 0xffff;
        h.active_sos = 255;
    }
    v.push(valid(
        "hello_max_values",
        "HELLO with maximum field values; unknown capability bits are ignored.",
        f,
    ));

    // --- invalid: header ---------------------------------------------------
    let good = Raw::new(0x04, 4, vec![1, 0]);
    v.push(invalid("empty", "Empty input.", vec![]));
    let mut b = good.bytes();
    b.truncate(26);
    v.push(invalid(
        "header_truncated",
        "26 bytes, one short of a header.",
        b,
    ));
    let mut r = good.clone();
    r.version = 0;
    v.push(invalid("version_0", "Version 0.", r.bytes()));
    let mut r = good.clone();
    r.version = 2;
    v.push(invalid(
        "version_2",
        "Version 2 is not understood by v1.",
        r.bytes(),
    ));
    let mut r = good.clone();
    r.flags = 0x02;
    v.push(invalid(
        "critical_flag_bit1",
        "Reserved critical flag bit 1.",
        r.bytes(),
    ));
    let mut r = good.clone();
    r.flags = 0x08;
    v.push(invalid(
        "critical_flag_bit3",
        "Reserved critical flag bit 3.",
        r.bytes(),
    ));
    for (t, name) in [
        (0x00u8, "type_0x00"),
        (0x06, "type_0x06"),
        (0x80, "type_0x80"),
    ] {
        let mut r = good.clone();
        r.msg_type = t;
        v.push(invalid(
            name,
            "Invalid, reserved, or experimental type.",
            r.bytes(),
        ));
    }
    v.push(invalid(
        "hello_ttl_1",
        "HELLO is link-local and must have ttl 0.",
        Raw::new(0x01, 1, hello_payload(1, 1, 315, 0)).bytes(),
    ));
    v.push(invalid(
        "ack_heard_ttl_1",
        "ACK/HEARD is link-local and must have ttl 0.",
        Raw::new(0x05, 1, ack_payload(1, kid(&PK_A).0, MID_1.0)).bytes(),
    ));
    let mut r = good.clone();
    r.message_id = [0; 8];
    v.push(invalid(
        "zero_message_id",
        "All-zero message_id.",
        r.bytes(),
    ));
    let mut r = good.clone();
    r.sender_key_id = [0; 8];
    v.push(invalid(
        "zero_sender_key_id",
        "All-zero sender_key_id.",
        r.bytes(),
    ));
    for len in [32u8, 63, 65] {
        let mut r = good.clone();
        r.signature = vec![0x5a; usize::from(len)];
        v.push(invalid(
            &format!("signature_len_{len}"),
            "signature_len must be 0 or 64.",
            r.bytes(),
        ));
    }
    let mut r = Raw::new(0x04, 4, vec![0; 193]);
    r.payload_len = Some(193);
    v.push(invalid(
        "payload_len_193",
        "Above the global payload cap.",
        r.bytes(),
    ));
    v.push(invalid(
        "payload_len_over_type_max",
        "HELLO payload of 9 bytes (type maximum 8).",
        Raw::new(0x01, 0, {
            let mut p = hello_payload(1, 1, 315, 0);
            p.push(0);
            p
        })
        .bytes(),
    ));
    let mut r = good.clone();
    r.flags = 0x01;
    v.push(invalid(
        "key_flag_without_key",
        "KEY_INCLUDED set but no key bytes follow.",
        r.bytes(),
    ));
    let mut b = good.bytes();
    b.push(0);
    v.push(invalid(
        "trailing_byte",
        "One byte after the declared end.",
        b,
    ));
    let mut r = good.clone();
    r.signature = vec![0x5a; 63];
    r.signature_len = Some(64);
    v.push(invalid(
        "signature_truncated",
        "signature_len 64 but only 63 bytes present.",
        r.bytes(),
    ));
    let mut b = status_max().encode().unwrap();
    b.resize(316, 0);
    v.push(invalid(
        "over_max_frame_len",
        "316 bytes, above MAX_FRAME_LEN.",
        b,
    ));

    // --- invalid: key rules ------------------------------------------------
    v.push(invalid(
        "sos_missing_key",
        "SOS requires KEY_INCLUDED.",
        Raw::new(0x02, 8, sos_payload(MID_1.0, 50, 0, &[])).bytes(),
    ));
    v.push(invalid(
        "sos_cancel_missing_key",
        "SOS_CANCEL requires KEY_INCLUDED.",
        Raw::new(0x03, 8, {
            let mut p = MID_1.0.to_vec();
            p.push(1);
            p
        })
        .bytes(),
    ));
    v.push(invalid(
        "ack_responder_missing_key",
        "ACK/RESPONDER requires KEY_INCLUDED.",
        Raw::new(0x05, 8, ack_payload(2, kid(&PK_A).0, MID_1.0)).bytes(),
    ));
    let mut r = Raw::new(0x02, 8, sos_payload(MID_1.0, 50, 0, &[])).with_key(&PK_A);
    r.sender_key_id = kid(&PK_B).0;
    v.push(invalid(
        "key_id_mismatch",
        "Key A included but sender_key_id is that of key B.",
        r.bytes(),
    ));

    // --- invalid: SOS ------------------------------------------------------
    let sos = |p: Vec<u8>| Raw::new(0x02, 8, p).with_key(&PK_A).bytes();
    let seoul = location_bytes(375_665_000, 1_269_780_000, 12, 1);
    v.push(invalid(
        "sos_zero_incident",
        "All-zero incident_id.",
        sos(sos_payload([0; 8], 50, 0, &[])),
    ));
    v.push(invalid(
        "sos_battery_101",
        "Battery 101 (valid: 0..=100 or 255).",
        sos(sos_payload(MID_1.0, 101, 0, &[])),
    ));
    v.push(invalid(
        "sos_opt_reserved_bit",
        "SOS opt bit 1 set.",
        sos(sos_payload(MID_1.0, 50, 0x02, &[])),
    ));
    v.push(invalid(
        "sos_location_flag_without_location",
        "opt bit 0 set but the payload ends after 14 bytes.",
        sos(sos_payload(MID_1.0, 50, 0x01, &[])),
    ));
    v.push(invalid(
        "sos_extra_byte",
        "15-byte SOS payload with no location.",
        sos(sos_payload(MID_1.0, 50, 0, &[0])),
    ));
    v.push(invalid(
        "sos_location_without_flag",
        "Location bytes present but opt bit 0 clear.",
        sos(sos_payload(MID_1.0, 50, 0, &seoul)),
    ));
    v.push(invalid(
        "latitude_out_of_range",
        "lat_e7 900000001.",
        sos(sos_payload(
            MID_1.0,
            50,
            1,
            &location_bytes(900_000_001, 0, 0, 0),
        )),
    ));
    v.push(invalid(
        "longitude_out_of_range",
        "lon_e7 -1800000001.",
        sos(sos_payload(
            MID_1.0,
            50,
            1,
            &location_bytes(0, -1_800_000_001, 0, 0),
        )),
    ));
    v.push(invalid(
        "sos_cancel_truncated",
        "SOS_CANCEL with 8 payload bytes (needs 9).",
        Raw::new(0x03, 8, MID_1.0.to_vec()).with_key(&PK_A).bytes(),
    ));
    v.push(invalid(
        "sos_cancel_zero_incident",
        "SOS_CANCEL with all-zero incident_id.",
        Raw::new(0x03, 8, vec![0, 0, 0, 0, 0, 0, 0, 0, 1])
            .with_key(&PK_A)
            .bytes(),
    ));

    // --- invalid: HELLO ----------------------------------------------------
    for (name, desc, p) in [
        (
            "hello_proto_min_0",
            "proto_min 0.",
            hello_payload(0, 1, 315, 0),
        ),
        (
            "hello_min_above_max",
            "proto_min 2 > proto_max 1.",
            hello_payload(2, 1, 315, 0),
        ),
        (
            "hello_max_frame_len_314",
            "max_frame_len below 315.",
            hello_payload(1, 1, 314, 0),
        ),
        (
            "hello_reserved_nonzero",
            "Reserved byte is 1.",
            hello_payload(1, 1, 315, 1),
        ),
    ] {
        v.push(invalid(name, desc, Raw::new(0x01, 0, p).bytes()));
    }

    // --- invalid: ACK ------------------------------------------------------
    for (name, desc, p) in [
        (
            "ack_kind_0",
            "ack_kind 0.",
            ack_payload(0, kid(&PK_A).0, MID_1.0),
        ),
        (
            "ack_kind_3",
            "ack_kind 3.",
            ack_payload(3, kid(&PK_A).0, MID_1.0),
        ),
        (
            "ack_zero_ref_key",
            "All-zero ref_sender_key_id.",
            ack_payload(1, [0; 8], MID_1.0),
        ),
        (
            "ack_zero_ref_message",
            "All-zero ref_message_id.",
            ack_payload(1, kid(&PK_A).0, [0; 8]),
        ),
    ] {
        v.push(invalid(name, desc, Raw::new(0x05, 0, p).bytes()));
    }

    // --- invalid: STATUS ---------------------------------------------------
    let status = |p: Vec<u8>| Raw::new(0x04, 4, p).bytes();
    v.push(invalid(
        "status_opt_reserved_bit",
        "STATUS opt bit 2 set.",
        status(vec![0, 0x04]),
    ));
    v.push(invalid(
        "status_text_len_0",
        "Text flag set with text_len 0.",
        status(status_text_payload(0, &[])),
    ));
    v.push(invalid(
        "status_text_len_121",
        "text_len 121 (max 120).",
        status(status_text_payload(121, &[b'a'; 121])),
    ));
    v.push(invalid(
        "status_text_truncated",
        "text_len 10 but 5 bytes present.",
        status(status_text_payload(10, b"hello")),
    ));
    v.push(invalid(
        "status_text_flag_without_text",
        "Text flag set but the payload ends before text_len.",
        status(vec![0, 0x02]),
    ));
    let bad_texts: [(&str, &str, &[u8]); 12] = [
        ("status_text_invalid_utf8", "0xff is not UTF-8.", b"ok\xff"),
        (
            "status_text_overlong_utf8",
            "Overlong encoding of '/'.",
            b"\xc0\xaf",
        ),
        (
            "status_text_surrogate",
            "Encoded surrogate U+D800.",
            b"\xed\xa0\x80",
        ),
        ("status_text_newline", "Line feed (C0).", b"a\nb"),
        ("status_text_tab", "Tab (C0).", b"a\tb"),
        ("status_text_nul", "NUL (C0).", b"a\x00b"),
        ("status_text_del", "DEL U+007F.", b"a\x7fb"),
        (
            "status_text_c1_nel",
            "U+0085 NEXT LINE (C1).",
            "a\u{85}b".as_bytes(),
        ),
        (
            "status_text_rlo",
            "U+202E RIGHT-TO-LEFT OVERRIDE.",
            "a\u{202e}b".as_bytes(),
        ),
        (
            "status_text_lri",
            "U+2066 LEFT-TO-RIGHT ISOLATE.",
            "a\u{2066}b".as_bytes(),
        ),
        (
            "status_text_rlm",
            "U+200F RIGHT-TO-LEFT MARK.",
            "a\u{200f}b".as_bytes(),
        ),
        (
            "status_text_line_separator",
            "U+2028 LINE SEPARATOR.",
            "a\u{2028}b".as_bytes(),
        ),
    ];
    for (name, desc, text) in bad_texts {
        let len = u8::try_from(text.len()).unwrap();
        v.push(invalid(name, desc, status(status_text_payload(len, text))));
    }
    v.push(invalid(
        "status_text_alm",
        "U+061C ARABIC LETTER MARK.",
        status(status_text_payload(4, "a\u{61c}b".as_bytes())),
    ));
    v.push(invalid(
        "status_text_paragraph_separator",
        "U+2029 PARAGRAPH SEPARATOR.",
        status(status_text_payload(5, "a\u{2029}b".as_bytes())),
    ));

    json!({
        "description": "Bonghwa wire format v1 frame vectors. Generated by core/tests/vectors.rs. Public keys and signatures are arbitrary bytes; Phase 1 checks only sender_key_id = SHA-256(public_key)[0..8].",
        "vectors": v,
    })
}

fn link_valid(name: &str, description: &str, bytes: Vec<u8>) -> Value {
    let pdu = LinkPdu::decode(&bytes).unwrap();
    json!({
        "name": name,
        "description": description,
        "hex": hex(&bytes),
        "expect": { "ok": {
            "frag_id": pdu.header.frag_id,
            "frag_index": pdu.header.frag_index,
            "frag_count": pdu.header.frag_count,
            "data": hex(pdu.data),
        }},
    })
}

fn link_invalid(name: &str, description: &str, bytes: Vec<u8>) -> Value {
    let err = LinkPdu::decode(&bytes).expect_err(name);
    json!({
        "name": name,
        "description": description,
        "hex": hex(&bytes),
        "expect": { "error": error_json(&err) },
    })
}

fn build_link_vectors() -> Value {
    let v = vec![
        link_valid(
            "single_fragment",
            "frag 0 of 1, one data byte.",
            vec![1, 7, 0, 1, 0xaa],
        ),
        link_valid(
            "middle_fragment",
            "frag 1 of 3.",
            vec![1, 7, 1, 3, 0xaa, 0xbb],
        ),
        link_valid(
            "last_of_32",
            "frag 31 of 32 (maximum count).",
            vec![1, 0xff, 31, 32, 0xaa],
        ),
        link_invalid("header_only", "4 bytes, no data.", vec![1, 0, 0, 1]),
        link_invalid("empty", "Empty input.", vec![]),
        link_invalid("link_kind_0", "link_kind 0x00.", vec![0, 0, 0, 1, 0xaa]),
        link_invalid(
            "link_kind_2",
            "link_kind 0x02 is reserved for Phase 2.",
            vec![2, 0, 0, 1, 0xaa],
        ),
        link_invalid("frag_count_0", "frag_count 0.", vec![1, 0, 0, 0, 0xaa]),
        link_invalid(
            "frag_count_33",
            "frag_count above 32.",
            vec![1, 0, 0, 33, 0xaa],
        ),
        link_invalid(
            "frag_index_equals_count",
            "frag_index 2 of 2.",
            vec![1, 0, 2, 2, 0xaa],
        ),
    ];
    json!({
        "description": "Bonghwa wire format v1 link PDU vectors. Generated by core/tests/vectors.rs.",
        "vectors": v,
    })
}

fn build_fragmentation_vectors() -> Value {
    let mut v = Vec::new();
    let cases: [(&str, Frame, usize, u8); 6] = [
        ("status_korean_mtu20", status_korean(), 20, 0),
        ("status_korean_mtu182", status_korean(), 182, 1),
        ("status_max_mtu20", status_max(), 20, 2),
        ("status_max_mtu182", status_max(), 182, 3),
        ("status_max_mtu512", status_max(), 512, 4),
        ("status_max_mtu600_clamped", status_max(), 600, 255),
    ];
    for (name, frame, mtu, frag_id) in cases {
        let bytes = frame.encode().unwrap();
        let pdus = fragment(&bytes, frag_id, mtu).unwrap();
        v.push(json!({
            "name": name,
            "max_write_len": mtu,
            "frag_id": frag_id,
            "frame_hex": hex(&bytes),
            "pdus": pdus.iter().map(|p| hex(p)).collect::<Vec<_>>(),
        }));
    }
    json!({
        "description": "Bonghwa wire format v1 fragmentation vectors. max_write_len above 512 is clamped to 512. Generated by core/tests/vectors.rs.",
        "vectors": v,
    })
}

// ---------------------------------------------------------------------------
// Golden-file plumbing
// ---------------------------------------------------------------------------

fn path(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../spec/test-vectors")
        .join(name)
}

fn check_or_regen(name: &str, value: Value) {
    let text = serde_json::to_string_pretty(&value).unwrap() + "\n";
    let p = path(name);
    if regenerating() {
        std::fs::write(&p, text).unwrap();
        return;
    }
    let committed = std::fs::read_to_string(&p)
        .unwrap_or_else(|_| panic!("{name} missing; run with BONGHWA_REGEN_VECTORS=1 to generate"));
    assert!(
        committed == text,
        "{name} differs from the generated vectors; if the change is intended, regenerate with BONGHWA_REGEN_VECTORS=1"
    );
}

fn regenerating() -> bool {
    std::env::var_os("BONGHWA_REGEN_VECTORS").is_some()
}

/// Loads a committed vector file. Returns nothing while regenerating, because
/// the generator tests may not have written the files yet.
fn load(name: &str) -> Vec<Value> {
    if regenerating() {
        return Vec::new();
    }
    let text = std::fs::read_to_string(path(name)).unwrap();
    let doc: Value = serde_json::from_str(&text).unwrap();
    doc["vectors"].as_array().unwrap().clone()
}

#[test]
fn frame_vectors_are_current() {
    check_or_regen("frames.json", build_frame_vectors());
}

#[test]
fn link_vectors_are_current() {
    check_or_regen("link_pdus.json", build_link_vectors());
}

#[test]
fn fragmentation_vectors_are_current() {
    check_or_regen("fragmentation.json", build_fragmentation_vectors());
}

#[test]
fn committed_frame_vectors_decode_as_recorded() {
    for vec in load("frames.json") {
        let name = vec["name"].as_str().unwrap();
        let bytes = unhex(vec["hex"].as_str().unwrap());
        match Frame::decode(&bytes) {
            Ok(frame) => {
                assert_eq!(
                    frame_json(&frame, &bytes),
                    vec["expect"]["ok"],
                    "vector {name}"
                );
                assert_eq!(frame.encode().unwrap(), bytes, "re-encode {name}");
            }
            Err(e) => assert_eq!(error_json(&e), vec["expect"]["error"], "vector {name}"),
        }
    }
}

#[test]
fn committed_link_vectors_decode_as_recorded() {
    for vec in load("link_pdus.json") {
        let name = vec["name"].as_str().unwrap();
        let bytes = unhex(vec["hex"].as_str().unwrap());
        match LinkPdu::decode(&bytes) {
            Ok(pdu) => {
                let ok = &vec["expect"]["ok"];
                assert_eq!(ok["frag_id"], pdu.header.frag_id, "{name}");
                assert_eq!(ok["frag_index"], pdu.header.frag_index, "{name}");
                assert_eq!(ok["frag_count"], pdu.header.frag_count, "{name}");
                assert_eq!(ok["data"], hex(pdu.data), "{name}");
            }
            Err(e) => assert_eq!(error_json(&e), vec["expect"]["error"], "vector {name}"),
        }
    }
}

#[test]
fn committed_fragmentation_vectors_reassemble() {
    for vec in load("fragmentation.json") {
        let name = vec["name"].as_str().unwrap();
        let frame = unhex(vec["frame_hex"].as_str().unwrap());
        let mtu = usize::try_from(vec["max_write_len"].as_u64().unwrap()).unwrap();
        let frag_id = u8::try_from(vec["frag_id"].as_u64().unwrap()).unwrap();
        let pdus: Vec<Vec<u8>> = vec["pdus"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| unhex(p.as_str().unwrap()))
            .collect();
        assert_eq!(fragment(&frame, frag_id, mtu).unwrap(), pdus, "{name}");
        let mut r = Reassembler::new(mtu).unwrap();
        let mut out = None;
        for (i, pdu) in pdus.iter().enumerate() {
            match r.push(Instant::from_millis(0), pdu).unwrap() {
                Push::Incomplete => assert!(i + 1 < pdus.len(), "{name}"),
                Push::Complete(f) => out = Some(f),
            }
        }
        assert_eq!(out.as_deref(), Some(frame.as_slice()), "{name}");
    }
}
