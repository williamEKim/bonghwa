//! Drives one reassembler with (a) a sequence of arbitrary PDUs and time
//! steps, and (b) a valid fragmentation of an arbitrary frame interleaved
//! with arbitrary noise. Checks: no panic, memory stays bounded, completed
//! frames are never larger than MAX_FRAME_LEN, and a clean valid
//! fragmentation always reassembles to the original bytes.
#![no_main]

use arbitrary::Arbitrary;
use bonghwa_core::frag::{Push, Reassembler, fragment};
use bonghwa_core::limits::MAX_FRAME_LEN;
use bonghwa_core::time::Instant;
use libfuzzer_sys::fuzz_target;

#[derive(Debug, Arbitrary)]
struct Step {
    advance_ms: u16,
    pdu: Vec<u8>,
}

#[derive(Debug, Arbitrary)]
struct Input {
    max_write_len: u16,
    noise: Vec<Step>,
    frame: Vec<u8>,
    frag_id: u8,
}

fuzz_target!(|input: Input| {
    let Ok(mut r) = Reassembler::new(usize::from(input.max_write_len)) else {
        return;
    };
    let mut now = 0u64;
    for step in &input.noise {
        now += u64::from(step.advance_ms);
        if let Ok(Push::Complete(f)) = r.push(Instant::from_millis(now), &step.pdu) {
            assert!(!f.is_empty() && f.len() <= MAX_FRAME_LEN);
        }
        assert!(r.buffered_len() <= MAX_FRAME_LEN);
    }

    // A clean valid fragmentation must reassemble exactly, whatever state the
    // noise left behind (index 0 restarts the buffer).
    let Ok(pdus) = fragment(&input.frame, input.frag_id, r.max_write_len()) else {
        return;
    };
    let mut out = None;
    for pdu in &pdus {
        match r.push(Instant::from_millis(now), pdu) {
            Ok(Push::Complete(f)) => out = Some(f),
            Ok(Push::Incomplete) => {}
            Ok(Push::Skipped) => panic!("skip without a budget drop"),
            Err(e) => panic!("valid fragment rejected: {e}"),
        }
    }
    assert_eq!(out.as_deref(), Some(input.frame.as_slice()));
});
