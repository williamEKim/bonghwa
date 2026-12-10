//! Fragments arbitrary frames and drops arbitrary PDUs the way a receiver
//! does when its byte budget is exhausted (`drop_for_budget`). Checks: `push`
//! never fails on well-formed fragments, a frame with no dropped PDU
//! reassembles to exactly its bytes, a frame with a dropped PDU never
//! completes, memory stays bounded, and the skip counter matches the number
//! of `Push::Skipped` results.
#![no_main]

use arbitrary::Arbitrary;
use bonghwa_core::frag::{Push, Reassembler, fragment};
use bonghwa_core::limits::MAX_FRAME_LEN;
use bonghwa_core::time::Instant;
use libfuzzer_sys::fuzz_target;

#[derive(Debug, Arbitrary)]
struct Input {
    max_write_len: u16,
    /// `(frame, frag_id, advance_ms before the frame's first PDU)`.
    frames: Vec<(Vec<u8>, u8, u16)>,
    /// Consumed one per PDU; missing entries mean "do not drop".
    drops: Vec<bool>,
}

fuzz_target!(|input: Input| {
    let Ok(mut r) = Reassembler::new(usize::from(input.max_write_len)) else {
        return;
    };
    let mut drops = input.drops.iter().copied();
    let mut now = 0u64;
    let mut skipped = 0u64;
    for (frame, frag_id, advance_ms) in &input.frames {
        let Ok(pdus) = fragment(frame, *frag_id, r.max_write_len()) else {
            continue;
        };
        now += u64::from(*advance_ms);
        let mut any_dropped = false;
        let mut out = None;
        for pdu in &pdus {
            if drops.next().unwrap_or(false) {
                any_dropped = true;
                r.drop_for_budget(Instant::from_millis(now), pdu);
            } else {
                match r.push(Instant::from_millis(now), pdu) {
                    Ok(Push::Complete(f)) => out = Some(f),
                    Ok(Push::Incomplete) => {}
                    Ok(Push::Skipped) => skipped += 1,
                    Err(e) => panic!("well-formed fragment rejected: {e}"),
                }
            }
            assert!(r.buffered_len() <= MAX_FRAME_LEN);
        }
        if any_dropped {
            assert!(out.is_none(), "frame with a dropped PDU completed");
        } else {
            assert_eq!(out.as_deref(), Some(frame.as_slice()));
        }
    }
    assert_eq!(r.stats().budget_skipped, skipped);
});
