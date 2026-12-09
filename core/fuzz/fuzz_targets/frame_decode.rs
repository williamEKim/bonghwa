//! Arbitrary bytes into the frame decoder. Checks: no panic, canonical
//! round-trip, and the signed region is computable for every valid frame.
#![no_main]

use bonghwa_core::limits::MAX_FRAME_LEN;
use bonghwa_core::wire::{Frame, signed_region};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(frame) = Frame::decode(data) {
        assert!(data.len() <= MAX_FRAME_LEN);
        let encoded = frame.encode().expect("a decoded frame must re-encode");
        assert_eq!(encoded, data, "decoding must be canonical");
        let region = signed_region(data).expect("valid frame has a signed region");
        assert!(region.len() <= 16 + data.len());
    }
});
