//! First byte selects the message type; the rest is the payload. Checks: no
//! panic and canonical round-trip.
#![no_main]

use bonghwa_core::wire::{MessageType, Payload};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((&t, rest)) = data.split_first() else {
        return;
    };
    let Some(msg_type) = MessageType::from_u8(t) else {
        return;
    };
    if let Ok(payload) = Payload::decode(msg_type, rest) {
        assert!(rest.len() <= msg_type.max_payload_len());
        let encoded = payload.encode().expect("a decoded payload must re-encode");
        assert_eq!(encoded, rest, "decoding must be canonical");
    }
});
