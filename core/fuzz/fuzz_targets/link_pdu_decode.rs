//! Arbitrary bytes into the link PDU decoder. Checks: no panic and header
//! round-trip.
#![no_main]

use bonghwa_core::wire::LinkPdu;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(pdu) = LinkPdu::decode(data) {
        assert!(!pdu.data.is_empty());
        assert!(pdu.header.frag_index < pdu.header.frag_count);
        let mut re = pdu.header.encode().to_vec();
        re.extend_from_slice(pdu.data);
        assert_eq!(re, data);
    }
});
