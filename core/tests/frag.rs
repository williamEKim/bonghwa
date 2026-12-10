//! Fragmentation and reassembly tests.

use bonghwa_core::frag::{Fragmenter, Push, Reassembler, effective_write_len, fragment};
use bonghwa_core::limits::{MAX_FRAME_LEN, REASSEMBLY_TIMEOUT_MS};
use bonghwa_core::time::Instant;
use bonghwa_core::{DecodeError, FragError, ReassemblyError};

const T0: Instant = Instant::from_millis(1_000);

fn frame(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i * 7 + 3) as u8).collect()
}

fn reassemble(r: &mut Reassembler, now: Instant, pdus: &[Vec<u8>]) -> Option<Vec<u8>> {
    let mut out = None;
    for (i, pdu) in pdus.iter().enumerate() {
        match r.push(now, pdu).unwrap() {
            Push::Incomplete => assert!(i + 1 < pdus.len()),
            Push::Complete(f) => {
                assert_eq!(i + 1, pdus.len());
                out = Some(f);
            }
            Push::Skipped => panic!("unexpected skip"),
        }
    }
    out
}

#[test]
fn round_trip_all_write_lengths_and_sizes() {
    for mtu in 20..=520 {
        let eff = effective_write_len(mtu).unwrap();
        for len in [1, 15, 16, 17, 100, 181, 182, 183, 257, 314, 315] {
            let f = frame(len);
            let pdus = fragment(&f, 9, mtu).unwrap();
            assert_eq!(pdus.len(), len.div_ceil(eff - 4), "mtu {mtu} len {len}");
            assert!(pdus.len() <= 32);
            for (i, p) in pdus.iter().enumerate() {
                assert!(p.len() <= eff);
                if i + 1 < pdus.len() {
                    assert_eq!(p.len(), eff, "non-final PDUs are full");
                }
            }
            let mut r = Reassembler::new(mtu).unwrap();
            assert_eq!(reassemble(&mut r, T0, &pdus), Some(f));
            assert_eq!(r.buffered_len(), 0);
        }
    }
}

#[test]
fn max_frame_at_min_mtu_needs_20_pdus() {
    assert_eq!(fragment(&frame(315), 0, 20).unwrap().len(), 20);
    assert_eq!(fragment(&frame(257), 0, 182).unwrap().len(), 2);
}

#[test]
fn fragmenter_rejects_bad_input() {
    assert_eq!(
        Fragmenter::new(frame(10), 0, 19).err(),
        Some(FragError::LinkWriteLenTooSmall)
    );
    assert_eq!(
        Fragmenter::new(Vec::new(), 0, 20).err(),
        Some(FragError::EmptyFrame)
    );
    assert_eq!(
        Fragmenter::new(frame(MAX_FRAME_LEN + 1), 0, 512).err(),
        Some(FragError::FrameTooLong)
    );
}

#[test]
fn fragmenter_buffer_too_small_consumes_nothing() {
    let mut f = Fragmenter::new(frame(100), 0, 50).unwrap();
    let mut small = [0u8; 49];
    assert_eq!(f.write_next(&mut small), Err(FragError::BufferTooSmall));
    let mut buf = [0u8; 512];
    assert_eq!(f.write_next(&mut buf), Ok(Some(50)));
    assert_eq!(&buf[..4], &[1, 0, 0, 3]);
}

#[test]
fn reassembler_rejects_small_mtu_and_clamps_large() {
    assert!(Reassembler::new(19).is_err());
    assert_eq!(Reassembler::new(4096).unwrap().max_write_len(), 512);
}

#[test]
fn out_of_order_discards_buffer() {
    let pdus = fragment(&frame(100), 1, 20).unwrap();
    let mut r = Reassembler::new(20).unwrap();
    assert_eq!(r.push(T0, &pdus[0]), Ok(Push::Incomplete));
    assert_eq!(
        r.push(T0, &pdus[2]),
        Err(ReassemblyError::UnexpectedFragment)
    );
    assert_eq!(r.buffered_len(), 0);
    // The rest of the frame is now orphaned.
    assert_eq!(
        r.push(T0, &pdus[1]),
        Err(ReassemblyError::UnexpectedFragment)
    );
    let s = r.stats();
    assert_eq!(s.pdus_rejected, 2);
    assert_eq!(s.buffers_discarded, 1);
}

#[test]
fn duplicate_fragment_discards_buffer() {
    let pdus = fragment(&frame(100), 1, 20).unwrap();
    let mut r = Reassembler::new(20).unwrap();
    r.push(T0, &pdus[0]).unwrap();
    r.push(T0, &pdus[1]).unwrap();
    assert_eq!(
        r.push(T0, &pdus[1]),
        Err(ReassemblyError::UnexpectedFragment)
    );
}

#[test]
fn wrong_frag_id_or_count_discards_buffer() {
    let a = fragment(&frame(100), 1, 20).unwrap();
    let b = fragment(&frame(100), 2, 20).unwrap();
    let mut r = Reassembler::new(20).unwrap();
    r.push(T0, &a[0]).unwrap();
    assert_eq!(r.push(T0, &b[1]), Err(ReassemblyError::UnexpectedFragment));

    let c = fragment(&frame(60), 1, 20).unwrap(); // 4 fragments, same id
    r.push(T0, &a[0]).unwrap();
    assert_eq!(r.push(T0, &c[1]), Err(ReassemblyError::UnexpectedFragment));
}

#[test]
fn restart_with_index_zero_replaces_buffer() {
    let a = fragment(&frame(100), 1, 20).unwrap();
    let b = fragment(&frame(40), 2, 20).unwrap();
    let mut r = Reassembler::new(20).unwrap();
    r.push(T0, &a[0]).unwrap();
    r.push(T0, &a[1]).unwrap();
    assert_eq!(reassemble(&mut r, T0, &b), Some(frame(40)));
    assert_eq!(r.stats().buffers_discarded, 1);
    assert_eq!(r.stats().frames_completed, 1);
}

#[test]
fn timeout_discards_buffer() {
    let pdus = fragment(&frame(40), 1, 20).unwrap();
    let mut r = Reassembler::new(20).unwrap();
    r.push(T0, &pdus[0]).unwrap();
    assert_eq!(
        r.deadline(),
        Some(T0.saturating_add_millis(REASSEMBLY_TIMEOUT_MS))
    );
    let just_before = T0.saturating_add_millis(REASSEMBLY_TIMEOUT_MS - 1);
    assert_eq!(r.push(just_before, &pdus[1]), Ok(Push::Incomplete));
    let at_deadline = T0.saturating_add_millis(REASSEMBLY_TIMEOUT_MS);
    assert_eq!(
        r.push(at_deadline, &pdus[2]),
        Err(ReassemblyError::UnexpectedFragment)
    );
    assert_eq!(r.stats().buffers_timed_out, 1);
    assert_eq!(r.deadline(), None);
}

#[test]
fn expire_without_push() {
    let pdus = fragment(&frame(40), 1, 20).unwrap();
    let mut r = Reassembler::new(20).unwrap();
    r.push(T0, &pdus[0]).unwrap();
    assert!(!r.expire(T0.saturating_add_millis(1_999)));
    assert!(r.expire(T0.saturating_add_millis(2_000)));
    assert_eq!(r.buffered_len(), 0);
}

#[test]
fn pdu_longer_than_link_mtu_is_rejected() {
    let pdus = fragment(&frame(100), 1, 30).unwrap();
    let mut r = Reassembler::new(20).unwrap();
    assert_eq!(r.push(T0, &pdus[0]), Err(ReassemblyError::PduTooLong));
}

#[test]
fn oversize_frames_are_rejected() {
    let mut r = Reassembler::new(512).unwrap();
    // A single fragment with 316 data bytes.
    let mut pdu = vec![1, 0, 0, 1];
    pdu.extend(frame(316));
    assert_eq!(r.push(T0, &pdu), Err(ReassemblyError::FrameTooLong));

    // Two fragments of 200 data bytes each: the second exceeds 315.
    let mut p0 = vec![1, 5, 0, 2];
    p0.extend(frame(200));
    let mut p1 = vec![1, 5, 1, 2];
    p1.extend(frame(200));
    assert_eq!(r.push(T0, &p0), Ok(Push::Incomplete));
    assert_eq!(r.push(T0, &p1), Err(ReassemblyError::FrameTooLong));
    assert_eq!(r.buffered_len(), 0);
}

#[test]
fn many_tiny_fragments_stay_bounded() {
    // 32 fragments of 1 byte each: valid and bounded.
    let mut r = Reassembler::new(20).unwrap();
    for i in 0..32u8 {
        let res = r.push(T0, &[1, 9, i, 32, i]).unwrap();
        if i < 31 {
            assert_eq!(res, Push::Incomplete);
        } else {
            assert_eq!(res, Push::Complete((0..32).collect()));
        }
    }
}

#[test]
fn invalid_pdu_header_discards_buffer() {
    let pdus = fragment(&frame(40), 1, 20).unwrap();
    let mut r = Reassembler::new(20).unwrap();
    r.push(T0, &pdus[0]).unwrap();
    assert_eq!(
        r.push(T0, &[2, 1, 1, 3, 0]),
        Err(ReassemblyError::Decode(DecodeError::UnknownLinkKind(2)))
    );
    assert_eq!(r.buffered_len(), 0);
}
