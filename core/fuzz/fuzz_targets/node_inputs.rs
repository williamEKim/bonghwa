//! Drives one node with an arbitrary sequence of link events, raw PDUs,
//! validly signed frames with arbitrary fields, application commands, and
//! time steps (including backward jumps). Checks: no panic, and every
//! bounded structure stays within its configured bound after every step.
#![no_main]

use arbitrary::Arbitrary;
use bonghwa_core::auth::{InsecureTestSigner, InsecureTestVerifier};
use bonghwa_core::frag::fragment;
use bonghwa_core::limits::MAX_FRAME_LEN;
use bonghwa_core::rng::SplitMix64;
use bonghwa_core::wire::{
    Ack, AckKind, CancelReason, Frame, Hello, Payload, Sos, SosCancel, SosKind, Status, StatusCode,
};
use bonghwa_core::{
    Config, Instant, KeyId, LinkId, LinkRole, MessageId, Node, Now, PublicKey, SosRef, SosRequest,
    StatusRequest, UnixSeconds,
};
use libfuzzer_sys::fuzz_target;

const UNIX_BASE: u32 = 1_767_225_600;

#[derive(Debug, Arbitrary)]
enum Body {
    Hello,
    Sos {
        incident: u8,
        seq: u16,
        kind: u8,
    },
    Cancel {
        incident: u8,
        reason: u8,
    },
    Status {
        code: u8,
    },
    Ack {
        responder: bool,
        key: u8,
        id: u8,
        seq: u16,
    },
}

#[derive(Debug, Arbitrary)]
enum Op {
    LinkUp {
        link: u8,
        write_len: u16,
        central: bool,
    },
    LinkDown {
        link: u8,
    },
    RawPdu {
        link: u8,
        bytes: Vec<u8>,
    },
    Signed {
        link: u8,
        signer: u8,
        ttl: u8,
        id: u8,
        ts_offset: i16,
        flags: u8,
        body: Body,
        corrupt: Option<u16>,
    },
    Advance {
        ms: u32,
    },
    Back {
        ms: u16,
    },
    Wall {
        s: i16,
    },
    Timeout,
    Transmit {
        link: u8,
        buf_len: u16,
    },
    SendSos,
    Cancel,
    SendStatus,
    Responder {
        key: u8,
        id: u8,
    },
}

fn now(mono: u64, wall_skew: i64) -> Now {
    let unix = i64::from(UNIX_BASE) + (mono / 1000) as i64 + wall_skew;
    Now {
        mono: Instant::from_millis(mono),
        unix: UnixSeconds(unix.clamp(0, i64::from(u32::MAX)) as u32),
    }
}

fn payload(body: &Body) -> Payload {
    match *body {
        Body::Hello => Payload::Hello(Hello {
            proto_min: 1,
            proto_max: 1,
            capabilities: 0,
            max_frame_len: MAX_FRAME_LEN as u16,
            active_sos: 0,
        }),
        Body::Sos {
            incident,
            seq,
            kind,
        } => Payload::Sos(Sos {
            incident_id: MessageId([incident.max(1); 8]),
            sos_seq: seq,
            kind: SosKind(kind),
            people: 1,
            battery: 50,
            location: None,
        }),
        Body::Cancel { incident, reason } => Payload::SosCancel(SosCancel {
            incident_id: MessageId([incident.max(1); 8]),
            reason: CancelReason(reason),
        }),
        Body::Status { code } => Payload::Status(Status {
            code: StatusCode(code),
            location: None,
            text: None,
        }),
        Body::Ack {
            responder,
            key,
            id,
            seq,
        } => Payload::Ack(Ack {
            kind: if responder {
                AckKind::Responder
            } else {
                AckKind::Heard
            },
            ref_sender_key_id: KeyId([key; 8]),
            ref_message_id: MessageId([id.max(1); 8]),
            ref_sos_seq: seq,
        }),
    }
}

fuzz_target!(|ops: Vec<Op>| {
    let config = Config::default();
    let mut mono = 0u64;
    let mut skew = 0i64;
    let mut rng = SplitMix64::new(1);
    let signer = InsecureTestSigner::new(&mut rng);
    let Ok(mut node) = Node::new(config.clone(), now(0, 0), rng, InsecureTestVerifier, signer)
    else {
        return;
    };
    let signers: Vec<InsecureTestSigner> = (0..4u8)
        .map(|i| InsecureTestSigner::with_key(PublicKey([i + 1; 32])))
        .collect();
    let mut frag_id = 0u8;
    let mut buf = vec![0u8; 600];

    for op in ops.iter().take(512) {
        let t = now(mono, skew);
        match op {
            Op::LinkUp {
                link,
                write_len,
                central,
            } => {
                let role = if *central {
                    LinkRole::Central
                } else {
                    LinkRole::Peripheral
                };
                let _ = node.link_up(t, LinkId(u64::from(*link % 20)), *write_len, role);
            }
            Op::LinkDown { link } => node.link_down(t, LinkId(u64::from(*link % 20))),
            Op::RawPdu { link, bytes } => node.handle_pdu(t, LinkId(u64::from(*link % 20)), bytes),
            Op::Signed {
                link,
                signer,
                ttl,
                id,
                ts_offset,
                flags,
                body,
                corrupt,
            } => {
                let s = &signers[usize::from(*signer % 4)];
                let ts = i64::from(t.unix.0) + i64::from(*ts_offset);
                let frame = Frame {
                    ignorable_flags: *flags & 0xF0,
                    ttl: *ttl,
                    message_id: MessageId([id.max(&1).to_owned(); 8]),
                    sender_key_id: KeyId([0; 8]),
                    timestamp: ts.clamp(0, i64::from(u32::MAX)) as u32,
                    public_key: None,
                    payload: payload(body),
                    signature: Vec::new(),
                };
                let Ok(mut bytes) = s.sign_frame(&frame) else {
                    continue;
                };
                if let Some(c) = corrupt {
                    let i = usize::from(*c) % bytes.len();
                    bytes[i] ^= 0x5A;
                }
                frag_id = frag_id.wrapping_add(1);
                let Ok(pdus) = fragment(&bytes, frag_id, 20) else {
                    continue;
                };
                let l = LinkId(u64::from(*link % 20));
                for p in &pdus {
                    node.handle_pdu(t, l, p);
                }
            }
            Op::Advance { ms } => mono = mono.saturating_add(u64::from(*ms % 3_600_000)),
            Op::Back { ms } => mono = mono.saturating_sub(u64::from(*ms)),
            Op::Wall { s } => skew = skew.saturating_add(i64::from(*s)),
            Op::Timeout => node.handle_timeout(t),
            Op::Transmit { link, buf_len } => {
                let n = usize::from(*buf_len) % buf.len();
                let l = LinkId(u64::from(*link % 20));
                let mut guard = 0;
                while let Some(len) = node.poll_transmit(t, l, &mut buf[..n]) {
                    assert!(len <= n && len <= 512);
                    guard += 1;
                    assert!(guard <= 100_000);
                }
            }
            Op::SendSos => {
                let _ = node.send_sos(
                    t,
                    SosRequest {
                        kind: SosKind::FIRE,
                        people: 1,
                        battery: 10,
                        location: None,
                    },
                );
            }
            Op::Cancel => {
                let _ = node.cancel_sos(t, CancelReason::RESOLVED);
            }
            Op::SendStatus => {
                let _ = node.send_status(
                    t,
                    StatusRequest {
                        code: StatusCode::SAFE,
                        location: None,
                        text: None,
                    },
                );
            }
            Op::Responder { key, id } => {
                let _ = node.send_responder_ack(
                    t,
                    SosRef {
                        sender: KeyId([*key; 8]),
                        incident_id: MessageId([id.max(&1).to_owned(); 8]),
                        sos_seq: 0,
                    },
                );
            }
        }
        while node.poll_action().is_some() {}
        while node.poll_event().is_some() {}

        let s = node.sizes();
        assert!(s.peers <= config.max_links);
        assert!(s.dedup_critical <= config.dedup_critical_capacity);
        assert!(s.dedup_normal <= config.dedup_normal_capacity);
        assert!(s.sos_store <= config.sos_store_capacity);
        assert!(s.queued_frames <= config.global_queue_capacity);
        assert!(s.pending_relays <= config.dedup_critical_capacity + config.dedup_normal_capacity);
        assert!(s.origin_keys <= config.origin_table_capacity);
        assert!(s.events == 0 && s.actions == 0);
        assert!(s.reassembly_bytes <= s.peers * MAX_FRAME_LEN);
    }
});
