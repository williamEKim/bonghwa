//! Shared driver for the `node_inputs` fuzz target and the
//! `node_inputs_stats` example, which replays a corpus and reports how many
//! signed frames got past verification and freshness into the relay path.
//!
//! The node runs with a reduced configuration ([`fuzz_config`]) so that
//! inputs of at most [`MAX_OPS`] steps can fill the origination table, the
//! dedup partitions, the SOS store, and the store-and-forward list. The code
//! paths are the same as with the defaults; only the bounds are smaller.

pub mod sos_store;

use arbitrary::Arbitrary;
use bonghwa_core::Signer;
use bonghwa_core::auth::{InsecureTestSigner, InsecureTestVerifier};
use bonghwa_core::dedup::{DedupStats, Partition};
use bonghwa_core::frag::fragment;
use bonghwa_core::limits::MAX_FRAME_LEN;
use bonghwa_core::rng::SplitMix64;
use bonghwa_core::sos::SosStoreStats;
use bonghwa_core::wire::{
    Ack, AckKind, CancelReason, Frame, Hello, Payload, Sos, SosCancel, SosKind, Status, StatusCode,
    TTL_OFFSET,
};
use bonghwa_core::{
    Config, Instant, KeyId, LinkId, LinkRole, MessageId, Node, NodeStats, Now, PublicKey, SosRef,
    SosRequest, StatusRequest, UnixSeconds,
};

const UNIX_BASE: u32 = 1_767_225_600;

/// Ops executed per input; the rest are ignored. Short inputs run faster
/// and minimize better.
pub const MAX_OPS: usize = 128;

/// Default configuration with bounds small enough to reach in `MAX_OPS`
/// steps: origination table 8 keys, dedup 16 + 16 entries (quota 4 per
/// link), SOS store 24 incidents (quota 6 per link), forward list 16
/// (default). Budgets and windows are the defaults.
pub fn fuzz_config() -> Config {
    Config {
        origin_table_capacity: 8,
        dedup_critical_capacity: 16,
        dedup_normal_capacity: 16,
        sos_store_capacity: 24,
        ..Config::default()
    }
}

fn quota(capacity: usize, percent: usize) -> usize {
    (capacity.saturating_mul(percent) / 100).max(1)
}

/// Signer for the `n`-th fresh key of a run.
fn fresh_signer(n: u32) -> InsecureTestSigner {
    let mut k = [0xA5u8; 32];
    k[..4].copy_from_slice(&n.to_le_bytes());
    InsecureTestSigner::with_key(PublicKey(k))
}

fn ts_offset(ts: &Ts) -> i64 {
    match ts {
        Ts::Near(n) => -1_210 + i64::from(*n) * 1_520 / 255,
        Ts::Far(o) => i64::from(*o),
    }
}

/// Payload of a signed frame.
#[derive(Debug, Arbitrary)]
pub enum Body {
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
    /// ACK that references an earlier signed frame of this run (reaches
    /// the ack-of-ack check when that frame was an ACK).
    AckOf {
        index: u8,
        responder: bool,
    },
    /// ACK of this node's active incident (reaches `AckReceived`).
    AckMine {
        responder: bool,
    },
}

/// Frame timestamp. `Near` lands inside the default freshness window
/// (-1200 s .. +300 s) most of the time; `Far` is unconstrained.
#[derive(Debug, Arbitrary)]
pub enum Ts {
    /// Offset `-1200 + n * 1500 / 255` seconds, plus a little overshoot.
    Near(u8),
    /// Arbitrary offset in seconds.
    Far(i32),
}

/// Damage applied to a signed frame. Mostly intact, so frames get past
/// verification.
#[derive(Debug, Arbitrary)]
pub enum Damage {
    /// Intact.
    None,
    /// Intact.
    None2,
    /// Intact.
    None3,
    /// One byte flipped.
    Flip(u16),
}

/// Body of a frame signed with a key used for nothing else.
#[derive(Debug, Arbitrary)]
pub enum FreshBody {
    /// SOS (fills the SOS store and the critical partition).
    Sos,
    /// SOS_CANCEL of a fresh incident (store entry in cancelled state).
    Cancel,
    /// STATUS (fills the normal partition).
    Status,
    /// ACK/RESPONDER (critical partition).
    Responder,
}

/// One input step.
#[derive(Debug, Arbitrary)]
pub enum Op {
    /// `1 + count % 24` intact frames, each signed with a key never used
    /// before in this run: fills the origination table (LRU eviction),
    /// dedup quotas and capacity, and the SOS store.
    Fresh {
        link: u8,
        count: u8,
        ttl: u8,
        ts: Ts,
        body: FreshBody,
    },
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
        ts: Ts,
        flags: u8,
        body: Body,
        damage: Damage,
    },
    /// Re-sends an earlier signed frame of this run with another TTL,
    /// possibly on another link (duplicates, TTL upgrades, TTL raising).
    Resend {
        index: u8,
        link: u8,
        ttl: u8,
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

fn payload(
    body: &Body,
    sent: &[(KeyId, MessageId, Vec<u8>)],
    mine: (KeyId, Option<MessageId>),
) -> Payload {
    match *body {
        Body::AckMine { responder } => Payload::Ack(Ack {
            kind: if responder {
                AckKind::Responder
            } else {
                AckKind::Heard
            },
            ref_sender_key_id: mine.0,
            ref_message_id: mine.1.unwrap_or(MessageId([1; 8])),
            ref_sos_seq: 0,
        }),
        Body::AckOf { index, responder } => {
            let (key, id) = sent
                .get(usize::from(index) % sent.len().max(1))
                .map(|(k, m, _)| (*k, *m))
                .unwrap_or((KeyId([1; 8]), MessageId([1; 8])));
            Payload::Ack(Ack {
                kind: if responder {
                    AckKind::Responder
                } else {
                    AckKind::Heard
                },
                ref_sender_key_id: key,
                ref_message_id: id,
                ref_sos_seq: 0,
            })
        }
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

/// Few link ids, so ops land on links that are up. 6 ids leave room for
/// duplicate links and link churn.
fn link_id(n: u8) -> LinkId {
    LinkId(u64::from(n % 6))
}

type TestNode = Node<SplitMix64, InsecureTestVerifier, InsecureTestSigner>;

fn send_frame(node: &mut TestNode, t: Now, l: LinkId, bytes: &[u8], frag_id: u8) {
    if let Ok(pdus) = fragment(bytes, frag_id, 20) {
        for p in &pdus {
            node.handle_pdu(t, l, p);
        }
    }
}

/// What one run did, for measuring how deep inputs reach.
#[derive(Debug, Default, Clone, Copy)]
pub struct Summary {
    /// Signed-frame ops delivered on a link that was up.
    pub signed_on_up_link: u64,
    /// Node counters at the end.
    pub stats: NodeStats,
    /// Dedup counters at the end.
    pub dedup: DedupStats,
    /// SOS store counters at the end.
    pub store: SosStoreStats,
}

/// Runs the ops against one node, checking every bound after every step.
pub fn run(ops: &[Op]) -> Summary {
    let mut summary = Summary::default();
    let config = fuzz_config();
    let mut fresh_keys = 0u32;
    let mut mono = 0u64;
    let mut skew = 0i64;
    let mut rng = SplitMix64::new(1);
    let signer = InsecureTestSigner::new(&mut rng);
    let Ok(mut node) = Node::new(config.clone(), now(0, 0), rng, InsecureTestVerifier, signer)
    else {
        return summary;
    };
    let signers: Vec<InsecureTestSigner> = (0..4u8)
        .map(|i| InsecureTestSigner::with_key(PublicKey([i + 1; 32])))
        .collect();
    let mut frag_id = 0u8;
    let mut buf = vec![0u8; 600];
    // Signed frames sent so far: (sender, message_id, bytes). Bounded.
    let mut sent: Vec<(KeyId, MessageId, Vec<u8>)> = Vec::new();

    let mut max_mono = 0u64;
    for op in ops.iter().take(MAX_OPS) {
        max_mono = max_mono.max(mono);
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
                let _ = node.link_up(t, link_id(*link), *write_len, role);
            }
            Op::LinkDown { link } => node.link_down(t, link_id(*link)),
            Op::RawPdu { link, bytes } => node.handle_pdu(t, link_id(*link), bytes),
            Op::Signed {
                link,
                signer,
                ttl,
                id,
                ts,
                flags,
                body,
                damage,
            } => {
                let s = &signers[usize::from(*signer % 4)];
                let ts = i64::from(t.unix.0) + ts_offset(ts);
                let frame = Frame {
                    ignorable_flags: *flags & 0xF0,
                    ttl: *ttl,
                    message_id: MessageId([id.max(&1).to_owned(); 8]),
                    sender_key_id: KeyId([0; 8]),
                    timestamp: ts.clamp(0, i64::from(u32::MAX)) as u32,
                    public_key: None,
                    payload: payload(body, &sent, (node.key_id(), node.active_incident())),
                    signature: Vec::new(),
                };
                let Ok(mut bytes) = s.sign_frame(&frame) else {
                    continue;
                };
                if let Damage::Flip(c) = damage {
                    let i = usize::from(*c) % bytes.len();
                    bytes[i] ^= 0x5A;
                } else if sent.len() < 64 {
                    let key = KeyId::from_public_key(&s.public_key());
                    sent.push((key, frame.message_id, bytes.clone()));
                }
                let l = link_id(*link);
                if node.peer_stats(l).is_some() {
                    summary.signed_on_up_link += 1;
                }
                frag_id = frag_id.wrapping_add(1);
                send_frame(&mut node, t, l, &bytes, frag_id);
            }
            Op::Fresh {
                link,
                count,
                ttl,
                ts,
                body,
            } => {
                let l = link_id(*link);
                let ts = (i64::from(t.unix.0) + ts_offset(ts)).clamp(0, i64::from(u32::MAX)) as u32;
                for _ in 0..1 + u32::from(*count % 24) {
                    fresh_keys = fresh_keys.wrapping_add(1);
                    let s = fresh_signer(fresh_keys);
                    let id = MessageId(u64::from(fresh_keys).to_le_bytes());
                    let payload = match body {
                        FreshBody::Sos => Payload::Sos(Sos {
                            incident_id: id,
                            sos_seq: 0,
                            kind: SosKind::FIRE,
                            people: 1,
                            battery: 50,
                            location: None,
                        }),
                        FreshBody::Cancel => Payload::SosCancel(SosCancel {
                            incident_id: id,
                            reason: CancelReason::RESOLVED,
                        }),
                        FreshBody::Status => Payload::Status(Status {
                            code: StatusCode::SAFE,
                            location: None,
                            text: None,
                        }),
                        FreshBody::Responder => Payload::Ack(Ack {
                            kind: AckKind::Responder,
                            ref_sender_key_id: KeyId([7; 8]),
                            ref_message_id: id,
                            ref_sos_seq: 0,
                        }),
                    };
                    let frame = Frame {
                        ignorable_flags: 0,
                        ttl: *ttl,
                        message_id: id,
                        sender_key_id: KeyId([0; 8]),
                        timestamp: ts,
                        public_key: None,
                        payload,
                        signature: Vec::new(),
                    };
                    let Ok(bytes) = s.sign_frame(&frame) else {
                        continue;
                    };
                    if sent.len() < 64 {
                        let key = KeyId::from_public_key(&s.public_key());
                        sent.push((key, id, bytes.clone()));
                    }
                    if node.peer_stats(l).is_some() {
                        summary.signed_on_up_link += 1;
                    }
                    frag_id = frag_id.wrapping_add(1);
                    send_frame(&mut node, t, l, &bytes, frag_id);
                }
            }
            Op::Resend { index, link, ttl } => {
                let Some((_, _, bytes)) = sent.get(usize::from(*index) % sent.len().max(1)) else {
                    continue;
                };
                let mut bytes = bytes.clone();
                bytes[TTL_OFFSET] = *ttl;
                let l = link_id(*link);
                if node.peer_stats(l).is_some() {
                    summary.signed_on_up_link += 1;
                }
                frag_id = frag_id.wrapping_add(1);
                send_frame(&mut node, t, l, &bytes, frag_id);
            }
            Op::Advance { ms } => mono = mono.saturating_add(u64::from(*ms % 3_600_000)),
            Op::Back { ms } => mono = mono.saturating_sub(u64::from(*ms)),
            Op::Wall { s } => skew = skew.saturating_add(i64::from(*s)),
            Op::Timeout => {
                node.handle_timeout(t);
                // Everything due was handled: the next deadline is in the
                // future, so a platform that sleeps until it never spins.
                // (Only meaningful when time did not go backwards.)
                if mono >= max_mono
                    && let Some(next) = node.poll_timeout()
                {
                    assert!(next > t.mono, "deadline {next:?} not after {:?}", t.mono);
                }
            }
            Op::Transmit { link, buf_len } => {
                let n = usize::from(*buf_len) % buf.len();
                let l = link_id(*link);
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
        // Pending relays belong to cached entries only.
        assert!(s.pending_relays <= s.dedup_critical + s.dedup_normal);
        // Relays waiting for the budget: one share per flow.
        let share = quota(config.link_queue_capacity, config.link_quota_percent);
        assert!(s.relay_ready <= bonghwa_core::queue::NUM_FLOWS * share);
        assert!(s.origin_keys <= config.origin_table_capacity);
        assert!(s.events == 0 && s.actions == 0);
        assert!(s.reassembly_bytes <= s.peers * MAX_FRAME_LEN);
        // Per-link shares: dedup quota eviction and SOS store quota.
        for (part, cap) in [
            (Partition::Critical, config.dedup_critical_capacity),
            (Partition::Normal, config.dedup_normal_capacity),
        ] {
            let q = quota(cap, config.link_quota_percent);
            let occ = node.dedup_occupancy(part);
            assert!(occ.iter().all(|n| *n <= q), "{part:?} {occ:?} > {q}");
            assert!(occ.iter().sum::<usize>() <= cap);
        }
        let q = quota(config.sos_store_capacity, config.link_quota_percent);
        let occ = node.sos_occupancy();
        assert!(occ.iter().all(|n| *n <= q), "store {occ:?} > {q}");
    }
    summary.stats = node.stats();
    summary.dedup = node.dedup_stats();
    summary.store = node.sos_store_stats();
    summary
}
