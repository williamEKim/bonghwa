//! Node integration tests over a small in-memory network with the insecure
//! test signer and verifier. Requires the `sim` feature.

mod net;

use bonghwa_core::auth::{InsecureTestSigner, InsecureTestVerifier};
use bonghwa_core::dedup::Partition;
use bonghwa_core::rng::SplitMix64;
use bonghwa_core::wire::{
    AckKind, CancelReason, Frame, MessageType, Payload, SosKind, StatusCode, TTL_OFFSET, Text,
};
use bonghwa_core::{
    AppEvent, Config, KeyId, LinkId, LinkRole, MessageId, Node, NodeError, Now, PublicKey, SosRef,
    SosRequest, StatusRequest,
};
use net::{Net, UNIX_BASE, WRITE_LEN, now_at};

type TestNode = Node<SplitMix64, InsecureTestVerifier, InsecureTestSigner>;

fn make(seed: u64) -> impl FnMut(usize, Now) -> TestNode {
    move |i, now| {
        let mut rng = SplitMix64::new(seed ^ (i as u64 + 1).wrapping_mul(0x9E37_79B9));
        let signer = InsecureTestSigner::new(&mut rng);
        Node::new(Config::default(), now, rng, InsecureTestVerifier, signer).unwrap()
    }
}

fn sos_req() -> SosRequest {
    SosRequest {
        kind: SosKind::TRAPPED,
        people: 2,
        battery: 40,
        location: None,
    }
}

fn sos_events(events: &[AppEvent]) -> Vec<&AppEvent> {
    events
        .iter()
        .filter(|e| matches!(e, AppEvent::SosReceived { .. }))
        .collect()
}

/// Returns the frame inside a single-fragment PDU.
fn frame_of(pdu: &[u8]) -> Option<Frame> {
    if pdu.len() < 4 || pdu[3] != 1 {
        return None;
    }
    Frame::decode(&pdu[4..]).ok()
}

/// Wraps a frame in single-fragment PDUs (it must fit one PDU at WRITE_LEN).
fn pdu_of(frame: &[u8], frag_id: u8) -> Vec<u8> {
    let pdus =
        bonghwa_core::frag::fragment(frame, frag_id, usize::from(WRITE_LEN)).expect("fragment");
    assert_eq!(pdus.len(), 1);
    pdus.into_iter().next().unwrap()
}

#[test]
#[cfg(not(feature = "unauthenticated"))]
fn no_insecure_warning_with_authenticating_verifier() {
    let mut n = make(1)(0, now_at(0));
    assert!(n.poll_event().is_none());
}

#[test]
fn invalid_config_is_rejected() {
    let mut rng = SplitMix64::new(1);
    let signer = InsecureTestSigner::new(&mut rng);
    let config = Config {
        freshness_past_s: 40 * 60,
        ..Config::default()
    };
    let r = Node::new(config, now_at(0), rng, InsecureTestVerifier, signer);
    assert!(matches!(r, Err(NodeError::Config(_))));
}

#[test]
fn sos_crosses_five_hops_with_decreasing_ttl() {
    let mut net = Net::line(6, make(7));
    net.record = true;
    net.run_for(1_000);
    let incident = net.nodes[0]
        .send_sos(now_at(net.now_ms), sos_req())
        .unwrap();
    let sender = net.nodes[0].key_id();
    net.run_for(5_000);

    for i in 1..6 {
        let ev = net.take_events(i);
        let s = sos_events(&ev);
        assert_eq!(s.len(), 1, "node {i} got {s:?}");
        let AppEvent::SosReceived {
            sender: got,
            incident_id,
            first_hop,
            ..
        } = s[0]
        else {
            unreachable!()
        };
        assert_eq!(*got, sender);
        assert_eq!(*incident_id, incident);
        assert_eq!(*first_hop, i == 1, "first_hop only at the neighbor");
    }

    // TTL on the wire: the default SOS TTL (8) from the origin, then one
    // less per hop.
    let origin_ttl = Config::default().sos_ttl;
    for hop in 0..5 {
        let ttl = net
            .trace
            .iter()
            .filter(|(from, to, _)| *from == hop && *to == hop + 1)
            .filter_map(|(_, _, p)| frame_of(p))
            .find(|f| f.msg_type() == MessageType::Sos)
            .map(|f| f.ttl)
            .unwrap();
        assert_eq!(ttl, origin_ttl - u8::try_from(hop).unwrap());
    }

    // The neighbor sent HEARD to the origin; no one else did.
    let heard: Vec<_> = net
        .take_events(0)
        .into_iter()
        .filter(|e| {
            matches!(
                e,
                AppEvent::AckReceived {
                    kind: AckKind::Heard,
                    ..
                }
            )
        })
        .collect();
    assert_eq!(heard.len(), 1);
}

#[test]
fn ttl_limits_reach() {
    let mut net = Net::line(16, make(8));
    net.run_for(1_000);
    net.nodes[0]
        .send_sos(now_at(net.now_ms), sos_req())
        .unwrap();
    net.run_for(5_000);
    // Origin TTL t reaches nodes 1..=t+1 (design S1); default t = 8.
    let reach = usize::from(Config::default().sos_ttl) + 1;
    for i in 1..16 {
        let got = !sos_events(&net.take_events(i)).is_empty();
        assert_eq!(got, i <= reach, "node {i}");
    }
}

#[test]
fn clique_delivers_once_and_relays_at_most_twice() {
    let n = 6;
    let mut net = Net::new(n, make(9));
    for a in 0..n {
        for b in a + 1..n {
            net.connect(a, b);
        }
    }
    net.run_for(1_000);
    net.nodes[0]
        .send_sos(now_at(net.now_ms), sos_req())
        .unwrap();
    net.run_for(5_000);
    for i in 1..n {
        assert_eq!(sos_events(&net.take_events(i)).len(), 1);
        let st = net.nodes[i].stats();
        assert!(st.relayed <= 2, "node {i} relayed {}", st.relayed);
    }
    let dups: u64 = (1..n).map(|i| net.nodes[i].stats().duplicates).sum();
    assert!(dups > 0);
    // Full clique: every node already heard it from the origin, so counter
    // suppression should cancel most relays.
    let total: u64 = (1..n).map(|i| net.nodes[i].stats().relayed).sum();
    let suppressed: u64 = (1..n).map(|i| net.nodes[i].stats().relay_suppressed).sum();
    assert!(total + suppressed >= u64::try_from(n - 1).unwrap());
}

#[test]
fn beacons_follow_schedule_and_key_is_pinned() {
    let mut net = Net::line(2, make(10));
    net.run_for(1_000);
    let start = net.now_ms;
    let key = net.nodes[0].key_id();
    net.nodes[0]
        .send_sos(now_at(net.now_ms), sos_req())
        .unwrap();
    // 0, 30 s, 60 s, then every 120 s: in 20 min 1 + 2 + 9 = 12 beacons
    // (60 s + 9 * 120 s = 1140 s <= 1200 s).
    net.run_until(start + 20 * 60 * 1000);
    let beacons = sos_events(&net.take_events(1)).len();
    assert_eq!(beacons, 12);
    // No rotation while the incident is active, although 15 min passed.
    assert_eq!(net.nodes[0].key_id(), key);
    assert_eq!(net.nodes[0].stats().key_rotations, 0);
}

#[test]
fn cancel_stops_beacons_reaches_far_nodes_and_rotates_key() {
    let mut net = Net::line(4, make(11));
    net.run_for(1_000);
    let key = net.nodes[0].key_id();
    let incident = net.nodes[0]
        .send_sos(now_at(net.now_ms), sos_req())
        .unwrap();
    net.run_for(10_000);
    net.nodes[0]
        .cancel_sos(now_at(net.now_ms), CancelReason::RESOLVED)
        .unwrap();
    net.run_for(1_000);
    let ev = net.take_events(3);
    assert!(ev.iter().any(|e| matches!(
        e,
        AppEvent::SosCancelled { sender, incident_id, reason }
            if *sender == key && *incident_id == incident && *reason == CancelReason::RESOLVED
    )));
    // Cancel repeats at 0, 30 s, 90 s, then the incident closes and the key
    // rotates. No beacons after the cancel.
    net.run_for(120_000);
    assert!(sos_events(&net.take_events(3)).is_empty());
    assert_eq!(net.nodes[0].active_incident(), None);
    assert_ne!(net.nodes[0].key_id(), key);
    assert_eq!(net.nodes[0].stats().key_rotations, 1);
    // A new incident can start.
    assert!(net.nodes[0].send_sos(now_at(net.now_ms), sos_req()).is_ok());
}

#[test]
fn responder_ack_reaches_origin_over_hops() {
    let mut net = Net::line(4, make(12));
    net.run_for(1_000);
    let incident = net.nodes[0]
        .send_sos(now_at(net.now_ms), sos_req())
        .unwrap();
    let sender = net.nodes[0].key_id();
    net.run_for(2_000);
    net.take_events(0);
    net.nodes[3]
        .send_responder_ack(
            now_at(net.now_ms),
            SosRef {
                sender,
                incident_id: incident,
                sos_seq: 0,
            },
        )
        .unwrap();
    net.run_for(2_000);
    let from = net.nodes[3].key_id();
    assert!(net.take_events(0).iter().any(|e| matches!(
        e,
        AppEvent::AckReceived { kind: AckKind::Responder, from: f, incident_id, .. }
            if *f == from && *incident_id == incident
    )));
}

#[test]
fn status_is_delivered_with_text() {
    let mut net = Net::line(3, make(13));
    net.run_for(1_000);
    let text = Text::new("물 필요 / need water").unwrap();
    net.nodes[0]
        .send_status(
            now_at(net.now_ms),
            StatusRequest {
                code: StatusCode::NEED_SUPPLIES,
                location: None,
                text: Some(text.clone()),
            },
        )
        .unwrap();
    net.run_for(3_000);
    assert!(net.take_events(2).iter().any(|e| matches!(
        e,
        AppEvent::StatusReceived { status, .. } if status.text.as_ref() == Some(&text)
    )));
}

#[test]
fn store_and_forward_to_late_link() {
    let mut net = Net::line(2, make(14));
    net.add_isolated_check();
    net.run_for(1_000);
    net.nodes[0]
        .send_sos(now_at(net.now_ms), sos_req())
        .unwrap();
    net.run_for(2_000);
    // Node 0 leaves before its next beacon; node 2 arrives near node 1.
    net.disconnect(0, 1);
    net.connect(1, 2);
    net.run_for(1_000);
    let ev = net.take_events(2);
    assert_eq!(sos_events(&ev).len(), 1, "stored beacon forwarded");
    assert_eq!(net.nodes[1].stats().stored_forwarded, 1);
}

trait Isolated {
    fn add_isolated_check(&mut self);
}

impl Isolated for Net<SplitMix64, InsecureTestVerifier, InsecureTestSigner> {
    /// Adds a third node with no links (used by `store_and_forward_to_late_link`).
    fn add_isolated_check(&mut self) {
        let now = self.now();
        let node = make(99)(2, now);
        self.nodes.push(node);
        self.events.push(Vec::new());
        self.disconnects.push(Vec::new());
        self.links.push(Vec::new());
    }
}

/// Captures the SOS frame node 0 sent to node 1.
fn capture_sos(net: &mut Net<SplitMix64, InsecureTestVerifier, InsecureTestSigner>) -> Vec<u8> {
    net.record = true;
    net.nodes[0]
        .send_sos(now_at(net.now_ms), sos_req())
        .unwrap();
    net.run_for(2_000);
    net.trace
        .iter()
        .filter(|(f, t, _)| *f == 0 && *t == 1)
        .find_map(|(_, _, p)| {
            frame_of(p)
                .filter(|f| f.msg_type() == MessageType::Sos)
                .map(|_| p[4..].to_vec())
        })
        .unwrap()
}

#[test]
fn tampered_frame_is_rejected() {
    let mut net = Net::line(2, make(15));
    net.connect_spare();
    net.run_for(1_000);
    let mut frame = capture_sos(&mut net);
    let last = frame.len() - 70; // inside the payload, before the signature
    frame[last] ^= 0x01;
    let before = net.nodes[2].stats().invalid_signature;
    let now = now_at(net.now_ms);
    net.nodes[2].handle_pdu(now, LinkId(1), &pdu_of(&frame, 7));
    assert_eq!(net.nodes[2].stats().invalid_signature, before + 1);
    // The filter drops all traffic from node 1, so the only input was the
    // tampered frame.
    assert!(sos_events(&net.take_events(2)).is_empty());
}

trait Spare {
    fn connect_spare(&mut self);
}

impl Spare for Net<SplitMix64, InsecureTestVerifier, InsecureTestSigner> {
    /// Adds node 2 linked to node 1 with no traffic filter. Node 2 drops
    /// everything from node 1 so injected frames are the only input.
    fn connect_spare(&mut self) {
        self.add_isolated_check();
        self.connect(1, 2);
        self.filter = Box::new(|(from, to, _)| !(*from == 1 && *to == 2));
    }
}

#[test]
fn ttl_raising_replay_relays_at_most_twice() {
    // Attacker (injecting on node 2's link from node 1) replays a captured
    // SOS with TTL raised step by step.
    let mut net = Net::line(2, make(16));
    net.connect_spare();
    net.add_isolated_check(); // node 3, linked to node 2 to observe relays
    net.connect(2, 3);
    net.run_for(1_000);
    let captured = capture_sos(&mut net);
    let mut frag_id = 0u8;
    for ttl in [1u8, 2, 3, 5, 8, 12, 12, 200] {
        let mut f = captured.clone();
        f[TTL_OFFSET] = ttl;
        frag_id = frag_id.wrapping_add(1);
        let now = now_at(net.now_ms);
        net.nodes[2].handle_pdu(now, LinkId(1), &pdu_of(&f, frag_id));
        net.run_for(2_000);
    }
    let st = net.nodes[2].stats();
    assert!(st.relayed <= 2, "relayed {}", st.relayed);
    assert_eq!(st.upgrades, 1);
    assert_eq!(sos_events(&net.take_events(2)).len(), 1);
}

#[test]
fn stale_and_future_frames_are_dropped() {
    let mut net = Net::line(2, make(17));
    net.connect_spare();
    net.run_for(1_000);
    let mut rng = SplitMix64::new(5);
    let attacker = InsecureTestSigner::new(&mut rng);
    let mk = |ts: u32, id: u8| {
        let frame = Frame {
            ignorable_flags: 0,
            ttl: 3,
            message_id: MessageId([id; 8]),
            sender_key_id: KeyId([0; 8]),
            timestamp: ts,
            public_key: Some(PublicKey([0; 32])),
            payload: Payload::Sos(bonghwa_core::wire::Sos {
                incident_id: MessageId([id; 8]),
                sos_seq: 0,
                kind: SosKind::FIRE,
                people: 1,
                battery: 255,
                location: None,
            }),
            signature: Vec::new(),
        };
        attacker.sign_frame(&frame).unwrap()
    };
    let now_unix = UNIX_BASE + 1;
    let now = now_at(net.now_ms);
    // Older than the 60 min display window, and too far in the future.
    net.nodes[2].handle_pdu(now, LinkId(1), &pdu_of(&mk(now_unix - 61 * 60, 1), 1));
    net.nodes[2].handle_pdu(now, LinkId(1), &pdu_of(&mk(now_unix + 6 * 60, 2), 2));
    assert_eq!(net.nodes[2].stats().stale, 2);
    net.nodes[2].handle_pdu(now, LinkId(1), &pdu_of(&mk(now_unix + 2 * 60, 3), 3));
    net.flush();
    let ev = net.take_events(2);
    assert!(ev.iter().any(|e| matches!(
        e,
        AppEvent::SosReceived {
            clock_suspect: true,
            ..
        }
    )));
}

#[test]
fn key_churning_spammer_is_bounded() {
    // One link floods STATUS frames, each from a fresh key. Dedup occupancy
    // from that link stays within its quota, origin table within capacity.
    let mut net = Net::line(2, make(18));
    net.connect_spare();
    net.run_for(1_000);
    let mut rng = SplitMix64::new(77);
    let cfg = Config::default();
    for i in 0..5_000u32 {
        let signer = InsecureTestSigner::new(&mut rng);
        let frame = Frame {
            ignorable_flags: 0,
            ttl: 1,
            message_id: MessageId((u64::from(i) + 1).to_be_bytes()),
            sender_key_id: KeyId([0; 8]),
            timestamp: UNIX_BASE + u32::try_from(net.now_ms / 1000).unwrap(),
            public_key: None,
            payload: Payload::Status(bonghwa_core::wire::Status {
                code: StatusCode::INFO,
                location: None,
                text: None,
            }),
            signature: Vec::new(),
        };
        let bytes = signer.sign_frame(&frame).unwrap();
        let now = now_at(net.now_ms);
        net.nodes[2].handle_pdu(now, LinkId(1), &pdu_of(&bytes, i as u8));
        if i % 50 == 0 {
            net.run_for(100);
        }
    }
    let sizes = net.nodes[2].sizes();
    let occ = net.nodes[2].dedup_occupancy(Partition::Normal);
    let quota = cfg.dedup_normal_capacity * cfg.link_quota_percent / 100;
    assert!(occ.iter().all(|c| *c <= quota), "{occ:?}");
    assert!(sizes.origin_keys <= cfg.origin_table_capacity);
    assert!(sizes.queued_frames <= cfg.global_queue_capacity);
    assert!(net.nodes[2].stats().rate_limited > 0);
}

#[test]
fn malformed_flood_requests_disconnect_once() {
    let mut net = Net::line(2, make(19));
    net.run_for(1_000);
    let now = now_at(net.now_ms);
    for _ in 0..100 {
        net.nodes[1].handle_pdu(now, LinkId(0), &[0xFF, 0, 0, 1, 9]);
    }
    net.flush();
    assert_eq!(net.disconnects[1], vec![LinkId(0)]);
}

#[test]
fn dual_role_links_both_stay_up() {
    let mut net = Net::new(2, make(20));
    // Both GATT roles: two links between the same pair.
    let now = now_at(net.now_ms);
    net.nodes[0]
        .link_up(now, LinkId(100), WRITE_LEN, LinkRole::Central)
        .unwrap();
    net.nodes[1]
        .link_up(now, LinkId(200), WRITE_LEN, LinkRole::Peripheral)
        .unwrap();
    net.nodes[1]
        .link_up(now, LinkId(201), WRITE_LEN, LinkRole::Central)
        .unwrap();
    net.nodes[0]
        .link_up(now, LinkId(101), WRITE_LEN, LinkRole::Peripheral)
        .unwrap();
    // Manual pumping: 0/100 <-> 1/200 and 0/101 <-> 1/201.
    let pairs = [(100u64, 200u64), (101, 201)];
    let mut buf = [0u8; 512];
    for _ in 0..3 {
        for (l0, l1) in pairs {
            while let Some(n) = net.nodes[0].poll_transmit(now, LinkId(l0), &mut buf) {
                net.nodes[1].handle_pdu(now, LinkId(l1), &buf[..n]);
            }
            while let Some(n) = net.nodes[1].poll_transmit(now, LinkId(l1), &mut buf) {
                net.nodes[0].handle_pdu(now, LinkId(l0), &buf[..n]);
            }
        }
    }
    for node in &mut net.nodes {
        while let Some(a) = node.poll_action() {
            assert!(
                !matches!(a, bonghwa_core::Action::Disconnect(_)),
                "no automatic duplicate-link disconnect before Phase 2"
            );
        }
        assert_eq!(node.stats().duplicate_key_rejected, 0);
    }
    let k1 = net.nodes[1].key_id();
    assert_eq!(net.nodes[0].peer_key(LinkId(100)), Some(k1));
    assert_eq!(net.nodes[0].peer_key(LinkId(101)), Some(k1));
}

#[test]
fn clock_regression_is_counted_and_ignored() {
    let mut n = make(21)(0, now_at(10_000));
    n.handle_timeout(now_at(5_000));
    assert_eq!(n.stats().clock_regressions, 1);
}

#[test]
fn second_sos_while_active_is_refused() {
    let mut n = make(22)(0, now_at(0));
    n.send_sos(now_at(0), sos_req()).unwrap();
    assert_eq!(
        n.send_sos(now_at(1), sos_req()),
        Err(bonghwa_core::SendError::IncidentActive)
    );
}

/// A HELLO frame signed by `signer`, timestamped `now`.
fn hello_frame(signer: &InsecureTestSigner, now: Now) -> Vec<u8> {
    let frame = Frame {
        ignorable_flags: 0,
        ttl: 0,
        message_id: MessageId([7; 8]),
        sender_key_id: KeyId([0; 8]),
        timestamp: now.unix.0,
        public_key: None,
        payload: Payload::Hello(bonghwa_core::wire::Hello {
            proto_min: 1,
            proto_max: 1,
            capabilities: 0,
            max_frame_len: 315,
            active_sos: 0,
        }),
        signature: Vec::new(),
    };
    signer.sign_frame(&frame).unwrap()
}

fn disconnects(node: &mut TestNode) -> Vec<LinkId> {
    let mut v = Vec::new();
    while let Some(a) = node.poll_action() {
        if let bonghwa_core::Action::Disconnect(l) = a {
            v.push(l);
        }
    }
    v
}

#[test]
fn third_link_with_one_key_is_refused_and_existing_links_stay() {
    let mut node = make(30)(0, now_at(0));
    let mut rng = SplitMix64::new(99);
    // Whether the announced key is above or below ours must not matter.
    for (round, signer) in [
        InsecureTestSigner::new(&mut rng),
        InsecureTestSigner::new(&mut rng),
    ]
    .into_iter()
    .enumerate()
    {
        let base = 10 * round as u64;
        let t = 1_000 + 100_000 * round as u64;
        for l in 1..=4u64 {
            node.link_up(now_at(t), LinkId(base + l), WRITE_LEN, LinkRole::Peripheral)
                .unwrap();
        }
        for l in 1..=3u64 {
            let f = hello_frame(&signer, now_at(t));
            node.handle_pdu(now_at(t), LinkId(base + l), &pdu_of(&f, l as u8));
        }
        // Links 1 and 2 keep the key; link 3 is refused, nothing else closes.
        assert_eq!(disconnects(&mut node), vec![LinkId(base + 3)]);
        assert_eq!(node.peer_key(LinkId(base + 1)), Some(kid(&signer)));
        assert_eq!(node.peer_key(LinkId(base + 2)), Some(kid(&signer)));
        assert_eq!(node.peer_key(LinkId(base + 3)), None);
        assert_eq!(node.stats().duplicate_key_rejected, round as u64 + 1);
        // After link 1 goes down, link 4 may take the key.
        node.link_down(now_at(t), LinkId(base + 1));
        node.link_down(now_at(t), LinkId(base + 3));
        let f = hello_frame(&signer, now_at(t));
        node.handle_pdu(now_at(t), LinkId(base + 4), &pdu_of(&f, 9));
        assert!(disconnects(&mut node).is_empty());
        assert_eq!(node.peer_key(LinkId(base + 4)), Some(kid(&signer)));
        for l in [2, 4] {
            node.link_down(now_at(t), LinkId(base + l));
        }
    }
}

#[test]
fn key_change_to_a_full_key_is_refused() {
    let mut node = make(31)(0, now_at(0));
    let mut rng = SplitMix64::new(7);
    let a = InsecureTestSigner::new(&mut rng);
    let b = InsecureTestSigner::new(&mut rng);
    for l in 1..=3u64 {
        node.link_up(now_at(0), LinkId(l), WRITE_LEN, LinkRole::Central)
            .unwrap();
    }
    for (l, s) in [(1u64, &a), (2, &a), (3, &b)] {
        let f = hello_frame(s, now_at(1_000));
        node.handle_pdu(now_at(1_000), LinkId(l), &pdu_of(&f, l as u8));
    }
    assert!(disconnects(&mut node).is_empty());
    // Link 3 now claims key a (rotation or replay): refused, links 1, 2 stay.
    let f = hello_frame(&a, now_at(2_000));
    node.handle_pdu(now_at(2_000), LinkId(3), &pdu_of(&f, 9));
    assert_eq!(disconnects(&mut node), vec![LinkId(3)]);
    assert_eq!(node.peer_key(LinkId(3)), Some(kid(&b)));
}

#[test]
fn key_change_hellos_are_bounded_per_link() {
    let mut node = make(31)(0, now_at(0));
    let l = LinkId(1);
    node.link_up(now_at(0), l, WRITE_LEN, LinkRole::Central)
        .unwrap();
    let signers: Vec<InsecureTestSigner> = (1..=10u8)
        .map(|i| InsecureTestSigner::with_key(PublicKey([i; 32])))
        .collect();
    let mut id = 0u8;
    let mut send = |node: &mut TestNode, t: u64, s: &InsecureTestSigner| {
        id = id.wrapping_add(1);
        node.handle_pdu(now_at(t), l, &pdu_of(&hello_frame(s, now_at(t)), id));
    };
    // First HELLO sets the key; it is not a key change.
    send(&mut node, 1_000, &signers[0]);
    assert_eq!(node.peer_key(l), Some(kid(&signers[0])));
    // Burst 2: two key changes in quick succession are accepted.
    send(&mut node, 1_100, &signers[1]);
    send(&mut node, 1_200, &signers[2]);
    assert_eq!(node.peer_key(l), Some(kid(&signers[2])));
    // The third within 30 s is dropped.
    send(&mut node, 1_300, &signers[3]);
    assert_eq!(node.peer_key(l), Some(kid(&signers[2])));
    assert_eq!(node.peer_stats(l).unwrap().hello_rekey_limited, 1);
    // One token per 30 s.
    send(&mut node, 31_300, &signers[4]);
    assert_eq!(node.peer_key(l), Some(kid(&signers[4])));
    send(&mut node, 31_400, &signers[5]);
    assert_eq!(node.peer_key(l), Some(kid(&signers[4])));
    assert_eq!(node.stats().hello_rekey_limited, 2);
}

#[test]
fn hellos_are_charged_to_the_link_frame_budget() {
    // Same-key HELLOs within the spacing interval are dropped by the
    // spacing rule, but each one still costs a normal-frame token first.
    let mut node = make(32)(0, now_at(0));
    let l = LinkId(1);
    node.link_up(now_at(0), l, WRITE_LEN, LinkRole::Central)
        .unwrap();
    let s = InsecureTestSigner::with_key(PublicKey([9; 32]));
    let burst = Config::default().link_normal_frames.burst;
    for i in 0..=burst {
        let f = hello_frame(&s, now_at(1_000));
        node.handle_pdu(now_at(1_000), l, &pdu_of(&f, i as u8));
    }
    assert_eq!(node.peer_stats(l).unwrap().frames_limited, 1);
}

fn kid(s: &InsecureTestSigner) -> KeyId {
    use bonghwa_core::Signer;
    KeyId::from_public_key(&s.public_key())
}

#[test]
fn time_jump_does_not_burst_beacons_or_cancels() {
    // The node is suspended (or the platform stops calling it) for 50 min
    // right after starting an SOS. On resume it must send one beacon, keep
    // the schedule spacing, and never report a deadline in the past.
    let mut node = make(33)(0, now_at(0));
    node.link_up(now_at(0), LinkId(1), WRITE_LEN, LinkRole::Central)
        .unwrap();
    node.send_sos(now_at(0), sos_req()).unwrap();
    let resume = 50 * 60 * 1000;
    node.handle_timeout(now_at(resume));
    let next = node.poll_timeout().unwrap().as_millis();
    assert!(next > resume);
    // Offsets [0, 30 s, 60 s]: the overdue 30 s beacon is sent now, the
    // 60 s one is placed 30 s (its gap) later.
    assert_eq!(next, resume + 30_000);

    node.cancel_sos(now_at(resume + 1_000), CancelReason::RESOLVED)
        .unwrap();
    let later = resume + 40 * 60 * 1000;
    node.handle_timeout(now_at(later));
    let next = node.poll_timeout().unwrap().as_millis();
    assert!(next > later);
    // Cancel offsets [0, 30 s, 90 s]: the overdue 30 s repeat goes now, the
    // 90 s one 60 s later; the incident is still open until it is sent.
    assert_eq!(next, later + 60_000);
    assert!(node.active_incident().is_some());
    node.handle_timeout(now_at(later + 60_000));
    assert!(node.active_incident().is_none());
}

/// A STATUS or SOS frame signed by a fresh key.
fn churn_frame(rng: &mut SplitMix64, now: Now, sos: bool) -> Vec<u8> {
    use bonghwa_core::rng::RandomSource;
    let signer = InsecureTestSigner::new(rng);
    let mut id = [0u8; 8];
    rng.fill(&mut id);
    id[0] |= 1;
    let payload = if sos {
        Payload::Sos(bonghwa_core::wire::Sos {
            incident_id: MessageId(id),
            sos_seq: 0,
            kind: SosKind::TRAPPED,
            people: 1,
            battery: 50,
            location: None,
        })
    } else {
        Payload::Status(bonghwa_core::wire::Status {
            code: StatusCode::HAZARD,
            location: None,
            text: None,
        })
    };
    let frame = Frame {
        ignorable_flags: 0,
        ttl: 3,
        message_id: MessageId(id),
        sender_key_id: KeyId([0; 8]),
        timestamp: now.unix.0,
        public_key: None,
        payload,
        signature: Vec::new(),
    };
    signer.sign_frame(&frame).unwrap()
}

#[test]
fn full_event_queue_drops_status_before_sos_and_reports_it() {
    let config = Config {
        max_pending_events: 8,
        ..Config::default()
    };
    let mut rng = SplitMix64::new(5);
    let signer = InsecureTestSigner::new(&mut rng);
    let mut node = Node::new(config, now_at(0), rng.clone(), InsecureTestVerifier, signer).unwrap();
    node.link_up(now_at(0), LinkId(1), WRITE_LEN, LinkRole::Central)
        .unwrap();
    let mut t = 1_000;
    let mut fid = 0u8;
    let send = |node: &mut TestNode, rng: &mut SplitMix64, t: u64, sos: bool, fid: &mut u8| {
        *fid = fid.wrapping_add(1);
        let f = churn_frame(rng, now_at(t), sos);
        node.handle_pdu(now_at(t), LinkId(1), &pdu_of(&f, *fid));
    };
    // Three SOS, then 40 STATUS (spaced to stay within the link budgets),
    // with nobody polling.
    for _ in 0..3 {
        send(&mut node, &mut rng, t, true, &mut fid);
        t += 300;
    }
    for _ in 0..40 {
        send(&mut node, &mut rng, t, false, &mut fid);
        t += 300;
    }
    let d = node.dropped_events();
    assert_eq!(d.sos, 0);
    assert!(d.low >= 32, "{d:?}");
    assert_eq!(node.stats().events_dropped, d.total());
    let events: Vec<AppEvent> = core::iter::from_fn(|| node.poll_event()).collect();
    assert_eq!(sos_events(&events).len(), 3);
    let marker: u64 = events
        .iter()
        .filter_map(|e| match e {
            AppEvent::EventsDropped { count } => Some(*count),
            _ => None,
        })
        .sum();
    assert_eq!(marker, d.total());
    // The SOS list can be rebuilt from the store.
    assert_eq!(node.stored_sos(now_at(t)).len(), 3);
}

// ---------------------------------------------------------------------
// Late SOS (Q16 option C)
// ---------------------------------------------------------------------

type TestNet = Net<SplitMix64, InsecureTestVerifier, InsecureTestSigner>;

fn sos_payload(incident: u8, seq: u16) -> Payload {
    Payload::Sos(bonghwa_core::wire::Sos {
        incident_id: MessageId([incident; 8]),
        sos_seq: seq,
        kind: SosKind::TRAPPED,
        people: 1,
        battery: 50,
        location: None,
    })
}

fn cancel_payload(incident: u8) -> Payload {
    Payload::SosCancel(bonghwa_core::wire::SosCancel {
        incident_id: MessageId([incident; 8]),
        reason: CancelReason::RESOLVED,
    })
}

fn signed(signer: &InsecureTestSigner, ts: u32, id: u8, payload: Payload) -> Vec<u8> {
    let frame = Frame {
        ignorable_flags: 0,
        ttl: 5,
        message_id: MessageId([id; 8]),
        sender_key_id: KeyId([0; 8]),
        timestamp: ts,
        public_key: None,
        payload,
        signature: Vec::new(),
    };
    signer.sign_frame(&frame).unwrap()
}

fn late_events(events: &[AppEvent]) -> Vec<(u16, u32)> {
    events
        .iter()
        .filter_map(|e| match e {
            AppEvent::SosReceived {
                late: true,
                sos,
                age_s,
                ..
            } => Some((sos.sos_seq, *age_s)),
            _ => None,
        })
        .collect()
}

fn inject(net: &mut TestNet, to: usize, from: u64, frame: &[u8], fid: u8) {
    let now = net.now();
    net.nodes[to].handle_pdu(now, LinkId(from), &pdu_of(frame, fid));
    net.flush();
}

#[test]
fn late_sos_is_shown_once_and_never_relayed_or_stored() {
    let mut net = Net::line(3, make(40));
    net.run_for(1_000);
    let victim = InsecureTestSigner::new(&mut SplitMix64::new(41));
    let ts = net.now().unix.0 - 30 * 60;
    let f = signed(&victim, ts, 1, sos_payload(1, 0));
    inject(&mut net, 1, 0, &f, 1);
    let ev = net.take_events(1);
    let late = late_events(&ev);
    assert_eq!(late.len(), 1);
    assert!(late[0].1 >= 30 * 60);
    assert_eq!(net.nodes[1].stats().late_shown, 1);
    assert!(net.nodes[1].stored_sos(net.now()).is_empty());
    assert!(!net.nodes[1].has_stored_sos(kid(&victim), MessageId([1; 8])));
    // Not relayed, and no HEARD back.
    net.run_for(5_000);
    assert!(sos_events(&net.take_events(2)).is_empty());
    assert!(sos_events(&net.take_events(0)).is_empty());
    // The same frame again is a duplicate.
    inject(&mut net, 1, 0, &f, 2);
    assert!(sos_events(&net.take_events(1)).is_empty());
}

/// Characterization test: it pins the current behavior and is not a bug
/// fix. A late SOS is remembered only by its dedup entry (it is never
/// stored), so after the entry expires (`dedup_ttl_ms`, 30 min) a replay of
/// the same frame that is still within the display window (60 min) is
/// shown as late once more. It is still neither relayed nor stored.
/// `docs/PHASE1_DESIGN.md` section 5.3 and `docs/INTEGRATION.md` describe
/// this; the app deduplicates notifications by `(sender, incident_id)`.
#[test]
fn characterization_not_a_bug_fix_late_sos_is_shown_again_after_dedup_expiry() {
    let mut net = Net::line(3, make(48));
    net.run_for(1_000);
    let victim = InsecureTestSigner::new(&mut SplitMix64::new(49));
    // First shown at 22 min of age: inside the 20-30 min range in which a
    // replay after dedup expiry is still at most 60 min old.
    let ts = net.now().unix.0 - 22 * 60;
    let f = signed(&victim, ts, 1, sos_payload(1, 0));
    inject(&mut net, 1, 0, &f, 1);
    let late = late_events(&net.take_events(1));
    assert_eq!(late.len(), 1);
    assert_eq!(net.nodes[1].stats().late_shown, 1);

    // Past the dedup lifetime of the first entry; the frame is now ~53 min old.
    net.run_for(31 * 60_000);
    net.take_events(0);
    net.take_events(1);
    net.take_events(2);

    net.record = true;
    inject(&mut net, 1, 0, &f, 2);
    let late = late_events(&net.take_events(1));
    assert_eq!(late.len(), 1, "shown again as late (current behavior)");
    assert!(late[0].1 >= 53 * 60 && late[0].1 <= 60 * 60);
    assert_eq!(net.nodes[1].stats().late_shown, 2);

    // Not stored.
    assert!(net.nodes[1].stored_sos(net.now()).is_empty());
    assert!(!net.nodes[1].has_stored_sos(kid(&victim), MessageId([1; 8])));

    // Not relayed: node 1 transmits no SOS frame, and its neighbors see none.
    net.run_for(5_000);
    assert!(
        !net.trace
            .iter()
            .filter(|(from, _, _)| *from == 1)
            .filter_map(|(_, _, p)| frame_of(p))
            .any(|fr| fr.msg_type() == MessageType::Sos),
        "late SOS was transmitted"
    );
    assert!(sos_events(&net.take_events(0)).is_empty());
    assert!(sos_events(&net.take_events(2)).is_empty());
}

#[test]
fn display_window_can_be_lowered() {
    let make_w = |i: usize, now: Now| {
        let mut rng = SplitMix64::new(42 ^ (i as u64 + 1));
        let signer = InsecureTestSigner::new(&mut rng);
        let config = Config {
            sos_display_window_s: 25 * 60,
            ..Config::default()
        };
        Node::new(config, now, rng, InsecureTestVerifier, signer).unwrap()
    };
    let mut net = Net::line(2, make_w);
    net.run_for(1_000);
    let victim = InsecureTestSigner::new(&mut SplitMix64::new(43));
    let now = net.now().unix.0;
    inject(
        &mut net,
        1,
        0,
        &signed(&victim, now - 30 * 60, 1, sos_payload(1, 0)),
        1,
    );
    assert!(sos_events(&net.take_events(1)).is_empty());
    assert_eq!(net.nodes[1].stats().stale, 1);
    inject(
        &mut net,
        1,
        0,
        &signed(&victim, now - 22 * 60, 2, sos_payload(2, 0)),
        2,
    );
    assert_eq!(late_events(&net.take_events(1)).len(), 1);
    assert_eq!(
        net.nodes[1].config().effective_sos_store_ttl_ms(),
        25 * 60_000
    );
}

#[test]
fn stored_beacon_past_relay_window_goes_to_a_new_link_with_ttl_0() {
    let mut net = Net::new(4, make(44));
    net.connect(0, 1);
    net.run_for(1_000);
    let now = net.now();
    net.nodes[0].send_sos(now, sos_req()).unwrap();
    net.run_for(2_000);
    net.disconnect(0, 1);
    assert_eq!(sos_events(&net.take_events(1)).len(), 1);
    // 25 min later node 2 links to node 1, and node 3 to node 2.
    net.run_for(25 * 60_000);
    net.connect(2, 3);
    net.run_for(1_000);
    net.record = true;
    net.connect(1, 2);
    net.run_for(5_000);
    assert_eq!(net.nodes[1].stats().stored_forwarded, 1);
    let ttls: Vec<u8> = net
        .trace
        .iter()
        .filter(|(f, t, _)| *f == 1 && *t == 2)
        .filter_map(|(_, _, p)| frame_of(p))
        .filter(|f| f.msg_type() == MessageType::Sos)
        .map(|f| f.ttl)
        .collect();
    assert_eq!(ttls, vec![0]);
    let late = late_events(&net.take_events(2));
    assert_eq!(late.len(), 1);
    assert!(late[0].1 >= 25 * 60);
    assert!(sos_events(&net.take_events(3)).is_empty(), "one hop only");
}

#[test]
fn cancel_after_late_display_is_reported_and_blocks_later_beacons() {
    let mut net = Net::line(3, make(45));
    net.run_for(1_000);
    let victim = InsecureTestSigner::new(&mut SplitMix64::new(46));
    let now = net.now().unix.0;
    inject(
        &mut net,
        1,
        0,
        &signed(&victim, now - 30 * 60, 1, sos_payload(7, 0)),
        1,
    );
    assert_eq!(late_events(&net.take_events(1)).len(), 1);
    // A fresh cancel: reported, relayed (it is fresh), and remembered.
    inject(
        &mut net,
        1,
        0,
        &signed(&victim, now, 2, cancel_payload(7)),
        2,
    );
    net.run_for(2_000);
    let ev = net.take_events(1);
    assert!(ev.iter().any(|e| matches!(
        e,
        AppEvent::SosCancelled { incident_id, .. } if *incident_id == MessageId([7; 8])
    )));
    assert!(
        net.take_events(2)
            .iter()
            .any(|e| matches!(e, AppEvent::SosCancelled { .. }))
    );
    // A later late beacon of the cancelled incident is not shown.
    inject(
        &mut net,
        1,
        0,
        &signed(&victim, now - 29 * 60, 3, sos_payload(7, 1)),
        3,
    );
    assert!(sos_events(&net.take_events(1)).is_empty());
    assert!(net.nodes[1].stored_sos(net.now()).is_empty());
}

#[test]
fn cancel_removes_a_stored_sos_and_late_replays_of_it() {
    let mut net = Net::new(3, make(47));
    net.connect(0, 1);
    net.run_for(1_000);
    let now = net.now();
    net.nodes[0].send_sos(now, sos_req()).unwrap();
    net.record = true;
    net.run_for(2_000);
    let original = net
        .trace
        .iter()
        .filter(|(f, t, _)| *f == 0 && *t == 1)
        .find_map(|(_, _, p)| frame_of(p).filter(|f| f.msg_type() == MessageType::Sos))
        .unwrap()
        .encode()
        .unwrap();
    assert_eq!(net.nodes[1].stored_sos(net.now()).len(), 1);
    let now = net.now();
    net.nodes[0]
        .cancel_sos(now, CancelReason::RESOLVED)
        .unwrap();
    net.run_for(2_000);
    assert!(net.nodes[1].stored_sos(net.now()).is_empty());
    assert!(
        net.take_events(1)
            .iter()
            .any(|e| matches!(e, AppEvent::SosCancelled { .. }))
    );
    // 35 min later (dedup entry expired): a replay of the original beacon,
    // now late, is not shown, and a new link gets nothing.
    net.disconnect(0, 1);
    net.run_for(35 * 60_000);
    inject(&mut net, 1, 0, &original, 9);
    net.connect(1, 2);
    net.run_for(5_000);
    assert!(sos_events(&net.take_events(1)).is_empty());
    assert!(sos_events(&net.take_events(2)).is_empty());
}

#[test]
fn late_cancel_is_applied_but_not_relayed() {
    let mut net = Net::line(3, make(48));
    net.run_for(1_000);
    let victim = InsecureTestSigner::new(&mut SplitMix64::new(49));
    let now = net.now().unix.0;
    inject(
        &mut net,
        1,
        0,
        &signed(&victim, now - 30 * 60, 1, cancel_payload(8)),
        1,
    );
    net.run_for(5_000);
    assert!(
        net.take_events(1)
            .iter()
            .any(|e| matches!(e, AppEvent::SosCancelled { .. }))
    );
    assert!(
        net.take_events(2).is_empty()
            || !net
                .take_events(2)
                .iter()
                .any(|e| matches!(e, AppEvent::SosCancelled { .. }))
    );
    // The incident stays blocked at node 1.
    inject(
        &mut net,
        1,
        0,
        &signed(&victim, now - 29 * 60, 2, sos_payload(8, 3)),
        2,
    );
    assert!(sos_events(&net.take_events(1)).is_empty());
}

#[test]
fn evicted_entries_drop_their_pending_relays() {
    // Found by the node_inputs fuzzer with a small dedup partition: relays
    // still waiting for their jitter timer outlived their evicted dedup
    // entries, so pending relays were bounded only by the inbound rate.
    let config = Config {
        dedup_critical_capacity: 4,
        link_quota_percent: 100,
        ..Config::default()
    };
    let mut rng = SplitMix64::new(6);
    let signer = InsecureTestSigner::new(&mut rng);
    let mut node = Node::new(config, now_at(0), rng.clone(), InsecureTestVerifier, signer).unwrap();
    for l in 1..=2 {
        node.link_up(now_at(0), LinkId(l), WRITE_LEN, LinkRole::Central)
            .unwrap();
    }
    for fid in 0..10u8 {
        let f = churn_frame(&mut rng, now_at(1_000), true);
        node.handle_pdu(now_at(1_000), LinkId(1), &pdu_of(&f, fid));
        let s = node.sizes();
        assert!(s.dedup_critical <= 4);
        assert!(
            s.pending_relays <= s.dedup_critical,
            "{} pending, {} cached",
            s.pending_relays,
            s.dedup_critical
        );
    }
    let d = node.dedup_stats();
    assert_eq!(d.quota_evicted + d.evicted_early, 6);
}

/// A node with links 1..=5 whose HELLO keys are given (`None`: no HELLO).
/// Returns the node and the time after the HELLOs.
fn node_with_peer_keys(keys: &[(u64, Option<&InsecureTestSigner>)]) -> (TestNode, u64) {
    let mut node = make(60)(0, now_at(0));
    let t = 1_000;
    for (fid, (l, key)) in keys.iter().enumerate() {
        node.link_up(now_at(0), LinkId(*l), WRITE_LEN, LinkRole::Central)
            .unwrap();
        if let Some(s) = key {
            let h = hello_frame(s, now_at(t));
            node.handle_pdu(now_at(t), LinkId(*l), &pdu_of(&h, fid as u8));
        }
    }
    while node.poll_action().is_some() {}
    while node.poll_event().is_some() {}
    (node, t)
}

/// Sends one SOS frame first on `first`, then a copy on each of `copies`,
/// fires the relay timer, and returns (relayed, suppressed).
fn relay_after_copies(node: &mut TestNode, t: u64, first: u64, copies: &[u64]) -> (u64, u64) {
    let origin = InsecureTestSigner::new(&mut SplitMix64::new(61));
    let f = signed(&origin, UNIX_BASE + 1, 9, sos_payload(9, 0));
    let mut fid = 100u8;
    node.handle_pdu(now_at(t), LinkId(first), &pdu_of(&f, fid));
    for l in copies {
        fid = fid.wrapping_add(1);
        node.handle_pdu(now_at(t + 1), LinkId(*l), &pdu_of(&f, fid));
    }
    node.handle_timeout(now_at(t + 1_000));
    let s = node.stats();
    (s.relayed, s.relay_suppressed)
}

#[test]
fn copies_from_both_links_of_one_peer_count_once_for_suppression() {
    let mut rng = SplitMix64::new(62);
    let (a, b) = (
        InsecureTestSigner::new(&mut rng),
        InsecureTestSigner::new(&mut rng),
    );
    // Links 2 and 3 are one peer (both GATT roles, same HELLO key).
    let (mut node, t) = node_with_peer_keys(&[
        (1, None),
        (2, Some(&a)),
        (3, Some(&a)),
        (4, Some(&b)),
        (5, None),
    ]);
    // Three copies, but from two sources (peer a, peer b): below 3.
    assert_eq!(relay_after_copies(&mut node, t, 1, &[2, 3, 4]), (1, 0));
}

#[test]
fn repeats_on_one_link_never_reach_the_suppression_threshold() {
    let (mut node, t) = node_with_peer_keys(&[(1, None), (2, None), (3, None)]);
    // The source link repeats the frame and one other link sends it ten
    // times: one source in all.
    let mut copies = vec![1; 5];
    copies.extend([2; 10]);
    assert_eq!(relay_after_copies(&mut node, t, 1, &copies), (1, 0));
}

#[test]
fn three_distinct_peers_suppress_the_relay() {
    let mut rng = SplitMix64::new(63);
    let s: Vec<InsecureTestSigner> = (0..3).map(|_| InsecureTestSigner::new(&mut rng)).collect();
    let (mut node, t) = node_with_peer_keys(&[
        (1, None),
        (2, Some(&s[0])),
        (3, Some(&s[1])),
        (4, Some(&s[2])),
        (5, None),
    ]);
    assert_eq!(relay_after_copies(&mut node, t, 1, &[2, 3, 4]), (0, 1));
}

// ---------------------------------------------------------------------
// Ingress-fair relay and outbound pacing
// ---------------------------------------------------------------------

/// A node with links 1..=n up, actions and events drained.
fn node_with_links(n: u64) -> TestNode {
    let mut node = make(70)(0, now_at(0));
    for l in 1..=n {
        node.link_up(now_at(0), LinkId(l), WRITE_LEN, LinkRole::Central)
            .unwrap();
    }
    let mut buf = [0u8; 512];
    for l in 1..=n {
        while node.poll_transmit(now_at(0), LinkId(l), &mut buf).is_some() {}
    }
    while node.poll_action().is_some() {}
    while node.poll_event().is_some() {}
    node
}

/// Frames written on `link` at `t` until `poll_transmit` returns `None`.
fn written(node: &mut TestNode, t: u64, link: u64) -> Vec<Frame> {
    let mut buf = [0u8; 512];
    let mut out = Vec::new();
    while let Some(n) = node.poll_transmit(now_at(t), LinkId(link), &mut buf) {
        out.extend(frame_of(&buf[..n]));
    }
    out
}

#[test]
fn frame_budget_is_charged_before_decoding() {
    let mut node = node_with_links(1);
    // SOS-typed garbage: the 17th is dropped by the budget (burst 16)
    // without being parsed, so it is not counted as malformed.
    let mut junk = vec![0u8; 40];
    junk[0] = 9; // bad version
    junk[bonghwa_core::wire::TYPE_OFFSET] = MessageType::Sos as u8;
    for fid in 0..17u8 {
        node.handle_pdu(now_at(1_000), LinkId(1), &pdu_of(&junk, fid));
    }
    let s = node.stats();
    assert_eq!(s.malformed, 16);
    assert_eq!(s.rate_limited, 1);
}

#[test]
fn outbound_frames_are_paced_to_the_peer_budget() {
    let mut node = node_with_links(2);
    let mut rng = SplitMix64::new(71);
    for fid in 0..16u8 {
        let f = churn_frame(&mut rng, now_at(1_000), true);
        node.handle_pdu(now_at(1_000), LinkId(1), &pdu_of(&f, fid));
    }
    node.handle_timeout(now_at(1_200));
    // Burst 12, then wait for tokens at 4 per second.
    assert_eq!(written(&mut node, 1_200, 2).len(), 12);
    let wake = node.poll_timeout().unwrap();
    assert!(wake.as_millis() <= 1_200 + 250, "{wake:?}");
    while node.poll_action().is_some() {}
    node.handle_timeout(now_at(1_450));
    let ready: Vec<_> = core::iter::from_fn(|| node.poll_action()).collect();
    assert!(ready.contains(&bonghwa_core::Action::LinkReady(LinkId(2))));
    assert_eq!(written(&mut node, 1_450, 2).len(), 1);
    assert_eq!(node.stats().relayed, 16);
}

#[test]
fn a_busy_ingress_link_does_not_delay_frames_from_another() {
    // Link 1 sends 16 spam SOS, then link 3 one genuine SOS. On link 2 the
    // genuine SOS goes out among the first frames, not after the spam
    // (first-in first-out sent it last, as frame 16).
    let mut node = node_with_links(3);
    let mut rng = SplitMix64::new(72);
    for fid in 0..16u8 {
        let f = churn_frame(&mut rng, now_at(1_000), true);
        node.handle_pdu(now_at(1_000), LinkId(1), &pdu_of(&f, fid));
    }
    let victim = InsecureTestSigner::new(&mut SplitMix64::new(73));
    let g = signed(&victim, UNIX_BASE + 1, 42, sos_payload(42, 0));
    // Relay timers fire after 10-100 ms: the genuine relay is queued
    // after nearly all of the spam.
    node.handle_pdu(now_at(1_090), LinkId(3), &pdu_of(&g, 99));
    let mut order = Vec::new();
    for t in (1_200..6_000).step_by(250) {
        node.handle_timeout(now_at(t));
        order.extend(written(&mut node, t, 2));
    }
    assert_eq!(order.len(), 17);
    let pos = order
        .iter()
        .position(|f| f.message_id == MessageId([42; 8]))
        .unwrap();
    assert!(pos <= 2, "genuine SOS sent as frame {pos}");
}

#[test]
fn frames_the_peer_already_sent_are_not_sent_back() {
    let mut node = node_with_links(3);
    let mut rng = SplitMix64::new(74);
    let f = churn_frame(&mut rng, now_at(1_000), true);
    node.handle_pdu(now_at(1_000), LinkId(1), &pdu_of(&f, 1));
    node.handle_timeout(now_at(1_200));
    // The relay is queued on links 2 and 3; link 2 then sends the same
    // frame before we write to it.
    node.handle_pdu(now_at(1_201), LinkId(2), &pdu_of(&f, 2));
    assert!(written(&mut node, 1_202, 2).is_empty());
    assert_eq!(written(&mut node, 1_202, 3).len(), 1);
    assert_eq!(node.stats().tx_skipped, 1);
}

#[test]
fn verified_frames_outside_the_window_are_counted_per_type() {
    let mut node = node_with_links(1);
    let s = InsecureTestSigner::new(&mut SplitMix64::new(80));
    let now_s = UNIX_BASE + 1;
    let status = |code| {
        Payload::Status(bonghwa_core::wire::Status {
            code,
            location: None,
            text: None,
        })
    };
    let frames = [
        signed(&s, now_s - 30 * 60, 1, sos_payload(1, 0)), // late SOS (shown)
        signed(&s, now_s - 25 * 60, 2, status(StatusCode::SAFE)), // old
        signed(&s, now_s + 10 * 60, 3, sos_payload(3, 0)), // future
        signed(&s, now_s + 2 * 60, 4, sos_payload(4, 0)),  // ahead, inside
    ];
    // A HELLO stamped 21 minutes ago.
    let mut hello = Frame::decode(&hello_frame(&s, now_at(1_000))).unwrap();
    hello.timestamp = now_s - 21 * 60;
    hello.signature = Vec::new();
    let stale_hello = s.sign_frame(&hello).unwrap();
    for (fid, f) in frames.iter().chain([&stale_hello]).enumerate() {
        node.handle_pdu(now_at(1_000), LinkId(1), &pdu_of(f, fid as u8));
    }
    // A stale frame with a bad signature is not counted.
    let mut bad = signed(&s, now_s - 25 * 60, 6, status(StatusCode::SAFE));
    let last = bad.len() - 1;
    bad[last] ^= 1;
    node.handle_pdu(now_at(1_000), LinkId(1), &pdu_of(&bad, 9));

    let c = node.clock_stats();
    assert_eq!(c.too_old.sos, 1);
    assert_eq!(c.too_old.status, 1);
    assert_eq!(c.too_old.hello, 1);
    assert_eq!(c.too_new.sos, 1);
    assert_eq!(c.ahead_suspect.sos, 1);
    assert_eq!(c.too_old.total() + c.too_new.total(), 4);
    // Relay behavior is unchanged: the late SOS is shown, not relayed.
    assert_eq!(node.stats().late_shown, 1);
}

#[test]
fn relay_scheduler_caps_one_ingress_links_waiting_relays() {
    // Relay budget 1 per 10 s: relays from link 1 wait. Its share of the
    // scheduler is 25 % of the link queue capacity (16); beyond it the
    // least important waiting relay, or the newcomer, is dropped.
    let config = Config {
        relay_budget: bonghwa_core::Rate {
            tokens: 1,
            per_ms: 10_000,
            burst: 1,
        },
        ..Config::default()
    };
    let mut rng = SplitMix64::new(90);
    let signer = InsecureTestSigner::new(&mut rng);
    let mut node = Node::new(config, now_at(0), rng.clone(), InsecureTestVerifier, signer).unwrap();
    for l in 1..=2 {
        node.link_up(now_at(0), LinkId(l), WRITE_LEN, LinkRole::Central)
            .unwrap();
    }
    for fid in 0..16u8 {
        let f = churn_frame(&mut rng, now_at(1_000), true);
        node.handle_pdu(now_at(1_000), LinkId(1), &pdu_of(&f, fid));
    }
    for fid in 16..32u8 {
        let f = churn_frame(&mut rng, now_at(1_000), false);
        node.handle_pdu(now_at(1_000), LinkId(1), &pdu_of(&f, fid));
    }
    // All 32 relays become ready at once; the flow keeps 16 (SOS displaces
    // STATUS, never the other way round) and one of them is sent.
    node.handle_timeout(now_at(2_000));
    let s = node.stats();
    assert_eq!(s.relayed, 1);
    assert_eq!(s.relay_share_dropped, 16);
    assert_eq!(node.sizes().relay_ready, 15);
    // The 15 still waiting are SOS and go out as the budget allows; with the
    // one already queued, all 16 kept relays reach link 2.
    let mut sent_sos = 0;
    for k in 1..=15u64 {
        node.handle_timeout(now_at(2_000 + k * 10_000));
        sent_sos += written(&mut node, 2_000 + k * 10_000, 2)
            .iter()
            .filter(|f| f.msg_type() == MessageType::Sos)
            .count();
    }
    assert_eq!(sent_sos, 16);
}

/// The largest STATUS: 120-char text, no public key, fresh signing key.
fn largest_status_frame(rng: &mut SplitMix64, now: Now) -> Vec<u8> {
    use bonghwa_core::rng::RandomSource;
    let signer = InsecureTestSigner::new(rng);
    let mut id = [0u8; 8];
    rng.fill(&mut id);
    id[0] |= 1;
    let frame = Frame {
        ignorable_flags: 0,
        ttl: 3,
        message_id: MessageId(id),
        sender_key_id: KeyId([0; 8]),
        timestamp: now.unix.0,
        public_key: None,
        payload: Payload::Status(bonghwa_core::wire::Status {
            code: StatusCode::HAZARD,
            location: None,
            text: Some(Text::new(&"x".repeat(120)).unwrap()),
        }),
        signature: Vec::new(),
    };
    signer.sign_frame(&frame).unwrap()
}

#[test]
fn budget_dropped_fragments_are_not_malformed() {
    let mut node = make(40)(0, now_at(0));
    let mut rng = SplitMix64::new(41);
    node.link_up(now_at(0), LinkId(1), 20, LinkRole::Peripheral)
        .unwrap();
    let mut t = 1_000;
    let mut fid = 0u8;
    // One PDU every 2 ms is about 10 kB/s, above the 4096 B/s byte budget.
    for _ in 0..200 {
        fid = fid.wrapping_add(1);
        let f = largest_status_frame(&mut rng, now_at(t));
        for pdu in bonghwa_core::frag::fragment(&f, fid, 20).unwrap() {
            node.handle_pdu(now_at(t), LinkId(1), &pdu);
            t += 2;
        }
    }
    let stats = node.stats();
    let peer = node.peer_stats(LinkId(1)).unwrap();
    assert_eq!(stats.malformed, 0, "{stats:?}");
    assert_eq!(peer.malformed, 0, "{peer:?}");
    assert!(disconnects(&mut node).is_empty());
    assert!(stats.budget_dropped_fragments > 0, "{stats:?}");
    assert!(peer.bytes_limited > 0, "{peer:?}");
    assert!(stats.frames_received > 0, "{stats:?}");
}

#[test]
fn paced_relay_over_small_mtu_stays_within_byte_budget() {
    let mut net = Net::new(2, make(3));
    let now = now_at(0);
    net.nodes[0]
        .link_up(now, LinkId(1), 20, LinkRole::Central)
        .unwrap();
    net.nodes[1]
        .link_up(now, LinkId(0), 20, LinkRole::Peripheral)
        .unwrap();
    net.links[0].push(1);
    net.links[1].push(0);
    // Two sources feed node 0 over links that are not part of the net.
    for l in [9, 10] {
        net.nodes[0]
            .link_up(now, LinkId(l), WRITE_LEN, LinkRole::Peripheral)
            .unwrap();
    }
    let mut rng = SplitMix64::new(77);
    let mut fid = 0u8;
    let mut t = 1_000;
    while t <= 61_000 {
        for l in [9, 10] {
            fid = fid.wrapping_add(1);
            let f = largest_status_frame(&mut rng, now_at(t));
            for pdu in bonghwa_core::frag::fragment(&f, fid, usize::from(WRITE_LEN)).unwrap() {
                net.nodes[0].handle_pdu(now_at(t), LinkId(l), &pdu);
            }
        }
        net.run_until(t);
        t += 125;
    }
    let stats = net.nodes[1].stats();
    assert_eq!(stats.rate_limited, 0, "{stats:?}");
    assert_eq!(stats.malformed, 0, "{stats:?}");
    assert!(net.disconnects[1].is_empty());
    assert!(stats.frames_received > 400, "{stats:?}");
}
