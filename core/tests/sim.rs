//! Simulator scenarios S1-S19 (`docs/PHASE1_DESIGN.md` section 6,
//! `docs/SIMULATOR.md`). Scenarios that only measure print their numbers
//! (`cargo test --features sim --test sim -- --nocapture`); the sweeps S20-S22
//! are in `examples/sim_report.rs`.

use bonghwa_core::IncidentId;
use bonghwa_core::dedup::Partition;
use bonghwa_core::sim::adversary::{Forger, Garbage, Relayer, SpamKind, Spammer, TtlMode};
use bonghwa_core::sim::{Script, Sim, SimParams, adversary_rng, percentile, sos_request, topology};

const MIN: u64 = 60_000;

fn incident(sim: &Sim, origin: usize) -> IncidentId {
    sim.incidents
        .iter()
        .find(|(_, (o, _, _))| *o == origin)
        .map(|(id, _)| *id)
        .expect("incident started")
}

fn delivered(sim: &Sim, nodes: &[usize], id: IncidentId) -> Vec<usize> {
    nodes
        .iter()
        .copied()
        .filter(|i| sim.received(*i, id).is_some())
        .collect()
}

#[test]
fn s01_line_reach_equals_ttl_plus_one() {
    for k in 0..=9u8 {
        let mut p = SimParams::new(100 + u64::from(k));
        p.config.sos_ttl = k;
        let mut sim = Sim::new(p, 12);
        sim.apply_topology(&topology::line(12));
        sim.at(10_000, Script::SendSos(0, sos_request()));
        sim.run_until(25_000);
        let id = incident(&sim, 0);
        let got = delivered(&sim, &(1..12).collect::<Vec<_>>(), id);
        let want: Vec<usize> = (1..=usize::from(k) + 1).collect();
        assert_eq!(got, want, "ttl {k}");
    }
}

#[test]
fn s02_grid_within_ttl_exactly_once() {
    let mut sim = Sim::new(SimParams::new(2), 100);
    let edges = topology::grid(10, 10);
    sim.apply_topology(&edges);
    sim.at(10_000, Script::SendSos(0, sos_request()));
    // Before the second beacon (30 s after the first).
    sim.run_until(35_000);
    let id = incident(&sim, 0);
    let dist = topology::hops(100, &edges, 0);
    let ttl = usize::from(sim.node(0).unwrap().config().sos_ttl);
    for (i, d) in dist.iter().enumerate().skip(1) {
        let r = sim.received(i, id);
        if *d <= ttl + 1 {
            assert_eq!(r.map(|r| r.events), Some(1), "node {i} at {d} hops");
        } else {
            assert!(r.is_none(), "node {i} at {d} hops beyond TTL");
        }
    }
}

/// Delivery ratio of one incident among `nodes`, and latencies.
fn ratio(sim: &Sim, nodes: &[usize], id: IncidentId, start: u64) -> (f64, Vec<u64>) {
    let mut lat: Vec<u64> = nodes
        .iter()
        .filter_map(|i| sim.received(*i, id))
        .map(|r| r.first_ms - start)
        .collect();
    lat.sort_unstable();
    (lat.len() as f64 / nodes.len() as f64, lat)
}

#[test]
fn s03_random_200_with_loss() {
    for loss in [0u32, 100, 300] {
        let mut p = SimParams::new(3);
        p.link.loss_permille = loss;
        let mut sim = Sim::new(p, 200);
        let mut rng = adversary_rng(3, 0);
        let edges = topology::random_degree(200, 5, &mut rng);
        sim.apply_topology(&edges);
        sim.at(20_000, Script::SendSos(0, sos_request()));
        sim.run_until(20_000 + 25_000);
        let id = incident(&sim, 0);
        let dist = topology::hops(200, &edges, 0);
        let ttl = usize::from(sim.node(0).unwrap().config().sos_ttl);
        let eligible: Vec<usize> = (1..200).filter(|i| dist[*i] <= ttl + 1).collect();
        let (first, lat) = ratio(&sim, &eligible, id, 20_000);
        sim.run_until(20_000 + 5 * MIN);
        let (five, _) = ratio(&sim, &eligible, id, 20_000);
        println!(
            "S3 loss {:>2} %: eligible {}, first beacon {:.3}, within 5 min {:.3}, p50 {:?} ms, p95 {:?} ms",
            loss / 10,
            eligible.len(),
            first,
            five,
            percentile(&lat, 50),
            percentile(&lat, 95)
        );
        // Thresholds from the first runs, with margin (docs/SIMULATOR.md).
        let min = match loss {
            0 => 0.99,
            100 => 0.95,
            _ => 0.80,
        };
        assert!(five >= min, "loss {loss}: {five}");
    }
}

#[test]
fn s04_ring_relays_at_most_twice_per_frame() {
    let mut sim = Sim::new(SimParams::new(4), 12);
    sim.track_frames = true;
    sim.apply_topology(&topology::ring(12));
    sim.at(10_000, Script::SendSos(0, sos_request()));
    sim.at(12_000, Script::SendSos(6, sos_request()));
    sim.run_until(10 * MIN);
    assert!(sim.frame_sends.values().all(|c| *c <= 2));
}

#[test]
fn s05_flooder_next_to_sender() {
    let mut sim = Sim::new(SimParams::new(5), 8);
    sim.apply_topology(&topology::line(8));
    for (i, kind) in [SpamKind::Status, SpamKind::Sos].into_iter().enumerate() {
        let mut s = Spammer::new(kind, false, 20, 100, adversary_rng(5, i as u64));
        s.start_ms = 5_000;
        let a = sim.add_adversary(Box::new(s));
        sim.in_range_at(a, 0, 0);
        sim.in_range_at(a, 1, 0);
    }
    sim.at(15_000, Script::SendSos(0, sos_request()));
    sim.run_until(5 * MIN);
    let id = incident(&sim, 0);
    assert_eq!(delivered(&sim, &(1..8).collect::<Vec<_>>(), id).len(), 7);
    let c = sim.node(0).unwrap().config().clone();
    let p = sim.peaks;
    assert!(p.dedup_critical <= c.dedup_critical_capacity);
    assert!(p.dedup_normal <= c.dedup_normal_capacity);
    assert!(p.sos_store <= c.sos_store_capacity);
    assert!(p.queued_frames <= c.global_queue_capacity);
    assert!(p.origin_keys <= c.origin_table_capacity);
}

#[test]
fn s06_forged_frames_are_never_delivered() {
    let mut sim = Sim::new(SimParams::new(6), 6);
    sim.apply_topology(&topology::line(6));
    let f = sim.add_adversary(Box::new(Forger::new(5, adversary_rng(6, 0))));
    sim.in_range_at(f, 2, 0);
    sim.at(10_000, Script::SendSos(0, sos_request()));
    sim.run_until(3 * MIN);
    let id = incident(&sim, 0);
    // Every reception is of the genuine incident.
    assert!(sim.receptions.keys().all(|(_, _, inc)| *inc == id));
    let invalid: u64 = (0..6)
        .map(|i| sim.node(i).unwrap().stats().invalid_signature)
        .sum();
    assert!(invalid > 0);
    assert_eq!(delivered(&sim, &(1..6).collect::<Vec<_>>(), id).len(), 5);
}

#[test]
fn s07_id_squatter_cannot_suppress() {
    // The forger squats every frame it hears (same sender and id, other
    // content, invalid signature), next to the origin.
    let mut sim = Sim::new(SimParams::new(7), 6);
    sim.apply_topology(&topology::line(6));
    let f = sim.add_adversary(Box::new(Forger::new(0, adversary_rng(7, 0))));
    sim.in_range_at(f, 0, 0);
    sim.in_range_at(f, 1, 0);
    sim.in_range_at(f, 2, 0);
    sim.at(10_000, Script::SendSos(0, sos_request()));
    sim.run_until(3 * MIN);
    let id = incident(&sim, 0);
    assert_eq!(delivered(&sim, &(1..6).collect::<Vec<_>>(), id).len(), 5);
}

#[test]
fn s08_ttl_inflater_is_clamped() {
    let n = 20;
    let mut sim = Sim::new(SimParams::new(8), n);
    sim.apply_topology(&topology::line(n));
    let a = sim.add_adversary(Box::new(Relayer::new(
        TtlMode::Set(255),
        true,
        true,
        vec![],
    )));
    sim.in_range_at(a, 1, 0);
    sim.at(10_000, Script::SendSos(0, sos_request()));
    sim.run_until(40_000);
    let id = incident(&sim, 0);
    let got = delivered(&sim, &(1..n).collect::<Vec<_>>(), id);
    // Re-injected at node 1 with TTL 255, clamped to 12: node 1 relays with
    // 11, so the farthest node is 1 + 12 = 13.
    assert_eq!(got.iter().max(), Some(&13));
    assert!(sim.max_honest_ttl <= 11, "{}", sim.max_honest_ttl);
}

#[test]
fn s09_ttl_lowerer_is_undone_by_upgrade() {
    // The attacker hears node 1 and immediately re-sends with TTL 0 to
    // node 2, ahead of node 1's jittered relay. Node 2 then receives the
    // genuine copy with a higher TTL and re-relays once.
    let n = 12;
    let mut sim = Sim::new(SimParams::new(9), n);
    sim.apply_topology(&topology::line(n));
    let a = sim.add_adversary(Box::new(Relayer::new(TtlMode::Set(0), true, true, vec![])));
    sim.in_range_at(a, 1, 0);
    sim.in_range_at(a, 2, 0);
    sim.at(10_000, Script::SendSos(0, sos_request()));
    sim.run_until(25_000);
    let id = incident(&sim, 0);
    let got = delivered(&sim, &(1..n).collect::<Vec<_>>(), id);
    assert_eq!(got, (1..=9).collect::<Vec<_>>());
    let upgrades: u64 = (0..n).map(|i| sim.node(i).unwrap().stats().upgrades).sum();
    println!("S9 upgrades {upgrades}");
}

#[test]
fn s10_status_flood_does_not_evict_sos() {
    let mut sim = Sim::new(SimParams::new(10), 6);
    sim.apply_topology(&topology::line(6));
    let s = Spammer::new(SpamKind::Status, true, 10, 100, adversary_rng(10, 0));
    let a = sim.add_adversary(Box::new(s));
    for i in 0..3 {
        sim.in_range_at(a, i, 0);
    }
    sim.at(10_000, Script::SendSos(0, sos_request()));
    sim.run_until(10 * MIN);
    let id = incident(&sim, 0);
    // Delivered, and every beacon at most once per node: SOS dedup entries
    // were not evicted by STATUS (no duplicate deliveries).
    for i in 1..6 {
        let r = sim.received(i, id).expect("delivered");
        let beacons = 3 + (10 * MIN - 10_000 - 60_000) / 120_000;
        assert!(u64::from(r.events) <= beacons + 1, "node {i}: {r:?}");
    }
    let evicted: u64 = (0..6)
        .map(|i| sim.node(i).unwrap().dedup_stats().evicted_early)
        .sum();
    println!(
        "S10 peak dedup normal {}, critical {}, evicted_early {}",
        sim.peaks.dedup_normal, sim.peaks.dedup_critical, evicted
    );
    assert!(sim.peaks.dedup_critical < sim.node(0).unwrap().config().dedup_critical_capacity);
}

#[test]
fn s11_bridge_carries_active_not_cancelled() {
    let mut sim = Sim::new(SimParams::new(11), 10);
    sim.apply_topology(&topology::complete(5));
    sim.apply_topology(&topology::shift(&topology::complete(5), 5));
    sim.at(10_000, Script::SendSos(0, sos_request()));
    sim.at(12_000, Script::SendSos(1, sos_request()));
    sim.at(60_000, Script::CancelSos(1));
    sim.in_range_at(4, 5, 5 * MIN);
    sim.run_until(5 * MIN + 30_000);
    let active = incident(&sim, 0);
    let cancelled = incident(&sim, 1);
    let b: Vec<usize> = (5..10).collect();
    assert_eq!(
        delivered(&sim, &b, active),
        b,
        "active crosses by store-and-forward"
    );
    assert!(delivered(&sim, &b, cancelled).is_empty());
}

#[test]
fn s12_mixed_mtu() {
    let mut p = SimParams::new(12);
    p.link.mixed_write_len = true;
    let mut sim = Sim::new(p, 30);
    let mut rng = adversary_rng(12, 0);
    sim.apply_topology(&topology::random_degree(30, 3, &mut rng));
    sim.at(10_000, Script::SendSos(0, sos_request()));
    sim.run_until(2 * MIN);
    let id = incident(&sim, 0);
    let ok = delivered(&sim, &(1..30).collect::<Vec<_>>(), id).len();
    assert!(ok >= 28, "{ok}");
    // Quiet for more than the reassembly timeout: no stuck buffers.
    for i in 0..30 {
        assert_eq!(sim.node(i).unwrap().sizes().reassembly_bytes, 0, "node {i}");
    }
}

#[test]
fn s13_clock_skew_matches_freshness_policy() {
    // Receiver wall clock offset R: shown iff -300 s <= R <= 3600 s (the
    // display window); above 1200 s it is shown as late and not relayed.
    for (r, want) in [
        (-30 * 60, false),
        (-6 * 60, false),
        (-5 * 60, true),
        (0, true),
        (10 * 60, true),
        (20 * 60, true),
        (21 * 60, true),
        (60 * 60, true),
        (61 * 60, false),
    ] {
        let mut sim = Sim::new(SimParams::new(13), 2);
        sim.set_wall_offset(1, r);
        sim.apply_topology(&topology::line(2));
        sim.at(10_000, Script::SendSos(0, sos_request()));
        sim.run_until(20_000);
        let id = incident(&sim, 0);
        assert_eq!(sim.received(1, id).is_some(), want, "offset {r}");
    }
}

#[test]
fn s14_dense_100_nodes_max_links_7() {
    let n = 100;
    let mut sim = Sim::new(SimParams::new(14), n);
    sim.apply_topology(&topology::complete(n));
    sim.at(30_000, Script::SendSos(0, sos_request()));
    sim.run_until(30_000 + 25_000);
    let id = incident(&sim, 0);
    let (r, lat) = ratio(&sim, &(1..n).collect::<Vec<_>>(), id, 30_000);
    println!(
        "S14 links {}, first-beacon delivery {:.3}, p50 {:?} p95 {:?} ms, SOS frames on air {}",
        sim.link_count(),
        r,
        percentile(&lat, 50),
        percentile(&lat, 95),
        sim.sos_frames_sent()
    );
    assert!(r >= 0.99);
    // Bounded: at most 2 sends per node per link for one frame.
    assert!(sim.sos_frames_sent() <= 2 * 2 * sim.link_count() as u64);
}

#[test]
fn s15_same_seed_same_trace() {
    let run = |seed| {
        let mut p = SimParams::new(seed);
        p.link.loss_permille = 50;
        let mut sim = Sim::new(p, 20);
        let mut rng = adversary_rng(seed, 0);
        sim.apply_topology(&topology::random_degree(20, 3, &mut rng));
        sim.at(10_000, Script::SendSos(3, sos_request()));
        sim.run_until(3 * MIN);
        sim.trace_hash()
    };
    assert_eq!(run(15), run(15));
    assert_ne!(run(15), run(16));
}

#[test]
fn s16_garbage_and_reconnector() {
    let mut sim = Sim::new(SimParams::new(16), 5);
    sim.apply_topology(&topology::line(5));
    let g = sim.add_adversary(Box::new(Garbage::new(5, 50, adversary_rng(16, 0))));
    // Reconnect every 5 s for 5 minutes.
    let mut t = 0;
    while t < 5 * MIN {
        sim.in_range_at(g, 2, t);
        sim.at(t + 4_000, Script::OutOfRange(g, 2));
        t += 5_000;
    }
    sim.at(10_000, Script::SendSos(0, sos_request()));
    sim.run_until(5 * MIN);
    let id = incident(&sim, 0);
    assert_eq!(delivered(&sim, &(1..5).collect::<Vec<_>>(), id).len(), 4);
    let c = sim.node(0).unwrap().config().clone();
    for i in 0..5 {
        let st = sim.node(i).unwrap().stats();
        let budget = u64::from(c.relay_budget.burst)
            + u64::from(c.relay_budget.tokens) * (5 * MIN / c.relay_budget.per_ms);
        assert!(st.relayed <= budget);
    }
    println!("S16 disconnect requests {}", sim.disconnect_requests);
}

#[test]
fn s17_key_churn_spammers() {
    for devices in [1usize, 3, 5] {
        let n = 20;
        let mut sim = Sim::new(SimParams::new(17), n);
        let mut rng = adversary_rng(17, 0);
        let edges = topology::random_degree(n, 4, &mut rng);
        sim.apply_topology(&edges);
        for d in 0..devices {
            for (k, kind) in [SpamKind::Sos, SpamKind::Status].into_iter().enumerate() {
                let s = Spammer::new(
                    kind,
                    true,
                    5,
                    100,
                    adversary_rng(17, (d * 2 + k) as u64 + 1),
                );
                let a = sim.add_adversary(Box::new(s));
                // Each device sits next to three honest nodes.
                for j in 0..3 {
                    sim.in_range_at(a, (d * 3 + j) % n, 0);
                }
            }
        }
        sim.at(60_000, Script::SendSos(n - 1, sos_request()));
        sim.run_until(60_000 + 5 * MIN);
        let id = incident(&sim, n - 1);
        let dist = topology::hops(n, &edges, n - 1);
        let honest: Vec<usize> = (0..n - 1).filter(|i| dist[*i] <= 9).collect();
        let (r, lat) = ratio(&sim, &honest, id, 60_000);
        let c = sim.node(0).unwrap().config().clone();
        let quota_c = c.dedup_critical_capacity * c.link_quota_percent / 100;
        let quota_n = c.dedup_normal_capacity * c.link_quota_percent / 100;
        let mut evicted = 0;
        for i in 0..n {
            let node = sim.node(i).unwrap();
            assert!(
                node.dedup_occupancy(Partition::Critical)
                    .iter()
                    .all(|x| *x <= quota_c)
            );
            assert!(
                node.dedup_occupancy(Partition::Normal)
                    .iter()
                    .all(|x| *x <= quota_n)
            );
            evicted += node.dedup_stats().evicted_early;
        }
        println!(
            "S17 devices {devices}: delivery {:.3}, p50 {:?} p95 {:?} ms, peak dedup crit {} norm {}, store {}, evicted_early {}",
            r,
            percentile(&lat, 50),
            percentile(&lat, 95),
            sim.peaks.dedup_critical,
            sim.peaks.dedup_normal,
            sim.peaks.sos_store,
            evicted
        );
    }
}

#[test]
fn s18_ttl_raising_replayer() {
    let mut sim = Sim::new(SimParams::new(18), 16);
    sim.track_frames = true;
    let edges = topology::grid(4, 4);
    sim.apply_topology(&edges);
    let a = sim.add_adversary(Box::new(Relayer::new(TtlMode::Raise, false, false, vec![])));
    for i in [0, 5, 10, 15] {
        sim.in_range_at(a, i, 0);
    }
    sim.at(10_000, Script::SendSos(0, sos_request()));
    sim.run_until(3 * MIN);
    // Per frame, per honest node and link: at most 2 sends (first relay
    // plus one upgrade); store-and-forward goes to new links only.
    let worst = sim.frame_sends.values().copied().max().unwrap_or(0);
    assert!(worst <= 2, "worst {worst}");
    assert!(sim.max_honest_ttl <= 11, "{}", sim.max_honest_ttl);
}

#[test]
fn s19_silent_victim_store_and_forward_window() {
    // The victim sends 3 beacons (0, 30, 60 s) and dies at 70 s. A second
    // group bridges to the first group 10, 19, or 25 minutes later.
    for bridge_min in [10u64, 19, 25] {
        let mut sim = Sim::new(SimParams::new(19), 9);
        sim.apply_topology(&topology::complete(4)); // victim 0 with 1..3
        sim.apply_topology(&topology::shift(&topology::complete(5), 4)); // 4..8
        sim.at(10_000, Script::SendSos(0, sos_request()));
        sim.at(10_000 + 70_000, Script::Kill(0));
        sim.in_range_at(3, 4, 10_000 + bridge_min * MIN);
        sim.run_until(10_000 + bridge_min * MIN + MIN);
        let id = incident(&sim, 0);
        let got = delivered(&sim, &(4..9).collect::<Vec<_>>(), id).len();
        println!("S19 bridge after {bridge_min} min: {got}/5 of the far group received");
        // Last beacon is 60 s after start: its age at bridging is
        // bridge_min - 1 min; forwarded only while under 20 min.
        assert_eq!(got == 5, bridge_min < 21, "bridge {bridge_min}");
    }
}
