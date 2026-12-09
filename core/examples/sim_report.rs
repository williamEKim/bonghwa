//! Simulator sweeps S20-S22 (`docs/SIMULATOR.md`). Prints Markdown tables.
//!
//! `cargo run --release --features sim --example sim_report [s20|s21|s22]`

use bonghwa_core::IncidentId;
use bonghwa_core::LateSos;
use bonghwa_core::config::Config;
use bonghwa_core::sim::adversary::{Relayer, SpamKind, Spammer, TtlMode};
use bonghwa_core::sim::{Script, Sim, SimParams, adversary_rng, percentile, sos_request, topology};

const MIN: u64 = 60_000;
const SEEDS: u64 = 5;

fn incident(sim: &Sim, origin: usize) -> IncidentId {
    sim.incidents
        .iter()
        .find(|(_, (o, _, _))| *o == origin)
        .map(|(id, _)| *id)
        .expect("incident started")
}

fn mean(v: &[f64]) -> f64 {
    if v.is_empty() {
        0.0
    } else {
        v.iter().sum::<f64>() / v.len() as f64
    }
}

fn fmt_opt(v: Option<u64>) -> String {
    v.map_or("-".into(), |x| x.to_string())
}

// ---------------------------------------------------------------------
// S20: density and suppression sweep
// ---------------------------------------------------------------------

#[derive(Clone, Copy)]
enum Density {
    Complete,
    Degree(usize),
}

impl Density {
    fn name(self) -> String {
        match self {
            Density::Complete => "complete".into(),
            Density::Degree(d) => format!("avg deg {d}"),
        }
    }
}

fn s20() {
    println!("### S20: density and suppression sweep\n");
    println!(
        "One SOS beacon, loss 5 %, max_links 7, TTL 8, {SEEDS} seeds per cell. Delivery: share of nodes within TTL + 1 in-range hops that received the beacon within 25 s. Tx/beacon: SOS frames sent on air (all links) for that one beacon.\n"
    );
    println!(
        "| Nodes | Density | k | Links (mean) | Delivery | p50 ms | p95 ms | Tx/beacon | Tx/node | Suppressed/node |"
    );
    println!("|---|---|---|---|---|---|---|---|---|---|");
    for n in [6usize, 12, 30, 60] {
        for density in [Density::Complete, Density::Degree(3), Density::Degree(5)] {
            for k in [2u16, 3, 4, 6] {
                let mut deliv = Vec::new();
                let mut lat = Vec::new();
                let mut tx = Vec::new();
                let mut links = Vec::new();
                let mut supp = Vec::new();
                for seed in 0..SEEDS {
                    let mut p = SimParams::new(2_000 + seed);
                    p.link.loss_permille = 50;
                    p.config.suppress_sos = k;
                    let mut sim = Sim::new(p, n);
                    let mut rng = adversary_rng(2_000 + seed, n as u64);
                    let edges = match density {
                        Density::Complete => topology::complete(n),
                        Density::Degree(d) => topology::random_degree(n, d, &mut rng),
                    };
                    sim.apply_topology(&edges);
                    let start = 40_000;
                    sim.at(start, Script::SendSos(0, sos_request()));
                    sim.run_until(start + 25_000);
                    let id = incident(&sim, 0);
                    let dist = topology::hops(n, &edges, 0);
                    let eligible: Vec<usize> = (1..n).filter(|i| dist[*i] <= 9).collect();
                    let got: Vec<u64> = eligible
                        .iter()
                        .filter_map(|i| sim.received(*i, id))
                        .map(|r| r.first_ms - start)
                        .collect();
                    deliv.push(got.len() as f64 / eligible.len().max(1) as f64);
                    lat.extend(got);
                    tx.push(sim.sos_frames_sent() as f64);
                    links.push(sim.link_count() as f64);
                    let s: u64 = (0..n)
                        .map(|i| sim.node(i).unwrap().stats().relay_suppressed)
                        .sum();
                    supp.push(s as f64 / n as f64);
                }
                lat.sort_unstable();
                println!(
                    "| {n} | {} | {k} | {:.1} | {:.3} | {} | {} | {:.1} | {:.2} | {:.2} |",
                    density.name(),
                    mean(&links),
                    mean(&deliv),
                    fmt_opt(percentile(&lat, 50)),
                    fmt_opt(percentile(&lat, 95)),
                    mean(&tx),
                    mean(&tx) / n as f64,
                    mean(&supp),
                );
            }
        }
    }
    println!();
}

// ---------------------------------------------------------------------
// S21: key-churn spammer fills the SOS store, then a genuine SOS
// ---------------------------------------------------------------------

fn s21() {
    println!("### S21: store-filling key-churn spammer, then a genuine SOS\n");
    println!(
        "Line V(0) - M(1) - X(2). Spam devices send SOS with a new key per frame (2/s each) from t = 0. The genuine victim V sends at 10 min and dies after 70 s. A late node L joins X at 12 min. \"via M\": spam devices are next to M, so X receives spam and the genuine SOS on the same link (same quota slot). \"own link\": spam devices are next to X directly. {}-seed rates.\n",
        SEEDS * 2
    );
    println!(
        "| Spam path | Devices | X displayed genuine | X stored genuine (13 min) | L received (late link) | X dedup quota rejects | X store rejects | M relay budget drops |"
    );
    println!("|---|---|---|---|---|---|---|---|");
    for via_m in [true, false] {
        for devices in [1usize, 2, 4, 8] {
            let mut shown = 0;
            let mut stored = 0;
            let mut late = 0;
            let mut rejects = 0;
            let mut store_rejects = 0;
            let mut drops = 0;
            let runs = SEEDS * 2;
            for seed in 0..runs {
                let p = SimParams::new(3_000 + seed);
                let mut sim = Sim::new(p, 4);
                sim.apply_topology(&topology::line(3));
                for d in 0..devices {
                    let mut s = Spammer::new(
                        SpamKind::Sos,
                        true,
                        1,
                        500,
                        adversary_rng(3_000 + seed, d as u64),
                    );
                    s.start_ms = 5_000;
                    let a = sim.add_adversary(Box::new(s));
                    sim.in_range_at(a, if via_m { 1 } else { 2 }, 0);
                }
                sim.at(10 * MIN, Script::SendSos(0, sos_request()));
                sim.at(10 * MIN + 70_000, Script::Kill(0));
                sim.in_range_at(2, 3, 12 * MIN);
                sim.run_until(13 * MIN);
                let id = incident(&sim, 0);
                let key = sim.incidents[&id].1;
                let x = sim.node(2).unwrap();
                shown += u64::from(sim.received(2, id).is_some());
                stored += u64::from(x.has_stored_sos(key, id));
                late += u64::from(sim.received(3, id).is_some());
                rejects += x.stats().quota_rejected;
                store_rejects += x.sos_store_stats().rejected;
                drops += sim.node(1).unwrap().stats().relay_budget_dropped;
            }
            println!(
                "| {} | {devices} | {:.2} | {:.2} | {:.2} | {:.0} | {:.0} | {:.0} |",
                if via_m { "via M" } else { "own link" },
                shown as f64 / runs as f64,
                stored as f64 / runs as f64,
                late as f64 / runs as f64,
                rejects as f64 / runs as f64,
                store_rejects as f64 / runs as f64,
                drops as f64 / runs as f64,
            );
        }
    }
    println!();
}

// ---------------------------------------------------------------------
// S22: Q16 options
// ---------------------------------------------------------------------

#[derive(Clone, Copy)]
enum Opt {
    Base,
    A,
    B,
    C,
}

impl Opt {
    fn name(self) -> &'static str {
        match self {
            Opt::Base => "v1 (20 min window)",
            Opt::A => "(A) extended replay filter",
            Opt::B => "(B) seq table",
            Opt::C => "(C) display only",
        }
    }
}

const WINDOW_S: u32 = 60 * 60;

fn params(opt: Opt, seed: u64) -> SimParams {
    let mut p = SimParams::new(seed);
    match opt {
        Opt::Base => {}
        Opt::A => {
            p.config = Config {
                freshness_past_s: WINDOW_S,
                dedup_ttl_ms: (u64::from(WINDOW_S) + 300 + 600) * 1_000,
                sos_store_ttl_ms: u64::from(WINDOW_S) * 1_000,
                ..p.config
            };
        }
        Opt::B => {
            p.late_sos = LateSos::SeqTable {
                window_s: WINDOW_S,
                capacity: 256,
            };
        }
        Opt::C => {
            p.late_sos = LateSos::DisplayOnly { window_s: WINDOW_S };
        }
    }
    p
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Attack {
    None,
    Spam,
    Replay,
    SpamReplay,
    PlaceReplay,
}

impl Attack {
    fn name(self) -> &'static str {
        match self {
            Attack::None => "none",
            Attack::Spam => "spam",
            Attack::Replay => "replay (same place)",
            Attack::SpamReplay => "spam + replay (same place)",
            Attack::PlaceReplay => "replay (other place)",
        }
    }
}

struct S22Run {
    rescuer: bool,
    rescuer_age_s: Option<u64>,
    mem: usize,
    late_table: usize,
    evicted: u64,
    redisplays: u64,
    replay_tx: u64,
    far_displays: usize,
}

/// Victim 0 in a cluster {0,1,2,3}; relay line 3-4-5-6; rescuer 7 arrives
/// next to 6 at 40 min after the SOS. The victim dies 70 s after its SOS.
///
/// A separate group 8-9-10-11 never hears the victim (target of the replay
/// in another place).
fn s22_run(opt: Opt, attack: Attack, seed: u64) -> S22Run {
    let mut sim = Sim::new(params(opt, seed), 12);
    sim.apply_topology(&[(8, 9), (9, 10), (10, 11)]);
    sim.track_frames = true;
    sim.apply_topology(&topology::complete(4));
    sim.apply_topology(&[(3, 4), (4, 5), (5, 6)]);
    let t0 = MIN;
    if matches!(attack, Attack::Spam | Attack::SpamReplay) {
        for (d, at) in [1usize, 4].into_iter().enumerate() {
            let mut s = Spammer::new(SpamKind::Sos, true, 1, 500, adversary_rng(seed, d as u64));
            s.start_ms = 2 * MIN;
            let a = sim.add_adversary(Box::new(s));
            sim.in_range_at(a, at, 0);
        }
    }
    let replay_times: Vec<u64> = [45u64, 60, 75, 90].iter().map(|m| t0 + m * MIN).collect();
    if matches!(attack, Attack::Replay | Attack::SpamReplay) {
        for at in [2usize, 5] {
            let mut r = Relayer::new(TtlMode::Keep, true, false, replay_times.clone());
            r.capture_limit = 3; // the victim's three beacons
            let a = sim.add_adversary(Box::new(r));
            sim.in_range_at(a, at, 0);
        }
    }
    if attack == Attack::PlaceReplay {
        // Records next to node 2, walks away, plays back next to node 8.
        let mut r = Relayer::new(TtlMode::Keep, true, false, replay_times.clone());
        r.capture_limit = 3;
        let a = sim.add_adversary(Box::new(r));
        sim.in_range_at(a, 2, 0);
        sim.at(t0 + 5 * MIN, Script::OutOfRange(a, 2));
        sim.in_range_at(a, 8, t0 + 44 * MIN);
    }
    sim.at(t0, Script::SendSos(0, sos_request()));
    sim.at(t0 + 70_000, Script::Kill(0));
    sim.in_range_at(6, 7, t0 + 40 * MIN);
    sim.run_until(t0 + 44 * MIN);
    let id = incident(&sim, 0);
    let rescuer = sim.received(7, id);
    let events_before: u64 = (1..12)
        .filter_map(|i| sim.received(i, id))
        .map(|r| u64::from(r.events))
        .sum();
    let key = sim.incidents[&id].1;
    let victim_sends = |sim: &Sim| -> u64 {
        sim.frame_sends
            .iter()
            .filter(|((_, _, k), _)| k[8..16] == key.0)
            .map(|(_, c)| u64::from(*c))
            .sum()
    };
    let tx_before = victim_sends(&sim);
    sim.run_until(t0 + 95 * MIN);
    let events_after: u64 = (1..12)
        .filter_map(|i| sim.received(i, id))
        .map(|r| u64::from(r.events))
        .sum();
    let evicted = (0..12)
        .filter_map(|i| sim.node(i))
        .map(|n| n.dedup_stats().evicted_early)
        .sum();
    S22Run {
        rescuer: rescuer.is_some(),
        rescuer_age_s: rescuer.map(|r| (r.first_ms - t0) / 1000),
        mem: sim.peaks.approx_bytes(),
        late_table: sim.peaks.late_table,
        evicted,
        redisplays: events_after - events_before,
        replay_tx: victim_sends(&sim) - tx_before,
        far_displays: (8..12).filter(|i| sim.received(*i, id).is_some()).count(),
    }
}

fn s22() {
    println!("### S22: Q16 options for late rescuers\n");
    println!(
        "Victim sends SOS (3 beacons) and dies at 70 s. Cluster of 4 plus a 3-hop relay line; a rescuer connects to the end of the line 40 min after the SOS. Window for A, B, C: {} min. Spam: 2 key-churn SOS devices (2/s each) from 2 min. Replay: 2 devices capture the victim's 3 beacons and replay them at 45, 60, 75, 90 min. Memory: peak over nodes of dedup + store + table, approximate bytes. Re-displays: SosReceived events for the victim's incident after 44 min (all nodes). Replay (other place): one device records next to the cluster, leaves at 5 min, and from 44 min plays the recording to a separate 4-node line that never heard the victim; \"Far group shown\" counts nodes there that displayed it. Replay tx: frames of the victim's incident sent by honest nodes after 44 min (relays caused by replays; the attackers' own 24 sends are not counted). {SEEDS} seeds.\n",
        WINDOW_S / 60
    );
    println!(
        "| Option | Attack | Rescuer received | Age at rescuer (s) | Peak memory (KB) | Peak table | evicted_early | Re-displays | Replay tx | Far group shown |"
    );
    println!("|---|---|---|---|---|---|---|---|---|---|");
    for opt in [Opt::Base, Opt::A, Opt::B, Opt::C] {
        for attack in [
            Attack::None,
            Attack::Spam,
            Attack::Replay,
            Attack::SpamReplay,
            Attack::PlaceReplay,
        ] {
            let runs: Vec<S22Run> = (0..SEEDS)
                .map(|s| s22_run(opt, attack, 4_000 + s))
                .collect();
            let got = runs.iter().filter(|r| r.rescuer).count();
            let ages: Vec<f64> = runs
                .iter()
                .filter_map(|r| r.rescuer_age_s)
                .map(|x| x as f64)
                .collect();
            println!(
                "| {} | {} | {}/{} | {} | {:.0} | {:.0} | {:.0} | {:.1} | {:.1} | {:.1}/4 |",
                opt.name(),
                attack.name(),
                got,
                runs.len(),
                if ages.is_empty() {
                    "-".into()
                } else {
                    format!("{:.0}", mean(&ages))
                },
                mean(
                    &runs
                        .iter()
                        .map(|r| r.mem as f64 / 1024.0)
                        .collect::<Vec<_>>()
                ),
                mean(&runs.iter().map(|r| r.late_table as f64).collect::<Vec<_>>()),
                mean(&runs.iter().map(|r| r.evicted as f64).collect::<Vec<_>>()),
                mean(&runs.iter().map(|r| r.redisplays as f64).collect::<Vec<_>>()),
                mean(&runs.iter().map(|r| r.replay_tx as f64).collect::<Vec<_>>()),
                mean(
                    &runs
                        .iter()
                        .map(|r| r.far_displays as f64)
                        .collect::<Vec<_>>()
                ),
            );
        }
    }
    println!();
}

fn main() {
    let which = std::env::args().nth(1);
    let all = which.is_none();
    let is = |s: &str| all || which.as_deref() == Some(s);
    if is("s20") {
        s20();
    }
    if is("s21") {
        s21();
    }
    if is("s22") {
        s22();
    }
}
