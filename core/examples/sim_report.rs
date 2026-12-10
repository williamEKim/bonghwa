//! Simulator sweeps (`docs/SIMULATOR.md`). Prints Markdown tables.
//!
//! `cargo run --release --features sim --example sim_report [amp|fair|s17m|s20|s20j|s21|s21m|s22|s23]`

use bonghwa_core::IncidentId;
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

/// Mean and half-width of a 95 % confidence interval (normal
/// approximation over independent runs).
fn ci95(v: &[f64]) -> (f64, f64) {
    let n = v.len() as f64;
    if v.len() < 2 {
        return (mean(v), 0.0);
    }
    let m = mean(v);
    let var = v.iter().map(|x| (x - m) * (x - m)).sum::<f64>() / (n - 1.0);
    (m, 1.96 * (var / n).sqrt())
}

/// Wilson 95 % interval for `k` successes out of `n`.
fn wilson(k: u64, n: u64) -> (f64, f64) {
    if n == 0 {
        return (0.0, 0.0);
    }
    let (k, n, z) = (k as f64, n as f64, 1.96f64);
    let p = k / n;
    let d = 1.0 + z * z / n;
    let c = (p + z * z / (2.0 * n)) / d;
    let h = z * (p * (1.0 - p) / n + z * z / (4.0 * n * n)).sqrt() / d;
    ((c - h).max(0.0), (c + h).min(1.0))
}

fn fmt_ci(v: &[f64]) -> String {
    let (m, h) = ci95(v);
    format!("{m:.3} ± {h:.3}")
}

fn fmt_rate(k: u64, n: u64) -> String {
    let (lo, hi) = wilson(k, n);
    format!("{k}/{n} [{lo:.2}, {hi:.2}]")
}

/// Re-displays: `SosReceived` events beyond the first per (node, incident).
fn redisplays(sim: &Sim) -> u64 {
    sim.receptions
        .values()
        .map(|r| u64::from(r.events.saturating_sub(1)))
        .sum()
}

/// Honest sends per (from, to, frame): how many triples exceed 2, the
/// worst, and total sends per distinct frame id.
fn send_profile(sim: &Sim) -> (u64, u32, f64) {
    let over = sim.frame_sends.values().filter(|c| **c > 2).count() as u64;
    let worst = sim.frame_sends.values().copied().max().unwrap_or(0);
    let ids: std::collections::BTreeSet<[u8; 16]> =
        sim.frame_sends.keys().map(|(_, _, k)| *k).collect();
    let total: u64 = sim.frame_sends.values().map(|c| u64::from(*c)).sum();
    (over, worst, total as f64 / ids.len().max(1) as f64)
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
// S20j: relay jitter sweep
// ---------------------------------------------------------------------

const JITTERS: [(u64, u64); 5] = [(10, 100), (30, 150), (100, 300), (100, 600), (300, 1_000)];

fn s20j() {
    println!("### S20j: relay jitter sweep (suppress_sos = 3)\n");
    println!(
        "One SOS beacon, max_links 7, TTL 8, `suppress_sos` 3, connection interval 30-100 ms per link. Delivery: share of nodes within TTL + 1 in-range hops that displayed the beacon within 25 s, mean ± 95 % CI over {MSEEDS} seeds (topology changes with the seed). Tx/SOS: SOS frames sent on air (all links) for that one beacon, mean ± 95 % CI. p50/p95: latency over all receptions of all seeds.\n"
    );
    println!("| Nodes | Density | Loss | Jitter ms | Delivery | Tx/SOS | p50 ms | p95 ms |");
    println!("|---|---|---|---|---|---|---|---|");
    for n in [12usize, 30] {
        for density in [Density::Complete, Density::Degree(3), Density::Degree(5)] {
            for loss in [0u32, 50, 200] {
                for jitter in JITTERS {
                    let mut deliv = Vec::new();
                    let mut tx = Vec::new();
                    let mut lat = Vec::new();
                    for seed in 0..MSEEDS {
                        let seed = 20_000 + seed;
                        let mut p = SimParams::new(seed);
                        p.link.loss_permille = loss;
                        p.config.jitter_critical_ms = jitter;
                        let mut sim = Sim::new(p, n);
                        let mut rng = adversary_rng(seed, n as u64);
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
                    }
                    lat.sort_unstable();
                    let (tm, th) = ci95(&tx);
                    println!(
                        "| {n} | {} | {} % | {}-{} | {} | {tm:.1} ± {th:.1} | {} | {} |",
                        density.name(),
                        loss / 10,
                        jitter.0,
                        jitter.1,
                        fmt_ci(&deliv),
                        fmt_opt(percentile(&lat, 50)),
                        fmt_opt(percentile(&lat, 95)),
                    );
                }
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
        "| Spam path | Devices | X displayed genuine | X stored genuine (13 min) | L received (late link) | X dedup quota evictions | X store rejects | M relay budget drops |"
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
                rejects += x.dedup_stats().quota_evicted;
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
// S17m and S21m: multi-seed versions for before/after comparisons
// ---------------------------------------------------------------------

const MSEEDS: u64 = 20;

fn s17m() {
    println!("### S17m: key-churn spam devices, multi-seed\n");
    println!(
        "As S17 (20 nodes, random graph of average degree 4; each device runs a key-churning SOS spammer and a STATUS spammer, 5 frames per 100 ms each, next to three honest nodes; genuine SOS from node 19 at 60 s; run 5 min). The topology and all randomness change with the seed. Delivery: share of honest nodes within 9 hops that displayed the genuine SOS; mean ± 95 % CI over {MSEEDS} seeds. Full: seeds where every such node got it (Wilson 95 %). Verify/node: signature verifications per honest node. Re-displays: extra `SosReceived` events for an incident already shown at that node (spam included), per run. Sends >2: (node, link, frame) triples sent more than twice, per run.\n"
    );
    println!(
        "| Devices | Delivery | Full | Verify/node | Relayed/node | Re-displays | Sends >2 | Worst sends | Sends/frame |"
    );
    println!("|---|---|---|---|---|---|---|---|---|");
    for devices in [1usize, 5] {
        let mut deliv = Vec::new();
        let mut full = 0;
        let (mut ver, mut rel, mut redisp, mut over, mut worst, mut spf) = (
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            0u32,
            Vec::new(),
        );
        for seed in 0..MSEEDS {
            let seed = 17_000 + seed;
            let n = 20;
            let mut sim = Sim::new(SimParams::new(seed), n);
            sim.track_frames = true;
            let mut rng = adversary_rng(seed, 0);
            let edges = topology::random_degree(n, 4, &mut rng);
            sim.apply_topology(&edges);
            for d in 0..devices {
                for (k, kind) in [SpamKind::Sos, SpamKind::Status].into_iter().enumerate() {
                    let s = Spammer::new(
                        kind,
                        true,
                        5,
                        100,
                        adversary_rng(seed, (d * 2 + k) as u64 + 1),
                    );
                    let a = sim.add_adversary(Box::new(s));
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
            let got = honest
                .iter()
                .filter(|i| sim.received(**i, id).is_some())
                .count();
            deliv.push(got as f64 / honest.len().max(1) as f64);
            full += u64::from(got == honest.len());
            let st: Vec<_> = (0..n).map(|i| sim.node(i).unwrap().stats()).collect();
            ver.push(st.iter().map(|s| s.verifications as f64).sum::<f64>() / n as f64);
            rel.push(st.iter().map(|s| s.relayed as f64).sum::<f64>() / n as f64);
            redisp.push(redisplays(&sim) as f64);
            let (o, w, f) = send_profile(&sim);
            over.push(o as f64);
            worst = worst.max(w);
            spf.push(f);
        }
        println!(
            "| {devices} | {} | {} | {:.0} | {:.0} | {:.0} | {:.0} | {worst} | {:.2} |",
            fmt_ci(&deliv),
            fmt_rate(full, MSEEDS),
            mean(&ver),
            mean(&rel),
            mean(&redisp),
            mean(&over),
            mean(&spf),
        );
    }
    println!();
}

fn s21m() {
    println!("### S21m: store-filling spammer, multi-seed\n");
    println!(
        "As S21 (line V(0) - M(1) - X(2); key-churn SOS spam devices at 2/s each from 5 s; V sends at 10 min and dies 70 s later; late node L links to X at 12 min; read at 13 min). \"own link + M\": every spam device is in range of both M and X. {MSEEDS} seeds; rates with Wilson 95 % intervals. Verify X: signature verifications at X. Re-displays: extra `SosReceived` events per run over all nodes.\n"
    );
    println!(
        "| Spam path | Devices | X displayed genuine | X stored genuine | L received | Verify X | X relayed | Re-displays | Sends >2 | Worst sends |"
    );
    println!("|---|---|---|---|---|---|---|---|---|---|");
    // 0: via M, 1: own link, 2: own link and M (each device has two links,
    // so its spam reaches X over two links and counts as confirmed).
    for path in [0u8, 1, 2] {
        for devices in [1usize, 4, 5] {
            let (mut shown, mut stored, mut late) = (0, 0, 0);
            let (mut ver, mut rel, mut redisp, mut over) =
                (Vec::new(), Vec::new(), Vec::new(), Vec::new());
            let mut worst = 0u32;
            for seed in 0..MSEEDS {
                let seed = 21_000 + seed;
                let mut sim = Sim::new(SimParams::new(seed), 4);
                sim.track_frames = true;
                sim.apply_topology(&topology::line(3));
                for d in 0..devices {
                    let mut s =
                        Spammer::new(SpamKind::Sos, true, 1, 500, adversary_rng(seed, d as u64));
                    s.start_ms = 5_000;
                    let a = sim.add_adversary(Box::new(s));
                    if path != 1 {
                        sim.in_range_at(a, 1, 0);
                    }
                    if path != 0 {
                        sim.in_range_at(a, 2, 0);
                    }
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
                ver.push(x.stats().verifications as f64);
                rel.push(x.stats().relayed as f64);
                redisp.push(redisplays(&sim) as f64);
                let (o, w, _) = send_profile(&sim);
                over.push(o as f64);
                worst = worst.max(w);
            }
            println!(
                "| {} | {devices} | {} | {} | {} | {:.0} | {:.0} | {:.0} | {:.0} | {worst} |",
                ["via M", "own link", "own link + M"][usize::from(path)],
                fmt_rate(shown, MSEEDS),
                fmt_rate(stored, MSEEDS),
                fmt_rate(late, MSEEDS),
                mean(&ver),
                mean(&rel),
                mean(&redisp),
                mean(&over),
            );
        }
    }
    println!();
}

// ---------------------------------------------------------------------
// AMP: cost of frames whose dedup entries were evicted
// ---------------------------------------------------------------------

/// Verifications and relays summed over honest nodes, and node 0's
/// verifications.
fn work(sim: &Sim, n: usize) -> (u64, u64, u64) {
    let (v, r) = (0..n)
        .filter_map(|i| sim.node(i))
        .map(|x| (x.stats().verifications, x.stats().relayed))
        .fold((0, 0), |a, b| (a.0 + b.0, a.1 + b.1));
    (v, r, sim.node(0).map_or(0, |x| x.stats().verifications))
}

/// Window name, admitted share, verifications, relays.
type AmpRow = (String, Vec<f64>, Vec<f64>, Vec<f64>);

fn amp() {
    for kind in [SpamKind::Sos, SpamKind::Status] {
        amp_kind(kind);
    }
}

fn amp_kind(kind: SpamKind) {
    println!("### AMP ({kind:?}): re-processing of evicted dedup entries\n");
    println!(
        "Grid 4 x 4. A key-churning {kind:?} spammer next to node 0 sends 4 frames/s (the per-link critical budget for SOS; half the normal budget for STATUS) from 5 s to 5 min, so node 0's dedup slot for that link turns over every 32 s. A genuine SOS starts at node 15 at 60 s. A replayer next to node 0 captures the first {CAP} relayable frames it hears from node 0 (spam relayed by node 0, and genuine beacons) and replays all of them at 6 min and again at 7 min (inside the 20 min freshness window). Spam stops before the first replay, so the work in the minute after each replay is caused by it. Verified at node 0: node 0 signature verifications per frame sent to it; frames dropped by the per-link frame budget and frames still in the dedup cache (duplicates) are not verified. Per verified frame: verifications and relay transmissions summed over all 16 nodes (HELLO verifications included, about 3 per node per minute), divided by node 0's verifications; when node 0 verified only a few frames this ratio is dominated by HELLOs. {MSEEDS} seeds, mean ± 95 % CI.\n"
    );
    println!(
        "| Window | Verified at node 0 | Verifications per verified frame | Relays per verified frame |"
    );
    println!("|---|---|---|---|");
    let mut rows: Vec<AmpRow> = vec![
        (
            "fresh spam (5 s - 5 min)".into(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
        ),
        (
            "1st replay (6 min)".into(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
        ),
        (
            "2nd replay (7 min)".into(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
        ),
    ];
    let mut genuine_redisplays = Vec::new();
    for seed in 0..MSEEDS {
        let seed = 30_000 + seed;
        let n = 16;
        let mut sim = Sim::new(SimParams::new(seed), n);
        sim.apply_topology(&topology::grid(4, 4));
        let mut s = Spammer::new(kind, true, 4, 1_000, adversary_rng(seed, 1));
        s.start_ms = 5_000;
        s.stop_ms = 5 * MIN;
        let spam_frames = (5 * MIN - 5_000) / 1_000 * 4;
        let a = sim.add_adversary(Box::new(s));
        sim.in_range_at(a, 0, 0);
        let sos_only = kind == SpamKind::Sos;
        let mut r = Relayer::new(TtlMode::Keep, sos_only, false, vec![6 * MIN, 7 * MIN]);
        r.capture_limit = CAP;
        let b = sim.add_adversary(Box::new(r));
        sim.in_range_at(b, 0, 0);
        sim.at(60_000, Script::SendSos(15, sos_request()));
        let mut marks = Vec::new();
        for t in [
            4_000,
            5 * MIN + 30_000,
            6 * MIN - 1,
            7 * MIN - 1,
            8 * MIN - 1,
        ] {
            sim.run_until(t);
            marks.push(work(&sim, n));
        }
        for (k, row) in rows.iter_mut().enumerate() {
            let (a, b) = if k == 0 {
                (marks[0], marks[1])
            } else {
                (marks[k + 1], marks[k + 2])
            };
            let sent = if k == 0 {
                spam_frames as f64
            } else {
                CAP as f64
            };
            let n0 = (b.2 - a.2) as f64;
            row.1.push(n0 / sent);
            row.2.push((b.0 - a.0) as f64 / n0.max(1.0));
            row.3.push((b.1 - a.1) as f64 / n0.max(1.0));
        }
        let id = incident(&sim, 15);
        genuine_redisplays.push(
            (0..n)
                .filter_map(|i| sim.received(i, id))
                .map(|r| u64::from(r.events).saturating_sub(u64::from(r.max_seq) + 1))
                .sum::<u64>() as f64,
        );
    }
    for (name, adm, v, r) in rows {
        println!(
            "| {name} | {} | {} | {} |",
            fmt_ci(&adm),
            fmt_ci(&v),
            fmt_ci(&r)
        );
    }
    println!(
        "\nGenuine SOS re-displays (events beyond one per beacon, all nodes, per run): {}\n",
        fmt_ci(&genuine_redisplays)
    );
}

const CAP: usize = 200;

// ---------------------------------------------------------------------
// S22: Q16 options
// ---------------------------------------------------------------------

#[derive(Clone, Copy)]
enum Opt {
    Base,
    A,
    C,
}

impl Opt {
    fn name(self) -> &'static str {
        match self {
            Opt::Base => "v1 (no late display)",
            Opt::A => "(A) extended replay filter",
            Opt::C => "(C) display only (default)",
        }
    }
}

const WINDOW_S: u32 = 60 * 60;

fn params(opt: Opt, seed: u64) -> SimParams {
    let mut p = SimParams::new(seed);
    match opt {
        Opt::Base => {
            // Display window equal to the relay window: no late display;
            // store lifetime as before this change (30 min).
            p.config.sos_display_window_s = p.config.freshness_past_s;
            p.config.sos_store_ttl_ms = 30 * 60_000;
        }
        Opt::A => {
            p.config = Config {
                freshness_past_s: WINDOW_S,
                dedup_ttl_ms: (u64::from(WINDOW_S) + 300 + 600) * 1_000,
                sos_store_ttl_ms: u64::from(WINDOW_S) * 1_000,
                ..p.config
            };
        }
        Opt::C => {
            p.config.sos_display_window_s = WINDOW_S;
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
        evicted,
        redisplays: events_after - events_before,
        replay_tx: victim_sends(&sim) - tx_before,
        far_displays: (8..12).filter(|i| sim.received(*i, id).is_some()).count(),
    }
}

fn s22() {
    println!("### S22: Q16 options for late rescuers\n");
    println!(
        "Victim sends SOS (3 beacons) and dies at 70 s. Cluster of 4 plus a 3-hop relay line; a rescuer connects to the end of the line 40 min after the SOS. Window for A and C: {} min. Spam: 2 key-churn SOS devices (2/s each) from 2 min. Replay: 2 devices capture the victim's 3 beacons and replay them at 45, 60, 75, 90 min. Memory: peak over nodes of dedup + store + table, approximate bytes. Re-displays: SosReceived events for the victim's incident after 44 min (all nodes). Replay (other place): one device records next to the cluster, leaves at 5 min, and from 44 min plays the recording to a separate 4-node line that never heard the victim; \"Far group shown\" counts nodes there that displayed it. Replay tx: frames of the victim's incident sent by honest nodes after 44 min (relays caused by replays; the attackers' own 24 sends are not counted). {MSEEDS} seeds; rescuer rate with Wilson 95 % interval.\n",
        WINDOW_S / 60
    );
    println!(
        "| Option | Attack | Rescuer received | Age at rescuer (s) | Peak memory (KB) | evicted_early | Re-displays | Replay tx | Far group shown |"
    );
    println!("|---|---|---|---|---|---|---|---|---|");
    for opt in [Opt::Base, Opt::A, Opt::C] {
        for attack in [
            Attack::None,
            Attack::Spam,
            Attack::Replay,
            Attack::SpamReplay,
            Attack::PlaceReplay,
        ] {
            let runs: Vec<S22Run> = (0..MSEEDS)
                .map(|s| s22_run(opt, attack, 4_000 + s))
                .collect();
            let got = runs.iter().filter(|r| r.rescuer).count();
            let ages: Vec<f64> = runs
                .iter()
                .filter_map(|r| r.rescuer_age_s)
                .map(|x| x as f64)
                .collect();
            println!(
                "| {} | {} | {} | {} | {:.0} | {:.0} | {:.1} | {:.1} | {:.1}/4 |",
                opt.name(),
                attack.name(),
                fmt_rate(got as u64, runs.len() as u64),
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

// ---------------------------------------------------------------------
// S23: carriers scatter; time to reach a rescuer who is not nearby
// ---------------------------------------------------------------------

const RANGE_M: f64 = 20.0;

fn unit(rng: &mut bonghwa_core::rng::SplitMix64) -> f64 {
    (rng.next_u64() >> 11) as f64 / (1u64 << 53) as f64
}

struct S23Run {
    /// Rescuer reception time after the SOS, ms.
    rescuer_ms: Option<u64>,
    /// Share of other nodes that displayed it within the relay window.
    coverage: f64,
}

const S23_CHECK_MIN: [u64; 4] = [30, 40, 50, 60];

/// `n` nodes in a `side` x `side` m square. Node 0 is the victim, 1-3 are
/// next to it (within 5 m) when it sends at `t0`; the victim dies 70 s
/// later and never moves. Every node except the victim takes a random step
/// of up to `step` m (uniform direction and length, reflected at the
/// border) every `epoch` ms from `t0` + 3 min. The rescuer (last node)
/// appears at a uniform random position at `t0` + `arrive_min` and walks.
/// Pairs within 20 m are in range; the simulator links them after its
/// setup delay and drops the link when they leave range.
fn s23_run(opt: Opt, side: f64, arrive_min: u64, seed: u64) -> S23Run {
    let n = 30;
    let rescuer = n - 1;
    let mut sim = Sim::new(params(opt, seed), n);
    let mut rng = adversary_rng(seed, 99);
    let c = side / 2.0;
    let mut pos: Vec<(f64, f64)> = (0..n)
        .map(|i| match i {
            0 => (c, c),
            1..=3 => (
                c + 5.0 * unit(&mut rng) - 2.5,
                c + 5.0 * unit(&mut rng) - 2.5,
            ),
            _ => (side * unit(&mut rng), side * unit(&mut rng)),
        })
        .collect();
    let t0 = MIN;
    let step = 60.0;
    let epoch = MIN;
    let end = t0 + 60 * MIN;
    let mut in_range: std::collections::BTreeSet<(usize, usize)> = Default::default();
    sim.at(t0, Script::SendSos(0, sos_request()));
    sim.at(t0 + 70_000, Script::Kill(0));
    let mut t = 0;
    while t <= end {
        let present = |i: usize| i != rescuer || t >= t0 + arrive_min * MIN;
        let mut now_in = std::collections::BTreeSet::new();
        for a in 0..n {
            for b in a + 1..n {
                if !present(a) || !present(b) {
                    continue;
                }
                let (dx, dy) = (pos[a].0 - pos[b].0, pos[a].1 - pos[b].1);
                if dx * dx + dy * dy <= RANGE_M * RANGE_M {
                    now_in.insert((a, b));
                }
            }
        }
        for &(a, b) in now_in.difference(&in_range) {
            sim.in_range_at(a, b, t);
        }
        for &(a, b) in in_range.difference(&now_in) {
            sim.at(t, Script::OutOfRange(a, b));
        }
        in_range = now_in;
        sim.run_until(t + epoch - 1);
        if t >= t0 + 3 * MIN {
            for (i, p) in pos.iter_mut().enumerate().skip(1) {
                let ang = unit(&mut rng) * std::f64::consts::TAU;
                let len = step * unit(&mut rng);
                let reflect = |v: f64| {
                    let v = v.abs();
                    if v > side { 2.0 * side - v } else { v }
                };
                p.0 = reflect(p.0 + len * ang.cos());
                p.1 = reflect(p.1 + len * ang.sin());
                if i == rescuer && t + epoch < t0 + arrive_min * MIN {
                    // Placed fresh when it appears.
                    *p = (side * unit(&mut rng), side * unit(&mut rng));
                }
            }
        }
        t += epoch;
    }
    let id = incident(&sim, 0);
    let rescuer_ms = sim.received(rescuer, id).map(|r| r.first_ms - t0);
    let by = t0 + 20 * MIN;
    let coverage = (1..rescuer)
        .filter(|i| sim.received(*i, id).is_some_and(|r| r.first_ms <= by))
        .count() as f64
        / (rescuer - 1) as f64;
    S23Run {
        rescuer_ms,
        coverage,
    }
}

fn s23() {
    println!("### S23: scattering carriers, rescuer not nearby\n");
    println!(
        "30 nodes in a square; range 20 m (unit disk). Victim 0 and three carriers within 5 m of it; the victim sends SOS at t0 (beacons at 0, 30, 60 s) and dies at 70 s. From t0 + 3 min every node except the victim takes a random step of up to 60 m per minute (about walking pace), reflected at the border; in-range pairs are recomputed each minute and linked or unlinked by the simulator. The rescuer appears at a random position at t0 + 25 min or t0 + 40 min (after the 20 min relay window) and walks too. Rescuer columns: share of runs in which the rescuer displayed the SOS by that time after t0 (Wilson 95 %). Coverage 20 min: mean share of the other 28 nodes that displayed it within the relay window (everything they can carry onward). {MSEEDS} seeds per cell. The mobility model is described in `docs/SIMULATOR.md`.\n"
    );
    print!("| Option | Side (m) | Mean neighbors | Rescuer arrives |");
    for m in S23_CHECK_MIN {
        print!(" Rescuer {m} min |");
    }
    println!(" Coverage 20 min |");
    println!(
        "|---|---|---|---|{}---|",
        "---|".repeat(S23_CHECK_MIN.len())
    );
    for side in [200.0f64, 400.0] {
        let nb = 29.0 * std::f64::consts::PI * RANGE_M * RANGE_M / (side * side);
        for arrive in [25u64, 40] {
            for opt in [Opt::Base, Opt::A, Opt::C] {
                let runs: Vec<S23Run> = (0..MSEEDS)
                    .map(|s| s23_run(opt, side, arrive, 23_000 + s))
                    .collect();
                print!("| {} | {side:.0} | {nb:.1} | {arrive} min |", opt.name());
                for m in S23_CHECK_MIN {
                    let k = runs
                        .iter()
                        .filter(|r| r.rescuer_ms.is_some_and(|x| x <= m * MIN))
                        .count() as u64;
                    print!(" {} |", fmt_rate(k, MSEEDS));
                }
                let v: Vec<f64> = runs.iter().map(|r| r.coverage).collect();
                println!(" {} |", fmt_ci(&v));
            }
        }
    }
    println!();
}

// ---------------------------------------------------------------------
// FAIR: ingress-fair relay comparison (S21 own link + M, S17)
// ---------------------------------------------------------------------

/// Frames a spammer generates from `start` to `end` inclusive (it signs a
/// frame every tick whether or not it has links).
fn spam_frames(start: u64, end: u64, interval: u64, per_tick: u64) -> u64 {
    if end < start {
        return 0;
    }
    ((end - start) / interval + 1) * per_tick
}

fn fmt_pct(sorted: &[u64]) -> String {
    let f = |p| {
        percentile(sorted, p).map_or("-".to_string(), |v| {
            if v >= 10_000 {
                format!("{:.1} s", v as f64 / 1000.0)
            } else {
                format!("{v} ms")
            }
        })
    };
    format!("{} | {}", f(50), f(95))
}

/// S21 "own link + M" (every spam device in range of M and X) and S17,
/// with the seeds of S21m and S17m. Prints one row per case.
fn fair() {
    println!("### FAIR: ingress-fair relay, S21 own link + M and S17\n");
    println!(
        "S21: line V(0) - M(1) - X(2), every key-churn SOS spam device (2/s) in range of M and X from 5 s; V sends at 10 min and dies 70 s later; L links to X at 12 min; read at 13 min. S17: 20 nodes, average degree 4, each device a key-churn SOS and a STATUS spammer (50/s each) next to three nodes; genuine SOS from node 19 at 60 s; run 5 min; delivery over honest nodes within 9 hops. Latency: from the SOS to the first display, over all (node, seed) displays. Verify/spam: signature verifications summed over honest nodes divided by spam frames generated. {MSEEDS} seeds (same as S21m and S17m).\n"
    );
    println!(
        "S21 own link + M. X shown: X displayed the genuine SOS. L reached: the late link L displayed it (store-and-forward). Latency: at X.\n"
    );
    println!(
        "| Devices | X shown | L reached | X latency p50 | X latency p95 | Verify/spam | Relay drops/node | Frame budget drops/node |"
    );
    println!("|---|---|---|---|---|---|---|---|");
    for devices in [1usize, 4] {
        let (mut shown, mut late) = (0, 0);
        let mut lat = Vec::new();
        let (mut ver, mut spam, mut bdrop, mut fdrop) = (0u64, 0u64, 0u64, 0u64);
        for seed in 0..MSEEDS {
            let seed = 21_000 + seed;
            let mut sim = Sim::new(SimParams::new(seed), 4);
            sim.apply_topology(&topology::line(3));
            for d in 0..devices {
                let mut s =
                    Spammer::new(SpamKind::Sos, true, 1, 500, adversary_rng(seed, d as u64));
                s.start_ms = 5_000;
                let a = sim.add_adversary(Box::new(s));
                sim.in_range_at(a, 1, 0);
                sim.in_range_at(a, 2, 0);
            }
            sim.at(10 * MIN, Script::SendSos(0, sos_request()));
            sim.at(10 * MIN + 70_000, Script::Kill(0));
            sim.in_range_at(2, 3, 12 * MIN);
            sim.run_until(13 * MIN);
            let id = incident(&sim, 0);
            if let Some(r) = sim.received(2, id) {
                shown += 1;
                lat.push(r.first_ms - 10 * MIN);
            }
            late += u64::from(sim.received(3, id).is_some());
            for i in 1..4 {
                let st = sim.node(i).unwrap().stats();
                ver += st.verifications;
                bdrop += st.relay_budget_dropped + st.relay_share_dropped;
                fdrop += st.rate_limited;
            }
            spam += devices as u64 * spam_frames(5_000, 13 * MIN, 500, 1);
        }
        lat.sort_unstable();
        let runs = MSEEDS * 3;
        println!(
            "| {devices} | {} | {} | {} | {:.3} | {:.0} | {:.0} |",
            fmt_rate(shown, MSEEDS),
            fmt_rate(late, MSEEDS),
            fmt_pct(&lat),
            ver as f64 / spam as f64,
            bdrop as f64 / runs as f64,
            fdrop as f64 / runs as f64,
        );
    }
    println!(
        "\nS17. Full: seeds in which every honest node within 9 hops displayed the genuine SOS. Delivery: share of those nodes, mean ± 95 % CI.\n"
    );
    println!(
        "| Devices | Full | Delivery | Latency p50 | Latency p95 | Verify/spam | Relay drops/node | Frame budget drops/node |"
    );
    println!("|---|---|---|---|---|---|---|---|");
    for devices in [1usize, 5] {
        let mut deliv = Vec::new();
        let mut full = 0;
        let mut lat = Vec::new();
        let (mut ver, mut spam, mut bdrop, mut fdrop) = (0u64, 0u64, 0u64, 0u64);
        for seed in 0..MSEEDS {
            let seed = 17_000 + seed;
            let n = 20;
            let mut sim = Sim::new(SimParams::new(seed), n);
            let mut rng = adversary_rng(seed, 0);
            let edges = topology::random_degree(n, 4, &mut rng);
            sim.apply_topology(&edges);
            for d in 0..devices {
                for (k, kind) in [SpamKind::Sos, SpamKind::Status].into_iter().enumerate() {
                    let s = Spammer::new(
                        kind,
                        true,
                        5,
                        100,
                        adversary_rng(seed, (d * 2 + k) as u64 + 1),
                    );
                    let a = sim.add_adversary(Box::new(s));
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
            let mut got = 0;
            for &i in &honest {
                if let Some(r) = sim.received(i, id) {
                    got += 1;
                    lat.push(r.first_ms - 60_000);
                }
            }
            deliv.push(got as f64 / honest.len().max(1) as f64);
            full += u64::from(got == honest.len());
            for i in 0..n {
                let st = sim.node(i).unwrap().stats();
                ver += st.verifications;
                bdrop += st.relay_budget_dropped + st.relay_share_dropped;
                fdrop += st.rate_limited;
            }
            spam += devices as u64 * 2 * spam_frames(0, 60_000 + 5 * MIN, 100, 5);
        }
        lat.sort_unstable();
        let runs = MSEEDS * 20;
        println!(
            "| {devices} | {} | {} | {} | {:.3} | {:.0} | {:.0} |",
            fmt_rate(full, MSEEDS),
            fmt_ci(&deliv),
            fmt_pct(&lat),
            ver as f64 / spam as f64,
            bdrop as f64 / runs as f64,
            fdrop as f64 / runs as f64,
        );
    }
    println!();
}

fn main() {
    let which = std::env::args().nth(1);
    let all = which.is_none();
    let is = |s: &str| all || which.as_deref() == Some(s);
    if is("fair") {
        fair();
    }
    if is("s17m") {
        s17m();
    }
    if is("s20") {
        s20();
    }
    if is("s21") {
        s21();
    }
    if is("amp") {
        amp();
    }
    if is("s20j") {
        s20j();
    }
    if is("s21m") {
        s21m();
    }
    if is("s22") {
        s22();
    }
    if is("s23") {
        s23();
    }
}
