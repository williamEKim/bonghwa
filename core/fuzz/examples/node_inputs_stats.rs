//! Replays a `node_inputs` corpus directory and prints how far signed
//! frames got: `cargo run --release --example node_inputs_stats -- DIR`.

use arbitrary::{Arbitrary, Unstructured};
use bonghwa_core_fuzz::{Op, run};

fn main() {
    let dir = std::env::args().nth(1).expect("corpus directory");
    let mut files = 0u64;
    let mut signed = 0u64;
    let mut t = bonghwa_core::NodeStats::default();
    let mut inputs_with_relay = 0u64;
    let mut inputs_with_upgrade = 0u64;
    let mut with_quota_evict = 0u64;
    let mut with_capacity_evict = 0u64;
    let mut with_store_evict = 0u64;
    let mut with_store_reject = 0u64;
    let mut entries: Vec<_> = std::fs::read_dir(&dir)
        .expect("read corpus")
        .filter_map(Result::ok)
        .map(|e| e.path())
        .collect();
    entries.sort();
    for path in entries {
        let data = std::fs::read(&path).expect("read input");
        // Same decoding as libfuzzer-sys for a typed fuzz_target.
        let Ok(ops) = Vec::<Op>::arbitrary_take_rest(Unstructured::new(&data)) else {
            continue;
        };
        files += 1;
        let s = run(&ops);
        signed += s.signed_on_up_link;
        let n = s.stats;
        if n.relays_scheduled > 0 {
            inputs_with_relay += 1;
        }
        if n.upgrades > 0 {
            inputs_with_upgrade += 1;
        }
        with_quota_evict += u64::from(s.dedup.quota_evicted > 0);
        with_capacity_evict += u64::from(s.dedup.evicted_early > 0);
        with_store_evict += u64::from(s.store.evicted > 0);
        with_store_reject += u64::from(s.store.rejected > 0);
        t.frames_received += n.frames_received;
        t.invalid_signature += n.invalid_signature;
        t.stale += n.stale;
        t.accepted += n.accepted;
        t.relays_scheduled += n.relays_scheduled;
        t.relayed += n.relayed;
        t.duplicates += n.duplicates;
        t.upgrades += n.upgrades;
        t.origin_limited += n.origin_limited;
        t.ack_of_ack += n.ack_of_ack;
        t.superseded += n.superseded;
        t.rate_limited += n.rate_limited;
        t.malformed += n.malformed;
    }
    let pct = |a: u64, b: u64| {
        if b == 0 {
            0.0
        } else {
            100.0 * a as f64 / b as f64
        }
    };
    println!("inputs                     {files}");
    println!("signed ops on an up link   {signed}");
    println!("frames received            {}", t.frames_received);
    println!("  malformed                {}", t.malformed);
    println!("  rate limited             {}", t.rate_limited);
    println!("  invalid signature        {}", t.invalid_signature);
    println!("  stale                    {}", t.stale);
    println!("  duplicates               {}", t.duplicates);
    println!("  origin limited           {}", t.origin_limited);
    println!("  ack of ack               {}", t.ack_of_ack);
    println!(
        "accepted                   {} ({:.1} % of signed ops)",
        t.accepted,
        pct(t.accepted, signed)
    );
    println!(
        "relays scheduled           {} ({:.1} % of signed ops)",
        t.relays_scheduled,
        pct(t.relays_scheduled, signed)
    );
    println!("relayed                    {}", t.relayed);
    println!("upgrades                   {}", t.upgrades);
    println!("superseded                 {}", t.superseded);
    println!(
        "inputs reaching relay      {inputs_with_relay} ({:.1} %)",
        pct(inputs_with_relay, files)
    );
    println!(
        "inputs reaching upgrade    {inputs_with_upgrade} ({:.1} %)",
        pct(inputs_with_upgrade, files)
    );
    for (name, k) in [
        ("dedup quota eviction", with_quota_evict),
        ("dedup capacity eviction", with_capacity_evict),
        ("store eviction", with_store_evict),
        ("store reject", with_store_reject),
    ] {
        println!("inputs with {name:<24} {k} ({:.1} %)", pct(k, files));
    }
}
