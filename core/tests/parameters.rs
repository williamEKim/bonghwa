//! Keeps `docs/PARAMETERS.md` in step with the code: every `Config` field
//! and listed constant has exactly one row, and every row's default equals
//! the value in the code.

use std::collections::BTreeMap;

use bonghwa_core::config::{Config, MAX_SOS_RETENTION_MS, Rate};
use bonghwa_core::dedup::MAX_SLOTS;
use bonghwa_core::limits::{
    MAX_FRAGMENTS, MAX_FRAME_LEN, MAX_LINK_WRITE_LEN, MAX_PAYLOAD_LEN, MAX_TEXT_LEN,
    MIN_LINK_WRITE_LEN, REASSEMBLY_TIMEOUT_MS,
};
use bonghwa_core::peers::MAX_LINKS_PER_KEY;
use bonghwa_core::relay::{MAX_RELAYS_PER_FRAME, MAX_TTL_CRITICAL, MAX_TTL_STATUS};

const DOC: &str = include_str!("../../docs/PARAMETERS.md");

fn rate(r: Rate) -> String {
    format!("{} / {} ms, burst {}", r.tokens, r.per_ms, r.burst)
}

fn range(r: (u64, u64)) -> String {
    format!("{}..={}", r.0, r.1)
}

fn list(v: &[u64]) -> String {
    let items: Vec<String> = v.iter().map(u64::to_string).collect();
    format!("[{}]", items.join(", "))
}

/// Rows of the doc: name -> (default, defined in).
fn doc_rows() -> BTreeMap<String, (String, String)> {
    let mut rows = BTreeMap::new();
    for line in DOC.lines().filter(|l| l.starts_with("| `")) {
        let cols: Vec<&str> = line.split('|').map(str::trim).collect();
        // ["", name, default, unit, rationale, defined in, scenarios, ""]
        assert_eq!(cols.len(), 8, "malformed row: {line}");
        let name = cols[1].trim_matches('`').to_owned();
        let default = cols[2].trim_matches('`').to_owned();
        let place = cols[5].trim_matches('`').to_owned();
        assert!(
            rows.insert(name.clone(), (default, place)).is_none(),
            "duplicate row {name}"
        );
    }
    rows
}

/// Top-level field names of `Config`, from its `Debug` output, so a new
/// field without a row fails the test.
fn config_fields() -> Vec<String> {
    format!("{:#?}", Config::default())
        .lines()
        .filter_map(|l| l.strip_prefix("    "))
        .filter(|l| !l.starts_with(' ') && l.contains(':'))
        .filter_map(|l| l.split(':').next())
        .map(str::to_owned)
        .collect()
}

fn config_value(c: &Config, field: &str) -> String {
    match field {
        "max_links" => c.max_links.to_string(),
        "link_bytes" => rate(c.link_bytes),
        "link_critical_frames" => rate(c.link_critical_frames),
        "link_normal_frames" => rate(c.link_normal_frames),
        "link_tx_critical_frames" => rate(c.link_tx_critical_frames),
        "link_tx_normal_frames" => rate(c.link_tx_normal_frames),
        "hello_rekey" => rate(c.hello_rekey),
        "malformed_limit" => c.malformed_limit.to_string(),
        "malformed_window_ms" => c.malformed_window_ms.to_string(),
        "hello_min_interval_ms" => c.hello_min_interval_ms.to_string(),
        "hello_interval_ms" => c.hello_interval_ms.to_string(),
        "peer_idle_timeout_ms" => c.peer_idle_timeout_ms.to_string(),
        "origin_sos" => rate(c.origin_sos),
        "origin_cancel" => rate(c.origin_cancel),
        "origin_ack" => rate(c.origin_ack),
        "origin_status" => rate(c.origin_status),
        "origin_table_capacity" => c.origin_table_capacity.to_string(),
        "dedup_critical_capacity" => c.dedup_critical_capacity.to_string(),
        "dedup_normal_capacity" => c.dedup_normal_capacity.to_string(),
        "dedup_ttl_ms" => c.dedup_ttl_ms.to_string(),
        "freshness_past_s" => c.freshness_past_s.to_string(),
        "freshness_future_s" => c.freshness_future_s.to_string(),
        "clock_suspect_future_s" => c.clock_suspect_future_s.to_string(),
        "link_quota_percent" => c.link_quota_percent.to_string(),
        "sos_store_capacity" => c.sos_store_capacity.to_string(),
        "sos_store_ttl_ms" => c.sos_store_ttl_ms.to_string(),
        "sos_display_window_s" => c.sos_display_window_s.to_string(),
        "sos_forward_per_link" => c.sos_forward_per_link.to_string(),
        "jitter_critical_ms" => range(c.jitter_critical_ms),
        "jitter_other_ms" => range(c.jitter_other_ms),
        "suppress_sos" => c.suppress_sos.to_string(),
        "suppress_ack" => c.suppress_ack.to_string(),
        "suppress_status" => c.suppress_status.to_string(),
        "link_queue_capacity" => c.link_queue_capacity.to_string(),
        "global_queue_capacity" => c.global_queue_capacity.to_string(),
        "relay_budget" => rate(c.relay_budget),
        "key_rotation_ms" => c.key_rotation_ms.to_string(),
        "beacon_offsets_ms" => list(&c.beacon_offsets_ms),
        "beacon_interval_ms" => c.beacon_interval_ms.to_string(),
        "cancel_offsets_ms" => list(&c.cancel_offsets_ms),
        "sos_ttl" => c.sos_ttl.to_string(),
        "status_ttl" => c.status_ttl.to_string(),
        "ack_ttl" => c.ack_ttl.to_string(),
        "heard_memory_per_link" => c.heard_memory_per_link.to_string(),
        "max_pending_events" => c.max_pending_events.to_string(),
        other => panic!("Config field `{other}` has no rendering in tests/parameters.rs"),
    }
}

fn constants() -> Vec<(&'static str, String, &'static str)> {
    vec![
        (
            "MAX_PAYLOAD_LEN",
            MAX_PAYLOAD_LEN.to_string(),
            "core/src/limits.rs",
        ),
        (
            "MAX_FRAME_LEN",
            MAX_FRAME_LEN.to_string(),
            "core/src/limits.rs",
        ),
        (
            "MIN_LINK_WRITE_LEN",
            MIN_LINK_WRITE_LEN.to_string(),
            "core/src/limits.rs",
        ),
        (
            "MAX_LINK_WRITE_LEN",
            MAX_LINK_WRITE_LEN.to_string(),
            "core/src/limits.rs",
        ),
        (
            "MAX_FRAGMENTS",
            MAX_FRAGMENTS.to_string(),
            "core/src/limits.rs",
        ),
        (
            "REASSEMBLY_TIMEOUT_MS",
            REASSEMBLY_TIMEOUT_MS.to_string(),
            "core/src/limits.rs",
        ),
        (
            "MAX_TEXT_LEN",
            MAX_TEXT_LEN.to_string(),
            "core/src/limits.rs",
        ),
        ("MAX_SLOTS", MAX_SLOTS.to_string(), "core/src/dedup.rs"),
        (
            "MAX_SOS_RETENTION_MS",
            MAX_SOS_RETENTION_MS.to_string(),
            "core/src/config.rs",
        ),
        (
            "MAX_LINKS_PER_KEY",
            MAX_LINKS_PER_KEY.to_string(),
            "core/src/peers.rs",
        ),
        (
            "MAX_TTL_CRITICAL",
            MAX_TTL_CRITICAL.to_string(),
            "core/src/relay.rs",
        ),
        (
            "MAX_TTL_STATUS",
            MAX_TTL_STATUS.to_string(),
            "core/src/relay.rs",
        ),
        (
            "MAX_RELAYS_PER_FRAME",
            MAX_RELAYS_PER_FRAME.to_string(),
            "core/src/relay.rs",
        ),
    ]
}

#[test]
fn parameters_doc_matches_code() {
    let mut rows = doc_rows();
    let config = Config::default();
    let mut errors = Vec::new();

    let fields = config_fields();
    assert!(fields.len() > 30, "Debug parsing broke: {fields:?}");
    let mut expected: Vec<(String, String, &str)> = fields
        .iter()
        .map(|f| (f.clone(), config_value(&config, f), "core/src/config.rs"))
        .collect();
    expected.extend(
        constants()
            .into_iter()
            .map(|(n, v, p)| (n.to_owned(), v, p)),
    );

    for (name, value, place) in expected {
        match rows.remove(&name) {
            None => errors.push(format!("missing row for `{name}` (default {value})")),
            Some((doc_value, doc_place)) => {
                if doc_value != value {
                    errors.push(format!("`{name}`: doc says {doc_value}, code says {value}"));
                }
                if doc_place != place {
                    errors.push(format!(
                        "`{name}`: doc says defined in {doc_place}, expected {place}"
                    ));
                }
            }
        }
    }
    for name in rows.keys() {
        errors.push(format!("row `{name}` matches nothing in the code"));
    }
    assert!(
        errors.is_empty(),
        "docs/PARAMETERS.md is out of date:\n{}",
        errors.join("\n")
    );
}
