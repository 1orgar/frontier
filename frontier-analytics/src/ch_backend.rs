use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use klickhouse::{Client, ClientOptions, Row};
use tokio::sync::Mutex;

use crate::backend::{
    AnalyticsBackend, BoxFut, PlaybookStatInput, build_playbook_from_stats,
    synthesize_slice_patterns,
};
use crate::correlation::detect_cross_asn_correlations;
use crate::mmdb::MmdbEnricher;
use crate::models::{
    ALL_PROFILES, AsnFacet, DecisionChRow, FREEZE_BUCKET_LABELS, FacetsResponse, ForensicChRow,
    FreezeBucketRow, GroupByDim, GroupedRow, HwmChRow, HwmState, KindCountRow, PlaybookConfig,
    QueryRequest, QueryResponse, QuerySummary, StrategyPerfRow, StrategyPlaybook, TimelineBucket,
    TtlClusterRow, choose_timeline_step_ms, classify_ttl_delta, now_unix_ms,
};
use crate::viterbi::{CarrierFrameInput, decode_carrier_regimes_from_frames};

pub const DDL_MIGRATIONS: &[&str] = &[
    r#"CREATE TABLE IF NOT EXISTS forensic_events (
        ts_ms UInt64 CODEC(DoubleDelta, ZSTD(3)),
        ts DateTime64(3, 'UTC') MATERIALIZED fromUnixTimestamp64Milli(ts_ms),
        ts_date Date MATERIALIZED toDate(fromUnixTimestamp64Milli(ts_ms)),
        id UInt64 CODEC(Delta, ZSTD(3)),
        kind LowCardinality(String),
        is_anomaly UInt8,
        client_ip String CODEC(ZSTD(3)),
        subnet String CODEC(ZSTD(3)),
        asn UInt32 CODEC(ZSTD(3)),
        as_org LowCardinality(String),
        country LowCardinality(String),
        os LowCardinality(String),
        sni LowCardinality(String),
        strategy LowCardinality(String),
        syn_ttl UInt8,
        anomaly_ttl UInt8,
        delta_ttl Int16,
        syn_rtt_ms UInt16,
        synack_win UInt16,
        shaped_bytes UInt32 CODEC(ZSTD(3)),
        retransmits UInt8,
        ja4_bucket UInt8,
        flags Array(LowCardinality(String)),
        proto_sig LowCardinality(String),
        sample String CODEC(ZSTD(3)),
        segment_name LowCardinality(String),
        knobs_digest UInt32 DEFAULT 0
    )
    ENGINE = MergeTree
    PARTITION BY toYYYYMM(toDate(fromUnixTimestamp64Milli(ts_ms)))
    ORDER BY (kind, asn, subnet, sni, ts_ms)
    TTL toDate(fromUnixTimestamp64Milli(ts_ms)) + INTERVAL 180 DAY"#,
    r#"ALTER TABLE forensic_events ADD COLUMN IF NOT EXISTS knobs_digest UInt32 DEFAULT 0"#,
    r#"CREATE TABLE IF NOT EXISTS strategy_decisions (
        ts_ms UInt64 CODEC(DoubleDelta, ZSTD(3)),
        ts DateTime64(3, 'UTC') MATERIALIZED fromUnixTimestamp64Milli(ts_ms),
        dec_seq UInt64 CODEC(DoubleDelta, ZSTD(3)),
        subnet String CODEC(ZSTD(3)),
        client_ip String CODEC(ZSTD(3)),
        asn UInt32 CODEC(ZSTD(3)),
        as_org LowCardinality(String),
        country LowCardinality(String),
        trigger LowCardinality(String),
        old_strategy LowCardinality(String),
        new_strategy LowCardinality(String),
        local_veto_mask UInt16,
        boost_128k UInt8,
        pep_mode UInt8,
        quic_breaker UInt8,
        rtt_ms UInt16,
        segment_name LowCardinality(String)
    )
    ENGINE = MergeTree
    PARTITION BY toYYYYMM(toDate(fromUnixTimestamp64Milli(ts_ms)))
    ORDER BY (subnet, trigger, ts_ms, dec_seq)
    TTL toDate(fromUnixTimestamp64Milli(ts_ms)) + INTERVAL 365 DAY"#,
    r#"ALTER TABLE strategy_decisions MODIFY COLUMN IF EXISTS local_veto_mask UInt16"#,
    r#"CREATE TABLE IF NOT EXISTS ingest_hwm (
        stream LowCardinality(String),
        last_segment String,
        last_seq UInt64,
        rows_ingested UInt64,
        updated_ms UInt64
    )
    ENGINE = ReplacingMergeTree(updated_ms)
    ORDER BY stream"#,
    r#"CREATE TABLE IF NOT EXISTS hourly_strategy_rollup (
        hour_ms UInt64,
        asn UInt32,
        as_org LowCardinality(String),
        country LowCardinality(String),
        subnet String,
        os LowCardinality(String),
        sni LowCardinality(String),
        strategy LowCardinality(String),
        kind LowCardinality(String),
        events UInt64,
        retransmits_sum UInt64,
        rtt_sum UInt64
    )
    ENGINE = SummingMergeTree
    PARTITION BY toYYYYMM(toDate(fromUnixTimestamp64Milli(hour_ms)))
    ORDER BY (hour_ms, asn, as_org, country, subnet, os, sni, strategy, kind)
    TTL toDate(fromUnixTimestamp64Milli(hour_ms)) + INTERVAL 365 DAY"#,
    r#"CREATE MATERIALIZED VIEW IF NOT EXISTS hourly_strategy_mv TO hourly_strategy_rollup AS
    SELECT
        (intDiv(ts_ms, 3600000) * 3600000) AS hour_ms,
        asn,
        as_org,
        country,
        subnet,
        os,
        sni,
        strategy,
        kind,
        count() AS events,
        sum(toUInt64(retransmits)) AS retransmits_sum,
        sum(toUInt64(syn_rtt_ms)) AS rtt_sum
    FROM forensic_events
    GROUP BY hour_ms, asn, as_org, country, subnet, os, sni, strategy, kind"#,
];

/// Strictly escapes a string literal for ClickHouse SQL single-quoted strings (`'...'`).
pub fn escape_ch_literal(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 4);
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\'' => out.push_str("\\'"),
            '\0' => {}
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            other => out.push(other),
        }
    }
    out
}

const SQL_CARRIER_SPLICE: &str = "(syn_ttl > 200 AND anomaly_ttl >= 1 AND anomaly_ttl <= 128 AND (toInt16(if(anomaly_ttl <= 64, 64, 128)) - toInt16(anomaly_ttl)) >= (toInt16(255) - toInt16(syn_ttl)) AND ((toInt16(if(anomaly_ttl <= 64, 64, 128)) - toInt16(anomaly_ttl)) - (toInt16(255) - toInt16(syn_ttl))) <= 8)";

/// Builds a partition-pruned subquery against `hourly_strategy_rollup` (`SummingMergeTree`)
/// identifying subnets that have at least one verified subscriber signal (`SNI`, `RTT > 0`, or `OK`).
fn build_verified_subnet_subquery_sql(from_ms: Option<u64>, to_ms: Option<u64>) -> String {
    let mut bounds = Vec::new();
    if let Some(f) = from_ms {
        let lookback_hr = (f.saturating_sub(7 * 24 * 3_600_000) / 3_600_000) * 3_600_000;
        bounds.push(format!("hour_ms >= {lookback_hr} AND "));
    }
    if let Some(t) = to_ms {
        bounds.push(format!("hour_ms <= {t} AND "));
    }
    let prefix = bounds.concat();
    format!(
        "SELECT DISTINCT subnet FROM hourly_strategy_rollup WHERE {prefix}(sni != '' OR rtt_sum > 0 OR kind IN ('handshake_ok', 'quic_protected', 'burst_shaped_ok'))"
    )
}

/// Builds a SQL `WHERE` predicate for `forensic_events` from `QueryRequest` with strict literal escaping.
pub fn build_forensic_where_sql(req: &QueryRequest) -> String {
    let mut clauses = vec!["1 = 1".to_string()];
    if let Some(from) = req.from_ms {
        clauses.push(format!("ts_ms >= {from}"));
    }
    if let Some(to) = req.to_ms {
        clauses.push(format!("ts_ms <= {to}"));
    }
    if req.anomalies_only {
        clauses.push("is_anomaly = 1".to_string());
    }
    if req.exclude_scanners {
        clauses.push(format!("NOT ({SQL_IS_SCAN})"));
        let verified_subq = build_verified_subnet_subquery_sql(req.from_ms, req.to_ms);
        clauses.push(format!(
            "NOT (kind IN ('synack_blackhole', 'spoofed_rst', 'spoofed_fin') AND syn_rtt_ms = 0 AND sni = '' AND shaped_bytes = 0 AND NOT {SQL_CARRIER_SPLICE} AND subnet NOT IN ({verified_subq}))"
        ));
    }
    if req.scanners_only {
        clauses.push(SQL_IS_SCAN.to_string());
    }
    if let Some(asn) = req.asn {
        clauses.push(format!("asn = {asn}"));
    }
    if let Some(ref cc) = req.country
        && !cc.trim().is_empty()
    {
        clauses.push(format!(
            "upper(country) = '{}'",
            escape_ch_literal(&cc.trim().to_ascii_uppercase())
        ));
    }
    if let Some(ref sub_ip) = req.subnet_or_ip {
        let q = sub_ip.trim();
        if !q.is_empty() {
            let esc = escape_ch_literal(q);
            clauses.push(format!(
                "(positionCaseInsensitive(subnet, '{esc}') > 0 OR positionCaseInsensitive(client_ip, '{esc}') > 0)"
            ));
        }
    }
    if let Some(ref sni) = req.sni {
        let q = sni.trim();
        if !q.is_empty() {
            let esc = escape_ch_literal(q);
            clauses.push(format!("positionCaseInsensitive(sni, '{esc}') > 0"));
        }
    }
    if let Some(ref os) = req.os {
        let q = os.trim();
        if !q.is_empty() {
            clauses.push(format!(
                "lowerUTF8(os) = lowerUTF8('{}')",
                escape_ch_literal(q)
            ));
        }
    }
    if let Some(ref sig) = req.proto_sig {
        let q = sig.trim();
        if !q.is_empty() {
            clauses.push(format!(
                "lowerUTF8(proto_sig) = lowerUTF8('{}')",
                escape_ch_literal(q)
            ));
        }
    }
    if let Some(min_b) = req.min_shaped_bytes {
        clauses.push(format!("shaped_bytes >= {min_b}"));
    }
    if !req.strategies.is_empty() {
        let list: Vec<String> = req
            .strategies
            .iter()
            .map(|s| format!("'{}'", escape_ch_literal(s.trim())))
            .collect();
        clauses.push(format!("strategy IN ({})", list.join(", ")));
    }
    if !req.kinds.is_empty() {
        let list: Vec<String> = req
            .kinds
            .iter()
            .map(|k| format!("'{}'", escape_ch_literal(k.trim())))
            .collect();
        clauses.push(format!("kind IN ({})", list.join(", ")));
    }
    clauses.join(" AND ")
}

pub fn build_decisions_where_sql(req: &QueryRequest) -> String {
    let mut clauses = vec!["1 = 1".to_string()];
    if let Some(from) = req.from_ms {
        clauses.push(format!("ts_ms >= {from}"));
    }
    if let Some(to) = req.to_ms {
        clauses.push(format!("ts_ms <= {to}"));
    }
    if let Some(asn) = req.asn {
        clauses.push(format!("asn = {asn}"));
    }
    if let Some(ref sub_ip) = req.subnet_or_ip {
        let q = sub_ip.trim();
        if !q.is_empty() {
            let esc = escape_ch_literal(q);
            clauses.push(format!(
                "(positionCaseInsensitive(subnet, '{esc}') > 0 OR positionCaseInsensitive(client_ip, '{esc}') > 0)"
            ));
        }
    }
    clauses.join(" AND ")
}

#[derive(Row, Debug)]
struct PingRow {
    one: u8,
}

#[derive(Row, Debug)]
struct BoundsRow {
    min_ts: u64,
    max_ts: u64,
    total_ev: u64,
}

#[derive(Row, Debug)]
struct CountRow {
    cnt: u64,
}

#[derive(Row, Debug, Clone, Default, PartialEq, Eq)]
struct HwmAggChRow {
    stream_key: String,
    last_seg: String,
    max_seq: u64,
    max_rows: u64,
    max_upd: u64,
}

#[derive(Row, Debug)]
struct AsnFacetChRow {
    asn: u32,
    sample_org: String,
    sample_country: String,
    events: u64,
}

#[derive(Row, Debug)]
struct StrFacetRow {
    val: String,
}

#[derive(Row, Debug)]
struct PlaybookAggChRow {
    hour_ms: u64,
    subnet: String,
    sample_asn: u32,
    sample_org: String,
    strat_name: String,
    ok: u64,
    fail: u64,
    freezes: u64,
}

const SQL_IS_OK: &str = "kind IN ('handshake_ok', 'quic_protected', 'burst_shaped_ok')";
const SQL_IS_FAIL: &str = "(kind IN ('synack_blackhole', 'post_ch_blackhole', 'hole_stall', 'byte_budget_freeze', 'spoofed_rst', 'spoofed_fin', 'decoy_ttl_overreach', 'rwnd_zero_clamp', 'ack_ahead_of_snd_nxt', 'transit_tls_alert_tamper') AND NOT (kind = 'post_ch_blackhole' AND sni = '' AND strategy = '') AND NOT (kind IN ('spoofed_rst', 'spoofed_fin') AND has(flags, 'post_hs')) AND NOT (kind IN ('spoofed_rst', 'spoofed_fin') AND syn_ttl > 200 AND anomaly_ttl >= 1 AND anomaly_ttl <= 128 AND (toInt16(if(anomaly_ttl <= 64, 64, 128)) - toInt16(anomaly_ttl)) >= (toInt16(255) - toInt16(syn_ttl)) AND ((toInt16(if(anomaly_ttl <= 64, 64, 128)) - toInt16(anomaly_ttl)) - (toInt16(255) - toInt16(syn_ttl))) <= 8))";
const SQL_ROLLUP_IS_FAIL: &str = "(kind IN ('synack_blackhole', 'post_ch_blackhole', 'hole_stall', 'byte_budget_freeze', 'spoofed_rst', 'spoofed_fin', 'decoy_ttl_overreach', 'rwnd_zero_clamp', 'ack_ahead_of_snd_nxt', 'transit_tls_alert_tamper') AND NOT (kind = 'post_ch_blackhole' AND sni = '' AND strategy = ''))";
const SQL_ROLLUP_IS_ANOMALY: &str =
    "NOT (kind IN ('handshake_ok', 'quic_protected', 'burst_shaped_ok'))";
const SQL_IS_SCAN: &str = "kind IN ('stateless_syn_scanner', 'cloaked_probe', 'scanner_payload', 'correlated_followup_probe', 'incomplete_ch_drip', 'undersized_quic_initial')";

/// Determines whether a query spans `>= 7 days` and only filters on columns materialized inside `hourly_strategy_rollup`
/// (`< 5 ms` `SummingMergeTree` scan vs full `forensic_events` scan).
pub fn can_use_hourly_rollup(req: &QueryRequest) -> bool {
    let span = match (req.from_ms, req.to_ms) {
        (Some(f), Some(t)) if t > f => t - f,
        (Some(f), None) => now_unix_ms().saturating_sub(f),
        _ => 0,
    };
    if span < 7 * 24 * 3_600_000 {
        return false;
    }
    if req.anomalies_only || req.min_shaped_bytes.is_some() {
        return false;
    }
    if req
        .proto_sig
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty())
    {
        return false;
    }
    // Single-host IP filter without CIDR slash requires `client_ip` on raw `forensic_events`
    if req
        .subnet_or_ip
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty() && !s.contains('/'))
    {
        return false;
    }
    true
}

/// Builds a SQL `WHERE` predicate targeting `hourly_strategy_rollup`.
pub fn build_rollup_where_sql(req: &QueryRequest) -> String {
    let mut clauses = vec!["1 = 1".to_string()];
    if let Some(from) = req.from_ms {
        let from_hr = (from / 3_600_000) * 3_600_000;
        clauses.push(format!("hour_ms >= {from_hr}"));
    }
    if let Some(to) = req.to_ms {
        clauses.push(format!("hour_ms <= {to}"));
    }
    if req.exclude_scanners {
        clauses.push(format!("NOT ({SQL_IS_SCAN})"));
        let verified_subq = build_verified_subnet_subquery_sql(req.from_ms, req.to_ms);
        clauses.push(format!(
            "NOT (kind IN ('synack_blackhole', 'spoofed_rst', 'spoofed_fin') AND rtt_sum = 0 AND sni = '' AND subnet NOT IN ({verified_subq}))"
        ));
    }
    if req.scanners_only {
        clauses.push(SQL_IS_SCAN.to_string());
    }
    if let Some(asn) = req.asn {
        clauses.push(format!("asn = {asn}"));
    }
    if let Some(ref cc) = req.country
        && !cc.trim().is_empty()
    {
        clauses.push(format!(
            "upper(country) = '{}'",
            escape_ch_literal(&cc.trim().to_ascii_uppercase())
        ));
    }
    if let Some(ref sub) = req.subnet_or_ip {
        let q = sub.trim();
        if !q.is_empty() {
            let esc = escape_ch_literal(q);
            clauses.push(format!("positionCaseInsensitive(subnet, '{esc}') > 0"));
        }
    }
    if let Some(ref sni) = req.sni {
        let q = sni.trim();
        if !q.is_empty() {
            let esc = escape_ch_literal(q);
            clauses.push(format!("positionCaseInsensitive(sni, '{esc}') > 0"));
        }
    }
    if let Some(ref os) = req.os {
        let q = os.trim();
        if !q.is_empty() {
            clauses.push(format!(
                "lowerUTF8(os) = lowerUTF8('{}')",
                escape_ch_literal(q)
            ));
        }
    }
    if !req.strategies.is_empty() {
        let list: Vec<String> = req
            .strategies
            .iter()
            .map(|s| format!("'{}'", escape_ch_literal(s.trim())))
            .collect();
        clauses.push(format!("strategy IN ({})", list.join(", ")));
    }
    if !req.kinds.is_empty() {
        let list: Vec<String> = req
            .kinds
            .iter()
            .map(|k| format!("'{}'", escape_ch_literal(k.trim())))
            .collect();
        clauses.push(format!("kind IN ({})", list.join(", ")));
    }
    clauses.join(" AND ")
}

#[derive(Row, Debug, Clone, Default, PartialEq, Eq)]
struct SummaryChRow {
    total_events: u64,
    ok_events: u64,
    fail_events: u64,
    pre_sni_fail_events: u64,
    anomaly_events: u64,
    scanner_events: u64,
    unique_ips: u64,
    unique_subnets: u64,
    unique_asns: u64,
}

#[derive(Row, Debug, Clone, Default, PartialEq, Eq)]
struct StrategyMatrixChRow {
    strat_name: String,
    ok: u64,
    fail: u64,
    samples: u64,
    retrans_sum: u64,
    total_rtt_sum: u64,
    rtt_cnt: u64,
}

#[derive(Row, Debug, Clone, Default, PartialEq, Eq)]
struct FreezeBucketChRow {
    bucket_idx: u8,
    cnt: u64,
    min_b: u32,
    max_b: u32,
}

#[derive(Row, Debug, Clone, Default, PartialEq, Eq)]
struct TtlClusterChRow {
    delta_ttl: i16,
    cnt: u64,
    sample_ip: String,
}

#[derive(Row, Debug, Clone, Default, PartialEq, Eq)]
struct TimelineChRow {
    bucket_ms: u64,
    ok: u64,
    fail: u64,
    anomalies: u64,
    scanners: u64,
}

#[derive(Row, Debug, Clone, Default, PartialEq, Eq)]
struct KindCountChRow {
    kind_name: String,
    cnt: u64,
}

#[derive(Row, Debug, Clone, Default, PartialEq, Eq)]
struct GroupedAggChRow {
    raw_key: String,
    aux_org: String,
    sample_asn: u32,
    sample_country: String,
    total: u64,
    ok: u64,
    fail: u64,
    pre_sni_fail: u64,
    anomalies: u64,
    scanners: u64,
    total_rtt_sum: u64,
    rtt_cnt: u64,
    retrans_sum: u64,
    s0: u64,
    s1: u64,
    s2: u64,
    s3: u64,
    s4: u64,
    s5: u64,
    s6: u64,
    s7: u64,
    s8: u64,
    s9: u64,
    s10: u64,
    s11: u64,
    s12: u64,
    s13: u64,
    s14: u64,
    s15: u64,
    s16: u64,
    s17: u64,
    s18: u64,
    s19: u64,
    s20: u64,
    s21: u64,
    s22: u64,
    s23: u64,
    s_custom_gen: u64,
    sample_custom_gen: String,
    subnets_cnt: u64,
    top_subnets: Vec<String>,
}

#[derive(Row, Debug, Clone, Default, PartialEq, Eq)]
struct ViterbiFrameChRow {
    asn: u32,
    aux_org: String,
    sample_country: String,
    carrier_subnet: String,
    frame_ms: u64,
    ok_total: u64,
    parser_mit_ok: u64,
    inj_mit_ok: u64,
    etc_mit_ok: u64,
    pep_mit_ok: u64,
    ix_mit_ok: u64,
    synack_bh: u64,
    post_ch_bh: u64,
    injector_ev: u64,
    etc_freeze_ev: u64,
    pep_ev: u64,
    short_ix_ev: u64,
    sample_count: u64,
}

pub fn build_summary_sql(where_ev: &str) -> String {
    format!(
        "SELECT count() AS total_events, \
         countIf({SQL_IS_OK}) AS ok_events, \
         countIf({SQL_IS_FAIL}) AS fail_events, \
         countIf(({SQL_IS_FAIL}) AND sni = '') AS pre_sni_fail_events, \
         countIf(is_anomaly > 0) AS anomaly_events, \
         countIf({SQL_IS_SCAN}) AS scanner_events, \
         uniqExact(client_ip) AS unique_ips, \
         uniqExact(subnet) AS unique_subnets, \
         uniqExactIf(asn, asn > 0) AS unique_asns \
         FROM forensic_events WHERE {where_ev}"
    )
}

pub fn build_strategy_matrix_sql(where_ev: &str) -> String {
    format!(
        "SELECT toString(strategy) AS strat_name, \
         countIf({SQL_IS_OK}) AS ok, \
         countIf({SQL_IS_FAIL}) AS fail, \
         count() AS samples, \
         sum(toUInt64(retransmits)) AS retrans_sum, \
         sumIf(toUInt64(syn_rtt_ms), syn_rtt_ms > 0) AS total_rtt_sum, \
         countIf(syn_rtt_ms > 0) AS rtt_cnt \
         FROM forensic_events \
         WHERE ({where_ev}) AND strategy != '' AND NOT ({SQL_IS_SCAN}) \
           AND NOT (kind IN ('spoofed_rst', 'spoofed_fin') AND syn_rtt_ms = 0 AND sni = '') \
         GROUP BY strat_name"
    )
}

pub fn build_freeze_buckets_sql(where_ev: &str) -> String {
    format!(
        "SELECT toUInt8(multiIf(\
             shaped_bytes < 8192, 0, \
             shaped_bytes < 12288, 1, \
             shaped_bytes < 16384, 2, \
             shaped_bytes < 24576, 3, \
             shaped_bytes < 65536, 4, \
             5)) AS bucket_idx, \
         count() AS cnt, \
         min(shaped_bytes) AS min_b, \
         max(shaped_bytes) AS max_b \
         FROM forensic_events \
         WHERE ({where_ev}) AND kind = 'byte_budget_freeze' AND shaped_bytes > 0 \
         GROUP BY bucket_idx ORDER BY bucket_idx ASC"
    )
}

pub fn build_ttl_clusters_sql(where_ev: &str) -> String {
    format!(
        "SELECT delta_ttl, count() AS cnt, toString(any(client_ip)) AS sample_ip \
         FROM forensic_events \
         WHERE ({where_ev}) AND anomaly_ttl > 0 AND syn_ttl > 0 \
           AND kind IN ('spoofed_rst', 'spoofed_fin', 'stateless_syn_scanner') \
         GROUP BY delta_ttl ORDER BY cnt DESC LIMIT 16"
    )
}

pub fn build_grouped_sql(where_ev: &str, group_by: GroupByDim) -> String {
    let key_expr = match group_by {
        GroupByDim::Asn => "toString(asn)",
        GroupByDim::Strategy => "toString(strategy)",
        GroupByDim::Subnet => "subnet",
        GroupByDim::Sni => "toString(sni)",
        GroupByDim::Os => "toString(os)",
        GroupByDim::Timeline => "toString(intDiv(ts_ms, 3600000) * 3600000)",
        GroupByDim::TtlClusters => "toString(delta_ttl)",
        GroupByDim::ScannerSigs => "toString(proto_sig)",
    };
    let order_clause = if group_by == GroupByDim::Timeline {
        "raw_key ASC"
    } else {
        "(fail + anomalies) DESC, total DESC"
    };
    let strat_guard = if group_by == GroupByDim::Strategy {
        " AND strategy != ''"
    } else {
        ""
    };
    format!(
        "SELECT {key_expr} AS raw_key, \
         max(toString(as_org)) AS aux_org, \
         any(asn) AS sample_asn, \
         max(toString(country)) AS sample_country, \
         count() AS total, \
         countIf({SQL_IS_OK}) AS ok, \
         countIf({SQL_IS_FAIL}) AS fail, \
         countIf(({SQL_IS_FAIL}) AND sni = '') AS pre_sni_fail, \
         countIf(is_anomaly > 0) AS anomalies, \
         countIf({SQL_IS_SCAN}) AS scanners, \
         sumIf(toUInt64(syn_rtt_ms), syn_rtt_ms > 0) AS total_rtt_sum, \
         countIf(syn_rtt_ms > 0) AS rtt_cnt, \
         sum(toUInt64(retransmits)) AS retrans_sum, \
         countIf({SQL_IS_OK} AND strategy = 'single_hole') AS s0, \
         countIf({SQL_IS_OK} AND strategy = 'disorder_reverse') AS s1, \
         countIf({SQL_IS_OK} AND strategy = 'dual_hole') AS s2, \
         countIf({SQL_IS_OK} AND strategy = 'multi_slice') AS s3, \
         countIf({SQL_IS_OK} AND strategy = 'record_guillotine') AS s4, \
         countIf({SQL_IS_OK} AND strategy = 'paced_checkerboard') AS s5, \
         countIf({SQL_IS_OK} AND strategy = 'paws_teardown') AS s6, \
         countIf({SQL_IS_OK} AND strategy = 'window_cascade') AS s7, \
         countIf({SQL_IS_OK} AND strategy = 'decoy_free_microslice') AS s8, \
         countIf({SQL_IS_OK} AND strategy = 'ccs_ack_gate') AS s9, \
         countIf({SQL_IS_OK} AND strategy = 'jitter_frame_morph') AS s10, \
         countIf({SQL_IS_OK} AND strategy = 'inorder_record_step') AS s11, \
         countIf({SQL_IS_OK} AND strategy = 'hybrid_pep_morph') AS s12, \
         countIf({SQL_IS_OK} AND strategy = 'hybrid_ix_guillotine') AS s13, \
         countIf({SQL_IS_OK} AND strategy = 'hybrid_bng_wide_psd') AS s14, \
         countIf({SQL_IS_OK} AND strategy = 'hybrid_pep_psd') AS s15, \
         countIf({SQL_IS_OK} AND strategy IN ('gen_cg_rg_fp_psd', 'hybrid_cpe_shield')) AS s16, \
         countIf({SQL_IS_OK} AND strategy = 'gen_pc_cg_fp_psd') AS s17, \
         countIf({SQL_IS_OK} AND strategy IN ('gen_ms_rg_bt_psd', 'hybrid_stealth_h2')) AS s18, \
         countIf({SQL_IS_OK} AND strategy = 'gen_pc_jm_bt_psd') AS s19, \
         countIf({SQL_IS_OK} AND strategy = 'gen_cg_pc_nd_psd') AS s20, \
         countIf({SQL_IS_OK} AND strategy IN ('gen_wc_cg_fp_jm', 'hybrid_cascade_paws')) AS s21, \
         countIf({SQL_IS_OK} AND strategy = 'gen_jm_dr_fp_psd') AS s22, \
         countIf({SQL_IS_OK} AND strategy IN ('gen_wc_ir_fp_ijm', 'hybrid_inorder_gate')) AS s23, \
         countIf({SQL_IS_OK} AND startsWith(toString(strategy), 'gen_') AND NOT (strategy IN ('gen_cg_rg_fp_psd', 'gen_pc_cg_fp_psd', 'gen_ms_rg_bt_psd', 'gen_pc_jm_bt_psd', 'gen_cg_pc_nd_psd', 'gen_wc_cg_fp_jm', 'gen_jm_dr_fp_psd', 'gen_wc_ir_fp_ijm'))) AS s_custom_gen, \
         maxIf(toString(strategy), {SQL_IS_OK} AND startsWith(toString(strategy), 'gen_') AND NOT (strategy IN ('gen_cg_rg_fp_psd', 'gen_pc_cg_fp_psd', 'gen_ms_rg_bt_psd', 'gen_pc_jm_bt_psd', 'gen_cg_pc_nd_psd', 'gen_wc_cg_fp_jm', 'gen_jm_dr_fp_psd', 'gen_wc_ir_fp_ijm'))) AS sample_custom_gen, \
         uniqExactIf(subnet, subnet != '') AS subnets_cnt, \
         arraySlice(groupUniqArray(subnet), 1, 16) AS top_subnets \
         FROM forensic_events \
         WHERE ({where_ev}){strat_guard} \
         GROUP BY raw_key \
         ORDER BY {order_clause} \
         LIMIT 128"
    )
}

pub fn build_rollup_grouped_sql(where_ru: &str, group_by: GroupByDim) -> Option<String> {
    let key_expr = match group_by {
        GroupByDim::Asn => "toString(asn)",
        GroupByDim::Strategy => "toString(strategy)",
        GroupByDim::Subnet => "subnet",
        GroupByDim::Sni => "toString(sni)",
        GroupByDim::Os => "toString(os)",
        GroupByDim::Timeline => "toString(hour_ms)",
        GroupByDim::TtlClusters | GroupByDim::ScannerSigs => return None,
    };
    let order_clause = if group_by == GroupByDim::Timeline {
        "raw_key ASC"
    } else {
        "(fail + anomalies) DESC, total DESC"
    };
    let strat_guard = if group_by == GroupByDim::Strategy {
        " AND strategy != ''"
    } else {
        ""
    };
    Some(format!(
        "SELECT {key_expr} AS raw_key, \
         max(toString(as_org)) AS aux_org, \
         any(asn) AS sample_asn, \
         max(toString(country)) AS sample_country, \
         sum(events) AS total, \
         sumIf(events, {SQL_IS_OK}) AS ok, \
         sumIf(events, {SQL_ROLLUP_IS_FAIL}) AS fail, \
         sumIf(events, ({SQL_ROLLUP_IS_FAIL}) AND sni = '') AS pre_sni_fail, \
         sumIf(events, {SQL_ROLLUP_IS_ANOMALY}) AS anomalies, \
         sumIf(events, {SQL_IS_SCAN}) AS scanners, \
         sum(rtt_sum) AS total_rtt_sum, \
         sumIf(events, rtt_sum > 0) AS rtt_cnt, \
         sum(retransmits_sum) AS retrans_sum, \
         sumIf(events, {SQL_IS_OK} AND strategy = 'single_hole') AS s0, \
         sumIf(events, {SQL_IS_OK} AND strategy = 'disorder_reverse') AS s1, \
         sumIf(events, {SQL_IS_OK} AND strategy = 'dual_hole') AS s2, \
         sumIf(events, {SQL_IS_OK} AND strategy = 'multi_slice') AS s3, \
         sumIf(events, {SQL_IS_OK} AND strategy = 'record_guillotine') AS s4, \
         sumIf(events, {SQL_IS_OK} AND strategy = 'paced_checkerboard') AS s5, \
         sumIf(events, {SQL_IS_OK} AND strategy = 'paws_teardown') AS s6, \
         sumIf(events, {SQL_IS_OK} AND strategy = 'window_cascade') AS s7, \
         sumIf(events, {SQL_IS_OK} AND strategy = 'decoy_free_microslice') AS s8, \
         sumIf(events, {SQL_IS_OK} AND strategy = 'ccs_ack_gate') AS s9, \
         sumIf(events, {SQL_IS_OK} AND strategy = 'jitter_frame_morph') AS s10, \
         sumIf(events, {SQL_IS_OK} AND strategy = 'inorder_record_step') AS s11, \
         sumIf(events, {SQL_IS_OK} AND strategy = 'hybrid_pep_morph') AS s12, \
         sumIf(events, {SQL_IS_OK} AND strategy = 'hybrid_ix_guillotine') AS s13, \
         sumIf(events, {SQL_IS_OK} AND strategy = 'hybrid_bng_wide_psd') AS s14, \
         sumIf(events, {SQL_IS_OK} AND strategy = 'hybrid_pep_psd') AS s15, \
         sumIf(events, {SQL_IS_OK} AND strategy IN ('gen_cg_rg_fp_psd', 'hybrid_cpe_shield')) AS s16, \
         sumIf(events, {SQL_IS_OK} AND strategy = 'gen_pc_cg_fp_psd') AS s17, \
         sumIf(events, {SQL_IS_OK} AND strategy IN ('gen_ms_rg_bt_psd', 'hybrid_stealth_h2')) AS s18, \
         sumIf(events, {SQL_IS_OK} AND strategy = 'gen_pc_jm_bt_psd') AS s19, \
         sumIf(events, {SQL_IS_OK} AND strategy = 'gen_cg_pc_nd_psd') AS s20, \
         sumIf(events, {SQL_IS_OK} AND strategy IN ('gen_wc_cg_fp_jm', 'hybrid_cascade_paws')) AS s21, \
         sumIf(events, {SQL_IS_OK} AND strategy = 'gen_jm_dr_fp_psd') AS s22, \
         sumIf(events, {SQL_IS_OK} AND strategy IN ('gen_wc_ir_fp_ijm', 'hybrid_inorder_gate')) AS s23, \
         sumIf(events, {SQL_IS_OK} AND startsWith(toString(strategy), 'gen_') AND NOT (strategy IN ('gen_cg_rg_fp_psd', 'gen_pc_cg_fp_psd', 'gen_ms_rg_bt_psd', 'gen_pc_jm_bt_psd', 'gen_cg_pc_nd_psd', 'gen_wc_cg_fp_jm', 'gen_jm_dr_fp_psd', 'gen_wc_ir_fp_ijm'))) AS s_custom_gen, \
         maxIf(toString(strategy), {SQL_IS_OK} AND startsWith(toString(strategy), 'gen_') AND NOT (strategy IN ('gen_cg_rg_fp_psd', 'gen_pc_cg_fp_psd', 'gen_ms_rg_bt_psd', 'gen_pc_jm_bt_psd', 'gen_cg_pc_nd_psd', 'gen_wc_cg_fp_jm', 'gen_jm_dr_fp_psd', 'gen_wc_ir_fp_ijm'))) AS sample_custom_gen, \
         uniqExactIf(subnet, subnet != '') AS subnets_cnt, \
         arraySlice(groupUniqArray(subnet), 1, 16) AS top_subnets \
         FROM hourly_strategy_rollup \
         WHERE ({where_ru}){strat_guard} \
         GROUP BY raw_key \
         ORDER BY {order_clause} \
         LIMIT 128"
    ))
}

pub fn build_viterbi_frames_sql(where_ev: &str) -> String {
    let sql_pep = "(syn_ttl > 200 OR has(flags, 'pep') OR kind = 'hole_stall' OR (syn_ttl > 190 AND (strategy IN ('hybrid_pep_morph', 'hybrid_pep_psd', 'inorder_record_step') OR endsWith(toString(strategy), '_ijm')) AND kind IN ('handshake_ok', 'quic_protected', 'burst_shaped_ok')))";
    let sql_clean_ok = format!("(({SQL_IS_OK}) AND NOT {sql_pep})");
    format!(
        "SELECT asn, \
         max(toString(as_org)) AS aux_org, \
         max(toString(country)) AS sample_country, \
         subnet AS carrier_subnet, \
         (intDiv(ts_ms, 300000) * 300000) AS frame_ms, \
         countIf({sql_clean_ok}) AS ok_total, \
         countIf({sql_clean_ok} AND strategy != '' AND strategy != 'single_hole') AS parser_mit_ok, \
         countIf({sql_clean_ok} AND (strategy IN ('paws_teardown', 'ccs_ack_gate', 'hybrid_bng_wide_psd', 'hybrid_cpe_shield', 'hybrid_cascade_paws', 'hybrid_inorder_gate') OR position(toString(strategy), '_fp_') > 0 OR startsWith(toString(strategy), 'gen_cg_'))) AS inj_mit_ok, \
         countIf({sql_clean_ok} AND (shaped_bytes >= 32768 OR has(flags, 'boost128k') OR startsWith(toString(strategy), 'gen_') OR strategy IN ('jitter_frame_morph', 'paced_checkerboard', 'hybrid_pep_morph', 'hybrid_ix_guillotine', 'hybrid_bng_wide_psd', 'hybrid_pep_psd', 'hybrid_cpe_shield', 'hybrid_cascade_paws', 'hybrid_stealth_h2', 'hybrid_inorder_gate'))) AS etc_mit_ok, \
         countIf({sql_clean_ok} AND (strategy IN ('inorder_record_step', 'hybrid_pep_morph', 'hybrid_pep_psd', 'hybrid_inorder_gate') OR endsWith(toString(strategy), '_ijm'))) AS pep_mit_ok, \
         countIf({sql_clean_ok} AND (has(flags, 'decoy_off') OR position(toString(strategy), '_nd_') > 0 OR strategy IN ('decoy_free_microslice', 'inorder_record_step', 'hybrid_pep_morph', 'hybrid_ix_guillotine', 'hybrid_bng_wide_psd', 'hybrid_pep_psd'))) AS ix_mit_ok, \
         countIf(NOT {sql_pep} AND ({SQL_IS_FAIL}) AND kind = 'synack_blackhole') AS synack_bh, \
         countIf(NOT {sql_pep} AND ({SQL_IS_FAIL}) AND kind = 'post_ch_blackhole') AS post_ch_bh, \
         countIf(NOT {sql_pep} AND NOT (kind IN ('spoofed_rst', 'spoofed_fin') AND {SQL_CARRIER_SPLICE}) AND kind IN ('spoofed_rst', 'spoofed_fin', 'ack_ahead_of_snd_nxt', 'transit_tls_alert_tamper')) AS injector_ev, \
         countIf(NOT {sql_pep} AND ({SQL_IS_FAIL}) AND kind IN ('byte_budget_freeze', 'rwnd_zero_clamp')) AS etc_freeze_ev, \
         countIf({sql_pep}) AS pep_ev, \
         countIf(NOT {sql_pep} AND ({SQL_IS_FAIL}) AND kind = 'decoy_ttl_overreach') AS short_ix_ev, \
         count() AS sample_count \
         FROM forensic_events \
         WHERE ({where_ev}) AND NOT ({SQL_IS_SCAN}) AND (asn > 0 OR subnet != '') \
         GROUP BY asn, carrier_subnet, frame_ms \
         ORDER BY frame_ms ASC \
         LIMIT 16384"
    )
}

pub fn build_rollup_viterbi_frames_sql(where_ru: &str) -> String {
    format!(
        "SELECT asn, \
         max(toString(as_org)) AS aux_org, \
         max(toString(country)) AS sample_country, \
         subnet AS carrier_subnet, \
         hour_ms AS frame_ms, \
         sumIf(events, {SQL_IS_OK}) AS ok_total, \
         sumIf(events, ({SQL_IS_OK}) AND strategy != '' AND strategy != 'single_hole') AS parser_mit_ok, \
         sumIf(events, ({SQL_IS_OK}) AND (strategy IN ('paws_teardown', 'ccs_ack_gate', 'hybrid_bng_wide_psd', 'hybrid_cpe_shield', 'hybrid_cascade_paws', 'hybrid_inorder_gate') OR position(toString(strategy), '_fp_') > 0 OR startsWith(toString(strategy), 'gen_cg_'))) AS inj_mit_ok, \
         sumIf(events, ({SQL_IS_OK}) AND (startsWith(toString(strategy), 'gen_') OR strategy IN ('jitter_frame_morph', 'paced_checkerboard', 'hybrid_pep_morph', 'hybrid_ix_guillotine', 'hybrid_bng_wide_psd', 'hybrid_pep_psd', 'hybrid_cpe_shield', 'hybrid_cascade_paws', 'hybrid_stealth_h2', 'hybrid_inorder_gate'))) AS etc_mit_ok, \
         sumIf(events, ({SQL_IS_OK}) AND (strategy IN ('inorder_record_step', 'hybrid_pep_morph', 'hybrid_pep_psd', 'hybrid_inorder_gate') OR endsWith(toString(strategy), '_ijm'))) AS pep_mit_ok, \
         sumIf(events, ({SQL_IS_OK}) AND (position(toString(strategy), '_nd_') > 0 OR strategy IN ('decoy_free_microslice', 'inorder_record_step', 'hybrid_pep_morph', 'hybrid_ix_guillotine', 'hybrid_bng_wide_psd', 'hybrid_pep_psd'))) AS ix_mit_ok, \
         sumIf(events, kind = 'synack_blackhole') AS synack_bh, \
         sumIf(events, kind = 'post_ch_blackhole') AS post_ch_bh, \
         sumIf(events, kind IN ('spoofed_rst', 'spoofed_fin', 'ack_ahead_of_snd_nxt', 'transit_tls_alert_tamper')) AS injector_ev, \
         sumIf(events, kind IN ('byte_budget_freeze', 'rwnd_zero_clamp')) AS etc_freeze_ev, \
         sumIf(events, kind = 'hole_stall') AS pep_ev, \
         sumIf(events, kind = 'decoy_ttl_overreach') AS short_ix_ev, \
         sum(events) AS sample_count \
         FROM hourly_strategy_rollup \
         WHERE ({where_ru}) AND NOT ({SQL_IS_SCAN}) AND (asn > 0 OR subnet != '') \
         GROUP BY asn, carrier_subnet, frame_ms \
         ORDER BY frame_ms ASC \
         LIMIT 16384"
    )
}

pub fn build_timeline_sql(where_ev: &str, step_ms: u64) -> String {
    let step = step_ms.max(60_000);
    format!(
        "SELECT (intDiv(ts_ms, {step}) * {step}) AS bucket_ms, \
         countIf({SQL_IS_OK}) AS ok, \
         countIf({SQL_IS_FAIL}) AS fail, \
         countIf(is_anomaly > 0) AS anomalies, \
         countIf({SQL_IS_SCAN}) AS scanners \
         FROM forensic_events WHERE {where_ev} \
         GROUP BY bucket_ms ORDER BY bucket_ms ASC LIMIT 240"
    )
}

pub fn build_kind_breakdown_sql(where_ev: &str) -> String {
    format!(
        "SELECT toString(kind) AS kind_name, count() AS cnt \
         FROM forensic_events WHERE {where_ev} \
         GROUP BY kind_name ORDER BY cnt DESC LIMIT 16"
    )
}

pub fn build_rollup_strategy_matrix_sql(where_ru: &str) -> String {
    format!(
        "SELECT toString(strategy) AS strat_name, \
         sumIf(events, {SQL_IS_OK}) AS ok, \
         sumIf(events, {SQL_ROLLUP_IS_FAIL}) AS fail, \
         sum(events) AS samples, \
         sum(retransmits_sum) AS retrans_sum, \
         sum(rtt_sum) AS total_rtt_sum, \
         sumIf(events, rtt_sum > 0) AS rtt_cnt \
         FROM hourly_strategy_rollup \
         WHERE ({where_ru}) AND strategy != '' AND NOT ({SQL_IS_SCAN}) \
           AND NOT (kind IN ('spoofed_rst', 'spoofed_fin') AND rtt_sum = 0 AND sni = '') \
         GROUP BY strat_name"
    )
}

pub fn build_rollup_timeline_sql(where_ru: &str, step_ms: u64) -> String {
    let step = step_ms.max(3_600_000);
    format!(
        "SELECT (intDiv(hour_ms, {step}) * {step}) AS bucket_ms, \
         sumIf(events, {SQL_IS_OK}) AS ok, \
         sumIf(events, {SQL_ROLLUP_IS_FAIL}) AS fail, \
         sumIf(events, {SQL_ROLLUP_IS_ANOMALY}) AS anomalies, \
         sumIf(events, {SQL_IS_SCAN}) AS scanners \
         FROM hourly_strategy_rollup WHERE {where_ru} \
         GROUP BY bucket_ms ORDER BY bucket_ms ASC LIMIT 240"
    )
}

pub fn build_rollup_kind_breakdown_sql(where_ru: &str) -> String {
    format!(
        "SELECT toString(kind) AS kind_name, sum(events) AS cnt \
         FROM hourly_strategy_rollup WHERE {where_ru} \
         GROUP BY kind_name ORDER BY cnt DESC LIMIT 16"
    )
}

pub fn build_playbook_rollup_sql(cutoff_hour_ms: u64) -> String {
    let verified_subq = build_verified_subnet_subquery_sql(Some(cutoff_hour_ms), None);
    format!(
        "SELECT hour_ms, subnet, any(asn) AS sample_asn, max(toString(as_org)) AS sample_org, \
         toString(strategy) AS strat_name, \
         sumIf(events, {SQL_IS_OK}) AS ok, \
         sumIf(events, {SQL_ROLLUP_IS_FAIL}) AS fail, \
         sumIf(events, kind IN ('byte_budget_freeze', 'rwnd_zero_clamp')) AS freezes \
         FROM hourly_strategy_rollup \
         WHERE hour_ms >= {cutoff_hour_ms} AND strategy != '' \
           AND NOT ({SQL_IS_SCAN}) \
           AND NOT (kind IN ('spoofed_rst', 'spoofed_fin') AND rtt_sum = 0 AND sni = '') \
           AND NOT (kind = 'synack_blackhole' AND rtt_sum = 0 AND sni = '' \
                    AND subnet NOT IN ({verified_subq})) \
         GROUP BY hour_ms, subnet, strat_name"
    )
}

pub fn build_events_sql(where_ev: &str, cap: usize) -> String {
    format!(
        "SELECT ts_ms, id, toString(kind) AS kind, is_anomaly, client_ip, subnet, asn, \
         toString(as_org) AS as_org, toString(country) AS country, toString(os) AS os, \
         toString(sni) AS sni, toString(strategy) AS strategy, syn_ttl, anomaly_ttl, \
         delta_ttl, syn_rtt_ms, synack_win, shaped_bytes, retransmits, ja4_bucket, \
         arrayMap(x -> toString(x), flags) AS flags, toString(proto_sig) AS proto_sig, \
         sample, toString(segment_name) AS segment_name, knobs_digest \
         FROM forensic_events WHERE {where_ev} ORDER BY ts_ms DESC, id DESC LIMIT {cap}"
    )
}

pub fn build_decisions_select_sql(where_dec: &str) -> String {
    format!(
        "SELECT ts_ms, dec_seq, subnet, client_ip, asn, toString(as_org) AS as_org, \
         toString(country) AS country, toString(trigger) AS trigger, \
         toString(old_strategy) AS old_strategy, toString(new_strategy) AS new_strategy, \
         local_veto_mask, boost_128k, pep_mode, quic_breaker, rtt_ms, \
         toString(segment_name) AS segment_name \
         FROM strategy_decisions WHERE {where_dec} ORDER BY ts_ms DESC, dec_seq DESC LIMIT 200"
    )
}

fn map_viterbi_frame_rows(
    rows: Vec<ViterbiFrameChRow>,
    mmdb: Option<&MmdbEnricher>,
) -> Vec<CarrierFrameInput> {
    let mut bgp_cache: HashMap<String, String> = HashMap::new();
    rows.into_iter()
        .map(|r| {
            let bgp_prefix = if let Some(enricher) = mmdb
                && !r.carrier_subnet.is_empty()
            {
                bgp_cache
                    .entry(r.carrier_subnet.clone())
                    .or_insert_with(|| enricher.lookup_cidr_or_ip(&r.carrier_subnet).3)
                    .clone()
            } else {
                String::new()
            };
            CarrierFrameInput {
                asn: r.asn,
                as_org: r.aux_org,
                country: r.sample_country,
                bgp_prefix,
                carrier_subnet: r.carrier_subnet,
                frame_ms: r.frame_ms,
                ok_total: r.ok_total.min(u32::MAX as u64) as u32,
                parser_mit_ok: r.parser_mit_ok.min(u32::MAX as u64) as u32,
                inj_mit_ok: r.inj_mit_ok.min(u32::MAX as u64) as u32,
                etc_mit_ok: r.etc_mit_ok.min(u32::MAX as u64) as u32,
                pep_mit_ok: r.pep_mit_ok.min(u32::MAX as u64) as u32,
                ix_mit_ok: r.ix_mit_ok.min(u32::MAX as u64) as u32,
                synack_bh: r.synack_bh.min(u32::MAX as u64) as u32,
                post_ch_bh: r.post_ch_bh.min(u32::MAX as u64) as u32,
                injector_ev: r.injector_ev.min(u32::MAX as u64) as u32,
                etc_freeze_ev: r.etc_freeze_ev.min(u32::MAX as u64) as u32,
                pep_ev: r.pep_ev.min(u32::MAX as u64) as u32,
                short_ix_ev: r.short_ix_ev.min(u32::MAX as u64) as u32,
                sample_count: r.sample_count,
            }
        })
        .collect()
}

#[allow(clippy::too_many_arguments)]
fn assemble_query_response(
    group_by: GroupByDim,
    elapsed_ms: u64,
    step_ms: u64,
    sum_row: Option<SummaryChRow>,
    strat_rows: Vec<StrategyMatrixChRow>,
    freeze_rows: Vec<FreezeBucketChRow>,
    ttl_rows: Vec<TtlClusterChRow>,
    grp_rows: Vec<GroupedAggChRow>,
    tl_rows: Vec<TimelineChRow>,
    kind_rows: Vec<KindCountChRow>,
    viterbi_frames: Option<Vec<ViterbiFrameChRow>>,
    decisions: Vec<DecisionChRow>,
    events: Vec<ForensicChRow>,
    mmdb: Option<&MmdbEnricher>,
) -> QueryResponse {
    let summary = map_summary_row(sum_row, elapsed_ms);
    let strategy_matrix = map_strategy_matrix_rows(strat_rows);
    let freeze_buckets = map_freeze_bucket_rows(freeze_rows);
    let ttl_clusters = map_ttl_cluster_rows(ttl_rows);
    let grouped_rows = map_grouped_rows(grp_rows, group_by);
    let kind_breakdown: Vec<KindCountRow> = kind_rows
        .into_iter()
        .map(|r| KindCountRow {
            kind: r.kind_name,
            count: r.cnt,
        })
        .collect();
    let discovered_patterns = synthesize_slice_patterns(
        &summary,
        &strategy_matrix,
        &freeze_buckets,
        &ttl_clusters,
        &grouped_rows,
        &kind_breakdown,
        group_by,
    );
    let timeline = tl_rows
        .into_iter()
        .map(|r| TimelineBucket {
            ts_ms: r.bucket_ms,
            ok: r.ok,
            fail: r.fail,
            anomalies: r.anomalies,
            scanners: r.scanners,
        })
        .collect();
    let mut bgp_map: HashMap<String, String> = HashMap::new();
    if let Some(enricher) = mmdb {
        for ev in &events {
            if !ev.subnet.is_empty() && !bgp_map.contains_key(&ev.subnet) {
                let bgp = enricher.lookup_cidr_or_ip(&ev.subnet).3;
                if !bgp.is_empty() {
                    bgp_map.insert(ev.subnet.clone(), bgp);
                }
            }
        }
    }
    let viterbi_regimes = match viterbi_frames {
        Some(f_rows) if !f_rows.is_empty() => {
            decode_carrier_regimes_from_frames(&map_viterbi_frame_rows(f_rows, mmdb))
        }
        _ => crate::viterbi::decode_carrier_regimes_with_bgp(&events, &bgp_map),
    };
    let cross_asn_correlations = detect_cross_asn_correlations(&events, &bgp_map, 24).waves;
    QueryResponse {
        summary,
        group_by,
        grouped_rows,
        strategy_matrix,
        freeze_buckets,
        ttl_clusters,
        discovered_patterns,
        decisions,
        events,
        timeline_step_ms: step_ms,
        timeline,
        kind_breakdown,
        viterbi_regimes,
        cross_asn_correlations,
    }
}

const CH_READER_POOL_SIZE: usize = 4;

/// Production ClickHouse Native TCP (`:9000`) backend powered by `klickhouse` (`TCP_NODELAY` + ZSTD/LZ4 blocks).
/// Uses a 4-connection reader pool for parallel `tokio::try_join!` queries plus an isolated writer connection
/// so native `SendData` block inserts never interleave with active `SELECT` streams on the same TCP socket.
pub struct ClickHouseBackend {
    addr: String,
    options: ClientOptions,
    readers: [Mutex<Option<Client>>; CH_READER_POOL_SIZE],
    reader_rr: AtomicUsize,
    writer: Mutex<Option<Client>>,
    mmdb: Option<Arc<MmdbEnricher>>,
}

impl ClickHouseBackend {
    pub fn new(
        addr: impl Into<String>,
        database: impl Into<String>,
        username: impl Into<String>,
        password: impl Into<String>,
    ) -> Self {
        Self {
            addr: addr.into(),
            options: ClientOptions {
                username: username.into(),
                password: password.into(),
                default_database: database.into(),
                tcp_nodelay: true,
                ..ClientOptions::default()
            },
            readers: std::array::from_fn(|_| Mutex::new(None)),
            reader_rr: AtomicUsize::new(0),
            writer: Mutex::new(None),
            mmdb: None,
        }
    }

    pub fn with_mmdb(mut self, mmdb: Arc<MmdbEnricher>) -> Self {
        self.mmdb = Some(mmdb);
        self
    }

    async fn get_slot_client(&self, slot: &Mutex<Option<Client>>) -> Result<Client, String> {
        let mut guard = slot.lock().await;
        if let Some(c) = guard.as_ref()
            && !c.is_closed()
        {
            return Ok(c.clone());
        }
        let connected = Client::connect(&self.addr, self.options.clone())
            .await
            .map_err(|e| format!("ClickHouse TCP connect `{}` failed: {e}", self.addr))?;
        *guard = Some(connected.clone());
        Ok(connected)
    }

    async fn select_all<T: Row + Send + Sync + 'static>(
        &self,
        sql: String,
    ) -> Result<Vec<T>, String> {
        let idx = self.reader_rr.fetch_add(1, Ordering::Relaxed) % CH_READER_POOL_SIZE;
        let slot = &self.readers[idx];
        let client = self.get_slot_client(slot).await?;
        match client.query_collect::<T>(sql).await {
            Ok(rows) => Ok(rows),
            Err(e) => {
                *slot.lock().await = None;
                Err(format!("ClickHouse query failed: {e}"))
            }
        }
    }

    async fn insert_block<T: Row + Send + Sync + 'static>(
        &self,
        sql: &'static str,
        rows: Vec<T>,
    ) -> Result<(), String> {
        if rows.is_empty() {
            return Ok(());
        }
        let client = self.get_slot_client(&self.writer).await?;
        match client.insert_native_block(sql, rows).await {
            Ok(()) => Ok(()),
            Err(e) => {
                *self.writer.lock().await = None;
                Err(format!("ClickHouse native insert failed: {e}"))
            }
        }
    }

    async fn distinct_col(&self, table: &str, col: &str) -> Vec<String> {
        let sql = format!(
            "SELECT DISTINCT toString({col}) AS val FROM {table} WHERE {col} != '' ORDER BY val ASC LIMIT 200"
        );
        self.select_all::<StrFacetRow>(sql)
            .await
            .unwrap_or_default()
            .into_iter()
            .map(|r| r.val)
            .filter(|s| !s.is_empty())
            .collect()
    }
}

fn map_hwm_rows(rows: Vec<HwmAggChRow>) -> Option<HwmState> {
    if rows.is_empty() {
        return None;
    }
    let mut st = HwmState::default();
    for r in rows {
        if r.stream_key == "forensics" {
            st.forensics_segment = r.last_seg;
            st.forensics_seq = r.max_seq;
            st.forensics_rows = r.max_rows;
        } else if r.stream_key == "decisions" {
            st.decisions_segment = r.last_seg;
            st.decisions_seq = r.max_seq;
            st.decisions_rows = r.max_rows;
        }
        st.updated_ms = st.updated_ms.max(r.max_upd);
    }
    Some(st)
}

fn map_asn_facets(rows: Vec<AsnFacetChRow>) -> Vec<AsnFacet> {
    rows.into_iter()
        .map(|r| AsnFacet {
            asn: r.asn,
            as_org: r.sample_org,
            country: r.sample_country,
            events: r.events,
        })
        .collect()
}

fn map_playbook_inputs(rows: Vec<PlaybookAggChRow>) -> Vec<PlaybookStatInput> {
    rows.into_iter()
        .map(|r| PlaybookStatInput {
            hour_ms: r.hour_ms,
            subnet: r.subnet,
            asn: r.sample_asn,
            as_org: r.sample_org,
            country: String::new(),
            bgp_prefix: String::new(),
            strategy: r.strat_name,
            ok: r.ok,
            fail: r.fail,
            freezes: r.freezes,
        })
        .collect()
}

fn map_summary_row(row: Option<SummaryChRow>, elapsed_ms: u64) -> QuerySummary {
    let r = row.unwrap_or_default();
    let denom = r.ok_events + r.fail_events;
    let win_rate_pct = if denom > 0 {
        ((r.ok_events as f64 / denom as f64) * 1000.0).round() / 10.0
    } else {
        100.0
    };
    let tls_sni_fail_events = r.fail_events.saturating_sub(r.pre_sni_fail_events);
    let tls_denom = r.ok_events + tls_sni_fail_events;
    let tls_sni_win_rate_pct = if tls_denom > 0 {
        ((r.ok_events as f64 / tls_denom as f64) * 1000.0).round() / 10.0
    } else {
        100.0
    };
    QuerySummary {
        total_events: r.total_events,
        ok_events: r.ok_events,
        fail_events: r.fail_events,
        pre_sni_fail_events: r.pre_sni_fail_events,
        tls_sni_fail_events,
        anomaly_events: r.anomaly_events,
        scanner_events: r.scanner_events,
        win_rate_pct,
        tls_sni_win_rate_pct,
        unique_ips: r.unique_ips,
        unique_subnets: r.unique_subnets,
        unique_asns: r.unique_asns,
        query_elapsed_ms: elapsed_ms,
    }
}

fn map_strategy_matrix_rows(rows: Vec<StrategyMatrixChRow>) -> Vec<StrategyPerfRow> {
    #[derive(Default, Clone, Copy)]
    struct MatAcc {
        ok: u64,
        fail: u64,
        samples: u64,
        retrans_sum: u64,
        rtt_sum: u64,
        rtt_cnt: u64,
    }
    let mut canonical = [MatAcc::default(); ALL_PROFILES.len()];
    let mut custom_gen: std::collections::BTreeMap<String, MatAcc> =
        std::collections::BTreeMap::new();

    for r in rows {
        if let Some(idx) = crate::models::profile_index_from_name(&r.strat_name) {
            let acc = &mut canonical[idx];
            acc.ok = acc.ok.saturating_add(r.ok);
            acc.fail = acc.fail.saturating_add(r.fail);
            acc.samples = acc.samples.saturating_add(r.samples);
            acc.retrans_sum = acc.retrans_sum.saturating_add(r.retrans_sum);
            acc.rtt_sum = acc.rtt_sum.saturating_add(r.total_rtt_sum);
            acc.rtt_cnt = acc.rtt_cnt.saturating_add(r.rtt_cnt);
        } else if crate::models::is_hybrid_profile_name(&r.strat_name) {
            let acc = custom_gen.entry(r.strat_name).or_default();
            acc.ok = acc.ok.saturating_add(r.ok);
            acc.fail = acc.fail.saturating_add(r.fail);
            acc.samples = acc.samples.saturating_add(r.samples);
            acc.retrans_sum = acc.retrans_sum.saturating_add(r.retrans_sum);
            acc.rtt_sum = acc.rtt_sum.saturating_add(r.total_rtt_sum);
            acc.rtt_cnt = acc.rtt_cnt.saturating_add(r.rtt_cnt);
        }
    }

    let to_perf = |name: String, a: MatAcc| {
        let tot = a.ok + a.fail;
        StrategyPerfRow {
            strategy: name,
            ok: a.ok,
            fail: a.fail,
            win_rate_pct: if tot > 0 {
                ((a.ok as f64 / tot as f64) * 1000.0).round() / 10.0
            } else {
                100.0
            },
            avg_retransmits: if a.samples > 0 {
                ((a.retrans_sum as f64 / a.samples as f64) * 100.0).round() / 100.0
            } else {
                0.0
            },
            avg_rtt_ms: a
                .rtt_sum
                .checked_div(a.rtt_cnt)
                .map_or(0, |v| v.min(u16::MAX as u64) as u16),
        }
    };

    let mut out: Vec<StrategyPerfRow> = ALL_PROFILES
        .iter()
        .enumerate()
        .map(|(idx, &name)| to_perf(name.to_string(), canonical[idx]))
        .collect();
    for (name, acc) in custom_gen {
        out.push(to_perf(name, acc));
    }
    out
}

fn map_freeze_bucket_rows(rows: Vec<FreezeBucketChRow>) -> Vec<FreezeBucketRow> {
    FREEZE_BUCKET_LABELS
        .iter()
        .enumerate()
        .map(|(idx, &lbl)| {
            let found = rows.iter().find(|r| r.bucket_idx as usize == idx);
            let (cnt, min_b, max_b) = found.map_or((0, 0, 0), |r| (r.cnt, r.min_b, r.max_b));
            FreezeBucketRow {
                range_label: lbl.to_string(),
                count: cnt,
                min_bytes: if cnt > 0 { min_b } else { 0 },
                max_bytes: if cnt > 0 { max_b } else { 0 },
            }
        })
        .collect()
}

fn map_ttl_cluster_rows(rows: Vec<TtlClusterChRow>) -> Vec<TtlClusterRow> {
    rows.into_iter()
        .map(|r| TtlClusterRow {
            delta: r.delta_ttl,
            classification: classify_ttl_delta(r.delta_ttl).to_string(),
            count: r.cnt,
            sample_ip: r.sample_ip,
        })
        .collect()
}

fn map_grouped_rows(rows: Vec<GroupedAggChRow>, group_by: GroupByDim) -> Vec<GroupedRow> {
    rows.into_iter()
        .map(|r| {
            let (key, label) = match group_by {
                GroupByDim::Asn => {
                    let parsed_asn = r.raw_key.parse::<u32>().unwrap_or(r.sample_asn);
                    if parsed_asn > 0 {
                        let lbl = if r.aux_org.is_empty() {
                            format!("AS{parsed_asn}")
                        } else {
                            format!("AS{parsed_asn} · {}", r.aux_org)
                        };
                        (format!("AS{parsed_asn}"), lbl)
                    } else {
                        ("AS0".into(), "Без ASN / Неизвестная сеть".into())
                    }
                }
                GroupByDim::Strategy => {
                    let k = if r.raw_key.is_empty() {
                        "none".into()
                    } else {
                        r.raw_key
                    };
                    (k.clone(), k)
                }
                GroupByDim::Subnet | GroupByDim::Os | GroupByDim::Timeline => {
                    (r.raw_key.clone(), r.raw_key)
                }
                GroupByDim::Sni => {
                    let k = if r.raw_key.is_empty() {
                        "<без SNI>".into()
                    } else {
                        r.raw_key
                    };
                    (k.clone(), k)
                }
                GroupByDim::TtlClusters => {
                    let d = r.raw_key.parse::<i16>().unwrap_or(0);
                    let k = format!("ΔTTL {d:+}");
                    let lbl = format!("ΔTTL {d:+} · {}", classify_ttl_delta(d));
                    (k, lbl)
                }
                GroupByDim::ScannerSigs => {
                    let k = if r.raw_key.is_empty() {
                        "none".into()
                    } else {
                        r.raw_key
                    };
                    (k.clone(), k)
                }
            };

            let tot = r.ok + r.fail;
            let win_rate_pct = if tot > 0 {
                ((r.ok as f64 / tot as f64) * 1000.0).round() / 10.0
            } else {
                100.0
            };
            let tls_sni_fail = r.fail.saturating_sub(r.pre_sni_fail);
            let tls_denom = r.ok + tls_sni_fail;
            let tls_sni_win_rate_pct = if tls_denom > 0 {
                ((r.ok as f64 / tls_denom as f64) * 1000.0).round() / 10.0
            } else {
                100.0
            };
            let strat_counts = [
                r.s0, r.s1, r.s2, r.s3, r.s4, r.s5, r.s6, r.s7, r.s8, r.s9, r.s10, r.s11, r.s12,
                r.s13, r.s14, r.s15, r.s16, r.s17, r.s18, r.s19, r.s20, r.s21, r.s22, r.s23,
            ];
            let best_strategy = if r.ok > 0 {
                let best_fixed = strat_counts
                    .iter()
                    .enumerate()
                    .filter(|&(_, &v)| v > 0)
                    .max_by_key(|&(i, &v)| (v, std::cmp::Reverse(i)));
                if r.s_custom_gen > 0
                    && !r.sample_custom_gen.is_empty()
                    && best_fixed.is_none_or(|(_, &v)| r.s_custom_gen > v)
                {
                    r.sample_custom_gen.clone()
                } else {
                    best_fixed.map_or_else(|| "—".into(), |(i, _)| ALL_PROFILES[i].to_string())
                }
            } else {
                "—".into()
            };

            GroupedRow {
                key,
                label,
                asn: r.sample_asn,
                country: r.sample_country,
                total: r.total,
                ok: r.ok,
                fail: r.fail,
                pre_sni_fail: r.pre_sni_fail,
                tls_sni_fail,
                anomalies: r.anomalies,
                scanners: r.scanners,
                win_rate_pct,
                tls_sni_win_rate_pct,
                avg_rtt_ms: r
                    .total_rtt_sum
                    .checked_div(r.rtt_cnt)
                    .map_or(0, |v| v.min(u16::MAX as u64) as u16),
                avg_retransmits: if r.total > 0 {
                    ((r.retrans_sum as f64 / r.total as f64) * 100.0).round() / 100.0
                } else {
                    0.0
                },
                best_strategy,
                subnets_count: r.subnets_cnt,
                subnets: r
                    .top_subnets
                    .into_iter()
                    .filter(|s| !s.trim().is_empty())
                    .collect(),
                bgp_prefixes: Vec::new(),
            }
        })
        .collect()
}

impl AnalyticsBackend for ClickHouseBackend {
    fn backend_kind(&self) -> &'static str {
        "clickhouse_native_tcp"
    }

    fn ping(&self) -> BoxFut<'_, Result<(), String>> {
        Box::pin(async move {
            let rows = self
                .select_all::<PingRow>("SELECT toUInt8(1) AS one".into())
                .await?;
            if rows.first().is_some_and(|r| r.one == 1) {
                Ok(())
            } else {
                Err("unexpected ping response".into())
            }
        })
    }

    fn init_schema(&self) -> BoxFut<'_, Result<(), String>> {
        Box::pin(async move {
            let client = self.get_slot_client(&self.writer).await?;
            for ddl in DDL_MIGRATIONS {
                if let Err(e) = client.execute(*ddl).await {
                    *self.writer.lock().await = None;
                    return Err(format!("ClickHouse DDL migration failed: {e}"));
                }
            }
            Ok(())
        })
    }

    fn load_remote_hwm(&self) -> BoxFut<'_, Result<Option<HwmState>, String>> {
        Box::pin(async move {
            let rows = self
                .select_all::<HwmAggChRow>(
                    "SELECT toString(stream) AS stream_key, \
                     argMax(last_segment, updated_ms) AS last_seg, \
                     argMax(last_seq, updated_ms) AS max_seq, \
                     argMax(rows_ingested, updated_ms) AS max_rows, \
                     max(updated_ms) AS max_upd FROM ingest_hwm GROUP BY stream_key"
                        .into(),
                )
                .await?;
            Ok(map_hwm_rows(rows))
        })
    }

    fn save_remote_hwm(&self, row: HwmChRow) -> BoxFut<'_, Result<(), String>> {
        Box::pin(async move {
            self.insert_block(
                "INSERT INTO ingest_hwm (stream, last_segment, last_seq, rows_ingested, updated_ms) FORMAT native",
                vec![row],
            )
            .await
        })
    }

    fn insert_forensics(&self, rows: Vec<ForensicChRow>) -> BoxFut<'_, Result<(), String>> {
        Box::pin(async move {
            self.insert_block(
                "INSERT INTO forensic_events \
                 (ts_ms, id, kind, is_anomaly, client_ip, subnet, asn, as_org, country, os, sni, strategy, \
                  syn_ttl, anomaly_ttl, delta_ttl, syn_rtt_ms, synack_win, shaped_bytes, retransmits, \
                  ja4_bucket, flags, proto_sig, sample, segment_name, knobs_digest) FORMAT native",
                rows,
            )
            .await
        })
    }

    fn insert_decisions(&self, rows: Vec<DecisionChRow>) -> BoxFut<'_, Result<(), String>> {
        Box::pin(async move {
            self.insert_block(
                "INSERT INTO strategy_decisions \
                 (ts_ms, dec_seq, subnet, client_ip, asn, as_org, country, trigger, old_strategy, \
                  new_strategy, local_veto_mask, boost_128k, pep_mode, quic_breaker, rtt_ms, segment_name) \
                 FORMAT native",
                rows,
            )
            .await
        })
    }

    fn query_facets(&self) -> BoxFut<'_, Result<FacetsResponse, String>> {
        Box::pin(async move {
            let b = self
                .select_all::<BoundsRow>(
                    "SELECT min(ts_ms) AS min_ts, max(ts_ms) AS max_ts, count() AS total_ev FROM forensic_events"
                        .into(),
                )
                .await?
                .into_iter()
                .next()
                .unwrap_or(BoundsRow {
                    min_ts: 0,
                    max_ts: 0,
                    total_ev: 0,
                });
            let dec_cnt = self
                .select_all::<CountRow>("SELECT count() AS cnt FROM strategy_decisions".into())
                .await
                .ok()
                .and_then(|v| v.into_iter().next())
                .map_or(0, |r| r.cnt);
            let asn_fut = self.select_all::<AsnFacetChRow>(
                "SELECT asn, max(toString(as_org)) AS sample_org, max(toString(country)) AS sample_country, sum(events) AS events \
                 FROM hourly_strategy_rollup WHERE asn > 0 GROUP BY asn ORDER BY events DESC LIMIT 100"
                    .into(),
            );
            let (asn_res, countries, snis, kinds, os_list, proto_sigs) = tokio::join!(
                asn_fut,
                self.distinct_col("hourly_strategy_rollup", "country"),
                self.distinct_col("hourly_strategy_rollup", "sni"),
                self.distinct_col("hourly_strategy_rollup", "kind"),
                self.distinct_col("hourly_strategy_rollup", "os"),
                self.distinct_col("forensic_events", "proto_sig"),
            );

            Ok(FacetsResponse {
                min_ts_ms: b.min_ts,
                max_ts_ms: b.max_ts,
                total_events: b.total_ev,
                total_decisions: dec_cnt,
                asns: map_asn_facets(asn_res.unwrap_or_default()),
                countries,
                snis,
                kinds,
                os_list,
                proto_sigs,
                strategies: ALL_PROFILES.iter().map(|s| (*s).to_string()).collect(),
            })
        })
    }

    fn execute_query(&self, req: QueryRequest) -> BoxFut<'_, Result<QueryResponse, String>> {
        Box::pin(async move {
            let started = Instant::now();
            let where_ev = build_forensic_where_sql(&req);
            let where_dec = build_decisions_where_sql(&req);
            let cap = req.limit.clamp(1, 20_000);
            let step_ms = choose_timeline_step_ms(req.from_ms, req.to_ms);
            let use_rollup = can_use_hourly_rollup(&req);
            let where_ru = if use_rollup {
                build_rollup_where_sql(&req)
            } else {
                String::new()
            };

            let strat_sql = if use_rollup {
                build_rollup_strategy_matrix_sql(&where_ru)
            } else {
                build_strategy_matrix_sql(&where_ev)
            };
            let grp_sql = if use_rollup
                && let Some(ru_grp) = build_rollup_grouped_sql(&where_ru, req.group_by)
            {
                ru_grp
            } else {
                build_grouped_sql(&where_ev, req.group_by)
            };
            let tl_sql = if use_rollup {
                build_rollup_timeline_sql(&where_ru, step_ms)
            } else {
                build_timeline_sql(&where_ev, step_ms)
            };
            let kind_sql = if use_rollup {
                build_rollup_kind_breakdown_sql(&where_ru)
            } else {
                build_kind_breakdown_sql(&where_ev)
            };
            let vit_sql = if use_rollup {
                build_rollup_viterbi_frames_sql(&where_ru)
            } else {
                build_viterbi_frames_sql(&where_ev)
            };

            let (sum_rows, strat_rows, freeze_rows, ttl_rows, grp_rows, events) = tokio::try_join!(
                self.select_all::<SummaryChRow>(build_summary_sql(&where_ev)),
                self.select_all::<StrategyMatrixChRow>(strat_sql),
                self.select_all::<FreezeBucketChRow>(build_freeze_buckets_sql(&where_ev)),
                self.select_all::<TtlClusterChRow>(build_ttl_clusters_sql(&where_ev)),
                self.select_all::<GroupedAggChRow>(grp_sql),
                self.select_all::<ForensicChRow>(build_events_sql(&where_ev, cap)),
            )?;

            let (tl_res, kind_res, vit_res, dec_res) = tokio::join!(
                self.select_all::<TimelineChRow>(tl_sql),
                self.select_all::<KindCountChRow>(kind_sql),
                self.select_all::<ViterbiFrameChRow>(vit_sql),
                self.select_all::<DecisionChRow>(build_decisions_select_sql(&where_dec)),
            );

            Ok(assemble_query_response(
                req.group_by,
                started.elapsed().as_millis() as u64,
                step_ms,
                sum_rows.into_iter().next(),
                strat_rows,
                freeze_rows,
                ttl_rows,
                grp_rows,
                tl_res.unwrap_or_default(),
                kind_res.unwrap_or_default(),
                vit_res.ok(),
                dec_res.unwrap_or_default(),
                events,
                self.mmdb.as_deref(),
            ))
        })
    }

    fn fetch_recent_events(
        &self,
        lookback_hours: u64,
        limit: usize,
    ) -> BoxFut<'_, Result<Vec<ForensicChRow>, String>> {
        Box::pin(async move {
            let cutoff = now_unix_ms().saturating_sub(lookback_hours.max(1) * 3_600_000);
            let q = QueryRequest {
                from_ms: Some(cutoff),
                to_ms: None,
                exclude_scanners: true,
                limit: limit.clamp(1, 50_000),
                ..Default::default()
            };
            let where_ev = build_forensic_where_sql(&q);
            self.select_all::<ForensicChRow>(build_events_sql(&where_ev, q.limit))
                .await
        })
    }

    fn fetch_playbook_inputs(
        &self,
        lookback_hours: u64,
    ) -> BoxFut<'_, Result<Vec<PlaybookStatInput>, String>> {
        Box::pin(async move {
            let now = now_unix_ms();
            let cutoff = now.saturating_sub(lookback_hours.max(1) * 3_600_000);
            let cutoff_hour = (cutoff / 3_600_000) * 3_600_000;
            let rows = self
                .select_all::<PlaybookAggChRow>(build_playbook_rollup_sql(cutoff_hour))
                .await?;
            Ok(map_playbook_inputs(rows))
        })
    }

    fn fetch_viterbi_regimes(
        &self,
        lookback_hours: u64,
    ) -> BoxFut<'_, Result<Vec<crate::models::CarrierRegimeReport>, String>> {
        Box::pin(async move {
            let cutoff = now_unix_ms().saturating_sub(lookback_hours.max(1) * 3_600_000);
            let q = QueryRequest {
                from_ms: Some(cutoff),
                to_ms: None,
                exclude_scanners: true,
                ..Default::default()
            };
            let sql = if lookback_hours >= 7 * 24 {
                build_rollup_viterbi_frames_sql(&build_rollup_where_sql(&q))
            } else {
                build_viterbi_frames_sql(&build_forensic_where_sql(&q))
            };
            let rows = self.select_all::<ViterbiFrameChRow>(sql).await?;
            Ok(decode_carrier_regimes_from_frames(&map_viterbi_frame_rows(
                rows,
                self.mmdb.as_deref(),
            )))
        })
    }

    fn compute_playbook(
        &self,
        cfg: PlaybookConfig,
        based_on_dec_hwm: u64,
    ) -> BoxFut<'_, Result<StrategyPlaybook, String>> {
        Box::pin(async move {
            let now = now_unix_ms();
            let inputs = self.fetch_playbook_inputs(cfg.lookback_hours).await?;
            Ok(build_playbook_from_stats(
                &inputs,
                cfg.min_samples,
                based_on_dec_hwm,
                now,
            ))
        })
    }
}

#[cfg(test)]
mod tests {
    use klickhouse::{IndexMap, Row, Type, Value};

    use super::*;

    fn roundtrip_ch_row<T: Row>(row: T, schema: &[(&str, Type)]) -> T {
        assert!(T::column_names().is_some());
        let hints: IndexMap<String, Type> = schema
            .iter()
            .map(|(k, t)| ((*k).to_string(), t.clone()))
            .collect();
        let ser = row.serialize_row(&hints).expect("serialize_row");
        let raw_cols: Vec<(&str, &Type, Value)> = ser
            .iter()
            .map(|(name, val)| {
                (
                    name.as_ref(),
                    hints.get(name.as_ref()).unwrap(),
                    val.clone(),
                )
            })
            .collect();
        T::deserialize_row(raw_cols).expect("deserialize_row")
    }

    #[test]
    fn test_klickhouse_native_block_row_wire_types_and_roundtrips() {
        let lc_str = || Type::LowCardinality(Box::new(Type::String));

        let p = roundtrip_ch_row(PingRow { one: 1 }, &[("one", Type::UInt8)]);
        assert_eq!(p.one, 1);

        let b = roundtrip_ch_row(
            BoundsRow {
                min_ts: 10,
                max_ts: 20,
                total_ev: 5,
            },
            &[
                ("min_ts", Type::UInt64),
                ("max_ts", Type::UInt64),
                ("total_ev", Type::UInt64),
            ],
        );
        assert_eq!(b.total_ev, 5);

        let c = roundtrip_ch_row(CountRow { cnt: 42 }, &[("cnt", Type::UInt64)]);
        assert_eq!(c.cnt, 42);

        let af = roundtrip_ch_row(
            AsnFacetChRow {
                asn: 64512,
                sample_org: "Carrier".into(),
                sample_country: "FI".into(),
                events: 99,
            },
            &[
                ("asn", Type::UInt32),
                ("sample_org", Type::String),
                ("sample_country", Type::String),
                ("events", Type::UInt64),
            ],
        );
        assert_eq!(af.asn, 64512);

        let sf = roundtrip_ch_row(
            StrFacetRow {
                val: "example.com".into(),
            },
            &[("val", Type::String)],
        );
        assert_eq!(sf.val, "example.com");

        let pa = roundtrip_ch_row(
            PlaybookAggChRow {
                hour_ms: 3_600_000,
                subnet: "198.51.100.0/24".into(),
                sample_asn: 64512,
                sample_org: "Carrier".into(),
                strat_name: "record_guillotine".into(),
                ok: 50,
                fail: 2,
                freezes: 1,
            },
            &[
                ("hour_ms", Type::UInt64),
                ("subnet", Type::String),
                ("sample_asn", Type::UInt32),
                ("sample_org", Type::String),
                ("strat_name", Type::String),
                ("ok", Type::UInt64),
                ("fail", Type::UInt64),
                ("freezes", Type::UInt64),
            ],
        );
        assert_eq!(pa.ok, 50);

        let hwm = roundtrip_ch_row(
            HwmChRow {
                stream: "forensics".into(),
                last_segment: "seg-0001.jsonl".into(),
                last_seq: 100,
                rows_ingested: 4210,
                updated_ms: 1798300000000,
            },
            &[
                ("stream", lc_str()),
                ("last_segment", Type::String),
                ("last_seq", Type::UInt64),
                ("rows_ingested", Type::UInt64),
                ("updated_ms", Type::UInt64),
            ],
        );
        assert_eq!(hwm.rows_ingested, 4210);

        let hwm_agg = roundtrip_ch_row(
            HwmAggChRow {
                stream_key: "forensics".into(),
                last_seg: "seg-0001.jsonl".into(),
                max_seq: 100,
                max_rows: 4210,
                max_upd: 1798300000000,
            },
            &[
                ("stream_key", Type::String),
                ("last_seg", Type::String),
                ("max_seq", Type::UInt64),
                ("max_rows", Type::UInt64),
                ("max_upd", Type::UInt64),
            ],
        );
        assert_eq!(hwm_agg.max_rows, 4210);

        let f_row = ForensicChRow {
            ts_ms: 1798300000123,
            id: 7,
            kind: "byte_budget_freeze".into(),
            is_anomaly: 1,
            client_ip: "198.51.100.22".into(),
            subnet: "198.51.100.0/24".into(),
            asn: 64512,
            as_org: "Carrier".into(),
            country: "FI".into(),
            os: "Apple".into(),
            sni: "example.com".into(),
            strategy: "record_guillotine".into(),
            syn_ttl: 54,
            anomaly_ttl: 62,
            delta_ttl: -8,
            syn_rtt_ms: 19,
            synack_win: 24,
            shaped_bytes: 14200,
            retransmits: 2,
            ja4_bucket: 3,
            flags: vec!["tsopt".into(), "sack".into()],
            proto_sig: String::new(),
            sample: String::new(),
            segment_name: "seg-0001.jsonl".into(),
            knobs_digest: 0xDEAD_BEEF,
        };
        let f_rt = roundtrip_ch_row(
            f_row.clone(),
            &[
                ("ts_ms", Type::UInt64),
                ("id", Type::UInt64),
                ("kind", lc_str()),
                ("is_anomaly", Type::UInt8),
                ("client_ip", Type::String),
                ("subnet", Type::String),
                ("asn", Type::UInt32),
                ("as_org", lc_str()),
                ("country", lc_str()),
                ("os", lc_str()),
                ("sni", lc_str()),
                ("strategy", lc_str()),
                ("syn_ttl", Type::UInt8),
                ("anomaly_ttl", Type::UInt8),
                ("delta_ttl", Type::Int16),
                ("syn_rtt_ms", Type::UInt16),
                ("synack_win", Type::UInt16),
                ("shaped_bytes", Type::UInt32),
                ("retransmits", Type::UInt8),
                ("ja4_bucket", Type::UInt8),
                ("flags", Type::Array(Box::new(lc_str()))),
                ("proto_sig", lc_str()),
                ("sample", Type::String),
                ("segment_name", lc_str()),
                ("knobs_digest", Type::UInt32),
            ],
        );
        assert_eq!(f_rt, f_row);

        let d_row = DecisionChRow {
            ts_ms: 1798300000500,
            dec_seq: 9,
            subnet: "198.51.100.0/24".into(),
            client_ip: "198.51.100.22".into(),
            asn: 64512,
            as_org: "Carrier".into(),
            country: "FI".into(),
            trigger: "spoofed_rst_dropped".into(),
            old_strategy: "single_hole".into(),
            new_strategy: "record_guillotine".into(),
            local_veto_mask: 1,
            boost_128k: 1,
            pep_mode: 0,
            quic_breaker: 0,
            rtt_ms: 21,
            segment_name: "dec-0001.jsonl".into(),
        };
        let d_rt = roundtrip_ch_row(
            d_row.clone(),
            &[
                ("ts_ms", Type::UInt64),
                ("dec_seq", Type::UInt64),
                ("subnet", Type::String),
                ("client_ip", Type::String),
                ("asn", Type::UInt32),
                ("as_org", lc_str()),
                ("country", lc_str()),
                ("trigger", lc_str()),
                ("old_strategy", lc_str()),
                ("new_strategy", lc_str()),
                ("local_veto_mask", Type::UInt16),
                ("boost_128k", Type::UInt8),
                ("pep_mode", Type::UInt8),
                ("quic_breaker", Type::UInt8),
                ("rtt_ms", Type::UInt16),
                ("segment_name", lc_str()),
            ],
        );
        assert_eq!(d_rt, d_row);

        assert!(map_hwm_rows(vec![]).is_none());
        let mapped_hwm = map_hwm_rows(vec![
            HwmAggChRow {
                stream_key: "forensics".into(),
                last_seg: "seg-01.jsonl".into(),
                max_seq: 10,
                max_rows: 100,
                max_upd: 500,
            },
            HwmAggChRow {
                stream_key: "decisions".into(),
                last_seg: "dec-01.jsonl".into(),
                max_seq: 3,
                max_rows: 5,
                max_upd: 600,
            },
        ])
        .unwrap();
        assert_eq!(mapped_hwm.forensics_rows, 100);
        assert_eq!(mapped_hwm.decisions_seq, 3);
        assert_eq!(mapped_hwm.updated_ms, 600);

        let mapped_asns = map_asn_facets(vec![AsnFacetChRow {
            asn: 64512,
            sample_org: "Carrier".into(),
            sample_country: "FI".into(),
            events: 12,
        }]);
        assert_eq!(mapped_asns.len(), 1);

        let mapped_pb = map_playbook_inputs(vec![PlaybookAggChRow {
            hour_ms: 3_600_000,
            subnet: "198.51.100.0/24".into(),
            sample_asn: 64512,
            sample_org: "Carrier".into(),
            strat_name: "multi_slice".into(),
            ok: 10,
            fail: 1,
            freezes: 0,
        }]);
        assert_eq!(mapped_pb.len(), 1);

        let sum_rt = roundtrip_ch_row(
            SummaryChRow {
                total_events: 100,
                ok_events: 90,
                fail_events: 5,
                pre_sni_fail_events: 2,
                anomaly_events: 8,
                scanner_events: 5,
                unique_ips: 42,
                unique_subnets: 11,
                unique_asns: 6,
            },
            &[
                ("total_events", Type::UInt64),
                ("ok_events", Type::UInt64),
                ("fail_events", Type::UInt64),
                ("pre_sni_fail_events", Type::UInt64),
                ("anomaly_events", Type::UInt64),
                ("scanner_events", Type::UInt64),
                ("unique_ips", Type::UInt64),
                ("unique_subnets", Type::UInt64),
                ("unique_asns", Type::UInt64),
            ],
        );
        let mapped_sum = map_summary_row(Some(sum_rt), 7);
        assert_eq!(mapped_sum.total_events, 100);
        assert_eq!(mapped_sum.pre_sni_fail_events, 2);
        assert_eq!(mapped_sum.tls_sni_fail_events, 3);
        assert!(mapped_sum.win_rate_pct > 94.0);
        assert!(mapped_sum.tls_sni_win_rate_pct > mapped_sum.win_rate_pct);
        assert_eq!(map_summary_row(None, 1).win_rate_pct, 100.0);

        let sm_rt = roundtrip_ch_row(
            StrategyMatrixChRow {
                strat_name: "record_guillotine".into(),
                ok: 45,
                fail: 5,
                samples: 50,
                retrans_sum: 10,
                total_rtt_sum: 1000,
                rtt_cnt: 50,
            },
            &[
                ("strat_name", Type::String),
                ("ok", Type::UInt64),
                ("fail", Type::UInt64),
                ("samples", Type::UInt64),
                ("retrans_sum", Type::UInt64),
                ("total_rtt_sum", Type::UInt64),
                ("rtt_cnt", Type::UInt64),
            ],
        );
        let mat = map_strategy_matrix_rows(vec![sm_rt]);
        assert_eq!(mat.len(), 32);
        assert_eq!(mat[4].strategy, "record_guillotine");
        assert_eq!(mat[14].strategy, "hybrid_bng_wide_psd");
        assert_eq!(mat[15].strategy, "hybrid_pep_psd");
        assert_eq!(mat[16].strategy, "gen_cg_rg_fp_psd");
        assert_eq!(mat[31].strategy, "gen_wc_ir_nd_psd");
        assert_eq!(mat[4].win_rate_pct, 90.0);
        assert_eq!(mat[4].avg_rtt_ms, 20);

        let fb_rt = roundtrip_ch_row(
            FreezeBucketChRow {
                bucket_idx: 3,
                cnt: 9,
                min_b: 16400,
                max_b: 22100,
            },
            &[
                ("bucket_idx", Type::UInt8),
                ("cnt", Type::UInt64),
                ("min_b", Type::UInt32),
                ("max_b", Type::UInt32),
            ],
        );
        let fbs = map_freeze_bucket_rows(vec![fb_rt]);
        assert_eq!(fbs.len(), 6);
        assert_eq!(fbs[3].count, 9);
        assert_eq!(fbs[0].count, 0);

        let ttl_rt = roundtrip_ch_row(
            TtlClusterChRow {
                delta_ttl: -11,
                cnt: 14,
                sample_ip: "198.51.100.44".into(),
            },
            &[
                ("delta_ttl", Type::Int16),
                ("cnt", Type::UInt64),
                ("sample_ip", Type::String),
            ],
        );
        let ttls = map_ttl_cluster_rows(vec![ttl_rt]);
        assert_eq!(ttls.len(), 1);
        assert_eq!(ttls[0].delta, -11);

        let grp_rt = roundtrip_ch_row(
            GroupedAggChRow {
                raw_key: "64512".into(),
                aux_org: "Carrier".into(),
                sample_asn: 64512,
                sample_country: "FI".into(),
                total: 25,
                ok: 20,
                fail: 4,
                pre_sni_fail: 1,
                anomalies: 4,
                scanners: 1,
                total_rtt_sum: 400,
                rtt_cnt: 20,
                retrans_sum: 5,
                s0: 1,
                s1: 0,
                s2: 2,
                s3: 3,
                s4: 14,
                s5: 0,
                s6: 0,
                s7: 0,
                s8: 0,
                s9: 0,
                s10: 0,
                s11: 0,
                s12: 0,
                s13: 0,
                s14: 0,
                s15: 0,
                s16: 0,
                s17: 0,
                s18: 0,
                s19: 0,
                s20: 0,
                s21: 0,
                s22: 0,
                s23: 0,
                s_custom_gen: 0,
                sample_custom_gen: String::new(),
                subnets_cnt: 2,
                top_subnets: vec!["198.51.100.0/24".into(), "198.51.101.0/24".into()],
            },
            &[
                ("raw_key", Type::String),
                ("aux_org", Type::String),
                ("sample_asn", Type::UInt32),
                ("sample_country", Type::String),
                ("total", Type::UInt64),
                ("ok", Type::UInt64),
                ("fail", Type::UInt64),
                ("pre_sni_fail", Type::UInt64),
                ("anomalies", Type::UInt64),
                ("scanners", Type::UInt64),
                ("total_rtt_sum", Type::UInt64),
                ("rtt_cnt", Type::UInt64),
                ("retrans_sum", Type::UInt64),
                ("s0", Type::UInt64),
                ("s1", Type::UInt64),
                ("s2", Type::UInt64),
                ("s3", Type::UInt64),
                ("s4", Type::UInt64),
                ("s5", Type::UInt64),
                ("s6", Type::UInt64),
                ("s7", Type::UInt64),
                ("s8", Type::UInt64),
                ("s9", Type::UInt64),
                ("s10", Type::UInt64),
                ("s11", Type::UInt64),
                ("s12", Type::UInt64),
                ("s13", Type::UInt64),
                ("s14", Type::UInt64),
                ("s15", Type::UInt64),
                ("s16", Type::UInt64),
                ("s17", Type::UInt64),
                ("s18", Type::UInt64),
                ("s19", Type::UInt64),
                ("s20", Type::UInt64),
                ("s21", Type::UInt64),
                ("s22", Type::UInt64),
                ("s23", Type::UInt64),
                ("s_custom_gen", Type::UInt64),
                ("sample_custom_gen", Type::String),
                ("subnets_cnt", Type::UInt64),
                ("top_subnets", Type::Array(Box::new(Type::String))),
            ],
        );
        let mapped_asn = map_grouped_rows(
            vec![
                grp_rt.clone(),
                GroupedAggChRow {
                    raw_key: "0".into(),
                    ..Default::default()
                },
                GroupedAggChRow {
                    raw_key: "12389".into(),
                    sample_asn: 12389,
                    ok: 30,
                    s4: 5,
                    s_custom_gen: 25,
                    sample_custom_gen: "gen_rg_rg_fp_psd".into(),
                    ..Default::default()
                },
            ],
            GroupByDim::Asn,
        );
        assert_eq!(mapped_asn[0].key, "AS64512");
        assert_eq!(mapped_asn[0].best_strategy, "record_guillotine");
        assert_eq!(mapped_asn[2].best_strategy, "gen_rg_rg_fp_psd");
        assert_eq!(mapped_asn[0].subnets_count, 2);
        assert_eq!(mapped_asn[0].subnets.len(), 2);
        assert_eq!(mapped_asn[1].key, "AS0");
        assert_eq!(mapped_asn[1].best_strategy, "—");

        let tl_rt = roundtrip_ch_row(
            TimelineChRow {
                bucket_ms: 1_800_000,
                ok: 40,
                fail: 2,
                anomalies: 3,
                scanners: 1,
            },
            &[
                ("bucket_ms", Type::UInt64),
                ("ok", Type::UInt64),
                ("fail", Type::UInt64),
                ("anomalies", Type::UInt64),
                ("scanners", Type::UInt64),
            ],
        );
        let kc_rt = roundtrip_ch_row(
            KindCountChRow {
                kind_name: "handshake_ok".into(),
                cnt: 40,
            },
            &[("kind_name", Type::String), ("cnt", Type::UInt64)],
        );

        assert!(build_summary_sql("1 = 1").contains("uniqExactIf"));
        assert!(build_strategy_matrix_sql("1 = 1").contains("GROUP BY strat_name"));
        assert!(build_freeze_buckets_sql("1 = 1").contains("multiIf"));
        assert!(build_ttl_clusters_sql("1 = 1").contains("GROUP BY delta_ttl"));
        assert!(build_timeline_sql("1 = 1", 300_000).contains("GROUP BY bucket_ms"));
        assert!(build_kind_breakdown_sql("1 = 1").contains("GROUP BY kind_name"));
        assert!(build_events_sql("1 = 1", 120).contains("LIMIT 120"));
        assert!(build_decisions_select_sql("1 = 1").contains("FROM strategy_decisions"));
        assert_eq!(choose_timeline_step_ms(Some(0), Some(3_600_000)), 300_000);
        assert_eq!(
            choose_timeline_step_ms(Some(0), Some(24 * 3_600_000)),
            1_800_000
        );
        assert_eq!(
            choose_timeline_step_ms(Some(0), Some(7 * 24 * 3_600_000)),
            7_200_000
        );
        assert_eq!(
            choose_timeline_step_ms(Some(0), Some(30 * 24 * 3_600_000)),
            21_600_000
        );
        assert_eq!(escape_ch_literal("x\ry"), "x\\ry");
        assert!(
            build_forensic_where_sql(&QueryRequest {
                scanners_only: true,
                ..Default::default()
            })
            .contains("stateless_syn_scanner")
        );

        let qr = assemble_query_response(
            GroupByDim::Asn,
            5,
            300_000,
            Some(SummaryChRow {
                total_events: 10,
                ok_events: 8,
                fail_events: 2,
                ..Default::default()
            }),
            vec![],
            vec![],
            vec![],
            vec![GroupedAggChRow {
                raw_key: "64513".into(),
                sample_asn: 64513,
                ok: 8,
                fail: 2,
                total: 10,
                s16: 8,
                ..Default::default()
            }],
            vec![tl_rt],
            vec![kc_rt],
            Some(vec![
                ViterbiFrameChRow {
                    asn: 64513,
                    aux_org: "Carrier".into(),
                    sample_country: "FI".into(),
                    frame_ms: 1_800_000,
                    etc_freeze_ev: 4,
                    sample_count: 4,
                    ..Default::default()
                },
                ViterbiFrameChRow {
                    asn: 64513,
                    aux_org: "Carrier".into(),
                    sample_country: "FI".into(),
                    frame_ms: 2_100_000,
                    ok_total: 8,
                    etc_mit_ok: 8,
                    sample_count: 8,
                    ..Default::default()
                },
            ]),
            vec![d_row],
            vec![f_row],
            None,
        );
        assert_eq!(qr.grouped_rows[0].label, "AS64513");
        assert_eq!(qr.grouped_rows[0].best_strategy, "gen_cg_rg_fp_psd");
        assert_eq!(qr.viterbi_regimes[0].current_regime, "post_hs_etc_shaper");
        assert_eq!(qr.timeline.len(), 1);
        assert_eq!(qr.kind_breakdown.len(), 1);
        assert_eq!(qr.events.len(), 1);
        assert_eq!(qr.decisions.len(), 1);

        for dim in [
            GroupByDim::Asn,
            GroupByDim::Strategy,
            GroupByDim::Subnet,
            GroupByDim::Sni,
            GroupByDim::Os,
            GroupByDim::Timeline,
            GroupByDim::TtlClusters,
            GroupByDim::ScannerSigs,
        ] {
            let sql = build_grouped_sql("1 = 1", dim);
            assert!(sql.contains("GROUP BY raw_key"));
            let empty_mapped = map_grouped_rows(
                vec![GroupedAggChRow {
                    raw_key: String::new(),
                    ..Default::default()
                }],
                dim,
            );
            assert_eq!(empty_mapped.len(), 1);
        }

        // Verify `hourly_strategy_rollup` routing & SQL builders for >= 7d windows
        let short_req = QueryRequest {
            from_ms: Some(1_000_000),
            to_ms: Some(3_000_000),
            ..Default::default()
        };
        assert!(!can_use_hourly_rollup(&short_req));

        let long_req = QueryRequest {
            from_ms: Some(3_600_000),
            to_ms: Some(3_600_000 + 10 * 24 * 3_600_000),
            exclude_scanners: true,
            asn: Some(64512),
            country: Some("FI".into()),
            subnet_or_ip: Some("198.51.100.0/24".into()),
            sni: Some("example.com".into()),
            os: Some("Apple".into()),
            strategies: vec!["hybrid_cpe_shield".into()],
            kinds: vec!["handshake_ok".into()],
            ..Default::default()
        };
        assert!(can_use_hourly_rollup(&long_req));
        let mut raw_only_req = long_req.clone();
        raw_only_req.subnet_or_ip = Some("198.51.100.12".into());
        assert!(!can_use_hourly_rollup(&raw_only_req));
        raw_only_req.subnet_or_ip = None;
        raw_only_req.proto_sig = Some("ssh".into());
        assert!(!can_use_hourly_rollup(&raw_only_req));

        let ru_where = build_rollup_where_sql(&long_req);
        assert!(ru_where.contains("hour_ms >= 3600000"));
        assert!(ru_where.contains("hybrid_cpe_shield"));
        let ru_mat_sql = build_rollup_strategy_matrix_sql(&ru_where);
        let ru_grp_sql = build_rollup_grouped_sql(&ru_where, GroupByDim::Asn).unwrap();
        assert!(ru_mat_sql.contains("hourly_strategy_rollup"));
        assert!(!ru_mat_sql.contains("AS rtt_sum"));
        assert!(ru_grp_sql.contains("hourly_strategy_rollup"));
        assert!(!ru_grp_sql.contains("AS rtt_sum"));
        assert!(
            build_rollup_grouped_sql(&ru_where, GroupByDim::Strategy)
                .unwrap()
                .contains("strategy != ''")
        );
        assert!(build_rollup_grouped_sql(&ru_where, GroupByDim::TtlClusters).is_none());
        assert!(build_viterbi_frames_sql("1 = 1").contains("etc_mit_ok"));
        assert!(build_rollup_viterbi_frames_sql(&ru_where).contains("hourly_strategy_rollup"));
        assert!(build_rollup_timeline_sql(&ru_where, 7_200_000).contains("hourly_strategy_rollup"));
        assert!(build_rollup_kind_breakdown_sql(&ru_where).contains("hourly_strategy_rollup"));
        assert!(build_playbook_rollup_sql(3_600_000).contains("hourly_strategy_rollup"));
    }
}
