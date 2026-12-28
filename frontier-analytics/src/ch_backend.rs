use std::time::Instant;

use klickhouse::{Client, ClientOptions, Row};
use tokio::sync::Mutex;

use crate::backend::{
    AnalyticsBackend, BoxFut, PlaybookStatInput, build_playbook_from_stats,
    synthesize_slice_patterns,
};
use crate::models::{
    ALL_STRATEGIES, AsnFacet, DecisionChRow, FREEZE_BUCKET_LABELS, FacetsResponse, ForensicChRow,
    FreezeBucketRow, GroupByDim, GroupedRow, HwmChRow, HwmState, KindCountRow, PlaybookConfig,
    QueryRequest, QueryResponse, QuerySummary, StrategyPerfRow, StrategyPlaybook, TimelineBucket,
    TtlClusterRow, choose_timeline_step_ms, classify_ttl_delta, now_unix_ms,
};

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
        segment_name LowCardinality(String)
    )
    ENGINE = MergeTree
    PARTITION BY toYYYYMM(toDate(fromUnixTimestamp64Milli(ts_ms)))
    ORDER BY (kind, asn, subnet, sni, ts_ms)
    TTL toDate(fromUnixTimestamp64Milli(ts_ms)) + INTERVAL 180 DAY"#,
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
const SQL_IS_FAIL: &str = "(kind IN ('synack_blackhole', 'post_ch_blackhole', 'hole_stall', 'byte_budget_freeze', 'spoofed_rst', 'spoofed_fin', 'decoy_ttl_overreach', 'rwnd_zero_clamp', 'ack_ahead_of_snd_nxt') AND NOT (kind IN ('spoofed_rst', 'spoofed_fin') AND syn_ttl > 200 AND anomaly_ttl >= 1 AND anomaly_ttl <= 128 AND (toInt16(if(anomaly_ttl <= 64, 64, 128)) - toInt16(anomaly_ttl)) >= (toInt16(255) - toInt16(syn_ttl)) AND ((toInt16(if(anomaly_ttl <= 64, 64, 128)) - toInt16(anomaly_ttl)) - (toInt16(255) - toInt16(syn_ttl))) <= 8))";
const SQL_IS_SCAN: &str = "kind IN ('stateless_syn_scanner', 'cloaked_probe', 'scanner_payload', 'correlated_followup_probe', 'incomplete_ch_drip')";

#[derive(Row, Debug, Clone, Default, PartialEq, Eq)]
struct SummaryChRow {
    total_events: u64,
    ok_events: u64,
    fail_events: u64,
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
    rtt_sum: u64,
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
    anomalies: u64,
    scanners: u64,
    rtt_sum: u64,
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
    subnets_cnt: u64,
    top_subnets: Vec<String>,
}

pub fn build_summary_sql(where_ev: &str) -> String {
    format!(
        "SELECT count() AS total_events, \
         countIf({SQL_IS_OK}) AS ok_events, \
         countIf({SQL_IS_FAIL}) AS fail_events, \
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
         sumIf(toUInt64(syn_rtt_ms), syn_rtt_ms > 0) AS rtt_sum, \
         countIf(syn_rtt_ms > 0) AS rtt_cnt \
         FROM forensic_events \
         WHERE ({where_ev}) AND strategy != '' AND NOT ({SQL_IS_SCAN}) \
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
    format!(
        "SELECT {key_expr} AS raw_key, \
         max(toString(as_org)) AS aux_org, \
         any(asn) AS sample_asn, \
         max(toString(country)) AS sample_country, \
         count() AS total, \
         countIf({SQL_IS_OK}) AS ok, \
         countIf({SQL_IS_FAIL}) AS fail, \
         countIf(is_anomaly > 0) AS anomalies, \
         countIf({SQL_IS_SCAN}) AS scanners, \
         sumIf(toUInt64(syn_rtt_ms), syn_rtt_ms > 0) AS rtt_sum, \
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
         uniqExactIf(subnet, subnet != '') AS subnets_cnt, \
         arraySlice(groupUniqArray(subnet), 1, 16) AS top_subnets \
         FROM forensic_events \
         WHERE {where_ev} \
         GROUP BY raw_key \
         ORDER BY {order_clause} \
         LIMIT 128"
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

pub fn build_events_sql(where_ev: &str, cap: usize) -> String {
    format!(
        "SELECT ts_ms, id, toString(kind) AS kind, is_anomaly, client_ip, subnet, asn, \
         toString(as_org) AS as_org, toString(country) AS country, toString(os) AS os, \
         toString(sni) AS sni, toString(strategy) AS strategy, syn_ttl, anomaly_ttl, \
         delta_ttl, syn_rtt_ms, synack_win, shaped_bytes, retransmits, ja4_bucket, \
         arrayMap(x -> toString(x), flags) AS flags, toString(proto_sig) AS proto_sig, \
         sample, toString(segment_name) AS segment_name \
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
    decisions: Vec<DecisionChRow>,
    events: Vec<ForensicChRow>,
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
    }
}

/// Production ClickHouse Native TCP (`:9000`) backend powered by `klickhouse` (`TCP_NODELAY` + ZSTD/LZ4 blocks).
pub struct ClickHouseBackend {
    addr: String,
    options: ClientOptions,
    client: Mutex<Option<Client>>,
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
            client: Mutex::new(None),
        }
    }

    async fn get_client(&self) -> Result<Client, String> {
        let mut guard = self.client.lock().await;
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

    async fn invalidate(&self) {
        *self.client.lock().await = None;
    }

    async fn select_all<T: Row + Send + Sync + 'static>(
        &self,
        sql: String,
    ) -> Result<Vec<T>, String> {
        let client = self.get_client().await?;
        match client.query_collect::<T>(sql).await {
            Ok(rows) => Ok(rows),
            Err(e) => {
                self.invalidate().await;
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
        let client = self.get_client().await?;
        match client.insert_native_block(sql, rows).await {
            Ok(()) => Ok(()),
            Err(e) => {
                self.invalidate().await;
                Err(format!("ClickHouse native insert failed: {e}"))
            }
        }
    }

    async fn distinct_col(&self, col: &str) -> Vec<String> {
        let sql = format!(
            "SELECT DISTINCT toString({col}) AS val FROM forensic_events WHERE {col} != '' ORDER BY val ASC LIMIT 200"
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
    QuerySummary {
        total_events: r.total_events,
        ok_events: r.ok_events,
        fail_events: r.fail_events,
        anomaly_events: r.anomaly_events,
        scanner_events: r.scanner_events,
        win_rate_pct,
        unique_ips: r.unique_ips,
        unique_subnets: r.unique_subnets,
        unique_asns: r.unique_asns,
        query_elapsed_ms: elapsed_ms,
    }
}

fn map_strategy_matrix_rows(rows: Vec<StrategyMatrixChRow>) -> Vec<StrategyPerfRow> {
    ALL_STRATEGIES
        .iter()
        .map(|&name| {
            let found = rows.iter().find(|r| r.strat_name == name);
            let (ok, fail, samples, retrans_sum, rtt_sum, rtt_cnt) = found
                .map_or((0, 0, 0, 0, 0, 0), |r| {
                    (r.ok, r.fail, r.samples, r.retrans_sum, r.rtt_sum, r.rtt_cnt)
                });
            let tot = ok + fail;
            StrategyPerfRow {
                strategy: name.to_string(),
                ok,
                fail,
                win_rate_pct: if tot > 0 {
                    ((ok as f64 / tot as f64) * 1000.0).round() / 10.0
                } else {
                    100.0
                },
                avg_retransmits: if samples > 0 {
                    ((retrans_sum as f64 / samples as f64) * 100.0).round() / 100.0
                } else {
                    0.0
                },
                avg_rtt_ms: rtt_sum
                    .checked_div(rtt_cnt)
                    .map_or(0, |v| v.min(u16::MAX as u64) as u16),
            }
        })
        .collect()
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
            let strat_counts = [
                r.s0, r.s1, r.s2, r.s3, r.s4, r.s5, r.s6, r.s7, r.s8, r.s9, r.s10, r.s11,
            ];
            let best_strategy = if r.ok > 0 {
                let bi = strat_counts
                    .iter()
                    .enumerate()
                    .max_by_key(|&(_, &v)| v)
                    .map(|(i, _)| i)
                    .unwrap_or(3);
                ALL_STRATEGIES[bi].to_string()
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
                anomalies: r.anomalies,
                scanners: r.scanners,
                win_rate_pct,
                avg_rtt_ms: r
                    .rtt_sum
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
            let client = self.get_client().await?;
            for ddl in DDL_MIGRATIONS {
                if let Err(e) = client.execute(*ddl).await {
                    self.invalidate().await;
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
                  ja4_bucket, flags, proto_sig, sample, segment_name) FORMAT native",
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
            let asn_rows = self
                .select_all::<AsnFacetChRow>(
                    "SELECT asn, max(toString(as_org)) AS sample_org, max(toString(country)) AS sample_country, count() AS events \
                     FROM forensic_events WHERE asn > 0 GROUP BY asn ORDER BY events DESC LIMIT 100"
                        .into(),
                )
                .await
                .unwrap_or_default();

            Ok(FacetsResponse {
                min_ts_ms: b.min_ts,
                max_ts_ms: b.max_ts,
                total_events: b.total_ev,
                total_decisions: dec_cnt,
                asns: map_asn_facets(asn_rows),
                countries: self.distinct_col("country").await,
                snis: self.distinct_col("sni").await,
                kinds: self.distinct_col("kind").await,
                os_list: self.distinct_col("os").await,
                proto_sigs: self.distinct_col("proto_sig").await,
                strategies: ALL_STRATEGIES.iter().map(|s| (*s).to_string()).collect(),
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

            let sum_row = self
                .select_all::<SummaryChRow>(build_summary_sql(&where_ev))
                .await?
                .into_iter()
                .next();
            let strat_rows = self
                .select_all::<StrategyMatrixChRow>(build_strategy_matrix_sql(&where_ev))
                .await?;
            let freeze_rows = self
                .select_all::<FreezeBucketChRow>(build_freeze_buckets_sql(&where_ev))
                .await?;
            let ttl_rows = self
                .select_all::<TtlClusterChRow>(build_ttl_clusters_sql(&where_ev))
                .await?;
            let grp_rows = self
                .select_all::<GroupedAggChRow>(build_grouped_sql(&where_ev, req.group_by))
                .await?;
            let tl_rows = self
                .select_all::<TimelineChRow>(build_timeline_sql(&where_ev, step_ms))
                .await
                .unwrap_or_default();
            let kind_rows = self
                .select_all::<KindCountChRow>(build_kind_breakdown_sql(&where_ev))
                .await
                .unwrap_or_default();
            let events = self
                .select_all::<ForensicChRow>(build_events_sql(&where_ev, cap))
                .await?;
            let decisions = self
                .select_all::<DecisionChRow>(build_decisions_select_sql(&where_dec))
                .await
                .unwrap_or_default();

            Ok(assemble_query_response(
                req.group_by,
                started.elapsed().as_millis() as u64,
                step_ms,
                sum_row,
                strat_rows,
                freeze_rows,
                ttl_rows,
                grp_rows,
                tl_rows,
                kind_rows,
                decisions,
                events,
            ))
        })
    }

    fn fetch_playbook_inputs(
        &self,
        lookback_hours: u64,
    ) -> BoxFut<'_, Result<Vec<PlaybookStatInput>, String>> {
        Box::pin(async move {
            let now = now_unix_ms();
            let cutoff = now.saturating_sub(lookback_hours.max(1) * 3_600_000);
            let rows = self
                .select_all::<PlaybookAggChRow>(format!(
                    "SELECT (intDiv(ts_ms, 3600000) * 3600000) AS hour_ms, \
                     subnet, any(asn) AS sample_asn, max(toString(as_org)) AS sample_org, \
                     toString(strategy) AS strat_name, \
                     countIf({SQL_IS_OK}) AS ok, \
                     uniqExactIf((client_ip, kind, intDiv(ts_ms, 50)), {SQL_IS_FAIL}) AS fail, \
                     countIf(kind IN ('byte_budget_freeze', 'rwnd_zero_clamp')) AS freezes \
                     FROM forensic_events \
                     WHERE ts_ms >= {cutoff} AND strategy != '' \
                       AND NOT ({SQL_IS_SCAN}) \
                     GROUP BY hour_ms, subnet, strat_name"
                ))
                .await?;
            Ok(map_playbook_inputs(rows))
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
                ("anomaly_events", Type::UInt64),
                ("scanner_events", Type::UInt64),
                ("unique_ips", Type::UInt64),
                ("unique_subnets", Type::UInt64),
                ("unique_asns", Type::UInt64),
            ],
        );
        let mapped_sum = map_summary_row(Some(sum_rt), 7);
        assert_eq!(mapped_sum.total_events, 100);
        assert!(mapped_sum.win_rate_pct > 94.0);
        assert_eq!(map_summary_row(None, 1).win_rate_pct, 100.0);

        let sm_rt = roundtrip_ch_row(
            StrategyMatrixChRow {
                strat_name: "record_guillotine".into(),
                ok: 45,
                fail: 5,
                samples: 50,
                retrans_sum: 10,
                rtt_sum: 1000,
                rtt_cnt: 50,
            },
            &[
                ("strat_name", Type::String),
                ("ok", Type::UInt64),
                ("fail", Type::UInt64),
                ("samples", Type::UInt64),
                ("retrans_sum", Type::UInt64),
                ("rtt_sum", Type::UInt64),
                ("rtt_cnt", Type::UInt64),
            ],
        );
        let mat = map_strategy_matrix_rows(vec![sm_rt]);
        assert_eq!(mat.len(), 12);
        assert_eq!(mat[4].strategy, "record_guillotine");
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
                anomalies: 4,
                scanners: 1,
                rtt_sum: 400,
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
                ("anomalies", Type::UInt64),
                ("scanners", Type::UInt64),
                ("rtt_sum", Type::UInt64),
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
            ],
            GroupByDim::Asn,
        );
        assert_eq!(mapped_asn[0].key, "AS64512");
        assert_eq!(mapped_asn[0].best_strategy, "record_guillotine");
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
                s3: 8,
                ..Default::default()
            }],
            vec![tl_rt],
            vec![kc_rt],
            vec![d_row],
            vec![f_row],
        );
        assert_eq!(qr.grouped_rows[0].label, "AS64513");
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
    }
}
